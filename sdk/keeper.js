'use strict';

/**
 * SuperDex Permissionless Native-DEX Arbitrage & Market-Maker Keeper
 *
 * Pure-BigInt, zero-external-dependency client-side keeper that:
 *   1. Reads live XRPL / Xahau native L1 DEX orderbooks (`book_offers`, respecting
 *      `taker_gets_funded` / `taker_pays_funded` so unfunded phantom offers are ignored).
 *   2. Quotes inventory-skewed, two-sided `POST_ONLY` maker orders on SuperDex's zero-gas
 *      HotPocket CLOB without ever crossing or locking in negative edge against L1.
 *   3. Detects and executes profitable cross-venue arbitrage (`BUY_SUPERDEX_SELL_L1` and
 *      `BUY_L1_SELL_SUPERDEX`) using exact slip-based AMM + CLOB simulation and ternary
 *      search over pure BigInt trade sizes — aligning SuperDex pools with native L1 price
 *      discovery while generating continuous `EVR` hosting treasury fees.
 *
 * Strictly client-side: zero external price oracles inside the BFT contract, zero new npm deps.
 */

const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');
const {
  PRICE_SCALE,
  toBigInt,
  parseDecimalToAtomic,
  formatAtomicToDecimal,
  quoteForBaseFloor,
  quoteForBaseCeil,
  baseForQuoteFloor,
  parsePair,
  getAssetDecimals,
} = require('../src/core/amounts');
const { executeHybridSwap, executeMultiHopSwap } = require('../src/core/matcher');
const { getAmmMarginalPriceScaled } = require('../src/core/amm');
const { buildRfqFillMemo, normalizeChainTxid } = require('../src/core/vaults');
const {
  TF_IMMEDIATE_OR_CANCEL,
  TF_SELL,
  buildXrplOfferCreate,
  buildXrplOfferCancel,
  buildXrplPayment,
  signXrplSingleSigAny,
  buildStellarPaymentTx,
  computeStellarTxHash,
  signStellarTx,
  attachStellarSignatures,
  encodeStellarPublicKey,
} = require('../src/chains/tx-codecs');
const {
  deriveSingleKeyTaprootWallet,
  scriptPubKeyFromAddress,
  buildOpReturnScript,
  computeTapSighash,
  signSingleKeyTaprootSighash,
  serializeSegWitTx,
} = require('../src/chains/bitcoin-taproot');
const {
  cardanoEnterpriseAddressFromEd25519Pub,
  rawAddressBytesFromCardanoBech32,
  buildCardanoCip20AuxDataCbor,
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
} = require('../src/chains/cardano');
const {
  SPL_TOKEN_PROGRAM_ID,
  solanaAddressFromEd25519Pub,
  buildSolanaSolTransferMessage,
  buildSolanaSplTransferMessage,
  assembleSignedSolanaTx,
} = require('../src/chains/solana');
const {
  encodeAlgorandAddress,
  buildAlgorandPayTx,
  buildAlgorandAssetTransferTx,
  assembleSignedAlgorandFrostTx,
} = require('../src/chains/algorand');
const {
  nearImplicitAccountFromEd25519Pub,
  buildNearTransferTx,
  buildNearFtTransferTx,
  assembleSignedNearTx,
} = require('../src/chains/near');
const {
  signSingleKeyMoneroRingCtTx,
} = require('../src/chains/monero');
const { httpRequest } = require('../src/bridge/rpc-adapters');
const { signSuperDexAction } = require('./superdex-client');

const BPS_DENOM = 10000n;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function encodeBookCurrencyCode(code) {
  const s = String(code || '').trim();
  if (/^[0-9a-fA-F]{40}$/.test(s)) return s.toUpperCase();
  if (s.length === 3) return s;
  const ascii = Buffer.from(s, 'ascii');
  if (ascii.length === 0 || ascii.length > 20) throw new Error(`Invalid XRPL/Xahau currency code: ${code}`);
  const out = Buffer.alloc(20);
  ascii.copy(out, 0);
  return out.toString('hex').toUpperCase();
}

function formatBookCurrencySpec(assetSymbol, assetCfg = {}) {
  if (assetCfg && assetCfg.issuer) {
    return {
      currency: encodeBookCurrencyCode(assetCfg.onChainCode || assetSymbol),
      issuer: assetCfg.issuer,
    };
  }
  const nativeCode = assetCfg?.chain === 'XAH' || assetSymbol === 'XAH' ? 'XAH' : 'XRP';
  return { currency: nativeCode };
}

function formatXrplOfferAmount(atomic, assetSymbol, assetCfg = {}) {
  const amt = toBigInt(atomic, 'offerAmount');
  if (amt <= 0n) throw new RangeError('Offer amount must be positive');
  if (assetCfg && assetCfg.issuer) {
    const decimals = Number(assetCfg.decimals ?? 6);
    return {
      currency: assetCfg.onChainCode || assetSymbol,
      issuer: assetCfg.issuer,
      value: formatAtomicToDecimal(amt, decimals),
    };
  }
  return amt.toString();
}

function parseOfferAmountAtomic(rawAmt, expectedDecimals = 6) {
  if (rawAmt === null || rawAmt === undefined) return 0n;
  if (typeof rawAmt === 'bigint') return rawAmt > 0n ? rawAmt : 0n;
  if (typeof rawAmt === 'string') {
    const s = rawAmt.trim();
    if (/^\d+$/.test(s)) return BigInt(s);
    if (/^\d+(\.\d+)?$/.test(s)) return parseDecimalToAtomic(s, expectedDecimals, { truncate: true });
    return 0n;
  }
  if (typeof rawAmt === 'object' && rawAmt.value !== undefined) {
    try {
      return parseDecimalToAtomic(String(rawAmt.value), expectedDecimals, { truncate: true });
    } catch {
      return 0n;
    }
  }
  return 0n;
}

/**
 * Pure BigInt parser for XRPL / Xahau `book_offers` responses on both sides of `pair = BASE/QUOTE`.
 * Respects `taker_gets_funded` / `taker_pays_funded` so unfunded offers cannot spoof liquidity.
 */
function parseL1OrderbookOffers({
  pair,
  baseDecimals = 6,
  quoteDecimals = 6,
  askOffers = [],
  bidOffers = [],
}) {
  parsePair(pair);

  // Asks: L1 makers sell base (TakerGets = base) for quote (TakerPays = quote)
  const asks = [];
  for (const o of askOffers || []) {
    const getsBase = parseOfferAmountAtomic(
      o.taker_gets_funded !== undefined ? o.taker_gets_funded : o.TakerGets,
      baseDecimals
    );
    const paysQuote = parseOfferAmountAtomic(
      o.taker_pays_funded !== undefined ? o.taker_pays_funded : o.TakerPays,
      quoteDecimals
    );
    if (getsBase <= 0n || paysQuote <= 0n) continue;
    // Ceil so L1 buy cost is never underestimated
    const priceScaled = (paysQuote * PRICE_SCALE + getsBase - 1n) / getsBase;
    if (priceScaled <= 0n) continue;
    asks.push({
      priceScaled,
      baseAtomic: getsBase,
      quoteAtomic: paysQuote,
      account: o.Account || null,
      sequence: o.Sequence ?? null,
    });
  }
  asks.sort((a, b) => (a.priceScaled < b.priceScaled ? -1 : a.priceScaled > b.priceScaled ? 1 : 0));

  // Bids: L1 makers offer quote (TakerGets = quote) for base (TakerPays = base)
  const bids = [];
  for (const o of bidOffers || []) {
    const getsQuote = parseOfferAmountAtomic(
      o.taker_gets_funded !== undefined ? o.taker_gets_funded : o.TakerGets,
      quoteDecimals
    );
    const paysBase = parseOfferAmountAtomic(
      o.taker_pays_funded !== undefined ? o.taker_pays_funded : o.TakerPays,
      baseDecimals
    );
    if (getsQuote <= 0n || paysBase <= 0n) continue;
    // Floor so L1 sell proceeds are never overestimated
    const priceScaled = (getsQuote * PRICE_SCALE) / paysBase;
    if (priceScaled <= 0n) continue;
    bids.push({
      priceScaled,
      baseAtomic: paysBase,
      quoteAtomic: getsQuote,
      account: o.Account || null,
      sequence: o.Sequence ?? null,
    });
  }
  bids.sort((a, b) => (a.priceScaled > b.priceScaled ? -1 : a.priceScaled < b.priceScaled ? 1 : 0));

  const bestBidPriceScaled = bids.length > 0 ? bids[0].priceScaled : null;
  const bestAskPriceScaled = asks.length > 0 ? asks[0].priceScaled : null;
  let midPriceScaled = null;
  if (bestBidPriceScaled !== null && bestAskPriceScaled !== null) {
    midPriceScaled = (bestBidPriceScaled + bestAskPriceScaled) / 2n;
  } else {
    midPriceScaled = bestBidPriceScaled ?? bestAskPriceScaled;
  }

  let spreadBps = 0;
  if (bestBidPriceScaled !== null && bestAskPriceScaled !== null && bestAskPriceScaled > bestBidPriceScaled) {
    spreadBps = Number(((bestAskPriceScaled - bestBidPriceScaled) * BPS_DENOM) / bestAskPriceScaled);
  }

  let bidDepthBaseAtomic = 0n;
  for (const b of bids) bidDepthBaseAtomic += b.baseAtomic;
  let askDepthBaseAtomic = 0n;
  for (const a of asks) askDepthBaseAtomic += a.baseAtomic;

  return {
    pair,
    bestBidPriceScaled,
    bestAskPriceScaled,
    midPriceScaled,
    spreadBps,
    bidDepthBaseAtomic,
    askDepthBaseAtomic,
    bids,
    asks,
  };
}

/**
 * Simulates selling `baseAmount` into L1 `bids` levels in pure BigInt.
 * Returns exact conservative `quoteOut` (0n if depth is insufficient).
 */
function simulateL1SellBase(bids, baseAmount) {
  let rem = toBigInt(baseAmount, 'baseAmount');
  if (rem <= 0n) return { filledBase: 0n, quoteOut: 0n, fullyFilled: false, worstPriceScaled: 0n };
  let quoteOut = 0n;
  let filled = 0n;
  let worstPriceScaled = 0n;
  for (const lvl of bids || []) {
    if (rem <= 0n) break;
    const take = rem < lvl.baseAtomic ? rem : lvl.baseAtomic;
    // Proportional conservative floor: floor(take * lvl.quoteAtomic / lvl.baseAtomic)
    const q = (take * lvl.quoteAtomic) / lvl.baseAtomic;
    if (q <= 0n) continue;
    quoteOut += q;
    filled += take;
    rem -= take;
    worstPriceScaled = lvl.priceScaled;
  }
  return { filledBase: filled, quoteOut, fullyFilled: rem === 0n && filled > 0n, worstPriceScaled };
}

/**
 * Simulates buying `baseAmount` from L1 `asks` levels in pure BigInt.
 * Returns exact conservative `quoteCost` (ceil rounding).
 */
function simulateL1BuyBase(asks, baseAmount) {
  let rem = toBigInt(baseAmount, 'baseAmount');
  if (rem <= 0n) return { filledBase: 0n, quoteCost: 0n, fullyFilled: false, worstPriceScaled: 0n };
  let quoteCost = 0n;
  let filled = 0n;
  let worstPriceScaled = 0n;
  for (const lvl of asks || []) {
    if (rem <= 0n) break;
    const take = rem < lvl.baseAtomic ? rem : lvl.baseAtomic;
    const q = (take * lvl.quoteAtomic + lvl.baseAtomic - 1n) / lvl.baseAtomic;
    quoteCost += q;
    filled += take;
    rem -= take;
    worstPriceScaled = lvl.priceScaled;
  }
  return { filledBase: filled, quoteCost, fullyFilled: rem === 0n && filled > 0n, worstPriceScaled };
}

/**
 * Zero-Dependency XRPL / Xahau Native L1 Orderbook & OfferCreate Venue Adapter.
 */
class XrplNativeDexVenue {
  constructor({
    chain = 'XRP',
    rpcUrl,
    networkId = undefined,
    config = {},
    httpReq = httpRequest,
    timeoutMs = 10000,
    confirmTimeoutMs = 45000,
  }) {
    this.chain = String(chain || 'XRP').toUpperCase();
    this.rpcUrl = rpcUrl || (this.chain === 'XAH' ? 'https://xahau.network' : 'https://xrplcluster.com');
    this.networkId = networkId !== undefined ? networkId : (this.chain === 'XAH' ? 21337 : undefined);
    this.config = config;
    this.httpReq = httpReq;
    this.timeoutMs = timeoutMs;
    this.confirmTimeoutMs = confirmTimeoutMs;
  }

  async rpc(method, paramsObj) {
    const res = await this.httpReq(this.rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ method, params: [paramsObj] }),
      timeoutMs: this.timeoutMs,
    });
    const parsed = JSON.parse(res.text);
    const result = parsed.result || parsed;
    if (result.status === 'error') {
      throw new Error(`${this.chain} RPC ${method} error: ${result.error_message || result.error}`);
    }
    return result;
  }

  async fetchBook({ pair, limit = 15 }) {
    const { baseAsset, quoteAsset } = parsePair(pair);
    const baseCfg = this.config?.assets?.[baseAsset] || {};
    const quoteCfg = this.config?.assets?.[quoteAsset] || {};
    const baseSpec = formatBookCurrencySpec(baseAsset, baseCfg);
    const quoteSpec = formatBookCurrencySpec(quoteAsset, quoteCfg);

    const [askRes, bidRes] = await Promise.all([
      this.rpc('book_offers', { taker_gets: baseSpec, taker_pays: quoteSpec, limit }),
      this.rpc('book_offers', { taker_gets: quoteSpec, taker_pays: baseSpec, limit }),
    ]);

    return parseL1OrderbookOffers({
      pair,
      baseDecimals: getAssetDecimals(this.config, baseAsset),
      quoteDecimals: getAssetDecimals(this.config, quoteAsset),
      askOffers: askRes.offers || [],
      bidOffers: bidRes.offers || [],
    });
  }

  async fetchBalances({ account, pair }) {
    const { baseAsset, quoteAsset } = parsePair(pair);
    const baseCfg = this.config?.assets?.[baseAsset] || {};
    const quoteCfg = this.config?.assets?.[quoteAsset] || {};
    const [info, lines] = await Promise.all([
      this.rpc('account_info', { account, ledger_index: 'validated' }),
      this.rpc('account_lines', { account, ledger_index: 'validated' }).catch(() => ({ lines: [] })),
    ]);
    const nativeDrops = BigInt(info.account_data?.Balance || '0');
    const ownerCount = BigInt(info.account_data?.OwnerCount || 0);
    // Keep 1.0 + 0.2*ownerCount + 0.05 safety buffer in reserve on XRPL/Xahau
    const reserveDrops = 1_050_000n + ownerCount * 200_000n;
    const spendableNative = nativeDrops > reserveDrops ? nativeDrops - reserveDrops : 0n;

    const getAssetBal = (sym, cfg) => {
      if (!cfg?.issuer) return spendableNative;
      const codeHex = encodeBookCurrencyCode(cfg.onChainCode || sym);
      const hit = (lines.lines || []).find(
        (l) =>
          l.account === cfg.issuer &&
          (l.currency === (cfg.onChainCode || sym) || String(l.currency || '').toUpperCase() === codeHex)
      );
      if (!hit) return 0n;
      const v = String(hit.balance || '0');
      if (v.startsWith('-')) return 0n;
      return parseDecimalToAtomic(v, getAssetDecimals(this.config, sym), { truncate: true });
    };

    return {
      sequence: Number(info.account_data?.Sequence || 1),
      [baseAsset]: getAssetBal(baseAsset, baseCfg),
      [quoteAsset]: getAssetBal(quoteAsset, quoteCfg),
    };
  }

  async executeOffer({
    walletSeed,
    account,
    pair,
    side, // 'buy' (buy base w/ quote) | 'sell' (sell base for quote)
    baseAmountAtomic,
    quoteAmountAtomic,
    flags = TF_IMMEDIATE_OR_CANCEL | TF_SELL,
    feeDrops = undefined,
    offerSequence = undefined,
    memoText = undefined,
  }) {
    const resolvedFeeDrops = feeDrops ?? (this.chain === 'XAH' ? '2000' : '500');
    const { baseAsset, quoteAsset } = parsePair(pair);
    const baseCfg = this.config?.assets?.[baseAsset] || {};
    const quoteCfg = this.config?.assets?.[quoteAsset] || {};

    const info = await this.rpc('account_info', { account, ledger_index: 'validated' });
    const sequence = Number(info.account_data?.Sequence || 1);

    // XRPL semantics: TakerGets = what OfferCreate sender PAYS/GIVES; TakerPays = what sender RECEIVES
    const takerGets = side === 'sell'
      ? formatXrplOfferAmount(baseAmountAtomic, baseAsset, baseCfg)
      : formatXrplOfferAmount(quoteAmountAtomic, quoteAsset, quoteCfg);
    const takerPays = side === 'sell'
      ? formatXrplOfferAmount(quoteAmountAtomic, quoteAsset, quoteCfg)
      : formatXrplOfferAmount(baseAmountAtomic, baseAsset, baseCfg);

    const txFields = buildXrplOfferCreate({
      account,
      takerGets,
      takerPays,
      flags,
      offerSequence,
      feeDrops: resolvedFeeDrops,
      sequence,
      networkId: this.networkId,
      memoText,
    });
    const signed = signXrplSingleSigAny(txFields, walletSeed);
    const sub = await this.rpc('submit', { tx_blob: signed.txBlobHex });
    const engine = sub.engine_result || '';
    if (engine !== 'tesSUCCESS' && engine !== 'terQUEUED') {
      return { ok: false, engineResult: engine, txHash: signed.txHash, error: sub.engine_result_message || engine };
    }

    const deadline = Date.now() + this.confirmTimeoutMs;
    while (Date.now() < deadline) {
      const txRes = await this.rpc('tx', { transaction: signed.txHash }).catch(() => null);
      if (txRes?.validated === true) {
        const resCode = txRes.meta?.TransactionResult || '';
        return {
          ok: resCode === 'tesSUCCESS',
          engineResult: resCode,
          txHash: signed.txHash,
          ledgerIndex: Number(txRes.ledger_index || 0),
          sequence,
        };
      }
      await sleep(1500);
    }
    return { ok: false, engineResult: engine, txHash: signed.txHash, error: 'validation_timeout' };
  }

  async cancelOffer({ walletSeed, account, offerSequence, feeDrops = undefined }) {
    const resolvedFeeDrops = feeDrops ?? (this.chain === 'XAH' ? '2000' : '500');
    const info = await this.rpc('account_info', { account, ledger_index: 'validated' });
    const sequence = Number(info.account_data?.Sequence || 1);
    const txFields = buildXrplOfferCancel({
      account,
      offerSequence,
      feeDrops: resolvedFeeDrops,
      sequence,
      networkId: this.networkId,
    });
    const signed = signXrplSingleSigAny(txFields, walletSeed);
    const sub = await this.rpc('submit', { tx_blob: signed.txBlobHex });
    const engine = sub.engine_result || '';
    return {
      ok: engine === 'tesSUCCESS' || engine === 'terQUEUED',
      engineResult: engine,
      txHash: signed.txHash,
    };
  }

  supportsPair(inputAsset, outputAsset) {
    const inChain = this.config?.assets?.[inputAsset]?.chain || inputAsset;
    const outChain = this.config?.assets?.[outputAsset]?.chain || outputAsset;
    return inputAsset !== outputAsset && inChain === this.chain && outChain === this.chain;
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: `xrpl_dex:${this.chain}`, reason: 'pair_not_on_chain' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: `xrpl_dex:${this.chain}`, reason: 'zero_amount' };
    const pair = `${inputAsset}/${outputAsset}`;
    const book = await this.fetchBook({ pair });
    const sim = simulateL1SellBase(book.bids, amtIn);
    if (!sim.fullyFilled || sim.quoteOut <= 0n) {
      return { ok: false, venue: `xrpl_dex:${this.chain}`, reason: 'insufficient_l1_book_depth' };
    }
    return {
      ok: true,
      venue: `xrpl_dex:${this.chain}`,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: sim.quoteOut,
      route: [inputAsset, outputAsset],
      legs: [{
        venue: `xrpl_dex:${this.chain}`,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: sim.quoteOut.toString(),
      }],
    };
  }
}

/**
 * Pure BigInt Two-Sided `POST_ONLY` Market-Making Quoter.
 * Computes inventory-skewed maker bid/ask anchored outside the L1 reference spread,
 * cancels drifted resting orders, and ensures new quotes never cross existing opposite orders.
 */
function planMakerQuotes({
  pair,
  referenceBook,
  currentBook = { bids: [], asks: [] },
  pool = null,
  config = {},
  balances = {},
  trader,
  halfSpreadBps = 40,
  orderSizeBaseAtomic,
  requoteThresholdBps = 15,
  inventorySkewBps = 20,
}) {
  const { baseAsset, quoteAsset } = parsePair(pair);
  const sizeBase = toBigInt(orderSizeBaseAtomic, 'orderSizeBaseAtomic');
  if (!referenceBook || !referenceBook.midPriceScaled || referenceBook.midPriceScaled <= 0n || sizeBase <= 0n) {
    return { cancels: [], orders: [], targetBidPriceScaled: null, targetAskPriceScaled: null, skewBps: 0n };
  }

  const refMid = BigInt(referenceBook.midPriceScaled);
  const refBidAnchor = referenceBook.bestBidPriceScaled ? BigInt(referenceBook.bestBidPriceScaled) : refMid;
  const refAskAnchor = referenceBook.bestAskPriceScaled ? BigInt(referenceBook.bestAskPriceScaled) : refMid;

  const availBase = BigInt(balances[baseAsset] || '0');
  const availQuote = BigInt(balances[quoteAsset] || '0');

  // Count locked amounts in our own resting orders so inventory skew & re-quote budget include them
  const myBids = (currentBook.bids || []).filter((o) => o.owner === trader);
  const myAsks = (currentBook.asks || []).filter((o) => o.owner === trader);
  let lockedBase = 0n;
  let lockedQuote = 0n;
  for (const o of myAsks) lockedBase += BigInt(o.lockedRemaining || o.remainingBase || '0');
  for (const o of myBids) lockedQuote += BigInt(o.lockedRemaining || '0');

  const totalBaseInQuote = quoteForBaseFloor(availBase + lockedBase, refMid);
  const totalQuote = availQuote + lockedQuote;
  const totalValue = totalBaseInQuote + totalQuote;

  // Inventory skew in [-inventorySkewBps, +inventorySkewBps]:
  // Positive skew (long base) lowers both bid & ask slightly to encourage base selling.
  let skewBps = 0n;
  if (totalValue > 0n && BigInt(inventorySkewBps) > 0n) {
    const diff = totalBaseInQuote - totalQuote; // in [-totalValue, +totalValue]
    skewBps = (diff * BigInt(inventorySkewBps)) / totalValue;
  }

  const spreadBpsBig = BigInt(halfSpreadBps);
  // Target bid <= refBidAnchor * (1 - halfSpread - max(0, skew))
  const bidDiscountBps = spreadBpsBig + (skewBps > 0n ? skewBps : 0n);
  const askPremiumBps = spreadBpsBig + (skewBps < 0n ? -skewBps : 0n);

  let targetBid = (refBidAnchor * (BPS_DENOM - bidDiscountBps)) / BPS_DENOM;
  let targetAsk = (refAskAnchor * (BPS_DENOM + askPremiumBps) + BPS_DENOM - 1n) / BPS_DENOM;
  if (targetBid <= 0n) targetBid = 1n;
  if (targetAsk <= targetBid) targetAsk = targetBid + 1n;

  // Never cross other resting orders OR SuperDex's AMM marginal price (`POST_ONLY` safety)
  const otherBestAsk = (currentBook.asks || []).find((o) => o.owner !== trader);
  const otherBestBid = (currentBook.bids || []).find((o) => o.owner !== trader);
  if (otherBestAsk) {
    const oa = BigInt(otherBestAsk.priceScaled);
    if (targetBid >= oa && oa > 1n) targetBid = oa - 1n;
  }
  if (otherBestBid) {
    const ob = BigInt(otherBestBid.priceScaled);
    if (targetAsk <= ob) targetAsk = ob + 1n;
  }
  if (pool) {
    const ammBuyMarg = getAmmMarginalPriceScaled(pool, 'buy', config);
    const ammSellMarg = getAmmMarginalPriceScaled(pool, 'sell', config);
    if (ammBuyMarg !== null && targetBid >= ammBuyMarg && ammBuyMarg > 1n) {
      targetBid = ammBuyMarg - 1n;
    }
    if (ammSellMarg !== null && targetAsk <= ammSellMarg) {
      targetAsk = ammSellMarg + 1n;
    }
  }

  const reqThresh = BigInt(requoteThresholdBps);
  const drifted = (existingPrice, targetPrice) => {
    const p = BigInt(existingPrice);
    const diff = p > targetPrice ? p - targetPrice : targetPrice - p;
    return diff * BPS_DENOM >= targetPrice * reqThresh;
  };

  const cancels = [];
  let freeQuote = availQuote;
  let freeBase = availBase;

  let keepBid = false;
  for (const o of myBids) {
    if (!keepBid && !drifted(o.priceScaled, targetBid) && BigInt(o.remainingBase) >= sizeBase / 2n) {
      keepBid = true;
    } else {
      cancels.push({ action: 'cancel_order', trader, pair, orderId: o.id });
      freeQuote += BigInt(o.lockedRemaining || '0');
    }
  }

  let keepAsk = false;
  for (const o of myAsks) {
    if (!keepAsk && !drifted(o.priceScaled, targetAsk) && BigInt(o.remainingBase) >= sizeBase / 2n) {
      keepAsk = true;
    } else {
      cancels.push({ action: 'cancel_order', trader, pair, orderId: o.id });
      freeBase += BigInt(o.lockedRemaining || o.remainingBase || '0');
    }
  }

  const orders = [];
  if (!keepBid && targetBid > 0n && freeQuote > 0n) {
    const maxBaseFromQuote = baseForQuoteFloor(freeQuote, targetBid);
    const bidBase = maxBaseFromQuote < sizeBase ? maxBaseFromQuote : sizeBase;
    if (bidBase > 0n && quoteForBaseCeil(bidBase, targetBid) <= freeQuote) {
      orders.push({
        action: 'place_order',
        trader,
        pair,
        side: 'buy',
        priceScaled: targetBid.toString(),
        baseAmount: bidBase.toString(),
        timeInForce: 'POST_ONLY',
      });
    }
  }

  if (!keepAsk && targetAsk > 0n && freeBase > 0n) {
    const askBase = freeBase < sizeBase ? freeBase : sizeBase;
    if (askBase > 0n) {
      orders.push({
        action: 'place_order',
        trader,
        pair,
        side: 'sell',
        priceScaled: targetAsk.toString(),
        baseAmount: askBase.toString(),
        timeInForce: 'POST_ONLY',
      });
    }
  }

  return {
    cancels,
    orders,
    targetBidPriceScaled: targetBid,
    targetAskPriceScaled: targetAsk,
    skewBps,
  };
}

/**
 * Pure BigInt Cross-Venue Arbitrage Detector & Optimal Sizing Solver.
 * Evaluates exact SuperDex interleaved Hybrid CLOB + Slip-Based AMM fills against
 * L1 orderbook depth across both directions using 36-step discrete ternary search.
 */
function planArbitrageOpportunity({
  pair,
  config = {},
  pool = null,
  orderbook = { bids: [], asks: [] },
  referenceBook,
  superdexBalances = {},
  l1Balances = null,
  trader = 'keeper',
  minEdgeBps = 25,
  maxTradeBaseAtomic = null,
  minTradeBaseAtomic = 1000n,
}) {
  const { baseAsset, quoteAsset } = parsePair(pair);
  const none = {
    profitable: false,
    direction: null,
    pair,
    baseAmountAtomic: 0n,
    quoteInAtomic: 0n,
    expectedQuoteOutAtomic: 0n,
    netProfitQuoteAtomic: 0n,
    edgeBps: 0,
    superdexSwapAction: null,
    l1OfferParams: null,
  };

  if (!referenceBook || (!pool && !(orderbook?.bids?.length || orderbook?.asks?.length))) {
    return none;
  }

  const baseStateTemplate = {
    balances: {},
    lockedBalances: {},
    treasuryBalances: {},
    pools: pool ? { [pair]: pool } : {},
    orderbooks: { [pair]: orderbook || { bids: [], asks: [] } },
    nextOrderSeq: 0,
  };

  function simSuperDexSwap(takerSide, amountIn) {
    if (amountIn <= 0n) return { ok: false, amountInUsed: 0n, amountOut: 0n };
    const working = JSON.parse(JSON.stringify(baseStateTemplate));
    return executeHybridSwap(working, config, {
      trader: '__arb_sim__',
      pair,
      takerSide,
      amountIn,
      minOut: 1n,
      useBalance: false,
    });
  }

  function optimizeDiscrete(loInit, hiInit, evalFn) {
    let lo = loInit;
    let hi = hiInit;
    if (hi < lo || hi <= 0n) return null;
    for (let i = 0; i < 36 && hi - lo > 3n; i++) {
      const m1 = lo + (hi - lo) / 3n;
      const m2 = hi - (hi - lo) / 3n;
      const v1 = evalFn(m1).profit;
      const v2 = evalFn(m2).profit;
      if (v1 <= v2) lo = m1;
      else hi = m2;
    }
    let best = null;
    for (let x = lo; x <= hi; x += 1n) {
      const r = evalFn(x);
      if (!best || r.profit > best.profit) best = r;
    }
    // Also probe small probes near loInit in case large sizes have negative profit due to quadratic slip
    for (let div = 2n; div <= 64n; div *= 2n) {
      const cand = hiInit / div;
      if (cand >= loInit) {
        const r = evalFn(cand);
        if (!best || r.profit > best.profit) best = r;
      }
    }
    return best;
  }

  const minBaseBig = toBigInt(minTradeBaseAtomic, 'minTradeBaseAtomic');
  const maxBaseCap = maxTradeBaseAtomic !== null && maxTradeBaseAtomic !== undefined
    ? toBigInt(maxTradeBaseAtomic, 'maxTradeBaseAtomic')
    : null;
  const sdxBaseBal = superdexBalances[baseAsset] !== undefined ? BigInt(superdexBalances[baseAsset]) : null;
  const sdxQuoteBal = superdexBalances[quoteAsset] !== undefined ? BigInt(superdexBalances[quoteAsset]) : null;
  const l1BaseBal = l1Balances && l1Balances[baseAsset] !== undefined ? BigInt(l1Balances[baseAsset]) : null;
  const l1QuoteBal = l1Balances && l1Balances[quoteAsset] !== undefined ? BigInt(l1Balances[quoteAsset]) : null;

  let bestPlan = null;

  // Direction A: BUY_SUPERDEX_SELL_L1 (spend quote on SuperDex -> receive base -> sell base on L1 bids -> receive quote)
  if (referenceBook.bids.length > 0 && referenceBook.bestBidPriceScaled > 0n) {
    let maxSellBaseL1 = referenceBook.bidDepthBaseAtomic;
    if (l1BaseBal !== null && l1BaseBal < maxSellBaseL1) maxSellBaseL1 = l1BaseBal;
    if (maxBaseCap !== null && maxBaseCap < maxSellBaseL1) maxSellBaseL1 = maxBaseCap;

    let maxQuoteIn = quoteForBaseCeil(maxSellBaseL1, referenceBook.bestBidPriceScaled);
    if (sdxQuoteBal !== null && sdxQuoteBal < maxQuoteIn) maxQuoteIn = sdxQuoteBal;
    if (pool && BigInt(pool.quoteReserve || '0') > 0n) {
      const poolCap = BigInt(pool.quoteReserve);
      if (poolCap < maxQuoteIn) maxQuoteIn = poolCap;
    }
    const minQuoteIn = quoteForBaseFloor(minBaseBig, referenceBook.bestBidPriceScaled);

    if (maxQuoteIn >= (minQuoteIn > 1n ? minQuoteIn : 1n)) {
      const evalA = (dxQuote) => {
        const sdx = simSuperDexSwap('buy', dxQuote);
        if (!sdx.ok || sdx.amountOut <= 0n || sdx.amountInUsed <= 0n) {
          return { profit: -(10n ** 30n), dxQuote };
        }
        if (sdx.amountOut > maxSellBaseL1) {
          return { profit: -(10n ** 30n), dxQuote };
        }
        const l1 = simulateL1SellBase(referenceBook.bids, sdx.amountOut);
        if (!l1.fullyFilled || l1.quoteOut <= 0n) {
          return { profit: -(10n ** 30n), dxQuote };
        }
        const profit = l1.quoteOut - sdx.amountInUsed;
        return { profit, dxQuote: sdx.amountInUsed, baseAmt: sdx.amountOut, quoteOut: l1.quoteOut, l1 };
      };

      const optA = optimizeDiscrete(minQuoteIn > 1n ? minQuoteIn : 1n, maxQuoteIn, evalA);
      if (optA && optA.profit > 0n && optA.baseAmt >= minBaseBig) {
        const edgeBps = Number((optA.profit * BPS_DENOM) / optA.dxQuote);
        if (edgeBps >= Number(minEdgeBps)) {
          // Strict minOut on SuperDex leg guarantees >= 50% of expected edge even if book moves slightly
          const minBaseOut = baseForQuoteFloor(optA.dxQuote + optA.profit / 2n, optA.l1.worstPriceScaled);
          bestPlan = {
            profitable: true,
            direction: 'BUY_SUPERDEX_SELL_L1',
            pair,
            baseAmountAtomic: optA.baseAmt,
            quoteInAtomic: optA.dxQuote,
            expectedQuoteOutAtomic: optA.quoteOut,
            netProfitQuoteAtomic: optA.profit,
            edgeBps,
            superdexSwapAction: {
              action: 'swap',
              trader,
              inputAsset: quoteAsset,
              outputAsset: baseAsset,
              amountIn: optA.dxQuote.toString(),
              minOut: (minBaseOut > 0n && minBaseOut <= optA.baseAmt ? minBaseOut : optA.baseAmt).toString(),
            },
            l1OfferParams: {
              pair,
              side: 'sell',
              baseAmountAtomic: optA.baseAmt,
              // Accept no less than break-even quoteOut on L1 IOC leg!
              quoteAmountAtomic: optA.dxQuote + optA.profit / 4n,
              flags: TF_IMMEDIATE_OR_CANCEL | TF_SELL,
            },
          };
        }
      }
    }
  }

  // Direction B: BUY_L1_SELL_SUPERDEX (buy base on L1 asks w/ quote -> sell base on SuperDex -> receive quote)
  if (referenceBook.asks.length > 0 && referenceBook.bestAskPriceScaled > 0n) {
    let maxBaseIn = referenceBook.askDepthBaseAtomic;
    if (sdxBaseBal !== null && sdxBaseBal < maxBaseIn) maxBaseIn = sdxBaseBal;
    if (maxBaseCap !== null && maxBaseCap < maxBaseIn) maxBaseIn = maxBaseCap;
    if (l1QuoteBal !== null) {
      const capFromL1Quote = baseForQuoteFloor(l1QuoteBal, referenceBook.bestAskPriceScaled);
      if (capFromL1Quote < maxBaseIn) maxBaseIn = capFromL1Quote;
    }
    if (pool && BigInt(pool.baseReserve || '0') > 0n) {
      const poolCap = BigInt(pool.baseReserve);
      if (poolCap < maxBaseIn) maxBaseIn = poolCap;
    }

    if (maxBaseIn >= minBaseBig) {
      const evalB = (dxBase) => {
        const l1 = simulateL1BuyBase(referenceBook.asks, dxBase);
        if (!l1.fullyFilled || l1.quoteCost <= 0n) {
          return { profit: -(10n ** 30n), dxBase };
        }
        if (l1QuoteBal !== null && l1.quoteCost > l1QuoteBal) {
          return { profit: -(10n ** 30n), dxBase };
        }
        const sdx = simSuperDexSwap('sell', dxBase);
        if (!sdx.ok || sdx.amountOut <= 0n || sdx.amountInUsed < dxBase) {
          return { profit: -(10n ** 30n), dxBase };
        }
        const profit = sdx.amountOut - l1.quoteCost;
        return { profit, dxBase, quoteCost: l1.quoteCost, quoteOut: sdx.amountOut, l1 };
      };

      const optB = optimizeDiscrete(minBaseBig, maxBaseIn, evalB);
      if (optB && optB.profit > 0n && (!bestPlan || optB.profit > bestPlan.netProfitQuoteAtomic)) {
        const edgeBps = Number((optB.profit * BPS_DENOM) / optB.quoteCost);
        if (edgeBps >= Number(minEdgeBps)) {
          const minQuoteOut = optB.quoteCost + optB.profit / 4n;
          bestPlan = {
            profitable: true,
            direction: 'BUY_L1_SELL_SUPERDEX',
            pair,
            baseAmountAtomic: optB.dxBase,
            quoteInAtomic: optB.quoteCost,
            expectedQuoteOutAtomic: optB.quoteOut,
            netProfitQuoteAtomic: optB.profit,
            edgeBps,
            superdexSwapAction: {
              action: 'swap',
              trader,
              inputAsset: baseAsset,
              outputAsset: quoteAsset,
              amountIn: optB.dxBase.toString(),
              minOut: minQuoteOut.toString(),
            },
            l1OfferParams: {
              pair,
              side: 'buy',
              baseAmountAtomic: optB.dxBase,
              quoteAmountAtomic: optB.quoteCost + optB.profit / 4n,
              flags: TF_IMMEDIATE_OR_CANCEL,
            },
          };
        }
      }
    }
  }

  return bestPlan || none;
}

/**
 * Autonomous Client-Side Market-Maker & Cross-Venue Arbitrage Keeper.
 */
class SuperDexKeeper {
  constructor({
    pair,
    config,
    trader,
    secretKeyHex = null,
    initialNonce = 1,
    superdexClient, // { queryRead(queryObj) -> obj, submitAction(signedOrUnsignedObj) -> obj }
    l1Venue,        // XrplNativeDexVenue
    l1Wallet = null, // { address, seed }
    halfSpreadBps = 40,
    orderSizeBaseAtomic = '1000000',
    requoteThresholdBps = 15,
    inventorySkewBps = 20,
    minEdgeBps = 25,
    maxTradeBaseAtomic = null,
    minTradeBaseAtomic = '10000',
    enableMaker = true,
    enableArbitrage = true,
    logger = () => {},
  }) {
    this.pair = pair;
    this.config = config;
    this.trader = trader;
    this.secretKeyHex = secretKeyHex;
    this.nextNonce = Number(initialNonce || 1);
    this.superdexClient = superdexClient;
    this.l1Venue = l1Venue;
    this.l1Wallet = l1Wallet;
    this.halfSpreadBps = halfSpreadBps;
    this.orderSizeBaseAtomic = toBigInt(orderSizeBaseAtomic, 'orderSizeBaseAtomic');
    this.requoteThresholdBps = requoteThresholdBps;
    this.inventorySkewBps = inventorySkewBps;
    this.minEdgeBps = minEdgeBps;
    this.maxTradeBaseAtomic = maxTradeBaseAtomic !== null && maxTradeBaseAtomic !== undefined
      ? toBigInt(maxTradeBaseAtomic, 'maxTradeBaseAtomic')
      : null;
    this.minTradeBaseAtomic = toBigInt(minTradeBaseAtomic, 'minTradeBaseAtomic');
    this.enableMaker = Boolean(enableMaker);
    this.enableArbitrage = Boolean(enableArbitrage);
    this.logger = logger;
  }

  _prepareAction(actionObj) {
    const withNonce = { ...actionObj, trader: this.trader, nonce: this.nextNonce++ };
    if (this.secretKeyHex) {
      return signSuperDexAction(withNonce, this.secretKeyHex);
    }
    return withNonce;
  }

  async _querySuperDex(queryObj) {
    if (typeof this.superdexClient.queryRead === 'function') {
      return this.superdexClient.queryRead(queryObj);
    }
    const q = await this.superdexClient.queryReadQuorum(queryObj);
    if (!q.ok) throw new Error(`SuperDex BFT quorum read failed for ${queryObj.type}`);
    return q.value;
  }

  async _submitSuperDex(actionObj) {
    const payload = this._prepareAction(actionObj);
    if (typeof this.superdexClient.submitAction === 'function') {
      return this.superdexClient.submitAction(payload);
    }
    // SuperDexQuorumClient.submitSignedAction signs internally, so pass unsigned action with nonce
    const { signatureHex, publicKeyHex, ...unsigned } = payload;
    return this.superdexClient.submitSignedAction(unsigned, this.secretKeyHex);
  }

  async runCycle({ dryRun = false } = {}) {
    const [poolRes, bookRes, balRes, referenceBook, l1Balances] = await Promise.all([
      this._querySuperDex({ type: 'pool', pair: this.pair }),
      this._querySuperDex({ type: 'orderbook', pair: this.pair }),
      this._querySuperDex({ type: 'balance', trader: this.trader }),
      this.l1Venue.fetchBook({ pair: this.pair }),
      this.l1Wallet?.address
        ? this.l1Venue.fetchBalances({ account: this.l1Wallet.address, pair: this.pair }).catch(() => null)
        : Promise.resolve(null),
    ]);

    const pool = poolRes?.pool || null;
    const currentBook = { bids: bookRes?.bids || [], asks: bookRes?.asks || [] };
    const availableBalances = balRes?.available || {};

    let arbPlan = null;
    let arbExecution = null;

    if (this.enableArbitrage) {
      arbPlan = planArbitrageOpportunity({
        pair: this.pair,
        config: this.config,
        pool,
        orderbook: currentBook,
        referenceBook,
        superdexBalances: availableBalances,
        l1Balances,
        trader: this.trader,
        minEdgeBps: this.minEdgeBps,
        maxTradeBaseAtomic: this.maxTradeBaseAtomic,
        minTradeBaseAtomic: this.minTradeBaseAtomic,
      });

      if (arbPlan.profitable && !dryRun) {
        this.logger(
          `[keeper:${this.pair}] Executing ${arbPlan.direction} base=${arbPlan.baseAmountAtomic} ` +
          `profit=${arbPlan.netProfitQuoteAtomic} edge=${arbPlan.edgeBps}bps`
        );
        const sdxRes = await this._submitSuperDex(arbPlan.superdexSwapAction);
        const sdxOutputs = sdxRes?.outputs || sdxRes?.accepted?.[0]?.response?.outputs || [];
        const swapEv = sdxOutputs.find((o) => o.type === 'swap_executed');
        const sdxOk = Boolean(swapEv?.ok || (sdxRes?.ok && !sdxOutputs.some((o) => o.type === 'action_rejected')));

        let l1Res = null;
        if (sdxOk && this.l1Wallet?.seed && this.l1Wallet?.address) {
          l1Res = await this.l1Venue.executeOffer({
            walletSeed: this.l1Wallet.seed,
            account: this.l1Wallet.address,
            ...arbPlan.l1OfferParams,
          });
        }
        arbExecution = { sdxOk, swapEvent: swapEv || null, sdxRes, l1Res };
      }
    }

    let makerPlan = null;
    let makerExecution = null;

    if (this.enableMaker) {
      // Refresh balances, pool & book if an arb just executed
      const postBal = arbExecution?.sdxOk
        ? (await this._querySuperDex({ type: 'balance', trader: this.trader }))?.available || availableBalances
        : availableBalances;
      const postBook = arbExecution?.sdxOk
        ? await this._querySuperDex({ type: 'orderbook', pair: this.pair })
        : currentBook;
      const postPool = arbExecution?.sdxOk
        ? (await this._querySuperDex({ type: 'pool', pair: this.pair }))?.pool || pool
        : pool;

      makerPlan = planMakerQuotes({
        pair: this.pair,
        referenceBook,
        currentBook: { bids: postBook?.bids || [], asks: postBook?.asks || [] },
        pool: postPool,
        config: this.config,
        balances: postBal,
        trader: this.trader,
        halfSpreadBps: this.halfSpreadBps,
        orderSizeBaseAtomic: this.orderSizeBaseAtomic,
        requoteThresholdBps: this.requoteThresholdBps,
        inventorySkewBps: this.inventorySkewBps,
      });

      if (!dryRun && (makerPlan.cancels.length > 0 || makerPlan.orders.length > 0)) {
        const cancelResults = [];
        for (const c of makerPlan.cancels) {
          cancelResults.push(await this._submitSuperDex(c));
        }
        const orderResults = [];
        for (const o of makerPlan.orders) {
          orderResults.push(await this._submitSuperDex(o));
        }
        makerExecution = { cancelResults, orderResults };
      }
    }

    return {
      pair: this.pair,
      dryRun,
      referenceBook: {
        bestBidPriceScaled: referenceBook.bestBidPriceScaled?.toString() || null,
        bestAskPriceScaled: referenceBook.bestAskPriceScaled?.toString() || null,
        midPriceScaled: referenceBook.midPriceScaled?.toString() || null,
        spreadBps: referenceBook.spreadBps,
        bidDepthBaseAtomic: referenceBook.bidDepthBaseAtomic.toString(),
        askDepthBaseAtomic: referenceBook.askDepthBaseAtomic.toString(),
      },
      arbPlan: arbPlan
        ? {
            profitable: arbPlan.profitable,
            direction: arbPlan.direction,
            baseAmountAtomic: arbPlan.baseAmountAtomic.toString(),
            quoteInAtomic: arbPlan.quoteInAtomic.toString(),
            expectedQuoteOutAtomic: arbPlan.expectedQuoteOutAtomic.toString(),
            netProfitQuoteAtomic: arbPlan.netProfitQuoteAtomic.toString(),
            edgeBps: arbPlan.edgeBps,
          }
        : null,
      arbExecution,
      makerPlan: makerPlan
        ? {
            targetBidPriceScaled: makerPlan.targetBidPriceScaled?.toString() || null,
            targetAskPriceScaled: makerPlan.targetAskPriceScaled?.toString() || null,
            skewBps: makerPlan.skewBps.toString(),
            cancelsCount: makerPlan.cancels.length,
            ordersCount: makerPlan.orders.length,
            orders: makerPlan.orders,
          }
        : null,
      makerExecution,
    };
  }
}

// ---------------------------------------------------------------------------
// Universal 10-Chain / 16-Asset Zero-Prefund Liquidity Aggregator & JIT Solver
// ---------------------------------------------------------------------------

async function defaultHttpJson(url, { method = 'GET', headers = {}, body = null, timeoutMs = 8000 } = {}) {
  const res = await httpRequest(url, {
    method,
    headers: { Accept: 'application/json', ...headers },
    body: body !== null && typeof body !== 'string' && !Buffer.isBuffer(body) ? JSON.stringify(body) : body,
    timeoutMs,
  });
  if (res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(`HTTP ${res.statusCode} ${url}: ${String(res.text || '').slice(0, 160)}`);
  }
  return JSON.parse(res.text || '{}');
}

function scaleDecimalsBigInt(amountAtomic, fromDecimals, toDecimals) {
  const amt = toBigInt(amountAtomic, 'scaleAmount');
  if (fromDecimals === toDecimals) return amt;
  if (toDecimals > fromDecimals) return amt * (10n ** BigInt(toDecimals - fromDecimals));
  return amt / (10n ** BigInt(fromDecimals - toDecimals));
}

const DEFAULT_NEAR_INTENTS_ASSETS = {
  BTC: 'nep141:btc.omft.near',
  LTC: 'nep141:ltc.omft.near',
  SOL: 'nep141:sol.omft.near',
  USDC_SOL: 'nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near',
  NEAR: 'nep141:wrap.near',
  ADA: 'nep141:cardano.omft.near',
  XRP: 'nep141:xrp.omft.near',
  XLM: 'nep141:xlm.omft.near',
  USDC_XLM: 'nep141:xlm-usdc.omft.near',
  ALGO: 'nep141:algo.omft.near',
  USDC_ALGO: 'nep141:algo-usdc.omft.near',
};

/**
 * Decentralized NEAR Intents 1Click Cross-Chain Solver Aggregator Venue
 * Covers BTC, LTC, SOL, USDC_SOL, NEAR, ADA, XRP, XLM, USDC_XLM, ALGO, USDC_ALGO.
 */
class NearIntents1ClickVenue {
  constructor({
    baseUrl = 'https://1click.chaindefuser.com',
    assetMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
    defaultRefundAddr = 'superdex-solver.near',
    defaultRecipientAddr = 'superdex-solver.near',
  } = {}) {
    this.name = 'near_intents_1click';
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.assetMap = { ...DEFAULT_NEAR_INTENTS_ASSETS, ...assetMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
    this.defaultRefundAddr = defaultRefundAddr;
    this.defaultRecipientAddr = defaultRecipientAddr;
  }

  supportsPair(inputAsset, outputAsset) {
    return inputAsset !== outputAsset && Boolean(this.assetMap[inputAsset]) && Boolean(this.assetMap[outputAsset]);
  }

  async quoteAssetPair({
    inputAsset,
    outputAsset,
    amountInAtomic,
    slippageBps = 100,
    dry = true,
    refundTo = null,
    recipient = null,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const wireIn = inputAsset === 'NEAR'
      ? scaleDecimalsBigInt(amtIn, getAssetDecimals(this.config, 'NEAR'), 24)
      : amtIn;

    const payload = {
      dry: Boolean(dry),
      swapType: 'EXACT_INPUT',
      slippageTolerance: Number(slippageBps),
      originAsset: this.assetMap[inputAsset],
      depositType: 'ORIGIN_CHAIN',
      destinationAsset: this.assetMap[outputAsset],
      amount: wireIn.toString(),
      refundTo: refundTo || this.defaultRefundAddr,
      refundType: 'ORIGIN_CHAIN',
      recipient: recipient || this.defaultRecipientAddr,
      recipientType: 'DESTINATION_CHAIN',
      deadline: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
    };

    const resp = await this.httpTransport(`${this.baseUrl}/v0/quote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload,
      timeoutMs: this.timeoutMs,
    });
    const rawOut = resp?.quote?.amountOut ?? resp?.amountOut;
    if (!rawOut || !/^\d+$/.test(String(rawOut))) {
      return { ok: false, venue: this.name, reason: 'no_quote_amount_out' };
    }
    let outAtomic = BigInt(rawOut);
    if (outputAsset === 'NEAR') {
      outAtomic = scaleDecimalsBigInt(outAtomic, 24, getAssetDecimals(this.config, 'NEAR'));
    }
    if (outAtomic <= 0n) return { ok: false, venue: this.name, reason: 'zero_output' };

    return {
      ok: true,
      venue: this.name,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      depositAddress: resp?.quote?.depositAddress || null,
      route: [inputAsset, outputAsset],
      legs: [{
        venue: this.name,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: outAtomic.toString(),
      }],
      rawQuote: resp,
    };
  }
}

const DEFAULT_THOR_ASSETS = {
  BTC: 'BTC.BTC',
  LTC: 'LTC.LTC',
  XRP: 'XRP.XRP',
  SOL: 'SOL.SOL',
};

/**
 * THORChain / Maya Protocol Decentralized Cross-Chain AMM Venue
 * Covers BTC, LTC, XRP, SOL natively via 8-decimal THOR/Maya quote endpoints.
 */
class ThorchainMayaVenue {
  constructor({
    name = 'thorchain_maya',
    baseUrl = 'https://thornode.ninerealms.com',
    quotePath = '/thorchain/quote/swap',
    assetMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = name;
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.quotePath = quotePath;
    this.assetMap = { ...DEFAULT_THOR_ASSETS, ...assetMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  supportsPair(inputAsset, outputAsset) {
    return inputAsset !== outputAsset && Boolean(this.assetMap[inputAsset]) && Boolean(this.assetMap[outputAsset]);
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic, destination = '' }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const inDec = getAssetDecimals(this.config, inputAsset);
    const outDec = getAssetDecimals(this.config, outputAsset);
    const amount1e8 = scaleDecimalsBigInt(amtIn, inDec, 8);
    if (amount1e8 <= 0n) return { ok: false, venue: this.name, reason: 'amount_below_1e8_min' };

    const qs = new URLSearchParams({
      from_asset: this.assetMap[inputAsset],
      to_asset: this.assetMap[outputAsset],
      amount: amount1e8.toString(),
    });
    if (destination) qs.set('destination', destination);

    const resp = await this.httpTransport(`${this.baseUrl}${this.quotePath}?${qs.toString()}`, {
      method: 'GET',
      timeoutMs: this.timeoutMs,
    });
    if (resp?.error || !resp?.expected_amount_out) {
      return { ok: false, venue: this.name, reason: resp?.error || 'no_expected_amount_out' };
    }
    const outAtomic = scaleDecimalsBigInt(BigInt(resp.expected_amount_out), 8, outDec);
    if (outAtomic <= 0n) return { ok: false, venue: this.name, reason: 'zero_output' };

    return {
      ok: true,
      venue: this.name,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      inboundAddress: resp.inbound_address || null,
      memo: resp.memo || null,
      route: [inputAsset, outputAsset],
      legs: [{
        venue: this.name,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: outAtomic.toString(),
      }],
      rawQuote: resp,
    };
  }
}

const DEFAULT_JUPITER_MINTS = {
  SOL: 'So11111111111111111111111111111111111111112',
  USDC_SOL: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  EURC_SOL: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr',
};

/**
 * Solana Jupiter DEX Aggregator Venue (SOL, USDC_SOL, EURC_SOL)
 */
class SolanaJupiterVenue {
  constructor({
    baseUrl = 'https://lite-api.jup.ag/swap/v1',
    mintMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = 'solana_jupiter';
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.mintMap = { ...DEFAULT_JUPITER_MINTS, ...mintMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  supportsPair(inputAsset, outputAsset) {
    return inputAsset !== outputAsset && Boolean(this.mintMap[inputAsset]) && Boolean(this.mintMap[outputAsset]);
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic, slippageBps = 50 }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const qs = new URLSearchParams({
      inputMint: this.mintMap[inputAsset],
      outputMint: this.mintMap[outputAsset],
      amount: amtIn.toString(),
      slippageBps: String(slippageBps),
    });
    const resp = await this.httpTransport(`${this.baseUrl}/quote?${qs.toString()}`, {
      method: 'GET',
      timeoutMs: this.timeoutMs,
    });
    if (!resp?.outAmount || !/^\d+$/.test(String(resp.outAmount))) {
      return { ok: false, venue: this.name, reason: 'no_jupiter_out_amount' };
    }
    const outAtomic = BigInt(resp.outAmount);
    if (outAtomic <= 0n) return { ok: false, venue: this.name, reason: 'zero_output' };

    return {
      ok: true,
      venue: this.name,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      route: [inputAsset, outputAsset],
      legs: [{
        venue: this.name,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: outAtomic.toString(),
      }],
      rawQuote: resp,
    };
  }
}

const DEFAULT_KRAKEN_USD_PAIRS = {
  XMR: 'XMRUSD',
  BTC: 'XBTUSD',
  LTC: 'LTCUSD',
  SOL: 'SOLUSD',
  ADA: 'ADAUSD',
  XRP: 'XRPUSD',
  XLM: 'XLMUSD',
  ALGO: 'ALGOUSD',
  NEAR: 'NEARUSD',
  EURC_SOL: 'EURUSD',
};
const DEFAULT_BITRUE_USD_PAIRS = {
  XAH: 'XAHUSDT',
  EVR: 'EVRUSDT',
};
const USD_PEGGED_ASSETS = new Set(['RLUSD', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO']);
const USD_INTERNAL_DECIMALS = 6;

/**
 * Zero-Auth Public Spot Orderbook Venue (Kraken + Bitrue Public Depth & Optional Local MM Hook)
 *
 * Walks live orderbook levels in pure BigInt to price ANY pair across all 16 SuperDex assets
 * (XAH, EVR, XMR, BTC, LTC, SOL, ALGO, NEAR, ADA, XRP, XLM, RLUSD, USDC_SOL, EURC_SOL,
 * USDC_XLM, USDC_ALGO) with zero API keys.
 * Strictly client-side (never inside src/). Market-makers may attach a local `executeExternalTrade`
 * callback on their own host to automate inventory hedging/sourcing.
 */
class PublicSpotOrderbookVenue {
  constructor({
    name = 'kraken_public_spot',
    baseUrl = 'https://api.kraken.com',
    bitrueBaseUrl = 'https://openapi.bitrue.com',
    usdPairMap = {},
    secondaryUsdPairMap = {},
    config = {},
    takerFeeBps = 26,
    depthCount = 25,
    timeoutMs = 8000,
    httpTransport = null,
    executeExternalTrade = null,
  } = {}) {
    this.name = name;
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.bitrueBaseUrl = String(bitrueBaseUrl).replace(/\/+$/, '');
    this.usdPairMap = { ...DEFAULT_KRAKEN_USD_PAIRS, ...usdPairMap };
    this.secondaryUsdPairMap = { ...DEFAULT_BITRUE_USD_PAIRS, ...secondaryUsdPairMap };
    this.config = config;
    this.takerFeeBps = BigInt(takerFeeBps);
    this.depthCount = Number(depthCount);
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
    this.executeExternalTrade = typeof executeExternalTrade === 'function' ? executeExternalTrade : null;
  }

  _supportsAsset(asset) {
    return (
      USD_PEGGED_ASSETS.has(asset) ||
      Boolean(this.usdPairMap[asset]) ||
      Boolean(this.secondaryUsdPairMap[asset])
    );
  }

  supportsPair(inputAsset, outputAsset) {
    return inputAsset !== outputAsset && this._supportsAsset(inputAsset) && this._supportsAsset(outputAsset);
  }

  async _fetchUsdBook(asset) {
    const dec = getAssetDecimals(this.config, asset);
    const parseSide = (rows) =>
      (Array.isArray(rows) ? rows : [])
        .map((r) => {
          const pxScaled = parseDecimalToAtomic(String(r[0]), 12, { truncate: true });
          const volBaseAtomic = parseDecimalToAtomic(String(r[1]), dec, { truncate: true });
          return { pxScaled, volBaseAtomic };
        })
        .filter((l) => l.pxScaled > 0n && l.volBaseAtomic > 0n);

    if (this.usdPairMap[asset]) {
      const pairCode = this.usdPairMap[asset];
      const resp = await this.httpTransport(
        `${this.baseUrl}/0/public/Depth?pair=${encodeURIComponent(pairCode)}&count=${this.depthCount}`,
        { method: 'GET', timeoutMs: this.timeoutMs }
      );
      if (Array.isArray(resp?.error) && resp.error.length > 0) {
        throw new Error(`Kraken Depth error (${pairCode}): ${resp.error.join(', ')}`);
      }
      const resultKeys = Object.keys(resp?.result || {});
      if (resultKeys.length === 0) throw new Error(`Kraken Depth empty result for ${pairCode}`);
      const book = resp.result[resultKeys[0]];
      return {
        bids: parseSide(book.bids).sort((a, b) => (a.pxScaled > b.pxScaled ? -1 : a.pxScaled < b.pxScaled ? 1 : 0)),
        asks: parseSide(book.asks).sort((a, b) => (a.pxScaled < b.pxScaled ? -1 : a.pxScaled > b.pxScaled ? 1 : 0)),
        decimals: dec,
      };
    }

    const sym = this.secondaryUsdPairMap[asset];
    if (!sym) throw new Error(`Unsupported spot USD pair for ${asset}`);
    const resp = await this.httpTransport(
      `${this.bitrueBaseUrl}/api/v1/depth?symbol=${encodeURIComponent(sym)}&limit=${this.depthCount}`,
      { method: 'GET', timeoutMs: this.timeoutMs }
    );
    if (!Array.isArray(resp?.bids) || !Array.isArray(resp?.asks)) {
      throw new Error(`Bitrue Depth empty result for ${sym}`);
    }
    return {
      bids: parseSide(resp.bids).sort((a, b) => (a.pxScaled > b.pxScaled ? -1 : a.pxScaled < b.pxScaled ? 1 : 0)),
      asks: parseSide(resp.asks).sort((a, b) => (a.pxScaled < b.pxScaled ? -1 : a.pxScaled > b.pxScaled ? 1 : 0)),
      decimals: dec,
    };
  }

  _sellAssetToUsdAtomic(asset, amountInAtomic, book) {
    const scaleBase = 10n ** BigInt(book.decimals);
    const scaleUsd = 10n ** BigInt(USD_INTERNAL_DECIMALS);
    let rem = amountInAtomic;
    let usdOut = 0n;
    for (const lvl of book.bids) {
      if (rem <= 0n) break;
      const take = rem < lvl.volBaseAtomic ? rem : lvl.volBaseAtomic;
      usdOut += (take * lvl.pxScaled * scaleUsd) / (scaleBase * PRICE_SCALE);
      rem -= take;
    }
    if (rem > 0n || usdOut <= 0n) return 0n;
    return (usdOut * (BPS_DENOM - this.takerFeeBps)) / BPS_DENOM;
  }

  _buyAssetFromUsdAtomic(asset, usdInAtomic, book) {
    const scaleBase = 10n ** BigInt(book.decimals);
    const scaleUsd = 10n ** BigInt(USD_INTERNAL_DECIMALS);
    const netUsd = (usdInAtomic * (BPS_DENOM - this.takerFeeBps)) / BPS_DENOM;
    let remUsd = netUsd;
    let baseOut = 0n;
    for (const lvl of book.asks) {
      if (remUsd <= 0n) break;
      const lvlCostUsd = (lvl.volBaseAtomic * lvl.pxScaled * scaleUsd) / (scaleBase * PRICE_SCALE);
      if (lvlCostUsd <= 0n) continue;
      if (remUsd >= lvlCostUsd) {
        baseOut += lvl.volBaseAtomic;
        remUsd -= lvlCostUsd;
      } else {
        baseOut += (remUsd * scaleBase * PRICE_SCALE) / (lvl.pxScaled * scaleUsd);
        remUsd = 0n;
      }
    }
    if (remUsd > 0n || baseOut <= 0n) return 0n;
    return baseOut;
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    let usdIntermediate;
    if (USD_PEGGED_ASSETS.has(inputAsset)) {
      usdIntermediate = scaleDecimalsBigInt(amtIn, getAssetDecimals(this.config, inputAsset), USD_INTERNAL_DECIMALS);
    } else {
      const inBook = await this._fetchUsdBook(inputAsset);
      usdIntermediate = this._sellAssetToUsdAtomic(inputAsset, amtIn, inBook);
    }
    if (usdIntermediate <= 0n) {
      return { ok: false, venue: this.name, reason: 'insufficient_input_depth' };
    }

    let outAtomic;
    if (USD_PEGGED_ASSETS.has(outputAsset)) {
      outAtomic = scaleDecimalsBigInt(usdIntermediate, USD_INTERNAL_DECIMALS, getAssetDecimals(this.config, outputAsset));
    } else {
      const outBook = await this._fetchUsdBook(outputAsset);
      outAtomic = this._buyAssetFromUsdAtomic(outputAsset, usdIntermediate, outBook);
    }
    if (outAtomic <= 0n) {
      return { ok: false, venue: this.name, reason: 'insufficient_output_depth' };
    }

    return {
      ok: true,
      venue: this.name,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      route: [inputAsset, outputAsset],
      legs: [{
        venue: this.name,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: outAtomic.toString(),
      }],
    };
  }
}

/**
 * Pure-JS Single-Key Direct L1 Delivery Transaction Builder & Broadcaster
 * Covers ALL 10 native L1 chains & ALL 16 supported assets with zero extra dependencies.
 */
class DirectL1DeliveryExecutor {
  constructor({ config = {}, wallets = {}, broadcasters = {} } = {}) {
    this.config = config;
    this.wallets = wallets;
    this.broadcasters = broadcasters;
  }

  buildSignedDeliveryTx({
    intentId,
    outputAsset,
    destChain = null,
    destAddr,
    amountAtomic,
    wallet = null,
    txParams = {},
  }) {
    const assetCfg = this.config?.assets?.[outputAsset] || {};
    const chain = String(destChain || assetCfg.chain || outputAsset).toUpperCase();
    const amt = toBigInt(amountAtomic, 'deliveryAmountAtomic');
    const w = wallet || this.wallets[chain];
    if (!w) throw new Error(`Missing solver L1 wallet for chain ${chain}`);
    const fillMemo = buildRfqFillMemo(intentId);

    if (chain === 'BTC' || chain === 'LTC') {
      const hrpNetwork = txParams.network || (chain === 'LTC' ? 'ltc' : 'mainnet');
      const rawPriv = w.privKey32 || w.secretKeyHex;
      if (!rawPriv) throw new Error(`Missing privKey32/secretKeyHex for ${chain} direct delivery`);
      const tapWallet = w.scriptPubKeyHex ? w : deriveSingleKeyTaprootWallet(rawPriv, { network: hrpNetwork });
      const walletSpkBuf = Buffer.from(tapWallet.scriptPubKeyHex, 'hex');
      const utxos = Array.isArray(txParams.utxos) ? txParams.utxos : [];
      if (utxos.length === 0) throw new Error(`Missing solver UTXOs for ${chain} direct delivery`);
      const feeSats = toBigInt(txParams.feeSats ?? (chain === 'LTC' ? 1000n : 600n), 'feeSats');
      const dustLimit = BigInt(chain === 'LTC' ? 5460 : 546);
      const totalIn = utxos.reduce((s, u) => s + BigInt(u.valueSats), 0n);
      if (totalIn < amt + feeSats) throw new Error(`Insufficient ${chain} solver UTXO balance`);

      const outputs = [
        { valueSats: amt, scriptPubKey: scriptPubKeyFromAddress(destAddr) },
        { valueSats: 0n, scriptPubKey: buildOpReturnScript(fillMemo) },
      ];
      const change = totalIn - amt - feeSats;
      if (change >= dustLimit) {
        outputs.push({ valueSats: change, scriptPubKey: walletSpkBuf });
      }
      const normInputs = utxos.map((u) => ({
        txid: u.txid,
        vout: Number(u.vout),
        sequence: 0xfffffffd,
        valueSats: BigInt(u.valueSats),
        scriptPubKey: u.scriptPubKey
          ? (Buffer.isBuffer(u.scriptPubKey) ? u.scriptPubKey : Buffer.from(u.scriptPubKey, 'hex'))
          : walletSpkBuf,
      }));
      const signedInputs = normInputs.map((inp, idx) => {
        const sighash = computeTapSighash({
          version: 2,
          locktime: 0,
          inputs: normInputs,
          outputs,
          inputIndex: idx,
        });
        const sig64 = signSingleKeyTaprootSighash(rawPriv, sighash);
        return { ...inp, witness: [sig64] };
      });
      const built = serializeSegWitTx({ version: 2, locktime: 0, inputs: signedInputs, outputs });
      return {
        chain,
        txid: normalizeChainTxid(chain, built.txid),
        vout: 0,
        rawHex: built.rawHex,
        fillMemo,
      };
    }

    if (chain === 'XMR') {
      const inputs = Array.isArray(txParams.inputs) ? txParams.inputs : [];
      if (inputs.length === 0) throw new Error('Missing solver RingCT inputs for XMR direct delivery');
      const feePiconero = toBigInt(txParams.feePiconero ?? 60_000_000n, 'feePiconero');
      const totalIn = inputs.reduce((s, inp) => s + BigInt(inp.amountPiconero), 0n);
      if (totalIn < amt + feePiconero) throw new Error('Insufficient XMR solver input balance');
      const outputs = [{ address: destAddr, amountPiconero: amt, isChange: false }];
      const change = totalIn - amt - feePiconero;
      if (change > 0n) {
        outputs.push({ address: w.address, amountPiconero: change, isChange: true });
      }
      const txKeyNonce32 = txParams.txKeyNonce32
        ? (Buffer.isBuffer(txParams.txKeyNonce32) ? txParams.txKeyNonce32 : Buffer.from(txParams.txKeyNonce32, 'hex'))
        : crypto.randomBytes(32);
      const signed = signSingleKeyMoneroRingCtTx({
        inputs,
        outputs,
        feePiconero,
        spendPrivKey: w.spendPrivHex || w.spendPrivKey,
        viewPrivKey: w.viewPrivHex || w.viewPrivKey,
        network: txParams.network || w.network || 'mainnet',
        contextTag: `rfq-fill:${intentId}`,
        intentId,
        txKeyNonce32,
      });
      return {
        chain: 'XMR',
        txid: normalizeChainTxid('XMR', signed.txid),
        vout: 0,
        rawHex: signed.rawHex,
        txKeyNonceHex: signed.txKeyNonceHex,
        txKeyPrivHex: signed.txKeyPrivHex,
      };
    }

    if (chain === 'ADA') {
      const priv32 = Buffer.isBuffer(w.privKey32) ? w.privKey32 : Buffer.from(w.privKey32 || w.secretKeyHex, 'hex');
      const pub32 = Buffer.from(ed25519.getPublicKey(priv32));
      const solverAddr = w.address || cardanoEnterpriseAddressFromEd25519Pub(pub32, txParams.network || 'mainnet').address;
      const utxos = Array.isArray(txParams.utxos) ? txParams.utxos : [];
      if (utxos.length === 0) throw new Error('Missing solver UTXOs for ADA direct delivery');
      const feeLovelace = toBigInt(txParams.feeLovelace ?? 180_000n, 'feeLovelace');
      const totalIn = utxos.reduce((s, u) => s + BigInt(u.valueLovelace), 0n);
      if (totalIn < amt + feeLovelace) throw new Error('Insufficient ADA solver UTXO balance');

      const outputs = [
        { addressBytes: rawAddressBytesFromCardanoBech32(destAddr), valueLovelace: amt },
      ];
      const change = totalIn - amt - feeLovelace;
      if (change >= 1_000_000n) {
        outputs.push({ addressBytes: rawAddressBytesFromCardanoBech32(solverAddr), valueLovelace: change });
      }
      const aux = buildCardanoCip20AuxDataCbor(fillMemo);
      const bodyBuilt = buildCardanoTxBodyCbor({
        inputs: utxos.map((u) => ({ txid: u.txid, vout: Number(u.vout) })),
        outputs,
        feeLovelace,
        ttl: txParams.ttlSlot ?? null,
        auxiliaryDataHashHex: aux.auxHashHex,
      });
      const sig64 = Buffer.from(ed25519.sign(bodyBuilt.txBodyHash, priv32));
      const assembled = assembleSignedCardanoTx({
        txBodyCbor: bodyBuilt.txBodyCbor,
        witnesses: [{ pubKey: pub32, signature: sig64 }],
        auxCbor: aux.auxCbor,
      });
      return {
        chain: 'ADA',
        txid: normalizeChainTxid('ADA', assembled.txid),
        vout: 0,
        rawHex: assembled.rawHex,
        fillMemo,
      };
    }

    if (chain === 'XRP' || chain === 'XAH') {
      const decimals = Number(assetCfg.decimals ?? 6);
      const amountField = assetCfg.issuer
        ? {
            currency: assetCfg.onChainCode || outputAsset,
            issuer: assetCfg.issuer,
            value: formatAtomicToDecimal(amt, decimals),
          }
        : amt.toString();
      const txFields = buildXrplPayment({
        account: w.address || w.account,
        destination: destAddr,
        amount: amountField,
        feeDrops: txParams.feeDrops ?? (chain === 'XAH' ? '2000' : '500'),
        sequence: Number(txParams.sequence ?? 1),
        lastLedgerSequence: txParams.lastLedgerSequence ?? null,
        networkId: txParams.networkId ?? (chain === 'XAH' ? 21337 : null),
        memoText: fillMemo,
      });
      const signed = signXrplSingleSigAny(txFields, w.seed || w.secretKeyHex);
      return {
        chain,
        txid: normalizeChainTxid(chain, signed.txHash),
        vout: 0,
        rawHex: signed.txBlobHex,
        fillMemo,
      };
    }

    if (chain === 'XLM') {
      const priv32 = Buffer.isBuffer(w.privKey32) ? w.privKey32 : Buffer.from(w.privKey32 || w.secretKeyHex, 'hex');
      const pub32 = Buffer.from(ed25519.getPublicKey(priv32));
      const sourceAccount = w.address || encodeStellarPublicKey(pub32);
      const asset = assetCfg.issuer
        ? { code: assetCfg.onChainCode || 'USDC', issuer: assetCfg.issuer }
        : 'XLM';
      const txBody = buildStellarPaymentTx({
        source: sourceAccount,
        destination: destAddr,
        asset,
        amountStroops: amt,
        sequence: BigInt(txParams.sequence ?? 1n),
        feeStroops: Number(txParams.feeStroops ?? 100),
        memoText: fillMemo,
      });
      const networkPassphrase = txParams.networkPassphrase || 'Public Global Stellar Network ; September 2015';
      const txHash = computeStellarTxHash(txBody, networkPassphrase);
      const decoratedSignature = signStellarTx(txBody, priv32, networkPassphrase);
      const envelope = attachStellarSignatures(txBody, [decoratedSignature]);
      return {
        chain: 'XLM',
        txid: normalizeChainTxid('XLM', txHash.toString('hex')),
        vout: 0,
        rawBase64: envelope.toString('base64'),
        envelopeBuf: envelope,
        fillMemo,
      };
    }

    if (chain === 'SOL') {
      const priv32 = Buffer.isBuffer(w.privKey32) ? w.privKey32 : Buffer.from(w.privKey32 || w.secretKeyHex, 'hex');
      const pub32 = Buffer.from(ed25519.getPublicKey(priv32));
      const recentBlockhash = txParams.recentBlockhash || '11111111111111111111111111111111';
      const msg = assetCfg.mint
        ? buildSolanaSplTransferMessage({
            fromPub32: pub32,
            toOwnerAddress: destAddr,
            mintAddress: assetCfg.mint,
            amountAtomic: amt,
            decimals: Number(assetCfg.decimals ?? 6),
            recentBlockhash,
            tokenProgramId: assetCfg.tokenProgram || SPL_TOKEN_PROGRAM_ID,
            createAtaIdempotent: txParams.createDestAtaIdempotent !== false,
            memoText: fillMemo,
          })
        : buildSolanaSolTransferMessage({
            fromPub32: pub32,
            toAddress: destAddr,
            lamports: amt,
            recentBlockhash,
            memoText: fillMemo,
          });
      const sig64 = Buffer.from(ed25519.sign(msg.messageBytes, priv32));
      const assembled = assembleSignedSolanaTx({
        messageBytes: msg.messageBytes,
        signature64: sig64,
        expectedSignerPub32: pub32,
      });
      return {
        chain: 'SOL',
        txid: normalizeChainTxid('SOL', assembled.txid),
        vout: assetCfg.mint ? 1 : 0,
        rawBase64: assembled.wireBase64,
        fillMemo,
      };
    }

    if (chain === 'ALGO') {
      const priv32 = Buffer.isBuffer(w.privKey32) ? w.privKey32 : Buffer.from(w.privKey32 || w.secretKeyHex, 'hex');
      const pub32 = Buffer.from(ed25519.getPublicKey(priv32));
      const sender = w.address || encodeAlgorandAddress(pub32);
      const params = {
        fromAddress: sender,
        toAddress: destAddr,
        feeMicroAlgos: Number(txParams.feeMicroAlgos ?? 1000),
        firstValid: Number(txParams.firstValid ?? 1),
        lastValid: Number(txParams.lastValid ?? 1001),
        genesisId: txParams.genesisId || 'mainnet-v1.0',
        genesisHashBase64: txParams.genesisHashBase64 || Buffer.alloc(32, 1).toString('base64'),
        noteText: fillMemo,
      };
      const built = assetCfg.asaId !== undefined && assetCfg.asaId !== null
        ? buildAlgorandAssetTransferTx({ ...params, assetId: Number(assetCfg.asaId), amountAtomic: amt })
        : buildAlgorandPayTx({ ...params, amountMicroAlgos: amt });
      const sig64 = Buffer.from(ed25519.sign(built.signingBytes, priv32));
      const assembled = assembleSignedAlgorandFrostTx({
        txnMsgpack: built.txnMsgpack,
        signature64: sig64,
        signerPub32: pub32,
      });
      return {
        chain: 'ALGO',
        txid: normalizeChainTxid('ALGO', assembled.txid),
        vout: 0,
        rawBase64: assembled.signedBase64,
        signedBytes: assembled.signedBytes,
        fillMemo,
      };
    }

    if (chain === 'NEAR') {
      const priv32 = Buffer.isBuffer(w.privKey32) ? w.privKey32 : Buffer.from(w.privKey32 || w.secretKeyHex, 'hex');
      const pub32 = Buffer.from(ed25519.getPublicKey(priv32));
      const signerId = w.address || nearImplicitAccountFromEd25519Pub(pub32);
      const blockHash = txParams.blockHash || '11111111111111111111111111111111';
      const nonce = BigInt(txParams.nonce ?? 1n);
      let built;
      if (assetCfg.tokenContract) {
        built = buildNearFtTransferTx({
          signerPub32: pub32,
          signerId,
          tokenContractId: assetCfg.tokenContract,
          receiverId: destAddr,
          amountAtomic: amt,
          nonce,
          blockHash,
          memo: fillMemo,
        });
      } else {
        const dec = Number(assetCfg.decimals ?? 8);
        const yoctoScale = dec < 24 ? 10n ** BigInt(24 - dec) : 1n;
        built = buildNearTransferTx({
          signerPub32: pub32,
          signerId,
          receiverId: destAddr,
          amountYocto: amt * yoctoScale,
          nonce,
          blockHash,
        });
      }
      const sig64 = Buffer.from(ed25519.sign(built.txHash, priv32));
      const assembled = assembleSignedNearTx({
        borshTx: built.borshTx,
        signature64: sig64,
        signerPub32: pub32,
      });
      return {
        chain: 'NEAR',
        txid: normalizeChainTxid('NEAR', assembled.txid),
        vout: 0,
        senderAccountId: signerId,
        rawBase64: assembled.signedBase64,
        fillMemo: assetCfg.tokenContract ? fillMemo : null,
      };
    }

    throw new Error(`Unsupported direct L1 delivery chain: ${chain}`);
  }

  async deliver(params) {
    const built = this.buildSignedDeliveryTx(params);
    const broadcaster = this.broadcasters[built.chain];
    if (typeof broadcaster === 'function') {
      const broadcastRes = await broadcaster(built, params);
      return { ...built, broadcastRes };
    }
    if (broadcaster && typeof broadcaster.broadcastTx === 'function') {
      const payload = built.rawHex || built.signedBytes || built.rawBase64;
      const broadcastRes = await broadcaster.broadcastTx(payload, built.txid);
      return { ...built, broadcastRes };
    }
    if (broadcaster && typeof broadcaster.submitMultiSigned === 'function') {
      const broadcastRes = await broadcaster.submitMultiSigned(built.rawHex, built.txid);
      return { ...built, broadcastRes };
    }
    if (broadcaster && typeof broadcaster.submitEnvelope === 'function') {
      const broadcastRes = await broadcaster.submitEnvelope(built.envelopeBuf, built.txid);
      return { ...built, broadcastRes };
    }
    return { ...built, broadcastRes: { ok: true, dryBuildOnly: true } };
  }
}

/**
 * Multi-Venue Cross-Chain Liquidity Aggregator Router
 *
 * Queries SuperDex Tier-1 internal pools/CLOB + all registered external venues
 * (XRPL/Xahau L1 DEX, NEAR Intents 1Click, THORChain/Maya, Solana Jupiter, Kraken Spot)
 * plus 2-leg pivot compositions (e.g. EVR -> XAH [Xahau DEX] -> XMR [Spot/Atomic]),
 * returning the highest net output across all 10 chains & 16 assets.
 */
class LiquidityAggregatorRouter {
  constructor({
    config = {},
    venues = [],
    pivotAssets = ['XAH', 'RLUSD', 'XRP', 'BTC', 'USDC_SOL'],
    protocolFeeBps = 20,
    solverSpreadBps = 30,
  } = {}) {
    this.config = config;
    this.venues = venues;
    this.pivotAssets = pivotAssets;
    this.protocolFeeBps = BigInt(protocolFeeBps);
    this.solverSpreadBps = BigInt(solverSpreadBps);
  }

  async _quoteDirectExternal(inputAsset, outputAsset, amountInAtomic) {
    const supporting = this.venues.filter((v) => typeof v?.supportsPair === 'function' && v.supportsPair(inputAsset, outputAsset));
    const settled = await Promise.allSettled(
      supporting.map((v) => v.quoteAssetPair({ inputAsset, outputAsset, amountInAtomic }))
    );
    const results = [];
    for (const r of settled) {
      if (r.status === 'fulfilled' && r.value?.ok && BigInt(r.value.amountOutAtomic || 0n) > 0n) {
        results.push(r.value);
      }
    }
    return results;
  }

  async quoteBestRoute({ inputAsset, outputAsset, amountInAtomic, superdexState = null, allowTwoLeg = true }) {
    const inAsset = String(inputAsset || '').trim().toUpperCase();
    const outAsset = String(outputAsset || '').trim().toUpperCase();
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n || inAsset === outAsset) {
      return { ok: false, reason: 'invalid_quote_request', best: null, candidates: [] };
    }

    const candidates = [];

    if (superdexState) {
      try {
        const snap = JSON.parse(JSON.stringify(superdexState));
        const res = executeMultiHopSwap(snap, this.config, {
          trader: '__aggregator_quote__',
          inputAsset: inAsset,
          outputAsset: outAsset,
          amountIn: amtIn,
          minOut: 1n,
          useBalance: false,
          maxHops: Number(this.config?.maxSwapHops ?? 4),
        });
        if (res.ok && res.amountInRemaining === 0n && res.amountOut > 0n) {
          candidates.push({
            ok: true,
            venue: 'superdex_internal',
            tier: 1,
            inputAsset: inAsset,
            outputAsset: outAsset,
            amountInAtomic: amtIn,
            amountOutAtomic: res.amountOut,
            netSolverOutAtomic: res.amountOut,
            route: res.route,
            legs: [{
              venue: 'superdex_internal',
              inputAsset: inAsset,
              outputAsset: outAsset,
              amountInAtomic: amtIn.toString(),
              amountOutAtomic: res.amountOut.toString(),
            }],
          });
        }
      } catch {
        // ignore internal quote errors
      }
    }

    const netInAfterProtocolFee = (amtIn * (BPS_DENOM - this.protocolFeeBps)) / BPS_DENOM;

    const directQuotes = await this._quoteDirectExternal(inAsset, outAsset, netInAfterProtocolFee);
    for (const q of directQuotes) {
      const netOut = (BigInt(q.amountOutAtomic) * (BPS_DENOM - this.solverSpreadBps)) / BPS_DENOM;
      if (netOut > 0n) {
        candidates.push({
          ...q,
          tier: 2,
          grossAmountInAtomic: amtIn,
          netSolverOutAtomic: netOut,
        });
      }
    }

    if (allowTwoLeg) {
      const pivotJobs = [];
      for (const pivot of this.pivotAssets) {
        if (pivot === inAsset || pivot === outAsset) continue;
        pivotJobs.push((async () => {
          const leg1List = await this._quoteDirectExternal(inAsset, pivot, netInAfterProtocolFee);
          if (leg1List.length === 0) return null;
          leg1List.sort((a, b) => (BigInt(b.amountOutAtomic) > BigInt(a.amountOutAtomic) ? 1 : -1));
          const bestLeg1 = leg1List[0];

          const leg2List = await this._quoteDirectExternal(pivot, outAsset, BigInt(bestLeg1.amountOutAtomic));
          if (leg2List.length === 0) return null;
          leg2List.sort((a, b) => (BigInt(b.amountOutAtomic) > BigInt(a.amountOutAtomic) ? 1 : -1));
          const bestLeg2 = leg2List[0];

          const netOut = (BigInt(bestLeg2.amountOutAtomic) * (BPS_DENOM - this.solverSpreadBps)) / BPS_DENOM;
          if (netOut <= 0n) return null;

          return {
            ok: true,
            venue: `${bestLeg1.venue}+${bestLeg2.venue}`,
            tier: 2,
            inputAsset: inAsset,
            outputAsset: outAsset,
            amountInAtomic: amtIn,
            amountOutAtomic: BigInt(bestLeg2.amountOutAtomic),
            netSolverOutAtomic: netOut,
            route: [inAsset, pivot, outAsset],
            legs: [
              ...(bestLeg1.legs || []),
              ...(bestLeg2.legs || []),
            ],
          };
        })());
      }
      const composed = await Promise.allSettled(pivotJobs);
      for (const c of composed) {
        if (c.status === 'fulfilled' && c.value) candidates.push(c.value);
      }
    }

    candidates.sort((a, b) => {
      const oa = BigInt(a.netSolverOutAtomic || a.amountOutAtomic || 0n);
      const ob = BigInt(b.netSolverOutAtomic || b.amountOutAtomic || 0n);
      if (oa !== ob) return ob > oa ? 1 : -1;
      return String(a.venue) < String(b.venue) ? -1 : 1;
    });

    return {
      ok: candidates.length > 0,
      best: candidates[0] || null,
      candidates,
    };
  }
}

/**
 * Autonomous Permissionless 10-Chain / 16-Asset Zero-Prefund JIT Solver
 */
class SuperDexJitSolver {
  constructor({
    config = {},
    trader,
    secretKeyHex = null,
    superdexClient,
    router,
    deliveryExecutor = null,
    sourceLiquidity = null,
    solverPayoutMode = 'balance',
    solverPayoutAddresses = {},
    solverSourceAddresses = {},
    minEdgeBps = 20,
    deliverBestNetOut = false,
    nonceStart = 1,
    logger = () => {},
  }) {
    if (!trader) throw new Error('SuperDexJitSolver requires trader');
    if (!superdexClient) throw new Error('SuperDexJitSolver requires superdexClient');
    if (!router) throw new Error('SuperDexJitSolver requires router');
    this.config = config;
    this.trader = trader;
    this.secretKeyHex = secretKeyHex;
    this.superdexClient = superdexClient;
    this.router = router;
    this.deliveryExecutor = deliveryExecutor;
    this.sourceLiquidity = typeof sourceLiquidity === 'function' ? sourceLiquidity : null;
    this.solverPayoutMode = solverPayoutMode;
    this.solverPayoutAddresses = solverPayoutAddresses;
    this.solverSourceAddresses = solverSourceAddresses;
    this.minEdgeBps = BigInt(minEdgeBps);
    this.deliverBestNetOut = Boolean(deliverBestNetOut);
    this.nonce = Number(nonceStart);
    this.logger = logger;
  }

  _nextNonce() {
    return this.nonce++;
  }

  async _query(q) {
    if (typeof this.superdexClient.queryReadQuorum === 'function') {
      const res = await this.superdexClient.queryReadQuorum(q);
      if (!res?.ok) throw new Error(`Quorum read failed for ${q.type}`);
      return res.value;
    }
    return this.superdexClient.query(q);
  }

  async _submit(actionPayload) {
    const withMeta = {
      ...actionPayload,
      trader: this.trader,
      nonce: this._nextNonce(),
    };
    if (typeof this.superdexClient.submitSignedAction === 'function') {
      if (!this.secretKeyHex) throw new Error('secretKeyHex required for submitSignedAction');
      return this.superdexClient.submitSignedAction(withMeta, this.secretKeyHex);
    }
    const signed = this.secretKeyHex ? signSuperDexAction(withMeta, this.secretKeyHex) : withMeta;
    return this.superdexClient.submit(signed);
  }

  async runCycle({ dryRun = false, txParamsByChain = {} } = {}) {
    const res = await this._query({ type: 'rfq_intents', status: 'open' });
    const openIntents = Array.isArray(res?.intents) ? res.intents : [];
    const actions = [];

    for (const intent of openIntents) {
      const quoteRes = await this.router.quoteBestRoute({
        inputAsset: intent.inputAsset,
        outputAsset: intent.outputAsset,
        amountInAtomic: BigInt(intent.amountIn),
      });
      if (!quoteRes.ok || !quoteRes.best) {
        actions.push({ intentId: intent.id, status: 'skipped', reason: 'no_external_liquidity_quote' });
        continue;
      }

      const best = quoteRes.best;
      const minOut = BigInt(intent.minAmountOut);
      const netOut = BigInt(best.netSolverOutAtomic);
      if (netOut < minOut) {
        actions.push({
          intentId: intent.id,
          status: 'skipped',
          reason: 'quote_below_user_min_out',
          venue: best.venue,
          netSolverOutAtomic: netOut.toString(),
          minAmountOut: minOut.toString(),
        });
        continue;
      }

      const surplus = netOut - minOut;
      const edgeBps = minOut > 0n ? (surplus * BPS_DENOM) / minOut : 0n;
      if (edgeBps < this.minEdgeBps) {
        actions.push({
          intentId: intent.id,
          status: 'skipped',
          reason: 'edge_below_min_threshold',
          venue: best.venue,
          edgeBps: edgeBps.toString(),
        });
        continue;
      }

      const promisedAmountOut = this.deliverBestNetOut ? netOut : minOut;
      if (dryRun) {
        actions.push({
          intentId: intent.id,
          status: 'planned',
          venue: best.venue,
          route: best.route,
          promisedAmountOut: promisedAmountOut.toString(),
          expectedSourcedOut: best.amountOutAtomic.toString(),
          edgeBps: edgeBps.toString(),
        });
        continue;
      }

      const solverPayoutAddr = this.solverPayoutMode === 'l1'
        ? (this.solverPayoutAddresses[intent.inputChain] || null)
        : null;
      const solverSourceAddr = this.solverSourceAddresses[intent.destChain] || null;
      const lockRes = await this._submit({
        action: 'lock_rfq_intent',
        intentId: intent.id,
        promisedAmountOut: promisedAmountOut.toString(),
        solverPayoutMode: solverPayoutAddr ? 'l1' : 'balance',
        ...(solverPayoutAddr ? { solverPayoutAddr } : {}),
        ...(solverSourceAddr ? { solverSourceAddr } : {}),
      });

      let sourceRes = null;
      if (this.sourceLiquidity) {
        sourceRes = await this.sourceLiquidity({ intent, quote: best, promisedAmountOut });
      }

      if (!this.deliveryExecutor) {
        throw new Error('SuperDexJitSolver requires deliveryExecutor in live mode');
      }
      const deliveryParams = typeof txParamsByChain === 'function'
        ? await txParamsByChain(intent, best)
        : (txParamsByChain[intent.destChain] || {});
      const delivery = await this.deliveryExecutor.deliver({
        intentId: intent.id,
        outputAsset: intent.outputAsset,
        destChain: intent.destChain,
        destAddr: intent.destAddr,
        amountAtomic: promisedAmountOut,
        txParams: deliveryParams,
      });

      const claimPayload = {
        action: 'submit_rfq_delivery',
        intentId: intent.id,
        txid: delivery.txid,
        vout: delivery.vout ?? 0,
      };
      if (delivery.txKeyNonceHex) claimPayload.txKeyNonceHex = delivery.txKeyNonceHex;
      else if (delivery.txKeyPrivHex) claimPayload.txKeyPrivHex = delivery.txKeyPrivHex;
      if (delivery.senderAccountId) claimPayload.senderAccountId = delivery.senderAccountId;

      const submitRes = await this._submit(claimPayload);
      this.logger(
        `[jit-solver] Settling ${intent.id} (${intent.inputAsset}->${intent.outputAsset}) via ${best.venue} tx=${delivery.txid}`
      );
      actions.push({
        intentId: intent.id,
        status: 'delivery_submitted',
        venue: best.venue,
        route: best.route,
        promisedAmountOut: promisedAmountOut.toString(),
        deliveryTxid: delivery.txid,
        deliveryVout: delivery.vout ?? 0,
        lockRes,
        sourceRes,
        submitRes,
      });
    }

    return {
      openIntentsCount: openIntents.length,
      dryRun,
      actions,
    };
  }
}

module.exports = {
  encodeBookCurrencyCode,
  formatBookCurrencySpec,
  formatXrplOfferAmount,
  parseOfferAmountAtomic,
  parseL1OrderbookOffers,
  simulateL1SellBase,
  simulateL1BuyBase,
  XrplNativeDexVenue,
  NearIntents1ClickVenue,
  ThorchainMayaVenue,
  SolanaJupiterVenue,
  PublicSpotOrderbookVenue,
  DirectL1DeliveryExecutor,
  LiquidityAggregatorRouter,
  SuperDexJitSolver,
  planMakerQuotes,
  planArbitrageOpportunity,
  SuperDexKeeper,
};
