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
const { executeHybridSwap } = require('../src/core/matcher');
const { getAmmMarginalPriceScaled } = require('../src/core/amm');
const {
  TF_IMMEDIATE_OR_CANCEL,
  TF_SELL,
  buildXrplOfferCreate,
  buildXrplOfferCancel,
  signXrplSingleSigAny,
} = require('../src/chains/tx-codecs');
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

module.exports = {
  encodeBookCurrencyCode,
  formatBookCurrencySpec,
  formatXrplOfferAmount,
  parseOfferAmountAtomic,
  parseL1OrderbookOffers,
  simulateL1SellBase,
  simulateL1BuyBase,
  XrplNativeDexVenue,
  planMakerQuotes,
  planArbitrageOpportunity,
  SuperDexKeeper,
};
