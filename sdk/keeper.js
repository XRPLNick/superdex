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
const fs = require('fs');
const path = require('path');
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
  DEFAULT_ASSETS,
} = require('../src/core/amounts');
const { executeHybridSwap, executeMultiHopSwap } = require('../src/core/matcher');
const { getAmmMarginalPriceScaled } = require('../src/core/amm');
const { buildRfqFillMemo, normalizeChainTxid, isValidChainAddress } = require('../src/core/vaults');
const {
  TF_IMMEDIATE_OR_CANCEL,
  TF_SELL,
  buildXrplOfferCreate,
  buildXrplOfferCancel,
  buildXrplPayment,
  buildXahauRemit,
  signXrplSingleSigAny,
  buildStellarPaymentTx,
  buildStellarPathPaymentStrictSendTx,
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
  deriveCardanoWalletFromPrivKey,
  signUnsignedCardanoTxCbor,
} = require('../src/chains/cardano');
const {
  SPL_TOKEN_PROGRAM_ID,
  solanaAddressFromEd25519Pub,
  buildSolanaSolTransferMessage,
  buildSolanaSplTransferMessage,
  assembleSignedSolanaTx,
  signSolanaWireTransaction,
} = require('../src/chains/solana');
const {
  encodeAlgorandAddress,
  buildAlgorandPayTx,
  buildAlgorandAssetTransferTx,
  assembleSignedAlgorandFrostTx,
  deriveAlgorandWalletFromPrivKey,
  signAlgorandAtomicTxGroup,
} = require('../src/chains/algorand');
const {
  nearImplicitAccountFromEd25519Pub,
  buildNearTransferTx,
  buildNearFtTransferTx,
  assembleSignedNearTx,
} = require('../src/chains/near');
const {
  XMR_DEFAULT_RING_SIZE,
  buildSubaddressLookup,
  parseRawMoneroTx,
  scanMoneroTransactionOutputs,
  signSingleKeyMoneroRingCtTx,
  estimateMoneroFeePiconero,
  computePartialKeyImageWithDleq,
  generateKeyDerivation,
  derivationToScalar,
  deriveSubaddressSecretScalar,
  aggregateThresholdKeyImage,
  scalarToBytesLE,
} = require('../src/chains/monero');
const {
  deriveZcashTransparentWallet,
  zcashScriptPubKeyFromAddress,
  signSingleKeyZcashTransparentTx,
  deriveDashSingleKeyWallet,
  dashScriptPubKeyFromAddress,
  signSingleKeyDashTx,
  deriveDogecoinSingleKeyWallet,
  dogecoinScriptPubKeyFromAddress,
  signSingleKeyDogecoinTx,
} = require('../src/chains/zcash-dash');
const {
  EVM_CHAIN_IDS,
  normalizeEvmAddressHex,
  toChecksumEvmAddress,
  formatXdcAddress,
  deriveEvmWalletFromPrivKey,
  signEvmTransaction,
  signVechainThorTransaction,
  decodeUint256Hex,
  encodeErc20BalanceOf,
  encodeErc20Allowance,
  encodeErc20Approve,
  encodeErc20Transfer,
  encodeUniswapV3QuoteExactInputSingle,
  encodeUniswapV3ExactInputSingle,
  encodeUniswapV2GetAmountsOut,
  decodeUniswapV2AmountsOut,
} = require('../src/chains/evm');
const {
  convertCosmosAddressPrefix,
  deriveCosmosWalletFromPrivKey,
  encodeCosmosMsgSend,
  parseSkipGoCosmosMsg,
  buildAndSignCosmosTx,
} = require('../src/chains/cosmos');
const {
  deriveMoveWalletFromPrivKey,
  buildMoveNativeTransferTxBytes,
  signMoveTransactionBytes,
} = require('../src/chains/sui-iota');
const {
  deriveKaspaWalletFromPrivKey,
  buildUnsignedKaspaTransfer,
  signKaspaTransferSingleKey,
} = require('../src/chains/kaspa');
const {
  derivePolkadotWalletFromPrivKey,
  resolvePolkadotMetadataV14,
  buildPolkadotTransferExtrinsic,
  signPolkadotExtrinsicSingleKey,
} = require('../src/chains/polkadot');
const {
  buildAndSignProtonTransfer,
} = require('../src/chains/proton');
const {
  buildCantonTransferCommand,
  parseCantonDecimalToAtomic,
} = require('../src/chains/canton');
const {
  httpRequest,
  BitcoinEsploraBinaryAdapter,
  ZcashDashRpcAdapter,
  KaspaRestAdapter,
  PolkadotRpcAdapter,
  ProtonAntelopeAdapter,
  XrplRpcAdapter,
  StellarHorizonAdapter,
  CardanoKoiosBinaryAdapter,
  SolanaRpcAdapter,
  AlgorandRpcAdapter,
  NearRpcAdapter,
  MoneroDaemonRpcAdapter,
} = require('../src/bridge/rpc-adapters');
const { signSuperDexAction } = require('./superdex-client');
const { computeXahActivationBundle } = require('./aggregator-browser');

const DEFAULT_XMR_MAINNET_RPCS = [
  'http://node.sethforprivacy.com:18089',
  'http://nodes.hashvault.pro:18081',
  'http://xmr-node.cakewallet.com:18081',
  'http://node.monerodevs.org:18089',
];

/**
 * Normalizes either a flat chain wallet map (`{ XAH, XMR, BTC, ... }`) or a SuperDex
 * `wallets.mainnet.json` bundle (`{ tenant, trader: { XMR, XRP, XLM, BTC, ... } }`)
 * into a unified per-chain solver wallet dictionary.
 */
function resolveSolverWallets(raw) {
  if (!raw || typeof raw !== 'object') return {};
  const out = {};
  if (raw.trader && typeof raw.trader === 'object') {
    for (const [k, v] of Object.entries(raw.trader)) {
      if (v && typeof v === 'object') out[String(k).toUpperCase()] = v;
    }
  }
  if (raw.tenant && typeof raw.tenant === 'object' && (raw.tenant.address || raw.tenant.seed)) {
    out.XAH = out.XAH || raw.tenant;
    out.EVR = out.EVR || raw.tenant;
  }
  const knownMetaKeys = new Set(['createdAt', 'network', 'tenant', 'trader', 'vaultBootstrap', 'archivedVaults', 'activatedRemitWallets']);
  for (const [k, v] of Object.entries(raw)) {
    if (knownMetaKeys.has(k)) continue;
    if (v && typeof v === 'object') {
      out[String(k).toUpperCase()] = v;
    }
  }
  if (out.XAH && !out.EVR) out.EVR = out.XAH;
  return out;
}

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
    this.name = `xrpl_dex:${this.chain}`;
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
    let bestOut = 0n;
    let route = [inputAsset, outputAsset];

    try {
      const book = await this.fetchBook({ pair });
      const sim = simulateL1SellBase(book.bids, amtIn);
      if (sim.fullyFilled && sim.quoteOut > 0n) {
        bestOut = sim.quoteOut;
      }
    } catch {
      // direct book unavailable; try native auto-bridge below
    }

    // XRPL/Xahau native auto-bridging for IOU/IOU pairs (e.g. RLUSD <-> USDC_XRP via XRP)
    const nativeSym = this.chain === 'XAH' ? 'XAH' : 'XRP';
    if (inputAsset !== nativeSym && outputAsset !== nativeSym) {
      try {
        const [book1, book2] = await Promise.all([
          this.fetchBook({ pair: `${inputAsset}/${nativeSym}` }),
          this.fetchBook({ pair: `${nativeSym}/${outputAsset}` }),
        ]);
        const leg1 = simulateL1SellBase(book1.bids, amtIn);
        if (leg1.fullyFilled && leg1.quoteOut > 0n) {
          const leg2 = simulateL1SellBase(book2.bids, leg1.quoteOut);
          if (leg2.fullyFilled && leg2.quoteOut > bestOut) {
            bestOut = leg2.quoteOut;
            route = [inputAsset, nativeSym, outputAsset];
          }
        }
      } catch {
        // ignore auto-bridge fallback errors
      }
    }

    if (bestOut <= 0n) {
      return { ok: false, venue: `xrpl_dex:${this.chain}`, reason: 'insufficient_l1_book_depth' };
    }
    return {
      ok: true,
      venue: `xrpl_dex:${this.chain}`,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: bestOut,
      route,
      legs: [{
        venue: `xrpl_dex:${this.chain}`,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: bestOut.toString(),
      }],
    };
  }

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    wallet,
    flags = TF_IMMEDIATE_OR_CANCEL | TF_SELL,
    feeDrops = undefined,
    memoText = undefined,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    if (!wallet || !(wallet.seed || wallet.secretKeyHex) || !(wallet.address || wallet.account)) {
      throw new Error(`${this.name}: wallet with address & seed required for executeSwap`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');
    const res = await this.executeOffer({
      walletSeed: wallet.seed || wallet.secretKeyHex,
      account: wallet.address || wallet.account,
      pair: `${inputAsset}/${outputAsset}`,
      side: 'sell',
      baseAmountAtomic: amtIn,
      quoteAmountAtomic: minOut > 0n ? minOut : 1n,
      flags,
      feeDrops,
      memoText,
    });
    if (!res.ok) {
      throw new Error(`${this.name} OfferCreate failed: ${res.error || res.engineResult}`);
    }
    return {
      ok: true,
      venue: this.name,
      txid: res.txHash,
      engineResult: res.engineResult,
      ledgerIndex: res.ledgerIndex || 0,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: minOut > 0n ? minOut : 1n,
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
  ZEC: 'nep141:zec.omft.near',
  DASH: 'nep141:dash.omft.near',
  SOL: 'nep141:sol.omft.near',
  USDC_SOL: 'nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near',
  NEAR: 'nep141:wrap.near',
  ADA: 'nep141:cardano.omft.near',
  XRP: 'nep141:xrp.omft.near',
  XLM: 'nep245:v2_1.omni.hot.tg:1100_111bzQBB5v7AhLyPMDwS8uJgQV24KaAPXtwyVWu2KXbbfQU6NXRCz',
  USDC_XLM: 'nep245:v2_1.omni.hot.tg:1100_111bzQBB65GxAPAVoxqmMcgYo5oS3txhqs1Uh1cgahKQUeTUq1TJu',
  ETH: 'nep141:eth.omft.near',
  LINK: 'nep141:eth-0x514910771af9ca656af840dff83e8264ecf986ca.omft.near',
  DOGE: 'nep141:doge.omft.near',
  AVAX: 'nep141:avax.omdep.near',
  SUI: 'nep141:sui.omft.near',
};

const DEFAULT_CHAIN_PROBE_ADDRESSES = {
  BTC: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh',
  LTC: 'LedumqBoJGyB7RRZjiwq95SHwvcmUamtDP',
  ZEC: 't1dHZWxJ7BwWiTFnJW1mezsUSzNSa747Go5',
  DASH: 'Xv6oLsXsBKwi1ZKzRUGkib4Ka3qBQPcvSV',
  SOL: 'Gsc6hiSDX4CJjfM9KFotMabQrvq3cTqgriwb9URDMpY8',
  NEAR: 'ebd607b6e56d88302ec6720698a56a4997d05d204284b86e39f7edd24296f649',
  ADA: 'addr1vxsw85yqhkrcqavcgy96s2sc455rm84hln29vnc5k03tgjgjcxues',
  XRP: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
  XAH: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
  XLM: 'GA2226DVH7XAGTRL7LELZ35V5QEAJDVQZLZOEKEIMXBGHB3CB5FCYYPH',
  ALGO: '5PLAPNXFNWEDALWGOIDJRJLKJGL5AXJAIKCLQ3RZ67W5EQUW6ZETXZ3ZV4',
  ETH: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  AVAX: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  FLR: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  VET: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  XDC: 'xdc86b81e756b4463bb7f885ebdd2336df112b25c99',
  HBAR: '0.0.1001',
  XPR: 'superdex',
  DOGE: 'DQZ43spcX2dQPcv1JAx6QpY8cqyngJSfbo',
  CC: 'superdex::12200000000000000000000000000000000000000000000000000000000000000001',
  SUI: '0x0b4d780b1b96d70e5bd3d30a3e19068cefa35219ec3d2204f0743b5ed0a42518',
  ATOM: 'cosmos16neyhpqqv2x7r3h8j4d2x7p6j7ykzam8x777s4',
  DOT: '15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5',
  NIGHT: 'addr1vxsw85yqhkrcqavcgy96s2sc455rm84hln29vnc5k03tgjgjcxues',
  KAS: 'kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e',
  IOTA: '0x0b4d780b1b96d70e5bd3d30a3e19068cefa35219ec3d2204f0743b5ed0a42518',
};

/**
 * Decentralized NEAR Intents 1Click Cross-Chain Solver Aggregator Venue
 * Covers BTC, LTC, ZEC, DASH, SOL, USDC_SOL, NEAR, ADA, XRP, XLM, USDC_XLM, ALGO, USDC_ALGO.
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

  _probeAddressForAsset(asset, fallback) {
    const chain = String(this.config?.assets?.[asset]?.chain || asset.replace(/^USDC_|^EURC_/, '')).toUpperCase();
    return DEFAULT_CHAIN_PROBE_ADDRESSES[chain] || fallback;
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

    const isDry = Boolean(dry);
    if (!isDry && (!refundTo || !recipient)) {
      return { ok: false, venue: this.name, reason: 'refund_and_recipient_required_for_live_quote' };
    }

    const wireIn = inputAsset === 'NEAR'
      ? scaleDecimalsBigInt(amtIn, getAssetDecimals(this.config, 'NEAR'), 24)
      : amtIn;

    const inChain = String(this.config?.assets?.[inputAsset]?.chain || inputAsset.replace(/^USDC_|^EURC_/, '')).toUpperCase();
    const payload = {
      dry: isDry,
      swapType: 'EXACT_INPUT',
      slippageTolerance: Number(slippageBps),
      originAsset: this.assetMap[inputAsset],
      depositType: 'ORIGIN_CHAIN',
      ...(inChain === 'XLM' ? { depositMode: 'MEMO' } : {}),
      destinationAsset: this.assetMap[outputAsset],
      amount: wireIn.toString(),
      refundTo: refundTo || (isDry ? this._probeAddressForAsset(inputAsset, this.defaultRefundAddr) : ''),
      refundType: 'ORIGIN_CHAIN',
      recipient: recipient || (isDry ? this._probeAddressForAsset(outputAsset, this.defaultRecipientAddr) : ''),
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
      depositMemo: resp?.quote?.depositMemo || resp?.depositMemo || null,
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

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    slippageBps = 100,
    recipientAddress,
    refundAddress,
    wallet = null,
    deliveryExecutor,
    txParams = {},
    pollSettlement = false,
    pollIntervalMs = 2000,
    pollTimeoutMs = 120000,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    if (!recipientAddress || !refundAddress) {
      throw new Error(`${this.name}: recipientAddress and refundAddress required for executeSwap`);
    }
    if (!deliveryExecutor || typeof deliveryExecutor.sendL1Transfer !== 'function') {
      throw new Error(`${this.name}: deliveryExecutor with sendL1Transfer required`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');
    const quote = await this.quoteAssetPair({
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      slippageBps,
      dry: false,
      recipient: recipientAddress,
      refundTo: refundAddress,
    });
    if (!quote.ok) {
      throw new Error(`${this.name}: live quote failed (${quote.reason || 'unknown'})`);
    }
    if (BigInt(quote.amountOutAtomic) < minOut) {
      throw new Error(`${this.name}: live quote output ${quote.amountOutAtomic} < minOut ${minOut}`);
    }
    const inChain = String(this.config?.assets?.[inputAsset]?.chain || inputAsset).toUpperCase();
    if (!quote.depositAddress || !isValidChainAddress(inChain, quote.depositAddress)) {
      throw new Error(`${this.name}: invalid depositAddress "${quote.depositAddress}" for chain ${inChain}`);
    }

    const depositMemo = quote.depositMemo || null;
    const inboundTx = await deliveryExecutor.sendL1Transfer({
      asset: inputAsset,
      chain: inChain,
      destAddr: quote.depositAddress,
      amountAtomic: amtIn,
      memoText: depositMemo,
      wallet,
      txParams,
    });

    // Notify 1Click indexer of inbound tx hash (non-fatal if endpoint throttles)
    await this.httpTransport(`${this.baseUrl}/v0/deposit/submit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: { txHash: inboundTx.txid, depositAddress: quote.depositAddress },
      timeoutMs: this.timeoutMs,
    }).catch(() => null);

    let status = 'DEPOSIT_SUBMITTED';
    let destinationTxHashes = [];
    if (pollSettlement) {
      const deadline = Date.now() + Number(pollTimeoutMs);
      while (Date.now() < deadline) {
        const st = await this.httpTransport(
          `${this.baseUrl}/v0/status?depositAddress=${encodeURIComponent(quote.depositAddress)}`,
          { method: 'GET', timeoutMs: this.timeoutMs }
        ).catch(() => null);
        if (st?.status) {
          status = String(st.status).toUpperCase();
          if (Array.isArray(st?.swapDetails?.destinationChainTxHashes)) {
            destinationTxHashes = st.swapDetails.destinationChainTxHashes;
          }
          if (status === 'SUCCESS') break;
          if (status === 'FAILED' || status === 'REFUNDED') {
            return {
              ok: false,
              venue: this.name,
              status,
              depositAddress: quote.depositAddress,
              inboundTxid: inboundTx.txid,
              destinationTxHashes,
            };
          }
        }
        await sleep(Math.max(50, Number(pollIntervalMs)));
      }
    }

    return {
      ok: true,
      venue: this.name,
      depositAddress: quote.depositAddress,
      depositMemo,
      inboundTxid: inboundTx.txid,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: BigInt(quote.amountOutAtomic),
      status,
      destinationTxHashes,
      broadcastRes: inboundTx.broadcastRes,
    };
  }
}

const DEFAULT_THOR_ASSETS = {
  BTC: 'BTC.BTC',
  LTC: 'LTC.LTC',
  XRP: 'XRP.XRP',
  SOL: 'SOL.SOL',
  ZEC: 'ZEC.ZEC',
  ETH: 'ETH.ETH',
  DOGE: 'DOGE.DOGE',
  AVAX: 'AVAX.AVAX',
  ATOM: 'GAIA.ATOM',
};

/**
 * THORChain / Maya Protocol Decentralized Cross-Chain AMM Venue
 * Covers BTC, LTC, XRP, SOL, ZEC natively via 8-decimal THOR/Maya quote endpoints.
 */
class ThorchainMayaVenue {
  constructor({
    name = 'thorchain_maya',
    baseUrl = 'https://gateway.liquify.com/chain/thorchain_api',
    fallbackBaseUrls = ['https://thornode.ninerealms.com'],
    quotePath = '/thorchain/quote/swap',
    assetMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = name;
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.fallbackBaseUrls = Array.isArray(fallbackBaseUrls)
      ? fallbackBaseUrls.map((u) => String(u || '').replace(/\/+$/, '')).filter(Boolean)
      : [];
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

    const bases = [...new Set([this.baseUrl, ...(this.fallbackBaseUrls || [])])];
    let resp = null;
    let lastErr = null;
    for (const base of bases) {
      try {
        const candidate = await this.httpTransport(`${base}${this.quotePath}?${qs.toString()}`, {
          method: 'GET',
          timeoutMs: this.timeoutMs,
        });
        if (candidate && !candidate.error && candidate.expected_amount_out) {
          resp = candidate;
          break;
        }
        resp = candidate;
      } catch (err) {
        lastErr = err;
      }
    }
    if (!resp) {
      return { ok: false, venue: this.name, reason: lastErr?.message || 'thornode_unreachable' };
    }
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

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    destinationAddress,
    wallet = null,
    deliveryExecutor,
    txParams = {},
    pollSettlement = false,
    pollIntervalMs = 2000,
    pollTimeoutMs = 120000,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    if (!destinationAddress) {
      throw new Error(`${this.name}: destinationAddress required for executeSwap`);
    }
    if (!deliveryExecutor || typeof deliveryExecutor.sendL1Transfer !== 'function') {
      throw new Error(`${this.name}: deliveryExecutor with sendL1Transfer required`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');
    const quote = await this.quoteAssetPair({
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      destination: destinationAddress,
    });
    if (!quote.ok) {
      throw new Error(`${this.name}: live quote failed (${quote.reason || 'unknown'})`);
    }
    if (BigInt(quote.amountOutAtomic) < minOut) {
      throw new Error(`${this.name}: quote output ${quote.amountOutAtomic} < minOut ${minOut}`);
    }
    const inChain = String(this.config?.assets?.[inputAsset]?.chain || inputAsset).toUpperCase();
    if (!quote.inboundAddress || !isValidChainAddress(inChain, quote.inboundAddress)) {
      throw new Error(`${this.name}: invalid inboundAddress "${quote.inboundAddress}" for chain ${inChain}`);
    }
    if (!quote.memo || typeof quote.memo !== 'string') {
      throw new Error(`${this.name}: missing swap memo in quote`);
    }
    if (quote.rawQuote?.expiry !== undefined && quote.rawQuote?.expiry !== null) {
      const expMs = Number(quote.rawQuote.expiry) * 1000;
      if (!Number.isFinite(expMs) || expMs <= Date.now() + 15_000) {
        throw new Error(`${this.name}: quote expired or expiring within 15s`);
      }
    }
    if (quote.rawQuote?.dust_threshold !== undefined && quote.rawQuote?.dust_threshold !== null) {
      const inDec = getAssetDecimals(this.config, inputAsset);
      const amount1e8 = scaleDecimalsBigInt(amtIn, inDec, 8);
      if (amount1e8 <= BigInt(quote.rawQuote.dust_threshold)) {
        throw new Error(`${this.name}: input amount ${amount1e8} <= dust_threshold ${quote.rawQuote.dust_threshold}`);
      }
    }

    const inboundTx = await deliveryExecutor.sendL1Transfer({
      asset: inputAsset,
      chain: inChain,
      destAddr: quote.inboundAddress,
      amountAtomic: amtIn,
      memoText: quote.memo,
      wallet,
      txParams,
    });

    let outboundCompleted = false;
    let outboundTxid = null;
    if (pollSettlement) {
      const deadline = Date.now() + Number(pollTimeoutMs);
      while (Date.now() < deadline) {
        const st = await this.httpTransport(
          `${this.baseUrl}/thorchain/tx/status/${encodeURIComponent(inboundTx.txid)}`,
          { method: 'GET', timeoutMs: this.timeoutMs }
        ).catch(() => null);
        if (st?.stages?.outbound_signed?.completed === true) {
          outboundCompleted = true;
          outboundTxid = st?.out_txs?.[0]?.id || st?.planned_out_txs?.[0]?.tx_id || null;
          break;
        }
        await sleep(Math.max(50, Number(pollIntervalMs)));
      }
    }

    return {
      ok: true,
      venue: this.name,
      inboundTxid: inboundTx.txid,
      inboundAddress: quote.inboundAddress,
      memo: quote.memo,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: BigInt(quote.amountOutAtomic),
      outboundCompleted,
      outboundTxid,
      broadcastRes: inboundTx.broadcastRes,
    };
  }
}

const DEFAULT_JUPITER_MINTS = {
  SOL: 'So11111111111111111111111111111111111111112',
  USDC_SOL: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  EURC_SOL: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr',
  ZBCN: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU',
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

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    slippageBps = 50,
    wallet,
    rawQuote = null,
    solanaRpcUrl = 'https://api.mainnet-beta.solana.com',
    broadcaster = null,
    confirm = false,
    confirmTimeoutMs = 30000,
    pollIntervalMs = 1500,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    if (!wallet || !(wallet.privKey32 || wallet.secretKeyHex)) {
      throw new Error(`${this.name}: Solana wallet with privKey32/secretKeyHex required`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');

    let quoteResp = rawQuote;
    if (!quoteResp) {
      const q = await this.quoteAssetPair({ inputAsset, outputAsset, amountInAtomic: amtIn, slippageBps });
      if (!q.ok) throw new Error(`${this.name}: quote failed (${q.reason || 'unknown'})`);
      quoteResp = q.rawQuote;
    }
    const expectedOut = BigInt(quoteResp?.outAmount || '0');
    if (expectedOut < minOut) {
      throw new Error(`${this.name}: outAmount ${expectedOut} < minOut ${minOut}`);
    }

    const priv32 = Buffer.isBuffer(wallet.privKey32)
      ? wallet.privKey32
      : Buffer.from(wallet.privKey32 || wallet.secretKeyHex, 'hex');
    const pub32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv32)));
    const userPublicKey = wallet.address || solanaAddressFromEd25519Pub(pub32);

    const swapResp = await this.httpTransport(`${this.baseUrl}/swap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: {
        quoteResponse: quoteResp,
        userPublicKey,
        wrapAndUnwrapSol: true,
        dynamicComputeUnitLimit: true,
      },
      timeoutMs: this.timeoutMs,
    });
    if (!swapResp?.swapTransaction) {
      throw new Error(`${this.name}: /swap did not return swapTransaction`);
    }

    const signed = signSolanaWireTransaction({
      wireBase64: swapResp.swapTransaction,
      signerPriv32: priv32,
      expectedSignerPub32: pub32,
      requireFeePayer: true,
    });

    let broadcastRes = null;
    if (typeof broadcaster === 'function') {
      broadcastRes = await broadcaster(signed);
    } else if (broadcaster && typeof broadcaster.broadcastTx === 'function') {
      broadcastRes = await broadcaster.broadcastTx(signed.signedBase64, signed.txid);
    } else {
      const rpcRes = await this.httpTransport(solanaRpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: {
          jsonrpc: '2.0',
          id: 1,
          method: 'sendTransaction',
          params: [signed.signedBase64, { encoding: 'base64', skipPreflight: false, preflightCommitment: 'confirmed' }],
        },
        timeoutMs: this.timeoutMs,
      });
      if (rpcRes?.error) {
        throw new Error(`${this.name}: sendTransaction error: ${rpcRes.error.message || JSON.stringify(rpcRes.error)}`);
      }
      broadcastRes = { ok: true, txid: rpcRes?.result || signed.txid };
    }

    let confirmed = !confirm;
    if (confirm) {
      const deadline = Date.now() + Number(confirmTimeoutMs);
      while (Date.now() < deadline) {
        const stRes = await this.httpTransport(solanaRpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: {
            jsonrpc: '2.0',
            id: 2,
            method: 'getSignatureStatuses',
            params: [[signed.txid], { searchTransactionHistory: true }],
          },
          timeoutMs: this.timeoutMs,
        }).catch(() => null);
        const st = stRes?.result?.value?.[0];
        if (st?.err) {
          throw new Error(`${this.name}: Solana tx failed on-chain: ${JSON.stringify(st.err)}`);
        }
        if (st && (st.confirmationStatus === 'confirmed' || st.confirmationStatus === 'finalized')) {
          confirmed = true;
          break;
        }
        await sleep(Math.max(50, Number(pollIntervalMs)));
      }
    }

    return {
      ok: true,
      venue: this.name,
      txid: signed.txid,
      signedBase64: signed.signedBase64,
      version: signed.version,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: expectedOut,
      confirmed,
      broadcastRes,
    };
  }
}

// ---------------------------------------------------------------------------
// Extended Native DEX & Decentralized Cross-Chain Protocol Venues (39 Assets / 27 Chains)
// ---------------------------------------------------------------------------

const DEFAULT_STELLAR_ASSETS = {
  XLM: { type: 'native', code: 'XLM', issuer: null, decimals: 7 },
  USDC_XLM: { type: 'credit_alphanum4', code: 'USDC', issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN', decimals: 7 },
  SHX: { type: 'credit_alphanum4', code: 'SHX', issuer: 'GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH', decimals: 7 },
};

/**
 * Stellar Native SDEX + AMM PathPaymentStrictSend Venue (`XLM <-> USDC_XLM <-> SHX`).
 */
class StellarNativeSdexVenue {
  constructor({
    horizonUrl = 'https://horizon.stellar.org',
    networkPassphrase = 'Public Global Stellar Network ; September 2015',
    assetMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = 'stellar_sdex';
    this.horizonUrl = String(horizonUrl).replace(/\/+$/, '');
    this.networkPassphrase = networkPassphrase;
    this.assetMap = { ...DEFAULT_STELLAR_ASSETS, ...assetMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  _resolveAsset(symbol) {
    if (this.assetMap[symbol]) return this.assetMap[symbol];
    const cfg = this.config?.assets?.[symbol];
    if (cfg && String(cfg.chain || '').toUpperCase() === 'XLM') {
      if (!cfg.issuer) return { type: 'native', code: 'XLM', issuer: null, decimals: Number(cfg.decimals ?? 7) };
      const code = cfg.onChainCode || symbol;
      return {
        type: code.length <= 4 ? 'credit_alphanum4' : 'credit_alphanum12',
        code,
        issuer: cfg.issuer,
        decimals: Number(cfg.decimals ?? 7),
      };
    }
    return null;
  }

  supportsPair(inputAsset, outputAsset) {
    return inputAsset !== outputAsset && Boolean(this._resolveAsset(inputAsset)) && Boolean(this._resolveAsset(outputAsset));
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const src = this._resolveAsset(inputAsset);
    const dst = this._resolveAsset(outputAsset);
    const qs = new URLSearchParams({
      source_asset_type: src.type,
      source_amount: formatAtomicToDecimal(amtIn, 7),
      destination_assets: dst.type === 'native' ? 'native' : `${dst.code}:${dst.issuer}`,
    });
    if (src.type !== 'native') {
      qs.set('source_asset_code', src.code);
      qs.set('source_asset_issuer', src.issuer);
    }

    const resp = await this.httpTransport(`${this.horizonUrl}/paths/strict-send?${qs.toString()}`, {
      method: 'GET',
      timeoutMs: this.timeoutMs,
    });
    const records = Array.isArray(resp?._embedded?.records) ? resp._embedded.records : [];
    if (records.length === 0) {
      return { ok: false, venue: this.name, reason: 'no_stellar_sdex_path' };
    }

    let bestRec = null;
    let bestOut = 0n;
    for (const rec of records) {
      if (!rec?.destination_amount) continue;
      try {
        const out = parseDecimalToAtomic(String(rec.destination_amount), 7, { truncate: true });
        if (out > bestOut) {
          bestOut = out;
          bestRec = rec;
        }
      } catch {
        // skip malformed record
      }
    }
    if (!bestRec || bestOut <= 0n) {
      return { ok: false, venue: this.name, reason: 'zero_output' };
    }

    const stellarPath = (Array.isArray(bestRec.path) ? bestRec.path : []).map((hop) =>
      hop.asset_type === 'native'
        ? { type: 'native' }
        : { code: hop.asset_code, issuer: hop.asset_issuer }
    );

    return {
      ok: true,
      venue: this.name,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: bestOut,
      stellarPath,
      route: [inputAsset, ...stellarPath.map((h) => h.code || 'XLM'), outputAsset],
      legs: [{
        venue: this.name,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: bestOut.toString(),
        stellarPath,
      }],
      rawQuote: bestRec,
    };
  }

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    wallet,
    recipientAddress = null,
    stellarPath = null,
    txParams = {},
    broadcaster = null,
    memoText = '',
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    if (!wallet || !(wallet.privKey32 || wallet.secretKeyHex || wallet.privKeyHex)) {
      throw new Error(`${this.name}: Stellar wallet with privKey32/privKeyHex required`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');

    let pathToUse = stellarPath;
    let expectedOut = minOut;
    if (!Array.isArray(pathToUse)) {
      const q = await this.quoteAssetPair({ inputAsset, outputAsset, amountInAtomic: amtIn });
      if (!q.ok) throw new Error(`${this.name}: quote failed (${q.reason})`);
      if (BigInt(q.amountOutAtomic) < minOut) {
        throw new Error(`${this.name}: quoted output ${q.amountOutAtomic} < minOut ${minOut}`);
      }
      pathToUse = q.stellarPath || [];
      expectedOut = BigInt(q.amountOutAtomic);
    }

    const priv32 = Buffer.isBuffer(wallet.privKey32)
      ? wallet.privKey32
      : Buffer.from(wallet.privKey32 || wallet.secretKeyHex || wallet.privKeyHex, 'hex');
    const pub32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv32)));
    const sourceAccount = wallet.address || encodeStellarPublicKey(pub32);
    const destination = recipientAddress || sourceAccount;

    let sequence = txParams.sequence !== undefined ? BigInt(txParams.sequence) : null;
    if (sequence === null) {
      const acc = await this.httpTransport(`${this.horizonUrl}/accounts/${encodeURIComponent(sourceAccount)}`, {
        method: 'GET',
        timeoutMs: this.timeoutMs,
      });
      sequence = BigInt(acc.sequence || '0') + 1n;
    }

    const src = this._resolveAsset(inputAsset);
    const dst = this._resolveAsset(outputAsset);
    const txBody = buildStellarPathPaymentStrictSendTx({
      source: sourceAccount,
      destination,
      sendAsset: src.type === 'native' ? 'XLM' : { code: src.code, issuer: src.issuer },
      sendAmountStroops: amtIn,
      destAsset: dst.type === 'native' ? 'XLM' : { code: dst.code, issuer: dst.issuer },
      destMinStroops: minOut > 0n ? minOut : 1n,
      path: pathToUse,
      feeStroops: Number(txParams.feeStroops ?? 200),
      sequence,
      memoText,
    });
    const txHash = computeStellarTxHash(txBody, this.networkPassphrase);
    const sig = signStellarTx(txBody, priv32, this.networkPassphrase);
    const envelope = attachStellarSignatures(txBody, [sig]);
    const txid = normalizeChainTxid('XLM', txHash.toString('hex'));

    let broadcastRes = null;
    if (typeof broadcaster === 'function') {
      broadcastRes = await broadcaster({ envelopeBuf: envelope, rawBase64: envelope.toString('base64'), txid });
    } else if (broadcaster && typeof broadcaster.submitEnvelope === 'function') {
      broadcastRes = await broadcaster.submitEnvelope(envelope, txid);
    } else {
      const formBody = `tx=${encodeURIComponent(envelope.toString('base64'))}`;
      broadcastRes = await this.httpTransport(`${this.horizonUrl}/transactions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: formBody,
        timeoutMs: this.timeoutMs,
      });
    }

    return {
      ok: true,
      venue: this.name,
      txid,
      rawBase64: envelope.toString('base64'),
      stellarPath: pathToUse,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: expectedOut,
      broadcastRes,
    };
  }
}

const DEFAULT_EVM_TOKENS = {
  ETH: { chain: 'ETH', chainId: 1, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', wrapped: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2', decimals: 18, isNative: true },
  QNT: { chain: 'ETH', chainId: 1, address: '0x4a220e6096b25eadb88358cb44068a3248254675', lifiAddr: '0x4a220e6096b25eadb88358cb44068a3248254675', decimals: 18, isNative: false },
  LINK: { chain: 'ETH', chainId: 1, address: '0x514910771af9ca656af840dff83e8264ecf986ca', lifiAddr: '0x514910771af9ca656af840dff83e8264ecf986ca', decimals: 18, isNative: false },
  ONDO: { chain: 'ETH', chainId: 1, address: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', lifiAddr: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', decimals: 18, isNative: false },
  WLFI: { chain: 'ETH', chainId: 1, address: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', lifiAddr: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', decimals: 18, isNative: false },
  AVAX: { chain: 'AVAX', chainId: 43114, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', wrapped: '0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7', decimals: 18, isNative: true },
  FLR: { chain: 'FLR', chainId: 14, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', wrapped: '0x1D80c49BbBCd1C0911346656B529DF9E5c2F783d', decimals: 18, isNative: true },
  XDC: { chain: 'XDC', chainId: 50, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', wrapped: '0x951857744785E80e2De051c32EE7b25f9c458C42', decimals: 18, isNative: true },
  HBAR: { chain: 'HBAR', chainId: 295, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', wrapped: '0x0000000000000000000000000000000000163B5a', decimals: 8, isNative: true },
};

const KYBER_CHAIN_SLUG = { 1: 'ethereum', 43114: 'avalanche' };
const DEFAULT_EVM_RPCS = {
  1: 'https://ethereum-rpc.publicnode.com',
  43114: 'https://api.avax.network/ext/bc/C/rpc',
  14: 'https://flare-api.flare.network/ext/C/rpc',
  50: 'https://erpc.xinfin.network',
  295: 'https://mainnet.hashio.io/api',
};
const UNISWAP_V3_QUOTER_V2_ETH = '0x61fFE014bA17989E743c5F6cB21bF9697530B21e';
const UNISWAP_V3_ROUTER02_ETH = '0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45';

/**
 * Multi-Aggregator Same-Chain EVM DEX Venue (KyberSwap v1 + Velora/ParaSwap v6.2 +
 * LI.FI Same-Chain + OpenOcean v4 + On-Chain Uniswap V3 RPC Fallback).
 * Covers ETH, QNT, LINK, ONDO, WLFI on Ethereum and any configured tokens on AVAX/FLR/XDC/HBAR.
 */
class EvmDexAggregatorVenue {
  constructor({
    kyberBaseUrl = 'https://aggregator-api.kyberswap.com',
    veloraBaseUrl = 'https://api.paraswap.io',
    lifiBaseUrl = 'https://li.quest',
    openOceanBaseUrl = 'https://open-api.openocean.finance',
    rpcUrlsByChainId = {},
    tokenMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = 'evm_dex_aggregator';
    this.kyberBaseUrl = String(kyberBaseUrl).replace(/\/+$/, '');
    this.veloraBaseUrl = String(veloraBaseUrl).replace(/\/+$/, '');
    this.lifiBaseUrl = String(lifiBaseUrl).replace(/\/+$/, '');
    this.openOceanBaseUrl = String(openOceanBaseUrl).replace(/\/+$/, '');
    this.rpcUrlsByChainId = { ...DEFAULT_EVM_RPCS, ...rpcUrlsByChainId };
    this.tokenMap = { ...DEFAULT_EVM_TOKENS, ...tokenMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  _resolveToken(symbol) {
    if (this.tokenMap[symbol]) return this.tokenMap[symbol];
    const cfg = this.config?.assets?.[symbol];
    const chain = String(cfg?.chain || '').toUpperCase();
    const chainId = EVM_CHAIN_IDS[chain];
    if (cfg && chainId && cfg.tokenContract) {
      const addr = normalizeEvmAddressHex(cfg.tokenContract);
      return { chain, chainId, address: addr, lifiAddr: addr, decimals: Number(cfg.decimals ?? 18), isNative: false };
    }
    return null;
  }

  supportsPair(inputAsset, outputAsset) {
    if (inputAsset === outputAsset) return false;
    const a = this._resolveToken(inputAsset);
    const b = this._resolveToken(outputAsset);
    return Boolean(a && b && a.chainId === b.chainId);
  }

  async _ethRpc(chainId, method, params) {
    const url = this.rpcUrlsByChainId[chainId];
    if (!url) throw new Error(`No EVM RPC URL configured for chainId ${chainId}`);
    const resp = await this.httpTransport(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: { jsonrpc: '2.0', id: 1, method, params },
      timeoutMs: this.timeoutMs,
    });
    if (resp?.error) throw new Error(`EVM RPC ${method} error: ${resp.error.message || JSON.stringify(resp.error)}`);
    return resp?.result;
  }

  async _quoteKyber(tokIn, tokOut, amtIn) {
    const slug = KYBER_CHAIN_SLUG[tokIn.chainId];
    if (!slug) return null;
    const qs = new URLSearchParams({
      tokenIn: tokIn.address,
      tokenOut: tokOut.address,
      amountIn: amtIn.toString(),
    });
    const resp = await this.httpTransport(`${this.kyberBaseUrl}/${slug}/api/v1/routes?${qs.toString()}`, {
      method: 'GET',
      headers: { 'x-client-id': 'superdex' },
      timeoutMs: this.timeoutMs,
    });
    const outStr = resp?.data?.routeSummary?.amountOut;
    if (!outStr || !/^\d+$/.test(String(outStr))) return null;
    const out = BigInt(outStr);
    if (out <= 0n) return null;
    return {
      subVenue: 'kyberswap',
      amountOutAtomic: out,
      approvalAddress: resp?.data?.routerAddress || null,
      rawSubQuote: resp.data,
    };
  }

  async _quoteVelora(tokIn, tokOut, amtIn) {
    if (tokIn.chainId !== 1 && tokIn.chainId !== 43114) return null;
    const qs = new URLSearchParams({
      srcToken: tokIn.address,
      srcDecimals: String(tokIn.decimals),
      destToken: tokOut.address,
      destDecimals: String(tokOut.decimals),
      amount: amtIn.toString(),
      side: 'SELL',
      network: String(tokIn.chainId),
      version: '6.2',
    });
    const resp = await this.httpTransport(`${this.veloraBaseUrl}/prices/?${qs.toString()}`, {
      method: 'GET',
      timeoutMs: this.timeoutMs,
    });
    const outStr = resp?.priceRoute?.destAmount;
    if (!outStr || !/^\d+$/.test(String(outStr))) return null;
    const out = BigInt(outStr);
    if (out <= 0n) return null;
    return {
      subVenue: 'velora',
      amountOutAtomic: out,
      approvalAddress: resp?.priceRoute?.tokenTransferProxy || null,
      rawSubQuote: resp.priceRoute,
    };
  }

  async _quoteLifiSameChain(tokIn, tokOut, amtIn, slippageBps, senderAddress, recipientAddress) {
    const fromAddr = senderAddress || DEFAULT_CHAIN_PROBE_ADDRESSES.ETH;
    const toAddr = recipientAddress || fromAddr;
    const qs = new URLSearchParams({
      fromChain: String(tokIn.chainId),
      toChain: String(tokOut.chainId),
      fromToken: tokIn.lifiAddr || tokIn.address,
      toToken: tokOut.lifiAddr || tokOut.address,
      fromAmount: amtIn.toString(),
      fromAddress: fromAddr,
      toAddress: toAddr,
      slippage: (Math.max(10, Number(slippageBps)) / 10000).toFixed(4),
    });
    const resp = await this.httpTransport(`${this.lifiBaseUrl}/v1/quote?${qs.toString()}`, {
      method: 'GET',
      timeoutMs: this.timeoutMs,
    });
    const outStr = resp?.estimate?.toAmount;
    if (!outStr || !/^\d+$/.test(String(outStr))) return null;
    const out = BigInt(outStr);
    if (out <= 0n) return null;
    return {
      subVenue: `lifi:${resp.tool || 'dex'}`,
      amountOutAtomic: out,
      approvalAddress: resp?.estimate?.approvalAddress || resp?.transactionRequest?.to || null,
      transactionRequest: resp?.transactionRequest || null,
      rawSubQuote: resp,
    };
  }

  async _quoteOpenOcean(tokIn, tokOut, amtIn, slippageBps) {
    if (![1, 14, 43114].includes(tokIn.chainId)) return null;
    const qs = new URLSearchParams({
      inTokenAddress: tokIn.address,
      outTokenAddress: tokOut.address,
      amountDecimals: amtIn.toString(),
      gasPriceDecimals: '20000000000',
      slippage: (Math.max(10, Number(slippageBps)) / 100).toFixed(2),
    });
    const resp = await this.httpTransport(`${this.openOceanBaseUrl}/v4/${tokIn.chainId}/quote?${qs.toString()}`, {
      method: 'GET',
      timeoutMs: this.timeoutMs,
    });
    const outStr = resp?.data?.outAmount;
    if (!outStr || !/^\d+$/.test(String(outStr))) return null;
    const out = BigInt(outStr);
    if (out <= 0n) return null;
    return {
      subVenue: 'openocean',
      amountOutAtomic: out,
      approvalAddress: resp?.data?.to || null,
      rawSubQuote: resp.data,
    };
  }

  async _quoteUniswapV3RpcFallback(tokIn, tokOut, amtIn) {
    if (tokIn.chainId !== 1) return null;
    const tIn = tokIn.isNative ? tokIn.wrapped : tokIn.address;
    const tOut = tokOut.isNative ? tokOut.wrapped : tokOut.address;
    let bestOut = 0n;
    let bestFee = 3000;
    for (const fee of [500, 3000, 10000]) {
      try {
        const callData = encodeUniswapV3QuoteExactInputSingle({ tokenIn: tIn, tokenOut: tOut, amountIn: amtIn, fee });
        const resHex = await this._ethRpc(1, 'eth_call', [{ to: UNISWAP_V3_QUOTER_V2_ETH, data: callData }, 'latest']);
        const out = decodeUint256Hex(resHex, 0);
        if (out > bestOut) {
          bestOut = out;
          bestFee = fee;
        }
      } catch {
        // pool fee tier may not exist
      }
    }
    if (bestOut <= 0n) return null;
    return {
      subVenue: `uniswap_v3_rpc:${bestFee}`,
      amountOutAtomic: bestOut,
      approvalAddress: UNISWAP_V3_ROUTER02_ETH,
      rawSubQuote: { fee: bestFee, tokenIn: tIn, tokenOut: tOut },
    };
  }

  async quoteAssetPair({
    inputAsset,
    outputAsset,
    amountInAtomic,
    slippageBps = 100,
    senderAddress = null,
    recipientAddress = null,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const tokIn = this._resolveToken(inputAsset);
    const tokOut = this._resolveToken(outputAsset);

    const hasDistinctRecipient = Boolean(
      recipientAddress &&
      senderAddress &&
      String(recipientAddress).toLowerCase() !== String(senderAddress).toLowerCase()
    );
    const settled = await Promise.allSettled([
      this._quoteKyber(tokIn, tokOut, amtIn),
      this._quoteVelora(tokIn, tokOut, amtIn),
      this._quoteLifiSameChain(tokIn, tokOut, amtIn, slippageBps, senderAddress, recipientAddress),
      ...(hasDistinctRecipient ? [] : [this._quoteOpenOcean(tokIn, tokOut, amtIn, slippageBps)]),
    ]);

    const subCandidates = settled
      .filter((r) => r.status === 'fulfilled' && r.value && BigInt(r.value.amountOutAtomic) > 0n)
      .map((r) => r.value);

    if (subCandidates.length === 0) {
      const rpcFallback = await this._quoteUniswapV3RpcFallback(tokIn, tokOut, amtIn).catch(() => null);
      if (rpcFallback) subCandidates.push(rpcFallback);
    }

    if (subCandidates.length === 0) {
      return { ok: false, venue: this.name, reason: 'no_evm_dex_route' };
    }

    subCandidates.sort((a, b) => (b.amountOutAtomic > a.amountOutAtomic ? 1 : b.amountOutAtomic < a.amountOutAtomic ? -1 : 0));
    const best = subCandidates[0];
    return {
      ok: true,
      venue: this.name,
      subVenue: best.subVenue,
      chainId: tokIn.chainId,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: best.amountOutAtomic,
      approvalAddress: best.approvalAddress || null,
      transactionRequest: best.transactionRequest || null,
      route: [inputAsset, outputAsset],
      legs: [{
        venue: this.name,
        subVenue: best.subVenue,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: best.amountOutAtomic.toString(),
      }],
      subCandidates: subCandidates.map((c) => ({ subVenue: c.subVenue, amountOutAtomic: c.amountOutAtomic.toString() })),
      rawQuote: best,
    };
  }

  async buildSwapTx({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    slippageBps = 100,
    senderAddress,
    recipientAddress = null,
    quote = null,
  }) {
    const tokIn = this._resolveToken(inputAsset);
    const tokOut = this._resolveToken(outputAsset);
    if (!tokIn || !tokOut || tokIn.chainId !== tokOut.chainId) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const sender = toChecksumEvmAddress(senderAddress);
    const recipient = toChecksumEvmAddress(recipientAddress || sender);

    const q = quote || await this.quoteAssetPair({
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      slippageBps,
      senderAddress: sender,
      recipientAddress: recipient,
    });
    if (!q?.ok) throw new Error(`${this.name}: quote failed (${q?.reason || 'unknown'})`);
    const best = q.rawQuote || q;

    if (best.subVenue === 'kyberswap' && best.rawSubQuote?.routeSummary) {
      const slug = KYBER_CHAIN_SLUG[tokIn.chainId];
      const built = await this.httpTransport(`${this.kyberBaseUrl}/${slug}/api/v1/route/build`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-client-id': 'superdex' },
        body: {
          routeSummary: best.rawSubQuote.routeSummary,
          sender,
          recipient,
          slippageTolerance: Number(slippageBps),
          skipSimulateTx: true,
        },
        timeoutMs: this.timeoutMs,
      });
      if (!built?.data?.data || !built?.data?.routerAddress) {
        throw new Error(`${this.name}: KyberSwap /route/build returned empty calldata`);
      }
      return {
        chainId: tokIn.chainId,
        subVenue: 'kyberswap',
        to: toChecksumEvmAddress(built.data.routerAddress),
        data: built.data.data,
        value: tokIn.isNative ? amtIn : 0n,
        gasLimit: BigInt(built.data.gas || 350000),
        approvalAddress: tokIn.isNative ? null : toChecksumEvmAddress(built.data.routerAddress),
        expectedOutAtomic: BigInt(built.data.amountOut || q.amountOutAtomic),
      };
    }

    if (best.subVenue === 'velora' && best.rawSubQuote) {
      const built = await this.httpTransport(`${this.veloraBaseUrl}/transactions/${tokIn.chainId}?ignoreChecks=true`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: {
          srcToken: tokIn.address,
          destToken: tokOut.address,
          srcAmount: amtIn.toString(),
          priceRoute: best.rawSubQuote,
          userAddress: sender,
          receiver: recipient,
          slippage: Number(slippageBps),
        },
        timeoutMs: this.timeoutMs,
      });
      if (!built?.data || !built?.to) throw new Error(`${this.name}: Velora /transactions returned empty calldata`);
      return {
        chainId: tokIn.chainId,
        subVenue: 'velora',
        to: toChecksumEvmAddress(built.to),
        data: built.data,
        value: BigInt(built.value || (tokIn.isNative ? amtIn : 0n)),
        gasLimit: BigInt(built.gas || 350000),
        approvalAddress: tokIn.isNative ? null : (best.approvalAddress ? toChecksumEvmAddress(best.approvalAddress) : toChecksumEvmAddress(built.to)),
        expectedOutAtomic: BigInt(q.amountOutAtomic),
      };
    }

    if (String(best.subVenue || '').startsWith('lifi:') && best.transactionRequest?.to && best.transactionRequest?.data) {
      const tr = best.transactionRequest;
      return {
        chainId: tokIn.chainId,
        subVenue: best.subVenue,
        to: toChecksumEvmAddress(tr.to),
        data: tr.data,
        value: BigInt(tr.value || 0),
        gasLimit: BigInt(tr.gasLimit || 350000),
        approvalAddress: tokIn.isNative ? null : (best.approvalAddress ? toChecksumEvmAddress(best.approvalAddress) : toChecksumEvmAddress(tr.to)),
        expectedOutAtomic: BigInt(q.amountOutAtomic),
      };
    }

    if (best.subVenue === 'openocean' && recipient.toLowerCase() === sender.toLowerCase()) {
      const qs = new URLSearchParams({
        inTokenAddress: tokIn.address,
        outTokenAddress: tokOut.address,
        amountDecimals: amtIn.toString(),
        gasPriceDecimals: '20000000000',
        slippage: (Math.max(10, Number(slippageBps)) / 100).toFixed(2),
        account: sender,
      });
      const built = await this.httpTransport(`${this.openOceanBaseUrl}/v4/${tokIn.chainId}/swap?${qs.toString()}`, {
        method: 'GET',
        timeoutMs: this.timeoutMs,
      });
      if (!built?.data?.data || !built?.data?.to) throw new Error(`${this.name}: OpenOcean /swap returned empty calldata`);
      return {
        chainId: tokIn.chainId,
        subVenue: 'openocean',
        to: toChecksumEvmAddress(built.data.to),
        data: built.data.data,
        value: BigInt(built.data.value || (tokIn.isNative ? amtIn : 0n)),
        gasLimit: BigInt(built.data.estimatedGas || 350000),
        approvalAddress: tokIn.isNative ? null : toChecksumEvmAddress(built.data.to),
        expectedOutAtomic: BigInt(built.data.outAmount || q.amountOutAtomic),
      };
    }

    // Direct Uniswap V3 SwapRouter02 fallback
    const fee = Number(best?.rawSubQuote?.fee || 3000);
    const tIn = tokIn.isNative ? tokIn.wrapped : tokIn.address;
    const tOut = tokOut.isNative ? tokOut.wrapped : tokOut.address;
    const data = encodeUniswapV3ExactInputSingle({
      tokenIn: tIn,
      tokenOut: tOut,
      fee,
      recipient,
      amountIn: amtIn,
      amountOutMinimum: toBigInt(minOutAtomic, 'minOutAtomic'),
    });
    return {
      chainId: tokIn.chainId,
      subVenue: `uniswap_v3_rpc:${fee}`,
      to: UNISWAP_V3_ROUTER02_ETH,
      data,
      value: tokIn.isNative ? amtIn : 0n,
      gasLimit: 320000n,
      approvalAddress: tokIn.isNative ? null : UNISWAP_V3_ROUTER02_ETH,
      expectedOutAtomic: BigInt(q.amountOutAtomic),
    };
  }

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    slippageBps = 100,
    wallet,
    recipientAddress = null,
    txParams = {},
    broadcaster = null,
  }) {
    if (!wallet || !(wallet.privKey32 || wallet.secretKeyHex || wallet.privKeyHex)) {
      throw new Error(`${this.name}: EVM wallet with privKey32/privKeyHex required`);
    }
    const priv = wallet.privKey32 || wallet.secretKeyHex || wallet.privKeyHex;
    const ew = deriveEvmWalletFromPrivKey(priv);
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');
    const tokIn = this._resolveToken(inputAsset);

    const builtTx = await this.buildSwapTx({
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      minOutAtomic: minOut,
      slippageBps,
      senderAddress: ew.address,
      recipientAddress: recipientAddress || ew.address,
    });
    if (builtTx.expectedOutAtomic < minOut) {
      throw new Error(`${this.name}: expectedOut ${builtTx.expectedOutAtomic} < minOut ${minOut}`);
    }

    const chainId = builtTx.chainId;
    const useLegacy = chainId === 50 || chainId === 295 || txParams.type === 0;
    let nonce = txParams.nonce !== undefined ? BigInt(txParams.nonce) : BigInt(await this._ethRpc(chainId, 'eth_getTransactionCount', [ew.address, 'pending']));
    let gasPrice = txParams.gasPrice !== undefined ? BigInt(txParams.gasPrice) : null;
    let maxFeePerGas = txParams.maxFeePerGas !== undefined ? BigInt(txParams.maxFeePerGas) : null;
    let maxPriorityFeePerGas = txParams.maxPriorityFeePerGas !== undefined ? BigInt(txParams.maxPriorityFeePerGas) : null;

    if (useLegacy) {
      if (gasPrice === null) gasPrice = BigInt(await this._ethRpc(chainId, 'eth_gasPrice', []));
    } else if (maxFeePerGas === null) {
      const gp = BigInt(await this._ethRpc(chainId, 'eth_gasPrice', []));
      maxPriorityFeePerGas = maxPriorityFeePerGas ?? (gp / 10n > 1_000_000_000n ? gp / 10n : 1_000_000_000n);
      maxFeePerGas = gp * 2n + maxPriorityFeePerGas;
    }

    const sendRaw = async (signed) => {
      if (typeof broadcaster === 'function') return broadcaster(signed);
      if (broadcaster && typeof broadcaster.broadcastTx === 'function') return broadcaster.broadcastTx(signed.rawHex, signed.txHash);
      const txHash = await this._ethRpc(chainId, 'eth_sendRawTransaction', [signed.rawHex]);
      return { ok: true, txid: txHash || signed.txHash };
    };

    let approveTxid = null;
    if (!tokIn.isNative && builtTx.approvalAddress) {
      let currentAllowance = 0n;
      if (txParams.skipAllowanceCheck !== true) {
        const allowHex = await this._ethRpc(chainId, 'eth_call', [
          { to: tokIn.address, data: encodeErc20Allowance(ew.address, builtTx.approvalAddress) },
          'latest',
        ]).catch(() => '0x0');
        currentAllowance = decodeUint256Hex(allowHex, 0);
      }
      if (currentAllowance < amtIn) {
        const signedApprove = signEvmTransaction({
          chainId,
          nonce,
          to: tokIn.address,
          value: 0n,
          data: encodeErc20Approve(builtTx.approvalAddress, amtIn),
          gasLimit: 75000n,
          ...(useLegacy ? { type: 0, gasPrice } : { type: 2, maxFeePerGas, maxPriorityFeePerGas }),
          privKey32: ew.privKey32,
        });
        await sendRaw(signedApprove);
        approveTxid = signedApprove.txHash;
        nonce += 1n;
      }
    }

    const signedSwap = signEvmTransaction({
      chainId,
      nonce,
      to: builtTx.to,
      value: builtTx.value,
      data: builtTx.data,
      gasLimit: txParams.gasLimit ? BigInt(txParams.gasLimit) : builtTx.gasLimit,
      ...(useLegacy ? { type: 0, gasPrice } : { type: 2, maxFeePerGas, maxPriorityFeePerGas }),
      privKey32: ew.privKey32,
    });
    const broadcastRes = await sendRaw(signedSwap);

    return {
      ok: true,
      venue: this.name,
      subVenue: builtTx.subVenue,
      chainId,
      txid: signedSwap.txHash,
      rawHex: signedSwap.rawHex,
      approveTxid,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: builtTx.expectedOutAtomic,
      broadcastRes,
    };
  }
}

const DEFAULT_LIFI_ASSETS = {
  ETH: { chainId: '1', chain: 'ETH', token: '0x0000000000000000000000000000000000000000', kind: 'evm', isNative: true },
  QNT: { chainId: '1', chain: 'ETH', token: '0x4a220e6096b25eadb88358cb44068a3248254675', kind: 'evm', isNative: false },
  LINK: { chainId: '1', chain: 'ETH', token: '0x514910771af9ca656af840dff83e8264ecf986ca', kind: 'evm', isNative: false },
  ONDO: { chainId: '1', chain: 'ETH', token: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', kind: 'evm', isNative: false },
  WLFI: { chainId: '1', chain: 'ETH', token: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', kind: 'evm', isNative: false },
  AVAX: { chainId: '43114', chain: 'AVAX', token: '0x0000000000000000000000000000000000000000', kind: 'evm', isNative: true },
  FLR: { chainId: '14', chain: 'FLR', token: '0x0000000000000000000000000000000000000000', kind: 'evm', isNative: true },
  XDC: { chainId: '50', chain: 'XDC', token: '0x0000000000000000000000000000000000000000', kind: 'evm', isNative: true },
  SOL: { chainId: '1151111081099710', chain: 'SOL', token: '11111111111111111111111111111111', kind: 'svm', isNative: true },
  USDC_SOL: { chainId: '1151111081099710', chain: 'SOL', token: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', kind: 'svm', isNative: false },
  EURC_SOL: { chainId: '1151111081099710', chain: 'SOL', token: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr', kind: 'svm', isNative: false },
  ZBCN: { chainId: '1151111081099710', chain: 'SOL', token: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU', kind: 'svm', isNative: false },
  SUI: { chainId: '9270000000000000', chain: 'SUI', token: '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI', kind: 'sui', isNative: true },
  BTC: { chainId: '20000000000001', chain: 'BTC', token: 'bitcoin', kind: 'utxo', isNative: true },
};

/**
 * LI.FI Decentralized Cross-Chain Aggregator Venue (StargateV2, Mayan CCTP, Relay Depository,
 * Layerswap, Across). Unauthenticated `https://li.quest/v1/quote` + `/v1/status`.
 */
class LifiCrossChainVenue {
  constructor({
    baseUrl = 'https://li.quest',
    assetMap = {},
    rpcUrlsByChainId = {},
    solanaRpcUrl = 'https://api.mainnet-beta.solana.com',
    suiRpcUrl = 'https://fullnode.mainnet.sui.io:443',
    config = {},
    timeoutMs = 10000,
    httpTransport = null,
  } = {}) {
    this.name = 'lifi_crosschain';
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.assetMap = { ...DEFAULT_LIFI_ASSETS, ...assetMap };
    this.rpcUrlsByChainId = { ...DEFAULT_EVM_RPCS, ...rpcUrlsByChainId };
    this.solanaRpcUrl = solanaRpcUrl;
    this.suiRpcUrl = suiRpcUrl;
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  supportsPair(inputAsset, outputAsset) {
    if (inputAsset === outputAsset) return false;
    const a = this.assetMap[inputAsset];
    const b = this.assetMap[outputAsset];
    return Boolean(a && b && a.chainId !== b.chainId);
  }

  async quoteAssetPair({
    inputAsset,
    outputAsset,
    amountInAtomic,
    slippageBps = 100,
    fromAddress = null,
    toAddress = null,
    allowRouteFallback = true,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const src = this.assetMap[inputAsset];
    const dst = this.assetMap[outputAsset];
    const rawFrom = fromAddress || DEFAULT_CHAIN_PROBE_ADDRESSES[src.chain] || DEFAULT_CHAIN_PROBE_ADDRESSES.ETH;
    const rawTo = toAddress || DEFAULT_CHAIN_PROBE_ADDRESSES[dst.chain] || DEFAULT_CHAIN_PROBE_ADDRESSES.ETH;
    const resolvedFrom = src.chain === 'XDC' ? String(rawFrom).replace(/^xdc/i, '0x') : rawFrom;
    const resolvedTo = dst.chain === 'XDC' ? String(rawTo).replace(/^xdc/i, '0x') : rawTo;
    const slippageStr = (Math.max(10, Number(slippageBps)) / 10000).toFixed(4);

    const qs = new URLSearchParams({
      fromChain: src.chainId,
      toChain: dst.chainId,
      fromToken: src.token,
      toToken: dst.token,
      fromAmount: amtIn.toString(),
      fromAddress: resolvedFrom,
      toAddress: resolvedTo,
      slippage: slippageStr,
    });

    let resp = null;
    let quoteErr = null;
    try {
      resp = await this.httpTransport(`${this.baseUrl}/v1/quote?${qs.toString()}`, {
        method: 'GET',
        timeoutMs: this.timeoutMs,
      });
    } catch (err) {
      quoteErr = err;
    }

    let outStr = resp?.estimate?.toAmount;
    let bridgeTool = resp?.tool || null;
    let approvalAddress = resp?.estimate?.approvalAddress || null;
    let transactionRequest = resp?.transactionRequest || null;
    let rawQuote = resp;

    if ((!outStr || !/^\d+$/.test(String(outStr))) && allowRouteFallback) {
      try {
        const advResp = await this.httpTransport(`${this.baseUrl}/v1/advanced/routes`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: {
            fromChainId: Number(src.chainId),
            toChainId: Number(dst.chainId),
            fromTokenAddress: src.token,
            toTokenAddress: dst.token,
            fromAmount: amtIn.toString(),
            ...(fromAddress ? { fromAddress: resolvedFrom } : {}),
            ...(toAddress ? { toAddress: resolvedTo } : {}),
            options: { slippage: Number(slippageStr) },
          },
          timeoutMs: this.timeoutMs,
        });
        const route0 = advResp?.routes?.[0] || null;
        if (route0?.toAmount && /^\d+$/.test(String(route0.toAmount))) {
          outStr = route0.toAmount;
          bridgeTool = route0.steps?.[0]?.tool || null;
          approvalAddress = route0.steps?.[0]?.estimate?.approvalAddress || null;
          transactionRequest = route0.steps?.[0]?.transactionRequest || null;
          rawQuote = route0;
          if (!transactionRequest && route0.steps?.[0] && fromAddress && toAddress) {
            const stepPayload = {
              ...route0.steps[0],
              action: { ...(route0.steps[0].action || {}), fromAddress: resolvedFrom, toAddress: resolvedTo },
            };
            const stepTx = await this.httpTransport(`${this.baseUrl}/v1/advanced/stepTransaction`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: stepPayload,
              timeoutMs: this.timeoutMs,
            }).catch(() => null);
            if (stepTx?.transactionRequest) {
              transactionRequest = stepTx.transactionRequest;
              approvalAddress = stepTx.estimate?.approvalAddress || approvalAddress;
            }
          }
        }
      } catch {
        // preserve original quoteErr if route fallback also fails
      }
    }

    if (!outStr || !/^\d+$/.test(String(outStr))) {
      return { ok: false, venue: this.name, reason: resp?.message || quoteErr?.message || 'no_lifi_quote_out' };
    }
    const outAtomic = BigInt(outStr);
    if (outAtomic <= 0n) return { ok: false, venue: this.name, reason: 'zero_output' };

    return {
      ok: true,
      venue: this.name,
      bridgeTool,
      fromChainId: src.chainId,
      toChainId: dst.chainId,
      originKind: src.kind,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      approvalAddress,
      transactionRequest,
      depositAddress: src.kind === 'utxo' ? (transactionRequest?.to || null) : null,
      route: [inputAsset, outputAsset],
      legs: [{
        venue: this.name,
        bridgeTool,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: outAtomic.toString(),
      }],
      rawQuote,
    };
  }

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    slippageBps = 100,
    wallet = null,
    recipientAddress,
    refundAddress = null,
    deliveryExecutor = null,
    txParams = {},
    broadcaster = null,
    pollSettlement = false,
    pollIntervalMs = 2500,
    pollTimeoutMs = 120000,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    if (!recipientAddress) throw new Error(`${this.name}: recipientAddress required`);
    const src = this.assetMap[inputAsset];
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');

    let fromAddress = refundAddress || wallet?.address || null;
    if (!fromAddress && wallet && (wallet.privKey32 || wallet.secretKeyHex || wallet.privKeyHex)) {
      const pk = wallet.privKey32 || wallet.secretKeyHex || wallet.privKeyHex;
      if (src.kind === 'evm') fromAddress = deriveEvmWalletFromPrivKey(pk).address;
      else if (src.kind === 'svm') fromAddress = solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.isBuffer(pk) ? pk : Buffer.from(pk, 'hex'))));
      else if (src.kind === 'sui') fromAddress = deriveMoveWalletFromPrivKey(pk, 'SUI').address;
    }
    if (!fromAddress) throw new Error(`${this.name}: origin sender/refundAddress required`);

    const quote = await this.quoteAssetPair({
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      slippageBps,
      fromAddress,
      toAddress: recipientAddress,
      allowRouteFallback: true,
    });
    if (!quote.ok) throw new Error(`${this.name}: live quote failed (${quote.reason})`);
    if (BigInt(quote.amountOutAtomic) < minOut) {
      throw new Error(`${this.name}: quote output ${quote.amountOutAtomic} < minOut ${minOut}`);
    }
    const tr = quote.transactionRequest;
    if (!tr) throw new Error(`${this.name}: missing transactionRequest in quote`);

    let inboundTxid = null;
    let broadcastRes = null;

    if (src.kind === 'evm') {
      const pk = wallet?.privKey32 || wallet?.secretKeyHex || wallet?.privKeyHex;
      if (!pk) throw new Error(`${this.name}: EVM wallet required for ${inputAsset}`);
      const ew = deriveEvmWalletFromPrivKey(pk);
      const cid = Number(tr.chainId || src.chainId);
      const rpcUrl = this.rpcUrlsByChainId[cid];
      const ethRpc = async (method, params) => {
        const r = await this.httpTransport(rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method, params },
          timeoutMs: this.timeoutMs,
        });
        if (r?.error) throw new Error(r.error.message || JSON.stringify(r.error));
        return r?.result;
      };
      let nonce = txParams.nonce !== undefined ? BigInt(txParams.nonce) : BigInt(await ethRpc('eth_getTransactionCount', [ew.address, 'pending']));
      const gp = txParams.gasPrice !== undefined ? BigInt(txParams.gasPrice) : BigInt(await ethRpc('eth_gasPrice', []));
      const maxPrio = txParams.maxPriorityFeePerGas !== undefined ? BigInt(txParams.maxPriorityFeePerGas) : (gp / 10n > 1_000_000_000n ? gp / 10n : 1_000_000_000n);
      const maxFee = txParams.maxFeePerGas !== undefined ? BigInt(txParams.maxFeePerGas) : gp * 2n + maxPrio;

      const sendRaw = async (signed) => {
        if (typeof broadcaster === 'function') return broadcaster(signed);
        if (broadcaster && typeof broadcaster.broadcastTx === 'function') return broadcaster.broadcastTx(signed.rawHex, signed.txHash);
        const h = await ethRpc('eth_sendRawTransaction', [signed.rawHex]);
        return { ok: true, txid: h || signed.txHash };
      };

      if (!src.isNative && quote.approvalAddress) {
        const allowHex = txParams.skipAllowanceCheck
          ? '0x0'
          : await ethRpc('eth_call', [{ to: src.token, data: encodeErc20Allowance(ew.address, quote.approvalAddress) }, 'latest']).catch(() => '0x0');
        if (decodeUint256Hex(allowHex, 0) < amtIn) {
          const appr = signEvmTransaction({
            chainId: cid,
            nonce,
            to: src.token,
            value: 0n,
            data: encodeErc20Approve(quote.approvalAddress, amtIn),
            gasLimit: 75000n,
            maxFeePerGas: maxFee,
            maxPriorityFeePerGas: maxPrio,
            privKey32: ew.privKey32,
          });
          await sendRaw(appr);
          nonce += 1n;
        }
      }

      const signed = signEvmTransaction({
        chainId: cid,
        nonce,
        to: tr.to,
        value: BigInt(tr.value || 0),
        data: tr.data || '0x',
        gasLimit: BigInt(txParams.gasLimit || tr.gasLimit || 450000),
        maxFeePerGas: maxFee,
        maxPriorityFeePerGas: maxPrio,
        privKey32: ew.privKey32,
      });
      broadcastRes = await sendRaw(signed);
      inboundTxid = signed.txHash;
    } else if (src.kind === 'svm') {
      const pk = wallet?.privKey32 || wallet?.secretKeyHex || wallet?.privKeyHex;
      if (!pk) throw new Error(`${this.name}: Solana wallet required for ${inputAsset}`);
      const signed = signSolanaWireTransaction({
        wireBase64: tr.data,
        signerPriv32: pk,
        requireFeePayer: true,
      });
      if (typeof broadcaster === 'function') broadcastRes = await broadcaster(signed);
      else if (broadcaster && typeof broadcaster.broadcastTx === 'function') broadcastRes = await broadcaster.broadcastTx(signed.signedBase64, signed.txid);
      else {
        const rpcRes = await this.httpTransport(this.solanaRpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method: 'sendTransaction', params: [signed.signedBase64, { encoding: 'base64', skipPreflight: false, preflightCommitment: 'confirmed' }] },
          timeoutMs: this.timeoutMs,
        });
        if (rpcRes?.error) throw new Error(rpcRes.error.message || JSON.stringify(rpcRes.error));
        broadcastRes = { ok: true, txid: rpcRes?.result || signed.txid };
      }
      inboundTxid = signed.txid;
    } else if (src.kind === 'sui') {
      const pk = wallet?.privKey32 || wallet?.secretKeyHex || wallet?.privKeyHex;
      if (!pk) throw new Error(`${this.name}: Sui wallet required for SUI`);
      const signed = signMoveTransactionBytes({ txBytesBase64OrBuf: tr.data, privKey32: pk });
      if (typeof broadcaster === 'function') broadcastRes = await broadcaster(signed);
      else if (broadcaster && typeof broadcaster.broadcastTx === 'function') broadcastRes = await broadcaster.broadcastTx(signed, signed.txDigest);
      else {
        const rpcRes = await this.httpTransport(this.suiRpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method: 'sui_executeTransactionBlock', params: [signed.txBytesBase64, [signed.serializedSignatureBase64], { showEffects: true }] },
          timeoutMs: this.timeoutMs,
        });
        if (rpcRes?.error) throw new Error(rpcRes.error.message || JSON.stringify(rpcRes.error));
        broadcastRes = { ok: true, txid: rpcRes?.result?.digest || signed.txDigest };
      }
      inboundTxid = signed.txDigest;
    } else if (src.kind === 'utxo') {
      if (!deliveryExecutor || typeof deliveryExecutor.sendL1Transfer !== 'function') {
        throw new Error(`${this.name}: deliveryExecutor required for BTC origin`);
      }
      const sent = await deliveryExecutor.sendL1Transfer({
        asset: inputAsset,
        chain: 'BTC',
        destAddr: tr.to,
        amountAtomic: BigInt(tr.value || amtIn),
        wallet,
        txParams,
      });
      inboundTxid = sent.txid;
      broadcastRes = sent.broadcastRes;
    }

    let status = 'PENDING';
    let receivingTxHash = null;
    if (pollSettlement && inboundTxid) {
      const deadline = Date.now() + Number(pollTimeoutMs);
      while (Date.now() < deadline) {
        const stQs = new URLSearchParams({
          txHash: inboundTxid,
          fromChain: quote.fromChainId,
          toChain: quote.toChainId,
          ...(quote.bridgeTool ? { bridge: quote.bridgeTool } : {}),
        });
        const st = await this.httpTransport(`${this.baseUrl}/v1/status?${stQs.toString()}`, {
          method: 'GET',
          timeoutMs: this.timeoutMs,
        }).catch(() => null);
        if (st?.status) {
          status = String(st.status).toUpperCase();
          receivingTxHash = st?.receiving?.txHash || null;
          if (status === 'DONE' || status === 'FAILED') break;
        }
        await sleep(Math.max(50, Number(pollIntervalMs)));
      }
    }

    return {
      ok: status !== 'FAILED',
      venue: this.name,
      bridgeTool: quote.bridgeTool,
      inboundTxid,
      receivingTxHash,
      status,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: BigInt(quote.amountOutAtomic),
      broadcastRes,
    };
  }
}

const DEFAULT_SKIP_GO_ASSETS = {
  ATOM: { chainId: 'cosmoshub-4', denom: 'uatom', kind: 'cosmos', chain: 'ATOM' },
  ETH: { chainId: '1', denom: 'ethereum-native', kind: 'evm', chain: 'ETH' },
  LINK: { chainId: '1', denom: '0x514910771af9ca656af840dff83e8264ecf986ca', kind: 'evm', chain: 'ETH' },
  AVAX: { chainId: '43114', denom: 'avalanche-native', kind: 'evm', chain: 'AVAX' },
  SOL: { chainId: 'solana', denom: 'solana-native', kind: 'svm', chain: 'SOL' },
  USDC_SOL: { chainId: 'solana', denom: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', kind: 'svm', chain: 'SOL' },
};

const SKIP_COSMOS_HRP_BY_CHAIN_ID = {
  'cosmoshub-4': 'cosmos',
  'osmosis-1': 'osmo',
  'noble-1': 'noble',
  'axelar-dojo-1': 'axelar',
  'neutron-1': 'neutron',
  'stride-1': 'stride',
  'celestia': 'celestia',
  'kaiyo-1': 'kujira',
  'dydx-mainnet-1': 'dydx',
  'phoenix-1': 'terra',
  'stargaze-1': 'stars',
  'juno-1': 'juno',
  'akashnet-2': 'akash',
};

/**
 * Skip Go Cosmos IBC + Osmosis DEX Cross-Chain Venue (`ATOM <-> ETH/AVAX/SOL/USDC_SOL/LINK`).
 */
class SkipGoCosmosVenue {
  constructor({
    baseUrl = 'https://api.skip.build',
    cosmosLcdUrl = 'https://cosmos-rest.publicnode.com',
    rpcUrlsByChainId = {},
    solanaRpcUrl = 'https://api.mainnet-beta.solana.com',
    assetMap = {},
    config = {},
    timeoutMs = 10000,
    httpTransport = null,
  } = {}) {
    this.name = 'skip_go';
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.cosmosLcdUrl = String(cosmosLcdUrl).replace(/\/+$/, '');
    this.rpcUrlsByChainId = { ...DEFAULT_EVM_RPCS, ...rpcUrlsByChainId };
    this.solanaRpcUrl = solanaRpcUrl;
    this.assetMap = { ...DEFAULT_SKIP_GO_ASSETS, ...assetMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  supportsPair(inputAsset, outputAsset) {
    if (inputAsset === outputAsset) return false;
    const a = this.assetMap[inputAsset];
    const b = this.assetMap[outputAsset];
    if (!a || !b) return false;
    // Focus Skip Go on routes involving Cosmos IBC (`ATOM`)
    return a.kind === 'cosmos' || b.kind === 'cosmos';
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const src = this.assetMap[inputAsset];
    const dst = this.assetMap[outputAsset];
    const resp = await this.httpTransport(`${this.baseUrl}/v2/fungible/route`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: {
        source_asset_denom: src.denom,
        source_asset_chain_id: src.chainId,
        dest_asset_denom: dst.denom,
        dest_asset_chain_id: dst.chainId,
        amount_in: amtIn.toString(),
        allow_multi_tx: false,
        smart_relay: true,
        allow_unsafe: false,
      },
      timeoutMs: this.timeoutMs,
    });
    const outStr = resp?.amount_out;
    if (!outStr || !/^\d+$/.test(String(outStr))) {
      return { ok: false, venue: this.name, reason: resp?.message || 'no_skip_go_route' };
    }
    const outAtomic = BigInt(outStr);
    if (outAtomic <= 0n) return { ok: false, venue: this.name, reason: 'zero_output' };

    return {
      ok: true,
      venue: this.name,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      requiredChainAddresses: resp.required_chain_addresses || [],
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

  buildAddressListForRoute(requiredChainIds, { cosmosAddress, evmAddress, solanaAddress }) {
    return (requiredChainIds || []).map((cid) => {
      const s = String(cid);
      if (s === 'solana') return solanaAddress || DEFAULT_CHAIN_PROBE_ADDRESSES.SOL;
      if (/^\d+$/.test(s)) return evmAddress || DEFAULT_CHAIN_PROBE_ADDRESSES.ETH;
      const hrp = SKIP_COSMOS_HRP_BY_CHAIN_ID[s] || s.split('-')[0].replace(/[^a-z]/g, '') || 'cosmos';
      const baseCosmos = cosmosAddress || DEFAULT_CHAIN_PROBE_ADDRESSES.ATOM;
      return convertCosmosAddressPrefix(baseCosmos, hrp);
    });
  }

  async buildMsgs({ routeResp, cosmosAddress, evmAddress, solanaAddress, slippageBps = 100 }) {
    const addressList = this.buildAddressListForRoute(routeResp.required_chain_addresses, {
      cosmosAddress,
      evmAddress,
      solanaAddress,
    });
    return this.httpTransport(`${this.baseUrl}/v2/fungible/msgs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: {
        source_asset_denom: routeResp.source_asset_denom,
        source_asset_chain_id: routeResp.source_asset_chain_id,
        dest_asset_denom: routeResp.dest_asset_denom,
        dest_asset_chain_id: routeResp.dest_asset_chain_id,
        amount_in: routeResp.amount_in,
        amount_out: routeResp.amount_out,
        address_list: addressList,
        operations: routeResp.operations,
        slippage_tolerance_percent: (Math.max(10, Number(slippageBps)) / 100).toFixed(2),
      },
      timeoutMs: this.timeoutMs,
    });
  }

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    slippageBps = 100,
    wallet,
    recipientAddress,
    refundAddress = null,
    txParams = {},
    broadcaster = null,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');
    const src = this.assetMap[inputAsset];
    const dst = this.assetMap[outputAsset];

    const quote = await this.quoteAssetPair({ inputAsset, outputAsset, amountInAtomic: amtIn });
    if (!quote.ok) throw new Error(`${this.name}: route failed (${quote.reason})`);
    if (BigInt(quote.amountOutAtomic) < minOut) {
      throw new Error(`${this.name}: quote output ${quote.amountOutAtomic} < minOut ${minOut}`);
    }

    const pk = wallet?.privKey32 || wallet?.secretKeyHex || wallet?.privKeyHex;
    if (!pk) throw new Error(`${this.name}: wallet with privKey32 required`);
    const cosmosAddress = src.kind === 'cosmos'
      ? (wallet.address || deriveCosmosWalletFromPrivKey(pk, 'cosmos').address)
      : (dst.kind === 'cosmos' ? recipientAddress : DEFAULT_CHAIN_PROBE_ADDRESSES.ATOM);
    const evmAddress = src.kind === 'evm'
      ? (wallet.address || deriveEvmWalletFromPrivKey(pk).address)
      : (dst.kind === 'evm' ? recipientAddress : DEFAULT_CHAIN_PROBE_ADDRESSES.ETH);
    const solanaAddress = src.kind === 'svm'
      ? (wallet.address || solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.isBuffer(pk) ? pk : Buffer.from(pk, 'hex')))))
      : (dst.kind === 'svm' ? recipientAddress : DEFAULT_CHAIN_PROBE_ADDRESSES.SOL);

    const msgsResp = await this.buildMsgs({
      routeResp: quote.rawQuote,
      cosmosAddress,
      evmAddress,
      solanaAddress,
      slippageBps,
    });
    const firstMsg = msgsResp?.msgs?.[0];
    if (!firstMsg) throw new Error(`${this.name}: /v2/fungible/msgs returned no executable messages`);

    if (firstMsg.multi_chain_msg) {
      let accountNumber = txParams.accountNumber !== undefined ? BigInt(txParams.accountNumber) : null;
      let sequence = txParams.sequence !== undefined ? BigInt(txParams.sequence) : null;
      if (accountNumber === null || sequence === null) {
        const accRes = await this.httpTransport(`${this.cosmosLcdUrl}/cosmos/auth/v1beta1/accounts/${encodeURIComponent(cosmosAddress)}`, {
          method: 'GET',
          timeoutMs: this.timeoutMs,
        });
        const acc = accRes?.account?.base_account || accRes?.account || {};
        accountNumber = BigInt(acc.account_number || 0);
        sequence = BigInt(acc.sequence || 0);
      }
      const parsedMsg = parseSkipGoCosmosMsg(firstMsg.multi_chain_msg);
      const signed = buildAndSignCosmosTx({
        messages: [parsedMsg],
        chainId: firstMsg.multi_chain_msg.chain_id || 'cosmoshub-4',
        accountNumber,
        sequence,
        gasLimit: Number(txParams.gasLimit || 350000),
        feeAmount: txParams.feeAmount || [{ denom: 'uatom', amount: '9000' }],
        privKey32: pk,
      });
      let broadcastRes = null;
      if (typeof broadcaster === 'function') broadcastRes = await broadcaster(signed);
      else if (broadcaster && typeof broadcaster.broadcastTx === 'function') broadcastRes = await broadcaster.broadcastTx(signed.txBytesBase64, signed.txHash);
      else {
        broadcastRes = await this.httpTransport(`${this.cosmosLcdUrl}/cosmos/tx/v1beta1/txs`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { tx_bytes: signed.txBytesBase64, mode: 'BROADCAST_MODE_SYNC' },
          timeoutMs: this.timeoutMs,
        });
      }
      return {
        ok: true,
        venue: this.name,
        txid: signed.txHash,
        txBytesBase64: signed.txBytesBase64,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn,
        expectedOutAtomic: BigInt(quote.amountOutAtomic),
        broadcastRes,
      };
    }

    if (firstMsg.evm_tx) {
      const evmTx = firstMsg.evm_tx;
      const cid = Number(evmTx.chain_id || src.chainId);
      const ew = deriveEvmWalletFromPrivKey(pk);
      const rpcUrl = this.rpcUrlsByChainId[cid];
      const ethRpc = async (method, params) => {
        const r = await this.httpTransport(rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method, params },
          timeoutMs: this.timeoutMs,
        });
        if (r?.error) throw new Error(r.error.message || JSON.stringify(r.error));
        return r?.result;
      };
      const nonce = txParams.nonce !== undefined ? BigInt(txParams.nonce) : BigInt(await ethRpc('eth_getTransactionCount', [ew.address, 'pending']));
      const gp = txParams.gasPrice !== undefined ? BigInt(txParams.gasPrice) : BigInt(await ethRpc('eth_gasPrice', []));
      const signed = signEvmTransaction({
        chainId: cid,
        nonce,
        to: evmTx.to,
        value: BigInt(evmTx.value || 0),
        data: evmTx.data?.startsWith('0x') ? evmTx.data : `0x${evmTx.data || ''}`,
        gasLimit: BigInt(txParams.gasLimit || 450000),
        maxFeePerGas: gp * 2n,
        maxPriorityFeePerGas: gp / 10n > 1_000_000_000n ? gp / 10n : 1_000_000_000n,
        privKey32: ew.privKey32,
      });
      const broadcastRes = typeof broadcaster === 'function'
        ? await broadcaster(signed)
        : (broadcaster && typeof broadcaster.broadcastTx === 'function'
          ? await broadcaster.broadcastTx(signed.rawHex, signed.txHash)
          : { ok: true, txid: await ethRpc('eth_sendRawTransaction', [signed.rawHex]) });
      return {
        ok: true,
        venue: this.name,
        txid: signed.txHash,
        rawHex: signed.rawHex,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn,
        expectedOutAtomic: BigInt(quote.amountOutAtomic),
        broadcastRes,
      };
    }

    if (firstMsg.svm_tx?.tx) {
      const signed = signSolanaWireTransaction({ wireBase64: firstMsg.svm_tx.tx, signerPriv32: pk, requireFeePayer: true });
      const broadcastRes = typeof broadcaster === 'function'
        ? await broadcaster(signed)
        : (broadcaster && typeof broadcaster.broadcastTx === 'function'
          ? await broadcaster.broadcastTx(signed.signedBase64, signed.txid)
          : await this.httpTransport(this.solanaRpcUrl, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: { jsonrpc: '2.0', id: 1, method: 'sendTransaction', params: [signed.signedBase64, { encoding: 'base64' }] },
              timeoutMs: this.timeoutMs,
            }));
      return {
        ok: true,
        venue: this.name,
        txid: signed.txid,
        signedBase64: signed.signedBase64,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn,
        expectedOutAtomic: BigInt(quote.amountOutAtomic),
        broadcastRes,
      };
    }

    throw new Error(`${this.name}: unsupported Skip Go message payload`);
  }
}

const DEFAULT_ALGORAND_ASAS = {
  ALGO: 0,
  USDC_ALGO: 31566704,
};

/**
 * Algorand Vestige v4 Native DEX Aggregator Venue (`ALGO <-> USDC_ALGO` across Tinyman/Pact/Folks).
 */
class AlgorandVestigeDexVenue {
  constructor({
    baseUrl = 'https://api.vestigelabs.org',
    algodUrl = 'https://mainnet-api.algonode.cloud',
    asaMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = 'algorand_vestige';
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.algodUrl = String(algodUrl).replace(/\/+$/, '');
    this.asaMap = { ...DEFAULT_ALGORAND_ASAS, ...asaMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  _resolveAsa(asset) {
    if (this.asaMap[asset] !== undefined) return Number(this.asaMap[asset]);
    const cfg = this.config?.assets?.[asset];
    if (cfg && String(cfg.chain || '').toUpperCase() === 'ALGO') {
      return cfg.asaId !== undefined && cfg.asaId !== null ? Number(cfg.asaId) : 0;
    }
    return null;
  }

  supportsPair(inputAsset, outputAsset) {
    return inputAsset !== outputAsset && this._resolveAsa(inputAsset) !== null && this._resolveAsa(outputAsset) !== null;
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const fromAsa = this._resolveAsa(inputAsset);
    const toAsa = this._resolveAsa(outputAsset);
    const qs = new URLSearchParams({
      network_id: '0',
      from_asa: String(fromAsa),
      to_asa: String(toAsa),
      amount: amtIn.toString(),
      mode: 'sef',
    });
    const resp = await this.httpTransport(`${this.baseUrl}/swap/v4?${qs.toString()}`, {
      method: 'GET',
      timeoutMs: this.timeoutMs,
    });
    const rawOut = resp?.amount_out;
    if (rawOut === undefined || rawOut === null || !/^\d+$/.test(String(rawOut))) {
      return { ok: false, venue: this.name, reason: 'no_vestige_amount_out' };
    }
    const outAtomic = BigInt(rawOut);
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

  async buildSwapTxGroup({ rawQuote, senderAddress, slippageBps = 100 }) {
    const slipFrac = (Math.max(10, Number(slippageBps)) / 10000).toFixed(4);
    const qs = new URLSearchParams({ sender: senderAddress, slippage: slipFrac });
    const txns = await this.httpTransport(`${this.baseUrl}/swap/v4/transactions?${qs.toString()}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: rawQuote,
      timeoutMs: this.timeoutMs,
    });
    if (!Array.isArray(txns) || txns.length === 0) {
      throw new Error(`${this.name}: /swap/v4/transactions returned empty group`);
    }
    return txns;
  }

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    slippageBps = 100,
    wallet,
    rawQuote = null,
    broadcaster = null,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    const pk = wallet?.privKey32 || wallet?.secretKeyHex || wallet?.privKeyHex;
    if (!pk) throw new Error(`${this.name}: Algorand wallet with privKey32 required`);
    const aw = deriveAlgorandWalletFromPrivKey(pk);
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');

    let quoteBody = rawQuote;
    let expectedOut = minOut;
    if (!quoteBody) {
      const q = await this.quoteAssetPair({ inputAsset, outputAsset, amountInAtomic: amtIn });
      if (!q.ok) throw new Error(`${this.name}: quote failed (${q.reason})`);
      if (BigInt(q.amountOutAtomic) < minOut) {
        throw new Error(`${this.name}: quoted output ${q.amountOutAtomic} < minOut ${minOut}`);
      }
      quoteBody = q.rawQuote;
      expectedOut = BigInt(q.amountOutAtomic);
    }

    const txns = await this.buildSwapTxGroup({ rawQuote: quoteBody, senderAddress: aw.address, slippageBps });
    const signed = signAlgorandAtomicTxGroup({ txns, privKey32: aw.privKey32, signerAddress: aw.address });

    let broadcastRes = null;
    if (typeof broadcaster === 'function') {
      broadcastRes = await broadcaster(signed);
    } else if (broadcaster && typeof broadcaster.broadcastTx === 'function') {
      broadcastRes = await broadcaster.broadcastTx(signed.signedGroupBytes, signed.primaryTxid);
    } else {
      const rawRes = await httpRequest(`${this.algodUrl}/v2/transactions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-binary', Accept: 'application/json' },
        body: signed.signedGroupBytes,
        timeoutMs: this.timeoutMs,
      });
      if (rawRes.statusCode < 200 || rawRes.statusCode >= 300) {
        throw new Error(`${this.name}: Algod broadcast HTTP ${rawRes.statusCode}: ${String(rawRes.text || '').slice(0, 140)}`);
      }
      broadcastRes = JSON.parse(rawRes.text || '{}');
    }

    return {
      ok: true,
      venue: this.name,
      txid: broadcastRes?.txId || signed.primaryTxid,
      txids: signed.txids,
      signedGroupBase64: signed.signedGroupBase64,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: expectedOut,
      broadcastRes,
    };
  }
}

const DEFAULT_MINSWAP_TOKENS = {
  ADA: 'lovelace',
  NIGHT: '0691b2fecca1ac4f53cb6dfb00b7013e561d1f34403b957cbb5af1fa4e49474854',
};

/**
 * Cardano Minswap Native DEX Aggregator Venue (`ADA <-> NIGHT`).
 */
class CardanoMinswapDexVenue {
  constructor({
    baseUrl = 'https://agg-api.minswap.org',
    koiosUrl = 'https://api.koios.rest/api/v1',
    tokenMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = 'cardano_minswap';
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.koiosUrl = String(koiosUrl).replace(/\/+$/, '');
    this.tokenMap = { ...DEFAULT_MINSWAP_TOKENS, ...tokenMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  supportsPair(inputAsset, outputAsset) {
    return inputAsset !== outputAsset && Boolean(this.tokenMap[inputAsset]) && Boolean(this.tokenMap[outputAsset]);
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic, slippageBps = 100 }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const resp = await this.httpTransport(`${this.baseUrl}/aggregator/estimate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: {
        amount: amtIn.toString(),
        token_in: this.tokenMap[inputAsset],
        token_out: this.tokenMap[outputAsset],
        slippage: Math.max(0.1, Number(slippageBps) / 100),
        allow_multi_hops: true,
        amount_in_decimal: false,
      },
      timeoutMs: this.timeoutMs,
    });
    const outStr = resp?.amount_out;
    if (!outStr || !/^\d+$/.test(String(outStr))) {
      return { ok: false, venue: this.name, reason: resp?.message || 'no_minswap_amount_out' };
    }
    const outAtomic = BigInt(outStr);
    if (outAtomic <= 0n) return { ok: false, venue: this.name, reason: 'zero_output' };

    return {
      ok: true,
      venue: this.name,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      minAmountOutAtomic: resp.min_amount_out ? BigInt(resp.min_amount_out) : outAtomic,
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

  async buildUnsignedSwapTx({ estimateResp, senderAddress, slippageBps = 100 }) {
    const resp = await this.httpTransport(`${this.baseUrl}/aggregator/build-tx`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: {
        sender: senderAddress,
        min_amount_out: String(estimateResp.min_amount_out || estimateResp.amount_out),
        estimate: {
          amount: String(estimateResp.amount_in),
          token_in: estimateResp.token_in,
          token_out: estimateResp.token_out,
          slippage: Math.max(0.1, Number(slippageBps) / 100),
          paths: estimateResp.paths || [],
        },
        amount_in_decimal: false,
      },
      timeoutMs: this.timeoutMs,
    });
    if (!resp?.cbor) {
      throw new Error(`${this.name}: /aggregator/build-tx failed (${resp?.message || resp?.error || 'no cbor'})`);
    }
    return resp;
  }

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    slippageBps = 100,
    wallet,
    rawQuote = null,
    broadcaster = null,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    const pk = wallet?.privKey32 || wallet?.secretKeyHex || wallet?.privKeyHex;
    if (!pk) throw new Error(`${this.name}: Cardano wallet with privKey32 required`);
    const cw = deriveCardanoWalletFromPrivKey(pk);
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');

    let est = rawQuote;
    let expectedOut = minOut;
    if (!est) {
      const q = await this.quoteAssetPair({ inputAsset, outputAsset, amountInAtomic: amtIn, slippageBps });
      if (!q.ok) throw new Error(`${this.name}: estimate failed (${q.reason})`);
      if (BigInt(q.amountOutAtomic) < minOut) {
        throw new Error(`${this.name}: estimate ${q.amountOutAtomic} < minOut ${minOut}`);
      }
      est = q.rawQuote;
      expectedOut = BigInt(q.amountOutAtomic);
    }

    const built = await this.buildUnsignedSwapTx({ estimateResp: est, senderAddress: wallet.address || cw.address, slippageBps });
    const signed = signUnsignedCardanoTxCbor({ unsignedTxHexOrBuf: built.cbor, privKey32: cw.privKey32 });

    let broadcastRes = null;
    if (typeof broadcaster === 'function') {
      broadcastRes = await broadcaster(signed);
    } else if (broadcaster && typeof broadcaster.broadcastTx === 'function') {
      broadcastRes = await broadcaster.broadcastTx(signed.rawHex, signed.txid);
    } else {
      const rawRes = await httpRequest(`${this.koiosUrl}/submittx`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/cbor' },
        body: signed.rawCbor,
        timeoutMs: this.timeoutMs,
      });
      if (rawRes.statusCode < 200 || rawRes.statusCode >= 300) {
        throw new Error(`${this.name}: Koios submittx HTTP ${rawRes.statusCode}: ${String(rawRes.text || '').slice(0, 140)}`);
      }
      broadcastRes = { ok: true, txid: signed.txid, raw: rawRes.text };
    }

    return {
      ok: true,
      venue: this.name,
      txid: signed.txid,
      rawHex: signed.rawHex,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: expectedOut,
      broadcastRes,
    };
  }
}

const DEFAULT_CHAINFLIP_ASSETS = {
  DOT: { asset: 'dot.hub', decimals: 10 },
  BTC: { asset: 'btc.btc', decimals: 8 },
  ETH: { asset: 'eth.eth', decimals: 18 },
  SOL: { asset: 'sol.sol', decimals: 9 },
  USDC_SOL: { asset: 'usdc.sol', decimals: 6 },
};

/**
 * Chainflip Decentralized Cross-Chain AMM Venue (Stateless MCP JSON-RPC).
 * Covers DOT (`dot.hub`), BTC, ETH, SOL, USDC_SOL with fast graceful fallback when upstream halts.
 */
class ChainflipVenue {
  constructor({
    mcpUrl = 'https://chainflip-broker.io/mcp',
    assetMap = {},
    config = {},
    timeoutMs = 3500,
    httpReq = httpRequest,
  } = {}) {
    this.name = 'chainflip';
    this.mcpUrl = mcpUrl;
    this.assetMap = { ...DEFAULT_CHAINFLIP_ASSETS, ...assetMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpReq = httpReq;
  }

  supportsPair(inputAsset, outputAsset) {
    return inputAsset !== outputAsset && Boolean(this.assetMap[inputAsset]) && Boolean(this.assetMap[outputAsset]);
  }

  async _mcpToolCall(toolName, args = {}) {
    const res = await this.httpReq(this.mcpUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: toolName, arguments: args },
      }),
      timeoutMs: this.timeoutMs,
    });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new Error(`Chainflip MCP HTTP ${res.statusCode}`);
    }
    const text = String(res.text || '').trim();
    let rpc = null;
    if (text.startsWith('{')) {
      rpc = JSON.parse(text);
    } else {
      const dataLines = text.split('\n').filter((l) => l.startsWith('data:'));
      for (let i = dataLines.length - 1; i >= 0; i--) {
        const jsonPart = dataLines[i].slice(5).trim();
        if (jsonPart.startsWith('{')) {
          rpc = JSON.parse(jsonPart);
          break;
        }
      }
    }
    if (!rpc) throw new Error('Chainflip MCP unparseable response');
    if (rpc.error) throw new Error(rpc.error.message || 'Chainflip MCP RPC error');
    const contentText = rpc.result?.content?.[0]?.text;
    if (rpc.result?.isError) {
      throw new Error(contentText || 'Chainflip tool call error');
    }
    if (typeof contentText === 'string' && (contentText.trim().startsWith('{') || contentText.trim().startsWith('['))) {
      return JSON.parse(contentText);
    }
    return rpc.result?.structuredContent || contentText || rpc.result;
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };

    const src = this.assetMap[inputAsset];
    const dst = this.assetMap[outputAsset];
    try {
      const resp = await this._mcpToolCall('get_native_quotes', {
        sourceAsset: src.asset,
        destinationAsset: dst.asset,
        amount: amtIn.toString(),
      });
      const quotes = Array.isArray(resp) ? resp : (Array.isArray(resp?.quotes) ? resp.quotes : [resp]);
      let bestOut = 0n;
      let bestRaw = null;
      for (const q of quotes) {
        if (!q || typeof q !== 'object') continue;
        const egressRaw = q.egressAmount ?? q.egress_amount ?? q.estimatedOutput ?? q.output_amount;
        if (egressRaw === undefined || egressRaw === null) continue;
        const out = /^\d+$/.test(String(egressRaw))
          ? BigInt(egressRaw)
          : parseDecimalToAtomic(String(egressRaw), dst.decimals, { truncate: true });
        if (out > bestOut) {
          bestOut = out;
          bestRaw = q;
        }
      }
      if (bestOut <= 0n) return { ok: false, venue: this.name, reason: 'chainflip_unavailable_or_halted' };
      return {
        ok: true,
        venue: this.name,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn,
        amountOutAtomic: bestOut,
        route: [inputAsset, outputAsset],
        legs: [{
          venue: this.name,
          inputAsset,
          outputAsset,
          amountInAtomic: amtIn.toString(),
          amountOutAtomic: bestOut.toString(),
        }],
        rawQuote: bestRaw,
      };
    } catch (err) {
      return { ok: false, venue: this.name, reason: err?.message || 'chainflip_halted' };
    }
  }

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    recipientAddress,
    refundAddress,
    wallet = null,
    deliveryExecutor,
    txParams = {},
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const src = this.assetMap[inputAsset];
    const dst = this.assetMap[outputAsset];
    const started = await this._mcpToolCall('start_swap', {
      sourceAsset: src.asset,
      destinationAsset: dst.asset,
      destinationAddress: recipientAddress,
      refundAddress,
    });
    const depositAddress = started?.depositAddress || started?.deposit_address;
    if (!depositAddress) throw new Error(`${this.name}: start_swap returned no depositAddress`);
    if (!deliveryExecutor || typeof deliveryExecutor.sendL1Transfer !== 'function') {
      throw new Error(`${this.name}: deliveryExecutor required`);
    }
    const inChain = String(this.config?.assets?.[inputAsset]?.chain || inputAsset).toUpperCase();
    const sent = await deliveryExecutor.sendL1Transfer({
      asset: inputAsset,
      chain: inChain,
      destAddr: depositAddress,
      amountAtomic: amtIn,
      wallet,
      txParams,
    });
    return {
      ok: true,
      venue: this.name,
      depositAddress,
      swapId: started?.id || started?.channelId || null,
      inboundTxid: sent.txid,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: toBigInt(minOutAtomic, 'minOutAtomic'),
      broadcastRes: sent.broadcastRes,
    };
  }
}

/**
 * Maya Protocol Decentralized Cross-Chain AMM Venue (`BTC, ETH, ADA, ZEC`).
 */
class MayaProtocolVenue extends ThorchainMayaVenue {
  constructor(opts = {}) {
    super({
      name: 'maya_protocol',
      baseUrl: opts.baseUrl || 'https://mayanode.mayachain.info',
      fallbackBaseUrls: [],
      quotePath: '/mayachain/quote/swap',
      assetMap: {
        BTC: 'BTC.BTC',
        ETH: 'ETH.ETH',
        ADA: 'ADA.ADA',
        ZEC: 'ZEC.ZEC',
        ...(opts.assetMap || {}),
      },
      ...opts,
    });
  }
}

const DEFAULT_RELAY_ASSETS = {
  XRP: { chainId: 537724, currency: 'xrp', chain: 'XRP', kind: 'xrpl' },
  BTC: { chainId: 8253038, currency: 'bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmql8k8', chain: 'BTC', kind: 'utxo' },
  SOL: { chainId: 792703809, currency: '11111111111111111111111111111111', chain: 'SOL', kind: 'svm' },
  USDC_SOL: { chainId: 792703809, currency: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', chain: 'SOL', kind: 'svm' },
  ETH: { chainId: 1, currency: '0x0000000000000000000000000000000000000000', chain: 'ETH', kind: 'evm' },
  QNT: { chainId: 1, currency: '0x4a220e6096b25eadb88358cb44068a3248254675', chain: 'ETH', kind: 'evm' },
  LINK: { chainId: 1, currency: '0x514910771af9ca656af840dff83e8264ecf986ca', chain: 'ETH', kind: 'evm' },
  ONDO: { chainId: 1, currency: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', chain: 'ETH', kind: 'evm' },
  WLFI: { chainId: 1, currency: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', chain: 'ETH', kind: 'evm' },
  AVAX: { chainId: 43114, currency: '0x0000000000000000000000000000000000000000', chain: 'AVAX', kind: 'evm' },
};

/**
 * Relay Protocol Zero-Key Cross-Chain Intents Venue (`XRP, BTC, SOL, USDC_SOL, ETH, ERC-20s, AVAX`).
 */
class RelayIntentsVenue {
  constructor({
    baseUrl = 'https://api.relay.link',
    assetMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = 'relay_intents';
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.assetMap = { ...DEFAULT_RELAY_ASSETS, ...assetMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  supportsPair(inputAsset, outputAsset) {
    if (inputAsset === outputAsset) return false;
    const a = this.assetMap[inputAsset];
    const b = this.assetMap[outputAsset];
    return Boolean(a && b && a.chainId !== b.chainId);
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic, user = null, recipient = null }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };
    const src = this.assetMap[inputAsset];
    const dst = this.assetMap[outputAsset];
    const resp = await this.httpTransport(`${this.baseUrl}/quote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: {
        user: user || DEFAULT_CHAIN_PROBE_ADDRESSES[src.chain] || DEFAULT_CHAIN_PROBE_ADDRESSES.ETH,
        originChainId: src.chainId,
        destinationChainId: dst.chainId,
        originCurrency: src.currency,
        destinationCurrency: dst.currency,
        recipient: recipient || DEFAULT_CHAIN_PROBE_ADDRESSES[dst.chain] || DEFAULT_CHAIN_PROBE_ADDRESSES.ETH,
        amount: amtIn.toString(),
        tradeType: 'EXACT_INPUT',
      },
      timeoutMs: this.timeoutMs,
    });
    const rawOut = resp?.details?.currencyOut?.minimumAmount ?? resp?.details?.currencyOut?.amount;
    if (!rawOut || !/^\d+$/.test(String(rawOut))) {
      return { ok: false, venue: this.name, reason: resp?.message || 'no_relay_quote_out' };
    }
    const outAtomic = BigInt(rawOut);
    if (outAtomic <= 0n) return { ok: false, venue: this.name, reason: 'zero_output' };
    const stepData = resp?.steps?.[0]?.items?.[0]?.data || null;
    const isEvmTx = Boolean(src.kind === 'evm' && stepData?.to && stepData?.data);
    return {
      ok: true,
      venue: this.name,
      requestId: resp?.requestId || resp?.steps?.[0]?.requestId || null,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      depositAddress: !isEvmTx ? (stepData?.to || null) : null,
      depositMemo: !isEvmTx ? (stepData?.memo || null) : null,
      transactionRequest: isEvmTx ? stepData : null,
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

const DEFAULT_RUBIC_ASSETS = {
  ETH: { network: 'ETH', address: '0x0000000000000000000000000000000000000000', chain: 'ETH' },
  QNT: { network: 'ETH', address: '0x4a220e6096b25eadb88358cb44068a3248254675', chain: 'ETH' },
  LINK: { network: 'ETH', address: '0x514910771af9ca656af840dff83e8264ecf986ca', chain: 'ETH' },
  ONDO: { network: 'ETH', address: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', chain: 'ETH' },
  WLFI: { network: 'ETH', address: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', chain: 'ETH' },
  AVAX: { network: 'AVALANCHE', address: '0x0000000000000000000000000000000000000000', chain: 'AVAX' },
  FLR: { network: 'FLARE', address: '0x0000000000000000000000000000000000000000', chain: 'FLR' },
  XDC: { network: 'XDC', address: '0x0000000000000000000000000000000000000000', chain: 'XDC' },
  HBAR: { network: 'HEDERA', address: '0x0000000000000000000000000000000000000000', chain: 'HBAR' },
  XMR: { network: 'MONERO', address: '0x0000000000000000000000000000000000000000', chain: 'XMR' },
  DOT: { network: 'POLKADOT', address: '0x0000000000000000000000000000000000000000', chain: 'DOT' },
  ALGO: { network: 'ALGORAND', address: '0x0000000000000000000000000000000000000000', chain: 'ALGO' },
  USDC_ALGO: { network: 'ALGORAND', address: '31566704', chain: 'ALGO' },
  BTC: { network: 'BITCOIN', address: '0x0000000000000000000000000000000000000000', chain: 'BTC' },
  LTC: { network: 'LITECOIN', address: '0x0000000000000000000000000000000000000000', chain: 'LTC' },
  DOGE: { network: 'DOGECOIN', address: '0x0000000000000000000000000000000000000000', chain: 'DOGE' },
  ZEC: { network: 'ZCASH', address: '0x0000000000000000000000000000000000000000', chain: 'ZEC' },
  DASH: { network: 'DASH', address: '0x0000000000000000000000000000000000000000', chain: 'DASH' },
  ADA: { network: 'CARDANO', address: '0x0000000000000000000000000000000000000000', chain: 'ADA' },
  ATOM: { network: 'COSMOS', address: '0x0000000000000000000000000000000000000000', chain: 'ATOM' },
  NEAR: { network: 'NEAR', address: 'near', chain: 'NEAR' },
  XRP: { network: 'RIPPLE', address: '0x0000000000000000000000000000000000000000', chain: 'XRP' },
  XLM: { network: 'STELLAR', address: '0x0000000000000000000000000000000000000000', chain: 'XLM' },
  SOL: { network: 'SOLANA', address: 'So11111111111111111111111111111111111111111', chain: 'SOL' },
  USDC_SOL: { network: 'SOLANA', address: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', chain: 'SOL' },
  SUI: { network: 'SUI', address: '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI', chain: 'SUI' },
};

/**
 * Rubic Cross-Chain v2 Aggregator Venue (zero API key, covers XMR, DOT, XDC, FLR, HBAR, ALGO + 20 more assets).
 */
class RubicCrossChainVenue {
  constructor({
    baseUrl = 'https://api-v2.rubic.exchange',
    assetMap = {},
    config = {},
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = 'rubic_crosschain';
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.assetMap = { ...DEFAULT_RUBIC_ASSETS, ...assetMap };
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  supportsPair(inputAsset, outputAsset) {
    if (inputAsset === outputAsset) return false;
    const a = this.assetMap[inputAsset];
    const b = this.assetMap[outputAsset];
    return Boolean(a && b && a.network !== b.network);
  }

  async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic, dry = true, receiver = null, fromAddress = null }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      return { ok: false, venue: this.name, reason: 'unsupported_pair' };
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n) return { ok: false, venue: this.name, reason: 'zero_amount' };
    const src = this.assetMap[inputAsset];
    const dst = this.assetMap[outputAsset];
    const inDec = getAssetDecimals(this.config, inputAsset);
    const outDec = getAssetDecimals(this.config, outputAsset);
    const srcAmountStr = (Number(amtIn) / (10 ** inDec)).toString();
    const qBody = {
      srcTokenBlockchain: src.network,
      srcTokenAddress: src.address,
      srcTokenAmount: srcAmountStr,
      dstTokenBlockchain: dst.network,
      dstTokenAddress: dst.address,
      referrer: 'rubic.exchange',
    };
    const resp = await this.httpTransport(`${this.baseUrl}/api/routes/quoteBest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: qBody,
      timeoutMs: this.timeoutMs,
    });
    if (resp?.error || !resp?.id || !resp?.estimate?.destinationTokenAmount) {
      return { ok: false, venue: this.name, reason: resp?.error?.reason || 'no_rubic_quote' };
    }
    const outStr = String(resp.estimate.destinationTokenMinAmount || resp.estimate.destinationTokenAmount);
    const outAtomic = parseDecimalToAtomic(outStr, outDec, { truncate: true });
    if (outAtomic <= 0n) return { ok: false, venue: this.name, reason: 'zero_output' };

    let depositAddress = null;
    let depositMemo = null;
    let exchangeId = resp.id;
    let transactionRequest = null;
    if (!dry) {
      const cleanRecv = receiver ? (dst.chain === 'XDC' ? String(receiver).replace(/^xdc/i, '0x') : String(receiver).trim()) : null;
      if (!cleanRecv) return { ok: false, venue: this.name, reason: 'receiver_required' };
      const cleanFrom = fromAddress
        ? (src.chain === 'XDC' ? String(fromAddress).replace(/^xdc/i, '0x') : String(fromAddress).trim())
        : (src.chain === 'XDC' ? DEFAULT_CHAIN_PROBE_ADDRESSES.ETH : DEFAULT_CHAIN_PROBE_ADDRESSES[src.chain]);
      const swapResp = await this.httpTransport(`${this.baseUrl}/api/routes/swap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { ...qBody, id: resp.id, receiver: cleanRecv, fromAddress: cleanFrom, enableChecks: false },
        timeoutMs: this.timeoutMs,
      });
      if (swapResp?.error || !swapResp?.transaction) {
        return { ok: false, venue: this.name, reason: swapResp?.error?.reason || 'rubic_swap_failed' };
      }
      const tx = swapResp.transaction;
      exchangeId = tx.exchangeId || swapResp.id || resp.id;
      if (tx.depositAddress) {
        depositAddress = String(tx.depositAddress).trim();
        if (tx.extraFields?.value) depositMemo = String(tx.extraFields.value).trim();
      } else if (tx.to && tx.data) {
        transactionRequest = tx;
      }
    }
    return {
      ok: true,
      venue: this.name,
      providerType: resp.providerType || 'rubic',
      exchangeId,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: outAtomic,
      depositAddress,
      depositMemo,
      transactionRequest,
      route: [inputAsset, outputAsset],
      legs: [{
        venue: this.name,
        providerType: resp.providerType || 'rubic',
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn.toString(),
        amountOutAtomic: outAtomic.toString(),
      }],
      rawQuote: resp,
    };
  }
}

/**
 * Proton Swaps (`proton.swaps`) Native Antelope Constant-Product AMM Venue on XPR Network.
 */
class ProtonSwapsDexVenue {
  constructor({
    rpcUrl = 'https://proton.greymass.com',
    timeoutMs = 8000,
    httpTransport = null,
  } = {}) {
    this.name = 'proton_swaps';
    this.rpcUrl = String(rpcUrl).replace(/\/+$/, '');
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
  }

  async fetchPools(limit = 50) {
    const resp = await this.httpTransport(`${this.rpcUrl}/v1/chain/get_table_rows`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: { json: true, code: 'proton.swaps', scope: 'proton.swaps', table: 'pools', limit },
      timeoutMs: this.timeoutMs,
    });
    return Array.isArray(resp?.rows) ? resp.rows : [];
  }

  async quotePoolSwap({ poolSymbol = 'XPRUSDC', inputSymbol = 'XPR', amountInFloat }) {
    const amtIn = Number(amountInFloat);
    if (!Number.isFinite(amtIn) || amtIn <= 0) return { ok: false, venue: this.name, reason: 'invalid_amount' };
    const pools = await this.fetchPools(50);
    const pool = pools.find((p) => String(p.lt_symbol || '').endsWith(`,${poolSymbol}`) || String(p.lt_symbol || '') === poolSymbol);
    if (!pool || !pool.pool1?.quantity || !pool.pool2?.quantity) {
      return { ok: false, venue: this.name, reason: `pool_not_found:${poolSymbol}` };
    }
    const [p1AmtStr, p1Sym] = String(pool.pool1.quantity).trim().split(/\s+/);
    const [p2AmtStr, p2Sym] = String(pool.pool2.quantity).trim().split(/\s+/);
    const inUp = String(inputSymbol || '').trim().toUpperCase();
    const isPool1In = p1Sym.toUpperCase() === inUp;
    const isPool2In = p2Sym.toUpperCase() === inUp;
    if (!isPool1In && !isPool2In) {
      return { ok: false, venue: this.name, reason: `symbol_not_in_pool:${inUp}` };
    }
    const rIn = Number(isPool1In ? p1AmtStr : p2AmtStr);
    const rOut = Number(isPool1In ? p2AmtStr : p1AmtStr);
    const outSym = isPool1In ? p2Sym : p1Sym;
    const inContract = isPool1In ? pool.pool1.contract : pool.pool2.contract;
    const outContract = isPool1In ? pool.pool2.contract : pool.pool1.contract;
    const feeBps = Number(pool.fee?.exchange_fee || 20) + Number(pool.fee?.add_liquidity_fee || 0);
    const effIn = amtIn * (1 - feeBps / 10000);
    const amountOutFloat = (effIn * rOut) / (rIn + effIn);
    if (!Number.isFinite(amountOutFloat) || amountOutFloat <= 0) {
      return { ok: false, venue: this.name, reason: 'zero_output' };
    }
    const minOutStr = (amountOutFloat * 0.99).toFixed(outSym === 'XPR' ? 4 : 6);
    const swapMemo = `swap,${minOutStr.replace('.', '')},${poolSymbol}`;
    return {
      ok: true,
      venue: this.name,
      poolSymbol,
      inputSymbol: inUp,
      outputSymbol: outSym,
      inContract,
      outContract,
      reserveIn: rIn,
      reserveOut: rOut,
      amountInFloat: amtIn,
      amountOutFloat,
      swapContract: 'proton.swaps',
      swapMemo,
    };
  }
}

/**
 * Live Public Native-DEX & Ecosystem RPC Registry for all single-asset / emerging L1 ecosystems
 * (`HBAR`, `XDC`, `VET`, `SUI`, `NEAR`, `XPR`, `FLR`, `AVAX`, `IOTA`, `KAS`, `DOT`, `CC`).
 */
class EcosystemNativeDexRegistry {
  constructor({ httpTransport = null, timeoutMs = 8000 } = {}) {
    this.httpTransport = httpTransport || defaultHttpJson;
    this.timeoutMs = timeoutMs;
  }

  getDescriptors() {
    return {
      HBAR: { chain: 'HBAR', nativeDex: 'SaucerSwap V2', rpcUrl: 'https://mainnet.hashio.io/api', dexApi: 'https://api.saucerswap.finance/v2/pools', crossChainBridge: 'Rubic v2 (when upstream active) + Bonded Federated Solver (rfq_bonded_inbound)' },
      XDC: { chain: 'XDC', nativeDex: 'XSwap V3', rpcUrl: 'https://erpc.xinfin.network', dexApi: 'https://api.geckoterminal.com/api/v2/networks/xdc/dexes/xswap-v3/pools?page=1', crossChainBridge: 'LI.FI Chain 50 + Rubic Cross-Chain v2 ($0-float) + Bonded Solver fallback' },
      VET: { chain: 'VET', nativeDex: 'Vexchange V2 / BetterSwap', rpcUrl: 'https://mainnet.vechain.org/blocks/best', dexApi: 'https://mainnet.vechain.org/blocks/best', crossChainBridge: 'Bonded Federated Solver (rfq_bonded_inbound) + optional ChangeNOW v2' },
      SUI: { chain: 'SUI', nativeDex: 'Cetus / Aftermath', rpcUrl: 'https://fullnode.mainnet.sui.io:443', dexApi: 'https://api-sui.cetus.zone/router_v2/find_routes', crossChainBridge: 'NEAR Intents 1Click + LI.FI Mayan CCTP + Rubic v2 ($0-float) + 7-of-10 FROST Vault' },
      NEAR: { chain: 'NEAR', nativeDex: 'Ref Finance', rpcUrl: 'https://rpc.mainnet.near.org', dexApi: 'https://smartrouter.ref.finance/findPath', crossChainBridge: 'NEAR Intents 1Click + Rubic v2 ($0-float) + 7-of-10 FROST Vault' },
      XPR: { chain: 'XPR', nativeDex: 'Proton Swaps (proton.swaps) / Alcor', rpcUrl: 'https://proton.greymass.com', dexApi: 'https://proton.alcor.exchange/api/v2/tickers', crossChainBridge: 'Proton Swaps AMM + Bonded Federated Solver (rfq_bonded_inbound)' },
      FLR: { chain: 'FLR', nativeDex: 'SparkDEX / OpenOcean v4', rpcUrl: 'https://flare-api.flare.network/ext/C/rpc', dexApi: 'https://open-api.openocean.finance/v4/14/tokenList', crossChainBridge: 'LI.FI StargateV2 + Rubic v2 ($0-float)' },
      AVAX: { chain: 'AVAX', nativeDex: 'LFJ / KyberSwap / OpenOcean', rpcUrl: 'https://api.avax.network/ext/bc/C/rpc', dexApi: 'https://open-api.openocean.finance/v4/43114/tokenList', crossChainBridge: 'NEAR 1Click + THORChain + LI.FI + Relay + Skip Go + Rubic v2 ($0-float)' },
      IOTA: { chain: 'IOTA', nativeDex: 'IOTA Rebased Move', rpcUrl: 'https://api.mainnet.iota.cafe', dexApi: 'https://api.mainnet.iota.cafe', crossChainBridge: '7-of-10 FROST Vault + Federated Solver + optional ChangeNOW v2' },
      KAS: { chain: 'KAS', nativeDex: 'Kaspa BlockDAG L1', rpcUrl: 'https://api.kaspa.org/info/virtual-chain-blue-score', dexApi: 'https://api.kaspa.org/info/virtual-chain-blue-score', crossChainBridge: '7-of-10 Schnorr FROST Vault + Federated Solver + optional ChangeNOW v2' },
      DOT: { chain: 'DOT', nativeDex: 'Hydration / AssetHub', rpcUrl: 'https://polkadot-rpc.publicnode.com', dexApi: 'https://api-v2.rubic.exchange', crossChainBridge: 'Rubic Cross-Chain v2 ($0-float) + Chainflip + 7-of-10 Ed25519 FROST Vault' },
      CC: { chain: 'CC', nativeDex: 'Canton Global Synchronizer (Daml CIP-0056)', rpcUrl: null, dexApi: null, crossChainBridge: 'Requires Licensed Canton Splice Participant Solver (permissioned L1)' },
    };
  }

  async inspectEcosystemVenue(chain) {
    const c = String(chain || '').toUpperCase();
    const desc = this.getDescriptors()[c];
    if (!desc) return { ok: false, chain: c, reason: 'unknown_ecosystem' };
    if (c === 'CC') {
      return { ok: false, chain: 'CC', nativeDex: desc.nativeDex, reason: 'permissioned_canton_participant_required' };
    }
    try {
      if (c === 'HBAR') {
        const [chainId, pools] = await Promise.all([
          this.httpTransport(desc.rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }, timeoutMs: this.timeoutMs }),
          this.httpTransport(desc.dexApi, { method: 'GET', timeoutMs: this.timeoutMs }),
        ]);
        return { ok: true, chain: c, nativeDex: desc.nativeDex, rpcChainId: chainId?.result, poolCount: Array.isArray(pools) ? pools.length : 0 };
      }
      if (c === 'XDC') {
        const [chainId, pools] = await Promise.all([
          this.httpTransport(desc.rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }, timeoutMs: this.timeoutMs }),
          this.httpTransport(desc.dexApi, { method: 'GET', timeoutMs: this.timeoutMs }).catch(() => ({ data: [] })),
        ]);
        return { ok: true, chain: c, nativeDex: desc.nativeDex, rpcChainId: chainId?.result, poolCount: Array.isArray(pools?.data) ? pools.data.length : 0 };
      }
      if (c === 'VET') {
        const best = await this.httpTransport(desc.rpcUrl, { method: 'GET', timeoutMs: this.timeoutMs });
        return { ok: Boolean(best?.id), chain: c, nativeDex: desc.nativeDex, bestBlock: best?.number, blockRef: best?.id?.slice(0, 18) };
      }
      if (c === 'XPR') {
        const [swaps, tickers] = await Promise.all([
          this.httpTransport(`${desc.rpcUrl}/v1/chain/get_table_rows`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: { code: 'proton.swaps', scope: 'proton.swaps', table: 'pools', json: true, limit: 10 },
            timeoutMs: this.timeoutMs,
          }),
          this.httpTransport(desc.dexApi, { method: 'GET', timeoutMs: this.timeoutMs }).catch(() => []),
        ]);
        return { ok: true, chain: c, nativeDex: desc.nativeDex, protonSwapsPools: swaps?.rows?.length || 0, alcorTickers: Array.isArray(tickers) ? tickers.length : 0 };
      }
      if (c === 'IOTA') {
        const res = await this.httpTransport(desc.rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method: 'iotax_getTotalSupply', params: ['0x2::iota::IOTA'] },
          timeoutMs: this.timeoutMs,
        });
        return { ok: Boolean(res?.result?.value), chain: c, nativeDex: desc.nativeDex, totalSupply: res?.result?.value || null };
      }
      if (c === 'KAS') {
        const res = await this.httpTransport(desc.rpcUrl, { method: 'GET', timeoutMs: this.timeoutMs });
        return { ok: Boolean(res?.blueScore), chain: c, nativeDex: desc.nativeDex, blueScore: res?.blueScore };
      }
      if (c === 'DOT') {
        const res = await this.httpTransport(desc.rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method: 'system_chain', params: [] },
          timeoutMs: this.timeoutMs,
        });
        return { ok: Boolean(res?.result), chain: c, nativeDex: desc.nativeDex, systemChain: res?.result };
      }
      if (c === 'SUI') {
        const res = await this.httpTransport(desc.rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method: 'sui_getLatestCheckpointSequenceNumber', params: [] },
          timeoutMs: this.timeoutMs,
        });
        return { ok: Boolean(res?.result), chain: c, nativeDex: desc.nativeDex, checkpoint: res?.result };
      }
      if (c === 'FLR' || c === 'AVAX') {
        const res = await this.httpTransport(desc.rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
          timeoutMs: this.timeoutMs,
        });
        return { ok: Boolean(res?.result), chain: c, nativeDex: desc.nativeDex, rpcChainId: res?.result };
      }
      return { ok: true, chain: c, nativeDex: desc.nativeDex };
    } catch (err) {
      return { ok: false, chain: c, nativeDex: desc.nativeDex, reason: err?.message || 'probe_failed' };
    }
  }
}

const DEFAULT_KRAKEN_USD_PAIRS = {
  XMR: 'XMRUSD',
  ZEC: 'ZECUSD',
  DASH: 'DASHUSD',
  BTC: 'XBTUSD',
  LTC: 'LTCUSD',
  SOL: 'SOLUSD',
  ADA: 'ADAUSD',
  XRP: 'XRPUSD',
  XLM: 'XLMUSD',
  ALGO: 'ALGOUSD',
  NEAR: 'NEARUSD',
  EURC_SOL: 'EURUSD',
  ETH: 'XETHZUSD',
  QNT: 'QNTUSD',
  LINK: 'LINKUSD',
  HBAR: 'HBARUSD',
  XDC: 'XDCUSD',
  SHX: 'SHXUSD',
  ZBCN: 'ZBCNUSD',
  DOGE: 'XDGUSD',
  AVAX: 'AVAXUSD',
  CC: 'CCUSD',
  SUI: 'SUIUSD',
  ONDO: 'ONDOUSD',
  ATOM: 'ATOMUSD',
  DOT: 'DOTUSD',
  FLR: 'FLRUSD',
  NIGHT: 'NIGHTUSD',
  VET: 'VETUSD',
  KAS: 'KASUSD',
  WLFI: 'WLFIUSD',
};
const DEFAULT_BITRUE_USD_PAIRS = {
  XAH: 'XAHUSDT',
  EVR: 'EVRUSDT',
  IOTA: 'IOTAUSDT',
};
const DEFAULT_GATE_USD_PAIRS = {
  XPR: 'XPR_USDT',
  IOTA: 'IOTA_USDT',
};
const USD_PEGGED_ASSETS = new Set(['RLUSD', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO']);
const USD_INTERNAL_DECIMALS = 6;

/**
 * Zero-Dependency Kraken Private Spot REST Client (HMAC-SHA512 `API-Sign`)
 * Supports `/0/private/Balance`, `/0/private/AddOrder`, and `/0/private/Withdraw`.
 * Strictly client-side (never inside src/).
 */
class KrakenSpotPrivateClient {
  constructor({
    apiKey,
    apiSecret,
    baseUrl = 'https://api.kraken.com',
    withdrawalKeys = {},
    httpTransport = defaultHttpJson,
    timeoutMs = 10000,
  } = {}) {
    if (!apiKey || !apiSecret) throw new Error('KrakenSpotPrivateClient requires apiKey and apiSecret');
    this.apiKey = String(apiKey);
    this.apiSecret = String(apiSecret);
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.withdrawalKeys = { ...withdrawalKeys };
    this.httpTransport = httpTransport;
    this.timeoutMs = timeoutMs;
    this._lastNonce = 0n;
  }

  static computeSignature(uriPath, nonceStr, postBodyStr, apiSecretBase64) {
    const sha256 = crypto.createHash('sha256').update(`${nonceStr}${postBodyStr}`, 'utf8').digest();
    const msg = Buffer.concat([Buffer.from(uriPath, 'utf8'), sha256]);
    return crypto.createHmac('sha512', Buffer.from(apiSecretBase64, 'base64')).update(msg).digest('base64');
  }

  _nextNonce() {
    const nowUs = BigInt(Date.now()) * 1000n;
    this._lastNonce = nowUs > this._lastNonce ? nowUs : this._lastNonce + 1n;
    return this._lastNonce.toString();
  }

  async privatePost(uriPath, params = {}) {
    const nonce = this._nextNonce();
    const form = new URLSearchParams({ nonce });
    for (const [k, v] of Object.entries(params || {})) {
      if (v !== undefined && v !== null && v !== '') form.set(k, String(v));
    }
    const postBody = form.toString();
    const apiSign = KrakenSpotPrivateClient.computeSignature(uriPath, nonce, postBody, this.apiSecret);
    const resp = await this.httpTransport(`${this.baseUrl}${uriPath}`, {
      method: 'POST',
      headers: {
        'API-Key': this.apiKey,
        'API-Sign': apiSign,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: postBody,
      timeoutMs: this.timeoutMs,
    });
    if (Array.isArray(resp?.error) && resp.error.length > 0) {
      throw new Error(`Kraken ${uriPath} error: ${resp.error.join(', ')}`);
    }
    return resp?.result || resp;
  }

  async getBalances() {
    return this.privatePost('/0/private/Balance');
  }

  async placeSpotOrder({ pair, type, ordertype = 'market', volume, price = null, validate = false }) {
    return this.privatePost('/0/private/AddOrder', {
      pair,
      type,
      ordertype,
      volume: String(volume),
      ...(price !== null && price !== undefined ? { price: String(price) } : {}),
      ...(validate ? { validate: 'true' } : {}),
    });
  }

  async withdrawToL1({ asset, key = null, amount }) {
    const resolvedKey = key || this.withdrawalKeys[asset];
    if (!resolvedKey) {
      throw new Error(`Kraken withdrawToL1 requires pre-whitelisted withdrawal key label for ${asset}`);
    }
    return this.privatePost('/0/private/Withdraw', {
      asset,
      key: resolvedKey,
      amount: String(amount),
    });
  }
}

/**
 * Zero-Dependency Bitrue Private Spot REST Client (HMAC-SHA256)
 * Supports `EVRUSDT` / `XAHUSDT` execution & L1 withdrawal (`/api/v1/order`, `/api/v1/withdraw/commit`).
 */
class BitrueSpotPrivateClient {
  constructor({
    apiKey,
    apiSecret,
    baseUrl = 'https://openapi.bitrue.com',
    httpTransport = defaultHttpJson,
    timeoutMs = 10000,
  } = {}) {
    if (!apiKey || !apiSecret) throw new Error('BitrueSpotPrivateClient requires apiKey and apiSecret');
    this.apiKey = String(apiKey);
    this.apiSecret = String(apiSecret);
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.httpTransport = httpTransport;
    this.timeoutMs = timeoutMs;
  }

  static computeSignature(queryString, apiSecret) {
    return crypto.createHmac('sha256', String(apiSecret)).update(String(queryString), 'utf8').digest('hex');
  }

  async signedRequest(method, apiPath, params = {}) {
    const qsParams = new URLSearchParams();
    for (const [k, v] of Object.entries(params || {})) {
      if (v !== undefined && v !== null && v !== '') qsParams.set(k, String(v));
    }
    qsParams.set('timestamp', String(Date.now()));
    const queryStr = qsParams.toString();
    const signature = BitrueSpotPrivateClient.computeSignature(queryStr, this.apiSecret);
    const fullQs = `${queryStr}&signature=${signature}`;
    const url = method === 'GET' ? `${this.baseUrl}${apiPath}?${fullQs}` : `${this.baseUrl}${apiPath}`;
    return this.httpTransport(url, {
      method,
      headers: {
        'X-MBX-APIKEY': this.apiKey,
        ...(method !== 'GET' ? { 'Content-Type': 'application/x-www-form-urlencoded' } : {}),
      },
      body: method !== 'GET' ? fullQs : null,
      timeoutMs: this.timeoutMs,
    });
  }

  async getBalances() {
    return this.signedRequest('GET', '/api/v1/account');
  }

  async placeSpotOrder({ symbol, side, type = 'MARKET', quantity, price = null }) {
    return this.signedRequest('POST', '/api/v1/order', {
      symbol,
      side: String(side).toUpperCase(),
      type: String(type).toUpperCase(),
      quantity: String(quantity),
      ...(price !== null && price !== undefined ? { price: String(price) } : {}),
    });
  }

  async withdrawToL1({ coin, address, amount, chainName = null, tag = '' }) {
    return this.signedRequest('POST', '/api/v1/withdraw/commit', {
      coin,
      address,
      amount: String(amount),
      ...(chainName ? { chainName } : {}),
      ...(tag ? { tag } : {}),
    });
  }
}

/**
 * Zero-Auth Public Spot Orderbook Venue (Kraken + Bitrue Public Depth & Authenticated Execution)
 *
 * Walks live orderbook levels in pure BigInt to price ANY pair across all 16 SuperDex assets
 * (XAH, EVR, XMR, BTC, LTC, SOL, ALGO, NEAR, ADA, XRP, XLM, RLUSD, USDC_SOL, EURC_SOL,
 * USDC_XLM, USDC_ALGO) with zero API keys.
 * Strictly client-side (never inside src/). Market-makers may attach `krakenClient`, `bitrueClient`,
 * or a local `executeExternalTrade` callback on their own host to automate inventory hedging/sourcing.
 */
class PublicSpotOrderbookVenue {
  constructor({
    name = 'kraken_public_spot',
    baseUrl = 'https://api.kraken.com',
    bitrueBaseUrl = 'https://openapi.bitrue.com',
    gateBaseUrl = 'https://api.gateio.ws',
    usdPairMap = {},
    secondaryUsdPairMap = {},
    tertiaryUsdPairMap = {},
    config = {},
    takerFeeBps = 26,
    depthCount = 25,
    timeoutMs = 8000,
    httpTransport = null,
    executeExternalTrade = null,
    krakenClient = null,
    bitrueClient = null,
  } = {}) {
    this.name = name;
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.bitrueBaseUrl = String(bitrueBaseUrl).replace(/\/+$/, '');
    this.gateBaseUrl = String(gateBaseUrl).replace(/\/+$/, '');
    this.usdPairMap = { ...DEFAULT_KRAKEN_USD_PAIRS, ...usdPairMap };
    this.secondaryUsdPairMap = { ...DEFAULT_BITRUE_USD_PAIRS, ...secondaryUsdPairMap };
    this.tertiaryUsdPairMap = { ...DEFAULT_GATE_USD_PAIRS, ...tertiaryUsdPairMap };
    this.config = config;
    this.takerFeeBps = BigInt(takerFeeBps);
    this.depthCount = Number(depthCount);
    this.timeoutMs = timeoutMs;
    this.httpTransport = httpTransport || defaultHttpJson;
    this.executeExternalTrade = typeof executeExternalTrade === 'function' ? executeExternalTrade : null;
    this.krakenClient = krakenClient;
    this.bitrueClient = bitrueClient;
  }

  _supportsAsset(asset) {
    return (
      USD_PEGGED_ASSETS.has(asset) ||
      Boolean(this.usdPairMap[asset]) ||
      Boolean(this.secondaryUsdPairMap[asset]) ||
      Boolean(this.tertiaryUsdPairMap[asset])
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

    if (this.secondaryUsdPairMap[asset]) {
      const sym = this.secondaryUsdPairMap[asset];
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

    const gatePair = this.tertiaryUsdPairMap[asset];
    if (!gatePair) throw new Error(`Unsupported spot USD pair for ${asset}`);
    const resp = await this.httpTransport(
      `${this.gateBaseUrl}/api/v4/spot/order_book?currency_pair=${encodeURIComponent(gatePair)}&limit=${this.depthCount}`,
      { method: 'GET', timeoutMs: this.timeoutMs }
    );
    if (!Array.isArray(resp?.bids) || !Array.isArray(resp?.asks)) {
      throw new Error(`Gate.io Depth empty result for ${gatePair}`);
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

  async executeSwap({
    inputAsset,
    outputAsset,
    amountInAtomic,
    minOutAtomic = 1n,
    withdraw = false,
    withdrawToAddress = null,
    withdrawKey = null,
    withdrawChain = null,
  }) {
    if (!this.supportsPair(inputAsset, outputAsset)) {
      throw new Error(`${this.name}: unsupported pair ${inputAsset}->${outputAsset}`);
    }
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    const minOut = toBigInt(minOutAtomic, 'minOutAtomic');
    const quote = await this.quoteAssetPair({ inputAsset, outputAsset, amountInAtomic: amtIn });
    if (!quote.ok) {
      throw new Error(`${this.name}: depth quote failed (${quote.reason || 'unknown'})`);
    }
    if (BigInt(quote.amountOutAtomic) < minOut) {
      throw new Error(`${this.name}: quoted output ${quote.amountOutAtomic} < minOut ${minOut}`);
    }

    if (this.executeExternalTrade) {
      const customRes = await this.executeExternalTrade({
        venue: this.name,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn,
        minOutAtomic: minOut,
        expectedOutAtomic: BigInt(quote.amountOutAtomic),
        withdraw,
        withdrawToAddress,
      });
      return {
        ok: true,
        venue: this.name,
        inputAsset,
        outputAsset,
        amountInAtomic: amtIn,
        expectedOutAtomic: BigInt(customRes?.actualOutAtomic ?? quote.amountOutAtomic),
        customRes,
      };
    }

    const orders = [];
    if (!USD_PEGGED_ASSETS.has(inputAsset)) {
      const inDec = getAssetDecimals(this.config, inputAsset);
      const volIn = formatAtomicToDecimal(amtIn, inDec);
      if (this.usdPairMap[inputAsset]) {
        if (!this.krakenClient) throw new Error(`${this.name}: krakenClient required to sell ${inputAsset}`);
        const res = await this.krakenClient.placeSpotOrder({
          pair: this.usdPairMap[inputAsset],
          type: 'sell',
          ordertype: 'market',
          volume: volIn,
        });
        orders.push({ exchange: 'kraken', side: 'sell', pair: this.usdPairMap[inputAsset], volume: volIn, result: res });
      } else if (this.secondaryUsdPairMap[inputAsset]) {
        if (!this.bitrueClient) throw new Error(`${this.name}: bitrueClient required to sell ${inputAsset}`);
        const res = await this.bitrueClient.placeSpotOrder({
          symbol: this.secondaryUsdPairMap[inputAsset],
          side: 'SELL',
          type: 'MARKET',
          quantity: volIn,
        });
        orders.push({ exchange: 'bitrue', side: 'SELL', symbol: this.secondaryUsdPairMap[inputAsset], quantity: volIn, result: res });
      }
    }

    const outDec = getAssetDecimals(this.config, outputAsset);
    const volOut = formatAtomicToDecimal(BigInt(quote.amountOutAtomic), outDec);
    if (!USD_PEGGED_ASSETS.has(outputAsset)) {
      if (this.usdPairMap[outputAsset]) {
        if (!this.krakenClient) throw new Error(`${this.name}: krakenClient required to buy ${outputAsset}`);
        const res = await this.krakenClient.placeSpotOrder({
          pair: this.usdPairMap[outputAsset],
          type: 'buy',
          ordertype: 'market',
          volume: volOut,
        });
        orders.push({ exchange: 'kraken', side: 'buy', pair: this.usdPairMap[outputAsset], volume: volOut, result: res });
      } else if (this.secondaryUsdPairMap[outputAsset]) {
        if (!this.bitrueClient) throw new Error(`${this.name}: bitrueClient required to buy ${outputAsset}`);
        const res = await this.bitrueClient.placeSpotOrder({
          symbol: this.secondaryUsdPairMap[outputAsset],
          side: 'BUY',
          type: 'MARKET',
          quantity: volOut,
        });
        orders.push({ exchange: 'bitrue', side: 'BUY', symbol: this.secondaryUsdPairMap[outputAsset], quantity: volOut, result: res });
      }
    }

    let withdrawal = null;
    if (withdraw) {
      if (this.usdPairMap[outputAsset] || (USD_PEGGED_ASSETS.has(outputAsset) && this.krakenClient)) {
        if (!this.krakenClient) throw new Error(`${this.name}: krakenClient required to withdraw ${outputAsset}`);
        withdrawal = await this.krakenClient.withdrawToL1({
          asset: outputAsset,
          key: withdrawKey || null,
          amount: volOut,
        });
      } else if (this.secondaryUsdPairMap[outputAsset]) {
        if (!this.bitrueClient) throw new Error(`${this.name}: bitrueClient required to withdraw ${outputAsset}`);
        if (!withdrawToAddress) throw new Error(`${this.name}: withdrawToAddress required for Bitrue withdrawal`);
        withdrawal = await this.bitrueClient.withdrawToL1({
          coin: outputAsset,
          address: withdrawToAddress,
          amount: volOut,
          chainName: withdrawChain || this.config?.assets?.[outputAsset]?.chain || outputAsset,
        });
      }
    }

    return {
      ok: true,
      venue: this.name,
      inputAsset,
      outputAsset,
      amountInAtomic: amtIn,
      expectedOutAtomic: BigInt(quote.amountOutAtomic),
      orders,
      withdrawal,
    };
  }
}

/**
 * Zero-Dependency 10-Chain / 16-Asset Live Balance & Transaction Parameter Provider
 * Hydrates solver spendable balances and chain tx params (`utxos`, `sequence`, `recentBlockhash`,
 * Algorand params, NEAR access-key nonce/blockHash, and optional Monero outputs) automatically.
 */
class SolverChainStateProvider {
  constructor({
    config = {},
    rpcUrls = {},
    wallets = {},
    xmrCacheFile = null,
    xmrCacheFiles = [],
    xmrKnownTxids = [],
    httpReq = httpRequest,
    xmrOutputsProvider = null,
    timeoutMs = 10000,
  } = {}) {
    this.config = config;
    const cfgXmrUrls = Array.isArray(config?.rpc?.xmr?.rpcUrls) && config.rpc.xmr.rpcUrls.length > 0
      ? config.rpc.xmr.rpcUrls
      : DEFAULT_XMR_MAINNET_RPCS;
    this.rpcUrls = {
      BTC: 'https://blockstream.info/api',
      LTC: 'https://litecoinspace.org/api',
      ADA: 'https://api.koios.rest/api/v1',
      NIGHT: 'https://api.koios.rest/api/v1',
      XRP: 'https://xrplcluster.com',
      XAH: config?.rpc?.xah?.rpcUrl || 'https://xahau.network',
      XLM: 'https://horizon.stellar.org',
      SOL: 'https://api.mainnet-beta.solana.com',
      ALGO: 'https://mainnet-api.algonode.cloud',
      NEAR: 'https://rpc.mainnet.near.org',
      XMR: cfgXmrUrls,
      ETH: 'https://ethereum-rpc.publicnode.com',
      AVAX: 'https://api.avax.network/ext/bc/C/rpc',
      FLR: 'https://flare-api.flare.network/ext/C/rpc',
      XDC: 'https://erpc.xinfin.network',
      HBAR: 'https://mainnet.hashio.io/api',
      HBAR_MIRROR: 'https://mainnet-public.mirrornode.hedera.com',
      VET: 'https://mainnet.vechain.org',
      DOGE: 'https://api.blockcypher.com/v1/doge/main',
      DASH: 'https://api.blockcypher.com/v1/dash/main',
      ZEC: 'https://api.blockchair.com/zcash',
      ATOM: 'https://cosmos-rest.publicnode.com',
      SUI: 'https://fullnode.mainnet.sui.io:443',
      IOTA: 'https://api.mainnet.iota.cafe',
      KAS: 'https://api.kaspa.org',
      XPR: 'https://proton.greymass.com',
      DOT: 'https://polkadot-rpc.publicnode.com',
      ...(config.rpcUrls || {}),
      ...rpcUrls,
    };
    this.wallets = resolveSolverWallets(wallets);
    this.xmrCacheFile = xmrCacheFile || null;
    this.xmrCacheFiles = Array.isArray(xmrCacheFiles) ? xmrCacheFiles.filter(Boolean) : [];
    if (this.xmrCacheFile && !this.xmrCacheFiles.includes(this.xmrCacheFile)) {
      this.xmrCacheFiles.unshift(this.xmrCacheFile);
    }
    this.xmrKnownTxids = new Set(
      (Array.isArray(xmrKnownTxids) ? xmrKnownTxids : [])
        .filter((t) => typeof t === 'string' && /^[0-9a-f]{64}$/i.test(t))
        .map((t) => t.toLowerCase())
    );
    this._spentXmrKeys = new Set();
    this.httpReq = httpReq;
    this.xmrOutputsProvider = typeof xmrOutputsProvider === 'function' ? xmrOutputsProvider : null;
    this.timeoutMs = timeoutMs;
  }

  _xmrRpcList() {
    const raw = this.rpcUrls.XMR;
    if (Array.isArray(raw) && raw.length > 0) return raw;
    if (typeof raw === 'string' && raw.trim()) return [raw.trim()];
    return DEFAULT_XMR_MAINNET_RPCS;
  }

  async _xmrJsonRpc(method, params = {}) {
    let lastErr = null;
    for (const base of this._xmrRpcList()) {
      try {
        const parsed = await this._httpJson(`${String(base).replace(/\/+$/, '')}/json_rpc`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: '0', method, params },
        });
        if (parsed.error) throw new Error(parsed.error.message || JSON.stringify(parsed.error));
        return parsed.result;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Monero RPC ${method} failed`);
  }

  async _xmrPostEndpoint(subpath, payload) {
    let lastErr = null;
    for (const base of this._xmrRpcList()) {
      try {
        return await this._httpJson(`${String(base).replace(/\/+$/, '')}${subpath}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: payload,
        });
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Monero endpoint ${subpath} failed`);
  }

  recordXmrBroadcastTxid(txid, spentKeys = []) {
    if (typeof txid === 'string' && /^[0-9a-f]{64}$/i.test(txid)) {
      this.xmrKnownTxids.add(txid.toLowerCase());
    }
    for (const k of spentKeys || []) {
      if (k) this._spentXmrKeys.add(String(k));
    }
    if (this.xmrCacheFile) {
      try {
        let cur = { ownedOutputs: {}, trackedTxids: [] };
        if (fs.existsSync(this.xmrCacheFile)) {
          cur = JSON.parse(fs.readFileSync(this.xmrCacheFile, 'utf8'));
        }
        const txSet = new Set(Array.isArray(cur.trackedTxids) ? cur.trackedTxids : []);
        for (const t of this.xmrKnownTxids) txSet.add(t);
        cur.trackedTxids = [...txSet];
        cur.updatedAt = new Date().toISOString();
        fs.mkdirSync(path.dirname(this.xmrCacheFile), { recursive: true, mode: 0o700 });
        fs.writeFileSync(this.xmrCacheFile, JSON.stringify(cur, null, 2) + '\n', { mode: 0o600 });
      } catch {
        // non-fatal cache persist error
      }
    }
  }

  async _discoverUnlockedXmrOutputs(wallet) {
    const xmrW = wallet || this.wallets.XMR;
    if (!xmrW?.spendPrivHex || !xmrW?.viewPrivHex || !xmrW?.spendPubHex) {
      return { tipHeight: 0, unlocked: [], feeParams: { feePerBytePiconero: 20000n, quantizationMask: 10000n } };
    }
    const [info, feeEst] = await Promise.all([
      this._xmrJsonRpc('get_info'),
      this._xmrJsonRpc('get_fee_estimate', { grace_blocks: 10 }).catch(() => ({})),
    ]);
    const tipHeight = Math.max(0, Number(info?.height || 1) - 1);
    const feeParams = {
      feePerBytePiconero: BigInt(feeEst?.fee || 20000),
      quantizationMask: BigInt(feeEst?.quantization_mask || 10000),
    };

    const merged = {};
    const extraTxids = new Set(this.xmrKnownTxids);
    let lastScannedHeight = Number(xmrW.createdAtHeight || 0);

    for (const cachePath of this.xmrCacheFiles) {
      if (!fs.existsSync(cachePath)) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
        for (const [k, v] of Object.entries(parsed.ownedOutputs || {})) {
          merged[k] = v;
        }
        for (const txid of parsed.trackedTxids || []) {
          if (typeof txid === 'string' && /^[0-9a-f]{64}$/i.test(txid)) extraTxids.add(txid.toLowerCase());
        }
        if (Number(parsed.lastScannedHeight || 0) > lastScannedHeight) {
          lastScannedHeight = Number(parsed.lastScannedHeight);
        }
      } catch {
        // ignore malformed cache file
      }
    }

    const lookup = buildSubaddressLookup({
      spendPubKey: Buffer.from(xmrW.spendPubHex, 'hex'),
      viewPrivKey: Buffer.from(xmrW.viewPrivHex, 'hex'),
      maxMajor: 0,
      maxMinor: 8,
    });

    // Scan explicitly tracked txids (instant < 1s)
    if (extraTxids.size > 0) {
      const resp = await this._xmrPostEndpoint('/get_transactions', {
        txs_hashes: [...extraTxids],
        decode_as_json: false,
      });
      for (const row of resp?.txs || []) {
        if (!row?.as_hex || !row?.tx_hash) continue;
        const outs = scanMoneroTransactionOutputs({
          rawTxOrParsed: parseRawMoneroTx(row.as_hex),
          viewPrivKey: Buffer.from(xmrW.viewPrivHex, 'hex'),
          spendPubKey: Buffer.from(xmrW.spendPubHex, 'hex'),
          subaddressLookup: lookup,
        });
        for (const o of outs) {
          const txid = String(row.tx_hash).toLowerCase();
          const gIdx = Array.isArray(row.output_indices) && row.output_indices[o.vout] !== undefined
            ? String(row.output_indices[o.vout])
            : null;
          merged[`${txid}:${o.vout}`] = {
            txid,
            vout: Number(o.vout),
            globalIndex: gIdx,
            amountPiconero: o.amountPiconero.toString(),
            outPubKeyHex: o.outPubKeyHex,
            txPubKeyHex: o.txPubKeyHex,
            subaddrMajor: Number(o.subaddrMajor || 0),
            subaddrMinor: Number(o.subaddrMinor || 0),
            commitmentMaskHex: o.commitmentMaskHex,
            commitmentHex: o.commitmentHex,
            blockHeight: Number(row.block_height || 0),
          };
        }
      }
    }

    // Incrementally scan recent blocks (bounded to 40 blocks per call) for fresh wallets funded externally
    if (lastScannedHeight > 0 && tipHeight > lastScannedHeight && tipHeight - lastScannedHeight <= 250) {
      const scanEnd = Math.min(tipHeight, lastScannedHeight + 40);
      for (let h = lastScannedHeight + 1; h <= scanEnd; h++) {
        try {
          const blk = await this._xmrJsonRpc('get_block', { height: h });
          const txHashes = Array.isArray(blk?.tx_hashes) ? blk.tx_hashes : [];
          if (txHashes.length === 0) continue;
          const txsResp = await this._xmrPostEndpoint('/get_transactions', {
            txs_hashes: txHashes,
            decode_as_json: false,
          });
          for (const row of txsResp?.txs || []) {
            if (!row?.as_hex || !row?.tx_hash) continue;
            const outs = scanMoneroTransactionOutputs({
              rawTxOrParsed: parseRawMoneroTx(row.as_hex),
              viewPrivKey: Buffer.from(xmrW.viewPrivHex, 'hex'),
              spendPubKey: Buffer.from(xmrW.spendPubHex, 'hex'),
              subaddressLookup: lookup,
            });
            for (const o of outs) {
              const txid = String(row.tx_hash).toLowerCase();
              const gIdx = Array.isArray(row.output_indices) && row.output_indices[o.vout] !== undefined
                ? String(row.output_indices[o.vout])
                : null;
              merged[`${txid}:${o.vout}`] = {
                txid,
                vout: Number(o.vout),
                globalIndex: gIdx,
                amountPiconero: o.amountPiconero.toString(),
                outPubKeyHex: o.outPubKeyHex,
                txPubKeyHex: o.txPubKeyHex,
                subaddrMajor: Number(o.subaddrMajor || 0),
                subaddrMinor: Number(o.subaddrMinor || 0),
                commitmentMaskHex: o.commitmentMaskHex,
                commitmentHex: o.commitmentHex,
                blockHeight: h,
              };
            }
          }
        } catch {
          break;
        }
      }
      lastScannedHeight = scanEnd;
    }

    const candidates = Object.values(merged).filter((o) => !this._spentXmrKeys.has(`${o.txid}:${o.vout}`));
    const bBuf = Buffer.from(xmrW.spendPrivHex, 'hex');
    const BBuf = Buffer.from(xmrW.spendPubHex, 'hex');
    const aBuf = Buffer.from(xmrW.viewPrivHex, 'hex');
    const id1 = scalarToBytesLE(1n).toString('hex');
    const keyImagesHex = candidates.map((o) => {
      const kp = computePartialKeyImageWithDleq({
        signingShareBytes: bBuf,
        verifyingShareBytes: BBuf,
        outputPubKey32: o.outPubKeyHex,
        signerId: id1,
      });
      const deriv = generateKeyDerivation(o.txPubKeyHex, aBuf);
      const hs = derivationToScalar(deriv, o.vout);
      const subOff = deriveSubaddressSecretScalar(aBuf, o.subaddrMajor || 0, o.subaddrMinor || 0);
      return aggregateThresholdKeyImage({
        outputPubKey32: o.outPubKeyHex,
        outputDerivationScalar: hs,
        subaddrOffsetScalar: subOff,
        selectedIds: [id1],
        partialKeyImagesById: new Map([[id1, kp.partialKeyImage]]),
      }).toString('hex');
    });

    const spentResp = keyImagesHex.length > 0
      ? await this._xmrPostEndpoint('/is_key_image_spent', { key_images: keyImagesHex })
      : { spent_status: [] };

    const unlocked = candidates
      .filter((_, idx) => Number(spentResp?.spent_status?.[idx]) === 0)
      .map((o) => {
        const confirmations = o.blockHeight > 0 ? Math.max(1, tipHeight - Number(o.blockHeight) + 1) : 0;
        const amountPiconero = BigInt(o.amountPiconero);
        return {
          key: `${o.txid}:${o.vout}`,
          txid: o.txid,
          vout: Number(o.vout),
          globalIndex: o.globalIndex,
          amountPiconero,
          outPubKeyHex: o.outPubKeyHex,
          txPubKeyHex: o.txPubKeyHex,
          subaddrMajor: Number(o.subaddrMajor || 0),
          subaddrMinor: Number(o.subaddrMinor || 0),
          commitmentMaskHex: o.commitmentMaskHex,
          commitmentHex: o.commitmentHex,
          blockHeight: Number(o.blockHeight || 0),
          confirmations,
        };
      })
      .filter((o) => o.confirmations >= 10 && o.globalIndex !== null && o.amountPiconero > 0n)
      .sort((a, b) => (b.amountPiconero > a.amountPiconero ? 1 : b.amountPiconero < a.amountPiconero ? -1 : 0));

    if (this.xmrCacheFile) {
      try {
        fs.mkdirSync(path.dirname(this.xmrCacheFile), { recursive: true, mode: 0o700 });
        fs.writeFileSync(
          this.xmrCacheFile,
          JSON.stringify(
            {
              address: xmrW.address,
              lastScannedHeight,
              trackedTxids: [...extraTxids],
              ownedOutputs: merged,
              updatedAt: new Date().toISOString(),
            },
            null,
            2
          ) + '\n',
          { mode: 0o600 }
        );
      } catch {
        // non-fatal cache write error
      }
    }

    return { tipHeight, unlocked, feeParams };
  }

  async inspectXahauDestination(destAddr) {
    if (!destAddr || !/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(destAddr)) {
      return { exists: false, hasEvrTrustline: false, balanceDrops: 0n };
    }
    const url = this.rpcUrls.XAH;
    const rpc = (method, params) =>
      this._httpJson(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { method, params: [params] },
      }).then((r) => r.result || r);
    const info = await rpc('account_info', { account: destAddr, ledger_index: 'validated' });
    if (info.status === 'error' || !info.account_data) {
      return { exists: false, hasEvrTrustline: false, balanceDrops: 0n };
    }
    const evrIssuer = this.config?.assets?.EVR?.issuer || 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
    const lines = await rpc('account_lines', { account: destAddr, peer: evrIssuer, ledger_index: 'validated' }).catch(() => ({ lines: [] }));
    const hasEvrTrustline = Boolean((lines.lines || []).find((l) => l.currency === 'EVR'));
    return {
      exists: true,
      hasEvrTrustline,
      balanceDrops: BigInt(info.account_data.Balance || '0'),
    };
  }

  async _httpJson(url, opts = {}) {
    const res = await this.httpReq(url, {
      method: opts.method || 'GET',
      headers: { Accept: 'application/json', ...(opts.headers || {}) },
      body: opts.body !== undefined && opts.body !== null && typeof opts.body !== 'string'
        ? JSON.stringify(opts.body)
        : (opts.body ?? null),
      timeoutMs: this.timeoutMs,
    });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new Error(`HTTP ${res.statusCode} ${url}: ${String(res.text || '').slice(0, 140)}`);
    }
    return JSON.parse(res.text || '{}');
  }

  async fetchAssetBalance({ asset, address }) {
    const assetCfg = this.config?.assets?.[asset] || {};
    const chain = String(assetCfg.chain || asset).toUpperCase();
    if (!address) return 0n;

    if (chain === 'BTC' || chain === 'LTC' || chain === 'ZEC' || chain === 'DASH' || chain === 'DOGE') {
      const base = String(this.rpcUrls[chain] || '').replace(/\/+$/, '');
      if (!base) return 0n;
      if (base.includes('blockcypher.com')) {
        const resp = await this._httpJson(`${base}/addrs/${encodeURIComponent(address)}/balance`);
        return BigInt(resp?.balance || 0);
      }
      if (base.includes('blockchair.com')) {
        const resp = await this._httpJson(`${base}/dashboards/address/${encodeURIComponent(address)}`);
        return BigInt(resp?.data?.[address]?.address?.balance || 0);
      }
      const utxos = await this._httpJson(`${base}/address/${encodeURIComponent(address)}/utxo`);
      let total = 0n;
      for (const u of Array.isArray(utxos) ? utxos : []) {
        if (u?.status?.confirmed !== false) total += BigInt(u.value || 0);
      }
      return total;
    }

    if (chain === 'NIGHT') {
      const base = String(this.rpcUrls.ADA).replace(/\/+$/, '');
      const policyId = String(assetCfg.policyId || '0691b2fecca1ac4f53cb6dfb00b7013e561d1f34403b957cbb5af1fa').toLowerCase();
      const rows = await this._httpJson(`${base}/address_utxos`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { _addresses: [address], _extended: true },
      });
      let total = 0n;
      for (const u of Array.isArray(rows) ? rows : []) {
        for (const ma of Array.isArray(u.asset_list) ? u.asset_list : []) {
          if (String(ma.policy_id || '').toLowerCase() === policyId) {
            total += BigInt(ma.quantity || 0);
          }
        }
      }
      return total;
    }

    if (chain === 'ETH' || chain === 'AVAX' || chain === 'FLR' || chain === 'XDC' || chain === 'HBAR') {
      if (chain === 'HBAR' && /^0\.0\.\d+$/.test(address)) {
        const mirror = String(this.rpcUrls.HBAR_MIRROR || 'https://mainnet-public.mirrornode.hedera.com').replace(/\/+$/, '');
        const acc = await this._httpJson(`${mirror}/api/v1/accounts/${encodeURIComponent(address)}`);
        return BigInt(acc?.balance?.balance || 0);
      }
      const url = this.rpcUrls[chain];
      const normAddr = normalizeEvmAddressHex(address);
      if (assetCfg.tokenContract) {
        const resp = await this._httpJson(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: {
            jsonrpc: '2.0',
            id: 1,
            method: 'eth_call',
            params: [{ to: normalizeEvmAddressHex(assetCfg.tokenContract), data: encodeErc20BalanceOf(normAddr) }, 'latest'],
          },
        });
        return decodeUint256Hex(resp?.result || '0x0', 0);
      }
      const resp = await this._httpJson(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { jsonrpc: '2.0', id: 1, method: 'eth_getBalance', params: [normAddr, 'latest'] },
      });
      const wei = BigInt(resp?.result || '0x0');
      // Hedera JSON-RPC returns 18-dec weibars; SuperDex HBAR uses 8-dec tinybars
      return chain === 'HBAR' ? wei / (10n ** 10n) : wei;
    }

    if (chain === 'VET') {
      const base = String(this.rpcUrls.VET).replace(/\/+$/, '');
      const normAddr = normalizeEvmAddressHex(address);
      const acc = await this._httpJson(`${base}/accounts/${normAddr}`);
      return BigInt(acc?.balance || '0x0');
    }

    if (chain === 'ATOM') {
      const base = String(this.rpcUrls.ATOM).replace(/\/+$/, '');
      const resp = await this._httpJson(`${base}/cosmos/bank/v1beta1/balances/${encodeURIComponent(address)}/by_denom?denom=uatom`);
      return BigInt(resp?.balance?.amount || '0');
    }

    if (chain === 'SUI') {
      const resp = await this._httpJson(this.rpcUrls.SUI, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { jsonrpc: '2.0', id: 1, method: 'suix_getBalance', params: [address, '0x2::sui::SUI'] },
      });
      return BigInt(resp?.result?.totalBalance || '0');
    }

    if (chain === 'IOTA') {
      const resp = await this._httpJson(this.rpcUrls.IOTA, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { jsonrpc: '2.0', id: 1, method: 'iotax_getBalance', params: [address, '0x2::iota::IOTA'] },
      });
      return BigInt(resp?.result?.totalBalance || '0');
    }

    if (chain === 'KAS') {
      const base = String(this.rpcUrls.KAS).replace(/\/+$/, '');
      const resp = await this._httpJson(`${base}/addresses/${encodeURIComponent(address)}/balance`);
      return BigInt(resp?.balance || 0);
    }

    if (chain === 'XPR') {
      const base = String(this.rpcUrls.XPR).replace(/\/+$/, '');
      const resp = await this._httpJson(`${base}/v1/chain/get_currency_balance`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { code: 'eosio.token', account: address, symbol: 'XPR' },
      });
      const first = Array.isArray(resp) ? resp[0] : null;
      if (!first) return 0n;
      const numPart = String(first).trim().split(/\s+/)[0];
      return parseDecimalToAtomic(numPart, 4, { truncate: true });
    }

    if (chain === 'DOT') {
      const subscan = String(this.rpcUrls.DOT_SUBSCAN || 'https://polkadot.api.subscan.io').replace(/\/+$/, '');
      try {
        const resp = await this._httpJson(`${subscan}/api/v2/scan/search`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { key: address },
        });
        const balStr = resp?.data?.account?.balance;
        if (balStr !== undefined && balStr !== null) {
          return parseDecimalToAtomic(String(balStr), 10, { truncate: true });
        }
      } catch {
        // non-fatal subscan fallback miss
      }
      return 0n;
    }

    if (chain === 'CC') {
      const base = String(this.rpcUrls.CC || process.env.CANTON_LEDGER_API_URL || '').replace(/\/+$/, '');
      if (!base) return 0n;
      const auth = process.env.CANTON_LEDGER_JWT ? { Authorization: `Bearer ${process.env.CANTON_LEDGER_JWT}` } : {};
      const resp = await this._httpJson(`${base}/v2/state/active-contracts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...auth },
        body: { filter: { filtersByParty: { [address]: {} } } },
      }).catch(() => null);
      let total = 0n;
      for (const item of Array.isArray(resp) ? resp : (resp?.activeContracts || [])) {
        const amt = item?.createdEvent?.createArgument?.amount?.initialAmount ?? item?.payload?.amount?.initialAmount;
        const parsed = amt !== undefined ? parseCantonDecimalToAtomic(String(amt), 10) : null;
        if (parsed !== null && parsed > 0n) total += parsed;
      }
      return total;
    }

    if (chain === 'ADA') {
      const base = String(this.rpcUrls.ADA).replace(/\/+$/, '');
      const rows = await this._httpJson(`${base}/address_utxos`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { _addresses: [address] },
      });
      let total = 0n;
      for (const u of Array.isArray(rows) ? rows : []) {
        total += BigInt(u.value || 0);
      }
      return total;
    }

    if (chain === 'XRP' || chain === 'XAH') {
      const url = this.rpcUrls[chain];
      const rpc = (method, params) => this._httpJson(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { method, params: [params] },
      }).then((r) => r.result || r);
      const info = await rpc('account_info', { account: address, ledger_index: 'validated' });
      if (!assetCfg.issuer) {
        const drops = BigInt(info.account_data?.Balance || '0');
        const ownerCount = BigInt(info.account_data?.OwnerCount || 0);
        const reserve = 1_050_000n + ownerCount * 200_000n;
        return drops > reserve ? drops - reserve : 0n;
      }
      const lines = await rpc('account_lines', { account: address, ledger_index: 'validated' });
      const codeHex = encodeBookCurrencyCode(assetCfg.onChainCode || asset);
      const hit = (lines.lines || []).find(
        (l) => l.account === assetCfg.issuer && (l.currency === (assetCfg.onChainCode || asset) || String(l.currency || '').toUpperCase() === codeHex)
      );
      if (!hit || String(hit.balance || '').startsWith('-')) return 0n;
      return parseDecimalToAtomic(String(hit.balance), getAssetDecimals(this.config, asset), { truncate: true });
    }

    if (chain === 'XLM') {
      const base = String(this.rpcUrls.XLM).replace(/\/+$/, '');
      const acc = await this._httpJson(`${base}/accounts/${encodeURIComponent(address)}`);
      const balances = Array.isArray(acc.balances) ? acc.balances : [];
      if (!assetCfg.issuer) {
        const nat = balances.find((b) => b.asset_type === 'native');
        if (!nat) return 0n;
        const stroops = parseDecimalToAtomic(String(nat.balance), 7, { truncate: true });
        const reserve = 15_000_000n;
        return stroops > reserve ? stroops - reserve : 0n;
      }
      const hit = balances.find(
        (b) => b.asset_code === (assetCfg.onChainCode || 'USDC') && b.asset_issuer === assetCfg.issuer
      );
      return hit ? parseDecimalToAtomic(String(hit.balance), getAssetDecimals(this.config, asset), { truncate: true }) : 0n;
    }

    if (chain === 'SOL') {
      const url = this.rpcUrls.SOL;
      if (!assetCfg.mint) {
        const resp = await this._httpJson(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { jsonrpc: '2.0', id: 1, method: 'getBalance', params: [address, { commitment: 'confirmed' }] },
        });
        return BigInt(resp?.result?.value || 0);
      }
      const resp = await this._httpJson(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: {
          jsonrpc: '2.0',
          id: 1,
          method: 'getTokenAccountsByOwner',
          params: [address, { mint: assetCfg.mint }, { encoding: 'jsonParsed', commitment: 'confirmed' }],
        },
      });
      let sum = 0n;
      for (const acc of resp?.result?.value || []) {
        const amt = acc?.account?.data?.parsed?.info?.tokenAmount?.amount;
        if (amt && /^\d+$/.test(String(amt))) sum += BigInt(amt);
      }
      return sum;
    }

    if (chain === 'ALGO') {
      const base = String(this.rpcUrls.ALGO).replace(/\/+$/, '');
      const acc = await this._httpJson(`${base}/v2/accounts/${encodeURIComponent(address)}`);
      if (assetCfg.asaId !== undefined && assetCfg.asaId !== null) {
        const hit = (acc.assets || []).find((a) => Number(a['asset-id']) === Number(assetCfg.asaId));
        return BigInt(hit?.amount || 0);
      }
      const total = BigInt(acc.amount || 0);
      const minBal = BigInt(acc['min-balance'] || 100_000);
      return total > minBal ? total - minBal : 0n;
    }

    if (chain === 'NEAR') {
      const url = this.rpcUrls.NEAR;
      if (assetCfg.tokenContract) {
        const argsBase64 = Buffer.from(JSON.stringify({ account_id: address }), 'utf8').toString('base64');
        const resp = await this._httpJson(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: {
            jsonrpc: '2.0',
            id: 1,
            method: 'query',
            params: {
              request_type: 'call_function',
              finality: 'final',
              account_id: assetCfg.tokenContract,
              method_name: 'ft_balance_of',
              args_base64: argsBase64,
            },
          },
        });
        const decoded = JSON.parse(Buffer.from(resp?.result?.result || []).toString('utf8') || '"0"');
        return BigInt(String(decoded).replace(/^"|"$/g, '') || '0');
      }
      const resp = await this._httpJson(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: {
          jsonrpc: '2.0',
          id: 1,
          method: 'query',
          params: { request_type: 'view_account', finality: 'final', account_id: address },
        },
      });
      const yocto = BigInt(resp?.result?.amount || '0');
      const dec = getAssetDecimals(this.config, asset);
      return scaleDecimalsBigInt(yocto, 24, dec);
    }

    if (chain === 'XMR') {
      if (this.xmrOutputsProvider) {
        const out = await this.xmrOutputsProvider({ address, asset });
        if (typeof out === 'bigint') return out;
        if (Array.isArray(out?.inputs)) {
          return out.inputs.reduce((s, inp) => s + BigInt(inp.amountPiconero || 0), 0n);
        }
        return BigInt(out?.spendableAtomic || 0);
      }
      const disc = await this._discoverUnlockedXmrOutputs(this.wallets.XMR);
      return disc.unlocked.reduce((s, o) => s + o.amountPiconero, 0n);
    }

    return 0n;
  }

  async fetchTxParams({
    chain,
    asset = null,
    address,
    wallet = null,
    destAddr = null,
    activateXahAccount = false,
    requiredAmountAtomic = null,
  }) {
    const c = String(chain || '').toUpperCase();
    if (c === 'BTC' || c === 'LTC' || c === 'ZEC' || c === 'DASH' || c === 'DOGE') {
      const base = String(this.rpcUrls[c] || '').replace(/\/+$/, '');
      if (!base) return {};
      if (base.includes('blockcypher.com')) {
        const resp = await this._httpJson(`${base}/addrs/${encodeURIComponent(address)}?unspentOnly=true&includeScript=true`);
        const refs = Array.isArray(resp?.txrefs) ? resp.txrefs : [];
        const utxos = refs.map((u) => ({
          txid: u.tx_hash,
          vout: Number(u.tx_output_n),
          valueSats: BigInt(u.value),
          ...(u.script ? { scriptPubKey: u.script } : {}),
        }));
        return { utxos, feeSats: c === 'DOGE' ? 1_000_000n : 1_000n };
      }
      if (base.includes('blockchair.com')) {
        const resp = await this._httpJson(`${base}/dashboards/address/${encodeURIComponent(address)}`);
        const raw = Array.isArray(resp?.data?.[address]?.utxo) ? resp.data[address].utxo : [];
        const utxos = raw.map((u) => ({ txid: u.transaction_hash, vout: Number(u.index), valueSats: BigInt(u.value) }));
        return { utxos, feeSats: 10_000n };
      }
      const utxosRaw = await this._httpJson(`${base}/address/${encodeURIComponent(address)}/utxo`);
      const utxos = (Array.isArray(utxosRaw) ? utxosRaw : [])
        .filter((u) => u?.status?.confirmed !== false)
        .map((u) => ({ txid: u.txid, vout: Number(u.vout), valueSats: BigInt(u.value) }));
      return { utxos, feeSats: c === 'LTC' || c === 'DASH' ? 1000n : (c === 'ZEC' ? 10000n : (c === 'DOGE' ? 1000000n : 600n)) };
    }
    if (c === 'ETH' || c === 'AVAX' || c === 'FLR' || c === 'XDC' || c === 'HBAR') {
      const url = this.rpcUrls[c];
      const normAddr = normalizeEvmAddressHex(address);
      const [nonceRes, gasRes] = await Promise.all([
        this._httpJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 1, method: 'eth_getTransactionCount', params: [normAddr, 'pending'] } }),
        this._httpJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 2, method: 'eth_gasPrice', params: [] } }),
      ]);
      const gasPrice = BigInt(gasRes?.result || '0x3b9aca00');
      const useLegacy = c === 'XDC' || c === 'HBAR';
      return {
        chainId: EVM_CHAIN_IDS[c],
        nonce: BigInt(nonceRes?.result || '0x0'),
        gasPrice,
        ...(useLegacy ? { type: 0 } : { type: 2, maxFeePerGas: gasPrice * 2n, maxPriorityFeePerGas: gasPrice / 10n > 1_000_000_000n ? gasPrice / 10n : 1_000_000_000n }),
      };
    }
    if (c === 'VET') {
      const base = String(this.rpcUrls.VET).replace(/\/+$/, '');
      const best = await this._httpJson(`${base}/blocks/best`);
      return {
        chainTag: 0x4a,
        blockRef: String(best?.id || '0x0000000000000000').slice(0, 18),
        nonce: BigInt(Date.now()),
      };
    }
    if (c === 'ATOM') {
      const base = String(this.rpcUrls.ATOM).replace(/\/+$/, '');
      const resp = await this._httpJson(`${base}/cosmos/auth/v1beta1/accounts/${encodeURIComponent(address)}`);
      const acc = resp?.account?.base_account || resp?.account || {};
      return {
        chainId: 'cosmoshub-4',
        accountNumber: BigInt(acc.account_number || 0),
        sequence: BigInt(acc.sequence || 0),
      };
    }
    if (c === 'KAS') {
      const base = String(this.rpcUrls.KAS || 'https://api.kaspa.org').replace(/\/+$/, '');
      const rows = await this._httpJson(`${base}/addresses/${encodeURIComponent(address)}/utxos`);
      const utxos = (Array.isArray(rows) ? rows : []).map((u) => ({
        txid: u?.outpoint?.transactionId || u?.transactionId,
        index: Number(u?.outpoint?.index ?? u?.index ?? 0),
        amountSompi: BigInt(u?.utxoEntry?.amount ?? u?.amount ?? 0),
        scriptPubKeyHex: u?.utxoEntry?.scriptPublicKey?.scriptPublicKey || u?.scriptPublicKeyHex || '',
        scriptPubKeyVersion: Number(u?.utxoEntry?.scriptPublicKey?.version ?? 0),
      }));
      return { utxos, feeSompi: 10000n };
    }
    if (c === 'DOT') {
      const url = this.rpcUrls.DOT || 'https://polkadot-rpc.publicnode.com';
      const [nonceRes, rtRes, genRes] = await Promise.all([
        this._httpJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 1, method: 'system_accountNextIndex', params: [address] } }),
        this._httpJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 2, method: 'state_getRuntimeVersion', params: [] } }),
        this._httpJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 3, method: 'chain_getBlockHash', params: [0] } }),
      ]);
      let hasCheckMetadataHash = true;
      try {
        const metaRes = await this._httpJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 4, method: 'state_getMetadata', params: [] } });
        hasCheckMetadataHash = resolvePolkadotMetadataV14(metaRes?.result || '').hasCheckMetadataHash;
      } catch {
        hasCheckMetadataHash = true;
      }
      return {
        nonce: Number(nonceRes?.result || 0),
        specVersion: Number(rtRes?.result?.specVersion || 2007002),
        txVersion: Number(rtRes?.result?.transactionVersion || 26),
        genesisHashHex: String(genRes?.result || '').replace(/^0x/i, ''),
        hasCheckMetadataHash,
      };
    }
    if (c === 'XPR') {
      const base = String(this.rpcUrls.XPR || 'https://proton.greymass.com').replace(/\/+$/, '');
      const info = await this._httpJson(`${base}/v1/chain/get_info`);
      return {
        chainIdHex: info.chain_id,
        headBlockTimeIso: info.head_block_time,
        headBlockIdHex: info.head_block_id,
      };
    }
    if (c === 'SUI' || c === 'IOTA') {
      const url = this.rpcUrls[c] || (c === 'IOTA' ? 'https://api.mainnet.iota.cafe' : 'https://fullnode.mainnet.sui.io:443');
      const xPfx = c === 'IOTA' ? 'iotax' : 'suix';
      const coinType = c === 'IOTA' ? '0x2::iota::IOTA' : '0x2::sui::SUI';
      const [coinsRes, priceRes] = await Promise.all([
        this._httpJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 1, method: `${xPfx}_getCoins`, params: [address, coinType, null, 20] } }),
        this._httpJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: { jsonrpc: '2.0', id: 2, method: `${xPfx}_getReferenceGasPrice`, params: [] } }),
      ]);
      const gasCoins = (coinsRes?.result?.data || []).map((x) => ({
        objectId: x.coinObjectId,
        version: x.version,
        digest: x.digest,
        balance: x.balance,
      }));
      return { gasCoins, gasPrice: BigInt(priceRes?.result || 1000) };
    }
    if (c === 'CC') {
      return {
        ledgerApiUrl: this.rpcUrls.CC || process.env.CANTON_LEDGER_API_URL || null,
      };
    }
    if (c === 'NIGHT') {
      const base = String(this.rpcUrls.ADA).replace(/\/+$/, '');
      const [rows, tips] = await Promise.all([
        this._httpJson(`${base}/address_utxos`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { _addresses: [address], _extended: true },
        }),
        this._httpJson(`${base}/tip`).catch(() => []),
      ]);
      const tipSlot = Number(tips?.[0]?.abs_slot || 0);
      return {
        utxos: (Array.isArray(rows) ? rows : []).map((u) => ({
          txid: u.tx_hash,
          vout: Number(u.tx_index),
          valueLovelace: BigInt(u.value),
          assetList: Array.isArray(u.asset_list) ? u.asset_list : [],
        })),
        ttlSlot: tipSlot > 0 ? tipSlot + 1800 : null,
      };
    }
    if (c === 'ADA') {
      const base = String(this.rpcUrls.ADA).replace(/\/+$/, '');
      const [rows, tips] = await Promise.all([
        this._httpJson(`${base}/address_utxos`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { _addresses: [address] },
        }),
        this._httpJson(`${base}/tip`).catch(() => []),
      ]);
      const tipSlot = Number(tips?.[0]?.abs_slot || 0);
      return {
        utxos: (Array.isArray(rows) ? rows : []).map((u) => ({
          txid: u.tx_hash,
          vout: Number(u.tx_index),
          valueLovelace: BigInt(u.value),
        })),
        ttlSlot: tipSlot > 0 ? tipSlot + 1800 : null,
      };
    }
    if (c === 'XRP' || c === 'XAH') {
      const url = this.rpcUrls[c];
      const resp = await this._httpJson(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { method: 'account_info', params: [{ account: address, ledger_index: 'validated' }] },
      });
      const r = resp.result || resp;
      const out = {
        sequence: Number(r.account_data?.Sequence || 1),
        lastLedgerSequence: r.ledger_index ? Number(r.ledger_index) + 40 : null,
      };
      if (c === 'XAH') {
        out.networkId = Number(this.config?.rpc?.xah?.networkId || 21337);
        out.feeDrops = activateXahAccount ? '500' : '1500';
        if (activateXahAccount) {
          const destState = destAddr
            ? await this.inspectXahauDestination(destAddr).catch(() => ({ exists: false, hasEvrTrustline: false }))
            : { exists: false, hasEvrTrustline: false };
          out.useRemit = true;
          out.starterXahDrops = !destState.exists ? '500000' : (!destState.hasEvrTrustline ? '10000' : '100');
          out.destState = destState;
        }
      }
      return out;
    }
    if (c === 'XLM') {
      const base = String(this.rpcUrls.XLM).replace(/\/+$/, '');
      const acc = await this._httpJson(`${base}/accounts/${encodeURIComponent(address)}`);
      return { sequence: BigInt(acc.sequence || '0') + 1n };
    }
    if (c === 'SOL') {
      const resp = await this._httpJson(this.rpcUrls.SOL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { jsonrpc: '2.0', id: 1, method: 'getLatestBlockhash', params: [{ commitment: 'confirmed' }] },
      });
      return { recentBlockhash: resp?.result?.value?.blockhash };
    }
    if (c === 'ALGO') {
      const base = String(this.rpcUrls.ALGO).replace(/\/+$/, '');
      const p = await this._httpJson(`${base}/v2/transactions/params`);
      return {
        feeMicroAlgos: Math.max(1000, Number(p['min-fee'] || 1000)),
        firstValid: Number(p['last-round'] || 1),
        lastValid: Number(p['last-round'] || 1) + 1000,
        genesisId: p['genesis-id'] || 'mainnet-v1.0',
        genesisHashBase64: p['genesis-hash'],
      };
    }
    if (c === 'NEAR') {
      const pub32 = wallet?.privKey32 || wallet?.secretKeyHex
        ? Buffer.from(ed25519.getPublicKey(Uint8Array.from(Buffer.isBuffer(wallet.privKey32) ? wallet.privKey32 : Buffer.from(wallet.privKey32 || wallet.secretKeyHex, 'hex'))))
        : null;
      const pubBase58 = pub32 ? `ed25519:${require('../src/chains/solana').encodeSolanaBase58(pub32)}` : wallet?.publicKey;
      const resp = await this._httpJson(this.rpcUrls.NEAR, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: {
          jsonrpc: '2.0',
          id: 1,
          method: 'query',
          params: {
            request_type: 'view_access_key',
            finality: 'final',
            account_id: address,
            public_key: pubBase58,
          },
        },
      });
      return {
        nonce: BigInt(resp?.result?.nonce || 0) + 1n,
        blockHash: resp?.result?.block_hash,
      };
    }
    if (c === 'XMR') {
      if (this.xmrOutputsProvider) {
        const out = await this.xmrOutputsProvider({ address, asset: asset || 'XMR' });
        return {
          inputs: Array.isArray(out?.inputs) ? out.inputs : [],
          ...(out?.feePiconero !== undefined ? { feePiconero: out.feePiconero } : {}),
        };
      }
      const xmrW = wallet || this.wallets.XMR;
      const disc = await this._discoverUnlockedXmrOutputs(xmrW);
      if (!disc.unlocked.length) {
        return { inputs: [], network: 'mainnet' };
      }
      const reqAmt = requiredAmountAtomic !== null && requiredAmountAtomic !== undefined ? BigInt(requiredAmountAtomic) : 1n;
      const selected = [];
      let sum = 0n;
      let estFee = estimateMoneroFeePiconero(1, 2, disc.feeParams);
      for (const enote of disc.unlocked) {
        selected.push(enote);
        sum += enote.amountPiconero;
        estFee = estimateMoneroFeePiconero(selected.length, 2, disc.feeParams);
        if (sum > reqAmt + estFee) break;
      }
      const adapter = new MoneroDaemonRpcAdapter({
        rpcUrls: this._xmrRpcList(),
        spendPubKeyHex: xmrW.spendPubHex,
        viewPrivKeyHex: xmrW.viewPrivHex,
        maxSubaddrMinor: 8,
        indexFilePath: null,
        timeoutMs: this.timeoutMs,
      });
      const ringsByKey = await adapter.buildDecoyRings(selected, crypto.randomBytes(32), XMR_DEFAULT_RING_SIZE);
      return {
        network: 'mainnet',
        inputs: selected.map((e) => ({ ...e, ring: ringsByKey[e.key] })),
        feePiconero: estFee,
        _selectedKeys: selected.map((e) => e.key),
      };
    }
    return {};
  }
}

/**
 * Builds default 10-chain native L1 broadcasters backed by SuperDex's zero-dep RPC adapters.
 */
function createDefaultBroadcasters({ config = {}, rpcUrls = {}, httpReq = httpRequest } = {}) {
  const urls = {
    BTC: 'https://blockstream.info/api',
    LTC: 'https://litecoinspace.org/api',
    ADA: 'https://api.koios.rest/api/v1',
    NIGHT: 'https://api.koios.rest/api/v1',
    XRP: 'https://xrplcluster.com',
    XAH: 'https://xahau.network',
    XLM: 'https://horizon.stellar.org',
    SOL: 'https://api.mainnet-beta.solana.com',
    ALGO: 'https://mainnet-api.algonode.cloud',
    NEAR: 'https://rpc.mainnet.near.org',
    XMR: (Array.isArray(config?.rpc?.xmr?.rpcUrls) && config.rpc.xmr.rpcUrls.length > 0)
      ? config.rpc.xmr.rpcUrls
      : DEFAULT_XMR_MAINNET_RPCS,
    ETH: 'https://ethereum-rpc.publicnode.com',
    AVAX: 'https://api.avax.network/ext/bc/C/rpc',
    FLR: 'https://flare-api.flare.network/ext/C/rpc',
    XDC: 'https://erpc.xinfin.network',
    HBAR: 'https://mainnet.hashio.io/api',
    VET: 'https://mainnet.vechain.org',
    DOGE: 'https://api.blockcypher.com/v1/doge/main',
    DASH: 'https://api.blockcypher.com/v1/dash/main',
    ZEC: 'https://api.blockchair.com/zcash',
    ATOM: 'https://cosmos-rest.publicnode.com',
    SUI: 'https://fullnode.mainnet.sui.io:443',
    IOTA: 'https://api.mainnet.iota.cafe',
    KAS: 'https://api.kaspa.org',
    DOT: 'https://polkadot-rpc.publicnode.com',
    XPR: 'https://proton.greymass.com',
    CC: process.env.CANTON_LEDGER_API_URL || '',
    ...(config.rpcUrls || {}),
    ...rpcUrls,
  };
  const makeEvmBroadcaster = (url) => ({
    async broadcastTx(rawHex, txid) {
      const res = await httpReq(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [rawHex] }),
        timeoutMs: 12000,
      });
      const parsed = JSON.parse(res.text || '{}');
      if (parsed?.error) return { ok: false, error: parsed.error.message || JSON.stringify(parsed.error) };
      return { ok: true, txid: parsed?.result || txid };
    },
  });
  const makeBlockCypherBroadcaster = (baseUrl) => ({
    async broadcastTx(rawHex, txid) {
      const clean = String(baseUrl).replace(/\/+$/, '');
      const res = await httpReq(`${clean}/txs/push`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tx: rawHex }),
        timeoutMs: 12000,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) {
        return { ok: false, error: `HTTP ${res.statusCode}: ${String(res.text || '').slice(0, 120)}` };
      }
      const parsed = JSON.parse(res.text || '{}');
      return { ok: true, txid: parsed?.tx?.hash || txid };
    },
  });
  const makeMoveBroadcaster = (url, method) => ({
    async broadcastTx(payload, txid) {
      const txBytesBase64 = typeof payload === 'object' ? payload.txBytesBase64 : payload;
      const sig = typeof payload === 'object' ? payload.serializedSignatureBase64 : null;
      const res = await httpReq(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: [txBytesBase64, [sig], { showEffects: true }] }),
        timeoutMs: 12000,
      });
      const parsed = JSON.parse(res.text || '{}');
      if (parsed?.error) return { ok: false, error: parsed.error.message || JSON.stringify(parsed.error) };
      return { ok: true, txid: parsed?.result?.digest || txid };
    },
  });
  const koiosAdapter = new CardanoKoiosBinaryAdapter({ koiosUrl: urls.ADA });
  return {
    BTC: new BitcoinEsploraBinaryAdapter({ chain: 'BTC', esploraUrl: urls.BTC }),
    LTC: new BitcoinEsploraBinaryAdapter({ chain: 'LTC', esploraUrl: urls.LTC }),
    ADA: koiosAdapter,
    NIGHT: koiosAdapter,
    XRP: new XrplRpcAdapter({ chain: 'XRP', rpcUrl: urls.XRP }),
    XAH: new XrplRpcAdapter({ chain: 'XAH', rpcUrl: urls.XAH }),
    XLM: new StellarHorizonAdapter({ horizonUrl: urls.XLM }),
    SOL: new SolanaRpcAdapter({ rpcUrl: urls.SOL }),
    ALGO: new AlgorandRpcAdapter({ algodUrl: urls.ALGO }),
    NEAR: new NearRpcAdapter({ rpcUrl: urls.NEAR }),
    XMR: new MoneroDaemonRpcAdapter({ rpcUrls: Array.isArray(urls.XMR) ? urls.XMR : [urls.XMR] }),
    ETH: makeEvmBroadcaster(urls.ETH),
    AVAX: makeEvmBroadcaster(urls.AVAX),
    FLR: makeEvmBroadcaster(urls.FLR),
    XDC: makeEvmBroadcaster(urls.XDC),
    HBAR: makeEvmBroadcaster(urls.HBAR),
    VET: {
      async broadcastTx(rawHex, txid) {
        const res = await httpReq(`${String(urls.VET).replace(/\/+$/, '')}/transactions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ raw: rawHex }),
          timeoutMs: 12000,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) return { ok: false, error: `HTTP ${res.statusCode}` };
        const parsed = JSON.parse(res.text || '{}');
        return { ok: true, txid: parsed?.id || txid };
      },
    },
    DOGE: String(urls.DOGE).includes('blockcypher.com')
      ? makeBlockCypherBroadcaster(urls.DOGE)
      : new ZcashDashRpcAdapter({ chain: 'DOGE', rpcUrl: urls.DOGE }),
    DASH: String(urls.DASH).includes('blockcypher.com')
      ? makeBlockCypherBroadcaster(urls.DASH)
      : new ZcashDashRpcAdapter({ chain: 'DASH', rpcUrl: urls.DASH }),
    ZEC: String(urls.ZEC).includes('blockchair.com')
      ? {
          async broadcastTx(rawHex, txid) {
            const res = await httpReq(`${String(urls.ZEC).replace(/\/+$/, '')}/push/transaction`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ data: rawHex }),
              timeoutMs: 12000,
            });
            if (res.statusCode < 200 || res.statusCode >= 300) return { ok: false, error: `HTTP ${res.statusCode}` };
            const parsed = JSON.parse(res.text || '{}');
            return { ok: true, txid: parsed?.data?.transaction_hash || txid };
          },
        }
      : new ZcashDashRpcAdapter({ chain: 'ZEC', rpcUrl: urls.ZEC }),
    ATOM: {
      async broadcastTx(txBytesBase64, txid) {
        const res = await httpReq(`${String(urls.ATOM).replace(/\/+$/, '')}/cosmos/tx/v1beta1/txs`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tx_bytes: txBytesBase64, mode: 'BROADCAST_MODE_SYNC' }),
          timeoutMs: 12000,
        });
        const parsed = JSON.parse(res.text || '{}');
        const code = Number(parsed?.tx_response?.code || 0);
        if (res.statusCode < 200 || res.statusCode >= 300 || code !== 0) {
          return { ok: false, error: parsed?.tx_response?.raw_log || `HTTP ${res.statusCode} code=${code}` };
        }
        return { ok: true, txid: parsed?.tx_response?.txhash || txid };
      },
    },
    SUI: makeMoveBroadcaster(urls.SUI, 'sui_executeTransactionBlock'),
    IOTA: makeMoveBroadcaster(urls.IOTA, 'iota_executeTransactionBlock'),
    KAS: new KaspaRestAdapter({ apiUrl: urls.KAS }),
    DOT: new PolkadotRpcAdapter({ rpcUrl: urls.DOT }),
    XPR: new ProtonAntelopeAdapter({ rpcUrl: urls.XPR }),
    ...(urls.CC
      ? {
          CC: {
            async broadcastTx(commandPayload, txid) {
              const auth = process.env.CANTON_LEDGER_JWT ? { Authorization: `Bearer ${process.env.CANTON_LEDGER_JWT}` } : {};
              const res = await httpReq(`${String(urls.CC).replace(/\/+$/, '')}/v2/commands/submit-and-wait`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', ...auth },
                body: JSON.stringify(commandPayload),
                timeoutMs: 12000,
              });
              if (res.statusCode < 200 || res.statusCode >= 300) {
                return { ok: false, error: `Canton HTTP ${res.statusCode}: ${String(res.text || '').slice(0, 140)}` };
              }
              const parsed = JSON.parse(res.text || '{}');
              return { ok: true, txid: parsed?.updateId || parsed?.transactionId || txid };
            },
          },
        }
      : {}),
  };
}

/**
 * Pure-JS Single-Key Direct L1 Transfer & Delivery Transaction Builder & Broadcaster
 * Covers ALL 10 native L1 chains & ALL 16 supported assets with zero extra dependencies.
 */
class DirectL1DeliveryExecutor {
  constructor({ config = {}, wallets = {}, broadcasters = {}, chainStateProvider = null } = {}) {
    this.config = config;
    this.wallets = resolveSolverWallets(wallets);
    this.broadcasters = broadcasters;
    this.chainStateProvider = chainStateProvider;
  }

  buildSignedDeliveryTx({
    intentId,
    outputAsset,
    destChain = null,
    destAddr,
    amountAtomic,
    activateXahAccount = false,
    wallet = null,
    txParams = {},
  }) {
    return this.buildSignedL1TransferTx({
      asset: outputAsset,
      chain: destChain,
      destAddr,
      amountAtomic,
      memoText: buildRfqFillMemo(intentId),
      intentId,
      activateXahAccount,
      wallet,
      txParams,
    });
  }

  buildSignedL1TransferTx({
    asset,
    chain = null,
    destAddr,
    amountAtomic,
    memoText = null,
    destinationTag = undefined,
    intentId = null,
    activateXahAccount = false,
    wallet = null,
    txParams = {},
  }) {
    const assetCfg = this.config?.assets?.[asset] || {};
    const resolvedChain = String(chain || assetCfg.chain || asset).toUpperCase();
    const amt = toBigInt(amountAtomic, 'deliveryAmountAtomic');
    const w = wallet || this.wallets[resolvedChain];
    if (!w) throw new Error(`Missing solver L1 wallet for chain ${resolvedChain}`);
    const cleanMemo = memoText !== null && memoText !== undefined && String(memoText).length > 0
      ? String(memoText)
      : null;

    if (resolvedChain === 'BTC' || resolvedChain === 'LTC') {
      const hrpNetwork = txParams.network || (resolvedChain === 'LTC' ? 'ltc' : 'mainnet');
      const rawPriv = w.privKey32 || w.secretKeyHex;
      if (!rawPriv) throw new Error(`Missing privKey32/secretKeyHex for ${resolvedChain} L1 transfer`);
      const tapWallet = w.scriptPubKeyHex ? w : deriveSingleKeyTaprootWallet(rawPriv, { network: hrpNetwork });
      const walletSpkBuf = Buffer.from(tapWallet.scriptPubKeyHex, 'hex');
      const utxos = Array.isArray(txParams.utxos) ? txParams.utxos : [];
      if (utxos.length === 0) throw new Error(`Missing solver UTXOs for ${resolvedChain} L1 transfer`);
      const feeSats = toBigInt(txParams.feeSats ?? (resolvedChain === 'LTC' ? 1000n : 600n), 'feeSats');
      const dustLimit = BigInt(resolvedChain === 'LTC' ? 5460 : 546);
      const totalIn = utxos.reduce((s, u) => s + BigInt(u.valueSats), 0n);
      if (totalIn < amt + feeSats) throw new Error(`Insufficient ${resolvedChain} solver UTXO balance`);

      const outputs = [
        { valueSats: amt, scriptPubKey: scriptPubKeyFromAddress(destAddr) },
      ];
      if (cleanMemo) {
        outputs.push({ valueSats: 0n, scriptPubKey: buildOpReturnScript(cleanMemo) });
      }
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
        chain: resolvedChain,
        txid: normalizeChainTxid(resolvedChain, built.txid),
        vout: 0,
        rawHex: built.rawHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'ZEC' || resolvedChain === 'DASH' || resolvedChain === 'DOGE') {
      const rawPriv = w.privKey32 || w.secretKeyHex || w.privKeyHex;
      if (!rawPriv) throw new Error(`Missing privKey32/secretKeyHex for ${resolvedChain} L1 transfer`);
      const net = txParams.network || w.network || 'mainnet';
      const walletObj = w.scriptPubKeyHex
        ? w
        : (resolvedChain === 'ZEC'
          ? deriveZcashTransparentWallet(rawPriv, { network: net })
          : resolvedChain === 'DOGE'
            ? deriveDogecoinSingleKeyWallet(rawPriv, { network: net })
            : deriveDashSingleKeyWallet(rawPriv, { network: net }));
      const walletSpkBuf = Buffer.from(walletObj.scriptPubKeyHex, 'hex');
      const utxos = Array.isArray(txParams.utxos) ? txParams.utxos : [];
      if (utxos.length === 0) throw new Error(`Missing solver UTXOs for ${resolvedChain} L1 transfer`);
      const feeSats = toBigInt(txParams.feeSats ?? (resolvedChain === 'ZEC' ? 10_000n : resolvedChain === 'DOGE' ? 1_000_000n : 1_000n), 'feeSats');
      const dustLimit = BigInt(resolvedChain === 'ZEC' ? 546 : resolvedChain === 'DOGE' ? 1_000_000 : 5460);
      const totalIn = utxos.reduce((s, u) => s + BigInt(u.valueSats), 0n);
      if (totalIn < amt + feeSats) throw new Error(`Insufficient ${resolvedChain} solver UTXO balance`);

      const destSpk = resolvedChain === 'ZEC'
        ? zcashScriptPubKeyFromAddress(destAddr)
        : resolvedChain === 'DOGE'
          ? dogecoinScriptPubKeyFromAddress(destAddr)
          : dashScriptPubKeyFromAddress(destAddr);
      const outputs = [{ valueSats: amt, scriptPubKey: destSpk }];
      if (cleanMemo) {
        outputs.push({ valueSats: 0n, scriptPubKey: buildOpReturnScript(cleanMemo) });
      }
      const change = totalIn - amt - feeSats;
      if (change >= dustLimit) {
        outputs.push({ valueSats: change, scriptPubKey: walletSpkBuf });
      }
      const built = resolvedChain === 'ZEC'
        ? signSingleKeyZcashTransparentTx({
            utxos,
            outputs,
            privKey32: rawPriv,
            expiryHeight: Number(txParams.expiryHeight || 0),
            ...(txParams.consensusBranchId !== undefined ? { consensusBranchId: txParams.consensusBranchId } : {}),
          })
        : resolvedChain === 'DOGE'
          ? signSingleKeyDogecoinTx({ utxos, outputs, privKey32: rawPriv })
          : signSingleKeyDashTx({ utxos, outputs, privKey32: rawPriv });
      return {
        chain: resolvedChain,
        txid: normalizeChainTxid(resolvedChain, built.txid),
        vout: 0,
        rawHex: built.rawHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'ETH' || resolvedChain === 'AVAX' || resolvedChain === 'FLR' || resolvedChain === 'XDC' || resolvedChain === 'HBAR') {
      const rawPriv = w.privKey32 || w.secretKeyHex || w.privKeyHex;
      if (!rawPriv) throw new Error(`Missing privKey32/privKeyHex for ${resolvedChain} L1 transfer`);
      const cid = Number(txParams.chainId || EVM_CHAIN_IDS[resolvedChain]);
      const useLegacy = resolvedChain === 'XDC' || resolvedChain === 'HBAR' || txParams.type === 0;
      const isToken = Boolean(assetCfg.tokenContract);
      const to = isToken ? assetCfg.tokenContract : destAddr;
      const value = isToken ? 0n : (resolvedChain === 'HBAR' ? amt * (10n ** 10n) : amt);
      const data = isToken
        ? `${encodeErc20Transfer(destAddr, amt)}${cleanMemo ? Buffer.from(cleanMemo, 'utf8').toString('hex') : ''}`
        : (cleanMemo ? `0x${Buffer.from(cleanMemo, 'utf8').toString('hex')}` : '0x');
      const signed = signEvmTransaction({
        chainId: cid,
        nonce: BigInt(txParams.nonce ?? 0n),
        to,
        value,
        data,
        gasLimit: BigInt(txParams.gasLimit ?? (isToken ? 85_000n : 26_000n)),
        ...(useLegacy
          ? { type: 0, gasPrice: BigInt(txParams.gasPrice ?? 12_500_000_000n) }
          : {
              type: 2,
              maxFeePerGas: BigInt(txParams.maxFeePerGas ?? 30_000_000_000n),
              maxPriorityFeePerGas: BigInt(txParams.maxPriorityFeePerGas ?? 1_500_000_000n),
            }),
        privKey32: rawPriv,
      });
      return {
        chain: resolvedChain,
        txid: normalizeChainTxid(resolvedChain, signed.txHash),
        vout: 0,
        rawHex: signed.rawHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'VET') {
      const rawPriv = w.privKey32 || w.secretKeyHex || w.privKeyHex;
      if (!rawPriv) throw new Error('Missing privKey32/privKeyHex for VET L1 transfer');
      const signed = signVechainThorTransaction({
        chainTag: Number(txParams.chainTag ?? 0x4a),
        blockRef: txParams.blockRef || '0x0000000000000000',
        clauses: [{
          to: destAddr,
          value: amt,
          data: cleanMemo ? `0x${Buffer.from(cleanMemo, 'utf8').toString('hex')}` : '0x',
        }],
        gas: Number(txParams.gas ?? 25000),
        nonce: BigInt(txParams.nonce ?? Date.now()),
        privKey32: rawPriv,
      });
      return {
        chain: 'VET',
        txid: normalizeChainTxid('VET', signed.txHash),
        vout: 0,
        rawHex: signed.rawHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'ATOM') {
      const rawPriv = w.privKey32 || w.secretKeyHex || w.privKeyHex;
      if (!rawPriv) throw new Error('Missing privKey32/privKeyHex for ATOM L1 transfer');
      const cw = deriveCosmosWalletFromPrivKey(rawPriv, 'cosmos');
      const msg = encodeCosmosMsgSend({
        fromAddress: w.address || cw.address,
        toAddress: destAddr,
        amount: { denom: 'uatom', amount: amt.toString() },
      });
      const signed = buildAndSignCosmosTx({
        messages: [msg],
        memo: cleanMemo || '',
        chainId: txParams.chainId || 'cosmoshub-4',
        accountNumber: BigInt(txParams.accountNumber ?? 0n),
        sequence: BigInt(txParams.sequence ?? 0n),
        gasLimit: Number(txParams.gasLimit ?? 150000),
        feeAmount: txParams.feeAmount || [{ denom: 'uatom', amount: '5000' }],
        privKey32: cw.privKey32,
      });
      return {
        chain: 'ATOM',
        txid: normalizeChainTxid('ATOM', signed.txHash),
        vout: 0,
        rawBase64: signed.txBytesBase64,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'NIGHT') {
      const priv32 = Buffer.isBuffer(w.privKey32) ? w.privKey32 : Buffer.from(w.privKey32 || w.secretKeyHex || w.privKeyHex, 'hex');
      const pub32 = Buffer.from(ed25519.getPublicKey(priv32));
      const solverAddr = w.address || cardanoEnterpriseAddressFromEd25519Pub(pub32, txParams.network || 'mainnet').address;
      const utxos = Array.isArray(txParams.utxos) ? txParams.utxos : [];
      if (utxos.length === 0) throw new Error('Missing solver Cardano UTXOs for NIGHT transfer');
      const policyIdHex = String(assetCfg.policyId || '0691b2fecca1ac4f53cb6dfb00b7013e561d1f34403b957cbb5af1fa').toLowerCase();
      const assetNameHex = '4e49474854'; // "NIGHT"
      const feeLovelace = toBigInt(txParams.feeLovelace ?? 200_000n, 'feeLovelace');
      const minAdaWithToken = 1_500_000n;
      const totalLovelace = utxos.reduce((s, u) => s + BigInt(u.valueLovelace), 0n);
      let totalNight = 0n;
      for (const u of utxos) {
        for (const ma of Array.isArray(u.assetList) ? u.assetList : []) {
          if (String(ma.policy_id || '').toLowerCase() === policyIdHex) totalNight += BigInt(ma.quantity || 0);
        }
      }
      if (totalNight < amt) throw new Error('Insufficient NIGHT solver token balance');
      if (totalLovelace < minAdaWithToken + feeLovelace) throw new Error('Insufficient ADA for NIGHT min-UTxO + fee');
      const outputs = [{
        addressBytes: rawAddressBytesFromCardanoBech32(destAddr),
        valueLovelace: minAdaWithToken,
        multiAssets: [{ policyIdHex, assetNameHex, amount: amt }],
      }];
      const changeAda = totalLovelace - minAdaWithToken - feeLovelace;
      const changeNight = totalNight - amt;
      if (changeAda >= 1_000_000n || changeNight > 0n) {
        outputs.push({
          addressBytes: rawAddressBytesFromCardanoBech32(solverAddr),
          valueLovelace: changeAda >= 1_000_000n ? changeAda : 1_000_000n,
          ...(changeNight > 0n ? { multiAssets: [{ policyIdHex, assetNameHex, amount: changeNight }] } : {}),
        });
      }
      const aux = cleanMemo ? buildCardanoCip20AuxDataCbor(cleanMemo) : null;
      const bodyBuilt = buildCardanoTxBodyCbor({
        inputs: utxos.map((u) => ({ txid: u.txid, vout: Number(u.vout) })),
        outputs,
        feeLovelace,
        ttl: txParams.ttlSlot ?? null,
        auxiliaryDataHashHex: aux ? aux.auxHashHex : null,
      });
      const sig64 = Buffer.from(ed25519.sign(bodyBuilt.txBodyHash, priv32));
      const assembled = assembleSignedCardanoTx({
        txBodyCbor: bodyBuilt.txBodyCbor,
        witnesses: [{ pubKey: pub32, signature: sig64 }],
        auxCbor: aux ? aux.auxCbor : null,
      });
      return {
        chain: 'NIGHT',
        txid: normalizeChainTxid('ADA', assembled.txid),
        vout: 0,
        rawHex: assembled.rawHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'SUI' || resolvedChain === 'IOTA') {
      const rawPriv = w.privKey32 || w.secretKeyHex || w.privKeyHex;
      if (!rawPriv) throw new Error(`Missing privKey32/privKeyHex for ${resolvedChain} L1 transfer`);
      const moveWallet = deriveMoveWalletFromPrivKey(rawPriv, resolvedChain);
      let txBytesToSign = txParams.txBytesBase64 || null;
      if (!txBytesToSign) {
        const gasCoins = Array.isArray(txParams.gasCoins) ? txParams.gasCoins : [];
        if (gasCoins.length === 0) {
          throw new Error(`Missing Move txBytesBase64 or gasCoins for ${resolvedChain} L1 transfer`);
        }
        const builtMove = buildMoveNativeTransferTxBytes({
          senderAddress: w.address || moveWallet.address,
          recipientAddress: destAddr,
          amountAtomic: amt,
          gasCoins,
          gasPrice: BigInt(txParams.gasPrice ?? 1000n),
          gasBudget: BigInt(txParams.gasBudget ?? 10_000_000n),
          memoText: cleanMemo,
        });
        txBytesToSign = builtMove.txBytes;
      }
      const signed = signMoveTransactionBytes({ txBytesBase64OrBuf: txBytesToSign, privKey32: rawPriv });
      return {
        chain: resolvedChain,
        txid: normalizeChainTxid(resolvedChain, signed.txDigest),
        vout: 0,
        rawBase64: signed.txBytesBase64,
        serializedSignatureBase64: signed.serializedSignatureBase64,
        movePayload: {
          txBytesBase64: signed.txBytesBase64,
          serializedSignatureBase64: signed.serializedSignatureBase64,
        },
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'KAS') {
      const rawPriv = w.privKey32 || w.secretKeyHex || w.privKeyHex;
      if (!rawPriv) throw new Error('Missing privKey32/privKeyHex for KAS L1 transfer');
      const kw = deriveKaspaWalletFromPrivKey(rawPriv, txParams.prefix || 'kaspa');
      const utxos = Array.isArray(txParams.utxos) ? txParams.utxos : [];
      if (utxos.length === 0) throw new Error('Missing solver UTXOs for KAS L1 transfer');
      const unsignedTx = buildUnsignedKaspaTransfer({
        utxos,
        toAddress: destAddr,
        amountSompi: amt,
        changeAddress: w.address || kw.address,
        feeSompi: BigInt(txParams.feeSompi ?? 10000n),
        payloadText: cleanMemo,
      });
      const signed = signKaspaTransferSingleKey({ unsignedTx, privKey32: rawPriv });
      return {
        chain: 'KAS',
        txid: normalizeChainTxid('KAS', signed.txid),
        vout: 0,
        rpcBody: signed.rpcBody,
        rawJson: signed.rawJson,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'DOT') {
      const rawPriv = w.privKey32 || w.secretKeyHex || w.privKeyHex;
      if (!rawPriv) throw new Error('Missing privKey32/privKeyHex for DOT L1 transfer');
      const dw = derivePolkadotWalletFromPrivKey(rawPriv, 0);
      const built = buildPolkadotTransferExtrinsic({
        signerPub32: dw.pubKey32,
        toAddress: destAddr,
        amountPlanck: amt,
        nonce: Number(txParams.nonce ?? 0),
        specVersion: Number(txParams.specVersion ?? 2007002),
        txVersion: Number(txParams.txVersion ?? 26),
        genesisHashHex: txParams.genesisHashHex || '91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3',
        blockHashHex: txParams.blockHashHex || null,
        hasCheckMetadataHash: txParams.hasCheckMetadataHash !== false,
        memoText: cleanMemo,
      });
      const signed = signPolkadotExtrinsicSingleKey({ built, privKey32: rawPriv });
      return {
        chain: 'DOT',
        txid: normalizeChainTxid('DOT', signed.txid),
        vout: 0,
        rawHex: signed.extrinsicHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'XPR') {
      const rawPriv = w.privKey32 || w.secretKeyHex || w.privKeyHex;
      if (!rawPriv) throw new Error('Missing privKey32/privKeyHex for XPR L1 transfer');
      const fromAccount = w.account || w.address;
      if (!fromAccount) throw new Error('Missing Proton account name for XPR L1 transfer');
      const signed = buildAndSignProtonTransfer({
        fromAccount,
        permission: w.permission || 'active',
        toAccount: destAddr,
        amountAtomic: amt,
        memo: cleanMemo || '',
        chainIdHex: txParams.chainIdHex || '384da888112027f0321850a169f737c33e53b388aad48b5adace4bab97f437e0',
        headBlockTimeIso: txParams.headBlockTimeIso || new Date().toISOString().replace('Z', ''),
        headBlockIdHex: txParams.headBlockIdHex || null,
        refBlockNum: txParams.refBlockNum ?? null,
        refBlockPrefix: txParams.refBlockPrefix ?? null,
        privKey32: rawPriv,
      });
      return {
        chain: 'XPR',
        txid: normalizeChainTxid('XPR', signed.txid),
        vout: 0,
        pushTransactionBody: signed.pushTransactionBody,
        rawHex: signed.packedTrxHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'CC') {
      const senderParty = w.partyId || w.address || w.account;
      if (!senderParty) throw new Error('Missing Canton PartyId for CC L1 transfer');
      const commandPayload = buildCantonTransferCommand({
        senderParty,
        receiverParty: destAddr,
        amountAtomic: amt,
        decimals: Number(assetCfg.decimals ?? 10),
        amuletContractIds: txParams.amuletContractIds || [],
        amuletRulesContractId: txParams.amuletRulesContractId || null,
        memoText: cleanMemo || '',
      });
      return {
        chain: 'CC',
        txid: commandPayload.commandId,
        vout: 0,
        commandPayload,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'XMR') {
      const inputs = Array.isArray(txParams.inputs) ? txParams.inputs : [];
      if (inputs.length === 0) throw new Error('Missing solver RingCT inputs for XMR L1 transfer');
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
        contextTag: intentId ? `rfq-fill:${intentId}` : 'l1-transfer',
        intentId: intentId || null,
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

    if (resolvedChain === 'ADA') {
      const priv32 = Buffer.isBuffer(w.privKey32) ? w.privKey32 : Buffer.from(w.privKey32 || w.secretKeyHex, 'hex');
      const pub32 = Buffer.from(ed25519.getPublicKey(priv32));
      const solverAddr = w.address || cardanoEnterpriseAddressFromEd25519Pub(pub32, txParams.network || 'mainnet').address;
      const utxos = Array.isArray(txParams.utxos) ? txParams.utxos : [];
      if (utxos.length === 0) throw new Error('Missing solver UTXOs for ADA L1 transfer');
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
      const aux = cleanMemo ? buildCardanoCip20AuxDataCbor(cleanMemo) : null;
      const bodyBuilt = buildCardanoTxBodyCbor({
        inputs: utxos.map((u) => ({ txid: u.txid, vout: Number(u.vout) })),
        outputs,
        feeLovelace,
        ttl: txParams.ttlSlot ?? null,
        auxiliaryDataHashHex: aux ? aux.auxHashHex : null,
      });
      const sig64 = Buffer.from(ed25519.sign(bodyBuilt.txBodyHash, priv32));
      const assembled = assembleSignedCardanoTx({
        txBodyCbor: bodyBuilt.txBodyCbor,
        witnesses: [{ pubKey: pub32, signature: sig64 }],
        auxCbor: aux ? aux.auxCbor : null,
      });
      return {
        chain: 'ADA',
        txid: normalizeChainTxid('ADA', assembled.txid),
        vout: 0,
        rawHex: assembled.rawHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'XRP' || resolvedChain === 'XAH') {
      const decimals = Number(assetCfg.decimals ?? 6);
      const amountField = assetCfg.issuer
        ? {
            currency: assetCfg.onChainCode || asset,
            issuer: assetCfg.issuer,
            value: formatAtomicToDecimal(amt, decimals),
          }
        : amt.toString();
      const useRemit = resolvedChain === 'XAH' && Boolean(txParams.useRemit || activateXahAccount);
      let txFields;
      if (useRemit) {
        const starterXahDrops = txParams.starterXahDrops !== undefined && txParams.starterXahDrops !== null
          ? BigInt(txParams.starterXahDrops)
          : (assetCfg.issuer ? 500_000n : 0n); // 0.50 XAH starter gas; xahaud Remit auto-adds 1.20 XAH reserves -> 1.70 XAH total
        const remitAmounts = [];
        if (assetCfg.issuer && starterXahDrops > 0n) {
          remitAmounts.push(starterXahDrops.toString());
        }
        remitAmounts.push(amountField);
        txFields = buildXahauRemit({
          account: w.address || w.account,
          destination: destAddr,
          amounts: remitAmounts,
          feeDrops: txParams.feeDrops ?? (activateXahAccount ? '200' : '2000'),
          sequence: Number(txParams.sequence ?? 1),
          lastLedgerSequence: txParams.lastLedgerSequence ?? null,
          networkId: txParams.networkId ?? 21337,
          destinationTag: destinationTag !== undefined ? destinationTag : txParams.destinationTag,
          memoText: cleanMemo || undefined,
        });
      } else {
        txFields = buildXrplPayment({
          account: w.address || w.account,
          destination: destAddr,
          amount: amountField,
          feeDrops: txParams.feeDrops ?? (resolvedChain === 'XAH' ? '2000' : '500'),
          sequence: Number(txParams.sequence ?? 1),
          lastLedgerSequence: txParams.lastLedgerSequence ?? null,
          networkId: txParams.networkId ?? (resolvedChain === 'XAH' ? 21337 : null),
          destinationTag: destinationTag !== undefined ? destinationTag : txParams.destinationTag,
          memoText: cleanMemo || undefined,
        });
      }
      const signed = signXrplSingleSigAny(txFields, w.seed || w.secretKeyHex);
      return {
        chain: resolvedChain,
        txType: useRemit ? 'Remit' : 'Payment',
        txid: normalizeChainTxid(resolvedChain, signed.txHash),
        vout: 0,
        rawHex: signed.txBlobHex,
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'XLM') {
      const priv32 = Buffer.isBuffer(w.privKey32) ? w.privKey32 : Buffer.from(w.privKey32 || w.secretKeyHex, 'hex');
      const pub32 = Buffer.from(ed25519.getPublicKey(priv32));
      const sourceAccount = w.address || encodeStellarPublicKey(pub32);
      const xlmAsset = assetCfg.issuer
        ? { code: assetCfg.onChainCode || 'USDC', issuer: assetCfg.issuer }
        : 'XLM';
      const txBody = buildStellarPaymentTx({
        source: sourceAccount,
        destination: destAddr,
        asset: xlmAsset,
        amountStroops: amt,
        sequence: BigInt(txParams.sequence ?? 1n),
        feeStroops: Number(txParams.feeStroops ?? 100),
        memoText: cleanMemo || '',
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
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'SOL') {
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
            memoText: cleanMemo,
          })
        : buildSolanaSolTransferMessage({
            fromPub32: pub32,
            toAddress: destAddr,
            lamports: amt,
            recentBlockhash,
            memoText: cleanMemo,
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
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'ALGO') {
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
        noteText: cleanMemo || '',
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
        fillMemo: cleanMemo,
      };
    }

    if (resolvedChain === 'NEAR') {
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
          memo: cleanMemo,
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
        fillMemo: assetCfg.tokenContract ? cleanMemo : null,
      };
    }

    throw new Error(`Unsupported direct L1 transfer chain: ${resolvedChain}`);
  }

  async _resolveTxParams(chain, asset, wallet, txParams = {}) {
    if (!this.chainStateProvider) return txParams || {};
    const c = String(chain || '').toUpperCase();
    const needsHydrate =
      ((c === 'BTC' || c === 'LTC' || c === 'ADA' || c === 'NIGHT' || c === 'DOGE' || c === 'DASH' || c === 'ZEC' || c === 'KAS') && (!Array.isArray(txParams.utxos) || txParams.utxos.length === 0)) ||
      (c === 'XMR' && (!Array.isArray(txParams.inputs) || txParams.inputs.length === 0)) ||
      ((c === 'XRP' || c === 'XAH' || c === 'XLM' || c === 'ATOM') && txParams.sequence === undefined) ||
      ((c === 'ETH' || c === 'AVAX' || c === 'FLR' || c === 'XDC' || c === 'HBAR' || c === 'DOT') && txParams.nonce === undefined) ||
      ((c === 'SUI' || c === 'IOTA') && !txParams.txBytesBase64 && (!Array.isArray(txParams.gasCoins) || txParams.gasCoins.length === 0)) ||
      (c === 'XPR' && !txParams.headBlockIdHex && txParams.refBlockNum === undefined) ||
      (c === 'VET' && !txParams.blockRef) ||
      (c === 'SOL' && !txParams.recentBlockhash) ||
      (c === 'ALGO' && (!txParams.firstValid || !txParams.genesisHashBase64)) ||
      (c === 'NEAR' && (txParams.nonce === undefined || !txParams.blockHash));
    if (!needsHydrate) return txParams;
    const w = wallet || this.wallets[c];
    const addr = w?.address || w?.account || null;
    if (!addr) return txParams;
    const fetched = await this.chainStateProvider.fetchTxParams({ chain: c, asset, address: addr, wallet: w });
    return { ...fetched, ...txParams };
  }

  async _broadcastBuilt(built, params) {
    const broadcaster = this.broadcasters[built.chain];
    if (typeof broadcaster === 'function') {
      const broadcastRes = await broadcaster(built, params);
      return { ...built, broadcastRes };
    }
    if (broadcaster && typeof broadcaster.broadcastTx === 'function') {
      const payload = built.movePayload || built.rpcBody || built.pushTransactionBody || built.commandPayload || built.rawHex || built.signedBytes || built.rawBase64;
      const broadcastRes = await broadcaster.broadcastTx(payload, built.txid);
      if (broadcastRes && broadcastRes.ok === false) {
        throw new Error(`${built.chain} L1 broadcast failed: ${broadcastRes.error || broadcastRes.reason || broadcastRes.engineResult || 'rejected'}`);
      }
      return { ...built, broadcastRes };
    }
    if (broadcaster && typeof broadcaster.submitMultiSigned === 'function') {
      const broadcastRes = await broadcaster.submitMultiSigned(built.rawHex, built.txid);
      if (broadcastRes && broadcastRes.ok === false) {
        throw new Error(`${built.chain} L1 submit failed: ${broadcastRes.error || broadcastRes.engineResult || 'rejected'}`);
      }
      return { ...built, broadcastRes };
    }
    if (broadcaster && typeof broadcaster.submitEnvelope === 'function') {
      const broadcastRes = await broadcaster.submitEnvelope(built.envelopeBuf, built.txid);
      return { ...built, broadcastRes };
    }
    return { ...built, broadcastRes: { ok: true, dryBuildOnly: true } };
  }

  async sendL1Transfer(params) {
    const assetCfg = this.config?.assets?.[params.asset] || {};
    const chain = String(params.chain || assetCfg.chain || params.asset).toUpperCase();
    const resolvedTxParams = await this._resolveTxParams(chain, params.asset, params.wallet || null, params.txParams || {});
    const built = this.buildSignedL1TransferTx({ ...params, chain, txParams: resolvedTxParams });
    return this._broadcastBuilt(built, params);
  }

  async deliver(params) {
    const assetCfg = this.config?.assets?.[params.outputAsset] || {};
    const chain = String(params.destChain || assetCfg.chain || params.outputAsset).toUpperCase();
    const resolvedTxParams = await this._resolveTxParams(chain, params.outputAsset, params.wallet || null, params.txParams || {});
    const built = this.buildSignedDeliveryTx({ ...params, destChain: chain, txParams: resolvedTxParams });
    return this._broadcastBuilt(built, params);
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
    pivotAssets = ['XAH', 'RLUSD', 'XRP', 'SOL', 'BTC', 'USDC_SOL', 'ETH', 'XLM', 'ADA', 'AVAX', 'ATOM'],
    protocolFeeBps = 20,
    solverSpreadBps = 30,
    maxHops = null,
    maxCandidatePaths = 6,
  } = {}) {
    this.config = config;
    this.venues = venues;
    this.pivotAssets = pivotAssets;
    this.protocolFeeBps = BigInt(protocolFeeBps);
    this.solverSpreadBps = BigInt(solverSpreadBps);
    this.maxHops = Math.max(1, Math.min(4, Number(maxHops || config?.maxSwapHops || 4)));
    this.maxCandidatePaths = Math.max(1, Math.min(12, Number(maxCandidatePaths || 6)));
  }

  getVenue(name) {
    return this.venues.find((v) => v && v.name === name) || null;
  }

  _allKnownAssets() {
    const cfgKeys = this.config?.assets && typeof this.config.assets === 'object'
      ? Object.keys(this.config.assets)
      : [];
    const defaults = Object.keys(DEFAULT_ASSETS || {});
    return [...new Set([...cfgKeys, ...defaults, ...this.pivotAssets])];
  }

  _estimatedVenueCost(venueName) {
    const n = String(venueName || '');
    if (n.startsWith('xrpl_dex') || n === 'stellar_sdex' || n === 'solana_jupiter' || n === 'evm_dex_aggregator' || n === 'algorand_vestige' || n === 'cardano_minswap') {
      return 10;
    }
    if (n === 'kraken_public_spot') return 55;
    return 20;
  }

  /**
   * Enumerates top acyclic multi-hop paths `[inputAsset, ..., outputAsset]` of length `2..maxHops`
   * across all registered venues (native DEXs, cross-chain protocols, and spot liquidity).
   */
  findCandidatePaths(
    inputAsset,
    outputAsset,
    { maxHops = this.maxHops, maxPaths = this.maxCandidatePaths, excludeSpot = false } = {}
  ) {
    const inAsset = String(inputAsset || '').trim().toUpperCase();
    const outAsset = String(outputAsset || '').trim().toUpperCase();
    const capHops = Math.max(1, Math.min(4, Number(maxHops || 4)));
    const limit = Math.max(1, Math.min(16, Number(maxPaths || 6)));
    if (!inAsset || !outAsset || inAsset === outAsset || capHops < 2) return [];

    const activeVenues = this.venues.filter(
      (v) => v && typeof v.supportsPair === 'function' && (!excludeSpot || v.name !== 'kraken_public_spot')
    );
    const assets = this._allKnownAssets();
    if (!assets.includes(inAsset)) assets.push(inAsset);
    if (!assets.includes(outAsset)) assets.push(outAsset);

    const adj = new Map();
    for (const a of assets) {
      const row = new Map();
      for (const b of assets) {
        if (a === b) continue;
        let bestCost = Infinity;
        let bestVenue = null;
        for (const v of activeVenues) {
          if (v.supportsPair(a, b)) {
            const c = this._estimatedVenueCost(v.name) + 12;
            if (c < bestCost) {
              bestCost = c;
              bestVenue = v;
            }
          }
        }
        if (bestVenue) row.set(b, { cost: bestCost, venue: bestVenue });
      }
      if (row.size > 0) adj.set(a, row);
    }
    if (!adj.has(inAsset)) return [];

    const queue = [{ cost: 0, path: [inAsset], venues: [] }];
    const found = [];
    const seenPath = new Set();
    const visitCounts = new Map();
    let steps = 0;

    while (queue.length > 0 && found.length < limit && steps < 4000) {
      steps += 1;
      queue.sort((a, b) => (a.cost !== b.cost ? a.cost - b.cost : a.path.length - b.path.length));
      const cur = queue.shift();
      const hopsUsed = cur.path.length - 1;
      const node = cur.path[cur.path.length - 1];

      if (node === outAsset) {
        if (hopsUsed >= 2) {
          const key = cur.path.join('>');
          if (!seenPath.has(key)) {
            seenPath.add(key);
            found.push(cur.path);
          }
        }
        continue;
      }
      if (hopsUsed >= capHops) continue;

      const vKey = `${node}:${hopsUsed}`;
      const vc = visitCounts.get(vKey) || 0;
      if (vc >= limit + 2) continue;
      visitCounts.set(vKey, vc + 1);

      const neighbors = adj.get(node);
      if (!neighbors) continue;
      for (const [next, edge] of neighbors.entries()) {
        if (cur.path.includes(next)) continue;
        if (hopsUsed === 0 && next === outAsset) continue;
        if (cur.venues.length > 0) {
          const prevVenue = cur.venues[cur.venues.length - 1];
          if (prevVenue.name === edge.venue.name) {
            const prevNode = cur.path[cur.path.length - 2];
            if (prevVenue.supportsPair(prevNode, next)) continue;
          }
        }
        queue.push({
          cost: cur.cost + edge.cost,
          path: [...cur.path, next],
          venues: [...cur.venues, edge.venue],
        });
      }
    }
    return found;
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

  async quoteBestRoute({ inputAsset, outputAsset, amountInAtomic, superdexState = null, allowTwoLeg = true, maxHops = null }) {
    const inAsset = String(inputAsset || '').trim().toUpperCase();
    const outAsset = String(outputAsset || '').trim().toUpperCase();
    const amtIn = toBigInt(amountInAtomic, 'amountInAtomic');
    if (amtIn <= 0n || inAsset === outAsset) {
      return { ok: false, reason: 'invalid_quote_request', best: null, candidates: [] };
    }

    const capHops = maxHops !== null && maxHops !== undefined
      ? Math.max(1, Math.min(4, Number(maxHops)))
      : (allowTwoLeg === false ? 1 : this.maxHops);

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
          maxHops: capHops,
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
            hopCount: Math.max(1, (res.route?.length || 2) - 1),
            hopsCount: Math.max(1, (res.route?.length || 2) - 1),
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
    const directBestByVenue = new Map();
    for (const q of directQuotes) {
      const netOut = (BigInt(q.amountOutAtomic) * (BPS_DENOM - this.solverSpreadBps)) / BPS_DENOM;
      if (netOut > 0n) {
        const prev = directBestByVenue.get(q.venue) || 0n;
        if (BigInt(q.amountOutAtomic) > prev) directBestByVenue.set(q.venue, BigInt(q.amountOutAtomic));
        candidates.push({
          ...q,
          tier: 2,
          hopCount: 1,
          hopsCount: 1,
          grossAmountInAtomic: amtIn,
          netSolverOutAtomic: netOut,
        });
      }
    }

    if (capHops >= 2) {
      const pathMap = new Map();
      for (const pivot of this.pivotAssets) {
        if (pivot === inAsset || pivot === outAsset) continue;
        const p = [inAsset, pivot, outAsset];
        pathMap.set(p.join('>'), p);
      }
      // Include top 2..4-hop paths (decentralized-first, then all-venue incl. spot for spoke chains)
      for (const p of this.findCandidatePaths(inAsset, outAsset, { maxHops: capHops, maxPaths: this.maxCandidatePaths, excludeSpot: true })) {
        pathMap.set(p.join('>'), p);
      }
      for (const p of this.findCandidatePaths(inAsset, outAsset, { maxHops: capHops, maxPaths: this.maxCandidatePaths, excludeSpot: false })) {
        pathMap.set(p.join('>'), p);
      }

      const pathJobs = [...pathMap.values()].map((path) => (async () => {
        let curAmt = netInAfterProtocolFee;
        const chosenLegs = [];
        const flatLegs = [];
        for (let i = 0; i < path.length - 1; i++) {
          const hopQuotes = await this._quoteDirectExternal(path[i], path[i + 1], curAmt);
          if (hopQuotes.length === 0) return null;
          hopQuotes.sort((a, b) => (BigInt(b.amountOutAtomic) > BigInt(a.amountOutAtomic) ? 1 : -1));
          const bestHop = hopQuotes[0];
          chosenLegs.push(bestHop);
          if (Array.isArray(bestHop.legs) && bestHop.legs.length > 0) {
            flatLegs.push(...bestHop.legs);
          } else {
            flatLegs.push({
              venue: bestHop.venue,
              inputAsset: path[i],
              outputAsset: path[i + 1],
              amountInAtomic: curAmt.toString(),
              amountOutAtomic: BigInt(bestHop.amountOutAtomic).toString(),
            });
          }
          curAmt = BigInt(bestHop.amountOutAtomic);
          if (curAmt <= 0n) return null;
        }

        const allSameVenue = chosenLegs.every((l) => l.venue === chosenLegs[0].venue);
        if (allSameVenue) {
          const dBest = directBestByVenue.get(chosenLegs[0].venue);
          if (dBest && dBest >= curAmt) return null;
        }

        const netOut = (curAmt * (BPS_DENOM - this.solverSpreadBps)) / BPS_DENOM;
        if (netOut <= 0n) return null;

        return {
          ok: true,
          venue: chosenLegs.map((l) => l.venue).join('+'),
          tier: 2,
          inputAsset: inAsset,
          outputAsset: outAsset,
          amountInAtomic: amtIn,
          amountOutAtomic: curAmt,
          netSolverOutAtomic: netOut,
          route: path,
          hopCount: path.length - 1,
          hopsCount: path.length - 1,
          legs: flatLegs,
        };
      })());

      const composed = await Promise.allSettled(pathJobs);
      for (const c of composed) {
        if (c.status === 'fulfilled' && c.value) candidates.push(c.value);
      }
    }

    candidates.sort((a, b) => {
      const oa = BigInt(a.netSolverOutAtomic || a.amountOutAtomic || 0n);
      const ob = BigInt(b.netSolverOutAtomic || b.amountOutAtomic || 0n);
      if (oa !== ob) return ob > oa ? 1 : -1;
      const ha = Number(a.hopsCount || (a.route?.length ? a.route.length - 1 : 1));
      const hb = Number(b.hopsCount || (b.route?.length ? b.route.length - 1 : 1));
      if (ha !== hb) return ha - hb;
      return String(a.venue) < String(b.venue) ? -1 : 1;
    });

    return {
      ok: candidates.length > 0,
      best: candidates[0] || null,
      candidates,
    };
  }

  /**
   * Executes a 1..N-leg external route sequentially across registered venues,
   * chaining each leg's realized/expected output into the next leg with strict min-out guards.
   */
  async executeRoute({
    quote,
    wallets = {},
    solverAddresses = {},
    finalRecipientAddress = null,
    deliveryExecutor = null,
    txParamsByChain = {},
    slippageBps = 100,
    pollSettlement = false,
    withdrawSpotToL1 = false,
    solanaRpcUrl = 'https://api.mainnet-beta.solana.com',
  }) {
    if (!quote || !quote.ok || !Array.isArray(quote.legs) || quote.legs.length === 0) {
      throw new Error('executeRoute requires a valid quote with at least one leg');
    }

    const legReceipts = [];
    let currentIn = BigInt(quote.legs[0].amountInAtomic);
    const slipFactor = BigInt(Math.max(1, 10000 - Number(slippageBps)));

    for (let idx = 0; idx < quote.legs.length; idx++) {
      const leg = quote.legs[idx];
      const venue = this.getVenue(leg.venue);
      if (!venue || typeof venue.executeSwap !== 'function') {
        throw new Error(`Venue "${leg.venue}" is not registered or does not support executeSwap`);
      }
      const inChain = String(this.config?.assets?.[leg.inputAsset]?.chain || leg.inputAsset).toUpperCase();
      const outChain = String(this.config?.assets?.[leg.outputAsset]?.chain || leg.outputAsset).toUpperCase();
      const legMinOut = (BigInt(leg.amountOutAtomic) * slipFactor) / 10000n;
      const inWallet = wallets[inChain] || deliveryExecutor?.wallets?.[inChain] || null;
      const isFinalLeg = idx === quote.legs.length - 1;
      const recipientAddress = (isFinalLeg && finalRecipientAddress)
        ? finalRecipientAddress
        : (solverAddresses[outChain] || wallets[outChain]?.address || deliveryExecutor?.wallets?.[outChain]?.address || null);
      const refundAddress = solverAddresses[inChain] || inWallet?.address || null;
      const legTxParams = typeof txParamsByChain === 'function'
        ? await txParamsByChain({ leg, legIndex: idx, inChain, outChain })
        : (txParamsByChain[inChain] || {});

      const res = await venue.executeSwap({
        inputAsset: leg.inputAsset,
        outputAsset: leg.outputAsset,
        amountInAtomic: currentIn,
        minOutAtomic: legMinOut > 0n ? legMinOut : 1n,
        slippageBps,
        wallet: inWallet,
        recipientAddress,
        destinationAddress: recipientAddress,
        refundAddress,
        deliveryExecutor,
        txParams: legTxParams,
        pollSettlement,
        withdraw: Boolean(withdrawSpotToL1 && isFinalLeg),
        withdrawToAddress: recipientAddress,
        solanaRpcUrl,
        broadcaster: deliveryExecutor?.broadcasters?.[inChain] || deliveryExecutor?.broadcasters?.SOL || null,
      });
      if (!res?.ok) {
        throw new Error(`Upstream leg ${idx + 1} (${leg.venue} ${leg.inputAsset}->${leg.outputAsset}) failed`);
      }
      legReceipts.push(res);
      currentIn = BigInt(res.actualOutAtomic ?? res.expectedOutAtomic ?? leg.amountOutAtomic);
    }

    return {
      ok: true,
      venue: quote.venue,
      route: quote.route,
      hopsCount: quote.legs.length,
      inputAsset: quote.inputAsset,
      outputAsset: quote.outputAsset,
      legReceipts,
      finalOutputAsset: quote.outputAsset,
      finalExpectedOutAtomic: currentIn,
    };
  }
}

/**
 * Autonomous Permissionless 10-Chain / 16-Asset Zero-Prefund JIT Solver
 * Supports instant float delivery, pre-delivery zero-float upstream auto-sourcing,
 * post-fill automatic inventory hedging, and fleet watermark rebalancing across all 16 assets.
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
    wallets = {},
    chainStateProvider = null,
    autoSourceOnShortfall = false,
    autoRebalanceAfterFill = false,
    pollUpstreamSettlement = false,
    withdrawSpotToL1 = false,
    deliveryFeeBufferByAsset = {},
    solverPayoutMode = 'balance',
    solverPayoutAddresses = {},
    solverSourceAddresses = {},
    minEdgeBps = 20,
    deliverBestNetOut = false,
    quoteResponder = null,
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
    this.wallets = resolveSolverWallets(wallets);
    this.chainStateProvider = chainStateProvider || deliveryExecutor?.chainStateProvider || null;
    this.autoSourceOnShortfall = Boolean(autoSourceOnShortfall);
    this.autoRebalanceAfterFill = Boolean(autoRebalanceAfterFill);
    this.pollUpstreamSettlement = Boolean(pollUpstreamSettlement);
    this.withdrawSpotToL1 = Boolean(withdrawSpotToL1);
    this.deliveryFeeBufferByAsset = { ...deliveryFeeBufferByAsset };
    this.solverPayoutMode = solverPayoutMode;
    this.solverPayoutAddresses = solverPayoutAddresses;
    this.solverSourceAddresses = solverSourceAddresses;
    this.minEdgeBps = BigInt(minEdgeBps);
    this.deliverBestNetOut = Boolean(deliverBestNetOut);
    this.quoteResponder = quoteResponder || null;
    this.nonce = Number(nonceStart);
    this.logger = logger;
  }

  _nextNonce() {
    return this.nonce++;
  }

  _allSolverAddresses() {
    const out = { ...this.solverPayoutAddresses, ...this.solverSourceAddresses };
    for (const [chain, w] of Object.entries({ ...(this.deliveryExecutor?.wallets || {}), ...this.wallets })) {
      if (!out[chain] && (w?.address || w?.account)) {
        out[chain] = w.address || w.account;
      }
    }
    return out;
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
    const res = await this._query({ type: 'rfq_intents' });
    const allIntents = Array.isArray(res?.intents) ? res.intents : [];
    const currentRoundFromState = res?.lastRound !== undefined && res?.lastRound !== null ? Number(res.lastRound) : null;
    if (this.quoteResponder) {
      await this.quoteResponder.reconcileClusterIntents({
        clusterId: this.config?.clusterId || null,
        intents: allIntents,
        solverId: this.trader,
      });
    }
    const candidateIntents = allIntents.filter(
      (i) =>
        i &&
        (!i.status ||
          i.status === 'open' ||
          (i.status === 'locked' && i.winningSolver === this.trader && !i.deliveryClaim))
    );
    const actions = [];
    const solverAddrs = this._allSolverAddresses();

    for (const intent of candidateIntents) {
      const alreadyLockedByMe = intent.status === 'locked' && intent.winningSolver === this.trader;
      if (alreadyLockedByMe && intent.auctionEndsAtRound !== null && intent.auctionEndsAtRound !== undefined) {
        if (currentRoundFromState !== null && currentRoundFromState <= Number(intent.auctionEndsAtRound)) {
          actions.push({
            intentId: intent.id,
            status: 'awaiting_auction_close',
            auctionEndsAtRound: Number(intent.auctionEndsAtRound),
            currentRound: currentRoundFromState,
          });
          continue;
        }
      }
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
      let netOut = BigInt(best.netSolverOutAtomic);
      let xahActivationInfo = null;
      if (intent.activateXahAccount && intent.outputAsset === 'EVR' && this.chainStateProvider && typeof this.chainStateProvider.inspectXahauDestination === 'function') {
        const destState = await this.chainStateProvider.inspectXahauDestination(intent.destAddr).catch(() => null);
        if (destState && (!destState.exists || !destState.hasEvrTrustline)) {
          // Query live XAH/EVR conversion via router or fallback ratio so solver never loses XAH activating 0-XAH wallets
          let pxXah = 0.032;
          let pxEvr = 0.14;
          const xahEvrQ = await this.router.quoteBestRoute({
            inputAsset: 'XAH',
            outputAsset: 'EVR',
            amountInAtomic: 1_000_000n,
          }).catch(() => null);
          if (xahEvrQ?.ok && xahEvrQ.best && BigInt(xahEvrQ.best.amountOutAtomic) > 0n) {
            pxXah = Number(xahEvrQ.best.amountOutAtomic) / 1e6;
            pxEvr = 1.0;
          }
          const bundle = computeXahActivationBundle({
            activateXahWallet: true,
            outputAsset: 'EVR',
            grossOutAtomic: netOut,
            getUsdPrice: (sym) => (sym === 'XAH' ? pxXah : pxEvr),
            reserveXah: destState.exists ? 0.2 : 1.2,
            starterGasXah: destState.exists ? 0.01 : 0.5,
          });
          if (!bundle || !bundle.coversActivation) {
            actions.push({
              intentId: intent.id,
              status: 'skipped',
              reason: 'insufficient_output_for_xah_activation',
              venue: best.venue,
              grossOutAtomic: netOut.toString(),
              deductedEvrAtomic: bundle?.deductedEvrAtomic || null,
            });
            continue;
          }
          netOut = BigInt(bundle.netEvrAfterActivationAtomic);
          xahActivationInfo = { ...destState, bundle };
        }
      }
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
        ? (solverAddrs[intent.inputChain] || null)
        : null;
      const solverSourceAddr = solverAddrs[intent.destChain] || null;
      let lockRes = null;
      let effectivePromisedOut = alreadyLockedByMe && intent.promisedAmountOut
        ? BigInt(intent.promisedAmountOut)
        : promisedAmountOut;

      if (!alreadyLockedByMe) {
        lockRes = await this._submit({
          action: 'lock_rfq_intent',
          intentId: intent.id,
          promisedAmountOut: promisedAmountOut.toString(),
          solverPayoutMode: solverPayoutAddr ? 'l1' : 'balance',
          ...(solverPayoutAddr ? { solverPayoutAddr } : {}),
          ...(solverSourceAddr ? { solverSourceAddr } : {}),
        });

        // CRITICAL: Never source liquidity or transmit irreversible L1 payout unless lock_rfq_intent succeeded!
        const lockOutputs = Array.isArray(lockRes?.outputs) ? lockRes.outputs : null;
        const rejectedLock = lockOutputs
          ? lockOutputs.find((o) => o && o.type === 'action_rejected' && (!o.action || o.action === 'lock_rfq_intent'))
          : null;
        const confirmedLockEvent = lockOutputs
          ? lockOutputs.find(
              (o) =>
                o &&
                (o.type === 'rfq_intent_locked' || o.type === 'rfq_intent_outbid') &&
                o.intentId === intent.id &&
                o.solver === this.trader
            )
          : null;

        if (
          lockRes?.ok === false ||
          rejectedLock ||
          (lockOutputs && lockOutputs.length > 0 && !confirmedLockEvent)
        ) {
          actions.push({
            intentId: intent.id,
            status: 'lock_rejected',
            reason: rejectedLock?.error || lockRes?.error || 'lock_not_won',
          });
          continue;
        }
      }

      // Re-verify consensus state: confirm this solver actually owns the lock AND any auction window has closed (fail closed!)
      const verifyState = await this._query({ type: 'rfq_intents' }).catch(() => null);
      if (!verifyState || !Array.isArray(verifyState.intents)) {
        actions.push({
          intentId: intent.id,
          status: 'lock_unverified',
          reason: 'quorum_verify_unavailable',
        });
        continue;
      }
      if (verifyState && Array.isArray(verifyState.intents)) {
        const liveIntent = verifyState.intents.find((x) => x && x.id === intent.id);
        if (!liveIntent || liveIntent.status !== 'locked' || liveIntent.winningSolver !== this.trader) {
          actions.push({
            intentId: intent.id,
            status: 'lock_lost',
            reason: 'winner_mismatch',
            winningSolver: liveIntent?.winningSolver || null,
            liveStatus: liveIntent?.status || null,
          });
          continue;
        }
        if (liveIntent.promisedAmountOut) {
          effectivePromisedOut = BigInt(liveIntent.promisedAmountOut);
        }
        if (liveIntent.auctionEndsAtRound !== null && liveIntent.auctionEndsAtRound !== undefined) {
          const curRound = Number(verifyState.lastRound ?? liveIntent.lockedRound ?? 0);
          if (curRound <= Number(liveIntent.auctionEndsAtRound)) {
            actions.push({
              intentId: intent.id,
              status: 'awaiting_auction_close',
              auctionEndsAtRound: Number(liveIntent.auctionEndsAtRound),
              currentRound: curRound,
            });
            continue;
          }
        }
      }

      if (this.quoteResponder) {
        await this.quoteResponder.lockReservationForIntent(intent, {
          clusterId: this.config?.clusterId || null,
          promisedAmountOut: effectivePromisedOut,
        });
      }

      let sourceRes = null;
      if (this.sourceLiquidity) {
        sourceRes = await this.sourceLiquidity({ intent, quote: best, promisedAmountOut: effectivePromisedOut });
      } else if (this.autoSourceOnShortfall) {
        const feeBuf = BigInt(this.deliveryFeeBufferByAsset[intent.outputAsset] || 0n);
        const avail = this.chainStateProvider && solverSourceAddr
          ? await this.chainStateProvider.fetchAssetBalance({ asset: intent.outputAsset, address: solverSourceAddr })
          : 0n;
        if (avail < effectivePromisedOut + feeBuf) {
          this.logger(
            `[jit-solver] Shortfall on ${intent.outputAsset} (have=${avail}, need=${effectivePromisedOut + feeBuf}); auto-sourcing via ${best.venue}`
          );
          sourceRes = await this.router.executeRoute({
            quote: best,
            wallets: { ...(this.deliveryExecutor?.wallets || {}), ...this.wallets },
            solverAddresses: solverAddrs,
            deliveryExecutor: this.deliveryExecutor,
            txParamsByChain,
            pollSettlement: this.pollUpstreamSettlement,
            withdrawSpotToL1: this.withdrawSpotToL1,
          });
        }
      }

      if (!this.deliveryExecutor) {
        throw new Error('SuperDexJitSolver requires deliveryExecutor in live mode');
      }
      let deliveryParams = typeof txParamsByChain === 'function'
        ? await txParamsByChain(intent, best)
        : (txParamsByChain[intent.destChain] || null);
      if ((!deliveryParams || Object.keys(deliveryParams).length === 0) && this.chainStateProvider) {
        const solverW = this.wallets[intent.destChain] || this.deliveryExecutor?.wallets?.[intent.destChain] || null;
        deliveryParams = await this.chainStateProvider.fetchTxParams({
          chain: intent.destChain,
          asset: intent.outputAsset,
          address: solverW?.address || solverW?.account || solverSourceAddr,
          wallet: solverW,
          destAddr: intent.destAddr,
          activateXahAccount: Boolean(intent.activateXahAccount),
          requiredAmountAtomic: effectivePromisedOut,
        });
      }
      deliveryParams = deliveryParams || {};
      const delivery = await this.deliveryExecutor.deliver({
        intentId: intent.id,
        outputAsset: intent.outputAsset,
        destChain: intent.destChain,
        destAddr: intent.destAddr,
        amountAtomic: effectivePromisedOut,
        activateXahAccount: Boolean(intent.activateXahAccount),
        txParams: deliveryParams,
      });
      if (intent.destChain === 'XMR' && this.chainStateProvider && typeof this.chainStateProvider.recordXmrBroadcastTxid === 'function') {
        this.chainStateProvider.recordXmrBroadcastTxid(delivery.txid, deliveryParams._selectedKeys || []);
      }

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
      if (this.quoteResponder) {
        await this.quoteResponder.markDeliverySubmitted(intent.id, {
          clusterId: this.config?.clusterId || null,
          quoteId: intent.quoteId || null,
          txid: delivery.txid,
          outputAsset: intent.outputAsset,
        });
      }

      let rebalanceRes = null;
      if (this.autoRebalanceAfterFill && !sourceRes) {
        try {
          const netInForHedge = (BigInt(intent.amountIn) * (BPS_DENOM - this.router.protocolFeeBps)) / BPS_DENOM;
          if (netInForHedge > 0n) {
            const hedgeQuote = await this.router.quoteBestRoute({
              inputAsset: intent.inputAsset,
              outputAsset: intent.outputAsset,
              amountInAtomic: netInForHedge,
            });
            if (hedgeQuote.ok && hedgeQuote.best) {
              rebalanceRes = await this.router.executeRoute({
                quote: hedgeQuote.best,
                wallets: { ...(this.deliveryExecutor?.wallets || {}), ...this.wallets },
                solverAddresses: solverAddrs,
                deliveryExecutor: this.deliveryExecutor,
                txParamsByChain,
                pollSettlement: this.pollUpstreamSettlement,
                withdrawSpotToL1: this.withdrawSpotToL1,
              });
            }
          }
        } catch (err) {
          this.logger(`[jit-solver] Post-fill rebalance skipped for ${intent.id}: ${err?.message || err}`);
          rebalanceRes = { ok: false, skipped: true, reason: err?.message || String(err) };
        }
      }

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
        rebalanceRes,
      });
    }

    return {
      openIntentsCount: candidateIntents.length,
      dryRun,
      actions,
    };
  }

  /**
   * Fleet-wide inventory watermark rebalancer across all 10 L1 chains / 16 assets.
   * Refills any asset below its target atomic balance using surplus capital on fundingAssets.
   */
  async rebalanceInventory({
    targetBalancesByAsset = {},
    fundingAssets = ['USDC_SOL', 'RLUSD', 'XRP', 'XAH', 'BTC'],
    minRebalanceAtomicByAsset = {},
    txParamsByChain = {},
    dryRun = false,
  } = {}) {
    if (!this.chainStateProvider) {
      throw new Error('rebalanceInventory requires chainStateProvider');
    }
    const solverAddrs = this._allSolverAddresses();
    const allAssets = Array.from(new Set([...Object.keys(targetBalancesByAsset), ...fundingAssets]));
    const balances = {};
    for (const asset of allAssets) {
      const chain = String(this.config?.assets?.[asset]?.chain || asset).toUpperCase();
      const addr = solverAddrs[chain];
      balances[asset] = addr
        ? await this.chainStateProvider.fetchAssetBalance({ asset, address: addr })
        : 0n;
    }

    const rebalances = [];
    for (const [deficitAsset, rawTarget] of Object.entries(targetBalancesByAsset)) {
      const target = toBigInt(rawTarget, 'targetBalance');
      const cur = balances[deficitAsset] ?? 0n;
      if (cur >= target) continue;
      const deficit = target - cur;
      const minStep = BigInt(minRebalanceAtomicByAsset[deficitAsset] || 1n);
      if (deficit < minStep) continue;

      let chosen = null;
      for (const fundAsset of fundingAssets) {
        if (fundAsset === deficitAsset) continue;
        const fundBal = balances[fundAsset] ?? 0n;
        const fundFloor = targetBalancesByAsset[fundAsset] !== undefined ? BigInt(targetBalancesByAsset[fundAsset]) : 0n;
        const surplus = fundBal > fundFloor ? fundBal - fundFloor : 0n;
        if (surplus <= 0n) continue;

        const probeQuote = await this.router.quoteBestRoute({
          inputAsset: fundAsset,
          outputAsset: deficitAsset,
          amountInAtomic: surplus,
        });
        if (!probeQuote.ok || !probeQuote.best || BigInt(probeQuote.best.amountOutAtomic) <= 0n) continue;

        const fullOut = BigInt(probeQuote.best.amountOutAtomic);
        let amountInToUse = surplus;
        let finalQuote = probeQuote.best;
        if (fullOut > deficit) {
          // Pro-rate funding amount upward by 2% buffer to cover slippage/fees cleanly
          const estIn = ((surplus * deficit * 102n) / (fullOut * 100n)) + 1n;
          amountInToUse = estIn < surplus ? estIn : surplus;
          const exactQ = await this.router.quoteBestRoute({
            inputAsset: fundAsset,
            outputAsset: deficitAsset,
            amountInAtomic: amountInToUse,
          });
          if (exactQ.ok && exactQ.best) finalQuote = exactQ.best;
        }
        chosen = { fundAsset, amountInToUse, quote: finalQuote };
        break;
      }

      if (!chosen) {
        rebalances.push({ asset: deficitAsset, status: 'skipped', reason: 'no_surplus_funding_route', deficit: deficit.toString() });
        continue;
      }

      if (dryRun) {
        rebalances.push({
          asset: deficitAsset,
          status: 'planned',
          fundingAsset: chosen.fundAsset,
          amountInAtomic: chosen.amountInToUse.toString(),
          expectedOutAtomic: chosen.quote.amountOutAtomic.toString(),
          venue: chosen.quote.venue,
          route: chosen.quote.route,
        });
        continue;
      }

      const execRes = await this.router.executeRoute({
        quote: chosen.quote,
        wallets: { ...(this.deliveryExecutor?.wallets || {}), ...this.wallets },
        solverAddresses: solverAddrs,
        deliveryExecutor: this.deliveryExecutor,
        txParamsByChain,
        pollSettlement: this.pollUpstreamSettlement,
        withdrawSpotToL1: this.withdrawSpotToL1,
      });
      balances[chosen.fundAsset] = (balances[chosen.fundAsset] ?? 0n) - chosen.amountInToUse;
      balances[deficitAsset] = (balances[deficitAsset] ?? 0n) + BigInt(execRes.finalExpectedOutAtomic);
      rebalances.push({
        asset: deficitAsset,
        status: 'executed',
        fundingAsset: chosen.fundAsset,
        amountInAtomic: chosen.amountInToUse.toString(),
        expectedOutAtomic: execRes.finalExpectedOutAtomic.toString(),
        venue: execRes.venue,
        route: execRes.route,
        legReceipts: execRes.legReceipts,
      });
    }

    return { ok: true, dryRun, rebalances };
  }
}

const {
  RESERVATION_STORE_CORRUPTED,
  XAHAU_DISCOVERY_BEACON_ACCOUNT,
  XAHAU_DISCOVERY_DEST_TAG,
  XAHAU_CLUSTER_MEMO_TYPE,
  DEFAULT_XAHAU_DISCOVERY_RPCS,
  signFederationAnnouncement,
  verifyFederationAnnouncement,
  signClusterDiscoveryBeacon,
  verifyClusterDiscoveryBeacon,
  buildXahauDiscoveryBeaconTx,
  discoverClustersFromXahau,
  normalizePeerUrl,
  computeSolverWalletScopeKey,
  InMemoryReservationStore,
  AtomicFileReservationStore,
  CasReservationStoreAdapter,
  createCasReservationStore,
  WalletScopedLock,
  isPidAlive,
  SolverQuoteResponder,
  FederatedSolverMesh,
  signExecutableSolverQuote,
  verifyExecutableSolverQuote,
} = require('./solver-federation');

module.exports = {
  encodeBookCurrencyCode,
  formatBookCurrencySpec,
  formatXrplOfferAmount,
  parseOfferAmountAtomic,
  parseL1OrderbookOffers,
  simulateL1SellBase,
  simulateL1BuyBase,
  XrplNativeDexVenue,
  StellarNativeSdexVenue,
  EvmDexAggregatorVenue,
  LifiCrossChainVenue,
  SkipGoCosmosVenue,
  AlgorandVestigeDexVenue,
  CardanoMinswapDexVenue,
  ChainflipVenue,
  MayaProtocolVenue,
  RelayIntentsVenue,
  RubicCrossChainVenue,
  ProtonSwapsDexVenue,
  EcosystemNativeDexRegistry,
  NearIntents1ClickVenue,
  ThorchainMayaVenue,
  SolanaJupiterVenue,
  KrakenSpotPrivateClient,
  BitrueSpotPrivateClient,
  PublicSpotOrderbookVenue,
  resolveSolverWallets,
  SolverChainStateProvider,
  createDefaultBroadcasters,
  DirectL1DeliveryExecutor,
  LiquidityAggregatorRouter,
  SuperDexJitSolver,
  RESERVATION_STORE_CORRUPTED,
  XAHAU_DISCOVERY_BEACON_ACCOUNT,
  XAHAU_DISCOVERY_DEST_TAG,
  XAHAU_CLUSTER_MEMO_TYPE,
  DEFAULT_XAHAU_DISCOVERY_RPCS,
  computeSolverWalletScopeKey,
  InMemoryReservationStore,
  AtomicFileReservationStore,
  CasReservationStoreAdapter,
  createCasReservationStore,
  WalletScopedLock,
  isPidAlive,
  SolverQuoteResponder,
  FederatedSolverMesh,
  signFederationAnnouncement,
  verifyFederationAnnouncement,
  signClusterDiscoveryBeacon,
  verifyClusterDiscoveryBeacon,
  buildXahauDiscoveryBeaconTx,
  discoverClustersFromXahau,
  signExecutableSolverQuote,
  verifyExecutableSolverQuote,
  normalizePeerUrl,
  planMakerQuotes,
  planArbitrageOpportunity,
  SuperDexKeeper,
};
