'use strict';

const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { toBigInt, PRICE_SCALE } = require('./amounts');
const {
  getBalance,
  creditBalance,
  debitBalance,
  cancelOrder,
  cancelAllOrders,
} = require('./orderbook');
const {
  addLiquidity,
  removeLiquidity,
} = require('./amm');
const {
  resolveMarketForSwap,
  findCandidateSwapPaths,
  executeHybridSwap,
  executeMultiHopSwap,
  executeHybridOrder,
  enqueueStreamingSwap,
  tickStreamingSwaps,
} = require('./matcher');
const {
  SUPPORTED_CHAINS,
  buildRfqFillMemo,
  isValidChainAddress,
  normalizeChainTxid,
  parseSuperDexMemo,
  getRequiredConfirmations,
  getVaultTotal,
  adjustVaultTotal,
  checkVaultDepositCap,
  checkAndRecordOutflow,
  recordConfirmedBtcUtxo,
  selectBtcUtxosForPayout,
  buildBtcSweepSelection,
  recordConfirmedLtcUtxo,
  selectLtcUtxosForPayout,
  buildLtcSweepSelection,
  recordConfirmedAdaUtxo,
  selectAdaUtxosForPayout,
  buildAdaSweepSelection,
  recordConfirmedXmrOutput,
  matureXmrChangeOutput,
  selectXmrOutputsForPayout,
  buildXmrSweepSelection,
  recordConfirmedKasUtxo,
  selectKasUtxosForPayout,
  buildKasSweepSelection,
} = require('./vaults');
const { decodeMoneroAddress, isCanonicalScalar, estimateMoneroFeePiconero } = require('../chains/monero');
const { verifyPayChannelClaim, verifyEverlinkChannelBind } = require('../chains/tx-codecs');
const {
  deserializeIlpPacket,
  serializeIlpFulfill,
  serializeIlpReject,
  encodeF08AmountTooLargeData,
  isIldcpRequest,
  serializeIldcpResponse,
  deriveStreamFulfillment,
  encodeStreamReceipt,
  verifyIlpCondition,
  parseSuperDexIlpDestination,
} = require('../chains/ilp-stream');

function cloneState(s) {
  return JSON.parse(JSON.stringify(s));
}

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
}

function consumeVerifiedSolverQuote(state, qCheck, nowMs = 0) {
  if (!qCheck || !qCheck.solverId || !qCheck.quoteId) return;
  if (!state.usedSolverQuotes || typeof state.usedSolverQuotes !== 'object') {
    state.usedSolverQuotes = {};
  }
  const refNow = Number(nowMs || state.lastTimestampMs || 0);
  if (refNow > 0) {
    for (const [k, exp] of Object.entries(state.usedSolverQuotes)) {
      if (Number(exp || 0) > 0 && Number(exp) < refNow) {
        delete state.usedSolverQuotes[k];
      }
    }
  }
  const keys = Object.keys(state.usedSolverQuotes);
  if (keys.length >= 4096) {
    keys.sort((a, b) => Number(state.usedSolverQuotes[a] || 0) - Number(state.usedSolverQuotes[b] || 0));
    for (let i = 0; i <= keys.length - 4096; i++) {
      delete state.usedSolverQuotes[keys[i]];
    }
  }
  state.usedSolverQuotes[`${qCheck.solverId}:${qCheck.quoteId}`] = Number(qCheck.expiresAtMs || 0);
}

function recordBoundedReplay(list, key, maxEntries) {
  if (list.includes(key)) return { added: false, evicted: null };
  list.push(key);
  let evicted = null;
  if (list.length > maxEntries) {
    evicted = list.shift();
    while (list.length > maxEntries) list.shift();
  }
  return { added: true, evicted };
}

function createInitialState(config = {}, {
  vaultAddresses = {},
  vaultScriptPubKeyHex = null,
  vaultLtcScriptPubKeyHex = null,
  vaultKasScriptPubKeyHex = null,
  vaultAdaAddressHex = null,
  xmrSubaddressPool = {},
  signerList = null,
} = {}) {
  return {
    version: 1,
    clusterId: config.clusterId || 'superdex-v1',
    lastRound: 0,
    lastTimestampMs: 0,
    nextOrderSeq: 0,
    nextIntentSeq: 0,
    nextStreamSeq: 0,
    nextXmrSubaddrMinor: 1,
    vaultAddresses: { ...vaultAddresses },
    vaultScriptPubKeyHex: vaultScriptPubKeyHex ? vaultScriptPubKeyHex.toLowerCase() : null,
    vaultLtcScriptPubKeyHex: vaultLtcScriptPubKeyHex ? vaultLtcScriptPubKeyHex.toLowerCase() : null,
    vaultKasScriptPubKeyHex: vaultKasScriptPubKeyHex ? vaultKasScriptPubKeyHex.toLowerCase() : null,
    vaultAdaAddressHex: vaultAdaAddressHex ? vaultAdaAddressHex.toLowerCase() : null,
    xmrSubaddressPool: { ...xmrSubaddressPool },
    signerList: signerList ? { ...signerList } : null,
    vaultTotals: {},
    balances: {},
    lockedBalances: {},
    treasuryBalances: {},
    evrFlywheelStats: {
      totalEvrVolumeOutAtomic: '0',
      totalXahVolumeOutAtomic: '0',
      totalXahActivatedAccounts: 0,
      totalXahLockedReserveDrops: '0',
      totalFeesConvertedToEvrAtomic: '0',
      totalEvrLeaseMomentsFundedAtomic: '0',
      zeroFeePromoSwapsCount: 0,
    },
    orderbooks: {},
    pools: {},
    streamingSwaps: [],
    pendingDeposits: {},
    depositIntents: {},
    rfqIntents: {},
    solverRegistry: {},
    btcUtxos: {},
    ltcUtxos: {},
    kasUtxos: {},
    adaUtxos: {},
    xmrOutputs: {},
    payChannels: {},
    ilpStreams: {},
    everlinkPeers: {},
    outflowHistory: {},
    delayedWithdrawals: [],
    nodeLeases: {},
    blameStrikes: {},
    quarantinedUntilRound: {},
    processedTxs: [],
    processedDirectFills: [],
    processedNonces: [],
    usedSolverQuotes: {},
    maxSeenHeightByChain: {},
    minDepositHeightByChain: {},
    userNonces: {},
    heir: null,
    lastWillActive: false,
    submittedIntents: {},
  };
}

function chainForAsset(config, asset) {
  return config?.assets?.[asset]?.chain || asset;
}

function makeIntentId(state, prefix) {
  state.nextIntentSeq = (state.nextIntentSeq || 0) + 1;
  return `${prefix}-${state.lastRound}-${state.nextIntentSeq}`;
}

function makeCompactRfqId(state) {
  state.nextIntentSeq = (state.nextIntentSeq || 0) + 1;
  return `rfq-${Number(state.lastRound || 0).toString(36)}-${Number(state.nextIntentSeq).toString(36)}`;
}

function pruneCompletedRfqIntents(state, config) {
  const maxCompleted = Number(config?.maxCompletedRfqIntents ?? 200);
  const completed = Object.values(state.rfqIntents || {})
    .filter((i) => i && (i.status === 'settled' || i.status === 'cancelled' || i.status === 'expired'))
    .sort((a, b) => {
      const ra = Number(a.settledRound ?? a.closedRound ?? a.createdRound ?? 0);
      const rb = Number(b.settledRound ?? b.closedRound ?? b.createdRound ?? 0);
      if (ra !== rb) return ra - rb;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
  while (completed.length > maxCompleted) {
    const oldest = completed.shift();
    delete state.rfqIntents[oldest.id];
  }
}

function verifySignedExecutableSolverQuote(
  state,
  config,
  signedQuote,
  {
    inputAsset,
    outputAsset,
    amountIn,
    minAmountOut,
    activateXahAccount = false,
    nowMs = 0,
  } = {}
) {
  try {
    if (!signedQuote || typeof signedQuote !== 'object' || Array.isArray(signedQuote)) {
      return { ok: false, error: 'invalid_solver_quote_payload' };
    }
    if (signedQuote.action !== 'executable_solver_quote') {
      return { ok: false, error: 'invalid_solver_quote_action' };
    }
    const quoteId = String(signedQuote.quoteId || '').trim();
    if (!quoteId || quoteId.length > 96) {
      return { ok: false, error: 'invalid_solver_quote_id' };
    }
    const pubHex = String(signedQuote.publicKeyHex || '').trim().toLowerCase();
    const sigHex = String(signedQuote.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) return { ok: false, error: 'invalid_solver_quote_pubkey' };
    if (!/^[0-9a-f]{128}$/.test(sigHex)) return { ok: false, error: 'invalid_solver_quote_sig' };

    const expectedSolverId = `sdex_${pubHex.slice(0, 16)}`;
    if (signedQuote.solverId !== expectedSolverId || signedQuote.trader !== expectedSolverId) {
      return { ok: false, error: 'solver_quote_id_mismatch' };
    }

    const strictClusterBind = config?.requireExecutableSolverQuote === true || signedQuote.executionMode === 'rfq_bonded_inbound';
    if (state?.clusterId && (signedQuote.clusterId ? signedQuote.clusterId !== state.clusterId : strictClusterBind)) {
      return { ok: false, error: 'solver_quote_cluster_mismatch' };
    }
    if (state?.usedSolverQuotes && state.usedSolverQuotes[`${expectedSolverId}:${quoteId}`]) {
      return { ok: false, error: 'solver_quote_already_used' };
    }

    const inAsset = String(inputAsset || '').trim().toUpperCase();
    const outAsset = String(outputAsset || '').trim().toUpperCase();
    if (String(signedQuote.inputAsset || '').trim().toUpperCase() !== inAsset) {
      return { ok: false, error: 'solver_quote_input_asset_mismatch' };
    }
    if (String(signedQuote.outputAsset || '').trim().toUpperCase() !== outAsset) {
      return { ok: false, error: 'solver_quote_output_asset_mismatch' };
    }

    const qAmtIn = toBigInt(signedQuote.amountInAtomic, 'solverQuoteAmountIn');
    const amtInBig = toBigInt(amountIn, 'rfqAmountIn');
    if (qAmtIn <= 0n || qAmtIn !== amtInBig) {
      return { ok: false, error: 'solver_quote_amount_in_mismatch' };
    }

    const wantXahAct = Boolean(activateXahAccount && chainForAsset(config, outAsset) === 'XAH');
    if (Boolean(signedQuote.activateXahAccount) !== wantXahAct) {
      return { ok: false, error: 'solver_quote_activate_xah_mismatch' };
    }

    const guaranteedOut = toBigInt(signedQuote.guaranteedOutAtomic, 'solverQuoteGuaranteedOut');
    const minOutBig = toBigInt(minAmountOut, 'rfqMinAmountOut');
    if (guaranteedOut <= 0n) {
      return { ok: false, error: 'solver_quote_non_positive_out' };
    }
    if (minOutBig > guaranteedOut) {
      return { ok: false, error: 'min_amount_out_exceeds_solver_quote' };
    }
    if (config?.requireExecutableSolverQuote === true) {
      const maxSlipBps = BigInt(Math.max(0, Math.min(5000, Number(config.maxExecutableQuoteSlippageBps ?? 500))));
      if (minOutBig * 10000n < guaranteedOut * (10000n - maxSlipBps)) {
        return { ok: false, error: 'min_amount_out_below_quote_slippage_bound' };
      }
    }

    const issuedAtMs = Number(signedQuote.issuedAtMs);
    const expiresAtMs = Number(signedQuote.expiresAtMs);
    if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
      return { ok: false, error: 'invalid_solver_quote_timestamps' };
    }
    const maxTtlMs = Number(config?.maxSolverQuoteTtlMs ?? 300000);
    if (expiresAtMs - issuedAtMs > maxTtlMs) {
      return { ok: false, error: 'solver_quote_ttl_exceeds_max' };
    }
    const refNowMs = Number(nowMs || 0);
    if (refNowMs > 0 && expiresAtMs < refNowMs) {
      return { ok: false, error: 'solver_quote_expired' };
    }

    const { signatureHex: _dropSig, ...unsigned } = signedQuote;
    const msgBuf = Buffer.from(canonicalStringify(unsigned), 'utf8');
    const okSig = ed25519.verify(Buffer.from(sigHex, 'hex'), msgBuf, Buffer.from(pubHex, 'hex'));
    if (!okSig) {
      return { ok: false, error: 'invalid_solver_quote_ed25519_signature' };
    }

    return {
      ok: true,
      quoteId,
      solverId: expectedSolverId,
      publicKeyHex: pubHex,
      guaranteedOutAtomic: guaranteedOut.toString(),
      venue: String(signedQuote.venue || 'direct_l1_solver').slice(0, 64),
      executionMode: String(signedQuote.executionMode || 'rfq_vault').slice(0, 32),
      depositAddress: signedQuote.depositAddress ? String(signedQuote.depositAddress).trim() : null,
      depositMemo: signedQuote.depositMemo ? String(signedQuote.depositMemo).trim() : null,
      expiresAtMs,
    };
  } catch (err) {
    return { ok: false, error: err?.message || 'solver_quote_verification_failed' };
  }
}

const MIN_RFQ_SLOW_CHAIN_ROUNDS = Object.freeze({
  BTC: 3600,
  XMR: 1800,
  ZEC: 1350,
  LTC: 1350,
  DASH: 1350,
  DOGE: 1350,
  ADA: 600,
  ETH: 600,
});

const MIN_RFQ_CLAIM_WINDOW_ROUNDS = Object.freeze({
  BTC: 1800,
  XMR: 1200,
  ZEC: 900,
  LTC: 900,
  DASH: 900,
  DOGE: 900,
  ADA: 300,
  ETH: 300,
});

function enqueueRfqIntent(state, config, outputs, {
  trader,
  inputAsset,
  amountIn,
  outputAsset,
  destChain = null,
  destAddr,
  minAmountOut,
  ttlRounds = null,
  fundedFromVault = false,
  refundChain = null,
  refundAddr = null,
  sourceTxid = null,
  reason = 'explicit_rfq',
  activateXahAccount = false,
  solverQuoteMeta = null,
}) {
  if (state.lastWillActive || state.heir?.status === 'notice_period') {
    return { ok: false, error: 'rfq_disabled_during_wind_down' };
  }
  const inAsset = String(inputAsset || '').trim().toUpperCase();
  const outAsset = String(outputAsset || '').trim().toUpperCase();
  if (!config?.assets?.[inAsset]) return { ok: false, error: `unsupported_input_asset:${inAsset}` };
  if (!config?.assets?.[outAsset]) return { ok: false, error: `unsupported_output_asset:${outAsset}` };
  if (inAsset === outAsset) return { ok: false, error: 'identical_input_and_output_asset' };

  const inChain = chainForAsset(config, inAsset);
  const expectedOutChain = chainForAsset(config, outAsset);
  const resolvedDestChain = destChain ? String(destChain).trim().toUpperCase() : expectedOutChain;
  if (resolvedDestChain !== expectedOutChain) {
    return { ok: false, error: `dest_chain_mismatch:${resolvedDestChain}:${expectedOutChain}` };
  }
  const cleanDest = String(destAddr || '').trim();
  if (!isValidChainAddress(resolvedDestChain, cleanDest)) {
    return { ok: false, error: `invalid_dest_address:${resolvedDestChain}` };
  }

  const amtIn = toBigInt(amountIn, 'rfqAmountIn');
  const minOut = toBigInt(minAmountOut, 'rfqMinAmountOut');
  if (amtIn <= 0n) return { ok: false, error: 'invalid_amount_in' };
  if (minOut <= 0n) return { ok: false, error: 'rfq_requires_positive_min_out' };

  const maxOpen = Number(config?.maxOpenRfqIntents ?? 1000);
  const openCount = Object.values(state.rfqIntents || {}).filter(
    (i) => i && (i.status === 'open' || i.status === 'locked' || i.status === 'delivery_submitted')
  ).length;
  if (openCount >= maxOpen) {
    return { ok: false, error: 'max_open_rfq_intents_reached' };
  }

  const minSlowTtl = MIN_RFQ_SLOW_CHAIN_ROUNDS[resolvedDestChain] || 250;
  const configuredByChain = config?.rfqDefaultTtlRoundsByChain?.[resolvedDestChain];
  const defaultTtl = configuredByChain !== undefined && configuredByChain !== null
    ? Number(configuredByChain)
    : Math.max(Number(config?.rfqDefaultTtlRounds ?? 250), minSlowTtl);
  const ttl = ttlRounds !== null && ttlRounds !== undefined
    ? Math.min(50000, Math.max(5, Number(ttlRounds)))
    : Math.min(50000, Math.max(5, defaultTtl));
  const id = makeCompactRfqId(state);

  if (!state.rfqIntents) state.rfqIntents = {};
  if (!state.solverRegistry) state.solverRegistry = {};
  const wantActivateXah = Boolean(activateXahAccount && resolvedDestChain === 'XAH');
  const intent = {
    id,
    status: 'open',
    sourceTxid: sourceTxid || null,
    reason,
    trader,
    inputAsset: inAsset,
    inputChain: inChain,
    amountIn: amtIn.toString(),
    outputAsset: outAsset,
    destChain: resolvedDestChain,
    destAddr: cleanDest,
    minAmountOut: minOut.toString(),
    activateXahAccount: wantActivateXah,
    fundedFromVault: Boolean(fundedFromVault),
    refundChain: refundChain || inChain,
    refundAddr: refundAddr || null,
    createdRound: state.lastRound,
    createdTimestampMs: state.lastTimestampMs,
    expiresAtRound: state.lastRound + ttl,
    winningSolver: null,
    promisedAmountOut: null,
    solverBondAsset: null,
    solverBondAmount: '0',
    solverPayoutMode: 'balance',
    solverPayoutAddr: null,
    solverSourceAddr: null,
    lockedRound: null,
    lockedTimestampMs: null,
    claimExpiresAtRound: null,
    auctionEndsAtRound: null,
    bidCount: 0,
    graceExtended: false,
    deliveryClaim: null,
    quoteId: solverQuoteMeta?.quoteId || null,
    quotedSolver: solverQuoteMeta?.solverId || null,
    quotedAmountOut: solverQuoteMeta?.guaranteedOutAtomic || null,
    quotedVenue: solverQuoteMeta?.venue || null,
  };
  state.rfqIntents[id] = intent;
  outputs.push({
    type: 'rfq_intent_created',
    intentId: id,
    reason,
    sourceTxid: sourceTxid || null,
    trader,
    inputAsset: inAsset,
    inputChain: inChain,
    amountIn: amtIn.toString(),
    outputAsset: outAsset,
    destChain: resolvedDestChain,
    destAddr: cleanDest,
    minAmountOut: minOut.toString(),
    activateXahAccount: wantActivateXah,
    ...(solverQuoteMeta?.quoteId ? { quoteId: solverQuoteMeta.quoteId, quotedSolver: solverQuoteMeta.solverId } : {}),
    fillMemo: buildRfqFillMemo(id),
    expiresAtRound: intent.expiresAtRound,
  });
  return { ok: true, intent };
}

function refundRfqInput(state, config, intents, outputs, intent, round, reason) {
  if (intent?.fundedFromSolverInbound) return;
  const amt = BigInt(intent.amountIn || '0');
  if (amt <= 0n) return;
  if (!intent.fundedFromVault || !intent.refundAddr) {
    creditBalance(state, intent.trader, intent.inputAsset, amt);
    return;
  }

  const rChain = intent.refundChain || intent.inputChain;
  let refundAmt = amt;

  // On UTXO/enote chains, deduct L1 refund miner fee from the refund itself so unfulfilled
  // RFQ refund spam can never drain other vault liabilities (`vaultTotals >= computeTotalLiabilities`).
  if (rChain === 'BTC' || rChain === 'LTC' || rChain === 'ADA' || rChain === 'XMR' || rChain === 'KAS') {
    const hasVaultChangeAddr =
      rChain === 'BTC' ? Boolean(state.vaultScriptPubKeyHex) :
      rChain === 'LTC' ? Boolean(state.vaultLtcScriptPubKeyHex || state.vaultScriptPubKeyHex) :
      rChain === 'ADA' ? Boolean(state.vaultAdaAddressHex) :
      rChain === 'KAS' ? Boolean(state.vaultAddresses?.KAS) :
      Boolean(state.vaultAddresses?.XMR);
    if (!hasVaultChangeAddr) {
      creditBalance(state, intent.trader, intent.inputAsset, amt);
      return;
    }

    let feeBuf = 0n;
    let minOut = 0n;
    if (rChain === 'BTC') {
      feeBuf = BigInt(11 + 4 * 58 + 3 * 43) * BigInt(config?.btcFeeRateSatPerVb ?? 10);
      minOut = BigInt(config?.btcDustLimitSats ?? 546);
    } else if (rChain === 'LTC') {
      feeBuf = BigInt(11 + 4 * 58 + 3 * 43) * BigInt(config?.ltcFeeRateSatPerVb ?? 2);
      minOut = BigInt(config?.ltcDustLimitSats ?? 5460);
    } else if (rChain === 'ADA') {
      feeBuf =
        BigInt(config?.adaBaseFeeLovelace ?? 160_000) +
        BigInt(config?.adaFeePerByteLovelace ?? 45) * BigInt(140 + 4 * 42 + 3 * 68);
      minOut = BigInt(config?.adaMinUtxoLovelace ?? 1_000_000);
    } else if (rChain === 'KAS') {
      feeBuf = BigInt(config?.kasFeeBufSompi ?? 25_000);
      minOut = BigInt(config?.kasMinUtxoSompi ?? 100_000);
    } else if (rChain === 'XMR') {
      feeBuf = estimateMoneroFeePiconero(2, 3);
      minOut = BigInt(config?.xmrDustLimitPiconero ?? 1_000_000_000);
    }

    if (amt <= feeBuf + minOut) {
      creditBalance(state, intent.trader, intent.inputAsset, amt);
      return;
    }
    refundAmt = amt - feeBuf;
  }

  emitOutboundPayoutOrDelay(state, config, intents, outputs, {
    asset: intent.inputAsset,
    destChain: rChain,
    destAddr: intent.refundAddr,
    amount: refundAmt,
    timestampMs: round.timestampMs,
    reason,
    trader: intent.trader,
    bypassCircuitBreaker: true,
    alreadyAccountedInVault: true,
  });
}

function touchSolverRegistry(state, solverId, patch = {}) {
  const id = String(solverId || '').trim();
  if (!id) return null;
  if (!state.solverRegistry) state.solverRegistry = {};
  const existing = state.solverRegistry[id] || {
    solverId: id,
    publicKeyHex: null,
    label: null,
    supportedAssets: [],
    venues: [],
    minEdgeBps: 0,
    registeredRound: state.lastRound,
    lastActiveRound: state.lastRound,
    locksWon: 0,
    fillsSettled: 0,
    locksExpired: 0,
    slashedCount: 0,
    totalOutbidImprovements: 0,
  };
  const cleanPatch = {};
  for (const [k, v] of Object.entries(patch || {})) {
    if (v !== undefined) cleanPatch[k] = v;
  }
  const next = {
    ...existing,
    ...cleanPatch,
    solverId: id,
    lastActiveRound: state.lastRound,
  };
  state.solverRegistry[id] = next;
  const keys = Object.keys(state.solverRegistry);
  if (keys.length > 256) {
    keys.sort((a, b) => {
      const ra = Number(state.solverRegistry[a]?.lastActiveRound || 0);
      const rb = Number(state.solverRegistry[b]?.lastActiveRound || 0);
      if (ra !== rb) return ra - rb;
      return a < b ? -1 : a > b ? 1 : 0;
    });
    while (keys.length > 256) {
      const oldest = keys.shift();
      if (oldest !== id) delete state.solverRegistry[oldest];
    }
  }
  return next;
}

function slashRfqSolverBond(state, intent) {
  const bondAmt = BigInt(intent.solverBondAmount || '0');
  if (bondAmt <= 0n || !intent.solverBondAsset) return '0';
  const toTrader = bondAmt / 2n;
  const toTreasury = bondAmt - toTrader;
  if (toTrader > 0n) {
    creditBalance(state, intent.trader, intent.solverBondAsset, toTrader);
  }
  if (toTreasury > 0n) {
    state.treasuryBalances[intent.solverBondAsset] = (
      BigInt(state.treasuryBalances[intent.solverBondAsset] || '0') + toTreasury
    ).toString();
  }
  intent.solverBondAmount = '0';
  intent.solverBondAsset = null;
  return bondAmt.toString();
}

function sweepRfqIntents(state, config, intents, outputs, round) {
  const entries = Object.values(state.rfqIntents || {})
    .filter((i) => i && (i.status === 'awaiting_inbound' || i.status === 'open' || i.status === 'locked' || i.status === 'delivery_submitted'))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

  for (const intent of entries) {
    if (intent.status === 'awaiting_inbound' && state.lastRound > Number(intent.expiresAtRound || 0)) {
      const bondAmt = BigInt(intent.solverBondAmount || '0');
      if (bondAmt > 0n && intent.reservedSolver && intent.solverBondAsset) {
        creditBalance(state, intent.reservedSolver, intent.solverBondAsset, bondAmt);
        intent.solverBondAmount = '0';
        intent.solverBondAsset = null;
      }
      intent.status = 'expired';
      intent.closedRound = state.lastRound;
      outputs.push({
        type: 'rfq_bonded_inbound_expired',
        intentId: intent.id,
        trader: intent.trader,
        asset: intent.inputAsset,
        amount: intent.amountIn,
      });
      continue;
    }

    if (intent.status === 'locked' && state.lastRound > Number(intent.claimExpiresAtRound || 0)) {
      const prevSolver = intent.winningSolver;
      const slashed = slashRfqSolverBond(state, intent);
      if (intent.fundedFromSolverInbound) {
        // Solver received user's verified L1 inbound but failed to deliver: bond slashed to trader, close intent!
        intent.status = 'expired';
        intent.closedRound = state.lastRound;
        if (prevSolver) {
          const reg = touchSolverRegistry(state, prevSolver);
          if (reg) {
            reg.locksExpired = Number(reg.locksExpired || 0) + 1;
            if (BigInt(slashed || '0') > 0n) reg.slashedCount = Number(reg.slashedCount || 0) + 1;
          }
        }
        outputs.push({
          type: 'rfq_bonded_inbound_slashed',
          intentId: intent.id,
          trader: intent.trader,
          previousSolver: prevSolver,
          slashedBond: slashed,
          asset: intent.inputAsset,
          amount: intent.amountIn,
        });
        continue;
      }
      intent.status = 'open';
      intent.winningSolver = null;
      intent.promisedAmountOut = null;
      intent.solverPayoutMode = 'balance';
      intent.solverPayoutAddr = null;
      intent.solverSourceAddr = null;
      intent.lockedRound = null;
      intent.lockedTimestampMs = null;
      intent.claimExpiresAtRound = null;
      intent.auctionEndsAtRound = null;
      intent.bidCount = 0;
      intent.deliveryClaim = null;
      if (prevSolver) {
        const reg = touchSolverRegistry(state, prevSolver);
        if (reg) {
          reg.locksExpired = Number(reg.locksExpired || 0) + 1;
          if (BigInt(slashed || '0') > 0n) reg.slashedCount = Number(reg.slashedCount || 0) + 1;
        }
      }
      outputs.push({
        type: 'rfq_lock_expired',
        intentId: intent.id,
        previousSolver: prevSolver,
        slashedBond: slashed,
      });
    }

    if ((intent.status === 'open' || intent.status === 'delivery_submitted') && state.lastRound > Number(intent.expiresAtRound || 0)) {
      const prevSolver = intent.winningSolver;
      const slashed = intent.status === 'delivery_submitted' ? slashRfqSolverBond(state, intent) : '0';
      if (!intent.fundedFromSolverInbound) {
        refundRfqInput(state, config, intents, outputs, intent, round, `rfq_expired_refund:${intent.id}`);
      }
      intent.status = 'expired';
      intent.closedRound = state.lastRound;
      if (intent.deliveryClaim) {
        delete intent.deliveryClaim.txKeyPrivHex;
        delete intent.deliveryClaim.txKeyNonceHex;
      }
      outputs.push({
        type: 'rfq_intent_expired_refunded',
        intentId: intent.id,
        trader: intent.trader,
        previousSolver: prevSolver,
        slashedBond: slashed,
        asset: intent.inputAsset,
        amount: intent.amountIn,
      });
    }
  }
  pruneCompletedRfqIntents(state, config);
}

function extractRawEd25519PubHex(pubStr) {
  const raw = String(pubStr || '').trim().toLowerCase();
  if (/^[0-9a-f]{64}$/.test(raw)) return raw;
  if (/^ed[0-9a-f]{64}$/.test(raw)) return raw.slice(2);
  return null;
}

function doesPubKeyOwnTrader(pubHex, trader) {
  const rawPub = extractRawEd25519PubHex(pubHex);
  if (!rawPub) return false;
  const t = String(trader || '').trim().toLowerCase();
  if (!t) return false;
  return (
    t === `sdex_${rawPub.slice(0, 16)}` ||
    t === rawPub ||
    t === `ed${rawPub}`
  );
}

function verifySignedUserAction(state, config, input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: 'invalid_user_input' };
  }
  const traderId = typeof input.trader === 'string' ? input.trader.trim() : '';
  if (!traderId) {
    return { ok: false, error: 'missing_trader' };
  }

  const isHpAuthEverlink =
    input._hpAuthenticated === true &&
    typeof input._hpUserPubKey === 'string' &&
    input._hpUserPubKey.length > 0 &&
    (input.action === 'everlink_claim' || input.action === 'ilp_prepare');

  const needsPayloadSig =
    !isHpAuthEverlink &&
    Boolean(input.signatureHex || input.publicKeyHex || config.requireUserSignatures);

  // Phase A: Read-only cryptographic authentication & trader ownership binding BEFORE any state mutation
  if (needsPayloadSig) {
    if (!input.signatureHex || !input.publicKeyHex) {
      return { ok: false, error: 'missing_user_signature' };
    }
    const pubHex = extractRawEd25519PubHex(input.publicKeyHex);
    if (!pubHex) {
      return { ok: false, error: 'invalid_user_public_key' };
    }
    if (!doesPubKeyOwnTrader(pubHex, traderId)) {
      return { ok: false, error: 'trader_pubkey_mismatch' };
    }
    const sigHex = String(input.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{128}$/.test(sigHex)) {
      return { ok: false, error: 'invalid_user_signature' };
    }
    try {
      const { signatureHex, _hpAuthenticated, _hpUserPubKey, _everlinkWire, ...unsigned } = input;
      const msg = Buffer.from(canonicalStringify(unsigned), 'utf8');
      const sig = Buffer.from(sigHex, 'hex');
      const pub = Buffer.from(pubHex, 'hex');
      if (!ed25519.verify(sig, msg, pub)) {
        return { ok: false, error: 'invalid_user_signature' };
      }
    } catch {
      return { ok: false, error: 'invalid_user_signature' };
    }
    if (input.nonce === undefined || input.nonce === null) {
      return { ok: false, error: 'missing_nonce' };
    }
  } else if (input._hpAuthenticated === true) {
    // HotPocket transport-authenticated session: caller may only act on its own key-derived trader identity
    const hpPubHex = extractRawEd25519PubHex(input._hpUserPubKey);
    if (!hpPubHex) {
      return { ok: false, error: 'invalid_user_public_key' };
    }
    if (!doesPubKeyOwnTrader(hpPubHex, traderId)) {
      return { ok: false, error: 'trader_pubkey_mismatch' };
    }
  }

  // Phase B: Replay protection via per-user monotonic nonce + bounded processedNonces window (mutates ONLY after auth succeeds)
  if (input.nonce !== undefined && input.nonce !== null) {
    const nonceNum = Number(input.nonce);
    if (!Number.isSafeInteger(nonceNum) || nonceNum <= 0) {
      return { ok: false, error: 'invalid_nonce' };
    }
    const prev = state.userNonces[traderId] || 0;
    if (nonceNum <= prev) {
      return { ok: false, error: 'replayed_or_stale_nonce' };
    }
    const replayKey = `${traderId}:${nonceNum}`;
    const maxNonces = config.maxProcessedNonces ?? 10000;
    if (!recordBoundedReplay(state.processedNonces, replayKey, maxNonces).added) {
      return { ok: false, error: 'duplicate_nonce' };
    }
    state.userNonces[traderId] = nonceNum;
  }

  return { ok: true };
}

function emitOutboundPayoutOrDelay(state, config, intents, outputs, {
  asset,
  destChain,
  destAddr,
  amount,
  timestampMs,
  reason,
  trader = null,
  bypassCircuitBreaker = false,
  alreadyAccountedInVault = true,
}) {
  const amt = toBigInt(amount, 'payoutAmount');
  if (amt <= 0n) return { emitted: false, reason: 'zero_amount' };

  const assetKey = String(asset || '').trim().toUpperCase();
  if (!config?.assets?.[assetKey]) {
    throw new Error(`unsupported_asset:${assetKey}`);
  }
  const expectedChain = chainForAsset(config, assetKey);
  const chain = destChain ? String(destChain).trim().toUpperCase() : expectedChain;
  if (chain !== expectedChain) {
    throw new Error(`dest_chain_mismatch:${chain}:${expectedChain}`);
  }
  const cleanDest = String(destAddr || '').trim();
  if (!isValidChainAddress(expectedChain, cleanDest)) {
    throw new Error(`invalid_dest_address:${expectedChain}`);
  }

  const inHeirOptOut = state.heir && state.heir.status === 'notice_period';
  const bypass = bypassCircuitBreaker || inHeirOptOut || state.lastWillActive;

  const velocity = checkAndRecordOutflow(state, config, assetKey, amt, timestampMs, {
    bypassCircuitBreaker: bypass,
  });

  if (!velocity.allowed) {
    const queued = {
      id: makeIntentId(state, 'delay'),
      asset: assetKey,
      destChain: chain,
      destAddr: cleanDest,
      amount: amt.toString(),
      reason,
      trader,
      queuedAtMs: timestampMs,
      alreadyAccountedInVault: Boolean(alreadyAccountedInVault),
    };
    state.delayedWithdrawals.push(queued);
    outputs.push({
      type: 'circuit_breaker_queued',
      id: queued.id,
      asset: assetKey,
      amount: amt.toString(),
      destChain: chain,
      destAddr: cleanDest,
      reason: velocity.reason,
      effectiveLimit: velocity.effectiveLimit,
    });
    return { emitted: false, queued: true, id: queued.id };
  }

  if (chain === 'BTC') {
    const sel = selectBtcUtxosForPayout(state, config, {
      recipientAddress: cleanDest,
      amountSats: amt,
    });
    if (!sel.ok) {
      // Queue if UTXO shards are currently locked in-flight
      const queued = {
        id: makeIntentId(state, 'delay-btc'),
        asset: assetKey,
        destChain: 'BTC',
        destAddr: cleanDest,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
        alreadyAccountedInVault: Boolean(alreadyAccountedInVault),
      };
      state.delayedWithdrawals.push(queued);
      outputs.push({ type: 'btc_payout_deferred', id: queued.id, error: sel.error });
      return { emitted: false, queued: true, id: queued.id };
    }
    if (alreadyAccountedInVault) {
      // Deduct both recipient payout + BTC miner fee from vault total (bounded cleanly)
      const totalSpend = amt + BigInt(sel.feeSats);
      const curVault = getVaultTotal(state, 'BTC');
      adjustVaultTotal(state, 'BTC', -(totalSpend > curVault ? curVault : totalSpend));
    }
    const intent = {
      id: makeIntentId(state, 'btc-pay'),
      type: 'btc_taproot_payout',
      chain: 'BTC',
      asset: 'BTC',
      destAddr: cleanDest,
      amount: amt.toString(),
      reason,
      trader,
      inputs: sel.inputs,
      outputs: sel.outputs,
      feeSats: sel.feeSats,
    };
    intents.push(intent);
    return { emitted: true, intent };
  }

  if (chain === 'ADA') {
    const sel = selectAdaUtxosForPayout(state, config, {
      recipientAddress: cleanDest,
      amountLovelace: amt,
    });
    if (!sel.ok) {
      const queued = {
        id: makeIntentId(state, 'delay-ada'),
        asset: assetKey,
        destChain: 'ADA',
        destAddr: cleanDest,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
        alreadyAccountedInVault: Boolean(alreadyAccountedInVault),
      };
      state.delayedWithdrawals.push(queued);
      outputs.push({ type: 'ada_payout_deferred', id: queued.id, error: sel.error });
      return { emitted: false, queued: true, id: queued.id };
    }
    if (alreadyAccountedInVault) {
      const totalSpend = amt + BigInt(sel.feeLovelace);
      const curVault = getVaultTotal(state, 'ADA');
      adjustVaultTotal(state, 'ADA', -(totalSpend > curVault ? curVault : totalSpend));
    }
    const intent = {
      id: makeIntentId(state, 'ada-pay'),
      type: 'ada_frost_payout',
      chain: 'ADA',
      asset: 'ADA',
      destAddr: cleanDest,
      amount: amt.toString(),
      reason,
      trader,
      inputs: sel.inputs,
      outputs: sel.outputs,
      feeLovelace: sel.feeLovelace,
    };
    intents.push(intent);
    return { emitted: true, intent };
  }

  if (chain === 'LTC') {
    const sel = selectLtcUtxosForPayout(state, config, {
      recipientAddress: cleanDest,
      amountSats: amt,
    });
    if (!sel.ok) {
      const queued = {
        id: makeIntentId(state, 'delay-ltc'),
        asset: assetKey,
        destChain: 'LTC',
        destAddr: cleanDest,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
        alreadyAccountedInVault: Boolean(alreadyAccountedInVault),
      };
      state.delayedWithdrawals.push(queued);
      outputs.push({ type: 'ltc_payout_deferred', id: queued.id, error: sel.error });
      return { emitted: false, queued: true, id: queued.id };
    }
    if (alreadyAccountedInVault) {
      const totalSpend = amt + BigInt(sel.feeSats);
      const curVault = getVaultTotal(state, 'LTC');
      adjustVaultTotal(state, 'LTC', -(totalSpend > curVault ? curVault : totalSpend));
    }
    const intent = {
      id: makeIntentId(state, 'ltc-pay'),
      type: 'ltc_taproot_payout',
      chain: 'LTC',
      asset: 'LTC',
      destAddr: cleanDest,
      amount: amt.toString(),
      reason,
      trader,
      inputs: sel.inputs,
      outputs: sel.outputs,
      feeSats: sel.feeSats,
    };
    intents.push(intent);
    return { emitted: true, intent };
  }

  if (chain === 'XMR') {
    const sel = selectXmrOutputsForPayout(state, config, {
      recipientAddress: cleanDest,
      amountPiconero: amt,
    });
    if (!sel.ok) {
      const queued = {
        id: makeIntentId(state, 'delay-xmr'),
        asset: 'XMR',
        destChain: 'XMR',
        destAddr: cleanDest,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
        alreadyAccountedInVault: Boolean(alreadyAccountedInVault),
      };
      state.delayedWithdrawals.push(queued);
      outputs.push({ type: 'xmr_payout_deferred', id: queued.id, error: sel.error });
      return { emitted: false, queued: true, id: queued.id };
    }
    if (alreadyAccountedInVault) {
      const totalSpend = amt + BigInt(sel.feePiconero);
      const curVault = getVaultTotal(state, 'XMR');
      adjustVaultTotal(state, 'XMR', -(totalSpend > curVault ? curVault : totalSpend));
    }
    const intent = {
      id: makeIntentId(state, 'xmr-pay'),
      type: 'xmr_frost_payout',
      chain: 'XMR',
      asset: 'XMR',
      destAddr: cleanDest,
      amount: amt.toString(),
      reason,
      trader,
      inputs: sel.inputs,
      outputs: sel.outputs,
      feePiconero: sel.feePiconero,
    };
    intents.push(intent);
    return { emitted: true, intent };
  }

  if (chain === 'KAS') {
    const sel = selectKasUtxosForPayout(state, config, {
      recipientAddress: cleanDest,
      amountSompi: amt,
    });
    if (!sel.ok) {
      const queued = {
        id: makeIntentId(state, 'delay-kas'),
        asset: assetKey,
        destChain: 'KAS',
        destAddr: cleanDest,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
        alreadyAccountedInVault: Boolean(alreadyAccountedInVault),
      };
      state.delayedWithdrawals.push(queued);
      outputs.push({ type: 'kas_payout_deferred', id: queued.id, error: sel.error });
      return { emitted: false, queued: true, id: queued.id };
    }
    if (alreadyAccountedInVault) {
      const totalSpend = amt + BigInt(sel.feeSompi);
      const curVault = getVaultTotal(state, 'KAS');
      adjustVaultTotal(state, 'KAS', -(totalSpend > curVault ? curVault : totalSpend));
    }
    const intent = {
      id: makeIntentId(state, 'kas-pay'),
      type: 'kas_frost_payout',
      chain: 'KAS',
      asset: 'KAS',
      destAddr: cleanDest,
      amount: amt.toString(),
      reason,
      trader,
      inputs: sel.inputs,
      outputs: sel.outputs,
      feeSompi: sel.feeSompi,
    };
    intents.push(intent);
    return { emitted: true, intent };
  }

  if (alreadyAccountedInVault) {
    adjustVaultTotal(state, assetKey, -amt);
  }
  const assetCfg = config?.assets?.[assetKey] || {};
  const typeByChain = {
    XAH: 'xahau_payment',
    XRP: 'xrpl_payment',
    XLM: 'stellar_payment',
    SOL: 'solana_payment',
    ALGO: 'algorand_payment',
    NEAR: 'near_payment',
    SUI: 'sui_payment',
    IOTA: 'iota_payment',
    DOT: 'dot_payment',
  };
  const intent = {
    id: makeIntentId(state, `${chain.toLowerCase()}-pay`),
    type: typeByChain[chain] || 'l1_payment',
    chain,
    asset: assetKey,
    onChainCode: assetCfg.onChainCode || assetKey,
    issuer: assetCfg.issuer || null,
    mint: assetCfg.mint || null,
    tokenProgram: assetCfg.tokenProgram || null,
    asaId: assetCfg.asaId ?? null,
    tokenContract: assetCfg.tokenContract || null,
    decimals: assetCfg.decimals ?? null,
    destAddr: cleanDest,
    amount: amt.toString(),
    reason,
    trader,
  };
  intents.push(intent);
  return { emitted: true, intent };
}

function handleConfirmedDeposit(state, config, intents, outputs, dep, round) {
  const { chain, txid, vout = 0, asset, senderAddr, memo, scriptPubKeyHex, addressHex, blockHeight = 0 } = dep;
  const amount = toBigInt(dep.amountAtomic, 'depositAmount');
  if (amount <= 0n) return;

  // Enforce configured asset + bidirectional issuer / mint / ASA ID / tokenContract match so spoofed or unknown tokens can NEVER credit
  const assetCfg = config?.assets?.[asset] || null;
  if (!assetCfg) {
    outputs.push({ type: 'deposit_rejected', txid, asset: String(asset || ''), reason: 'unconfigured_asset' });
    return;
  }
  if (String(assetCfg.chain || asset).toUpperCase() !== String(chain || '').toUpperCase()) {
    outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'asset_chain_mismatch' });
    return;
  }
  if ((assetCfg.issuer && dep.issuer !== assetCfg.issuer) || (!assetCfg.issuer && dep.issuer)) {
    outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'iou_issuer_mismatch' });
    return;
  }
  if ((assetCfg.mint && dep.mint !== assetCfg.mint) || (!assetCfg.mint && dep.mint)) {
    outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'spl_mint_mismatch' });
    return;
  }
  const cfgHasAsa = assetCfg.asaId !== undefined && assetCfg.asaId !== null;
  const depHasAsa = dep.asaId !== undefined && dep.asaId !== null;
  if ((cfgHasAsa && (!depHasAsa || String(dep.asaId) !== String(assetCfg.asaId))) || (!cfgHasAsa && depHasAsa)) {
    outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'asa_id_mismatch' });
    return;
  }
  if (
    (assetCfg.tokenContract && String(dep.tokenContract || '').toLowerCase() !== String(assetCfg.tokenContract).toLowerCase()) ||
    (!assetCfg.tokenContract && dep.tokenContract)
  ) {
    outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'token_contract_mismatch' });
    return;
  }

  // For Bitcoin deposits, verify exact vault scriptPubKey match before accepting!
  if (chain === 'BTC') {
    if (state.vaultScriptPubKeyHex && scriptPubKeyHex && scriptPubKeyHex.toLowerCase() !== state.vaultScriptPubKeyHex) {
      outputs.push({ type: 'deposit_rejected', txid, reason: 'vault_scriptpubkey_mismatch' });
      return;
    }
    const addedBtc = recordConfirmedBtcUtxo(state, {
      txid,
      vout,
      valueSats: amount,
      scriptPubKeyHex: scriptPubKeyHex || state.vaultScriptPubKeyHex || '',
      blockHeight,
    });
    // Ignore already-tracked UTXOs (e.g., vault self-change outputs re-observed once mined)
    if (!addedBtc) return;
  }

  // For Litecoin deposits, verify exact Taproot vault scriptPubKey match before accepting!
  if (chain === 'LTC') {
    const expectedLtcSpk = state.vaultLtcScriptPubKeyHex || state.vaultScriptPubKeyHex;
    if (expectedLtcSpk && scriptPubKeyHex && scriptPubKeyHex.toLowerCase() !== expectedLtcSpk) {
      outputs.push({ type: 'deposit_rejected', txid, reason: 'vault_ltc_scriptpubkey_mismatch' });
      return;
    }
    const addedLtc = recordConfirmedLtcUtxo(state, {
      txid,
      vout,
      valueSats: amount,
      scriptPubKeyHex: scriptPubKeyHex || expectedLtcSpk || '',
      blockHeight,
    });
    if (!addedLtc) return;
  }

  // For Kaspa deposits, verify exact Schnorr vault scriptPubKey match before accepting!
  if (chain === 'KAS') {
    const expectedKasSpk = state.vaultKasScriptPubKeyHex || null;
    if (expectedKasSpk && scriptPubKeyHex && scriptPubKeyHex.toLowerCase() !== expectedKasSpk) {
      outputs.push({ type: 'deposit_rejected', txid, reason: 'vault_kas_scriptpubkey_mismatch' });
      return;
    }
    const addedKas = recordConfirmedKasUtxo(state, {
      txid,
      vout,
      valueSompi: amount,
      scriptPubKeyHex: scriptPubKeyHex || expectedKasSpk || '',
      blockHeight,
    });
    if (!addedKas) return;
  }

  // For Cardano deposits, reject native multi-asset bundles and verify exact vault enterprise address match!
  if (chain === 'ADA') {
    if (dep.hasMultiAsset === true || (Array.isArray(dep.multiAssets) && dep.multiAssets.length > 0)) {
      outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'cardano_multiasset_utxo_not_supported' });
      return;
    }
    if (state.vaultAdaAddressHex && addressHex && addressHex.toLowerCase() !== state.vaultAdaAddressHex) {
      outputs.push({ type: 'deposit_rejected', txid, reason: 'vault_address_mismatch' });
      return;
    }
    const addedAda = recordConfirmedAdaUtxo(state, {
      txid,
      vout,
      valueLovelace: amount,
      addressHex: addressHex || state.vaultAdaAddressHex || '',
      blockHeight,
      hasMultiAsset: Boolean(dep.hasMultiAsset),
      multiAssets: dep.multiAssets || null,
    });
    // Ignore already-tracked UTXOs (e.g., vault self-change outputs re-observed once mined)
    if (!addedAda) return;
  }

  // For Monero RingCT deposits, reject non-zero unlockTime & Burning-Bug duplicate stealth pubkeys (P)
  if (chain === 'XMR') {
    if (dep.unlockTime !== undefined && dep.unlockTime !== null && BigInt(dep.unlockTime) !== 0n) {
      outputs.push({ type: 'deposit_rejected', txid, asset: 'XMR', reason: 'xmr_nonzero_unlock_time_not_supported' });
      return;
    }
    const normOutPub = String(dep.outPubKeyHex || '').trim().toLowerCase();
    const xmrKey = `${String(txid).toLowerCase()}:${Number(vout)}`;
    if (normOutPub && state.seenXmrOutputPubKeys?.[normOutPub] && state.seenXmrOutputPubKeys[normOutPub] !== xmrKey) {
      outputs.push({ type: 'deposit_rejected', txid, vout, asset: 'XMR', reason: 'duplicate_xmr_stealth_pubkey' });
      return;
    }
    const addedXmr = recordConfirmedXmrOutput(state, {
      txid,
      vout,
      globalIndex: dep.globalIndex ?? null,
      amountPiconero: amount,
      outPubKeyHex: dep.outPubKeyHex || '',
      txPubKeyHex: dep.txPubKeyHex || '',
      subaddrMajor: dep.subaddrMajor ?? 0,
      subaddrMinor: dep.subaddrMinor ?? 0,
      commitmentMaskHex: dep.commitmentMaskHex || null,
      commitmentHex: dep.commitmentHex || null,
      blockHeight,
    });
    if (!addedXmr) {
      if (normOutPub && !state.xmrOutputs?.[xmrKey]) {
        outputs.push({ type: 'deposit_rejected', txid, vout, asset: 'XMR', reason: 'duplicate_xmr_stealth_pubkey' });
      }
      return;
    }
  }

  // Resolve pre-registered subaddress intent (Monero) so refundAddr is available even on cap/wind-down refunds
  const xmrSubIntentKey =
    chain === 'XMR' && Number(dep.subaddrMinor || 0) > 0
      ? `XMR:subaddr:${Number(dep.subaddrMinor)}`
      : null;
  const xmrSubReg = xmrSubIntentKey && state.depositIntents?.[xmrSubIntentKey]
    ? state.depositIntents[xmrSubIntentKey]
    : null;
  const effectiveSender = senderAddr || xmrSubReg?.refundAddr || null;

  const safeRefundOrCredit = (targetAddr, refundAmt, reason, alreadyAccounted) => {
    if (targetAddr && isValidChainAddress(chain, targetAddr)) {
      let netRefund = BigInt(refundAmt);
      if (chain === 'BTC' || chain === 'LTC' || chain === 'ADA' || chain === 'XMR' || chain === 'KAS') {
        const feeBuf = chain === 'BTC' ? BigInt(11 + 4 * 58 + 3 * 43) * BigInt(config?.btcFeeRateSatPerVb ?? 10)
          : chain === 'LTC' ? BigInt(11 + 4 * 58 + 3 * 43) * BigInt(config?.ltcFeeRateSatPerVb ?? 2)
          : chain === 'ADA' ? BigInt(config?.adaBaseFeeLovelace ?? 160_000) + BigInt(config?.adaFeePerByteLovelace ?? 45) * BigInt(140 + 4 * 42 + 3 * 68)
          : chain === 'KAS' ? BigInt(config?.kasFeeBufSompi ?? 25_000)
          : estimateMoneroFeePiconero(2, 3);
        const minOut = chain === 'BTC' ? BigInt(config?.btcDustLimitSats ?? 546)
          : chain === 'LTC' ? BigInt(config?.ltcDustLimitSats ?? 5460)
          : chain === 'ADA' ? BigInt(config?.adaMinUtxoLovelace ?? 1_000_000)
          : chain === 'KAS' ? BigInt(config?.kasMinUtxoSompi ?? 100_000)
          : BigInt(config?.xmrDustLimitPiconero ?? 1_000_000_000);
        if (netRefund <= feeBuf + minOut) return false;
        netRefund -= feeBuf;
      }
      emitOutboundPayoutOrDelay(state, config, intents, outputs, {
        asset,
        destChain: chain,
        destAddr: targetAddr,
        amount: netRefund,
        timestampMs: round.timestampMs,
        reason,
        bypassCircuitBreaker: true,
        alreadyAccountedInVault: alreadyAccounted,
      });
      return true;
    }
    return false;
  };

  // Pause new deposits during Heir opt-out window or Last Will wind-down
  if ((state.heir && state.heir.status !== 'cancelled') || state.lastWillActive) {
    safeRefundOrCredit(effectiveSender, amount, 'refund_winddown_active', false);
    outputs.push({ type: 'deposit_refunded', txid, asset, amount: amount.toString(), reason: 'winddown_active' });
    return;
  }

  // Enforce hard maxVaultTvl cap (refund excess without inflating vault risk)
  const capCheck = checkVaultDepositCap(state, config, asset, amount);
  if (!capCheck.allowed) {
    safeRefundOrCredit(effectiveSender, amount, 'refund_max_vault_tvl_exceeded', false);
    outputs.push({
      type: 'deposit_refunded',
      txid,
      asset,
      amount: amount.toString(),
      reason: capCheck.reason,
      maxVaultTvl: capCheck.maxVaultTvl,
    });
    return;
  }

  // Accept confirmed deposit into vault accounting
  adjustVaultTotal(state, asset, amount);

  // Prune expired pre-registered deposit intents deterministically
  if (state.depositIntents && typeof state.depositIntents === 'object') {
    for (const [k, entry] of Object.entries(state.depositIntents)) {
      if (Number(entry?.expiresAtRound || 0) < state.lastRound) {
        delete state.depositIntents[k];
      }
    }
  }

  // Prefer inline L1 memo; fall back to one-time pre-registered subaddress (XMR) or sender intent (BTC/LTC/NEAR)
  let parsed = parseSuperDexMemo(memo);
  let matchedIntent = null;
  if (!parsed && xmrSubIntentKey && state.depositIntents?.[xmrSubIntentKey]) {
    const reg = state.depositIntents[xmrSubIntentKey];
    if (reg && Number(reg.expiresAtRound) >= state.lastRound) {
      parsed = parseSuperDexMemo(reg.memo);
      if (parsed) {
        matchedIntent = reg;
        delete state.depositIntents[xmrSubIntentKey];
      }
    }
  }
  if (!parsed && senderAddr && state.depositIntents) {
    const intentKey = `${chain}:${senderAddr}`;
    const reg = state.depositIntents[intentKey];
    if (reg && Number(reg.expiresAtRound) >= state.lastRound) {
      parsed = parseSuperDexMemo(reg.memo);
      if (parsed) {
        matchedIntent = reg;
        delete state.depositIntents[intentKey];
      }
    }
  }
  const refundTarget = effectiveSender || matchedIntent?.refundAddr || null;
  const depositTrader = matchedIntent?.trader || senderAddr || `l1:${chain}:${txid}`;
  if (!parsed) {
    creditBalance(state, depositTrader, asset, amount);
    outputs.push({ type: 'deposit_credited', txid, owner: depositTrader, asset, amount: amount.toString() });
    return;
  }

  if (parsed.action === 'CREDIT') {
    creditBalance(state, parsed.trader, asset, amount);
    outputs.push({ type: 'deposit_credited', txid, owner: parsed.trader, asset, amount: amount.toString() });
    return;
  }

  // Defensive recovery if a solver or user mistakenly delivers SDEX1:FILL:<id> straight into the cluster vault
  if (parsed.action === 'FILL') {
    const targetOwner = state.rfqIntents?.[parsed.intentId]?.trader || depositTrader;
    creditBalance(state, targetOwner, asset, amount);
    outputs.push({ type: 'deposit_credited', txid, owner: targetOwner, asset, amount: amount.toString(), reason: 'rfq_fill_sent_to_vault' });
    return;
  }

  if (parsed.action === 'RFQ') {
    const rfqRes = enqueueRfqIntent(state, config, outputs, {
      trader: depositTrader,
      inputAsset: asset,
      amountIn: amount,
      outputAsset: parsed.outAsset,
      destChain: parsed.destChain,
      destAddr: parsed.destAddr,
      minAmountOut: parsed.minOut,
      ttlRounds: parsed.ttlRounds,
      fundedFromVault: true,
      refundChain: chain,
      refundAddr: refundTarget,
      sourceTxid: txid,
      reason: 'explicit_l1_rfq',
      activateXahAccount: Boolean(parsed.activateXahAccount),
    });
    if (!rfqRes.ok) {
      if (!safeRefundOrCredit(refundTarget, amount, `refund_${rfqRes.error}`, true)) {
        creditBalance(state, depositTrader, asset, amount);
      }
      outputs.push({
        type: 'swap_refunded',
        txid,
        asset,
        amount: amount.toString(),
        reason: rfqRes.error,
      });
    }
    return;
  }

  if (parsed.action === 'SWAP') {
    const swapOutAsset = String(parsed.outAsset || '').trim().toUpperCase();
    const swapOutCfg = config?.assets?.[swapOutAsset] || null;
    const expectedOutChain = swapOutCfg ? chainForAsset(config, swapOutAsset) : null;
    const resolvedSwapDestChain = parsed.destChain
      ? String(parsed.destChain).trim().toUpperCase()
      : expectedOutChain;
    const invalidReason = !swapOutCfg
      ? 'unsupported_output_asset'
      : resolvedSwapDestChain !== expectedOutChain
        ? `dest_chain_mismatch:${resolvedSwapDestChain}:${expectedOutChain}`
        : !isValidChainAddress(expectedOutChain, parsed.destAddr)
          ? `invalid_dest_address:${expectedOutChain}`
          : null;
    if (invalidReason) {
      if (!safeRefundOrCredit(refundTarget, amount, `refund_${invalidReason}`, true)) {
        creditBalance(state, depositTrader, asset, amount);
      }
      outputs.push({
        type: 'swap_refunded',
        txid,
        asset,
        amount: amount.toString(),
        reason: invalidReason,
      });
      return;
    }

    const maxHops = Number(config?.maxSwapHops ?? 4);
    let hasCandidateRoute = false;
    if (Array.isArray(parsed.route) && parsed.route.length >= 1) {
      const norm = parsed.route[0] === asset ? parsed.route : [asset, ...parsed.route];
      const uniq = new Set(norm);
      hasCandidateRoute =
        norm.length >= 2 &&
        norm[norm.length - 1] === parsed.outAsset &&
        uniq.size === norm.length &&
        norm.slice(0, -1).every((a, i) => Boolean(resolveMarketForSwap(state, config, a, norm[i + 1])));
    } else {
      hasCandidateRoute = findCandidateSwapPaths(state, config, asset, parsed.outAsset, maxHops).length > 0;
    }
    if (!hasCandidateRoute) {
      if (config.enableJitRfq === true && parsed.minOut > 0n) {
        const rfqRes = enqueueRfqIntent(state, config, outputs, {
          trader: depositTrader,
          inputAsset: asset,
          amountIn: amount,
          outputAsset: parsed.outAsset,
          destChain: parsed.destChain,
          destAddr: parsed.destAddr,
          minAmountOut: parsed.minOut,
          fundedFromVault: true,
          refundChain: chain,
          refundAddr: refundTarget,
          sourceTxid: txid,
          reason: 'jit_overflow_no_internal_route',
          activateXahAccount: Boolean(parsed.activateXahAccount),
        });
        if (rfqRes.ok) return;
      }
      if (!safeRefundOrCredit(refundTarget, amount, 'refund_unsupported_pair', true)) {
        creditBalance(state, depositTrader, asset, amount);
      }
      outputs.push({ type: 'swap_refunded', txid, reason: 'unsupported_pair' });
      return;
    }

    if (parsed.slices > 1 && amount >= BigInt(Math.max(2, Number(parsed.slices)))) {
      state.nextStreamSeq = (state.nextStreamSeq || 0) + 1;
      const stream = enqueueStreamingSwap(state, config, {
        id: `stream-${state.nextStreamSeq}`,
        trader: depositTrader,
        inputAsset: asset,
        outputAsset: parsed.outAsset,
        route: parsed.route || null,
        totalIn: amount,
        minOutTotal: parsed.minOut,
        slices: parsed.slices,
        startRound: round.lclSeqNo,
        destChain: parsed.destChain,
        destAddr: parsed.destAddr,
        refundChain: chain,
        refundAddr: refundTarget,
        fundedFromVault: true,
      });
      outputs.push({
        type: 'streaming_swap_started',
        streamId: stream.id,
        txid,
        pair: stream.pair,
        route: stream.route || null,
        totalIn: amount.toString(),
        slices: stream.slicesTotal,
      });
      return;
    }

    // One-shot cross-chain swap (direct or multi-hop) priced STRICTLY at confirmation round (zero 0-conf free option!)
    const swapRes = executeMultiHopSwap(state, config, {
      trader: depositTrader,
      inputAsset: asset,
      outputAsset: parsed.outAsset,
      route: parsed.route || null,
      amountIn: amount,
      minOut: parsed.minOut,
      useBalance: false,
      maxHops,
    });

    if (!swapRes.ok) {
      if (config.enableJitRfq === true && parsed.minOut > 0n) {
        const rfqRes = enqueueRfqIntent(state, config, outputs, {
          trader: depositTrader,
          inputAsset: asset,
          amountIn: amount,
          outputAsset: parsed.outAsset,
          destChain: parsed.destChain,
          destAddr: parsed.destAddr,
          minAmountOut: parsed.minOut,
          fundedFromVault: true,
          refundChain: chain,
          refundAddr: refundTarget,
          sourceTxid: txid,
          reason: `jit_overflow_${swapRes.error || 'insufficient_liquidity'}`,
          activateXahAccount: Boolean(parsed.activateXahAccount),
        });
        if (rfqRes.ok) return;
      }
      if (!safeRefundOrCredit(refundTarget, amount, `refund_${swapRes.error}`, true)) {
        creditBalance(state, depositTrader, asset, amount);
      }
      outputs.push({
        type: 'swap_refunded',
        txid,
        asset,
        amount: amount.toString(),
        reason: swapRes.error,
      });
      return;
    }

    // Refund any partial unconsumed input if liquidity ran out before remainingIn == 0
    if (swapRes.amountInRemaining > 0n) {
      if (refundTarget && isValidChainAddress(chain, refundTarget)) {
        const prevDelayedLen = state.delayedWithdrawals.length;
        const prevOutputsLen = outputs.length;
        const remRes = emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset,
          destChain: chain,
          destAddr: refundTarget,
          amount: swapRes.amountInRemaining,
          timestampMs: round.timestampMs,
          reason: 'swap_unfilled_remainder_refund',
          bypassCircuitBreaker: true,
          alreadyAccountedInVault: true,
        });
        const deferredErr = String(outputs[outputs.length - 1]?.error || '');
        if (!remRes.emitted && (deferredErr.includes('below_dust') || deferredErr.includes('below_min_utxo'))) {
          state.delayedWithdrawals.length = prevDelayedLen;
          outputs.length = prevOutputsLen;
          creditBalance(state, depositTrader, asset, swapRes.amountInRemaining);
          outputs.push({
            type: 'swap_dust_remainder_credited',
            txid,
            trader: depositTrader,
            asset,
            amount: swapRes.amountInRemaining.toString(),
          });
        }
      } else {
        creditBalance(state, depositTrader, asset, swapRes.amountInRemaining);
        outputs.push({
          type: 'swap_dust_remainder_credited',
          txid,
          trader: depositTrader,
          asset,
          amount: swapRes.amountInRemaining.toString(),
        });
      }
    }

    emitOutboundPayoutOrDelay(state, config, intents, outputs, {
      asset: parsed.outAsset,
      destChain: parsed.destChain,
      destAddr: parsed.destAddr,
      amount: swapRes.amountOut,
      timestampMs: round.timestampMs,
      reason: `swap_settlement:${txid}`,
      trader: depositTrader,
      alreadyAccountedInVault: true,
    });
    recordEvrFlywheelOutput(state, config, {
      outputAsset: parsed.outAsset,
      amountOutAtomic: swapRes.amountOut,
      activateXahAccount: Boolean(parsed.activateXahAccount),
      zeroFeeApplied: config.zeroFeeEvrXahAcquisition === true && (parsed.outAsset === 'EVR' || parsed.outAsset === 'XAH'),
    });

    outputs.push({
      type: 'cross_chain_swap_executed',
      txid,
      pair: swapRes.pair,
      route: swapRes.route,
      hopsCount: swapRes.hopsCount,
      hops: swapRes.hops,
      inputAsset: asset,
      outputAsset: parsed.outAsset,
      amountInUsed: swapRes.amountInUsed.toString(),
      amountOut: swapRes.amountOut.toString(),
      clobOut: swapRes.clobOutTotal.toString(),
      ammOut: swapRes.ammOutTotal.toString(),
      destChain: parsed.destChain,
      destAddr: parsed.destAddr,
      pricedAtRound: round.lclSeqNo,
    });
  }
}

function trySafeTreasurySwapToEvr(state, config, assetKey, availBal, evrNeeded, costEvr) {
  if (availBal <= 0n || evrNeeded <= 0n) return null;
  const configuredPairs = Array.isArray(config?.pairs) && config.pairs.length > 0 ? new Set(config.pairs) : null;
  const minEvrReserve = BigInt(config?.treasuryMinEvrPoolReserveAtomic ?? (costEvr * 10n));
  const maxSlipBps = BigInt(Math.max(10, Math.min(2000, Number(config?.treasuryMaxSwapSlipBps ?? 300))));
  const maxHops = Number(config?.maxSwapHops ?? 4);
  const paths = findCandidateSwapPaths(state, config, assetKey, 'EVR', maxHops);
  if (paths.length === 0) return null;

  let bestPlan = null;
  for (const route of paths) {
    // Require every hop to be a deep, canonical configured pool with zero dust manipulation
    let validRoute = true;
    let spotRateNum = 1n;
    let spotRateDen = 1n;
    let evrPoolReserve = 0n;

    for (let i = 0; i < route.length - 1; i++) {
      const a = route[i];
      const b = route[i + 1];
      const m = resolveMarketForSwap(state, config, a, b);
      if (!m) { validRoute = false; break; }
      if (configuredPairs && !configuredPairs.has(m.pair)) { validRoute = false; break; }
      const pool = state.pools?.[m.pair];
      if (!pool) { validRoute = false; break; }
      const X = m.takerSide === 'sell' ? BigInt(pool.baseReserve || '0') : BigInt(pool.quoteReserve || '0');
      const Y = m.takerSide === 'sell' ? BigInt(pool.quoteReserve || '0') : BigInt(pool.baseReserve || '0');
      if (X <= 0n || Y <= 0n) { validRoute = false; break; }
      spotRateNum *= Y;
      spotRateDen *= X;
      if (b === 'EVR') evrPoolReserve = Y;
    }
    if (!validRoute || evrPoolReserve < minEvrReserve || spotRateNum <= 0n || spotRateDen <= 0n) continue;

    // Cap input so treasury buys ONLY the EVR needed (+5% fee/slip buffer), never dumping full balance
    const bufferedEvr = (evrNeeded * 10500n + 9999n) / 10000n;
    const estInNeeded = (bufferedEvr * spotRateDen + spotRateNum - 1n) / spotRateNum;
    const spendIn = estInNeeded < availBal ? estInNeeded : availBal;
    if (spendIn <= 0n) continue;

    const fairSpotOut = (spendIn * spotRateNum) / spotRateDen;
    if (fairSpotOut <= 0n) continue;
    const minAcceptableOut = (fairSpotOut * (10000n - maxSlipBps)) / 10000n;
    if (minAcceptableOut <= 0n) continue;

    const simState = cloneState(state);
    const swap = executeMultiHopSwap(simState, config, {
      trader: '__treasury__',
      inputAsset: assetKey,
      outputAsset: 'EVR',
      route,
      amountIn: spendIn,
      minOut: minAcceptableOut,
      useBalance: false,
      maxHops,
    });
    if (!swap.ok || swap.amountOut < minAcceptableOut || swap.amountInUsed <= 0n) continue;
    if (!bestPlan || swap.amountOut > bestPlan.swap.amountOut) {
      bestPlan = { simState, swap };
    }
  }

  if (!bestPlan) return null;
  for (const k of Object.keys(state)) delete state[k];
  Object.assign(state, bestPlan.simState);
  return bestPlan.swap;
}

function ensureEvrFlywheelStats(state) {
  if (!state.evrFlywheelStats || typeof state.evrFlywheelStats !== 'object') {
    state.evrFlywheelStats = {
      totalEvrVolumeOutAtomic: '0',
      totalXahVolumeOutAtomic: '0',
      totalXahActivatedAccounts: 0,
      totalXahLockedReserveDrops: '0',
      totalFeesConvertedToEvrAtomic: '0',
      totalEvrLeaseMomentsFundedAtomic: '0',
      zeroFeePromoSwapsCount: 0,
    };
  }
  return state.evrFlywheelStats;
}

function recordEvrFlywheelOutput(state, config, {
  outputAsset,
  amountOutAtomic,
  activateXahAccount = false,
  zeroFeeApplied = false,
} = {}) {
  const out = String(outputAsset || '').trim().toUpperCase();
  if (out !== 'EVR' && out !== 'XAH') return;
  const amt = toBigInt(amountOutAtomic || '0', 'flywheelAmountOut');
  const stats = ensureEvrFlywheelStats(state);
  if (amt > 0n) {
    if (out === 'EVR') {
      stats.totalEvrVolumeOutAtomic = (BigInt(stats.totalEvrVolumeOutAtomic || '0') + amt).toString();
    } else {
      stats.totalXahVolumeOutAtomic = (BigInt(stats.totalXahVolumeOutAtomic || '0') + amt).toString();
    }
  }
  if (activateXahAccount && out === 'EVR') {
    const reserveDrops = BigInt(config?.xahAccountActivationReserveDrops ?? 1200000);
    stats.totalXahActivatedAccounts = Number(stats.totalXahActivatedAccounts || 0) + 1;
    stats.totalXahLockedReserveDrops = (BigInt(stats.totalXahLockedReserveDrops || '0') + reserveDrops).toString();
  }
  if (zeroFeeApplied) {
    stats.zeroFeePromoSwapsCount = Number(stats.zeroFeePromoSwapsCount || 0) + 1;
  }
}

function runEvrSelfFunding(state, config, intents, outputs) {
  const stats = ensureEvrFlywheelStats(state);
  const renewalThreshold = Number(config.leaseRenewalThresholdLedgers ?? 7200);
  const costEvr = toBigInt(config.leaseRenewalCostEvrAtomic || '5000000', 'leaseRenewalCostEvrAtomic');
  const leases = Object.values(state.nodeLeases || {})
    .filter((l) => Number(l.remainingLedgers) < renewalThreshold)
    .sort((a, b) => Number(a.remainingLedgers) - Number(b.remainingLedgers) || (a.nodeId < b.nodeId ? -1 : 1));

  const continuousBuyback = config.continuousEvrBuyback === true;
  if (leases.length === 0 && !continuousBuyback) return;

  // Convert non-EVR treasury fees into EVR strictly via deep, configured pools with bounded slip
  const leaseTargetEvr = costEvr * BigInt(leases.length);
  const curEvrStart = BigInt(state.treasuryBalances.EVR || '0');
  let targetEvr = leaseTargetEvr;
  if (continuousBuyback) {
    const reserveTarget = toBigInt(config.evrTreasuryReserveTargetAtomic || '5000000000', 'evrTreasuryReserveTargetAtomic');
    const maxPerRound = toBigInt(config.evrBuybackMaxPerRoundAtomic || '25000000', 'evrBuybackMaxPerRoundAtomic');
    const desiredReserve = reserveTarget > leaseTargetEvr ? reserveTarget : leaseTargetEvr;
    const roundCapTarget = maxPerRound > 0n ? curEvrStart + maxPerRound : desiredReserve;
    const boundedBuybackTarget = desiredReserve < roundCapTarget ? desiredReserve : roundCapTarget;
    if (boundedBuybackTarget > targetEvr) targetEvr = boundedBuybackTarget;
  }

  const convertAssets = ['XAH', ...Object.keys(state.treasuryBalances || {}).filter((k) => k !== 'EVR' && k !== 'XAH').sort()];
  for (const assetKey of convertAssets) {
    const curEvr = BigInt(state.treasuryBalances.EVR || '0');
    if (curEvr >= targetEvr) break;
    const bal = BigInt(state.treasuryBalances[assetKey] || '0');
    if (bal <= 0n) continue;
    const swap = trySafeTreasurySwapToEvr(state, config, assetKey, bal, targetEvr - curEvr, costEvr);
    if (swap && swap.ok && swap.amountOut > 0n) {
      state.treasuryBalances[assetKey] = (bal - swap.amountInUsed).toString();
      state.treasuryBalances.EVR = (BigInt(state.treasuryBalances.EVR || '0') + swap.amountOut).toString();
      // Re-acquire reference because trySafeTreasurySwapToEvr swaps state properties from simState
      const freshStats = ensureEvrFlywheelStats(state);
      freshStats.totalFeesConvertedToEvrAtomic = (BigInt(freshStats.totalFeesConvertedToEvrAtomic || '0') + swap.amountOut).toString();
      outputs.push({
        type: 'treasury_converted_to_evr',
        assetSpent: assetKey,
        ...(assetKey === 'XAH' ? { xahSpent: swap.amountInUsed.toString() } : {}),
        amountSpent: swap.amountInUsed.toString(),
        evrAcquired: swap.amountOut.toString(),
        route: swap.route,
        continuousBuyback: leases.length === 0 && continuousBuyback,
      });
    }
  }

  for (const lease of leases) {
    const availEvr = BigInt(state.treasuryBalances.EVR || '0');
    if (availEvr < costEvr) break;
    state.treasuryBalances.EVR = (availEvr - costEvr).toString();
    adjustVaultTotal(state, 'EVR', -costEvr);
    const leaseStats = ensureEvrFlywheelStats(state);
    leaseStats.totalEvrLeaseMomentsFundedAtomic = (BigInt(leaseStats.totalEvrLeaseMomentsFundedAtomic || '0') + costEvr).toString();
    const intent = {
      id: makeIntentId(state, 'lease-extend'),
      type: 'xahau_lease_extend',
      chain: 'XAH',
      asset: 'EVR',
      issuer: config?.assets?.EVR?.issuer || null,
      nodeId: lease.nodeId,
      hostAccount: lease.hostAccount,
      leaseTokenId: lease.leaseTokenId,
      amount: costEvr.toString(),
      remainingLedgers: lease.remainingLedgers,
    };
    intents.push(intent);
    // Optimistically bump remainingLedgers so same lease isn't double-paid in consecutive rounds
    lease.remainingLedgers = Number(lease.remainingLedgers) + renewalThreshold;
    outputs.push({
      type: 'lease_renewal_emitted',
      intentId: intent.id,
      nodeId: lease.nodeId,
      costEvr: costEvr.toString(),
    });
  }
}

function finalizeHeirOrLastWill(state, config, intents, outputs, round) {
  // 1. Check 7-day opt-out Heir succession maturity
  if (state.heir && state.heir.status === 'notice_period' && round.timestampMs >= state.heir.effectiveAtMs) {
    const cancelledOrders = cancelAllOrders(state);

    // Abort & refund any in-flight streaming swaps before sweeping (settle already-filled totalOut too)
    for (const s of state.streamingSwaps) {
      const rem = BigInt(s.remainingIn || '0');
      if (rem > 0n && !s.fundedFromVault && !s.fundedFromSolverInbound) {
        creditBalance(state, s.trader, s.inputAsset, rem);
      }
      const filledOut = BigInt(s.totalOut || '0');
      if (filledOut > 0n && s.creditInternal !== false) {
        creditBalance(state, s.trader, s.outputAsset, filledOut);
      }
    }
    state.streamingSwaps = [];

    // Refund any open/locked/awaiting_inbound JIT RFQ intents & return solver bonds cleanly before sweeping
    for (const intent of Object.values(state.rfqIntents || {})) {
      if (!intent || !['awaiting_inbound', 'open', 'locked', 'delivery_submitted'].includes(intent.status)) continue;
      const bondAmt = BigInt(intent.solverBondAmount || '0');
      const bondOwner = intent.winningSolver || intent.reservedSolver;
      if (bondAmt > 0n && bondOwner && intent.solverBondAsset) {
        creditBalance(state, bondOwner, intent.solverBondAsset, bondAmt);
        intent.solverBondAmount = '0';
        intent.solverBondAsset = null;
      }
      if (!intent.fundedFromSolverInbound) {
        refundRfqInput(state, config, intents, outputs, intent, round, `heir_rfq_refund:${intent.id}`);
      }
      intent.status = 'cancelled';
      intent.closedRound = round.lclSeqNo;
    }

    // Settle accrued ILP/STREAM outputs back to owners before vault sweep
    for (const session of Object.values(state.ilpStreams || {})) {
      const accrued = BigInt(session.accruedOutAtomic || '0');
      if (accrued > 0n && !session.creditInternal) {
        session.accruedOutAtomic = '0';
        if (session.destAddr) {
          emitOutboundPayoutOrDelay(state, config, intents, outputs, {
            asset: session.outputAsset,
            destChain: session.destChain,
            destAddr: session.destAddr,
            amount: accrued,
            timestampMs: round.timestampMs,
            reason: `heir_ilp_stream_flush:${session.sessionId}`,
            trader: session.owner,
            bypassCircuitBreaker: true,
            alreadyAccountedInVault: true,
          });
        } else {
          creditBalance(state, session.owner, session.outputAsset, accrued);
        }
      }
      session.status = 'closed';
    }

    // Sweep Bitcoin Taproot UTXOs directly to heir's P2TR vault address
    if (state.heir.vaultAddresses?.BTC) {
      const sweep = buildBtcSweepSelection(state, config, {
        destinationAddress: state.heir.vaultAddresses.BTC,
      });
      if (sweep.ok) {
        state.vaultTotals.BTC = '0';
        intents.push({
          id: makeIntentId(state, 'heir-btc-sweep'),
          type: 'btc_taproot_sweep',
          chain: 'BTC',
          asset: 'BTC',
          destAddr: state.heir.vaultAddresses.BTC,
          amount: sweep.sweepSats,
          feeSats: sweep.feeSats,
          inputs: sweep.inputs,
          outputs: sweep.outputs,
          reason: 'heir_succession_btc_sweep',
        });
      }
    }

    // Sweep Litecoin Taproot UTXOs directly to heir's P2TR vault address
    if (state.heir.vaultAddresses?.LTC) {
      const ltcSweep = buildLtcSweepSelection(state, config, {
        destinationAddress: state.heir.vaultAddresses.LTC,
      });
      if (ltcSweep.ok) {
        state.vaultTotals.LTC = '0';
        intents.push({
          id: makeIntentId(state, 'heir-ltc-sweep'),
          type: 'ltc_taproot_sweep',
          chain: 'LTC',
          asset: 'LTC',
          destAddr: state.heir.vaultAddresses.LTC,
          amount: ltcSweep.sweepSats,
          feeSats: ltcSweep.feeSats,
          inputs: ltcSweep.inputs,
          outputs: ltcSweep.outputs,
          reason: 'heir_succession_ltc_sweep',
        });
      }
    }

    // Sweep Cardano UTXOs directly to heir's Cardano vault address
    if (state.heir.vaultAddresses?.ADA) {
      const adaSweep = buildAdaSweepSelection(state, config, {
        destinationAddress: state.heir.vaultAddresses.ADA,
      });
      if (adaSweep.ok) {
        state.vaultTotals.ADA = '0';
        intents.push({
          id: makeIntentId(state, 'heir-ada-sweep'),
          type: 'ada_frost_sweep',
          chain: 'ADA',
          asset: 'ADA',
          destAddr: state.heir.vaultAddresses.ADA,
          amount: adaSweep.sweepLovelace,
          feeLovelace: adaSweep.feeLovelace,
          inputs: adaSweep.inputs,
          outputs: adaSweep.outputs,
          reason: 'heir_succession_ada_sweep',
        });
      }
    }

    // Sweep Monero RingCT enotes directly to heir's Monero vault address
    if (state.heir.vaultAddresses?.XMR) {
      const xmrSweep = buildXmrSweepSelection(state, config, {
        destinationAddress: state.heir.vaultAddresses.XMR,
      });
      if (xmrSweep.ok) {
        state.vaultTotals.XMR = '0';
        intents.push({
          id: makeIntentId(state, 'heir-xmr-sweep'),
          type: 'xmr_frost_sweep',
          chain: 'XMR',
          asset: 'XMR',
          destAddr: state.heir.vaultAddresses.XMR,
          amount: xmrSweep.sweepPiconero,
          feePiconero: xmrSweep.feePiconero,
          inputs: xmrSweep.inputs,
          outputs: xmrSweep.outputs,
          reason: 'heir_succession_xmr_sweep',
        });
      }
    }

    // Sweep Kaspa UTXOs directly to heir's Kaspa vault address
    if (state.heir.vaultAddresses?.KAS) {
      const kasSweep = buildKasSweepSelection(state, config, {
        destinationAddress: state.heir.vaultAddresses.KAS,
      });
      if (kasSweep.ok) {
        state.vaultTotals.KAS = '0';
        intents.push({
          id: makeIntentId(state, 'heir-kas-sweep'),
          type: 'kas_frost_sweep',
          chain: 'KAS',
          asset: 'KAS',
          destAddr: state.heir.vaultAddresses.KAS,
          amount: kasSweep.sweepSompi,
          feeSompi: kasSweep.feeSompi,
          inputs: kasSweep.inputs,
          outputs: kasSweep.outputs,
          reason: 'heir_succession_kas_sweep',
        });
      }
    }

    // Sweep account-based chain vaults (tokens first so native gas coins pay L1 fees before sweeping)
    const acctAssets = Object.entries(state.vaultTotals)
      .filter(([asset]) => asset !== 'BTC' && asset !== 'LTC' && asset !== 'ADA' && asset !== 'XMR' && asset !== 'KAS')
      .sort(([a], [b]) => {
        const ca = config?.assets?.[a] || {};
        const cb = config?.assets?.[b] || {};
        const aIsTok = Boolean(ca.issuer || ca.mint || ca.asaId !== undefined || ca.tokenContract) ? 0 : 1;
        const bIsTok = Boolean(cb.issuer || cb.mint || cb.asaId !== undefined || cb.tokenContract) ? 0 : 1;
        if (aIsTok !== bIsTok) return aIsTok - bIsTok;
        return a < b ? -1 : 1;
      });
    for (const [asset, totalStr] of acctAssets) {
      const total = BigInt(totalStr || '0');
      if (total <= 0n) continue;
      const chain = chainForAsset(config, asset);
      const heirAddr = state.heir.vaultAddresses?.[chain];
      if (!heirAddr) continue;
      emitOutboundPayoutOrDelay(state, config, intents, outputs, {
        asset,
        destChain: chain,
        destAddr: heirAddr,
        amount: total,
        timestampMs: round.timestampMs,
        reason: 'heir_succession_vault_sweep',
        bypassCircuitBreaker: true,
        alreadyAccountedInVault: true,
      });
    }

    state.heir.status = 'executed';
    state.heir.executedAtRound = round.lclSeqNo;
    outputs.push({
      type: 'heir_succession_executed',
      heirClusterId: state.heir.heirClusterId,
      cancelledOrdersCount: cancelledOrders.length,
    });
    return;
  }

  // 2. Check Last Will trigger: if every cluster lease is about to expire and EVR treasury is empty
  const leaseVals = Object.values(state.nodeLeases || {});
  if (!state.lastWillActive && leaseVals.length > 0) {
    const triggerLedgers = Number(config.lastWillTriggerLedgers ?? 1800);
    const minRemaining = Math.min(...leaseVals.map((l) => Number(l.remainingLedgers)));
    const costEvr = toBigInt(config.leaseRenewalCostEvrAtomic || '5000000', 'leaseRenewalCostEvrAtomic');
    const availEvr = BigInt(state.treasuryBalances.EVR || '0');
    if (minRemaining <= triggerLedgers && availEvr < costEvr) {
      state.lastWillActive = true;
      const cancelled = cancelAllOrders(state);
      // Unwind all LP positions back into owner balances so everyone can withdraw immediately
      for (const pool of Object.values(state.pools)) {
        for (const [owner, shareStr] of Object.entries({ ...pool.lpShares })) {
          if (owner === '__locked__') continue;
          const sh = BigInt(shareStr);
          if (sh > 0n) removeLiquidity(state, { owner, pair: pool.pair, shares: sh });
        }
      }
      // Credit any accrued ILP/STREAM balances back to owners so they can withdraw cleanly
      for (const session of Object.values(state.ilpStreams || {})) {
        const accrued = BigInt(session.accruedOutAtomic || '0');
        if (accrued > 0n && !session.creditInternal) {
          session.accruedOutAtomic = '0';
          creditBalance(state, session.owner, session.outputAsset, accrued);
        }
        session.status = 'closed';
      }
      // Refund any active JIT RFQ intents and return solver bonds cleanly on Last Will wind-down
      for (const intent of Object.values(state.rfqIntents || {})) {
        if (!intent || !['awaiting_inbound', 'open', 'locked', 'delivery_submitted'].includes(intent.status)) continue;
        const bondAmt = BigInt(intent.solverBondAmount || '0');
        const bondOwner = intent.winningSolver || intent.reservedSolver;
        if (bondAmt > 0n && bondOwner && intent.solverBondAsset) {
          creditBalance(state, bondOwner, intent.solverBondAsset, bondAmt);
          intent.solverBondAmount = '0';
          intent.solverBondAsset = null;
        }
        if (!intent.fundedFromSolverInbound && !intent.fundedFromVault) {
          creditBalance(state, intent.trader, intent.inputAsset, BigInt(intent.amountIn || '0'));
        }
        intent.status = 'cancelled';
        intent.closedRound = round.lclSeqNo;
      }
      outputs.push({
        type: 'last_will_activated',
        minRemainingLedgers: minRemaining,
        cancelledOrdersCount: cancelled.length,
      });
    }
  }
}

/**
 * Pure deterministic round transition function:
 *   processRound(prevState, config, round) -> { state, outputs, intents, applyIntentResults }
 */
function processRound(prevState, config, round) {
  const state = cloneState(prevState);
  if (!state.adaUtxos) state.adaUtxos = {};
  if (!state.ltcUtxos) state.ltcUtxos = {};
  if (!state.kasUtxos) state.kasUtxos = {};
  if (!state.xmrOutputs) state.xmrOutputs = {};
  if (!state.xmrSubaddressPool) state.xmrSubaddressPool = {};
  if (!state.nextXmrSubaddrMinor) state.nextXmrSubaddrMinor = 1;
  if (!state.depositIntents) state.depositIntents = {};
  if (!state.rfqIntents) state.rfqIntents = {};
  if (!state.solverRegistry) state.solverRegistry = {};
  if (!state.processedDirectFills) state.processedDirectFills = [];
  if (!state.ilpStreams) state.ilpStreams = {};
  if (!state.everlinkPeers) state.everlinkPeers = {};
  if (!state.usedSolverQuotes) state.usedSolverQuotes = {};
  if (!state.maxSeenHeightByChain) state.maxSeenHeightByChain = {};
  if (!state.minDepositHeightByChain) state.minDepositHeightByChain = {};
  ensureEvrFlywheelStats(state);
  state.lastRound = Number(round.lclSeqNo);
  state.lastTimestampMs = Number(round.timestampMs);

  const outputs = [];
  const intents = [];
  const maxProcessedTxs = config.maxProcessedTxs ?? 10000;

  // 1. Record FROST identifiable-abort blame strikes and quarantine repeat offenders
  for (const blame of round.frostBlamedNodes || []) {
    const id = typeof blame === 'string' ? blame : blame.id;
    state.blameStrikes[id] = (state.blameStrikes[id] || 0) + 1;
    const strikeLimit = Number(config.blameQuarantineStrikes ?? 1);
    if (state.blameStrikes[id] >= strikeLimit) {
      const untilRound = state.lastRound + Number(config.blameQuarantineRounds ?? 50);
      state.quarantinedUntilRound[id] = untilRound;
      outputs.push({
        type: 'signer_quarantined',
        signerId: id,
        strikes: state.blameStrikes[id],
        untilRound,
        reason: blame.reason || 'frost_abort',
      });
    }
  }

  // Expire finished quarantines deterministically
  for (const [id, untilRound] of Object.entries({ ...state.quarantinedUntilRound })) {
    if (state.lastRound >= untilRound) {
      delete state.quarantinedUntilRound[id];
    }
  }

  // 2. Process BFT-voted L1 observations
  for (const obs of round.observations || []) {
    if (obs.type === 'l1_deposit') {
      const normTxid = normalizeChainTxid(obs.chain, obs.txid);
      if (!normTxid) continue;
      const txKey = `${obs.chain}:${normTxid}:${obs.vout ?? 0}`;
      if (state.processedTxs.includes(txKey)) continue;

      const obsHeight = Number(obs.blockHeight || 0);
      const minDepositHeight = Number(state.minDepositHeightByChain[obs.chain] || 0);
      if (obsHeight > 0 && minDepositHeight > 0 && obsHeight < minDepositHeight) {
        outputs.push({
          type: 'deposit_rejected_below_height_floor',
          txKey,
          blockHeight: obsHeight,
          minDepositHeight,
        });
        continue;
      }

      const normObs = { ...obs, txid: normTxid };
      const requiredConfs = getRequiredConfirmations(config, obs.chain, obs.amountAtomic);
      const confs = Number(obs.confirmations ?? 0);

      if (confs < requiredConfs) {
        state.pendingDeposits[txKey] = {
          ...normObs,
          txKey,
          confirmations: confs,
          requiredConfirmations: requiredConfs,
          lastSeenRound: state.lastRound,
        };
        outputs.push({
          type: 'deposit_pending_confirmations',
          txKey,
          confirmations: confs,
          requiredConfirmations: requiredConfs,
        });
        continue;
      }

      delete state.pendingDeposits[txKey];
      const recRes = recordBoundedReplay(state.processedTxs, txKey, maxProcessedTxs);
      if (obsHeight > 0) {
        const prevMax = Number(state.maxSeenHeightByChain[obs.chain] || 0);
        if (obsHeight > prevMax) state.maxSeenHeightByChain[obs.chain] = obsHeight;
      }
      if (recRes.evicted) {
        const evChain = String(recRes.evicted).split(':')[0];
        const maxSeen = Number(state.maxSeenHeightByChain[evChain] || 0);
        if (maxSeen > 0 && maxSeen > Number(state.minDepositHeightByChain[evChain] || 0)) {
          state.minDepositHeightByChain[evChain] = maxSeen;
        }
      }
      const preDepSnapshot = cloneState(state);
      const preDepIntentsLen = intents.length;
      const preDepOutputsLen = outputs.length;
      try {
        handleConfirmedDeposit(state, config, intents, outputs, normObs, round);
      } catch (depErr) {
        for (const k of Object.keys(state)) delete state[k];
        Object.assign(state, preDepSnapshot);
        intents.length = preDepIntentsLen;
        outputs.length = preDepOutputsLen;
        outputs.push({
          type: 'deposit_processing_failed',
          txKey,
          error: depErr?.message || String(depErr),
        });
      }
    } else if (obs.type === 'xmr_change_matured') {
      const reqConfs = getRequiredConfirmations(config, 'XMR', obs.amountAtomic || '0');
      const confs = Number(obs.confirmations ?? 0);
      if (confs >= reqConfs) {
        const matured = matureXmrChangeOutput(state, {
          txid: obs.txid,
          vout: obs.vout,
          globalIndex: obs.globalIndex,
          blockHeight: obs.blockHeight || 0,
        });
        if (matured) {
          outputs.push({
            type: 'xmr_change_matured',
            txid: String(obs.txid).toLowerCase(),
            vout: Number(obs.vout),
            globalIndex: String(obs.globalIndex),
          });
        }
      }
    } else if (obs.type === 'lease_status') {
      state.nodeLeases[obs.nodeId] = {
        nodeId: obs.nodeId,
        hostAccount: obs.hostAccount,
        leaseTokenId: obs.leaseTokenId,
        remainingLedgers: Number(obs.remainingLedgers),
      };
    } else if (obs.type === 'paychannel_state') {
      const existing = state.payChannels[obs.channelIdHex] || {};
      const obsAlreadyClaimed = obs.alreadyClaimedAtomic !== undefined && obs.alreadyClaimedAtomic !== null
        ? toBigInt(obs.alreadyClaimedAtomic, 'alreadyClaimedAtomic')
        : null;
      const nextCredited = obsAlreadyClaimed !== null && obsAlreadyClaimed > BigInt(existing.creditedAtomic || '0')
        ? obsAlreadyClaimed.toString()
        : (existing.creditedAtomic || '0');
      state.payChannels[obs.channelIdHex] = {
        channelIdHex: obs.channelIdHex,
        chain: obs.chain || 'XAH',
        asset: obs.asset || (obs.chain === 'XRP' ? 'XRP' : 'XAH'),
        trader: obs.trader,
        account: obs.account,
        publicKeyHex: obs.publicKeyHex,
        capacityAtomic: toBigInt(obs.capacityAtomic, 'capacityAtomic').toString(),
        creditedAtomic: nextCredited,
        sweptOnLedgerAtomic: existing.sweptOnLedgerAtomic || '0',
        boundPeerKey: existing.boundPeerKey || null,
        lastSignatureHex: existing.lastSignatureHex || null,
        expirationMs: obs.expirationMs || existing.expirationMs || null,
        closed: Boolean(existing.closed || obs.closed),
      };
    } else if (obs.type === 'paychannel_closed') {
      const ch = state.payChannels[obs.channelIdHex];
      if (ch) {
        ch.closed = true;
        outputs.push({
          type: 'paychannel_closed',
          channelIdHex: obs.channelIdHex,
          chain: obs.chain || ch.chain,
        });
      }
    } else if (obs.type === 'rfq_delivery_seen') {
      const intentId = String(obs.intentId || '').trim();
      const intent = state.rfqIntents?.[intentId];
      if (!intent || intent.status !== 'delivery_submitted' || !intent.deliveryClaim?.txid) continue;
      if (obs.destChain && obs.destChain !== intent.destChain) continue;
      const normTxid = normalizeChainTxid(intent.destChain, obs.txid);
      if (!normTxid || normTxid !== normalizeChainTxid(intent.destChain, intent.deliveryClaim.txid)) continue;
      const maxHoldRounds = Number(config?.rfqMaxPendingDeliveryHoldRounds ?? 21600);
      const extendStep = MIN_RFQ_SLOW_CHAIN_ROUNDS[intent.destChain] || 600;
      const ceilingRound = Number(intent.createdRound || state.lastRound) + maxHoldRounds;
      const nextExpiry = Math.min(ceilingRound, Math.max(Number(intent.expiresAtRound || 0), state.lastRound + extendStep));
      intent.expiresAtRound = nextExpiry;
      intent.deliveryClaim.seenConfirmations = Number(obs.confirmations ?? 0);
      outputs.push({
        type: 'rfq_delivery_pending_confirmations',
        intentId: intent.id,
        destChain: intent.destChain,
        txid: normTxid,
        confirmations: Number(obs.confirmations ?? 0),
        expiresAtRound: nextExpiry,
      });
    } else if (obs.type === 'rfq_inbound_verified') {
      const intentId = String(obs.intentId || '').trim();
      const intent = state.rfqIntents?.[intentId];
      if (!intent || intent.status !== 'awaiting_inbound' || !intent.fundedFromSolverInbound) continue;
      if (obs.inputChain && obs.inputChain !== intent.inputChain) continue;
      if (obs.asset && obs.asset !== intent.inputAsset) continue;
      const normTxid = normalizeChainTxid(intent.inputChain, obs.txid);
      if (!normTxid) continue;
      if (intent.inboundClaim?.txid && normTxid !== intent.inboundClaim.txid) continue;
      const receivedIn = toBigInt(obs.amountAtomic, 'rfqInboundAmount');
      if (receivedIn < BigInt(intent.amountIn)) continue;

      const inKey = `IN:${intent.inputChain}:${normTxid}:${Number(obs.vout ?? 0)}`;
      if (!recordBoundedReplay(state.processedDirectFills, inKey, maxProcessedTxs).added) continue;

      intent.inboundVerifiedTxid = normTxid;
      intent.inboundVerifiedVout = Number(obs.vout ?? 0);
      intent.inboundVerifiedRound = state.lastRound;

      const minSlowClaim = MIN_RFQ_CLAIM_WINDOW_ROUNDS[intent.destChain] || 60;
      const claimWindow = Math.max(
        2,
        Number(config.rfqClaimWindowRoundsByChain?.[intent.destChain] ?? config.rfqClaimWindowRounds ?? minSlowClaim)
      );
      const minSlowTtl = MIN_RFQ_SLOW_CHAIN_ROUNDS[intent.destChain] || 250;
      intent.expiresAtRound = Math.max(Number(intent.expiresAtRound || 0), state.lastRound + minSlowTtl);

      if (intent.reservedSolver && (BigInt(intent.solverBondAmount || '0') > 0n || BigInt(config.rfqSolverBondAtomic ?? '0') === 0n)) {
        intent.status = 'locked';
        intent.winningSolver = intent.reservedSolver;
        intent.promisedAmountOut = intent.quotedAmountOut || intent.minAmountOut;
        intent.lockedRound = state.lastRound;
        intent.lockedTimestampMs = state.lastTimestampMs;
        intent.claimExpiresAtRound = Math.min(Number(intent.expiresAtRound), state.lastRound + claimWindow);
      } else {
        intent.status = 'open';
      }

      outputs.push({
        type: 'rfq_inbound_verified',
        intentId: intent.id,
        trader: intent.trader,
        solver: intent.winningSolver || intent.reservedSolver,
        inputChain: intent.inputChain,
        inputAsset: intent.inputAsset,
        amountIn: receivedIn.toString(),
        inboundTxid: normTxid,
        status: intent.status,
        fillMemo: buildRfqFillMemo(intent.id),
      });
    } else if (obs.type === 'rfq_delivery_verified') {
      const intentId = String(obs.intentId || '').trim();
      const intent = state.rfqIntents?.[intentId];
      if (!intent || (intent.status !== 'delivery_submitted' && intent.status !== 'locked')) continue;
      if (obs.destChain !== intent.destChain) continue;
      if (obs.asset !== intent.outputAsset) continue;
      if (obs.destAddr !== intent.destAddr) continue;

      const normTxid = normalizeChainTxid(obs.destChain, obs.txid);
      if (!normTxid) continue;
      if (intent.deliveryClaim?.txid && normTxid !== intent.deliveryClaim.txid) continue;

      const deliveredOut = toBigInt(obs.amountAtomic, 'rfqDeliveredAmount');
      const requiredOut = BigInt(intent.promisedAmountOut || intent.minAmountOut);
      if (deliveredOut < requiredOut) continue;

      const fillKey = `${obs.destChain}:${normTxid}:${Number(obs.vout ?? 0)}`;
      if (!recordBoundedReplay(state.processedDirectFills, fillKey, maxProcessedTxs).added) continue;

      // Refund solver bond
      const bondAmt = BigInt(intent.solverBondAmount || '0');
      if (bondAmt > 0n && intent.winningSolver && intent.solverBondAsset) {
        creditBalance(state, intent.winningSolver, intent.solverBondAsset, bondAmt);
        intent.solverBondAmount = '0';
        intent.solverBondAsset = null;
      }

      // Deduct protocol fee into treasury (feeding EVR self-funding) & pay net inputAsset to solver
      // (Skipped for `fundedFromSolverInbound` intents where solver already received inputAsset directly on L1.)
      const totalIn = BigInt(intent.amountIn);
      const isEvrXahZeroFee = config.zeroFeeEvrXahAcquisition === true
        && (intent.outputAsset === 'EVR' || intent.outputAsset === 'XAH');
      const feeBps = isEvrXahZeroFee ? 0n : BigInt(config.rfqProtocolFeeBps ?? config.ammBaseFeeBps ?? 20);
      const feeIn = intent.fundedFromSolverInbound ? 0n : (totalIn * feeBps) / 10000n;
      const solverNetIn = intent.fundedFromSolverInbound ? 0n : (totalIn - feeIn);
      if (feeIn > 0n) {
        state.treasuryBalances[intent.inputAsset] = (
          BigInt(state.treasuryBalances[intent.inputAsset] || '0') + feeIn
        ).toString();
      }
      recordEvrFlywheelOutput(state, config, {
        outputAsset: intent.outputAsset,
        amountOutAtomic: deliveredOut,
        activateXahAccount: Boolean(intent.activateXahAccount),
        zeroFeeApplied: isEvrXahZeroFee,
      });
      if (solverNetIn > 0n) {
        if (intent.solverPayoutMode === 'l1' && intent.solverPayoutAddr) {
          emitOutboundPayoutOrDelay(state, config, intents, outputs, {
            asset: intent.inputAsset,
            destChain: intent.inputChain,
            destAddr: intent.solverPayoutAddr,
            amount: solverNetIn,
            timestampMs: round.timestampMs,
            reason: `rfq_solver_settlement:${intent.id}`,
            trader: intent.winningSolver,
            alreadyAccountedInVault: true,
          });
        } else {
          creditBalance(state, intent.winningSolver, intent.inputAsset, solverNetIn);
        }
      }

      intent.status = 'settled';
      intent.settledRound = state.lastRound;
      intent.settledTxid = normTxid;
      intent.settledVout = Number(obs.vout ?? 0);
      intent.deliveredAmountOut = deliveredOut.toString();
      if (intent.winningSolver) {
        const reg = touchSolverRegistry(state, intent.winningSolver);
        if (reg) reg.fillsSettled = Number(reg.fillsSettled || 0) + 1;
      }
      if (intent.deliveryClaim) {
        delete intent.deliveryClaim.txKeyPrivHex;
        delete intent.deliveryClaim.txKeyNonceHex;
      }

      outputs.push({
        type: 'rfq_intent_settled',
        mode: 'direct_l1_delivery',
        intentId: intent.id,
        trader: intent.trader,
        solver: intent.winningSolver,
        inputAsset: intent.inputAsset,
        amountIn: intent.amountIn,
        protocolFeeIn: feeIn.toString(),
        solverPayoutIn: solverNetIn.toString(),
        outputAsset: intent.outputAsset,
        deliveredAmountOut: deliveredOut.toString(),
        destChain: intent.destChain,
        destAddr: intent.destAddr,
        deliveryTxid: normTxid,
        deliveryVout: Number(obs.vout ?? 0),
      });
    } else if (obs.type === 'propose_heir') {
      // Quorum-voted successor cluster handover ONLY — zero code hot-swap!
      if (!state.heir || state.heir.status === 'cancelled') {
        const rawVaults = obs.vaultAddresses && typeof obs.vaultAddresses === 'object' ? obs.vaultAddresses : {};
        const hasBtcTaprootUtxos = Object.values(state.btcUtxos || {}).some((u) => u && u.status === 'available');
        const hasLtcTaprootUtxos = Object.values(state.ltcUtxos || {}).some((u) => u && u.status === 'available');
        let validVaults = true;
        for (const [chainKey, addr] of Object.entries(rawVaults)) {
          const ch = String(chainKey || '').trim().toUpperCase();
          if (!addr || !isValidChainAddress(ch, String(addr))) {
            validVaults = false;
            break;
          }
          if (ch === 'BTC' && hasBtcTaprootUtxos && !/^(bc1p|tb1p|bcrt1p)/i.test(String(addr))) {
            validVaults = false;
            break;
          }
          if (ch === 'LTC' && hasLtcTaprootUtxos && !/^(ltc1p|tltc1p|rltc1p)/i.test(String(addr))) {
            validVaults = false;
            break;
          }
        }
        if (!validVaults) {
          outputs.push({ type: 'heir_proposal_rejected', reason: 'invalid_heir_vault_addresses' });
          continue;
        }
        const noticeMs = Number(config.heirNoticeWindowMs ?? 604800000); // 7 days
        state.heir = {
          heirClusterId: obs.heirClusterId,
          heirPubKeyHex: obs.heirPubKeyHex,
          vaultAddresses: { ...rawVaults },
          proposedAtMs: round.timestampMs,
          effectiveAtMs: round.timestampMs + noticeMs,
          status: 'notice_period',
        };
        outputs.push({
          type: 'heir_proposed',
          heirClusterId: state.heir.heirClusterId,
          effectiveAtMs: state.heir.effectiveAtMs,
        });
      }
    }
  }

  // 3. Process hpws user commands (zero L1 gas CLOB/AMM/PayChannel/LP/Withdraw)
  for (const input of round.userInputs || []) {
    const auth = verifySignedUserAction(state, config, input);
    if (!auth.ok) {
      outputs.push({ type: 'action_rejected', action: input.action, trader: input.trader, error: auth.error });
      continue;
    }

    // Atomic per-action rollback guard: a thrown action can NEVER leave partial pool/balance/intent mutations
    const preActionState = cloneState(state);
    const preIntentsLen = intents.length;
    const preOutputsLen = outputs.length;

    try {
      if (input.action === 'fund_via_paychannel' || input.action === 'everlink_claim') {
        const isEverlink = input.action === 'everlink_claim';
        const rawChId = String(input.channelIdHex || input.ch || '').trim();
        const chKey = state.payChannels[rawChId]
          ? rawChId
          : Object.keys(state.payChannels).find((k) => k.toLowerCase() === rawChId.toLowerCase());
        const ch = chKey ? state.payChannels[chKey] : null;
        if (!ch) throw new Error('unknown_paychannel');
        if (ch.closed) throw new Error('paychannel_closed');
        const safetyMarginMs = Number(config.payChannelSafetyMarginMs ?? 600000);
        if (ch.expirationMs && Number(round.timestampMs || 0) >= Number(ch.expirationMs) - safetyMarginMs) {
          throw new Error('paychannel_expiring_or_expired');
        }
        const claimAmt = toBigInt(input.amountDrops ?? input.amt, 'amountDrops');
        const capacity = BigInt(ch.capacityAtomic);
        const prevCredited = BigInt(ch.creditedAtomic || '0');
        if (claimAmt <= prevCredited) throw new Error('claim_not_monotonic');
        if (claimAmt > capacity) throw new Error('claim_exceeds_channel_capacity');

        const peerKeyRaw = String(input._hpUserPubKey || input.peerKeyHex || input.trader || '').trim().toLowerCase();
        const bindSigHex = input.bind || input.bindSignatureHex || null;

        // Everlink EVLB channel binding prevents front-running / channel hijacking across HotPocket peers
        if (isEverlink || bindSigHex) {
          if (!peerKeyRaw) throw new Error('missing_peer_key_for_channel_bind');
          if (!ch.boundPeerKey) {
            if (!bindSigHex) throw new Error('missing_channel_bind_signature');
            const bindOk = verifyEverlinkChannelBind({
              channelIdHex: ch.channelIdHex,
              peerHotPocketPubKey: peerKeyRaw,
              signatureHex: bindSigHex,
              publicKeyHex: ch.publicKeyHex,
            });
            if (!bindOk) throw new Error('invalid_channel_bind_signature');
            ch.boundPeerKey = peerKeyRaw;
          } else if (ch.boundPeerKey !== peerKeyRaw) {
            throw new Error('channel_bound_to_other_peer');
          }
        }

        const claimSigHex = input.signatureHexClaim || input.claimSignatureHex || input.sig;
        const sigOk = verifyPayChannelClaim({
          channelIdHex: ch.channelIdHex,
          amountDrops: claimAmt,
          signatureHex: claimSigHex,
          publicKeyHex: ch.publicKeyHex,
        });
        if (!sigOk) throw new Error('invalid_paychannel_claim_signature');

        const delta = claimAmt - prevCredited;
        ch.creditedAtomic = claimAmt.toString();
        ch.lastSignatureHex = claimSigHex;

        const creditTarget = isEverlink ? (input.trader || peerKeyRaw || ch.trader) : ch.trader;
        adjustVaultTotal(state, ch.asset, delta);
        creditBalance(state, creditTarget, ch.asset, delta);

        if (isEverlink) {
          state.everlinkPeers[creditTarget] = {
            peerKey: peerKeyRaw || creditTarget,
            defaultAsset: ch.asset,
            defaultChain: ch.chain,
            channelIdHex: ch.channelIdHex,
            lastClaimRound: state.lastRound,
          };
        }

        // Coalesce on-ledger PayChannelClaim sweeps on Everlink micro-claims when threshold configured
        const prevSwept = BigInt(ch.sweptOnLedgerAtomic || '0');
        const sweepThreshold = isEverlink
          ? toBigInt(config.payChannelSweepThresholdAtomic ?? '0', 'payChannelSweepThresholdAtomic')
          : 0n;
        const shouldSweepOnLedger = !isEverlink || (claimAmt - prevSwept >= sweepThreshold);
        if (shouldSweepOnLedger) {
          ch.sweptOnLedgerAtomic = claimAmt.toString();
          intents.push({
            id: makeIntentId(state, 'paychan-claim'),
            type: ch.chain === 'XRP' ? 'xrpl_paychannel_claim' : 'xahau_paychannel_claim',
            chain: ch.chain,
            asset: ch.asset,
            channelIdHex: ch.channelIdHex,
            balanceDrops: claimAmt.toString(),
            amountDrops: claimAmt.toString(),
            signatureHex: ch.lastSignatureHex,
            publicKeyHex: ch.publicKeyHex,
          });
        }

        const newBalance = getBalance(state, creditTarget, ch.asset).toString();
        const ev = {
          type: 'paychannel_funded',
          trader: creditTarget,
          channelIdHex: ch.channelIdHex,
          asset: ch.asset,
          delta: delta.toString(),
          totalClaimed: claimAmt.toString(),
          sweptOnLedger: shouldSweepOnLedger,
        };
        if (isEverlink) {
          ev.everlinkReply = {
            t: 'claim_ack',
            ch: ch.channelIdHex.toUpperCase(),
            amt: claimAmt.toString(),
            ok: true,
            credited: delta.toString(),
            balance: newBalance,
          };
        }
        outputs.push(ev);
      } else if (input.action === 'open_ilp_stream') {
        const sessionId = String(input.sessionId || '').trim();
        if (!/^[A-Za-z0-9_-]{3,64}$/.test(sessionId)) throw new Error('invalid_ilp_session_id');
        const inputAsset = String(input.inputAsset || '').trim().toUpperCase();
        const outputAsset = String(input.outputAsset || '').trim().toUpperCase();
        if (!inputAsset || !outputAsset || inputAsset === outputAsset) {
          throw new Error('invalid_ilp_stream_assets');
        }
        if (!config?.assets?.[inputAsset] || !config?.assets?.[outputAsset]) {
          throw new Error(`unsupported_ilp_stream_asset:${inputAsset}:${outputAsset}`);
        }
        const expectedChain = chainForAsset(config, outputAsset);
        const destChain = String(input.destChain || expectedChain).trim().toUpperCase();
        if (!SUPPORTED_CHAINS.includes(destChain)) throw new Error(`unsupported_chain:${destChain}`);
        if (destChain !== expectedChain) throw new Error(`dest_chain_mismatch:${destChain}:${expectedChain}`);
        const creditInternal = Boolean(input.creditInternal);
        const destAddr = String(input.destAddr || '').trim();
        if (!creditInternal && !isValidChainAddress(expectedChain, destAddr)) {
          throw new Error(`invalid_ilp_dest_addr:${expectedChain}`);
        }
        const sharedSecretHex = String(input.sharedSecretHex || '').trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(sharedSecretHex)) throw new Error('invalid_ilp_shared_secret');
        const receiptSeedHex = input.receiptSeedHex
          ? String(input.receiptSeedHex).trim().toLowerCase()
          : crypto.createHash('sha256').update(`receipt:${sharedSecretHex}`, 'utf8').digest('hex');
        if (!/^[0-9a-f]{64}$/.test(receiptSeedHex)) throw new Error('invalid_ilp_receipt_seed');
        const receiptNonceHex = input.receiptNonceHex
          ? String(input.receiptNonceHex).trim().toLowerCase()
          : crypto.createHash('sha256').update(`nonce:${sessionId}`, 'utf8').digest().subarray(0, 16).toString('hex');
        if (!/^[0-9a-f]{32}$/.test(receiptNonceHex)) throw new Error('invalid_ilp_receipt_nonce');
        const streamId = Number(input.streamId ?? 1);
        if (!Number.isInteger(streamId) || streamId < 1 || streamId > 255) throw new Error('invalid_ilp_stream_id');
        const minRateScaled = toBigInt(input.minRateScaled ?? '0', 'minRateScaled');
        if (minRateScaled < 0n) throw new Error('invalid_min_rate');
        const maxPacketAtomic = toBigInt(
          input.maxPacketAtomic ?? config.defaultMaxIlpPacketAtomic ?? '1000000000000',
          'maxPacketAtomic'
        );
        if (maxPacketAtomic <= 0n) throw new Error('invalid_max_packet_atomic');
        const settleThresholdAtomic = toBigInt(input.settleThresholdAtomic ?? '0', 'settleThresholdAtomic');
        if (settleThresholdAtomic < 0n) throw new Error('invalid_settle_threshold');
        const ttlRounds = Math.min(50000, Math.max(10, Number(input.ttlRounds ?? 5000)));

        const existing = state.ilpStreams[sessionId];
        if (existing && existing.status === 'open' && existing.owner !== input.trader) {
          throw new Error('ilp_stream_already_exists');
        }
        if (existing && existing.owner === input.trader) {
          const prevAccrued = BigInt(existing.accruedOutAtomic || '0');
          if (prevAccrued > 0n && !existing.creditInternal) {
            creditBalance(state, existing.owner, existing.outputAsset, prevAccrued);
            existing.accruedOutAtomic = '0';
          }
        }

        // Flush accrued balances on expired/closed streams before pruning so state stays bounded without losing funds
        for (const [sid, s] of Object.entries(state.ilpStreams)) {
          const isStale = s.status === 'closed' || Number(s.expiresAtRound || 0) < state.lastRound;
          if (isStale && sid !== sessionId) {
            const staleAccrued = BigInt(s.accruedOutAtomic || '0');
            if (staleAccrued > 0n && !s.creditInternal) {
              creditBalance(state, s.owner, s.outputAsset, staleAccrued);
              s.accruedOutAtomic = '0';
            }
            delete state.ilpStreams[sid];
          }
        }
        const maxStreams = Number(config.maxIlpStreams ?? 2000);
        if (!state.ilpStreams[sessionId] && Object.keys(state.ilpStreams).length >= maxStreams) {
          throw new Error('max_ilp_streams_reached');
        }

        const ilpPrefix = config.ilpAddressPrefix || 'g.superdex';
        const destination = `${ilpPrefix}.stream.${sessionId}`;
        state.ilpStreams[sessionId] = {
          sessionId,
          owner: input.trader,
          inputAsset,
          outputAsset,
          destChain,
          destAddr: creditInternal ? null : destAddr,
          creditInternal,
          route: Array.isArray(input.route) ? input.route : null,
          sharedSecretHex,
          receiptSeedHex,
          receiptNonceHex,
          streamId,
          minRateScaled: minRateScaled.toString(),
          maxPacketAtomic: maxPacketAtomic.toString(),
          settleThresholdAtomic: settleThresholdAtomic.toString(),
          totalInAtomic: '0',
          totalOutAtomic: '0',
          accruedOutAtomic: '0',
          packetsFulfilled: 0,
          createdRound: state.lastRound,
          expiresAtRound: state.lastRound + ttlRounds,
          status: 'open',
        };
        outputs.push({
          type: 'ilp_stream_opened',
          trader: input.trader,
          sessionId,
          destination,
          inputAsset,
          outputAsset,
          destChain,
          destAddr: creditInternal ? null : destAddr,
          receiptNonceHex,
          streamId,
          maxPacketAtomic: maxPacketAtomic.toString(),
          settleThresholdAtomic: settleThresholdAtomic.toString(),
          expiresAtRound: state.lastRound + ttlRounds,
        });
      } else if (input.action === 'ilp_prepare') {
        const reqId = String(input.id ?? '0');
        const ilpPrefix = config.ilpAddressPrefix || 'g.superdex';
        const emitIlpResult = (outcome, pktBuf, extra = {}) => {
          const b64 = pktBuf.toString('base64');
          outputs.push({
            type: 'ilp_packet_result',
            trader: input.trader,
            id: reqId,
            outcome,
            packetBase64: b64,
            ...extra,
            everlinkReply: { t: 'ilp', id: reqId, p: b64 },
          });
        };
        const emitIlpReject = (code, message, data = Buffer.alloc(0), extra = {}) => {
          const rejBuf = serializeIlpReject({ code, triggeredBy: ilpPrefix, message, data });
          emitIlpResult('reject', rejBuf, { code, message, ...extra });
        };

        let pkt;
        try {
          pkt = deserializeIlpPacket(input.packetBase64 || input.p);
        } catch (err) {
          emitIlpReject('F00', `malformed ilp prepare: ${err.message}`);
          continue;
        }
        if (pkt.type !== 'prepare') {
          emitIlpReject('F00', `expected IlpPrepare (got ${pkt.type})`);
          continue;
        }

        const prep = pkt.data;
        // 1. RFC-31 ILDCP (`peer.config`)
        if (isIldcpRequest(prep)) {
          const peerInfo = state.everlinkPeers[input.trader] || null;
          const assetCode = peerInfo?.defaultAsset || config.ilpDefaultAsset || 'XAH';
          const assetScale = Number(config?.assets?.[assetCode]?.decimals ?? 6);
          const safePeer = String(input.trader || 'peer').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) || 'peer';
          const clientAddress = `${ilpPrefix}.peer.${safePeer}`;
          const respBuf = serializeIldcpResponse({ clientAddress, assetScale, assetCode });
          emitIlpResult('fulfill', respBuf, { protocol: 'ildcp', clientAddress, assetScale, assetCode });
          continue;
        }

        // 2. Consensus-time expiry guard (R00) — never wall-clock Date.now()
        if (round.timestampMs > prep.expiresAtMs) {
          emitIlpReject('R00', 'transfer timed out');
          continue;
        }

        // 3. Parse SuperDex destination route (`*.superdex.stream.<id>` or `*.superdex.swap.<IN>.<OUT>.<CHAIN>.<ADDR>`)
        const parsedDest = parseSuperDexIlpDestination(prep.destination);
        if (!parsedDest) {
          emitIlpReject('F02', `unreachable superdex destination: ${prep.destination}`);
          continue;
        }

        const amtIn = BigInt(prep.amount);

        if (parsedDest.kind === 'stream') {
          const session = state.ilpStreams[parsedDest.sessionId];
          if (!session) {
            emitIlpReject('F02', `unknown ilp stream: ${parsedDest.sessionId}`);
            continue;
          }
          if (session.status !== 'open' || state.lastRound > Number(session.expiresAtRound || 0)) {
            emitIlpReject('F02', `ilp stream closed or expired: ${parsedDest.sessionId}`);
            continue;
          }
          const maxPkt = BigInt(session.maxPacketAtomic);
          if (amtIn > maxPkt) {
            emitIlpReject('F08', 'amount too large', encodeF08AmountTooLargeData(amtIn, maxPkt), {
              sessionId: session.sessionId,
              maxPacketAtomic: maxPkt.toString(),
            });
            continue;
          }

          const { fulfillment } = deriveStreamFulfillment(session.sharedSecretHex, prep.data);
          if (!verifyIlpCondition(fulfillment, prep.executionCondition)) {
            emitIlpReject('F05', 'wrong condition', Buffer.alloc(0), { sessionId: session.sessionId });
            continue;
          }

          // Zero-amount STREAM probe fulfills with current cumulative RFC-39 receipt
          if (amtIn === 0n) {
            const receiptBuf = encodeStreamReceipt({
              nonce: session.receiptNonceHex,
              streamId: session.streamId,
              totalReceived: session.totalOutAtomic,
              seed: session.receiptSeedHex,
            });
            emitIlpResult('fulfill', serializeIlpFulfill({ fulfillment, data: receiptBuf }), {
              sessionId: session.sessionId,
              probe: true,
              amountInUsed: '0',
              amountOut: '0',
              totalOutAtomic: session.totalOutAtomic,
              receiptBase64: receiptBuf.toString('base64'),
            });
            continue;
          }

          if (getBalance(state, input.trader, session.inputAsset) < amtIn) {
            emitIlpReject('T04', 'insufficient peer balance', Buffer.alloc(0), { sessionId: session.sessionId });
            continue;
          }

          const minRate = BigInt(session.minRateScaled || '0');
          const minOut = minRate > 0n ? (amtIn * minRate) / PRICE_SCALE : 1n;
          const preSwapSnapshot = cloneState(state);
          const swapRes = executeMultiHopSwap(state, config, {
            trader: input.trader,
            inputAsset: session.inputAsset,
            outputAsset: session.outputAsset,
            route: session.route || null,
            amountIn: amtIn,
            minOut: minOut > 0n ? minOut : 1n,
            useBalance: true,
            maxHops: Number(config?.maxSwapHops ?? 4),
          });

          if (!swapRes.ok || swapRes.amountOut <= 0n || swapRes.amountInRemaining > 0n) {
            // Roll back partial fill if any so ILP packet remains strictly atomic
            if (swapRes.ok && swapRes.amountInRemaining > 0n) {
              for (const k of Object.keys(state)) delete state[k];
              Object.assign(state, preSwapSnapshot);
            }
            emitIlpReject(
              'T04',
              `swap rejected: ${swapRes.amountInRemaining > 0n ? 'partial_fill_not_allowed' : (swapRes.error || 'no_liquidity')}`,
              Buffer.alloc(0),
              { sessionId: session.sessionId }
            );
            continue;
          }

          // Re-fetch live session after executeMultiHopSwap replaced state in place
          const liveSession = state.ilpStreams[parsedDest.sessionId];
          if (!liveSession.creditInternal) {
            debitBalance(state, input.trader, liveSession.outputAsset, swapRes.amountOut);
            liveSession.accruedOutAtomic = (BigInt(liveSession.accruedOutAtomic) + swapRes.amountOut).toString();
          } else if (input.trader !== liveSession.owner) {
            debitBalance(state, input.trader, liveSession.outputAsset, swapRes.amountOut);
            creditBalance(state, liveSession.owner, liveSession.outputAsset, swapRes.amountOut);
          }
          liveSession.totalInAtomic = (BigInt(liveSession.totalInAtomic) + swapRes.amountInUsed).toString();
          liveSession.totalOutAtomic = (BigInt(liveSession.totalOutAtomic) + swapRes.amountOut).toString();
          liveSession.packetsFulfilled = Number(liveSession.packetsFulfilled || 0) + 1;

          const receiptBuf = encodeStreamReceipt({
            nonce: liveSession.receiptNonceHex,
            streamId: liveSession.streamId,
            totalReceived: liveSession.totalOutAtomic,
            seed: liveSession.receiptSeedHex,
          });

          let settledAmount = '0';
          const threshold = BigInt(liveSession.settleThresholdAtomic || '0');
          const accrued = BigInt(liveSession.accruedOutAtomic || '0');
          if (!liveSession.creditInternal && threshold > 0n && accrued >= threshold && liveSession.destAddr) {
            liveSession.accruedOutAtomic = '0';
            settledAmount = accrued.toString();
            emitOutboundPayoutOrDelay(state, config, intents, outputs, {
              asset: liveSession.outputAsset,
              destChain: liveSession.destChain,
              destAddr: liveSession.destAddr,
              amount: accrued,
              timestampMs: round.timestampMs,
              reason: `ilp_stream_settlement:${liveSession.sessionId}`,
              trader: liveSession.owner,
              alreadyAccountedInVault: true,
            });
          }

          emitIlpResult('fulfill', serializeIlpFulfill({ fulfillment, data: receiptBuf }), {
            sessionId: liveSession.sessionId,
            inputAsset: liveSession.inputAsset,
            outputAsset: liveSession.outputAsset,
            route: swapRes.route,
            amountInUsed: swapRes.amountInUsed.toString(),
            amountOut: swapRes.amountOut.toString(),
            totalOutAtomic: liveSession.totalOutAtomic,
            accruedOutAtomic: liveSession.accruedOutAtomic,
            settledAmount,
            receiptBase64: receiptBuf.toString('base64'),
          });
          continue;
        }

        // Stateless cross-chain ILP swap: `g.superdex.swap.<IN>.<OUT>.<CHAIN>.<ADDR>`
        if (amtIn <= 0n) {
          emitIlpReject('F03', 'invalid zero swap amount');
          continue;
        }
        const defaultMax = toBigInt(config.defaultMaxIlpPacketAtomic ?? '1000000000000', 'defaultMaxIlpPacketAtomic');
        if (amtIn > defaultMax) {
          emitIlpReject('F08', 'amount too large', encodeF08AmountTooLargeData(amtIn, defaultMax));
          continue;
        }
        if (!SUPPORTED_CHAINS.includes(parsedDest.destChain)) {
          emitIlpReject('F02', `unsupported destination chain: ${parsedDest.destChain}`);
          continue;
        }
        if (!config?.assets?.[parsedDest.inputAsset] || !config?.assets?.[parsedDest.outputAsset]) {
          emitIlpReject('F02', `unsupported ilp swap asset: ${parsedDest.inputAsset}->${parsedDest.outputAsset}`);
          continue;
        }
        const expectedIlpOutChain = chainForAsset(config, parsedDest.outputAsset);
        if (parsedDest.destChain !== expectedIlpOutChain) {
          emitIlpReject('F02', `dest_chain_mismatch:${parsedDest.destChain}:${expectedIlpOutChain}`);
          continue;
        }
        if (!isValidChainAddress(expectedIlpOutChain, parsedDest.destAddr)) {
          emitIlpReject('F02', `invalid_dest_address:${expectedIlpOutChain}`);
          continue;
        }
        if (!Buffer.isBuffer(prep.data) || prep.data.length < 32) {
          emitIlpReject('F05', 'missing 32-byte fulfillment preimage in packet data');
          continue;
        }
        const preimage = prep.data.subarray(0, 32);
        if (!verifyIlpCondition(preimage, prep.executionCondition)) {
          emitIlpReject('F05', 'wrong condition');
          continue;
        }
        const minOut = prep.data.length >= 40 ? prep.data.readBigUInt64BE(32) : 1n;
        if (getBalance(state, input.trader, parsedDest.inputAsset) < amtIn) {
          emitIlpReject('T04', 'insufficient peer balance');
          continue;
        }
        const preSwapSnapshot = cloneState(state);
        const swapRes = executeMultiHopSwap(state, config, {
          trader: input.trader,
          inputAsset: parsedDest.inputAsset,
          outputAsset: parsedDest.outputAsset,
          route: null,
          amountIn: amtIn,
          minOut: minOut > 0n ? minOut : 1n,
          useBalance: true,
          maxHops: Number(config?.maxSwapHops ?? 4),
        });
        if (!swapRes.ok || swapRes.amountOut <= 0n || swapRes.amountInRemaining > 0n) {
          if (swapRes.ok && swapRes.amountInRemaining > 0n) {
            for (const k of Object.keys(state)) delete state[k];
            Object.assign(state, preSwapSnapshot);
          }
          emitIlpReject('T04', `swap rejected: ${swapRes.error || 'no_liquidity'}`);
          continue;
        }
        debitBalance(state, input.trader, parsedDest.outputAsset, swapRes.amountOut);
        emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset: parsedDest.outputAsset,
          destChain: parsedDest.destChain,
          destAddr: parsedDest.destAddr,
          amount: swapRes.amountOut,
          timestampMs: round.timestampMs,
          reason: `ilp_stateless_swap:${reqId}`,
          trader: input.trader,
          alreadyAccountedInVault: true,
        });
        const fulfillData = Buffer.from(
          JSON.stringify({
            asset: parsedDest.outputAsset,
            chain: parsedDest.destChain,
            out: swapRes.amountOut.toString(),
          }),
          'utf8'
        );
        emitIlpResult('fulfill', serializeIlpFulfill({ fulfillment: preimage, data: fulfillData }), {
          inputAsset: parsedDest.inputAsset,
          outputAsset: parsedDest.outputAsset,
          destChain: parsedDest.destChain,
          destAddr: parsedDest.destAddr,
          route: swapRes.route,
          amountInUsed: swapRes.amountInUsed.toString(),
          amountOut: swapRes.amountOut.toString(),
        });
      } else if (input.action === 'flush_ilp_stream' || input.action === 'close_ilp_stream') {
        const sessionId = String(input.sessionId || '').trim();
        const session = state.ilpStreams[sessionId];
        if (!session) throw new Error('unknown_ilp_stream');
        if (session.owner !== input.trader) throw new Error('unauthorized_ilp_stream_owner');
        const accrued = BigInt(session.accruedOutAtomic || '0');
        let settledAmount = '0';
        if (!session.creditInternal && accrued > 0n) {
          session.accruedOutAtomic = '0';
          settledAmount = accrued.toString();
          emitOutboundPayoutOrDelay(state, config, intents, outputs, {
            asset: session.outputAsset,
            destChain: session.destChain,
            destAddr: session.destAddr,
            amount: accrued,
            timestampMs: round.timestampMs,
            reason: input.action === 'close_ilp_stream'
              ? `ilp_stream_close:${session.sessionId}`
              : `ilp_stream_flush:${session.sessionId}`,
            trader: session.owner,
            alreadyAccountedInVault: true,
          });
        }
        if (input.action === 'close_ilp_stream') {
          session.status = 'closed';
          session.closedRound = state.lastRound;
        }
        outputs.push({
          type: input.action === 'close_ilp_stream' ? 'ilp_stream_closed' : 'ilp_stream_flushed',
          trader: session.owner,
          sessionId: session.sessionId,
          outputAsset: session.outputAsset,
          destChain: session.destChain,
          destAddr: session.destAddr,
          settledAmount,
          totalInAtomic: session.totalInAtomic,
          totalOutAtomic: session.totalOutAtomic,
          status: session.status,
        });
      } else if (input.action === 'place_order') {
        const res = executeHybridOrder(state, config, {
          owner: input.trader,
          pair: input.pair,
          side: input.side,
          priceScaled: input.priceScaled,
          baseAmount: input.baseAmount,
          timeInForce: input.timeInForce || 'GTC',
          createdRound: state.lastRound,
        });
        outputs.push({
          type: res.ok ? 'order_processed' : 'action_rejected',
          action: 'place_order',
          trader: input.trader,
          ...res,
          filledBase: res.filledBase?.toString(),
          filledQuote: res.filledQuote?.toString(),
        });
      } else if (input.action === 'cancel_order') {
        const res = cancelOrder(state, {
          owner: input.trader,
          pair: input.pair,
          orderId: input.orderId,
        });
        outputs.push({ type: res.ok ? 'order_cancelled' : 'action_rejected', trader: input.trader, ...res });
      } else if (input.action === 'swap') {
        const maxHops = Number(config?.maxSwapHops ?? 4);
        const inputRoute = Array.isArray(input.route) ? input.route : null;
        const slices = Number(input.slices || 1);
        if (slices > 1) {
          state.nextStreamSeq = (state.nextStreamSeq || 0) + 1;
          const stream = enqueueStreamingSwap(state, config, {
            id: `stream-${state.nextStreamSeq}`,
            trader: input.trader,
            inputAsset: input.inputAsset,
            outputAsset: input.outputAsset,
            route: inputRoute,
            totalIn: input.amountIn,
            minOutTotal: input.minOut || 0n,
            slices,
            startRound: state.lastRound,
            destChain: input.destChain || null,
            destAddr: input.destAddr || null,
            fundedFromVault: false,
          });
          outputs.push({
            type: 'streaming_swap_started',
            streamId: stream.id,
            trader: input.trader,
            pair: stream.pair,
            route: stream.route || null,
            slices: stream.slicesTotal,
          });
        } else {
          const res = executeMultiHopSwap(state, config, {
            trader: input.trader,
            inputAsset: input.inputAsset,
            outputAsset: input.outputAsset,
            route: inputRoute,
            amountIn: input.amountIn,
            minOut: input.minOut || 0n,
            useBalance: true,
            maxHops,
          });
          if (
            !res.ok &&
            (input.allowRfqFallback === true || config.enableJitRfq === true) &&
            input.destAddr &&
            BigInt(input.minOut || 0) > 0n
          ) {
            const amtIn = toBigInt(input.amountIn, 'swapAmountIn');
            let solverQuoteMeta = null;
            if (config.requireExecutableSolverQuote === true && !input.solverQuote) {
              throw new Error('executable_solver_quote_required');
            }
            if (input.solverQuote) {
              const qCheck = verifySignedExecutableSolverQuote(state, config, input.solverQuote, {
                inputAsset: String(input.inputAsset || '').trim().toUpperCase(),
                outputAsset: String(input.outputAsset || '').trim().toUpperCase(),
                amountIn: amtIn,
                minAmountOut: toBigInt(input.minOut, 'swapMinOut'),
                activateXahAccount: Boolean(input.activateXahAccount),
                nowMs: round.timestampMs || state.lastTimestampMs || 0,
              });
              if (!qCheck.ok) throw new Error(qCheck.error);
              consumeVerifiedSolverQuote(state, qCheck, round.timestampMs || state.lastTimestampMs || 0);
              solverQuoteMeta = qCheck;
            }
            const rfqRes = enqueueRfqIntent(state, config, outputs, {
              trader: input.trader,
              inputAsset: input.inputAsset,
              amountIn: amtIn,
              outputAsset: input.outputAsset,
              destChain: input.destChain || null,
              destAddr: input.destAddr,
              minAmountOut: input.minOut,
              ttlRounds: input.ttlRounds ?? null,
              fundedFromVault: false,
              reason: `jit_swap_fallback_${res.error || 'insufficient_liquidity'}`,
              activateXahAccount: Boolean(input.activateXahAccount),
              solverQuoteMeta,
            });
            if (rfqRes.ok) {
              try {
                debitBalance(state, input.trader, rfqRes.intent.inputAsset, amtIn);
              } catch (debitErr) {
                delete state.rfqIntents[rfqRes.intent.id];
                outputs.pop();
                throw debitErr;
              }
              continue;
            }
          }
          if (res.ok) {
            recordEvrFlywheelOutput(state, config, {
              outputAsset: input.outputAsset,
              amountOutAtomic: res.amountOut || 0n,
              activateXahAccount: Boolean(input.activateXahAccount),
              zeroFeeApplied: config.zeroFeeEvrXahAcquisition === true
                && (String(input.outputAsset || '').toUpperCase() === 'EVR' || String(input.outputAsset || '').toUpperCase() === 'XAH'),
            });
          }
          outputs.push({
            type: res.ok ? 'swap_executed' : 'action_rejected',
            action: 'swap',
            trader: input.trader,
            pair: res.pair || null,
            route: res.route || null,
            hopsCount: res.hopsCount || 0,
            hops: res.hops || [],
            ok: res.ok,
            error: res.error,
            amountInUsed: res.amountInUsed?.toString(),
            amountOut: res.amountOut?.toString(),
            clobOut: res.clobOutTotal?.toString(),
            ammOut: res.ammOutTotal?.toString(),
          });
        }
      } else if (input.action === 'open_bonded_inbound_rfq') {
        const amtIn = toBigInt(input.amountIn, 'rfqAmountIn');
        const inAsset = String(input.inputAsset || '').trim().toUpperCase();
        const outAsset = String(input.outputAsset || '').trim().toUpperCase();
        const minOutVal = input.minAmountOut ?? input.minOut;
        if (!input.solverQuote) throw new Error('executable_solver_quote_required');
        const qCheck = verifySignedExecutableSolverQuote(state, config, input.solverQuote, {
          inputAsset: inAsset,
          outputAsset: outAsset,
          amountIn: amtIn,
          minAmountOut: toBigInt(minOutVal, 'rfqMinAmountOut'),
          activateXahAccount: Boolean(input.activateXahAccount),
          nowMs: round.timestampMs || state.lastTimestampMs || 0,
        });
        if (!qCheck.ok) throw new Error(qCheck.error);
        if (qCheck.executionMode !== 'rfq_bonded_inbound') {
          throw new Error('bonded_inbound_quote_mode_required');
        }
        const inChain = chainForAsset(config, inAsset);
        const inboundDepositAddr = String(qCheck.depositAddress || '').trim();
        if (!inboundDepositAddr || !isValidChainAddress(inChain, inboundDepositAddr)) {
          throw new Error(`invalid_bonded_inbound_address:${inChain}`);
        }
        const vaultAddrSet = new Set(
          Object.values(state.vaultAddresses || {}).filter(Boolean).map((a) => String(a).trim().toLowerCase())
        );
        const xmrPoolAddrSet = new Set(
          Object.values(state.xmrSubaddressPool || {}).filter(Boolean).map((v) => String(typeof v === 'string' ? v : (v?.address || '')).trim().toLowerCase())
        );
        if (
          vaultAddrSet.has(inboundDepositAddr.toLowerCase()) ||
          xmrPoolAddrSet.has(inboundDepositAddr.toLowerCase())
        ) {
          throw new Error('bonded_inbound_address_cannot_be_vault');
        }
        if (qCheck.depositMemo && !String(qCheck.depositMemo).startsWith('SDEX1:IN:')) {
          throw new Error('invalid_bonded_inbound_memo');
        }
        const bondAmt = toBigInt(config.rfqSolverBondAtomic ?? '0', 'rfqSolverBondAtomic');
        const bondAsset = bondAmt > 0n
          ? String(config.rfqSolverBondAsset || outAsset).trim().toUpperCase()
          : null;
        if (bondAmt > 0n && getBalance(state, qCheck.solverId, bondAsset) < bondAmt) {
          throw new Error(`insufficient_solver_bond:${bondAsset}`);
        }
        const rfqRes = enqueueRfqIntent(state, config, outputs, {
          trader: input.trader,
          inputAsset: inAsset,
          amountIn: amtIn,
          outputAsset: outAsset,
          destChain: input.destChain || null,
          destAddr: input.destAddr,
          minAmountOut: minOutVal,
          ttlRounds: input.ttlRounds ?? null,
          fundedFromVault: false,
          refundChain: inChain,
          refundAddr: input.refundAddr || null,
          reason: 'bonded_solver_inbound_rfq',
          activateXahAccount: Boolean(input.activateXahAccount),
          solverQuoteMeta: qCheck,
        });
        if (!rfqRes.ok) throw new Error(rfqRes.error);
        consumeVerifiedSolverQuote(state, qCheck, round.timestampMs || state.lastTimestampMs || 0);
        const intent = rfqRes.intent;
        intent.status = 'awaiting_inbound';
        intent.fundedFromSolverInbound = true;
        intent.inboundDepositAddr = inboundDepositAddr;
        intent.expectedInboundMemo = qCheck.depositMemo || `SDEX1:IN:${qCheck.quoteId}`;
        intent.reservedSolver = qCheck.solverId;
        intent.inboundClaim = null;
        // Pre-lock solver bond from the quoting solver's cluster balance (fail closed if insufficient)
        if (bondAmt > 0n) {
          debitBalance(state, qCheck.solverId, bondAsset, bondAmt);
          intent.solverBondAsset = bondAsset;
          intent.solverBondAmount = bondAmt.toString();
        }
        outputs.push({
          type: 'rfq_bonded_inbound_opened',
          intentId: intent.id,
          trader: intent.trader,
          reservedSolver: intent.reservedSolver,
          inputChain: inChain,
          inputAsset: inAsset,
          amountIn: amtIn.toString(),
          inboundDepositAddr,
          expectedInboundMemo: intent.expectedInboundMemo,
          destChain: intent.destChain,
          outputAsset: outAsset,
          destAddr: intent.destAddr,
          expiresAtRound: intent.expiresAtRound,
        });
      } else if (input.action === 'claim_rfq_inbound') {
        const intentId = String(input.intentId || '').trim();
        const intent = state.rfqIntents?.[intentId];
        if (!intent) throw new Error('unknown_rfq_intent');
        if (intent.status !== 'awaiting_inbound' || !intent.fundedFromSolverInbound) {
          throw new Error(`rfq_intent_not_awaiting_inbound:${intent.status}`);
        }
        if (input.trader !== intent.trader && input.trader !== intent.reservedSolver) {
          throw new Error('unauthorized_inbound_claim');
        }
        if (state.lastRound > Number(intent.expiresAtRound)) throw new Error('rfq_intent_expired');
        const txid = normalizeChainTxid(intent.inputChain, input.txid);
        if (!txid || txid.length < 16 || txid.length > 128) throw new Error('invalid_inbound_txid');
        const vout = input.vout !== undefined && input.vout !== null ? Number(input.vout) : null;
        intent.inboundClaim = {
          txid,
          vout,
          senderAccountId: input.senderAccountId ? String(input.senderAccountId).trim() : null,
          blockHash: input.blockHash ? String(input.blockHash).trim() : null,
          submittedRound: state.lastRound,
        };
        outputs.push({
          type: 'rfq_inbound_claimed',
          intentId: intent.id,
          inputChain: intent.inputChain,
          inputAsset: intent.inputAsset,
          txid,
          vout,
        });
      } else if (input.action === 'create_rfq_intent') {
        const amtIn = toBigInt(input.amountIn, 'rfqAmountIn');
        const inAsset = String(input.inputAsset || '').trim().toUpperCase();
        const minOutVal = input.minAmountOut ?? input.minOut;
        let solverQuoteMeta = null;
        if (config.requireExecutableSolverQuote === true && !input.solverQuote) {
          throw new Error('executable_solver_quote_required');
        }
        if (input.solverQuote) {
          const qCheck = verifySignedExecutableSolverQuote(state, config, input.solverQuote, {
            inputAsset: inAsset,
            outputAsset: String(input.outputAsset || '').trim().toUpperCase(),
            amountIn: amtIn,
            minAmountOut: toBigInt(minOutVal, 'rfqMinAmountOut'),
            activateXahAccount: Boolean(input.activateXahAccount),
            nowMs: round.timestampMs || state.lastTimestampMs || 0,
          });
          if (!qCheck.ok) throw new Error(qCheck.error);
          consumeVerifiedSolverQuote(state, qCheck, round.timestampMs || state.lastTimestampMs || 0);
          solverQuoteMeta = qCheck;
        }
        if (getBalance(state, input.trader, inAsset) < amtIn) {
          throw new Error(`insufficient_balance:${inAsset}`);
        }
        const rfqRes = enqueueRfqIntent(state, config, outputs, {
          trader: input.trader,
          inputAsset: inAsset,
          amountIn: amtIn,
          outputAsset: input.outputAsset,
          destChain: input.destChain || null,
          destAddr: input.destAddr,
          minAmountOut: minOutVal,
          ttlRounds: input.ttlRounds ?? null,
          fundedFromVault: false,
          reason: 'explicit_hpws_rfq',
          activateXahAccount: Boolean(input.activateXahAccount),
          solverQuoteMeta,
        });
        if (!rfqRes.ok) throw new Error(rfqRes.error);
        debitBalance(state, input.trader, inAsset, amtIn);
      } else if (input.action === 'cancel_rfq_intent') {
        const intentId = String(input.intentId || '').trim();
        const intent = state.rfqIntents?.[intentId];
        if (!intent) throw new Error('unknown_rfq_intent');
        if (intent.trader !== input.trader) throw new Error('unauthorized_rfq_cancel');
        if (intent.status !== 'open') throw new Error(`rfq_intent_not_open:${intent.status}`);
        refundRfqInput(state, config, intents, outputs, intent, round, `rfq_cancelled_refund:${intent.id}`);
        intent.status = 'cancelled';
        intent.closedRound = state.lastRound;
        outputs.push({
          type: 'rfq_intent_cancelled',
          intentId: intent.id,
          trader: intent.trader,
          asset: intent.inputAsset,
          amount: intent.amountIn,
        });
      } else if (input.action === 'register_solver') {
        const supportedAssets = Array.isArray(input.supportedAssets)
          ? [...new Set(input.supportedAssets.map((a) => String(a || '').trim().toUpperCase()).filter((a) => Boolean(config?.assets?.[a])))].slice(0, 128)
          : [];
        const venues = Array.isArray(input.venues)
          ? [...new Set(input.venues.map((v) => String(v || '').trim().slice(0, 32)).filter(Boolean))].slice(0, 16)
          : [];
        const label = input.label ? String(input.label).trim().slice(0, 48) : null;
        const minEdgeBps = Math.max(0, Math.min(5000, Number(input.minEdgeBps ?? 0)));
        const rec = touchSolverRegistry(state, input.trader, {
          publicKeyHex: input.publicKeyHex || null,
          label,
          supportedAssets,
          venues,
          minEdgeBps,
        });
        outputs.push({
          type: 'solver_registered',
          solver: input.trader,
          label: rec.label,
          supportedAssets: rec.supportedAssets,
          venues: rec.venues,
          minEdgeBps: rec.minEdgeBps,
        });
      } else if (input.action === 'lock_rfq_intent' || input.action === 'bid_rfq_intent') {
        const intentId = String(input.intentId || '').trim();
        const intent = state.rfqIntents?.[intentId];
        if (!intent) throw new Error('unknown_rfq_intent');
        if (state.lastRound > Number(intent.expiresAtRound)) throw new Error('rfq_intent_expired');

        const isOutbid =
          intent.status === 'locked' &&
          Number(intent.auctionEndsAtRound || 0) >= state.lastRound &&
          input.trader !== intent.winningSolver;
        if (intent.status !== 'open' && !isOutbid) {
          throw new Error(`rfq_intent_not_open:${intent.status}`);
        }

        const promisedOut = toBigInt(input.promisedAmountOut ?? intent.minAmountOut, 'promisedAmountOut');
        if (promisedOut < BigInt(intent.minAmountOut)) {
          throw new Error('promised_amount_below_min_out');
        }
        let prevSolver = null;
        let prevPromised = null;
        if (isOutbid) {
          prevSolver = intent.winningSolver;
          prevPromised = BigInt(intent.promisedAmountOut || intent.minAmountOut);
          const minOutbidBps = BigInt(Math.max(1, Number(config.rfqMinOutbidBps ?? 10)));
          const bpsDelta = (prevPromised * minOutbidBps) / 10000n;
          const minNextBid = prevPromised + (bpsDelta > 0n ? bpsDelta : 1n);
          if (promisedOut < minNextBid) {
            throw new Error('bid_below_min_outbid_increment');
          }
        }

        const payoutMode = input.solverPayoutMode === 'l1' ? 'l1' : 'balance';
        const solverPayoutAddr = input.solverPayoutAddr ? String(input.solverPayoutAddr).trim() : null;
        if (payoutMode === 'l1') {
          if (!solverPayoutAddr || !isValidChainAddress(intent.inputChain, solverPayoutAddr)) {
            throw new Error(`invalid_solver_payout_addr:${intent.inputChain}`);
          }
        }
        const solverSourceAddr = input.solverSourceAddr ? String(input.solverSourceAddr).trim() : null;
        if (solverSourceAddr && !isValidChainAddress(intent.destChain, solverSourceAddr)) {
          throw new Error(`invalid_solver_source_addr:${intent.destChain}`);
        }
        if (solverSourceAddr) {
          const dupLock = Object.values(state.rfqIntents || {}).some(
            (other) =>
              other &&
              other.id !== intent.id &&
              (other.status === 'locked' || other.status === 'delivery_submitted') &&
              other.destChain === intent.destChain &&
              other.solverSourceAddr &&
              other.solverSourceAddr.toLowerCase() === solverSourceAddr.toLowerCase() &&
              other.winningSolver !== input.trader
          );
          if (dupLock) throw new Error('solver_source_addr_in_use_by_other_solver');
        }

        const bondAmt = toBigInt(config.rfqSolverBondAtomic ?? '0', 'rfqSolverBondAtomic');
        let bondAsset = null;
        if (bondAmt > 0n) {
          bondAsset = String(config.rfqSolverBondAsset || intent.inputAsset).trim().toUpperCase();
          debitBalance(state, input.trader, bondAsset, bondAmt);
        }
        if (isOutbid) {
          const prevBondAmt = BigInt(intent.solverBondAmount || '0');
          if (prevBondAmt > 0n && prevSolver && intent.solverBondAsset) {
            creditBalance(state, prevSolver, intent.solverBondAsset, prevBondAmt);
          }
        }

        const minSlowClaim = MIN_RFQ_CLAIM_WINDOW_ROUNDS[intent.destChain] || 60;
        const claimWindow = Math.max(
          2,
          Number(
            config.rfqClaimWindowRoundsByChain?.[intent.destChain] ??
            config.rfqClaimWindowRounds ??
            minSlowClaim
          )
        );
        const auctionWindow = Math.max(0, Number(config.rfqAuctionWindowRounds ?? 0));
        if (!isOutbid) {
          intent.auctionEndsAtRound = auctionWindow > 0 ? (state.lastRound + auctionWindow) : null;
          intent.bidCount = 1;
        } else {
          intent.bidCount = Number(intent.bidCount || 1) + 1;
        }
        intent.status = 'locked';
        intent.winningSolver = input.trader;
        intent.promisedAmountOut = promisedOut.toString();
        intent.solverBondAsset = bondAsset;
        intent.solverBondAmount = bondAmt.toString();
        intent.solverPayoutMode = payoutMode;
        intent.solverPayoutAddr = solverPayoutAddr;
        intent.solverSourceAddr = solverSourceAddr;
        intent.lockedRound = state.lastRound;
        intent.lockedTimestampMs = state.lastTimestampMs;
        intent.claimExpiresAtRound = Math.min(Number(intent.expiresAtRound), state.lastRound + claimWindow);

        const solverRec = touchSolverRegistry(state, input.trader, { publicKeyHex: input.publicKeyHex || undefined });
        if (solverRec) {
          solverRec.locksWon = Number(solverRec.locksWon || 0) + 1;
          if (isOutbid) {
            solverRec.totalOutbidImprovements = Number(solverRec.totalOutbidImprovements || 0) + 1;
          }
        }

        if (isOutbid) {
          outputs.push({
            type: 'rfq_intent_outbid',
            intentId: intent.id,
            previousSolver: prevSolver,
            solver: input.trader,
            previousPromisedAmountOut: prevPromised.toString(),
            promisedAmountOut: intent.promisedAmountOut,
            bidCount: intent.bidCount,
            auctionEndsAtRound: intent.auctionEndsAtRound,
            solverBondAsset: bondAsset,
            solverBondAmount: intent.solverBondAmount,
            fillMemo: buildRfqFillMemo(intent.id),
            claimExpiresAtRound: intent.claimExpiresAtRound,
          });
        } else {
          outputs.push({
            type: 'rfq_intent_locked',
            intentId: intent.id,
            solver: input.trader,
            promisedAmountOut: intent.promisedAmountOut,
            bidCount: intent.bidCount,
            auctionEndsAtRound: intent.auctionEndsAtRound,
            solverBondAsset: bondAsset,
            solverBondAmount: intent.solverBondAmount,
            fillMemo: buildRfqFillMemo(intent.id),
            claimExpiresAtRound: intent.claimExpiresAtRound,
          });
        }
      } else if (input.action === 'fill_rfq_internal') {
        const intentId = String(input.intentId || '').trim();
        const intent = state.rfqIntents?.[intentId];
        if (!intent) throw new Error('unknown_rfq_intent');
        if (intent.fundedFromSolverInbound) {
          throw new Error('bonded_inbound_rfq_requires_direct_l1_delivery');
        }
        if (intent.status !== 'open' && !(intent.status === 'locked' && intent.winningSolver === input.trader)) {
          throw new Error(`rfq_intent_cannot_internal_fill:${intent.status}`);
        }
        if (state.lastRound > Number(intent.expiresAtRound)) throw new Error('rfq_intent_expired');

        const requiredOut = BigInt(intent.promisedAmountOut || intent.minAmountOut);
        const fillOut = toBigInt(input.amountOut ?? requiredOut, 'fillAmountOut');
        if (fillOut < requiredOut) throw new Error('fill_amount_below_required');
        if (getVaultTotal(state, intent.outputAsset) < fillOut) {
          throw new Error('insufficient_vault_reserve_for_internal_fill');
        }

        debitBalance(state, input.trader, intent.outputAsset, fillOut);

        const bondAmt = BigInt(intent.solverBondAmount || '0');
        if (bondAmt > 0n && intent.winningSolver === input.trader && intent.solverBondAsset) {
          creditBalance(state, input.trader, intent.solverBondAsset, bondAmt);
          intent.solverBondAmount = '0';
          intent.solverBondAsset = null;
        }

        emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset: intent.outputAsset,
          destChain: intent.destChain,
          destAddr: intent.destAddr,
          amount: fillOut,
          timestampMs: round.timestampMs,
          reason: `rfq_internal_fill:${intent.id}`,
          trader: intent.trader,
          alreadyAccountedInVault: true,
        });

        const totalIn = BigInt(intent.amountIn);
        const isEvrXahZeroFee = config.zeroFeeEvrXahAcquisition === true
          && (intent.outputAsset === 'EVR' || intent.outputAsset === 'XAH');
        const feeBps = isEvrXahZeroFee ? 0n : BigInt(config.rfqProtocolFeeBps ?? config.ammBaseFeeBps ?? 20);
        const feeIn = (totalIn * feeBps) / 10000n;
        const solverNetIn = totalIn - feeIn;
        if (feeIn > 0n) {
          state.treasuryBalances[intent.inputAsset] = (
            BigInt(state.treasuryBalances[intent.inputAsset] || '0') + feeIn
          ).toString();
        }
        recordEvrFlywheelOutput(state, config, {
          outputAsset: intent.outputAsset,
          amountOutAtomic: fillOut,
          activateXahAccount: Boolean(intent.activateXahAccount),
          zeroFeeApplied: isEvrXahZeroFee,
        });
        if (solverNetIn > 0n) {
          const payoutMode = input.solverPayoutMode === 'l1' ? 'l1' : intent.solverPayoutMode;
          const payoutAddr = input.solverPayoutAddr || intent.solverPayoutAddr;
          if (payoutMode === 'l1' && payoutAddr && isValidChainAddress(intent.inputChain, payoutAddr)) {
            emitOutboundPayoutOrDelay(state, config, intents, outputs, {
              asset: intent.inputAsset,
              destChain: intent.inputChain,
              destAddr: payoutAddr,
              amount: solverNetIn,
              timestampMs: round.timestampMs,
              reason: `rfq_solver_settlement:${intent.id}`,
              trader: input.trader,
              alreadyAccountedInVault: true,
            });
          } else {
            creditBalance(state, input.trader, intent.inputAsset, solverNetIn);
          }
        }

        intent.status = 'settled';
        intent.winningSolver = input.trader;
        intent.settledRound = state.lastRound;
        intent.deliveredAmountOut = fillOut.toString();
        const intSolverRec = touchSolverRegistry(state, input.trader);
        if (intSolverRec) intSolverRec.fillsSettled = Number(intSolverRec.fillsSettled || 0) + 1;

        outputs.push({
          type: 'rfq_intent_settled',
          mode: 'internal_balance',
          intentId: intent.id,
          trader: intent.trader,
          solver: input.trader,
          inputAsset: intent.inputAsset,
          amountIn: intent.amountIn,
          protocolFeeIn: feeIn.toString(),
          solverPayoutIn: solverNetIn.toString(),
          outputAsset: intent.outputAsset,
          deliveredAmountOut: fillOut.toString(),
          destChain: intent.destChain,
          destAddr: intent.destAddr,
        });
      } else if (input.action === 'submit_rfq_delivery') {
        const intentId = String(input.intentId || '').trim();
        const intent = state.rfqIntents?.[intentId];
        if (!intent) throw new Error('unknown_rfq_intent');
        if (intent.status !== 'locked' && intent.status !== 'delivery_submitted') {
          throw new Error(`rfq_intent_not_locked:${intent.status}`);
        }
        if (intent.winningSolver !== input.trader) throw new Error('unauthorized_rfq_solver');
        if (state.lastRound > Number(intent.expiresAtRound)) throw new Error('rfq_intent_expired');

        const txid = normalizeChainTxid(intent.destChain, input.txid);
        if (!txid || txid.length < 16 || txid.length > 128) throw new Error('invalid_delivery_txid');

        const vout = input.vout !== undefined && input.vout !== null ? Number(input.vout) : null;
        if (vout !== null && (!Number.isInteger(vout) || vout < 0 || vout > 4096)) {
          throw new Error('invalid_delivery_vout');
        }

        let txKeyNonceHex = null;
        let txKeyPrivHex = null;
        if (intent.destChain === 'XMR') {
          if (input.txKeyNonceHex) {
            const cleanNonce = String(input.txKeyNonceHex).trim().toLowerCase();
            if (!/^[0-9a-f]{64}$/.test(cleanNonce)) throw new Error('invalid_xmr_tx_key_nonce_hex');
            txKeyNonceHex = cleanNonce;
          } else if (input.txKeyPrivHex) {
            const cleanPriv = String(input.txKeyPrivHex).trim().toLowerCase();
            if (!/^[0-9a-f]{64}$/.test(cleanPriv) || !isCanonicalScalar(Buffer.from(cleanPriv, 'hex'))) {
              throw new Error('invalid_xmr_tx_key_priv_hex');
            }
            txKeyPrivHex = cleanPriv;
          } else {
            throw new Error('missing_xmr_tx_key_proof');
          }
        }

        let senderAccountId = input.senderAccountId
          ? String(input.senderAccountId).trim()
          : (intent.solverSourceAddr || null);
        if (intent.destChain === 'NEAR') {
          if (!senderAccountId || !isValidChainAddress('NEAR', senderAccountId)) {
            throw new Error('invalid_near_sender_account_id');
          }
        }

        intent.status = 'delivery_submitted';
        intent.deliveryClaim = {
          txid,
          vout,
          txKeyNonceHex,
          txKeyPrivHex,
          senderAccountId,
          blockHash: input.blockHash ? String(input.blockHash).trim() : null,
          submittedRound: state.lastRound,
        };
        if (!intent.graceExtended) {
          const minSlowGrace = MIN_RFQ_SLOW_CHAIN_ROUNDS[intent.destChain] || 120;
          const chainGraceCfg = config.rfqVerificationGraceRoundsByChain?.[intent.destChain];
          const graceRounds = Math.max(
            5,
            chainGraceCfg !== undefined && chainGraceCfg !== null
              ? Number(chainGraceCfg)
              : Math.max(Number(config.rfqVerificationGraceRounds ?? 120), minSlowGrace)
          );
          intent.expiresAtRound = Math.max(Number(intent.expiresAtRound), state.lastRound + graceRounds);
          intent.graceExtended = true;
        }

        outputs.push({
          type: 'rfq_delivery_submitted',
          intentId: intent.id,
          solver: input.trader,
          destChain: intent.destChain,
          outputAsset: intent.outputAsset,
          txid,
          vout,
          expiresAtRound: intent.expiresAtRound,
        });
      } else if (input.action === 'add_liquidity') {
        const res = addLiquidity(state, {
          owner: input.trader,
          pair: input.pair,
          baseAmount: input.baseAmount,
          quoteAmount: input.quoteAmount,
        }, config);
        outputs.push({
          type: 'liquidity_added',
          ...res,
          usedBase: res.usedBase.toString(),
          usedQuote: res.usedQuote.toString(),
          mintedShares: res.mintedShares.toString(),
          totalShares: res.totalShares.toString(),
        });
      } else if (input.action === 'remove_liquidity') {
        const res = removeLiquidity(state, {
          owner: input.trader,
          pair: input.pair,
          shares: input.shares,
        });
        outputs.push({
          type: 'liquidity_removed',
          ...res,
          burnedShares: res.burnedShares.toString(),
          baseOut: res.baseOut.toString(),
          quoteOut: res.quoteOut.toString(),
        });
      } else if (input.action === 'register_deposit_intent') {
        const chain = String(input.chain || '').toUpperCase();
        const senderAddr = String(input.senderAddr || '').trim();
        const memo = String(input.memo || '').trim();
        if (!SUPPORTED_CHAINS.includes(chain)) throw new Error(`unsupported_chain:${chain}`);
        const parsedMemo = parseSuperDexMemo(memo);
        if (!parsedMemo) throw new Error('invalid_superdex_memo');
        const ttl = Math.min(5000, Math.max(5, Number(input.ttlRounds ?? 500)));
        // Prune expired and enforce bounded map size
        for (const [k, entry] of Object.entries(state.depositIntents)) {
          if (Number(entry?.expiresAtRound || 0) < state.lastRound) delete state.depositIntents[k];
        }

        // Native Monero subaddress allocation (Monero ring signatures hide sender addresses on-chain)
        if (chain === 'XMR' && !senderAddr) {
          let refundAddr = input.refundAddr ? String(input.refundAddr).trim() : null;
          if (refundAddr) {
            decodeMoneroAddress(refundAddr);
          }
          const poolEntries = Object.keys(state.xmrSubaddressPool || {})
            .map((k) => Number(k))
            .filter((n) => Number.isInteger(n) && n > 0)
            .sort((a, b) => a - b);
          if (poolEntries.length === 0) throw new Error('xmr_subaddress_pool_unavailable');
          let chosenMinor = null;
          const startMinor = Number(state.nextXmrSubaddrMinor || 1);
          for (const m of poolEntries) {
            if (m >= startMinor && !state.depositIntents[`XMR:subaddr:${m}`]) {
              chosenMinor = m;
              break;
            }
          }
          if (chosenMinor === null) {
            for (const m of poolEntries) {
              if (!state.depositIntents[`XMR:subaddr:${m}`]) {
                chosenMinor = m;
                break;
              }
            }
          }
          if (chosenMinor === null) throw new Error('xmr_subaddress_pool_exhausted');
          state.nextXmrSubaddrMinor = chosenMinor + 1;
          const depositAddress = state.xmrSubaddressPool[String(chosenMinor)];
          const key = `XMR:subaddr:${chosenMinor}`;
          state.depositIntents[key] = {
            trader: input.trader || `xmr_sub_${chosenMinor}`,
            chain: 'XMR',
            subaddrMinor: chosenMinor,
            depositAddress,
            refundAddr,
            memo,
            registeredRound: state.lastRound,
            expiresAtRound: state.lastRound + ttl,
          };
          outputs.push({
            type: 'deposit_intent_registered',
            trader: input.trader || `xmr_sub_${chosenMinor}`,
            chain: 'XMR',
            subaddrMinor: chosenMinor,
            depositAddress,
            refundAddr,
            expiresAtRound: state.lastRound + ttl,
          });
        } else {
          if (!senderAddr || senderAddr.length < 2 || senderAddr.length > 130) throw new Error('invalid_sender_addr');
          const key = `${chain}:${senderAddr}`;
          const keys = Object.keys(state.depositIntents);
          const maxIntents = Number(config.maxDepositIntents ?? 2000);
          if (keys.length >= maxIntents && !state.depositIntents[key]) {
            keys.sort((a, b) => Number(state.depositIntents[a].registeredRound || 0) - Number(state.depositIntents[b].registeredRound || 0));
            delete state.depositIntents[keys[0]];
          }
          state.depositIntents[key] = {
            trader: input.trader || senderAddr,
            chain,
            senderAddr,
            memo,
            registeredRound: state.lastRound,
            expiresAtRound: state.lastRound + ttl,
          };
          outputs.push({
            type: 'deposit_intent_registered',
            trader: input.trader || senderAddr,
            chain,
            senderAddr,
            expiresAtRound: state.lastRound + ttl,
          });
        }
      } else if (input.action === 'withdraw') {
        const assetKey = String(input.asset || '').trim().toUpperCase();
        if (!config?.assets?.[assetKey]) throw new Error(`unsupported_asset:${assetKey}`);
        const expectedChain = chainForAsset(config, assetKey);
        const resolvedDestChain = input.destChain
          ? String(input.destChain).trim().toUpperCase()
          : expectedChain;
        if (resolvedDestChain !== expectedChain) {
          throw new Error(`dest_chain_mismatch:${resolvedDestChain}:${expectedChain}`);
        }
        const cleanDest = String(input.destAddr || '').trim();
        if (!isValidChainAddress(expectedChain, cleanDest)) {
          throw new Error(`invalid_dest_address:${expectedChain}`);
        }
        const amt = toBigInt(input.amount, 'withdrawAmount');
        debitBalance(state, input.trader, assetKey, amt);
        const res = emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset: assetKey,
          destChain: expectedChain,
          destAddr: cleanDest,
          amount: amt,
          timestampMs: round.timestampMs,
          reason: 'user_withdrawal',
          trader: input.trader,
          alreadyAccountedInVault: true,
        });
        outputs.push({
          type: res.emitted ? 'withdrawal_emitted' : 'withdrawal_delayed',
          trader: input.trader,
          asset: assetKey,
          amount: amt.toString(),
          destAddr: cleanDest,
        });
      } else {
        outputs.push({ type: 'action_rejected', action: input.action, error: 'unsupported_action' });
      }
    } catch (err) {
      for (const k of Object.keys(state)) delete state[k];
      Object.assign(state, preActionState);
      intents.length = preIntentsLen;
      outputs.length = preOutputsLen;
      outputs.push({ type: 'action_rejected', action: input.action, trader: input.trader, error: err.message });
    }
  }

  // 4. Advance active streaming sub-swaps for this round (crash-immune settlement)
  const finishedStreams = tickStreamingSwaps(state, config, state.lastRound);
  for (const s of finishedStreams) {
    const totalOut = BigInt(s.totalOut);
    const remIn = BigInt(s.remainingIn);
    if (totalOut > 0n) {
      recordEvrFlywheelOutput(state, config, {
        outputAsset: s.outputAsset,
        amountOutAtomic: totalOut,
        activateXahAccount: Boolean(s.activateXahAccount),
        zeroFeeApplied: config.zeroFeeEvrXahAcquisition === true
          && (s.outputAsset === 'EVR' || s.outputAsset === 'XAH'),
      });
      if (s.destAddr) {
        try {
          emitOutboundPayoutOrDelay(state, config, intents, outputs, {
            asset: s.outputAsset,
            destChain: s.destChain,
            destAddr: s.destAddr,
            amount: totalOut,
            timestampMs: round.timestampMs,
            reason: `streaming_swap_settlement:${s.id}`,
            trader: s.trader,
            alreadyAccountedInVault: true,
          });
        } catch (streamErr) {
          creditBalance(state, s.trader, s.outputAsset, totalOut);
          outputs.push({
            type: 'streaming_swap_payout_fallback_credited',
            streamId: s.id,
            trader: s.trader,
            asset: s.outputAsset,
            amount: totalOut.toString(),
            error: streamErr.message,
          });
        }
      } else {
        creditBalance(state, s.trader, s.outputAsset, totalOut);
      }
    }
    if (remIn > 0n) {
      if (s.fundedFromVault && s.refundAddr) {
        try {
          emitOutboundPayoutOrDelay(state, config, intents, outputs, {
            asset: s.inputAsset,
            destChain: s.refundChain,
            destAddr: s.refundAddr,
            amount: remIn,
            timestampMs: round.timestampMs,
            reason: `streaming_swap_refund:${s.id}`,
            trader: s.trader,
            bypassCircuitBreaker: true,
            alreadyAccountedInVault: true,
          });
        } catch (streamRefErr) {
          creditBalance(state, s.trader, s.inputAsset, remIn);
          outputs.push({
            type: 'streaming_swap_payout_fallback_credited',
            streamId: s.id,
            trader: s.trader,
            asset: s.inputAsset,
            amount: remIn.toString(),
            error: streamRefErr.message,
          });
        }
      } else {
        creditBalance(state, s.trader, s.inputAsset, remIn);
      }
    }
    outputs.push({
      type: 'streaming_swap_finished',
      streamId: s.id,
      status: s.status,
      slicesDone: s.slicesDone,
      totalOut: s.totalOut,
      remainingInRefunded: s.remainingIn,
    });
  }

  // 4b. Sweep expired JIT RFQ locks (slashing griefing bonds) & expired intents (auto-refunding users)
  sweepRfqIntents(state, config, intents, outputs, round);

  // 5. Release delayed withdrawals if trailing-1h velocity window capacity freed up
  const priorDelayed = state.delayedWithdrawals || [];
  state.delayedWithdrawals = [];
  const stillDelayed = [];
  for (const d of priorDelayed) {
    const check = checkAndRecordOutflow(state, config, d.asset, d.amount, round.timestampMs, {
      bypassCircuitBreaker: Boolean(state.heir?.status === 'notice_period' || state.lastWillActive),
    });
    if (!check.allowed) {
      stillDelayed.push(d);
      continue;
    }
    // Emit directly bypassing duplicate velocity recording since we just recorded it
    const prevQueuedLen = state.delayedWithdrawals.length;
    const prevOutputsLen = outputs.length;
    const res = emitOutboundPayoutOrDelay(state, config, intents, outputs, {
      asset: d.asset,
      destChain: d.destChain,
      destAddr: d.destAddr,
      amount: d.amount,
      timestampMs: round.timestampMs,
      reason: `delayed_release:${d.reason}`,
      trader: d.trader,
      bypassCircuitBreaker: true,
      alreadyAccountedInVault: d.alreadyAccountedInVault !== false,
    });
    if (res.emitted) {
      outputs.push({ type: 'delayed_withdrawal_released', id: d.id, asset: d.asset, amount: d.amount });
    } else {
      state.delayedWithdrawals.length = prevQueuedLen;
      outputs.length = prevOutputsLen;
      stillDelayed.push(d);
    }
  }
  state.delayedWithdrawals = [...stillDelayed, ...state.delayedWithdrawals];

  // 6. Self-funding EVR hosting lease renewal
  runEvrSelfFunding(state, config, intents, outputs);

  // 7. 7-day opt-out Heir succession & active Last Will wind-down
  finalizeHeirOrLastWill(state, config, intents, outputs, round);

  function applyIntentResults(postRoundState, intentResults = []) {
    const next = cloneState(postRoundState);
    const isPermanentInputFault = (err) =>
      /double.?spend|key image already spent|ValueNotConservedUTxO|BadInputsUTxO|missing-inputs|bad-txns-inputs-missingorspent/i.test(
        String(err || '')
      );
    for (const r of intentResults) {
      next.submittedIntents[r.intentId] = {
        status: r.status,
        txid: r.txid || null,
        error: r.error || null,
        round: next.lastRound,
      };

      if (r.type === 'xrpl_paychannel_claim' || r.type === 'xahau_paychannel_claim') {
        const ch = next.payChannels?.[r.channelIdHex];
        if (ch && (r.status === 'failed' || r.status === 'rejected_pre_broadcast')) {
          const claimed = BigInt(r.balanceDrops || r.amountDrops || '0');
          const credited = BigInt(ch.creditedAtomic || '0');
          const prevSwept = BigInt(ch.sweptOnLedgerAtomic || '0');
          ch.closed = true;
          if (claimed > 0n && prevSwept >= claimed) {
            const clawback = claimed < credited ? claimed : credited;
            if (clawback > 0n) {
              const target = ch.boundPeerKey || ch.trader;
              const bal = getBalance(next, target, ch.asset);
              const debit = bal < clawback ? bal : clawback;
              if (debit > 0n) debitBalance(next, target, ch.asset, debit);
              ch.creditedAtomic = (credited - clawback).toString();
            }
          }
        }
      }

      if (r.type === 'btc_taproot_payout' || r.type === 'btc_taproot_sweep') {
        if (r.status === 'submitted' || r.status === 'confirmed') {
          for (const inp of r.inputs || []) {
            if (next.btcUtxos[inp.key]) next.btcUtxos[inp.key].status = 'spent';
          }
          // Record new Taproot vault change shard UTXOs immediately once broadcast!
          if (r.txid && Array.isArray(r.outputs)) {
            r.outputs.forEach((out, voutIdx) => {
              if (out.isChange) {
                recordConfirmedBtcUtxo(next, {
                  txid: r.txid,
                  vout: voutIdx,
                  valueSats: out.valueSats,
                  scriptPubKeyHex: out.scriptPubKeyHex,
                  blockHeight: r.blockHeight || 0,
                });
                recordBoundedReplay(next.processedTxs, `BTC:${r.txid}:${voutIdx}`, maxProcessedTxs);
                recordBoundedReplay(next.processedTxs, `BTC:${String(r.txid).toLowerCase()}:${voutIdx}`, maxProcessedTxs);
              }
            });
          }
        } else if (r.status === 'rejected_pre_broadcast') {
          const nextStatus = isPermanentInputFault(r.error) ? 'quarantined' : 'available';
          for (const inp of r.inputs || []) {
            if (next.btcUtxos[inp.key]) next.btcUtxos[inp.key].status = nextStatus;
          }
        }
      }

      if (r.type === 'ltc_taproot_payout' || r.type === 'ltc_taproot_sweep') {
        if (!next.ltcUtxos) next.ltcUtxos = {};
        if (r.status === 'submitted' || r.status === 'confirmed') {
          for (const inp of r.inputs || []) {
            if (next.ltcUtxos[inp.key]) next.ltcUtxos[inp.key].status = 'spent';
          }
          if (r.txid && Array.isArray(r.outputs)) {
            r.outputs.forEach((out, voutIdx) => {
              if (out.isChange) {
                recordConfirmedLtcUtxo(next, {
                  txid: r.txid,
                  vout: voutIdx,
                  valueSats: out.valueSats,
                  scriptPubKeyHex: out.scriptPubKeyHex,
                  blockHeight: r.blockHeight || 0,
                });
                recordBoundedReplay(next.processedTxs, `LTC:${r.txid}:${voutIdx}`, maxProcessedTxs);
                recordBoundedReplay(next.processedTxs, `LTC:${String(r.txid).toLowerCase()}:${voutIdx}`, maxProcessedTxs);
              }
            });
          }
        } else if (r.status === 'rejected_pre_broadcast') {
          const nextStatus = isPermanentInputFault(r.error) ? 'quarantined' : 'available';
          for (const inp of r.inputs || []) {
            if (next.ltcUtxos[inp.key]) next.ltcUtxos[inp.key].status = nextStatus;
          }
        }
      }

      if (r.type === 'ada_frost_payout' || r.type === 'ada_frost_sweep') {
        if (!next.adaUtxos) next.adaUtxos = {};
        if (r.status === 'submitted' || r.status === 'confirmed') {
          for (const inp of r.inputs || []) {
            if (next.adaUtxos[inp.key]) next.adaUtxos[inp.key].status = 'spent';
          }
          if (r.txid && Array.isArray(r.outputs)) {
            r.outputs.forEach((out, voutIdx) => {
              if (out.isChange) {
                recordConfirmedAdaUtxo(next, {
                  txid: r.txid,
                  vout: voutIdx,
                  valueLovelace: out.valueLovelace,
                  addressHex: out.addressHex,
                  blockHeight: r.blockHeight || 0,
                });
                recordBoundedReplay(next.processedTxs, `ADA:${String(r.txid).toLowerCase()}:${voutIdx}`, maxProcessedTxs);
              }
            });
          }
        } else if (r.status === 'rejected_pre_broadcast') {
          const nextStatus = isPermanentInputFault(r.error) ? 'quarantined' : 'available';
          for (const inp of r.inputs || []) {
            if (next.adaUtxos[inp.key]) next.adaUtxos[inp.key].status = nextStatus;
          }
        }
      }

      if (r.type === 'kas_frost_payout' || r.type === 'kas_frost_sweep') {
        if (!next.kasUtxos) next.kasUtxos = {};
        if (r.status === 'submitted' || r.status === 'confirmed') {
          for (const inp of r.inputs || []) {
            if (next.kasUtxos[inp.key]) next.kasUtxos[inp.key].status = 'spent';
          }
          if (r.txid && Array.isArray(r.outputs)) {
            r.outputs.forEach((out, voutIdx) => {
              if (out.isChange) {
                recordConfirmedKasUtxo(next, {
                  txid: r.txid,
                  vout: voutIdx,
                  valueSompi: out.valueSompi,
                  scriptPubKeyHex: out.scriptPubKeyHex,
                  blockHeight: r.blockHeight || 0,
                });
                recordBoundedReplay(next.processedTxs, `KAS:${String(r.txid).toLowerCase()}:${voutIdx}`, maxProcessedTxs);
              }
            });
          }
        } else if (r.status === 'rejected_pre_broadcast') {
          const nextStatus = isPermanentInputFault(r.error) ? 'quarantined' : 'available';
          for (const inp of r.inputs || []) {
            if (next.kasUtxos[inp.key]) next.kasUtxos[inp.key].status = nextStatus;
          }
        }
      }

      if (r.type === 'xmr_frost_payout' || r.type === 'xmr_frost_sweep') {
        if (!next.xmrOutputs) next.xmrOutputs = {};
        if (r.status === 'submitted' || r.status === 'confirmed') {
          for (const inp of r.inputs || []) {
            if (next.xmrOutputs[inp.key]) next.xmrOutputs[inp.key].status = 'spent';
          }
          const changeOutputs = Array.isArray(r.outputMeta) ? r.outputMeta : (Array.isArray(r.outputs) ? r.outputs : []);
          if (r.txid && changeOutputs.length > 0) {
            changeOutputs.forEach((out, idx) => {
              const voutIdx = out.vout !== undefined ? Number(out.vout) : idx;
              const val = BigInt(out.valuePiconero || '0');
              if (out.isChange && val > 0n) {
                const gIdx = out.globalIndex !== undefined && out.globalIndex !== null ? out.globalIndex : null;
                recordConfirmedXmrOutput(next, {
                  txid: r.txid,
                  vout: voutIdx,
                  globalIndex: gIdx,
                  amountPiconero: val,
                  outPubKeyHex: out.outPubKeyHex || '',
                  txPubKeyHex: out.txPubKeyHex || '',
                  subaddrMajor: out.subaddrMajor ?? 0,
                  subaddrMinor: out.subaddrMinor ?? 0,
                  commitmentMaskHex: out.commitmentMaskHex || null,
                  commitmentHex: out.commitmentHex || null,
                  blockHeight: r.blockHeight || 0,
                  status: gIdx !== null ? 'available' : 'awaiting_maturity',
                });
                recordBoundedReplay(next.processedTxs, `XMR:${String(r.txid).toLowerCase()}:${voutIdx}`, maxProcessedTxs);
              }
            });
          }
        } else if (r.status === 'rejected_pre_broadcast') {
          const nextStatus = isPermanentInputFault(r.error) ? 'quarantined' : 'available';
          for (const inp of r.inputs || []) {
            if (next.xmrOutputs[inp.key]) next.xmrOutputs[inp.key].status = nextStatus;
          }
        }
      }
    }
    return next;
  }

  return { state, outputs, intents, applyIntentResults };
}

module.exports = {
  canonicalStringify,
  extractRawEd25519PubHex,
  doesPubKeyOwnTrader,
  verifySignedExecutableSolverQuote,
  createInitialState,
  processRound,
  getBalance,
};
