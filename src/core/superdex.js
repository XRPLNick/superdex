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
} = require('./vaults');
const { decodeMoneroAddress } = require('../chains/monero');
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

function recordBoundedReplay(list, key, maxEntries) {
  if (list.includes(key)) return false;
  list.push(key);
  while (list.length > maxEntries) list.shift();
  return true;
}

function createInitialState(config = {}, {
  vaultAddresses = {},
  vaultScriptPubKeyHex = null,
  vaultLtcScriptPubKeyHex = null,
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
    vaultAdaAddressHex: vaultAdaAddressHex ? vaultAdaAddressHex.toLowerCase() : null,
    xmrSubaddressPool: { ...xmrSubaddressPool },
    signerList: signerList ? { ...signerList } : null,
    vaultTotals: {},
    balances: {},
    lockedBalances: {},
    treasuryBalances: {},
    orderbooks: {},
    pools: {},
    streamingSwaps: [],
    pendingDeposits: {},
    depositIntents: {},
    btcUtxos: {},
    ltcUtxos: {},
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
    processedNonces: [],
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

function verifySignedUserAction(state, config, input) {
  // Replay protection via per-user monotonic nonce + bounded processedNonces window
  if (input.nonce !== undefined && input.nonce !== null) {
    const nonceNum = Number(input.nonce);
    if (!Number.isSafeInteger(nonceNum) || nonceNum <= 0) {
      return { ok: false, error: 'invalid_nonce' };
    }
    const prev = state.userNonces[input.trader] || 0;
    if (nonceNum <= prev) {
      return { ok: false, error: 'replayed_or_stale_nonce' };
    }
    const replayKey = `${input.trader}:${nonceNum}`;
    const maxNonces = config.maxProcessedNonces ?? 10000;
    if (!recordBoundedReplay(state.processedNonces, replayKey, maxNonces)) {
      return { ok: false, error: 'duplicate_nonce' };
    }
    state.userNonces[input.trader] = nonceNum;
  }

  const isHpAuthEverlink =
    input._hpAuthenticated === true &&
    typeof input._hpUserPubKey === 'string' &&
    input._hpUserPubKey.length > 0 &&
    (input.action === 'everlink_claim' || input.action === 'ilp_prepare');

  if (!isHpAuthEverlink && (input.signatureHex || config.requireUserSignatures)) {
    if (!input.signatureHex || !input.publicKeyHex) {
      return { ok: false, error: 'missing_user_signature' };
    }
    try {
      const { signatureHex, _hpAuthenticated, _hpUserPubKey, _everlinkWire, ...unsigned } = input;
      const msg = Buffer.from(canonicalStringify(unsigned), 'utf8');
      const sig = Buffer.from(signatureHex, 'hex');
      const pub = Buffer.from(input.publicKeyHex, 'hex');
      if (!ed25519.verify(sig, msg, pub)) {
        return { ok: false, error: 'invalid_user_signature' };
      }
    } catch {
      return { ok: false, error: 'invalid_user_signature' };
    }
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

  const chain = destChain || chainForAsset(config, asset);
  const inHeirOptOut = state.heir && state.heir.status === 'notice_period';
  const bypass = bypassCircuitBreaker || inHeirOptOut || state.lastWillActive;

  const velocity = checkAndRecordOutflow(state, config, asset, amt, timestampMs, {
    bypassCircuitBreaker: bypass,
  });

  if (!velocity.allowed) {
    const queued = {
      id: makeIntentId(state, 'delay'),
      asset,
      destChain: chain,
      destAddr,
      amount: amt.toString(),
      reason,
      trader,
      queuedAtMs: timestampMs,
    };
    state.delayedWithdrawals.push(queued);
    outputs.push({
      type: 'circuit_breaker_queued',
      id: queued.id,
      asset,
      amount: amt.toString(),
      destChain: chain,
      destAddr,
      reason: velocity.reason,
      effectiveLimit: velocity.effectiveLimit,
    });
    return { emitted: false, queued: true, id: queued.id };
  }

  if (chain === 'BTC') {
    const sel = selectBtcUtxosForPayout(state, config, {
      recipientAddress: destAddr,
      amountSats: amt,
    });
    if (!sel.ok) {
      // Queue if UTXO shards are currently locked in-flight
      const queued = {
        id: makeIntentId(state, 'delay-btc'),
        asset,
        destChain: 'BTC',
        destAddr,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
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
      destAddr,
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
      recipientAddress: destAddr,
      amountLovelace: amt,
    });
    if (!sel.ok) {
      const queued = {
        id: makeIntentId(state, 'delay-ada'),
        asset,
        destChain: 'ADA',
        destAddr,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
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
      destAddr,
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
      recipientAddress: destAddr,
      amountSats: amt,
    });
    if (!sel.ok) {
      const queued = {
        id: makeIntentId(state, 'delay-ltc'),
        asset: 'LTC',
        destChain: 'LTC',
        destAddr,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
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
      destAddr,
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
      recipientAddress: destAddr,
      amountPiconero: amt,
    });
    if (!sel.ok) {
      const queued = {
        id: makeIntentId(state, 'delay-xmr'),
        asset: 'XMR',
        destChain: 'XMR',
        destAddr,
        amount: amt.toString(),
        reason: `${reason}:${sel.error}`,
        trader,
        queuedAtMs: timestampMs,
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
      destAddr,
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

  if (alreadyAccountedInVault) {
    adjustVaultTotal(state, asset, -amt);
  }
  const assetCfg = config?.assets?.[asset] || {};
  const typeByChain = {
    XAH: 'xahau_payment',
    XRP: 'xrpl_payment',
    XLM: 'stellar_payment',
    SOL: 'solana_payment',
    ALGO: 'algorand_payment',
    NEAR: 'near_payment',
  };
  const intent = {
    id: makeIntentId(state, `${chain.toLowerCase()}-pay`),
    type: typeByChain[chain] || 'l1_payment',
    chain,
    asset,
    onChainCode: assetCfg.onChainCode || asset,
    issuer: assetCfg.issuer || null,
    mint: assetCfg.mint || null,
    tokenProgram: assetCfg.tokenProgram || null,
    asaId: assetCfg.asaId ?? null,
    tokenContract: assetCfg.tokenContract || null,
    decimals: assetCfg.decimals ?? null,
    destAddr,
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

  // Enforce configured issuer / mint / ASA ID / tokenContract match so spoofed tokens can never credit
  const assetCfg = config?.assets?.[asset] || null;
  if (assetCfg?.issuer && dep.issuer !== assetCfg.issuer) {
    outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'iou_issuer_mismatch' });
    return;
  }
  if (assetCfg?.mint && dep.mint && dep.mint !== assetCfg.mint) {
    outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'spl_mint_mismatch' });
    return;
  }
  if (assetCfg?.asaId !== undefined && assetCfg?.asaId !== null && dep.asaId !== undefined && dep.asaId !== null && String(dep.asaId) !== String(assetCfg.asaId)) {
    outputs.push({ type: 'deposit_rejected', txid, asset, reason: 'asa_id_mismatch' });
    return;
  }
  if (assetCfg?.tokenContract && dep.tokenContract && dep.tokenContract !== assetCfg.tokenContract) {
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

  // For Cardano deposits, verify exact vault enterprise address match before accepting!
  if (chain === 'ADA') {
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
    });
    // Ignore already-tracked UTXOs (e.g., vault self-change outputs re-observed once mined)
    if (!addedAda) return;
  }

  // For Monero RingCT deposits, record owned stealth enote (ignoring already-tracked self-change enotes)
  if (chain === 'XMR') {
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
    if (!addedXmr) return;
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

  // Pause new deposits during Heir opt-out window or Last Will wind-down
  if ((state.heir && state.heir.status !== 'cancelled') || state.lastWillActive) {
    if (effectiveSender) {
      emitOutboundPayoutOrDelay(state, config, intents, outputs, {
        asset,
        destChain: chain,
        destAddr: effectiveSender,
        amount,
        timestampMs: round.timestampMs,
        reason: 'refund_winddown_active',
        bypassCircuitBreaker: true,
        alreadyAccountedInVault: false,
      });
    }
    outputs.push({ type: 'deposit_refunded', txid, asset, amount: amount.toString(), reason: 'winddown_active' });
    return;
  }

  // Enforce hard maxVaultTvl cap (refund excess without inflating vault risk)
  const capCheck = checkVaultDepositCap(state, config, asset, amount);
  if (!capCheck.allowed) {
    if (effectiveSender) {
      emitOutboundPayoutOrDelay(state, config, intents, outputs, {
        asset,
        destChain: chain,
        destAddr: effectiveSender,
        amount,
        timestampMs: round.timestampMs,
        reason: 'refund_max_vault_tvl_exceeded',
        bypassCircuitBreaker: true,
        alreadyAccountedInVault: false,
      });
    }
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

  if (parsed.action === 'SWAP') {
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
      if (refundTarget) {
        emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset,
          destChain: chain,
          destAddr: refundTarget,
          amount,
          timestampMs: round.timestampMs,
          reason: 'refund_unsupported_pair',
          bypassCircuitBreaker: true,
          alreadyAccountedInVault: true,
        });
      }
      outputs.push({ type: 'swap_refunded', txid, reason: 'unsupported_pair' });
      return;
    }

    if (parsed.slices > 1) {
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
      if (refundTarget) {
        emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset,
          destChain: chain,
          destAddr: refundTarget,
          amount,
          timestampMs: round.timestampMs,
          reason: `refund_${swapRes.error}`,
          bypassCircuitBreaker: true,
          alreadyAccountedInVault: true,
        });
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
    if (swapRes.amountInRemaining > 0n && refundTarget) {
      emitOutboundPayoutOrDelay(state, config, intents, outputs, {
        asset,
        destChain: chain,
        destAddr: refundTarget,
        amount: swapRes.amountInRemaining,
        timestampMs: round.timestampMs,
        reason: 'swap_unfilled_remainder_refund',
        bypassCircuitBreaker: true,
        alreadyAccountedInVault: true,
      });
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

function runEvrSelfFunding(state, config, intents, outputs) {
  const renewalThreshold = Number(config.leaseRenewalThresholdLedgers ?? 7200);
  const costEvr = toBigInt(config.leaseRenewalCostEvrAtomic || '5000000', 'leaseRenewalCostEvrAtomic');
  const leases = Object.values(state.nodeLeases || {})
    .filter((l) => Number(l.remainingLedgers) < renewalThreshold)
    .sort((a, b) => Number(a.remainingLedgers) - Number(b.remainingLedgers) || (a.nodeId < b.nodeId ? -1 : 1));

  if (leases.length === 0) return;

  // Convert non-EVR treasury fees into EVR via internal EVR/XAH pool if available
  const evrPool = state.pools['EVR/XAH'];
  const xahTreasury = BigInt(state.treasuryBalances.XAH || '0');
  if (evrPool && BigInt(state.treasuryBalances.EVR || '0') < costEvr * BigInt(leases.length) && xahTreasury > 0n) {
    const swap = executeHybridSwap(state, config, {
      trader: '__treasury__',
      pair: 'EVR/XAH',
      takerSide: 'buy',
      amountIn: xahTreasury,
      minOut: 1n,
      useBalance: false,
    });
    if (swap.ok) {
      state.treasuryBalances.XAH = (xahTreasury - swap.amountInUsed).toString();
      state.treasuryBalances.EVR = (BigInt(state.treasuryBalances.EVR || '0') + swap.amountOut).toString();
      outputs.push({
        type: 'treasury_converted_to_evr',
        xahSpent: swap.amountInUsed.toString(),
        evrAcquired: swap.amountOut.toString(),
      });
    }
  }

  for (const lease of leases) {
    const availEvr = BigInt(state.treasuryBalances.EVR || '0');
    if (availEvr < costEvr) break;
    state.treasuryBalances.EVR = (availEvr - costEvr).toString();
    adjustVaultTotal(state, 'EVR', -costEvr);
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

    // Abort & refund any in-flight streaming swaps before sweeping
    for (const s of state.streamingSwaps) {
      const rem = BigInt(s.remainingIn);
      if (rem > 0n && !s.fundedFromVault) creditBalance(state, s.trader, s.inputAsset, rem);
    }
    state.streamingSwaps = [];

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

    // Sweep account-based chain vaults (tokens first so native gas coins pay L1 fees before sweeping)
    const acctAssets = Object.entries(state.vaultTotals)
      .filter(([asset]) => asset !== 'BTC' && asset !== 'LTC' && asset !== 'ADA' && asset !== 'XMR')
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
  if (!state.xmrOutputs) state.xmrOutputs = {};
  if (!state.xmrSubaddressPool) state.xmrSubaddressPool = {};
  if (!state.nextXmrSubaddrMinor) state.nextXmrSubaddrMinor = 1;
  if (!state.depositIntents) state.depositIntents = {};
  if (!state.ilpStreams) state.ilpStreams = {};
  if (!state.everlinkPeers) state.everlinkPeers = {};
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
      const txKey = `${obs.chain}:${obs.txid}:${obs.vout ?? 0}`;
      if (state.processedTxs.includes(txKey)) continue;

      const requiredConfs = getRequiredConfirmations(config, obs.chain, obs.amountAtomic);
      const confs = Number(obs.confirmations ?? 0);

      if (confs < requiredConfs) {
        state.pendingDeposits[txKey] = {
          ...obs,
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
      recordBoundedReplay(state.processedTxs, txKey, maxProcessedTxs);
      handleConfirmedDeposit(state, config, intents, outputs, obs, round);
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
      state.payChannels[obs.channelIdHex] = {
        channelIdHex: obs.channelIdHex,
        chain: obs.chain || 'XAH',
        asset: obs.asset || (obs.chain === 'XRP' ? 'XRP' : 'XAH'),
        trader: obs.trader,
        account: obs.account,
        publicKeyHex: obs.publicKeyHex,
        capacityAtomic: toBigInt(obs.capacityAtomic, 'capacityAtomic').toString(),
        creditedAtomic: existing.creditedAtomic || '0',
        sweptOnLedgerAtomic: existing.sweptOnLedgerAtomic || '0',
        boundPeerKey: existing.boundPeerKey || null,
        lastSignatureHex: existing.lastSignatureHex || null,
        expirationMs: obs.expirationMs || null,
      };
    } else if (obs.type === 'propose_heir') {
      // Quorum-voted successor cluster handover ONLY — zero code hot-swap!
      if (!state.heir || state.heir.status === 'cancelled') {
        const noticeMs = Number(config.heirNoticeWindowMs ?? 604800000); // 7 days
        state.heir = {
          heirClusterId: obs.heirClusterId,
          heirPubKeyHex: obs.heirPubKeyHex,
          vaultAddresses: { ...(obs.vaultAddresses || {}) },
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

    try {
      if (input.action === 'fund_via_paychannel' || input.action === 'everlink_claim') {
        const isEverlink = input.action === 'everlink_claim';
        const rawChId = String(input.channelIdHex || input.ch || '').trim();
        const chKey = state.payChannels[rawChId]
          ? rawChId
          : Object.keys(state.payChannels).find((k) => k.toLowerCase() === rawChId.toLowerCase());
        const ch = chKey ? state.payChannels[chKey] : null;
        if (!ch) throw new Error('unknown_paychannel');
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
        const destChain = String(input.destChain || chainForAsset(config, outputAsset)).trim().toUpperCase();
        if (!SUPPORTED_CHAINS.includes(destChain)) throw new Error(`unsupported_chain:${destChain}`);
        const creditInternal = Boolean(input.creditInternal);
        const destAddr = String(input.destAddr || '').trim();
        if (!creditInternal && (!destAddr || destAddr.length < 2 || destAddr.length > 130)) {
          throw new Error('invalid_ilp_dest_addr');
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

        // Prune zero-accrual expired or closed streams to keep state bounded without losing funds
        for (const [sid, s] of Object.entries(state.ilpStreams)) {
          const isStale = s.status === 'closed' || Number(s.expiresAtRound || 0) < state.lastRound;
          if (isStale && BigInt(s.accruedOutAtomic || '0') === 0n && sid !== sessionId) {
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
      } else if (input.action === 'add_liquidity') {
        const res = addLiquidity(state, {
          owner: input.trader,
          pair: input.pair,
          baseAmount: input.baseAmount,
          quoteAmount: input.quoteAmount,
        });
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
        const amt = toBigInt(input.amount, 'withdrawAmount');
        debitBalance(state, input.trader, input.asset, amt);
        const res = emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset: input.asset,
          destChain: input.destChain,
          destAddr: input.destAddr,
          amount: amt,
          timestampMs: round.timestampMs,
          reason: 'user_withdrawal',
          trader: input.trader,
          alreadyAccountedInVault: true,
        });
        outputs.push({
          type: res.emitted ? 'withdrawal_emitted' : 'withdrawal_delayed',
          trader: input.trader,
          asset: input.asset,
          amount: amt.toString(),
          destAddr: input.destAddr,
        });
      } else {
        outputs.push({ type: 'action_rejected', action: input.action, error: 'unsupported_action' });
      }
    } catch (err) {
      outputs.push({ type: 'action_rejected', action: input.action, trader: input.trader, error: err.message });
    }
  }

  // 4. Advance active streaming sub-swaps for this round
  const finishedStreams = tickStreamingSwaps(state, config, state.lastRound);
  for (const s of finishedStreams) {
    const totalOut = BigInt(s.totalOut);
    const remIn = BigInt(s.remainingIn);
    if (totalOut > 0n) {
      if (s.destAddr) {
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
      } else {
        creditBalance(state, s.trader, s.outputAsset, totalOut);
      }
    }
    if (remIn > 0n) {
      if (s.fundedFromVault && s.refundAddr) {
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

  // 5. Release delayed withdrawals if trailing-1h velocity window capacity freed up
  const stillDelayed = [];
  for (const d of state.delayedWithdrawals) {
    const check = checkAndRecordOutflow(state, config, d.asset, d.amount, round.timestampMs, {
      bypassCircuitBreaker: Boolean(state.heir?.status === 'notice_period' || state.lastWillActive),
    });
    if (!check.allowed) {
      stillDelayed.push(d);
      continue;
    }
    // Emit directly bypassing duplicate velocity recording since we just recorded it
    const res = emitOutboundPayoutOrDelay(state, config, intents, outputs, {
      asset: d.asset,
      destChain: d.destChain,
      destAddr: d.destAddr,
      amount: d.amount,
      timestampMs: round.timestampMs,
      reason: `delayed_release:${d.reason}`,
      trader: d.trader,
      bypassCircuitBreaker: true,
      alreadyAccountedInVault: true,
    });
    if (res.emitted) {
      outputs.push({ type: 'delayed_withdrawal_released', id: d.id, asset: d.asset, amount: d.amount });
    } else {
      stillDelayed.push(d);
    }
  }
  state.delayedWithdrawals = stillDelayed;

  // 6. Self-funding EVR hosting lease renewal
  runEvrSelfFunding(state, config, intents, outputs);

  // 7. 7-day opt-out Heir succession & active Last Will wind-down
  finalizeHeirOrLastWill(state, config, intents, outputs, round);

  function applyIntentResults(postRoundState, intentResults = []) {
    const next = cloneState(postRoundState);
    for (const r of intentResults) {
      next.submittedIntents[r.intentId] = {
        status: r.status,
        txid: r.txid || null,
        error: r.error || null,
        round: next.lastRound,
      };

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
          // Only reclaim UTXOs if signing/validation failed strictly BEFORE broadcast
          for (const inp of r.inputs || []) {
            if (next.btcUtxos[inp.key]) next.btcUtxos[inp.key].status = 'available';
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
          for (const inp of r.inputs || []) {
            if (next.ltcUtxos[inp.key]) next.ltcUtxos[inp.key].status = 'available';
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
          for (const inp of r.inputs || []) {
            if (next.adaUtxos[inp.key]) next.adaUtxos[inp.key].status = 'available';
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
          for (const inp of r.inputs || []) {
            if (next.xmrOutputs[inp.key]) next.xmrOutputs[inp.key].status = 'available';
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
  createInitialState,
  processRound,
  getBalance,
};
