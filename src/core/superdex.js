'use strict';

const { ed25519 } = require('@noble/curves/ed25519.js');
const { toBigInt } = require('./amounts');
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
} = require('./vaults');
const { verifyPayChannelClaim } = require('../chains/tx-codecs');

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
    vaultAddresses: { ...vaultAddresses },
    vaultScriptPubKeyHex: vaultScriptPubKeyHex ? vaultScriptPubKeyHex.toLowerCase() : null,
    vaultLtcScriptPubKeyHex: vaultLtcScriptPubKeyHex ? vaultLtcScriptPubKeyHex.toLowerCase() : null,
    vaultAdaAddressHex: vaultAdaAddressHex ? vaultAdaAddressHex.toLowerCase() : null,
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
    payChannels: {},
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

  if (input.signatureHex || config.requireUserSignatures) {
    if (!input.signatureHex || !input.publicKeyHex) {
      return { ok: false, error: 'missing_user_signature' };
    }
    try {
      const { signatureHex, ...unsigned } = input;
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

  // Pause new deposits during Heir opt-out window or Last Will wind-down
  if ((state.heir && state.heir.status !== 'cancelled') || state.lastWillActive) {
    if (senderAddr) {
      emitOutboundPayoutOrDelay(state, config, intents, outputs, {
        asset,
        destChain: chain,
        destAddr: senderAddr,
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
    if (senderAddr) {
      emitOutboundPayoutOrDelay(state, config, intents, outputs, {
        asset,
        destChain: chain,
        destAddr: senderAddr,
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

  // Prefer inline L1 memo; fall back to one-time pre-registered hpws deposit intent for memo-less wallets (BTC/LTC/NEAR)
  let parsed = parseSuperDexMemo(memo);
  if (!parsed && senderAddr && state.depositIntents) {
    const intentKey = `${chain}:${senderAddr}`;
    const reg = state.depositIntents[intentKey];
    if (reg && Number(reg.expiresAtRound) >= state.lastRound) {
      parsed = parseSuperDexMemo(reg.memo);
      if (parsed) {
        delete state.depositIntents[intentKey];
      }
    }
  }
  if (!parsed) {
    const owner = senderAddr || `l1:${chain}:${txid}`;
    creditBalance(state, owner, asset, amount);
    outputs.push({ type: 'deposit_credited', txid, owner, asset, amount: amount.toString() });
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
      if (senderAddr) {
        emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset,
          destChain: chain,
          destAddr: senderAddr,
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
        trader: senderAddr || `l1:${txid}`,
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
        refundAddr: senderAddr,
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
      trader: senderAddr || `l1:${txid}`,
      inputAsset: asset,
      outputAsset: parsed.outAsset,
      route: parsed.route || null,
      amountIn: amount,
      minOut: parsed.minOut,
      useBalance: false,
      maxHops,
    });

    if (!swapRes.ok) {
      if (senderAddr) {
        emitOutboundPayoutOrDelay(state, config, intents, outputs, {
          asset,
          destChain: chain,
          destAddr: senderAddr,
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
    if (swapRes.amountInRemaining > 0n && senderAddr) {
      emitOutboundPayoutOrDelay(state, config, intents, outputs, {
        asset,
        destChain: chain,
        destAddr: senderAddr,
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
      trader: senderAddr,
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

    // Sweep account-based chain vaults (tokens first so native gas coins pay L1 fees before sweeping)
    const acctAssets = Object.entries(state.vaultTotals)
      .filter(([asset]) => asset !== 'BTC' && asset !== 'LTC' && asset !== 'ADA')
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
  if (!state.depositIntents) state.depositIntents = {};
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
      if (input.action === 'fund_via_paychannel') {
        const ch = state.payChannels[input.channelIdHex];
        if (!ch) throw new Error('unknown_paychannel');
        const claimAmt = toBigInt(input.amountDrops, 'amountDrops');
        const capacity = BigInt(ch.capacityAtomic);
        const prevCredited = BigInt(ch.creditedAtomic);
        if (claimAmt <= prevCredited) throw new Error('claim_not_monotonic');
        if (claimAmt > capacity) throw new Error('claim_exceeds_channel_capacity');

        const sigOk = verifyPayChannelClaim({
          channelIdHex: ch.channelIdHex,
          amountDrops: claimAmt,
          signatureHex: input.signatureHexClaim || input.claimSignatureHex,
          publicKeyHex: ch.publicKeyHex,
        });
        if (!sigOk) throw new Error('invalid_paychannel_claim_signature');

        const delta = claimAmt - prevCredited;
        ch.creditedAtomic = claimAmt.toString();
        ch.lastSignatureHex = input.signatureHexClaim || input.claimSignatureHex;
        adjustVaultTotal(state, ch.asset, delta);
        creditBalance(state, ch.trader, ch.asset, delta);

        // Emit on-ledger PayChannelClaim intent to sweep channel funds safely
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

        outputs.push({
          type: 'paychannel_funded',
          trader: ch.trader,
          asset: ch.asset,
          delta: delta.toString(),
          totalClaimed: claimAmt.toString(),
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
        if (!senderAddr || senderAddr.length < 2 || senderAddr.length > 130) throw new Error('invalid_sender_addr');
        const parsedMemo = parseSuperDexMemo(memo);
        if (!parsedMemo) throw new Error('invalid_superdex_memo');
        const ttl = Math.min(5000, Math.max(5, Number(input.ttlRounds ?? 500)));
        const key = `${chain}:${senderAddr}`;
        // Prune expired and enforce bounded map size
        for (const [k, entry] of Object.entries(state.depositIntents)) {
          if (Number(entry?.expiresAtRound || 0) < state.lastRound) delete state.depositIntents[k];
        }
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
