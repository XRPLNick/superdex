'use strict';

const { toBigInt } = require('./amounts');
const {
  scriptPubKeyFromTaprootAddress,
  scriptPubKeyFromAddress,
  decodeSegwitBech32Address,
} = require('../chains/bitcoin-taproot');
const {
  rawAddressBytesFromCardanoBech32,
  estimateCardanoFeeLovelace,
} = require('../chains/cardano');
const {
  decodeMoneroAddress,
  estimateMoneroFeePiconero,
} = require('../chains/monero');
const {
  isValidZcashAddress,
  isValidDashAddress,
  isValidDogecoinAddress,
} = require('../chains/zcash-dash');
const { isValidCosmosAddress } = require('../chains/cosmos');
const { isValidSolanaAddress } = require('../chains/solana');
const { isValidAlgorandAddress } = require('../chains/algorand');
const { isValidNearAccountId } = require('../chains/near');
const { decodeClassicAddress, decodeStellarPublicKey } = require('../chains/tx-codecs');
const { isValidKaspaAddress, kaspaScriptPubKeyFromAddress } = require('../chains/kaspa');
const { isValidPolkadotAddress } = require('../chains/polkadot');

const ONE_HOUR_MS = 3600 * 1000;
const SUPPORTED_CHAINS = [
  'BTC', 'LTC', 'XMR', 'ZEC', 'DASH', 'SOL', 'ALGO', 'NEAR', 'ADA', 'XRP', 'XAH', 'XLM',
  'ETH', 'HBAR', 'XDC', 'XPR', 'DOGE', 'AVAX', 'CC', 'SUI', 'ATOM', 'DOT', 'FLR', 'NIGHT', 'VET', 'KAS', 'IOTA',
];

/**
 * Resolves an on-ledger asset code / mint / ASA ID / issuer to the canonical SuperDex
 * asset symbol in `config.assets` (e.g., on-chain XRPL `"USDC"` -> `"USDC_XRP"`,
 * Solana SPL mint `EPjFWdd5...` -> `"USDC_SOL"`, Algorand ASA `31566704` -> `"USDC_ALGO"`).
 */
function resolveConfiguredAsset(config, chain, onChainCodeOrMint, issuer = null) {
  const assets = config?.assets || {};
  const needle = String(onChainCodeOrMint || '').trim();
  if (!needle) return null;
  const normChain = String(chain || '').toUpperCase();
  const depHasIssuer = Boolean(issuer);
  for (const [assetKey, cfg] of Object.entries(assets)) {
    if (!cfg || String(cfg.chain || assetKey).toUpperCase() !== normChain) continue;
    const cfgHasIssuer = Boolean(cfg.issuer);
    if (cfgHasIssuer !== depHasIssuer) continue;
    if (cfgHasIssuer && cfg.issuer !== issuer) continue;
    if (
      assetKey === needle ||
      (cfg.onChainCode && cfg.onChainCode === needle) ||
      (cfg.mint && cfg.mint === needle) ||
      (cfg.tokenContract && String(cfg.tokenContract).toLowerCase() === needle.toLowerCase()) ||
      (cfg.asaId !== undefined && cfg.asaId !== null && String(cfg.asaId) === needle)
    ) {
      return assetKey;
    }
  }
  return null;
}

/**
 * Compact SuperDex L1 Memo Grammar (case-preserving for Base58/StrKey/Bech32/NEAR addresses):
 * - Cross-chain swap:
 *     SDEX1:SWAP:<OUT_ASSET|PATH>:<DEST_CHAIN>:<DEST_ADDR>:<MIN_OUT_ATOMIC>[:<SLICES>]
 * - Zero-prefund JIT RFQ cross-chain swap:
 *     SDEX1:RFQ:<OUT_ASSET>:<DEST_CHAIN>:<DEST_ADDR>:<MIN_OUT_ATOMIC>[:<TTL_ROUNDS>]
 * - Solver direct L1 delivery proof binding (always <= 28 bytes for Stellar MEMO_TEXT):
 *     SDEX1:FILL:<INTENT_ID>
 * - Credit internal trading balance (for zero-gas hpws CLOB orders / LPing):
 *     SDEX1:CREDIT:<TRADER_ID>
 */
function buildRfqFillMemo(intentId) {
  const clean = String(intentId || '').trim();
  if (!/^[0-9a-zA-Z_-]{3,40}$/.test(clean)) {
    throw new Error(`Invalid intentId for RFQ fill memo: ${intentId}`);
  }
  return `SDEX1:FILL:${clean}`;
}

function isValidChainAddress(chain, address) {
  const normChain = String(chain || '').toUpperCase();
  const addr = String(address || '').trim();
  if (!addr || addr.length < 2 || addr.length > 160) return false;
  try {
    if (normChain === 'BTC') {
      const dec = decodeSegwitBech32Address(addr);
      return dec.hrp === 'bc' || dec.hrp === 'tb' || dec.hrp === 'bcrt';
    }
    if (normChain === 'LTC') {
      const dec = decodeSegwitBech32Address(addr);
      return dec.hrp === 'ltc' || dec.hrp === 'tltc' || dec.hrp === 'rltc';
    }
    if (normChain === 'XMR') {
      decodeMoneroAddress(addr);
      return true;
    }
    if (normChain === 'ZEC') {
      return isValidZcashAddress(addr);
    }
    if (normChain === 'DASH') {
      return isValidDashAddress(addr);
    }
    if (normChain === 'ADA') {
      rawAddressBytesFromCardanoBech32(addr);
      return true;
    }
    if (normChain === 'SOL') {
      return isValidSolanaAddress(addr);
    }
    if (normChain === 'ALGO') {
      return isValidAlgorandAddress(addr);
    }
    if (normChain === 'NEAR') {
      return isValidNearAccountId(addr);
    }
    if (normChain === 'XRP' || normChain === 'XAH') {
      decodeClassicAddress(addr);
      return true;
    }
    if (normChain === 'XLM') {
      decodeStellarPublicKey(addr);
      return true;
    }
    if (normChain === 'ETH' || normChain === 'AVAX' || normChain === 'FLR' || normChain === 'VET') {
      return /^0x[0-9a-fA-F]{40}$/.test(addr);
    }
    if (normChain === 'XDC') {
      return /^(?:xdc|0x)[0-9a-fA-F]{40}$/.test(addr);
    }
    if (normChain === 'HBAR') {
      return /^0\.0\.[1-9]\d{0,11}$/.test(addr) || /^0x[0-9a-fA-F]{40}$/.test(addr);
    }
    if (normChain === 'XPR') {
      return /^[a-z1-5](?:[a-z1-5.]{0,10}[a-z1-5])?$/.test(addr) && !addr.includes('..');
    }
    if (normChain === 'DOGE') {
      return isValidDogecoinAddress(addr);
    }
    if (normChain === 'CC') {
      return /^[a-zA-Z0-9._-]{1,64}::[0-9a-fA-F]{64,72}$/.test(addr);
    }
    if (normChain === 'SUI') {
      return /^0x[0-9a-fA-F]{64}$/.test(addr);
    }
    if (normChain === 'ATOM') {
      return isValidCosmosAddress(addr, 'cosmos');
    }
    if (normChain === 'DOT') {
      return isValidPolkadotAddress(addr);
    }
    if (normChain === 'NIGHT') {
      // Only Cardano Shelley/Enterprise addresses are currently verifiable on-chain until Midnight L1 RPC launches
      rawAddressBytesFromCardanoBech32(addr);
      return true;
    }
    if (normChain === 'KAS') {
      return isValidKaspaAddress(addr);
    }
    if (normChain === 'IOTA') {
      // Require 32-byte 0x hex Move address matching normalizeMoveAddress (avoid Phase-2 crash on iota1...)
      return /^0x[0-9a-fA-F]{64}$/.test(addr);
    }
    return false;
  } catch {
    return false;
  }
}

const CASE_SENSITIVE_TXID_CHAINS = new Set(['SOL', 'ALGO', 'NEAR', 'SUI', 'IOTA', 'CC']);

function normalizeChainTxid(chain, txid) {
  const normChain = String(chain || '').toUpperCase();
  const raw = String(txid || '').trim();
  if (!raw) return '';
  return CASE_SENSITIVE_TXID_CHAINS.has(normChain) ? raw : raw.toLowerCase();
}

function parseSuperDexMemo(memo) {
  if (typeof memo !== 'string') return null;
  const trimmed = memo.trim();
  if (!trimmed.startsWith('SDEX1:')) return null;
  const parts = trimmed.split(':');
  const action = parts[1];

  if (action === 'CREDIT') {
    if (parts.length !== 3 || !/^[0-9a-zA-Z_-]{2,128}$/.test(parts[2])) return null;
    return { action: 'CREDIT', trader: parts[2] };
  }

  if (action === 'FILL') {
    if (parts.length !== 3 || !/^[0-9a-zA-Z_-]{3,40}$/.test(parts[2])) return null;
    return { action: 'FILL', intentId: parts[2] };
  }

  if (action === 'RFQ') {
    if (parts.length < 6) return null;
    const rawOutAsset = parts[2];
    const destChain = parts[3];
    const actMatch = /^([A-Z0-9_]{2,16})(\+ACT)?$/.exec(rawOutAsset);
    if (!actMatch) return null;
    const outAsset = actMatch[1];
    const activateXahAccount = Boolean(actMatch[2]);
    if (!SUPPORTED_CHAINS.includes(destChain)) return null;
    if (activateXahAccount && destChain !== 'XAH') return null;
    const addrSegments = destChain === 'CC' ? 3 : destChain === 'KAS' ? 2 : 1;
    const minParts = 4 + addrSegments + 1;
    const maxParts = 4 + addrSegments + 2;
    if (parts.length < minParts || parts.length > maxParts) return null;
    const destAddr = parts.slice(4, 4 + addrSegments).join(':');
    const minOutStr = parts[4 + addrSegments];
    const ttlStr = parts[4 + addrSegments + 1];
    if (!destAddr || destAddr.length < 2 || destAddr.length > 160) return null;
    if (!/^\d+$/.test(minOutStr)) return null;
    const minOut = BigInt(minOutStr);
    if (minOut <= 0n) return null;
    let ttlRounds = null;
    if (ttlStr !== undefined) {
      if (!/^\d+$/.test(ttlStr)) return null;
      ttlRounds = Number(ttlStr);
      if (!Number.isSafeInteger(ttlRounds) || ttlRounds < 5 || ttlRounds > 5000) return null;
    }
    return {
      action: 'RFQ',
      outAsset,
      destChain,
      destAddr,
      minOut,
      ttlRounds,
      ...(activateXahAccount ? { activateXahAccount: true } : {}),
    };
  }

  if (action === 'SWAP') {
    if (parts.length < 6) return null;
    const rawOutOrPathWithFlag = parts[2];
    const destChain = parts[3];
    const activateXahAccount = rawOutOrPathWithFlag.endsWith('+ACT');
    const rawOutOrPath = activateXahAccount ? rawOutOrPathWithFlag.slice(0, -4) : rawOutOrPathWithFlag;
    let outAsset = null;
    let route = null;
    if (/^[A-Z0-9_]{2,16}$/.test(rawOutOrPath)) {
      outAsset = rawOutOrPath;
    } else if (/^[A-Z0-9_]{2,16}(>[A-Z0-9_]{2,16}){1,4}$/.test(rawOutOrPath)) {
      route = rawOutOrPath.split('>');
      outAsset = route[route.length - 1];
    } else {
      return null;
    }
    if (!SUPPORTED_CHAINS.includes(destChain)) return null;
    if (activateXahAccount && destChain !== 'XAH') return null;
    const addrSegments = destChain === 'CC' ? 3 : destChain === 'KAS' ? 2 : 1;
    const minParts = 4 + addrSegments + 1;
    const maxParts = 4 + addrSegments + 2;
    if (parts.length < minParts || parts.length > maxParts) return null;
    const destAddr = parts.slice(4, 4 + addrSegments).join(':');
    const minOutStr = parts[4 + addrSegments];
    const slicesStr = parts[4 + addrSegments + 1];
    if (!destAddr || destAddr.length < 2 || destAddr.length > 160) return null;
    if (!/^\d+$/.test(minOutStr)) return null;
    let slices = 1;
    if (slicesStr !== undefined) {
      if (!/^\d+$/.test(slicesStr)) return null;
      slices = Number(slicesStr);
      if (!Number.isSafeInteger(slices) || slices < 1) return null;
    }
    return {
      action: 'SWAP',
      outAsset,
      route,
      destChain,
      destAddr,
      minOut: BigInt(minOutStr),
      slices,
      ...(activateXahAccount ? { activateXahAccount: true } : {}),
    };
  }

  return null;
}

/**
 * Strictly contract-enforced confirmation tiers.
 * Any caller-supplied `minConfirmations` is IGNORED (Fixes Sovereign Mesh Bug #5).
 */
function getRequiredConfirmations(config, chain, amountAtomic) {
  const amt = toBigInt(amountAtomic, 'amountAtomic');
  const rule = config?.confirmations?.[chain];
  if (!rule) {
    if (chain === 'BTC') return 3;
    if (chain === 'XMR') return 10;
    return 1;
  }
  const whaleThreshold = toBigInt(rule.whaleThresholdAtomic || '0', 'whaleThresholdAtomic');
  if (whaleThreshold > 0n && amt >= whaleThreshold) {
    return Math.max(1, Number(rule.whale ?? (chain === 'XMR' ? 10 : 6)));
  }
  return Math.max(1, Number(rule.standard ?? (chain === 'BTC' ? 3 : chain === 'XMR' ? 10 : 1)));
}

function getVaultTotal(state, asset) {
  return BigInt(state.vaultTotals[asset] || '0');
}

function adjustVaultTotal(state, asset, delta) {
  const cur = getVaultTotal(state, asset);
  const next = cur + toBigInt(delta, 'vaultDelta');
  if (next < 0n) {
    throw new Error(`Vault invariant violated for ${asset}: ${cur} + ${delta} < 0`);
  }
  state.vaultTotals[asset] = next.toString();
  return next;
}

/**
 * Computes sum of all on-book liabilities for `asset` (user balances + locked CLOB
 * orders + AMM pool reserves + active streaming swaps + delayed withdrawals + treasury).
 * Enables strict solvency assertion: vaultTotals[asset] >= computeTotalLiabilities(state, asset).
 */
function computeTotalLiabilities(state, asset) {
  let sum = 0n;
  for (const map of Object.values(state.balances || {})) {
    if (map[asset]) sum += BigInt(map[asset]);
  }
  for (const map of Object.values(state.lockedBalances || {})) {
    if (map[asset]) sum += BigInt(map[asset]);
  }
  for (const pool of Object.values(state.pools || {})) {
    if (pool.baseAsset === asset) sum += BigInt(pool.baseReserve || '0');
    if (pool.quoteAsset === asset) sum += BigInt(pool.quoteReserve || '0');
  }
  for (const s of state.streamingSwaps || []) {
    if (s.inputAsset === asset) sum += BigInt(s.remainingIn || '0');
    if (s.outputAsset === asset) sum += BigInt(s.totalOut || '0');
  }
  for (const d of state.delayedWithdrawals || []) {
    if (d.asset === asset && d.alreadyAccountedInVault !== false) sum += BigInt(d.amount || '0');
  }
  for (const s of Object.values(state.ilpStreams || {})) {
    if (s && !s.creditInternal && s.outputAsset === asset && s.accruedOutAtomic) {
      sum += BigInt(s.accruedOutAtomic);
    }
  }
  for (const rfq of Object.values(state.rfqIntents || {})) {
    if (!rfq || (rfq.status !== 'open' && rfq.status !== 'locked' && rfq.status !== 'delivery_submitted' && rfq.status !== 'awaiting_inbound')) continue;
    if (!rfq.fundedFromSolverInbound && rfq.inputAsset === asset) sum += BigInt(rfq.amountIn || '0');
    if (rfq.solverBondAsset === asset && rfq.solverBondAmount) sum += BigInt(rfq.solverBondAmount);
  }
  if (state.treasuryBalances?.[asset]) {
    sum += BigInt(state.treasuryBalances[asset]);
  }
  return sum;
}

function checkVaultDepositCap(state, config, asset, depositAmount) {
  const capStr = config?.assets?.[asset]?.maxVaultTvl;
  if (!capStr) return { allowed: true };
  const cap = BigInt(capStr);
  const current = getVaultTotal(state, asset);
  const amt = toBigInt(depositAmount, 'depositAmount');
  if (current + amt > cap) {
    return {
      allowed: false,
      reason: 'max_vault_tvl_exceeded',
      current: current.toString(),
      requested: amt.toString(),
      maxVaultTvl: cap.toString(),
    };
  }
  return { allowed: true };
}

function checkAndRecordOutflow(state, config, asset, amount, timestampMs, { bypassCircuitBreaker = false } = {}) {
  const amt = toBigInt(amount, 'outflowAmount');
  if (amt <= 0n) return { allowed: true };
  if (!state.outflowHistory[asset]) state.outflowHistory[asset] = [];

  const cutoff = timestampMs - ONE_HOUR_MS;
  state.outflowHistory[asset] = state.outflowHistory[asset].filter((e) => e.timestampMs > cutoff);

  if (bypassCircuitBreaker) {
    return { allowed: true, bypassed: true };
  }

  let windowOutflow = 0n;
  for (const entry of state.outflowHistory[asset]) {
    windowOutflow += BigInt(entry.amount);
  }

  const vaultBaseline = getVaultTotal(state, asset) + windowOutflow;
  const maxBps = BigInt(config?.maxHourlyOutflowBps ?? 2000);
  const bpsLimit = (vaultBaseline * maxBps) / 10000n;
  const floor = BigInt(config?.assets?.[asset]?.minFreeOutflowAtomic || '0');
  const effectiveLimit = bpsLimit > floor ? bpsLimit : floor;

  if (windowOutflow + amt > effectiveLimit) {
    return {
      allowed: false,
      reason: 'hourly_outflow_circuit_breaker',
      windowOutflow: windowOutflow.toString(),
      requested: amt.toString(),
      effectiveLimit: effectiveLimit.toString(),
    };
  }

  state.outflowHistory[asset].push({ timestampMs, amount: amt.toString() });
  return { allowed: true, windowOutflow: (windowOutflow + amt).toString(), effectiveLimit: effectiveLimit.toString() };
}

// ---------------------------------------------------------------------------
// Multi-Shard Bitcoin Taproot UTXO Management (Anti-CPFP Pinning)
// ---------------------------------------------------------------------------
function recordConfirmedBtcUtxo(state, { txid, vout, valueSats, scriptPubKeyHex, blockHeight = 0 }) {
  const cleanTxid = String(txid).toLowerCase();
  const key = `${cleanTxid}:${Number(vout)}`;
  if (state.btcUtxos[key]) return false;
  state.btcUtxos[key] = {
    key,
    txid: cleanTxid,
    vout: Number(vout),
    valueSats: toBigInt(valueSats, 'valueSats').toString(),
    scriptPubKeyHex: String(scriptPubKeyHex).toLowerCase(),
    blockHeight: Number(blockHeight),
    status: 'available',
  };
  return true;
}

function estimateP2trVbytes(numInputs, numOutputs) {
  // BIP-341 Taproot key-path spend: ~57.5 vB/input, 43 vB/P2TR output, 10.5 vB overhead
  return 11 + numInputs * 58 + numOutputs * 43;
}

function selectBtcUtxosForPayout(state, config, {
  recipientAddress,
  recipientScriptPubKeyHex = null,
  amountSats,
  vaultScriptPubKeyHex = null,
}) {
  const targetAmt = toBigInt(amountSats, 'amountSats');
  const dustLimit = BigInt(config?.btcDustLimitSats ?? 546);
  const feeRate = BigInt(config?.btcFeeRateSatPerVb ?? 10);
  const targetShards = Number(config?.btcTargetUtxoShards ?? 4);
  const minShardSats = BigInt(config?.btcMinShardSats ?? 50000);

  if (targetAmt < dustLimit) {
    return { ok: false, error: 'btc_amount_below_dust' };
  }

  const recipSpkHex = recipientScriptPubKeyHex
    ? recipientScriptPubKeyHex.toLowerCase()
    : scriptPubKeyFromAddress(recipientAddress).toString('hex');
  const vaultSpkHex = (vaultScriptPubKeyHex || state.vaultScriptPubKeyHex || '').toLowerCase();

  const available = Object.values(state.btcUtxos)
    .filter((u) => u.status === 'available')
    .sort((a, b) => {
      const va = BigInt(a.valueSats);
      const vb = BigInt(b.valueSats);
      if (va !== vb) return va > vb ? -1 : 1; // deterministic largest-first
      return a.key < b.key ? -1 : 1;
    });

  const selected = [];
  let sumIn = 0n;
  for (const utxo of available) {
    selected.push(utxo);
    sumIn += BigInt(utxo.valueSats);
    const fee2 = BigInt(estimateP2trVbytes(selected.length, 2)) * feeRate;
    const fee1 = BigInt(estimateP2trVbytes(selected.length, 1)) * feeRate;
    if (sumIn >= targetAmt + fee2 || (sumIn >= targetAmt + fee1 && sumIn - targetAmt - fee1 < dustLimit)) {
      break;
    }
  }

  const fee1Out = BigInt(estimateP2trVbytes(selected.length, 1)) * feeRate;
  if (selected.length === 0 || sumIn < targetAmt + fee1Out) {
    return { ok: false, error: 'insufficient_btc_utxos', availableSats: sumIn.toString() };
  }

  const remainingAvailable = available.length - selected.length;
  const outputs = [{
    address: recipientAddress,
    scriptPubKeyHex: recipSpkHex,
    valueSats: targetAmt.toString(),
    isChange: false,
  }];

  let feeSats = fee1Out;
  const fee2Out = BigInt(estimateP2trVbytes(selected.length, 2)) * feeRate;
  const change2 = sumIn - targetAmt - fee2Out;

  if (vaultSpkHex && change2 >= dustLimit) {
    const fee3Out = BigInt(estimateP2trVbytes(selected.length, 3)) * feeRate;
    const change3 = sumIn - targetAmt - fee3Out;
    // Maintain >= targetShards UTXOs by splitting change into 2 independent P2TR shards
    if (remainingAvailable < targetShards && change3 >= 2n * minShardSats) {
      const half = change3 / 2n;
      const otherHalf = change3 - half;
      outputs.push(
        { address: state.vaultAddresses.BTC || null, scriptPubKeyHex: vaultSpkHex, valueSats: half.toString(), isChange: true },
        { address: state.vaultAddresses.BTC || null, scriptPubKeyHex: vaultSpkHex, valueSats: otherHalf.toString(), isChange: true }
      );
      feeSats = fee3Out;
    } else {
      outputs.push({
        address: state.vaultAddresses.BTC || null,
        scriptPubKeyHex: vaultSpkHex,
        valueSats: change2.toString(),
        isChange: true,
      });
      feeSats = fee2Out;
    }
  } else {
    feeSats = sumIn - targetAmt; // absorb sub-dust remainder into miner fee
  }

  for (const u of selected) {
    u.status = 'spent_pending';
  }

  return {
    ok: true,
    inputs: selected.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      valueSats: u.valueSats,
      scriptPubKeyHex: u.scriptPubKeyHex,
    })),
    outputs,
    feeSats: feeSats.toString(),
    totalInSats: sumIn.toString(),
  };
}

function buildBtcSweepSelection(state, config, { destinationAddress, destinationScriptPubKeyHex = null }) {
  const dustLimit = BigInt(config?.btcDustLimitSats ?? 546);
  const feeRate = BigInt(config?.btcFeeRateSatPerVb ?? 10);
  const destSpkHex = destinationScriptPubKeyHex
    ? destinationScriptPubKeyHex.toLowerCase()
    : scriptPubKeyFromTaprootAddress(destinationAddress).toString('hex');

  const available = Object.values(state.btcUtxos)
    .filter((u) => u.status === 'available')
    .sort((a, b) => (a.key < b.key ? -1 : 1));

  if (available.length === 0) return { ok: false, error: 'no_btc_utxos_to_sweep' };

  let totalIn = 0n;
  for (const u of available) totalIn += BigInt(u.valueSats);
  const feeSats = BigInt(estimateP2trVbytes(available.length, 1)) * feeRate;
  const sweepSats = totalIn - feeSats;
  if (sweepSats < dustLimit) return { ok: false, error: 'sweep_below_dust' };

  for (const u of available) u.status = 'spent_pending';

  return {
    ok: true,
    inputs: available.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      valueSats: u.valueSats,
      scriptPubKeyHex: u.scriptPubKeyHex,
    })),
    outputs: [{
      address: destinationAddress,
      scriptPubKeyHex: destSpkHex,
      valueSats: sweepSats.toString(),
      isChange: false,
    }],
    feeSats: feeSats.toString(),
    totalInSats: totalIn.toString(),
    sweepSats: sweepSats.toString(),
  };
}

// ---------------------------------------------------------------------------
// Multi-Shard Cardano Vault UTXO Management (Conway minUTxO + ed25519_FROST)
// ---------------------------------------------------------------------------
function recordConfirmedAdaUtxo(state, {
  txid,
  vout,
  valueLovelace,
  addressHex,
  blockHeight = 0,
  hasMultiAsset = false,
  multiAssets = null,
}) {
  if (hasMultiAsset === true || (Array.isArray(multiAssets) && multiAssets.length > 0)) {
    return false;
  }
  if (!state.adaUtxos) state.adaUtxos = {};
  const cleanTxid = String(txid).toLowerCase();
  const key = `${cleanTxid}:${Number(vout)}`;
  if (state.adaUtxos[key]) return false;
  state.adaUtxos[key] = {
    key,
    txid: cleanTxid,
    vout: Number(vout),
    valueLovelace: toBigInt(valueLovelace, 'valueLovelace').toString(),
    addressHex: String(addressHex).toLowerCase(),
    blockHeight: Number(blockHeight),
    status: 'available',
  };
  return true;
}

function selectAdaUtxosForPayout(state, config, {
  recipientAddress,
  recipientAddressHex = null,
  amountLovelace,
  vaultAddressHex = null,
}) {
  const targetAmt = toBigInt(amountLovelace, 'amountLovelace');
  const minUtxo = BigInt(config?.adaMinUtxoLovelace ?? 1_000_000); // 1.0 ADA minUTxO
  const baseFee = BigInt(config?.adaBaseFeeLovelace ?? 160_000);
  const feePerByte = BigInt(config?.adaFeePerByteLovelace ?? 45);
  const targetShards = Number(config?.adaTargetUtxoShards ?? 4);
  const minShard = BigInt(config?.adaMinShardLovelace ?? 5_000_000);
  const feeOpts = { baseFeeLovelace: baseFee, feePerByteLovelace: feePerByte };

  if (targetAmt < minUtxo) {
    return { ok: false, error: 'ada_amount_below_min_utxo' };
  }

  const recipHex = recipientAddressHex
    ? recipientAddressHex.toLowerCase()
    : rawAddressBytesFromCardanoBech32(recipientAddress).toString('hex').toLowerCase();
  const vaultHex = (vaultAddressHex || state.vaultAdaAddressHex || '').toLowerCase();

  const available = Object.values(state.adaUtxos || {})
    .filter((u) => u.status === 'available')
    .sort((a, b) => {
      const va = BigInt(a.valueLovelace);
      const vb = BigInt(b.valueLovelace);
      if (va !== vb) return va > vb ? -1 : 1;
      return a.key < b.key ? -1 : 1;
    });

  const selected = [];
  let sumIn = 0n;
  for (const utxo of available) {
    selected.push(utxo);
    sumIn += BigInt(utxo.valueLovelace);
    const fee2 = estimateCardanoFeeLovelace(selected.length, 2, feeOpts);
    const fee1 = estimateCardanoFeeLovelace(selected.length, 1, feeOpts);
    if (sumIn >= targetAmt + fee2 + minUtxo || (sumIn >= targetAmt + fee1 && sumIn - targetAmt - fee1 === 0n)) {
      break;
    }
  }

  const fee1Out = estimateCardanoFeeLovelace(selected.length, 1, feeOpts);
  if (selected.length === 0 || sumIn < targetAmt + fee1Out) {
    return { ok: false, error: 'insufficient_ada_utxos', availableLovelace: sumIn.toString() };
  }

  const remainingAvailable = available.length - selected.length;
  const outputs = [{
    address: recipientAddress,
    addressHex: recipHex,
    valueLovelace: targetAmt.toString(),
    isChange: false,
  }];

  let feeLovelace = fee1Out;
  const fee2Out = estimateCardanoFeeLovelace(selected.length, 2, feeOpts);
  const change2 = sumIn - targetAmt - fee2Out;

  if (vaultHex && change2 >= minUtxo) {
    const fee3Out = estimateCardanoFeeLovelace(selected.length, 3, feeOpts);
    const change3 = sumIn - targetAmt - fee3Out;
    if (remainingAvailable < targetShards && change3 >= 2n * minShard && minShard >= minUtxo) {
      const half = change3 / 2n;
      const otherHalf = change3 - half;
      outputs.push(
        { address: state.vaultAddresses?.ADA || null, addressHex: vaultHex, valueLovelace: half.toString(), isChange: true },
        { address: state.vaultAddresses?.ADA || null, addressHex: vaultHex, valueLovelace: otherHalf.toString(), isChange: true }
      );
      feeLovelace = fee3Out;
    } else {
      outputs.push({
        address: state.vaultAddresses?.ADA || null,
        addressHex: vaultHex,
        valueLovelace: change2.toString(),
        isChange: true,
      });
      feeLovelace = fee2Out;
    }
  } else {
    feeLovelace = sumIn - targetAmt; // absorb sub-minUTxO remainder into Cardano fee
  }

  for (const u of selected) {
    u.status = 'spent_pending';
  }

  return {
    ok: true,
    inputs: selected.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      valueLovelace: u.valueLovelace,
      addressHex: u.addressHex,
    })),
    outputs,
    feeLovelace: feeLovelace.toString(),
    totalInLovelace: sumIn.toString(),
  };
}

function buildAdaSweepSelection(state, config, { destinationAddress, destinationAddressHex = null }) {
  const minUtxo = BigInt(config?.adaMinUtxoLovelace ?? 1_000_000);
  const baseFee = BigInt(config?.adaBaseFeeLovelace ?? 160_000);
  const feePerByte = BigInt(config?.adaFeePerByteLovelace ?? 45);
  const destHex = destinationAddressHex
    ? destinationAddressHex.toLowerCase()
    : rawAddressBytesFromCardanoBech32(destinationAddress).toString('hex').toLowerCase();

  const available = Object.values(state.adaUtxos || {})
    .filter((u) => u.status === 'available')
    .sort((a, b) => (a.key < b.key ? -1 : 1));

  if (available.length === 0) return { ok: false, error: 'no_ada_utxos_to_sweep' };

  let totalIn = 0n;
  for (const u of available) totalIn += BigInt(u.valueLovelace);
  const feeLovelace = estimateCardanoFeeLovelace(available.length, 1, {
    baseFeeLovelace: baseFee,
    feePerByteLovelace: feePerByte,
  });
  const sweepLovelace = totalIn - feeLovelace;
  if (sweepLovelace < minUtxo) return { ok: false, error: 'sweep_below_min_utxo' };

  for (const u of available) u.status = 'spent_pending';

  return {
    ok: true,
    inputs: available.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      valueLovelace: u.valueLovelace,
      addressHex: u.addressHex,
    })),
    outputs: [{
      address: destinationAddress,
      addressHex: destHex,
      valueLovelace: sweepLovelace.toString(),
      isChange: false,
    }],
    feeLovelace: feeLovelace.toString(),
    totalInLovelace: totalIn.toString(),
    sweepLovelace: sweepLovelace.toString(),
  };
}

// ---------------------------------------------------------------------------
// Multi-Shard Litecoin Taproot UTXO Management (BIP-341 ltc1p... Anti-CPFP)
// ---------------------------------------------------------------------------
function recordConfirmedLtcUtxo(state, { txid, vout, valueSats, scriptPubKeyHex, blockHeight = 0 }) {
  if (!state.ltcUtxos) state.ltcUtxos = {};
  const cleanTxid = String(txid).toLowerCase();
  const key = `${cleanTxid}:${Number(vout)}`;
  if (state.ltcUtxos[key]) return false;
  state.ltcUtxos[key] = {
    key,
    txid: cleanTxid,
    vout: Number(vout),
    valueSats: toBigInt(valueSats, 'valueSats').toString(),
    scriptPubKeyHex: String(scriptPubKeyHex).toLowerCase(),
    blockHeight: Number(blockHeight),
    status: 'available',
  };
  return true;
}

function selectLtcUtxosForPayout(state, config, {
  recipientAddress,
  recipientScriptPubKeyHex = null,
  amountSats,
  vaultScriptPubKeyHex = null,
}) {
  const targetAmt = toBigInt(amountSats, 'amountSats');
  const dustLimit = BigInt(config?.ltcDustLimitSats ?? 5460);
  const feeRate = BigInt(config?.ltcFeeRateSatPerVb ?? 2);
  const targetShards = Number(config?.ltcTargetUtxoShards ?? 4);
  const minShardSats = BigInt(config?.ltcMinShardSats ?? 100000);

  if (targetAmt < dustLimit) {
    return { ok: false, error: 'ltc_amount_below_dust' };
  }

  const recipSpkHex = recipientScriptPubKeyHex
    ? recipientScriptPubKeyHex.toLowerCase()
    : scriptPubKeyFromAddress(recipientAddress).toString('hex');
  const vaultSpkHex = (vaultScriptPubKeyHex || state.vaultLtcScriptPubKeyHex || state.vaultScriptPubKeyHex || '').toLowerCase();

  const available = Object.values(state.ltcUtxos || {})
    .filter((u) => u.status === 'available')
    .sort((a, b) => {
      const va = BigInt(a.valueSats);
      const vb = BigInt(b.valueSats);
      if (va !== vb) return va > vb ? -1 : 1;
      return a.key < b.key ? -1 : 1;
    });

  const selected = [];
  let sumIn = 0n;
  for (const utxo of available) {
    selected.push(utxo);
    sumIn += BigInt(utxo.valueSats);
    const fee2 = BigInt(estimateP2trVbytes(selected.length, 2)) * feeRate;
    const fee1 = BigInt(estimateP2trVbytes(selected.length, 1)) * feeRate;
    if (sumIn >= targetAmt + fee2 || (sumIn >= targetAmt + fee1 && sumIn - targetAmt - fee1 < dustLimit)) {
      break;
    }
  }

  const fee1Out = BigInt(estimateP2trVbytes(selected.length, 1)) * feeRate;
  if (selected.length === 0 || sumIn < targetAmt + fee1Out) {
    return { ok: false, error: 'insufficient_ltc_utxos', availableSats: sumIn.toString() };
  }

  const remainingAvailable = available.length - selected.length;
  const outputs = [{
    address: recipientAddress,
    scriptPubKeyHex: recipSpkHex,
    valueSats: targetAmt.toString(),
    isChange: false,
  }];

  let feeSats = fee1Out;
  const fee2Out = BigInt(estimateP2trVbytes(selected.length, 2)) * feeRate;
  const change2 = sumIn - targetAmt - fee2Out;

  if (vaultSpkHex && change2 >= dustLimit) {
    const fee3Out = BigInt(estimateP2trVbytes(selected.length, 3)) * feeRate;
    const change3 = sumIn - targetAmt - fee3Out;
    if (remainingAvailable < targetShards && change3 >= 2n * minShardSats) {
      const half = change3 / 2n;
      const otherHalf = change3 - half;
      outputs.push(
        { address: state.vaultAddresses?.LTC || null, scriptPubKeyHex: vaultSpkHex, valueSats: half.toString(), isChange: true },
        { address: state.vaultAddresses?.LTC || null, scriptPubKeyHex: vaultSpkHex, valueSats: otherHalf.toString(), isChange: true }
      );
      feeSats = fee3Out;
    } else {
      outputs.push({
        address: state.vaultAddresses?.LTC || null,
        scriptPubKeyHex: vaultSpkHex,
        valueSats: change2.toString(),
        isChange: true,
      });
      feeSats = fee2Out;
    }
  } else {
    feeSats = sumIn - targetAmt;
  }

  for (const u of selected) {
    u.status = 'spent_pending';
  }

  return {
    ok: true,
    inputs: selected.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      valueSats: u.valueSats,
      scriptPubKeyHex: u.scriptPubKeyHex,
    })),
    outputs,
    feeSats: feeSats.toString(),
    totalInSats: sumIn.toString(),
  };
}

function buildLtcSweepSelection(state, config, { destinationAddress, destinationScriptPubKeyHex = null }) {
  const dustLimit = BigInt(config?.ltcDustLimitSats ?? 5460);
  const feeRate = BigInt(config?.ltcFeeRateSatPerVb ?? 2);
  const destSpkHex = destinationScriptPubKeyHex
    ? destinationScriptPubKeyHex.toLowerCase()
    : scriptPubKeyFromTaprootAddress(destinationAddress).toString('hex');

  const available = Object.values(state.ltcUtxos || {})
    .filter((u) => u.status === 'available')
    .sort((a, b) => (a.key < b.key ? -1 : 1));

  if (available.length === 0) return { ok: false, error: 'no_ltc_utxos_to_sweep' };

  let totalIn = 0n;
  for (const u of available) totalIn += BigInt(u.valueSats);
  const feeSats = BigInt(estimateP2trVbytes(available.length, 1)) * feeRate;
  const sweepSats = totalIn - feeSats;
  if (sweepSats < dustLimit) return { ok: false, error: 'sweep_below_dust' };

  for (const u of available) u.status = 'spent_pending';

  return {
    ok: true,
    inputs: available.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      valueSats: u.valueSats,
      scriptPubKeyHex: u.scriptPubKeyHex,
    })),
    outputs: [{
      address: destinationAddress,
      scriptPubKeyHex: destSpkHex,
      valueSats: sweepSats.toString(),
      isChange: false,
    }],
    feeSats: feeSats.toString(),
    totalInSats: totalIn.toString(),
    sweepSats: sweepSats.toString(),
  };
}

// ---------------------------------------------------------------------------
// Multi-Shard Monero RingCT Enote Management (10-Conf Maturity + FROST-CLSAG)
// ---------------------------------------------------------------------------
function recordConfirmedXmrOutput(state, {
  txid,
  vout,
  globalIndex = null,
  amountPiconero,
  outPubKeyHex,
  txPubKeyHex,
  subaddrMajor = 0,
  subaddrMinor = 0,
  commitmentMaskHex = null,
  commitmentHex = null,
  blockHeight = 0,
  status = null,
}) {
  if (!state.xmrOutputs) state.xmrOutputs = {};
  if (!state.seenXmrOutputPubKeys) state.seenXmrOutputPubKeys = {};
  const cleanTxid = String(txid).toLowerCase();
  const key = `${cleanTxid}:${Number(vout)}`;
  if (state.xmrOutputs[key]) return false;
  const cleanOutPub = String(outPubKeyHex || '').trim().toLowerCase();
  if (cleanOutPub) {
    if (state.seenXmrOutputPubKeys[cleanOutPub]) return false;
    const existingDup = Object.values(state.xmrOutputs).some((u) => u && u.outPubKeyHex === cleanOutPub);
    if (existingDup) {
      state.seenXmrOutputPubKeys[cleanOutPub] = true;
      return false;
    }
  }
  const hasGlobalIdx = globalIndex !== null && globalIndex !== undefined;
  state.xmrOutputs[key] = {
    key,
    txid: cleanTxid,
    vout: Number(vout),
    globalIndex: hasGlobalIdx ? toBigInt(globalIndex, 'globalIndex').toString() : null,
    amountPiconero: toBigInt(amountPiconero, 'amountPiconero').toString(),
    outPubKeyHex: cleanOutPub,
    txPubKeyHex: String(txPubKeyHex || '').toLowerCase(),
    subaddrMajor: Number(subaddrMajor || 0),
    subaddrMinor: Number(subaddrMinor || 0),
    commitmentMaskHex: commitmentMaskHex ? String(commitmentMaskHex).toLowerCase() : null,
    commitmentHex: commitmentHex ? String(commitmentHex).toLowerCase() : null,
    blockHeight: Number(blockHeight || 0),
    status: status || (hasGlobalIdx ? 'available' : 'awaiting_maturity'),
  };
  if (cleanOutPub) {
    state.seenXmrOutputPubKeys[cleanOutPub] = key;
  }
  return true;
}

function matureXmrChangeOutput(state, { txid, vout, globalIndex, blockHeight = 0 }) {
  if (!state.xmrOutputs) state.xmrOutputs = {};
  const key = `${String(txid).toLowerCase()}:${Number(vout)}`;
  const rec = state.xmrOutputs[key];
  if (!rec || rec.status !== 'awaiting_maturity') return false;
  if (globalIndex === null || globalIndex === undefined) return false;
  rec.globalIndex = toBigInt(globalIndex, 'globalIndex').toString();
  if (blockHeight) rec.blockHeight = Number(blockHeight);
  rec.status = 'available';
  return true;
}

function selectXmrOutputsForPayout(state, config, {
  recipientAddress,
  amountPiconero,
  vaultAddress = null,
}) {
  const targetAmt = toBigInt(amountPiconero, 'amountPiconero');
  const dustLimit = BigInt(config?.xmrDustLimitPiconero ?? 1_000_000n);
  const feePerByte = BigInt(config?.xmrFeePerBytePiconero ?? 20_000n);
  const quantizationMask = BigInt(config?.xmrFeeQuantizationMask ?? 10_000n);
  const targetShards = Number(config?.xmrTargetOutputShards ?? 4);
  const minShard = BigInt(config?.xmrMinShardPiconero ?? 100_000_000_000n); // 0.1 XMR
  const feeOpts = { feePerBytePiconero: feePerByte, quantizationMask };

  if (targetAmt < dustLimit) {
    return { ok: false, error: 'xmr_amount_below_dust' };
  }

  try {
    decodeMoneroAddress(recipientAddress);
  } catch {
    return { ok: false, error: 'invalid_xmr_recipient_address' };
  }

  const vaultAddr = vaultAddress || state.vaultAddresses?.XMR || null;

  const available = Object.values(state.xmrOutputs || {})
    .filter((u) => u.status === 'available' && u.globalIndex !== null && u.globalIndex !== undefined)
    .sort((a, b) => {
      const va = BigInt(a.amountPiconero);
      const vb = BigInt(b.amountPiconero);
      if (va !== vb) return va > vb ? -1 : 1;
      return a.key < b.key ? -1 : 1;
    });

  const selected = [];
  let sumIn = 0n;
  for (const enote of available) {
    selected.push(enote);
    sumIn += BigInt(enote.amountPiconero);
    // Monero HF12+ enforces >= 2 outputs; estimate fee for 2 outputs (recipient + change/0-dummy)
    const fee2 = estimateMoneroFeePiconero(selected.length, 2, feeOpts);
    if (sumIn >= targetAmt + fee2) {
      break;
    }
  }

  const fee2Out = estimateMoneroFeePiconero(selected.length, 2, feeOpts);
  if (selected.length === 0 || sumIn < targetAmt + fee2Out) {
    return { ok: false, error: 'insufficient_xmr_outputs', availablePiconero: sumIn.toString() };
  }

  const remainingAvailable = available.length - selected.length;
  const outputs = [{
    address: recipientAddress,
    valuePiconero: targetAmt.toString(),
    isChange: false,
  }];

  let feePiconero = fee2Out;
  const change2 = sumIn - targetAmt - fee2Out;

  if (vaultAddr && change2 >= dustLimit) {
    const fee3Out = estimateMoneroFeePiconero(selected.length, 3, feeOpts);
    const change3 = sumIn - targetAmt - fee3Out;
    // Maintain >= targetShards unlocked enotes to avoid Monero's 10-block (~20m) output lock stalls
    if (remainingAvailable < targetShards && change3 >= 2n * minShard) {
      const half = change3 / 2n;
      const otherHalf = change3 - half;
      outputs.push(
        { address: vaultAddr, valuePiconero: half.toString(), isChange: true },
        { address: vaultAddr, valuePiconero: otherHalf.toString(), isChange: true }
      );
      feePiconero = fee3Out;
    } else {
      outputs.push({
        address: vaultAddr,
        valuePiconero: change2.toString(),
        isChange: true,
      });
      feePiconero = fee2Out;
    }
  } else {
    // Emit a 0-piconero dummy change output (Monero HF12+ requires >= 2 outputs) and absorb sub-dust into fee
    if (vaultAddr) {
      outputs.push({ address: vaultAddr, valuePiconero: '0', isChange: true, isDummy: true });
    }
    feePiconero = sumIn - targetAmt;
  }

  for (const u of selected) u.status = 'spent_pending';

  return {
    ok: true,
    inputs: selected.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      globalIndex: u.globalIndex,
      amountPiconero: u.amountPiconero,
      outPubKeyHex: u.outPubKeyHex,
      txPubKeyHex: u.txPubKeyHex,
      subaddrMajor: u.subaddrMajor,
      subaddrMinor: u.subaddrMinor,
      commitmentMaskHex: u.commitmentMaskHex,
      commitmentHex: u.commitmentHex,
    })),
    outputs,
    feePiconero: feePiconero.toString(),
    totalInPiconero: sumIn.toString(),
  };
}

function buildXmrSweepSelection(state, config, { destinationAddress }) {
  const dustLimit = BigInt(config?.xmrDustLimitPiconero ?? 1_000_000n);
  const feePerByte = BigInt(config?.xmrFeePerBytePiconero ?? 20_000n);
  const quantizationMask = BigInt(config?.xmrFeeQuantizationMask ?? 10_000n);
  try {
    decodeMoneroAddress(destinationAddress);
  } catch {
    return { ok: false, error: 'invalid_xmr_destination_address' };
  }

  const available = Object.values(state.xmrOutputs || {})
    .filter((u) => u.status === 'available' && u.globalIndex !== null && u.globalIndex !== undefined)
    .sort((a, b) => (a.key < b.key ? -1 : 1));

  if (available.length === 0) return { ok: false, error: 'no_xmr_outputs_to_sweep' };

  let totalIn = 0n;
  for (const u of available) totalIn += BigInt(u.amountPiconero);
  const feePiconero = estimateMoneroFeePiconero(available.length, 2, {
    feePerBytePiconero: feePerByte,
    quantizationMask,
  });
  const sweepPiconero = totalIn - feePiconero;
  if (sweepPiconero < dustLimit) return { ok: false, error: 'sweep_below_dust' };

  for (const u of available) u.status = 'spent_pending';

  const outputs = [
    { address: destinationAddress, valuePiconero: sweepPiconero.toString(), isChange: false },
    { address: state.vaultAddresses?.XMR || destinationAddress, valuePiconero: '0', isChange: true, isDummy: true },
  ];

  return {
    ok: true,
    inputs: available.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      globalIndex: u.globalIndex,
      amountPiconero: u.amountPiconero,
      outPubKeyHex: u.outPubKeyHex,
      txPubKeyHex: u.txPubKeyHex,
      subaddrMajor: u.subaddrMajor,
      subaddrMinor: u.subaddrMinor,
      commitmentMaskHex: u.commitmentMaskHex,
      commitmentHex: u.commitmentHex,
    })),
    outputs,
    feePiconero: feePiconero.toString(),
    totalInPiconero: totalIn.toString(),
    sweepPiconero: sweepPiconero.toString(),
  };
}

// ---------------------------------------------------------------------------
// Multi-Shard Kaspa Schnorr UTXO Management (7-of-10 schnorr_FROST)
// ---------------------------------------------------------------------------
function recordConfirmedKasUtxo(state, { txid, vout, valueSompi, scriptPubKeyHex, blockHeight = 0 }) {
  if (!state.kasUtxos) state.kasUtxos = {};
  const cleanTxid = String(txid).toLowerCase();
  const key = `${cleanTxid}:${Number(vout)}`;
  if (state.kasUtxos[key]) return false;
  state.kasUtxos[key] = {
    key,
    txid: cleanTxid,
    vout: Number(vout),
    valueSompi: toBigInt(valueSompi, 'valueSompi').toString(),
    scriptPubKeyHex: String(scriptPubKeyHex || '').toLowerCase(),
    blockHeight: Number(blockHeight || 0),
    status: 'available',
  };
  return true;
}

function selectKasUtxosForPayout(state, config, {
  recipientAddress,
  amountSompi,
  vaultScriptPubKeyHex = null,
}) {
  const targetAmt = toBigInt(amountSompi, 'amountSompi');
  const dustLimit = BigInt(config?.kasDustLimitSompi ?? 10000);
  const feeSompi = BigInt(config?.kasFeeSompi ?? 10000);
  if (targetAmt < dustLimit) return { ok: false, error: 'kas_amount_below_dust' };
  let recipSpkHex;
  try {
    recipSpkHex = kaspaScriptPubKeyFromAddress(recipientAddress).toString('hex');
  } catch {
    return { ok: false, error: 'invalid_kas_recipient_address' };
  }
  const vaultSpkHex = (vaultScriptPubKeyHex || state.vaultKasScriptPubKeyHex || '').toLowerCase();
  const available = Object.values(state.kasUtxos || {})
    .filter((u) => u && u.status === 'available')
    .sort((a, b) => {
      const va = BigInt(a.valueSompi);
      const vb = BigInt(b.valueSompi);
      if (va !== vb) return va > vb ? -1 : 1;
      return a.key < b.key ? -1 : 1;
    });
  const selected = [];
  let sumIn = 0n;
  for (const u of available) {
    selected.push(u);
    sumIn += BigInt(u.valueSompi);
    if (sumIn >= targetAmt + feeSompi) break;
  }
  if (selected.length === 0 || sumIn < targetAmt + feeSompi) {
    return { ok: false, error: 'insufficient_kas_utxos', availableSompi: sumIn.toString() };
  }
  const outputs = [{
    address: recipientAddress,
    scriptPubKeyHex: recipSpkHex,
    valueSompi: targetAmt.toString(),
    isChange: false,
  }];
  const change = sumIn - targetAmt - feeSompi;
  let actualFee = feeSompi;
  if (vaultSpkHex && change >= dustLimit) {
    outputs.push({
      address: state.vaultAddresses?.KAS || null,
      scriptPubKeyHex: vaultSpkHex,
      valueSompi: change.toString(),
      isChange: true,
    });
  } else {
    actualFee = sumIn - targetAmt;
  }
  for (const u of selected) u.status = 'spent_pending';
  return {
    ok: true,
    inputs: selected.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      valueSompi: u.valueSompi,
      scriptPubKeyHex: u.scriptPubKeyHex,
    })),
    outputs,
    feeSompi: actualFee.toString(),
    totalInSompi: sumIn.toString(),
  };
}

function buildKasSweepSelection(state, config, { destinationAddress }) {
  const dustLimit = BigInt(config?.kasDustLimitSompi ?? 10000);
  const feeSompi = BigInt(config?.kasFeeSompi ?? 10000);
  let destSpkHex;
  try {
    destSpkHex = kaspaScriptPubKeyFromAddress(destinationAddress).toString('hex');
  } catch {
    return { ok: false, error: 'invalid_kas_destination_address' };
  }
  const available = Object.values(state.kasUtxos || {})
    .filter((u) => u && u.status === 'available')
    .sort((a, b) => (a.key < b.key ? -1 : 1));
  if (available.length === 0) return { ok: false, error: 'no_kas_utxos_to_sweep' };
  let totalIn = 0n;
  for (const u of available) totalIn += BigInt(u.valueSompi);
  const sweepSompi = totalIn - feeSompi;
  if (sweepSompi < dustLimit) return { ok: false, error: 'sweep_below_dust' };
  for (const u of available) u.status = 'spent_pending';
  return {
    ok: true,
    inputs: available.map((u) => ({
      key: u.key,
      txid: u.txid,
      vout: u.vout,
      valueSompi: u.valueSompi,
      scriptPubKeyHex: u.scriptPubKeyHex,
    })),
    outputs: [{
      address: destinationAddress,
      scriptPubKeyHex: destSpkHex,
      valueSompi: sweepSompi.toString(),
      isChange: false,
    }],
    feeSompi: feeSompi.toString(),
    totalInSompi: totalIn.toString(),
    sweepSompi: sweepSompi.toString(),
  };
}

module.exports = {
  ONE_HOUR_MS,
  SUPPORTED_CHAINS,
  resolveConfiguredAsset,
  buildRfqFillMemo,
  isValidChainAddress,
  normalizeChainTxid,
  parseSuperDexMemo,
  getRequiredConfirmations,
  getVaultTotal,
  adjustVaultTotal,
  computeTotalLiabilities,
  checkVaultDepositCap,
  checkAndRecordOutflow,
  recordConfirmedBtcUtxo,
  estimateP2trVbytes,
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
};
