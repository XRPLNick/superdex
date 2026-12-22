'use strict';

/**
 * SuperDex Shared Solver Federation Mesh (Zero-Trust Multi-Cluster JIT Solver)
 *
 * Enables permissionless, non-custodial solver liquidity sharing across ANY number
 * of self-hosted Evernode SuperDex clusters:
 *   1. Solvers NEVER receive custody of user funds upfront — user deposits stay
 *      protected inside each cluster's BFT FROST/MultiSign vault until the cluster's
 *      validator quorum independently verifies the solver's native L1 delivery.
 *   2. Solvers NEVER trust an untrusted cluster's HTTP feed — before locking or
 *      delivering any remote swap, `FederatedSolverMesh` connects directly to the
 *      remote cluster's HotPocket `wss://` validators via `SuperDexQuorumClient`,
 *      enforces `minRemoteQuorumThreshold` + optional `allowedCodeHashes`, verifies
 *      BFT read quorum on the open RFQ intent, locks with `solverPayoutMode: 'l1'`
 *      (so settlement comes directly from the remote cluster's threshold vault on L1),
 *      confirms `winningSolver === trader` across the remote BFT quorum, and only
 *      then broadcasts native L1 delivery.
 *   3. Supports competitive federated outbidding during `rfqAuctionWindowRounds`,
 *      improving user swap prices automatically when multiple solvers compete.
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  SuperDexQuorumClient,
  deriveTraderIdentity,
  signSuperDexAction,
  verifySuperDexAction,
  signExecutableSolverQuote,
  verifyExecutableSolverQuote,
} = require('./superdex-client');
const { computeXahActivationBundle } = require('./aggregator-browser');
const { httpRequest } = require('../src/bridge/rpc-adapters');
const { SUPPORTED_CHAINS } = require('../src/core/vaults');
const SUPPORTED_CHAIN_SET = new Set(SUPPORTED_CHAINS);

const BPS_DENOM = 10000n;
const SLOW_FINALITY_CHAINS = new Set(['XMR', 'BTC', 'LTC', 'ZEC', 'DASH', 'ADA', 'ETH', 'DOGE', 'XDC', 'VET', 'KAS']);
const DEFAULT_VAULT_INPUT_CHAINS = new Set(['BTC', 'LTC', 'XMR', 'ADA', 'SOL', 'ALGO', 'NEAR', 'XAH', 'XRP', 'XLM', 'KAS', 'SUI', 'IOTA', 'DOT']);
const TERMINAL_INTENT_STATUSES = new Set(['settled', 'cancelled', 'expired', 'refunded', 'failed']);
const RESERVATION_STORE_CORRUPTED = 'RESERVATION_STORE_CORRUPTED';

// Canonical Xahau Mainnet On-Chain SuperDex Cluster/Solver Discovery Constants
// `rrrrrrrrrrrrrrrrrrrrBZbvji` is XRPL/Xahau's mathematical ACCOUNT_ONE (Flags=0, zero private key).
const XAHAU_DISCOVERY_BEACON_ACCOUNT = 'rrrrrrrrrrrrrrrrrrrrBZbvji';
const XAHAU_DISCOVERY_DEST_TAG = 5895339;
const XAHAU_CLUSTER_MEMO_TYPE = 'superdex/cluster-v1';
const DEFAULT_XAHAU_DISCOVERY_RPCS = ['https://xahau.network', 'https://xahau.org'];

const DEFAULT_QUOTE_FEE_BUFFER_BY_ASSET = {
  XMR: 60_000_000n,
  XAH: 15_000n,
  XRP: 15_000n,
  BTC: 3_000n,
  LTC: 10_000n,
  ZEC: 10_000n,
  DASH: 10_000n,
  DOGE: 1_000_000n,
  SOL: 15_000n,
  ADA: 250_000n,
  NIGHT: 0n,
  ALGO: 2_000n,
  NEAR: 100_000n,
  XLM: 10_000n,
  ETH: 2_000_000_000_000_000n,
  AVAX: 5_000_000_000_000_000n,
  FLR: 50_000_000_000_000_000n,
  XDC: 50_000_000_000_000_000n,
  HBAR: 5_000_000n,
  VET: 0n,
  ATOM: 10_000n,
  SUI: 10_000_000n,
  IOTA: 10_000_000n,
  DOT: 500_000_000n,
  KAS: 100_000n,
  XPR: 0n,
  CC: 0n,
};

const ASSET_DEFAULT_CHAIN = {
  EVR: 'XAH',
  RLUSD: 'XRP',
  USDC_XRP: 'XRP',
  USDC_SOL: 'SOL',
  EURC_SOL: 'SOL',
  USDC_XLM: 'XLM',
  USDC_ALGO: 'ALGO',
  QNT: 'ETH',
  LINK: 'ETH',
  ONDO: 'ETH',
  WLFI: 'ETH',
  SHX: 'XLM',
  ZBCN: 'SOL',
};

function signFederationAnnouncement(payload = {}, secretKeyHex) {
  const id = deriveTraderIdentity(secretKeyHex);
  const body = {
    action: 'federation_solver_announce',
    solverId: payload.solverId || id.traderId,
    trader: payload.trader || id.traderId,
    clusterId: payload.clusterId || null,
    label: payload.label ? String(payload.label).trim().slice(0, 48) : null,
    supportedAssets: Array.isArray(payload.supportedAssets)
      ? [...new Set(payload.supportedAssets.map((a) => String(a || '').trim().toUpperCase()).filter(Boolean))].slice(0, 128)
      : [],
    venues: Array.isArray(payload.venues)
      ? [...new Set(payload.venues.map((v) => String(v || '').trim().slice(0, 32)).filter(Boolean))].slice(0, 16)
      : [],
    minEdgeBps: Math.max(0, Math.min(5000, Number(payload.minEdgeBps ?? 15))),
    timestampMs: Number(payload.timestampMs || Date.now()),
  };
  return signSuperDexAction(body, secretKeyHex);
}

function verifyFederationAnnouncement(
  signedPayload,
  { maxSkewMs = 300_000, nowMs = Date.now(), expectedClusterId = null } = {}
) {
  if (!signedPayload || typeof signedPayload !== 'object') {
    return { ok: false, error: 'invalid_payload' };
  }
  if (signedPayload.action !== 'federation_solver_announce') {
    return { ok: false, error: 'invalid_action' };
  }
  const pubHex = String(signedPayload.publicKeyHex || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pubHex)) {
    return { ok: false, error: 'invalid_public_key' };
  }
  const expectedId = `sdex_${pubHex.slice(0, 16)}`;
  if (signedPayload.solverId !== expectedId || signedPayload.trader !== expectedId) {
    return { ok: false, error: 'solver_id_mismatch' };
  }
  const ts = Number(signedPayload.timestampMs || 0);
  if (!Number.isFinite(ts) || Math.abs(nowMs - ts) > maxSkewMs) {
    return { ok: false, error: 'stale_timestamp' };
  }
  if (expectedClusterId && signedPayload.clusterId && signedPayload.clusterId !== expectedClusterId) {
    return { ok: false, error: 'cluster_id_mismatch' };
  }
  if (!verifySuperDexAction(signedPayload)) {
    return { ok: false, error: 'invalid_ed25519_signature' };
  }
  return { ok: true, solverId: expectedId, publicKeyHex: pubHex };
}

function normalizePeerUrl(urlStr) {
  try {
    const u = new URL(String(urlStr || '').trim());
    const okProto =
      u.protocol === 'https:' ||
      (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost'));
    if (!okProto) return null;
    return `${u.protocol}//${u.host}`;
  } catch {
    return null;
  }
}

/**
 * Signs a compact Ed25519 cluster discovery beacon (`superdex_cluster_beacon_v1`)
 * intended for Xahau Mainnet on-chain memo publication (fits under XRPL's 1 KB memo cap).
 */
function signClusterDiscoveryBeacon(payload = {}, secretKeyHex) {
  const id = deriveTraderIdentity(secretKeyHex);
  const clusterId = String(payload.clusterId || '').trim().slice(0, 64);
  if (!clusterId) throw new Error('Cluster discovery beacon requires clusterId');
  const rawUrls = Array.isArray(payload.webUrls)
    ? payload.webUrls
    : (payload.webUrl ? [payload.webUrl] : []);
  const webUrls = [...new Set(rawUrls.map(normalizePeerUrl).filter(Boolean))].slice(0, 4);
  if (webUrls.length === 0) {
    throw new Error('Cluster discovery beacon requires at least one valid HTTPS webUrl');
  }
  const issuedAtMs = Math.floor(Number(payload.issuedAtMs || Date.now()));
  const defaultTtlMs = 24 * 60 * 60 * 1000;
  const expiresAtMs = Math.floor(Number(payload.expiresAtMs || (issuedAtMs + defaultTtlMs)));
  if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
    throw new Error('Cluster discovery beacon requires valid issuedAtMs < expiresAtMs');
  }
  const quorumSize = Math.max(1, Math.floor(Number(payload.quorumSize || 1)));
  const quorumThreshold = Math.max(1, Math.min(quorumSize, Math.floor(Number(payload.quorumThreshold || quorumSize))));
  const body = {
    v: 1,
    action: 'superdex_cluster_beacon_v1',
    trader: id.traderId,
    clusterId,
    webUrls,
    quorumThreshold,
    quorumSize,
    feeBps: Math.max(0, Math.min(1000, Math.floor(Number(payload.feeBps ?? 25)))),
    ...(payload.codeHash ? { codeHash: String(payload.codeHash).trim().toLowerCase().slice(0, 64) } : {}),
    issuedAtMs,
    expiresAtMs,
  };
  return signSuperDexAction(body, secretKeyHex);
}

function verifyClusterDiscoveryBeacon(
  signedBeacon,
  { nowMs = Date.now(), minQuorumThreshold = 1, maxFutureSkewMs = 5 * 60 * 1000 } = {}
) {
  try {
    if (!signedBeacon || typeof signedBeacon !== 'object' || Array.isArray(signedBeacon)) {
      return { ok: false, error: 'invalid_beacon_payload' };
    }
    if (signedBeacon.action !== 'superdex_cluster_beacon_v1' || Number(signedBeacon.v) !== 1) {
      return { ok: false, error: 'invalid_beacon_action' };
    }
    const pubHex = String(signedBeacon.publicKeyHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) return { ok: false, error: 'invalid_public_key' };
    const expectedTrader = `sdex_${pubHex.slice(0, 16)}`;
    if (signedBeacon.trader !== expectedTrader) return { ok: false, error: 'trader_id_mismatch' };

    const clusterId = String(signedBeacon.clusterId || '').trim();
    if (!clusterId || clusterId.length > 64) return { ok: false, error: 'invalid_cluster_id' };

    const webUrls = Array.isArray(signedBeacon.webUrls)
      ? [...new Set(signedBeacon.webUrls.map(normalizePeerUrl).filter(Boolean))].slice(0, 4)
      : [];
    if (webUrls.length === 0) return { ok: false, error: 'missing_valid_web_urls' };

    const issuedAtMs = Number(signedBeacon.issuedAtMs);
    const expiresAtMs = Number(signedBeacon.expiresAtMs);
    const refNow = Number(nowMs);
    if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
      return { ok: false, error: 'invalid_beacon_timestamps' };
    }
    if (issuedAtMs > refNow + Number(maxFutureSkewMs)) return { ok: false, error: 'beacon_issued_in_future' };
    if (expiresAtMs <= refNow) return { ok: false, error: 'beacon_expired' };

    const quorumThreshold = Number(signedBeacon.quorumThreshold || 0);
    const quorumSize = Number(signedBeacon.quorumSize || 0);
    if (!Number.isInteger(quorumThreshold) || !Number.isInteger(quorumSize) || quorumThreshold < 1 || quorumThreshold > quorumSize) {
      return { ok: false, error: 'invalid_beacon_quorum' };
    }
    if (quorumThreshold < Number(minQuorumThreshold)) {
      return { ok: false, error: `quorum_below_minimum:${quorumThreshold}<${minQuorumThreshold}` };
    }
    if (!verifySuperDexAction(signedBeacon)) {
      return { ok: false, error: 'invalid_ed25519_signature' };
    }
    return {
      ok: true,
      clusterId,
      webUrls,
      quorumThreshold,
      quorumSize,
      feeBps: Number(signedBeacon.feeBps ?? 25),
      codeHash: signedBeacon.codeHash ? String(signedBeacon.codeHash).trim().toLowerCase() : null,
      ownerTraderId: expectedTrader,
      publicKeyHex: pubHex,
      issuedAtMs,
      expiresAtMs,
    };
  } catch (err) {
    return { ok: false, error: err?.message || 'verify_beacon_failed' };
  }
}

/**
 * Builds a 1-drop Xahau Mainnet Payment transaction carrying the Ed25519-signed
 * cluster discovery beacon in its Memo (`MemoType: 'superdex/cluster-v1'`, `DestinationTag: 5895339`).
 * Total on-ledger cost: 1 drop + 50 drops fee = 0.000051 XAH.
 */
function buildXahauDiscoveryBeaconTx({
  account,
  signedBeacon,
  sequence,
  feeDrops = '50',
  networkId = 21337,
  beaconAccount = XAHAU_DISCOVERY_BEACON_ACCOUNT,
  destTag = XAHAU_DISCOVERY_DEST_TAG,
  lastLedgerSequence = undefined,
} = {}) {
  if (!account || !/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(String(account).trim())) {
    throw new Error('buildXahauDiscoveryBeaconTx requires valid Xahau account');
  }
  const ver = verifyClusterDiscoveryBeacon(signedBeacon, { nowMs: signedBeacon?.issuedAtMs || Date.now(), minQuorumThreshold: 1 });
  if (!ver.ok) {
    throw new Error(`Invalid cluster discovery beacon: ${ver.error}`);
  }
  const memoJson = JSON.stringify(signedBeacon);
  const memoBytes = Buffer.from(memoJson, 'utf8');
  if (memoBytes.length > 1000) {
    throw new Error(`Cluster discovery beacon memo exceeds 1000-byte limit (${memoBytes.length} bytes)`);
  }
  const tx = {
    TransactionType: 'Payment',
    Account: String(account).trim(),
    Destination: String(beaconAccount || XAHAU_DISCOVERY_BEACON_ACCOUNT).trim(),
    Amount: '1',
    Fee: String(feeDrops),
    Sequence: Number(sequence),
    NetworkID: Number(networkId),
    DestinationTag: Number(destTag),
    SigningPubKey: '',
    Memos: [{
      Memo: {
        MemoType: Buffer.from(XAHAU_CLUSTER_MEMO_TYPE, 'utf8').toString('hex').toUpperCase(),
        MemoData: memoBytes.toString('hex').toUpperCase(),
      },
    }],
  };
  if (lastLedgerSequence !== undefined) tx.LastLedgerSequence = Number(lastLedgerSequence);
  return tx;
}

/**
 * Scans Xahau Mainnet `account_tx` on the canonical discovery beacon address (`0 XAH` read-only),
 * filters `DestinationTag === 5895339` & `MemoType === 'superdex/cluster-v1'`, verifies every
 * Ed25519 signature & expiry, and returns the newest verified live beacon per `clusterId`.
 */
async function discoverClustersFromXahau({
  rpcUrls = DEFAULT_XAHAU_DISCOVERY_RPCS,
  beaconAccount = XAHAU_DISCOVERY_BEACON_ACCOUNT,
  destTag = XAHAU_DISCOVERY_DEST_TAG,
  limit = 100,
  minQuorumThreshold = 3,
  nowMs = Date.now(),
  timeoutMs = 8000,
  httpClient = httpRequest,
} = {}) {
  const urls = Array.isArray(rpcUrls) ? rpcUrls : [rpcUrls];
  const expectedMemoTypeHex = Buffer.from(XAHAU_CLUSTER_MEMO_TYPE, 'utf8').toString('hex').toUpperCase();
  let txs = null;
  let lastErr = null;
  for (const rpcUrl of urls) {
    try {
      const res = await httpClient(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          method: 'account_tx',
          params: [{ account: beaconAccount, limit: Math.min(400, Math.max(10, Number(limit || 100))), forward: false }],
        }),
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) {
        lastErr = new Error(`HTTP ${res.statusCode}`);
        continue;
      }
      const parsed = JSON.parse(res.text || '{}');
      if (Array.isArray(parsed?.result?.transactions)) {
        txs = parsed.result.transactions;
        break;
      }
    } catch (err) {
      lastErr = err;
    }
  }
  if (!txs) {
    return { ok: false, clusters: [], error: lastErr?.message || 'xahau_discovery_rpc_failed' };
  }

  const byCluster = new Map();
  for (const entry of txs) {
    const tx = entry?.tx || entry?.tx_json || entry;
    const meta = entry?.meta;
    if (!tx || tx.TransactionType !== 'Payment') continue;
    if (entry?.validated === false) continue;
    if (meta && meta.TransactionResult && meta.TransactionResult !== 'tesSUCCESS') continue;
    if (String(tx.Destination || '').trim() !== String(beaconAccount).trim()) continue;
    if (Number(tx.DestinationTag) !== Number(destTag)) continue;
    const memos = Array.isArray(tx.Memos) ? tx.Memos : [];
    for (const mWrap of memos) {
      const m = mWrap?.Memo;
      if (!m || !m.MemoData) continue;
      if (String(m.MemoType || '').trim().toUpperCase() !== expectedMemoTypeHex) continue;
      try {
        const jsonStr = Buffer.from(String(m.MemoData).trim(), 'hex').toString('utf8');
        const beacon = JSON.parse(jsonStr);
        const ver = verifyClusterDiscoveryBeacon(beacon, { nowMs, minQuorumThreshold });
        if (!ver.ok) continue;
        const prev = byCluster.get(ver.clusterId);
        if (!prev || ver.issuedAtMs > prev.issuedAtMs) {
          byCluster.set(ver.clusterId, {
            ...ver,
            txHash: tx.hash || entry?.hash || null,
            ledgerIndex: Number(tx.ledger_index || entry?.ledger_index || 0),
            publisherAccount: tx.Account || null,
          });
        }
      } catch {
        // ignore malformed memo payloads
      }
    }
  }

  return {
    ok: true,
    clusters: [...byCluster.values()].sort((a, b) => b.issuedAtMs - a.issuedAtMs),
  };
}

function resolveMeshSolverWallets(wallets = {}) {
  const out = {};
  for (const [k, v] of Object.entries(wallets || {})) {
    if (!v || typeof v !== 'object') continue;
    const up = String(k).toUpperCase();
    if (SUPPORTED_CHAIN_SET.has(up)) {
      out[up] = v;
    }
  }
  if (wallets.tenant && !out.XAH) out.XAH = wallets.tenant;
  if (wallets.trader && typeof wallets.trader === 'object') {
    for (const [k, v] of Object.entries(wallets.trader)) {
      if (v && typeof v === 'object' && !out[String(k).toUpperCase()]) {
        out[String(k).toUpperCase()] = v;
      }
    }
  }
  if (wallets.solver && typeof wallets.solver === 'object') {
    for (const [k, v] of Object.entries(wallets.solver)) {
      if (v && typeof v === 'object') out[String(k).toUpperCase()] = v;
    }
  }
  return out;
}

/**
 * Computes a deterministic, non-secret scope key (`scope_<16hex>`) identifying a solver's
 * wallet set / wallet file / solver ID. Never hashes private keys, seeds, or view keys.
 */
function computeSolverWalletScopeKey({
  solverId = null,
  wallets = {},
  solverSourceAddresses = {},
  walletFilePath = null,
} = {}) {
  const parts = [];
  const addrEntries = new Set();
  const normalizedWallets = resolveMeshSolverWallets(wallets);
  for (const [chain, w] of Object.entries(normalizedWallets)) {
    const addr = w?.address || w?.account || w?.primaryAddress || null;
    if (addr) addrEntries.add(`${String(chain).toUpperCase()}:${String(addr).trim()}`);
  }
  for (const [chain, addr] of Object.entries(solverSourceAddresses || {})) {
    if (addr) addrEntries.add(`${String(chain).toUpperCase()}:${String(addr).trim()}`);
  }
  if (addrEntries.size > 0) {
    for (const entry of [...addrEntries].sort()) {
      parts.push(`addr:${entry}`);
    }
  } else if (walletFilePath && typeof walletFilePath === 'string' && walletFilePath.trim()) {
    const resolved = path.resolve(walletFilePath.trim());
    let canonical = resolved;
    try {
      canonical = fs.realpathSync(resolved);
    } catch {
      // file may not exist yet; fall back to path.resolve
    }
    parts.push(`file:${canonical}`);
  } else if (solverId) {
    parts.push(`solver:${String(solverId).trim()}`);
  } else {
    parts.push('default');
  }
  const digest = crypto.createHash('sha256').update(parts.join('\n')).digest('hex').slice(0, 16);
  return `scope_${digest}`;
}

function cloneReservationRecord(rec) {
  if (!rec || typeof rec !== 'object') return null;
  const amountsByAsset = {};
  for (const [k, v] of Object.entries(rec.amountsByAsset || {})) {
    if (v !== undefined && v !== null) {
      amountsByAsset[String(k).toUpperCase()] = String(v);
    }
  }
  return {
    quoteId: String(rec.quoteId || ''),
    status: rec.status === 'locked' || rec.status === 'delivery_submitted' ? rec.status : 'quoted',
    intentId: rec.intentId ? String(rec.intentId) : null,
    clusterId: rec.clusterId ? String(rec.clusterId) : null,
    deliveryTxid: rec.deliveryTxid ? String(rec.deliveryTxid) : null,
    createdAtMs: Number(rec.createdAtMs || 0),
    updatedAtMs: Number(rec.updatedAtMs || rec.createdAtMs || 0),
    expiresAtMs: Number(rec.expiresAtMs || 0),
    inputAsset: rec.inputAsset ? String(rec.inputAsset).toUpperCase() : '',
    outputAsset: rec.outputAsset ? String(rec.outputAsset).toUpperCase() : '',
    amountsByAsset,
  };
}

function isPlainObject(v) {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function validateReservationRecordStrict(raw, fallbackKey = null) {
  if (!isPlainObject(raw)) {
    throw new Error('Reservation entry must be a plain object');
  }
  const quoteId = String(raw.quoteId || fallbackKey || '').trim();
  if (!quoteId) {
    throw new Error('Reservation entry is missing quoteId');
  }
  const expiresAtMs = Number(raw.expiresAtMs);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) {
    throw new Error(`Reservation ${quoteId} has invalid expiresAtMs`);
  }
  if (!isPlainObject(raw.amountsByAsset)) {
    throw new Error(`Reservation ${quoteId} has invalid amountsByAsset`);
  }
  const amountsByAsset = {};
  for (const [k, v] of Object.entries(raw.amountsByAsset)) {
    const asset = String(k || '').trim().toUpperCase();
    if (!asset) {
      throw new Error(`Reservation ${quoteId} has empty asset key`);
    }
    const str = typeof v === 'bigint' ? v.toString() : String(v);
    if (!/^\d+$/.test(str)) {
      throw new Error(`Reservation ${quoteId} has non-integer atomic amount for ${asset}: ${str}`);
    }
    amountsByAsset[asset] = str;
  }
  const status = raw.status === undefined
    ? 'quoted'
    : (raw.status === 'quoted' || raw.status === 'locked' || raw.status === 'delivery_submitted' ? raw.status : null);
  if (!status) {
    throw new Error(`Reservation ${quoteId} has invalid status: ${String(raw.status)}`);
  }
  return {
    quoteId,
    status,
    intentId: raw.intentId ? String(raw.intentId) : null,
    clusterId: raw.clusterId ? String(raw.clusterId) : null,
    deliveryTxid: raw.deliveryTxid ? String(raw.deliveryTxid) : null,
    createdAtMs: Number.isFinite(Number(raw.createdAtMs)) ? Number(raw.createdAtMs) : 0,
    updatedAtMs: Number.isFinite(Number(raw.updatedAtMs))
      ? Number(raw.updatedAtMs)
      : (Number.isFinite(Number(raw.createdAtMs)) ? Number(raw.createdAtMs) : 0),
    expiresAtMs,
    inputAsset: raw.inputAsset ? String(raw.inputAsset).toUpperCase() : '',
    outputAsset: raw.outputAsset ? String(raw.outputAsset).toUpperCase() : '',
    amountsByAsset,
  };
}

function evaluateTryReserveOnMap(
  currentMap,
  { reservation, spendableByAsset = {}, maxActiveReservations = 256, nowMs = Date.now() } = {}
) {
  const refNow = Number(nowMs);
  const nextMap = {};
  const prunedIds = [];
  for (const [k, rec] of Object.entries(currentMap || {})) {
    if (!rec || Number(rec.expiresAtMs || 0) <= refNow) {
      prunedIds.push(k);
    } else {
      nextMap[k] = cloneReservationRecord(rec);
    }
  }

  const candidate = validateReservationRecordStrict(reservation);
  if (Object.prototype.hasOwnProperty.call(nextMap, candidate.quoteId)) {
    return { ok: false, reason: 'duplicate_quote_id', nextMap, prunedIds };
  }

  const activeCount = Object.keys(nextMap).length;
  const maxCap = Math.max(1, Number(maxActiveReservations || 256));
  if (activeCount >= maxCap) {
    return { ok: false, reason: 'max_active_reservations_reached', activeCount, nextMap, prunedIds };
  }

  const reservedBigByAsset = {};
  for (const rec of Object.values(nextMap)) {
    for (const [asset, amtStr] of Object.entries(rec.amountsByAsset || {})) {
      reservedBigByAsset[asset] = (reservedBigByAsset[asset] || 0n) + BigInt(amtStr);
    }
  }

  for (const [asset, neededStr] of Object.entries(candidate.amountsByAsset)) {
    const neededBig = BigInt(neededStr);
    let liveBig = 0n;
    try {
      const rawLive = spendableByAsset?.[asset];
      const parsed = BigInt(rawLive ?? '0');
      liveBig = parsed > 0n ? parsed : 0n;
    } catch {
      liveBig = 0n;
    }
    const reservedBig = reservedBigByAsset[asset] || 0n;
    if (reservedBig + neededBig > liveBig) {
      return {
        ok: false,
        reason: 'insufficient_spendable_inventory',
        asset,
        liveSpendable: liveBig.toString(),
        reserved: reservedBig.toString(),
        needed: neededBig.toString(),
        nextMap,
        prunedIds,
      };
    }
  }

  nextMap[candidate.quoteId] = candidate;
  const reservedByAsset = {};
  for (const [asset, amtBig] of Object.entries(reservedBigByAsset)) {
    reservedByAsset[asset] = amtBig.toString();
  }
  for (const [asset, neededStr] of Object.entries(candidate.amountsByAsset)) {
    reservedByAsset[asset] = ((reservedBigByAsset[asset] || 0n) + BigInt(neededStr)).toString();
  }
  return {
    ok: true,
    reservation: cloneReservationRecord(candidate),
    activeCount: Object.keys(nextMap).length,
    reservedByAsset,
    nextMap,
    prunedIds,
  };
}

/**
 * Default pluggable in-memory reservation store implementing the SolverReservationStore contract:
 *   - async loadAll() -> Reservation[]
 *   - async tryReserve({ scopeKey, reservation, spendableByAsset, maxActiveReservations, nowMs }) -> { ok, ... }
 *   - async upsert(reservation) -> Reservation
 *   - async remove(quoteId) -> boolean
 *   - async pruneExpired(nowMs) -> string[] (removed quoteIds)
 *   - async close() -> void
 * Multi-server LPs with `shared: true` MUST implement atomic `tryReserve(...)` (e.g. via SQL
 * `SELECT ... FOR UPDATE` / `SERIALIZABLE` transaction or `createCasReservationStore` over Redis
 * `WATCH`/`MULTI`/`EXEC`); `SolverQuoteResponder` fails closed if `shared === true` lacks `tryReserve`.
 */
class InMemoryReservationStore {
  constructor() {
    this._records = new Map();
    this._txChain = Promise.resolve();
    this.shared = false;
  }

  _withTx(fn) {
    const run = this._txChain.then(fn, fn);
    this._txChain = run.then(() => undefined, () => undefined);
    return run;
  }

  async loadAll() {
    return this._withTx(() => [...this._records.values()].map(cloneReservationRecord));
  }

  async tryReserve({ scopeKey = null, reservation, spendableByAsset = {}, maxActiveReservations = 256, nowMs = Date.now() } = {}) {
    return this._withTx(() => {
      const currentMap = Object.fromEntries(this._records.entries());
      const evalRes = evaluateTryReserveOnMap(currentMap, {
        scopeKey,
        reservation,
        spendableByAsset,
        maxActiveReservations,
        nowMs,
      });
      if (evalRes.prunedIds.length > 0 || evalRes.ok) {
        this._records = new Map(Object.entries(evalRes.nextMap));
      }
      const { nextMap: _drop, ...publicRes } = evalRes;
      return publicRes;
    });
  }

  async upsert(reservation) {
    return this._withTx(() => {
      const cloned = cloneReservationRecord(reservation);
      if (!cloned || !cloned.quoteId) throw new Error('InMemoryReservationStore.upsert requires reservation.quoteId');
      this._records.set(cloned.quoteId, cloned);
      return cloneReservationRecord(cloned);
    });
  }

  async remove(quoteId) {
    return this._withTx(() => this._records.delete(String(quoteId || '')));
  }

  async pruneExpired(nowMs = Date.now()) {
    return this._withTx(() => {
      const refNow = Number(nowMs);
      const removed = [];
      for (const [k, rec] of this._records.entries()) {
        if (!rec || Number(rec.expiresAtMs || 0) <= refNow) {
          this._records.delete(k);
          removed.push(k);
        }
      }
      return removed;
    });
  }

  async close() {}
}

/**
 * Crash-safe atomic 0600 JSON reservation store keyed by wallet/solver scope.
 * Writes via unique temp file -> explicit chmod 0600 -> atomic rename into place.
 * Fail-closed on corruption: if an existing reservation file cannot be read, parsed, or validated,
 * marks `corrupted = true`, throws `RESERVATION_STORE_CORRUPTED`, and refuses all overwrites
 * until explicitly archived and reset via `archiveAndReset()`.
 */
class AtomicFileReservationStore {
  constructor({
    filePath,
    scopeKey = null,
    solverId = null,
    mode = 0o600,
    dirMode = 0o700,
    logger = () => {},
  } = {}) {
    if (!filePath || typeof filePath !== 'string') {
      throw new Error('AtomicFileReservationStore requires filePath');
    }
    this.filePath = path.resolve(filePath);
    this.scopeKey = scopeKey ? String(scopeKey) : null;
    this.solverId = solverId ? String(solverId) : null;
    this.mode = mode;
    this.dirMode = dirMode;
    this.logger = logger;
    this.shared = false;
    this.corrupted = false;
    this.corruptionError = null;
    this._cache = null;
    this._txChain = Promise.resolve();
  }

  _withTx(fn) {
    const run = this._txChain.then(fn, fn);
    this._txChain = run.then(() => undefined, () => undefined);
    return run;
  }

  _makeCorruptionError(message, cause = null) {
    const err = new Error(`Corrupted reservation file ${this.filePath}: ${message}`);
    err.code = RESERVATION_STORE_CORRUPTED;
    err.filePath = this.filePath;
    if (cause) err.cause = cause;
    this.corrupted = true;
    this.corruptionError = err;
    this.logger(`[reservation-store] CORRUPTED ${this.filePath}: ${message}`);
    return err;
  }

  _assertNotCorrupted() {
    if (this.corrupted) {
      throw this.corruptionError || this._makeCorruptionError('Reservation store is marked corrupted');
    }
  }

  _readDiskMap() {
    this._assertNotCorrupted();
    if (!fs.existsSync(this.filePath)) return {};
    let raw;
    try {
      raw = fs.readFileSync(this.filePath, 'utf8');
    } catch (err) {
      throw this._makeCorruptionError(`Failed to read file (${err?.message || err})`, err);
    }
    if (!raw || !raw.trim()) {
      throw this._makeCorruptionError('File is empty or truncated (0 bytes)');
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw this._makeCorruptionError(`Invalid JSON (${err?.message || err})`, err);
    }
    if (!isPlainObject(parsed)) {
      throw this._makeCorruptionError('Root JSON value must be an object');
    }
    let source;
    if (Object.prototype.hasOwnProperty.call(parsed, 'reservations')) {
      if (!isPlainObject(parsed.reservations)) {
        throw this._makeCorruptionError('Expected "reservations" field to be an object');
      }
      source = parsed.reservations;
    } else {
      source = parsed;
    }
    const out = {};
    for (const [k, v] of Object.entries(source)) {
      try {
        const validated = validateReservationRecordStrict(v, k);
        out[validated.quoteId] = validated;
      } catch (err) {
        throw this._makeCorruptionError(`Invalid reservation entry "${k}": ${err?.message || err}`, err);
      }
    }
    return out;
  }

  _writeDiskMap(mapObj) {
    this._assertNotCorrupted();
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: this.dirMode });
      try {
        fs.chmodSync(dir, this.dirMode);
      } catch {
        // ignore best-effort dir chmod on non-POSIX filesystems
      }
    }
    const payload = {
      version: 1,
      scopeKey: this.scopeKey,
      solverId: this.solverId,
      updatedAtMs: Date.now(),
      reservations: mapObj,
    };
    const tmpPath = `${this.filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + '\n', { encoding: 'utf8', mode: this.mode });
    try {
      fs.chmodSync(tmpPath, this.mode);
    } catch {
      // ignore on platforms without POSIX chmod
    }
    fs.renameSync(tmpPath, this.filePath);
    try {
      fs.chmodSync(this.filePath, this.mode);
    } catch {
      // ignore on platforms without POSIX chmod
    }
  }

  _ensureCache() {
    this._assertNotCorrupted();
    if (this._cache === null) {
      this._cache = this._readDiskMap();
    }
    return this._cache;
  }

  async loadAll() {
    return this._withTx(() => {
      this._cache = this._readDiskMap();
      return Object.values(this._cache).map(cloneReservationRecord);
    });
  }

  async tryReserve({ scopeKey = null, reservation, spendableByAsset = {}, maxActiveReservations = 256, nowMs = Date.now() } = {}) {
    return this._withTx(() => {
      const mapObj = this._ensureCache();
      const evalRes = evaluateTryReserveOnMap(mapObj, {
        scopeKey,
        reservation,
        spendableByAsset,
        maxActiveReservations,
        nowMs,
      });
      if (evalRes.prunedIds.length > 0 || evalRes.ok) {
        this._cache = evalRes.nextMap;
        this._writeDiskMap(this._cache);
      }
      const { nextMap: _drop, ...publicRes } = evalRes;
      return publicRes;
    });
  }

  async upsert(reservation) {
    return this._withTx(() => {
      const validated = validateReservationRecordStrict(reservation);
      const mapObj = this._ensureCache();
      mapObj[validated.quoteId] = validated;
      this._writeDiskMap(mapObj);
      return cloneReservationRecord(validated);
    });
  }

  async remove(quoteId) {
    return this._withTx(() => {
      const key = String(quoteId || '');
      const mapObj = this._ensureCache();
      if (!Object.prototype.hasOwnProperty.call(mapObj, key)) return false;
      delete mapObj[key];
      this._writeDiskMap(mapObj);
      return true;
    });
  }

  async pruneExpired(nowMs = Date.now()) {
    return this._withTx(() => {
      const refNow = Number(nowMs);
      const mapObj = this._ensureCache();
      const removed = [];
      for (const [k, rec] of Object.entries(mapObj)) {
        if (!rec || Number(rec.expiresAtMs || 0) <= refNow) {
          delete mapObj[k];
          removed.push(k);
        }
      }
      if (removed.length > 0) {
        this._writeDiskMap(mapObj);
      }
      return removed;
    });
  }

  async archiveAndReset({ initialReservations = {}, nowMs = Date.now() } = {}) {
    return this._withTx(() => {
      const validatedMap = {};
      const entries = Array.isArray(initialReservations)
        ? initialReservations.map((r) => [r?.quoteId, r])
        : Object.entries(initialReservations || {});
      for (const [k, v] of entries) {
        const rec = validateReservationRecordStrict(v, k);
        validatedMap[rec.quoteId] = rec;
      }

      let backupFilePath = null;
      if (fs.existsSync(this.filePath)) {
        let candidate = `${this.filePath}.corrupt-${Number(nowMs)}.bak`;
        if (fs.existsSync(candidate)) {
          candidate = `${this.filePath}.corrupt-${Number(nowMs)}-${crypto.randomBytes(4).toString('hex')}.bak`;
        }
        fs.renameSync(this.filePath, candidate);
        try {
          fs.chmodSync(candidate, this.mode);
        } catch {
          // ignore best-effort chmod
        }
        backupFilePath = candidate;
      }

      this.corrupted = false;
      this.corruptionError = null;
      this._cache = validatedMap;
      this._writeDiskMap(this._cache);
      return {
        backupFilePath,
        restoredCount: Object.keys(validatedMap).length,
      };
    });
  }

  async close() {}
}

/**
 * Distributed Compare-And-Swap (CAS) reservation store adapter (`shared = true`).
 * Wraps any optimistic versioned KV/DB backend (`loadVersioned(scopeKey)` + `saveVersioned(scopeKey, expectedVersion, nextReservations)`)
 * — such as Redis `WATCH`/`MULTI`/`EXEC`, PostgreSQL `UPDATE ... WHERE version = $expected`, DynamoDB
 * conditional writes, or etcd ModRevision — to deliver exact arbitrary-precision BigInt atomic
 * `tryReserve`, `upsert`, `remove`, and `pruneExpired` across multiple solver servers.
 */
class CasReservationStoreAdapter {
  constructor({
    loadVersioned,
    saveVersioned,
    scopeKey = 'default',
    maxRetries = 16,
    retryBaseDelayMs = 2,
    closeFn = null,
    logger = () => {},
  } = {}) {
    if (typeof loadVersioned !== 'function' || typeof saveVersioned !== 'function') {
      throw new Error('CasReservationStoreAdapter requires loadVersioned and saveVersioned functions');
    }
    this.loadVersioned = loadVersioned;
    this.saveVersioned = saveVersioned;
    this.defaultScopeKey = String(scopeKey || 'default');
    this.maxRetries = Math.max(1, Number(maxRetries || 16));
    this.retryBaseDelayMs = Math.max(0, Number(retryBaseDelayMs ?? 2));
    this.closeFn = typeof closeFn === 'function' ? closeFn : null;
    this.logger = logger;
    this.shared = true;
    this.corrupted = false;
    this.corruptionError = null;
  }

  _normalizeSnapshot(snap) {
    if (snap === null || snap === undefined) {
      return { version: 0, mapObj: {} };
    }
    if (!isPlainObject(snap)) {
      const err = new Error('Distributed reservation snapshot must be an object');
      err.code = RESERVATION_STORE_CORRUPTED;
      this.corrupted = true;
      this.corruptionError = err;
      throw err;
    }
    const version = snap.version ?? 0;
    const rawMap = snap.reservations ?? {};
    if (!isPlainObject(rawMap)) {
      const err = new Error('Distributed reservation snapshot "reservations" must be an object');
      err.code = RESERVATION_STORE_CORRUPTED;
      this.corrupted = true;
      this.corruptionError = err;
      throw err;
    }
    const mapObj = {};
    for (const [k, v] of Object.entries(rawMap)) {
      try {
        const rec = validateReservationRecordStrict(v, k);
        mapObj[rec.quoteId] = rec;
      } catch (parseErr) {
        const err = new Error(`Invalid distributed reservation entry "${k}": ${parseErr?.message || parseErr}`);
        err.code = RESERVATION_STORE_CORRUPTED;
        err.cause = parseErr;
        this.corrupted = true;
        this.corruptionError = err;
        throw err;
      }
    }
    return { version, mapObj };
  }

  async _casLoop(scopeKey, mutatorFn, { returnOnExhausted = null } = {}) {
    const resolvedScope = String(scopeKey || this.defaultScopeKey);
    for (let attempt = 0; attempt < this.maxRetries; attempt += 1) {
      const snap = await this.loadVersioned(resolvedScope);
      const { version, mapObj } = this._normalizeSnapshot(snap);
      const step = mutatorFn(mapObj);
      if (!step.shouldCommit) {
        return step.result;
      }
      const saved = await this.saveVersioned(resolvedScope, version, step.nextMap);
      const committed = typeof saved === 'boolean' ? saved : Boolean(saved?.ok);
      if (committed) {
        return step.result;
      }
      if (this.retryBaseDelayMs > 0) {
        const delayMs = this.retryBaseDelayMs * (attempt + 1) + Math.floor(Math.random() * Math.max(1, this.retryBaseDelayMs));
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
    if (returnOnExhausted) {
      return returnOnExhausted();
    }
    throw new Error(`CAS reservation store contention exhausted after ${this.maxRetries} retries (scope=${resolvedScope})`);
  }

  async loadAll(scopeKey = null) {
    const resolvedScope = String(scopeKey || this.defaultScopeKey);
    const snap = await this.loadVersioned(resolvedScope);
    const { mapObj } = this._normalizeSnapshot(snap);
    return Object.values(mapObj).map(cloneReservationRecord);
  }

  async tryReserve({
    scopeKey = null,
    reservation,
    spendableByAsset = {},
    maxActiveReservations = 256,
    nowMs = Date.now(),
  } = {}) {
    return this._casLoop(
      scopeKey,
      (mapObj) => {
        const evalRes = evaluateTryReserveOnMap(mapObj, {
          scopeKey,
          reservation,
          spendableByAsset,
          maxActiveReservations,
          nowMs,
        });
        const { nextMap, ...publicRes } = evalRes;
        return {
          shouldCommit: Boolean(evalRes.ok),
          nextMap,
          result: publicRes,
        };
      },
      { returnOnExhausted: () => ({ ok: false, reason: 'cas_contention_exhausted' }) }
    );
  }

  async upsert(reservation, scopeKey = null) {
    const validated = validateReservationRecordStrict(reservation);
    return this._casLoop(scopeKey, (mapObj) => {
      const nextMap = { ...mapObj, [validated.quoteId]: validated };
      return {
        shouldCommit: true,
        nextMap,
        result: cloneReservationRecord(validated),
      };
    });
  }

  async remove(quoteId, scopeKey = null) {
    const key = String(quoteId || '');
    return this._casLoop(scopeKey, (mapObj) => {
      if (!Object.prototype.hasOwnProperty.call(mapObj, key)) {
        return { shouldCommit: false, nextMap: mapObj, result: false };
      }
      const nextMap = { ...mapObj };
      delete nextMap[key];
      return { shouldCommit: true, nextMap, result: true };
    });
  }

  async pruneExpired(nowMs = Date.now(), scopeKey = null) {
    const refNow = Number(nowMs);
    return this._casLoop(scopeKey, (mapObj) => {
      const nextMap = {};
      const removed = [];
      for (const [k, rec] of Object.entries(mapObj)) {
        if (!rec || Number(rec.expiresAtMs || 0) <= refNow) {
          removed.push(k);
        } else {
          nextMap[k] = rec;
        }
      }
      return {
        shouldCommit: removed.length > 0,
        nextMap,
        result: removed,
      };
    });
  }

  async close() {
    if (this.closeFn) await this.closeFn();
  }
}

function createCasReservationStore(opts) {
  return new CasReservationStoreAdapter(opts);
}

function isPidAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (err) {
    if (err && err.code === 'EPERM') return true;
    return false;
  }
}

/**
 * Cross-instance wallet-scoped lockfile with PID liveness check + heartbeat lease TTL.
 * Prevents two uncoordinated solver processes from sharing the same wallet file simultaneously,
 * while safely reclaiming stale lockfiles left behind after an abrupt crash/SIGKILL.
 */
class WalletScopedLock {
  constructor({
    lockFilePath = null,
    stateDir = null,
    scopeKey = null,
    walletFilePath = null,
    solverId = null,
    wallets = {},
    solverSourceAddresses = {},
    leaseTtlMs = 30_000,
    heartbeatMs = 10_000,
    nowFn = () => Date.now(),
    isPidAliveFn = isPidAlive,
    hostname = os.hostname(),
    pid = process.pid,
    mode = 0o600,
    dirMode = 0o700,
    logger = () => {},
  } = {}) {
    this.solverId = solverId ? String(solverId) : null;
    this.scopeKey = scopeKey || computeSolverWalletScopeKey({
      solverId: this.solverId,
      wallets,
      solverSourceAddresses,
      walletFilePath,
    });
    if (lockFilePath) {
      this.lockFilePath = path.resolve(lockFilePath);
    } else if (stateDir) {
      this.lockFilePath = path.join(path.resolve(stateDir), `solver-wallet-${this.scopeKey}.lock`);
    } else if (walletFilePath) {
      this.lockFilePath = path.join(path.dirname(path.resolve(walletFilePath)), `solver-wallet-${this.scopeKey}.lock`);
    } else {
      this.lockFilePath = path.join(os.tmpdir(), `superdex-solver-wallet-${this.scopeKey}.lock`);
    }
    this.instanceId = crypto.randomBytes(12).toString('hex');
    this.leaseTtlMs = Math.max(2_000, Number(leaseTtlMs || 30_000));
    this.heartbeatMs = Math.max(500, Math.min(Math.floor(this.leaseTtlMs / 2), Number(heartbeatMs || 10_000)));
    this.nowFn = typeof nowFn === 'function' ? nowFn : () => Date.now();
    this.isPidAliveFn = typeof isPidAliveFn === 'function' ? isPidAliveFn : isPidAlive;
    this.hostname = String(hostname || os.hostname());
    this.pid = Number(pid || process.pid);
    this.mode = mode;
    this.dirMode = dirMode;
    this.logger = logger;

    this._acquired = false;
    this._acquiredAtMs = null;
    this._heartbeatTimer = null;
    this._onProcessExit = () => {
      try {
        this.release();
      } catch {
        // ignore exit cleanup errors
      }
    };
  }

  _buildPayload(nowMs) {
    return {
      version: 1,
      scopeKey: this.scopeKey,
      solverId: this.solverId,
      instanceId: this.instanceId,
      pid: this.pid,
      hostname: this.hostname,
      acquiredAtMs: this._acquiredAtMs || nowMs,
      heartbeatAtMs: nowMs,
      leaseTtlMs: this.leaseTtlMs,
    };
  }

  _readLockRecord() {
    try {
      const raw = fs.readFileSync(this.lockFilePath, 'utf8');
      if (!raw || !raw.trim()) return null;
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch (err) {
      if (err && err.code === 'ENOENT') return { _missing: true };
      return null;
    }
  }

  _isLockRecordAlive(rec, nowMs) {
    if (!rec || typeof rec !== 'object' || rec._missing) return false;
    const leaseMs = Math.max(1000, Number(rec.leaseTtlMs || this.leaseTtlMs));
    const lastBeat = Number(rec.heartbeatAtMs || rec.acquiredAtMs || 0);
    if (!Number.isFinite(lastBeat) || lastBeat + leaseMs <= nowMs) {
      return false;
    }
    if (rec.hostname && rec.hostname === this.hostname && Number.isInteger(rec.pid) && rec.pid > 0) {
      if (!this.isPidAliveFn(rec.pid)) {
        return false;
      }
    }
    return true;
  }

  _startHeartbeat() {
    if (this._heartbeatTimer) clearInterval(this._heartbeatTimer);
    this._heartbeatTimer = setInterval(() => {
      try {
        this.renew();
      } catch (err) {
        this.logger(`[wallet-lock] Lease renewal warning for ${this.lockFilePath}: ${err?.message || err}`);
      }
    }, this.heartbeatMs);
    if (typeof this._heartbeatTimer.unref === 'function') {
      this._heartbeatTimer.unref();
    }
    process.once('exit', this._onProcessExit);
  }

  acquire() {
    if (this._acquired) {
      return this._buildPayload(Number(this.nowFn()));
    }
    const dir = path.dirname(this.lockFilePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: this.dirMode });
      try {
        fs.chmodSync(dir, this.dirMode);
      } catch {
        // ignore
      }
    }

    for (let attempt = 0; attempt < 4; attempt += 1) {
      const nowMs = Number(this.nowFn());
      this._acquiredAtMs = nowMs;
      const payload = this._buildPayload(nowMs);
      const serialized = JSON.stringify(payload, null, 2) + '\n';
      try {
        const fd = fs.openSync(this.lockFilePath, 'wx', this.mode);
        try {
          fs.writeFileSync(fd, serialized, 'utf8');
        } finally {
          fs.closeSync(fd);
        }
        try {
          fs.chmodSync(this.lockFilePath, this.mode);
        } catch {
          // ignore
        }
        const check = this._readLockRecord();
        if (check && !check._missing && check.instanceId === this.instanceId) {
          this._acquired = true;
          this._startHeartbeat();
          return payload;
        }
      } catch (err) {
        if (!err || err.code !== 'EEXIST') {
          throw err;
        }
        const existing = this._readLockRecord();
        if (existing && existing._missing) {
          continue;
        }
        if (this._isLockRecordAlive(existing, nowMs)) {
          const lockErr = new Error(
            `Solver wallet scope ${this.scopeKey} is already locked by pid=${existing.pid} ` +
            `host=${existing.hostname || 'unknown'} instance=${existing.instanceId || 'unknown'} ` +
            `(lockfile=${this.lockFilePath}). Do not run two uncoordinated solver processes against ` +
            `the same wallet file — run one FederatedSolverMesh across multiple clusters or use a ` +
            `coordinated shared reservationStore.`
          );
          lockErr.code = 'SOLVER_WALLET_LOCKED';
          lockErr.lockInfo = existing;
          lockErr.lockFilePath = this.lockFilePath;
          throw lockErr;
        }
        // Stale lockfile (dead PID or expired lease): verify unchanged before unlinking so we don't clobber a racing winner
        const recheck = this._readLockRecord();
        if (recheck && recheck._missing) continue;
        const stillSameStale =
          (!existing && !recheck) ||
          (existing && recheck &&
            existing.instanceId === recheck.instanceId &&
            existing.heartbeatAtMs === recheck.heartbeatAtMs);
        if (stillSameStale) {
          try {
            fs.unlinkSync(this.lockFilePath);
            this.logger(
              `[wallet-lock] Reclaimed stale solver wallet lock ${this.lockFilePath} ` +
              `(prev pid=${existing?.pid ?? '?'}, host=${existing?.hostname ?? '?'})`
            );
          } catch (unlinkErr) {
            if (!unlinkErr || unlinkErr.code !== 'ENOENT') throw unlinkErr;
          }
        }
      }
    }

    const raceErr = new Error(`Failed to acquire solver wallet lock after concurrent reclamation attempts: ${this.lockFilePath}`);
    raceErr.code = 'SOLVER_WALLET_LOCKED';
    raceErr.lockFilePath = this.lockFilePath;
    throw raceErr;
  }

  renew() {
    if (!this._acquired) return false;
    const existing = this._readLockRecord();
    if (!existing || existing._missing || existing.instanceId !== this.instanceId) {
      this._acquired = false;
      if (this._heartbeatTimer) {
        clearInterval(this._heartbeatTimer);
        this._heartbeatTimer = null;
      }
      return false;
    }
    const payload = this._buildPayload(Number(this.nowFn()));
    const tmpPath = `${this.lockFilePath}.${this.instanceId}.renew.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + '\n', { encoding: 'utf8', mode: this.mode });
    try {
      fs.chmodSync(tmpPath, this.mode);
    } catch {
      // ignore
    }
    fs.renameSync(tmpPath, this.lockFilePath);
    try {
      fs.chmodSync(this.lockFilePath, this.mode);
    } catch {
      // ignore
    }
    return true;
  }

  release() {
    if (this._heartbeatTimer) {
      clearInterval(this._heartbeatTimer);
      this._heartbeatTimer = null;
    }
    try {
      process.removeListener('exit', this._onProcessExit);
    } catch {
      // ignore
    }
    if (!this._acquired) return false;
    this._acquired = false;
    const existing = this._readLockRecord();
    if (existing && !existing._missing && existing.instanceId === this.instanceId) {
      try {
        fs.unlinkSync(this.lockFilePath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }
      return true;
    }
    return false;
  }
}

class FederatedSolverMesh {
  constructor({
    trader = null,
    secretKeyHex,
    label = null,
    router,
    deliveryExecutor = null,
    sourceLiquidity = null,
    wallets = {},
    chainStateProvider = null,
    staticClusters = [],
    clusters = [],
    peerUrls = [],
    enableXahauDiscovery = false,
    xahauDiscoveryRpcUrls = DEFAULT_XAHAU_DISCOVERY_RPCS,
    xahauDiscoveryAccount = XAHAU_DISCOVERY_BEACON_ACCOUNT,
    xahauDiscoveryDestTag = XAHAU_DISCOVERY_DEST_TAG,
    xahauDiscoveryIntervalMs = 30_000,
    httpClient = httpRequest,
    createQuorumClient = null,
    minRemoteQuorumThreshold = 3,
    allowedCodeHashes = null,
    allowUntrustedRemoteClusters = false,
    trustedClusterIds = null,
    trustedOperatorPubKeys = null,
    maxProtocolFeeBps = 100,
    maxIntentAtomicByAsset = {},
    minEdgeBps = 15,
    evrBoostMode = false,
    evrBoostEdgeBps = 5,
    allowBondedInbound = true,
    allowJitSourcingQuote = false,
    jitFundingAssets = null,
    minOutbidBps = 10,
    localSolverPayoutMode = 'balance',
    solverPayoutAddresses = {},
    solverSourceAddresses = {},
    autoSourceOnShortfall = false,
    autoRebalanceAfterFill = false,
    pollUpstreamSettlement = false,
    withdrawSpotToL1 = false,
    deliveryFeeBufferByAsset = {},
    deliverBestNetOut = true,
    supportedAssets = null,
    venues = null,
    announceIntervalMs = 60_000,
    nonceStart = 1,
    reservationStore = null,
    reservationFilePath = null,
    stateDir = null,
    walletFilePath = null,
    lockedSwapHoldMs = 15 * 60 * 1000,
    slowChainLockedHoldMs = 30 * 60 * 1000,
    logger = () => {},
  } = {}) {
    if (!secretKeyHex) throw new Error('FederatedSolverMesh requires secretKeyHex');
    if (!router) throw new Error('FederatedSolverMesh requires router');
    const derived = deriveTraderIdentity(secretKeyHex);
    this.trader = trader || derived.traderId;
    this.publicKeyHex = derived.publicKeyHex;
    this.secretKeyHex = secretKeyHex;
    this.label = label || `mesh-${this.trader.slice(5, 13)}`;
    this.router = router;
    this.deliveryExecutor = deliveryExecutor;
    this.sourceLiquidity = typeof sourceLiquidity === 'function' ? sourceLiquidity : null;
    this.wallets = resolveMeshSolverWallets(wallets);
    this.chainStateProvider = chainStateProvider || deliveryExecutor?.chainStateProvider || null;
    this.staticClusters = Array.isArray(clusters) && clusters.length > 0
      ? clusters.map((c) => ({ ...c }))
      : (Array.isArray(staticClusters) ? staticClusters.map((c) => ({ ...c })) : []);
    this.peerUrls = [...new Set((peerUrls || []).map(normalizePeerUrl).filter(Boolean))];
    this.enableXahauDiscovery = Boolean(enableXahauDiscovery);
    this.xahauDiscoveryRpcUrls = Array.isArray(xahauDiscoveryRpcUrls) ? [...xahauDiscoveryRpcUrls] : [xahauDiscoveryRpcUrls];
    this.xahauDiscoveryAccount = String(xahauDiscoveryAccount || XAHAU_DISCOVERY_BEACON_ACCOUNT).trim();
    this.xahauDiscoveryDestTag = Number(xahauDiscoveryDestTag ?? XAHAU_DISCOVERY_DEST_TAG);
    this.xahauDiscoveryIntervalMs = Math.max(5_000, Number(xahauDiscoveryIntervalMs || 30_000));
    this._lastXahauDiscoveryMs = 0;
    this._xahauDiscoveredUrls = [];
    this.httpClient = httpClient;
    this.createQuorumClient = typeof createQuorumClient === 'function' ? createQuorumClient : null;
    this.minRemoteQuorumThreshold = Math.max(1, Number(minRemoteQuorumThreshold || 3));
    this.allowedCodeHashes = allowedCodeHashes
      ? new Set([...allowedCodeHashes].map((h) => String(h).trim().toLowerCase()).filter(Boolean))
      : null;
    this.allowUntrustedRemoteClusters = Boolean(allowUntrustedRemoteClusters);
    this.trustedClusterIds = trustedClusterIds
      ? new Set([...trustedClusterIds].map((c) => String(c).trim()).filter(Boolean))
      : null;
    this.trustedOperatorPubKeys = trustedOperatorPubKeys
      ? new Set([...trustedOperatorPubKeys].map((k) => String(k).trim().toLowerCase()).filter(Boolean))
      : null;
    this.maxProtocolFeeBps = Math.max(0, Number(maxProtocolFeeBps ?? 100));
    this.maxIntentAtomicByAsset = { ...maxIntentAtomicByAsset };
    this.minEdgeBps = BigInt(Math.max(0, Number(minEdgeBps ?? 15)));
    this.evrBoostMode = Boolean(evrBoostMode);
    this.evrBoostEdgeBps = Math.max(0, Math.min(500, Number(evrBoostEdgeBps ?? 5)));
    this.minOutbidBps = BigInt(Math.max(1, Number(minOutbidBps ?? 10)));
    this.localSolverPayoutMode = localSolverPayoutMode === 'l1' ? 'l1' : 'balance';
    this.solverPayoutAddresses = { ...solverPayoutAddresses };
    this.solverSourceAddresses = { ...solverSourceAddresses };
    this.autoSourceOnShortfall = Boolean(autoSourceOnShortfall);
    this.autoRebalanceAfterFill = Boolean(autoRebalanceAfterFill);
    this.pollUpstreamSettlement = Boolean(pollUpstreamSettlement);
    this.withdrawSpotToL1 = Boolean(withdrawSpotToL1);
    this.deliveryFeeBufferByAsset = { ...deliveryFeeBufferByAsset };
    this.deliverBestNetOut = Boolean(deliverBestNetOut);
    this.supportedAssets = Array.isArray(supportedAssets)
      ? supportedAssets
      : Object.keys(router?.config?.assets || {
          BTC: 1, LTC: 1, XMR: 1, ZEC: 1, DASH: 1, SOL: 1, ALGO: 1, NEAR: 1, ADA: 1, XRP: 1, XAH: 1, EVR: 1, XLM: 1, RLUSD: 1,
        });
    this.venues = Array.isArray(venues)
      ? venues
      : (Array.isArray(router?.venues) ? router.venues.map((v) => v?.name || v?.constructor?.name || 'venue') : []);
    this.announceIntervalMs = Math.max(5_000, Number(announceIntervalMs || 60_000));
    this.nonceStart = Math.max(1, Number(nonceStart || 1));
    this.logger = logger;

    this._discoveredClusters = new Map();
    this._quorumClients = new Map();
    this._noncesByCluster = new Map();
    this._lastAnnouncedAt = new Map();
    this.quoteResponder = new SolverQuoteResponder({
      secretKeyHex: this.secretKeyHex,
      router: this.router,
      peerUrls: [
        ...this.staticClusters.map((c) => c.webUrl).filter(Boolean),
        ...this.peerUrls,
      ],
      httpClient: this.httpClient,
      chainStateProvider: this.chainStateProvider,
      wallets: this.wallets,
      solverSourceAddresses: this._allSolverAddresses(),
      config: this.router?.config || null,
      deliveryFeeBufferByAsset: this.deliveryFeeBufferByAsset,
      minEdgeBps: Number(this.minEdgeBps),
      evrBoostMode: this.evrBoostMode,
      evrBoostEdgeBps: this.evrBoostEdgeBps,
      allowBondedInbound: this.evrBoostMode ? true : allowBondedInbound,
      allowJitSourcingQuote: this.evrBoostMode ? true : allowJitSourcingQuote,
      jitFundingAssets: Array.isArray(jitFundingAssets) && jitFundingAssets.length > 0
        ? jitFundingAssets
        : undefined,
      maxIntentAtomicByAsset: this.maxIntentAtomicByAsset,
      reservationStore,
      reservationFilePath,
      stateDir,
      walletFilePath,
      lockedSwapHoldMs,
      slowChainLockedHoldMs,
      logger: this.logger,
    });
  }

  startQuoteResponder() {
    this.quoteResponder.start();
    return this.quoteResponder;
  }

  stopQuoteResponder() {
    this.quoteResponder.stop();
  }

  _nextNonce(clusterKey) {
    const next = this._noncesByCluster.get(clusterKey) || this.nonceStart;
    this._noncesByCluster.set(clusterKey, next + 1);
    return next;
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

  _clusterKey(cluster) {
    if (cluster.clusterId) return String(cluster.clusterId);
    if (Array.isArray(cluster.endpoints) && cluster.endpoints.length > 0) {
      return [...cluster.endpoints].sort().join('|');
    }
    return String(cluster.webUrl || 'unknown-cluster');
  }

  _getClient(cluster) {
    if (cluster.client) return cluster.client;
    const key = this._clusterKey(cluster);
    if (this._quorumClients.has(key)) return this._quorumClients.get(key);
    let client;
    if (this.createQuorumClient) {
      client = this.createQuorumClient(cluster);
    } else {
      client = new SuperDexQuorumClient({
        endpoints: cluster.endpoints || [],
        quorumThreshold: Number(cluster.quorumThreshold || (cluster.endpoints || []).length || 1),
        timeoutMs: 12000,
        writeTimeoutMs: 45000,
      });
    }
    this._quorumClients.set(key, client);
    return client;
  }

  async _queryCluster(client, q) {
    if (typeof client.queryReadQuorum === 'function') {
      const res = await client.queryReadQuorum(q);
      if (!res?.ok) throw new Error(`Quorum read failed for ${q.type}`);
      return res.value;
    }
    return client.query(q);
  }

  async _submitCluster(client, clusterKey, actionPayload) {
    const withMeta = {
      ...actionPayload,
      trader: this.trader,
      nonce: this._nextNonce(clusterKey),
    };
    if (typeof client.submitSignedAction === 'function') {
      return client.submitSignedAction(withMeta, this.secretKeyHex);
    }
    const signed = signSuperDexAction(withMeta, this.secretKeyHex);
    return client.submit(signed);
  }

  async discoverClusters() {
    const targets = new Map();
    for (const sc of this.staticClusters) {
      targets.set(this._clusterKey(sc), { ...sc });
    }
    const now = Date.now();
    if (this.enableXahauDiscovery && (now - this._lastXahauDiscoveryMs >= this.xahauDiscoveryIntervalMs || this._lastXahauDiscoveryMs === 0)) {
      this._lastXahauDiscoveryMs = now;
      try {
        const xahDisc = await discoverClustersFromXahau({
          rpcUrls: this.xahauDiscoveryRpcUrls,
          beaconAccount: this.xahauDiscoveryAccount,
          destTag: this.xahauDiscoveryDestTag,
          minQuorumThreshold: this.minRemoteQuorumThreshold,
          nowMs: now,
          httpClient: this.httpClient,
        });
        if (xahDisc.ok) {
          const urls = [];
          for (const b of xahDisc.clusters) {
            if (Array.isArray(b.webUrls) && b.webUrls.length > 0) {
              urls.push(b.webUrls[0]);
            }
          }
          const prevCount = this._xahauDiscoveredUrls.length;
          this._xahauDiscoveredUrls = [...new Set(urls)];
          if (this._xahauDiscoveredUrls.length > 0 && this._xahauDiscoveredUrls.length !== prevCount) {
            this.logger(`[federation-mesh] Xahau on-chain discovery found ${this._xahauDiscoveredUrls.length} live SuperDex cluster(s)`);
          }
        }
      } catch (err) {
        this.logger(`[federation-mesh] Xahau discovery warning: ${err?.message || err}`);
      }
    }
    const candidatePeerUrls = [...new Set([...this.peerUrls, ...this._xahauDiscoveredUrls])];
    for (const peerBase of candidatePeerUrls) {
      try {
        const res = await this.httpClient(`${peerBase}/api/federation/rfqs`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          timeoutMs: 8000,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) continue;
        const data = JSON.parse(res.text || '{}');
        if (!data.ok || !Array.isArray(data.endpoints) || data.endpoints.length === 0) continue;
        const cluster = {
          clusterId: data.clusterId || peerBase,
          webUrl: peerBase,
          endpoints: data.endpoints,
          quorumThreshold: Number(data.quorumThreshold || data.endpoints.length),
          quorumSize: Number(data.quorumSize || data.endpoints.length),
          codeHash: data.codeHash || null,
          rfqProtocolFeeBps: Number(data.rfqProtocolFeeBps ?? 25),
          isLocal: false,
        };
        const key = this._clusterKey(cluster);
        if (!targets.has(key)) {
          targets.set(key, cluster);
        }
        this._discoveredClusters.set(key, cluster);
      } catch (err) {
        this.logger(`[federation-mesh] Discovery warning for ${peerBase}: ${err?.message || err}`);
      }
    }
    const discoveredList = [...targets.values()];
    if (this.quoteResponder) {
      this.quoteResponder.setPeerUrls([
        ...discoveredList.map((c) => c.webUrl).filter(Boolean),
        ...candidatePeerUrls,
      ]);
    }
    return discoveredList;
  }

  async announceToPeers(clusters = null, { force = false } = {}) {
    const list = Array.isArray(clusters) ? clusters : [...this.staticClusters, ...this._discoveredClusters.values()];
    const results = [];
    const now = Date.now();
    for (const cluster of list) {
      const base = normalizePeerUrl(cluster.webUrl);
      if (!base) continue;
      const last = this._lastAnnouncedAt.get(base) || 0;
      if (!force && now - last < this.announceIntervalMs) continue;
      try {
        const signed = signFederationAnnouncement(
          {
            clusterId: cluster.clusterId || null,
            label: this.label,
            supportedAssets: this.supportedAssets,
            venues: this.venues,
            minEdgeBps: Number(this.minEdgeBps),
            timestampMs: now,
          },
          this.secretKeyHex
        );
        const res = await this.httpClient(`${base}/api/federation/announce`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(signed),
          timeoutMs: 8000,
        });
        this._lastAnnouncedAt.set(base, now);
        results.push({ webUrl: base, ok: res.statusCode >= 200 && res.statusCode < 300, statusCode: res.statusCode });
      } catch (err) {
        results.push({ webUrl: base, ok: false, error: err?.message || String(err) });
      }
    }
    return results;
  }

  _checkRemoteClusterPolicy(cluster) {
    if (cluster.isLocal) return { ok: true };
    const qt = Number(cluster.quorumThreshold || 0);
    if (qt < this.minRemoteQuorumThreshold) {
      return {
        ok: false,
        reason: `remote_quorum_below_minimum:${qt}<${this.minRemoteQuorumThreshold}`,
      };
    }
    const explicitPeerSet = new Set([
      ...this.peerUrls,
      ...this.staticClusters.map((c) => normalizePeerUrl(c.webUrl)).filter(Boolean),
    ]);
    const isExplicitPeer = Boolean(cluster.webUrl && explicitPeerSet.has(normalizePeerUrl(cluster.webUrl)));
    const isStaticCluster = this.staticClusters.some((c) => this._clusterKey(c) === this._clusterKey(cluster));
    const isTrustedId = Boolean(this.trustedClusterIds && cluster.clusterId && this.trustedClusterIds.has(String(cluster.clusterId)));
    const isTrustedOp = Boolean(this.trustedOperatorPubKeys && cluster.operatorPubKey && this.trustedOperatorPubKeys.has(String(cluster.operatorPubKey).toLowerCase()));
    const isAllowedHash = Boolean(
      this.allowedCodeHashes &&
      this.allowedCodeHashes.size > 0 &&
      cluster.codeHash &&
      this.allowedCodeHashes.has(String(cluster.codeHash).trim().toLowerCase())
    );
    if (this.allowedCodeHashes && this.allowedCodeHashes.size > 0 && !isAllowedHash) {
      return { ok: false, reason: 'remote_code_hash_not_allowlisted' };
    }
    if (!this.allowUntrustedRemoteClusters && !isExplicitPeer && !isStaticCluster && !isTrustedId && !isTrustedOp && !isAllowedHash) {
      return { ok: false, reason: 'untrusted_discovered_cluster' };
    }
    const fee = Number(cluster.rfqProtocolFeeBps ?? 25);
    if (fee > this.maxProtocolFeeBps) {
      return { ok: false, reason: `remote_fee_too_high:${fee}>${this.maxProtocolFeeBps}` };
    }
    return { ok: true };
  }

  async _solveCluster(cluster, { dryRun = false, txParamsByChain = {} } = {}) {
    const clusterKey = this._clusterKey(cluster);
    const policy = this._checkRemoteClusterPolicy(cluster);
    if (!policy.ok) {
      return { clusterId: clusterKey, skipped: true, reason: policy.reason, actions: [] };
    }

    const client = this._getClient(cluster);
    const [statusRes, rfqRes] = await Promise.all([
      this._queryCluster(client, { type: 'status' }).catch(() => ({})),
      this._queryCluster(client, { type: 'rfq_intents' }),
    ]);
    const currentRound = Number(statusRes?.lastRound ?? 0);
    const allIntents = Array.isArray(rfqRes?.intents) ? rfqRes.intents : [];
    if (this.quoteResponder) {
      await this.quoteResponder.reconcileClusterIntents({
        clusterId: clusterKey,
        intents: allIntents,
        solverId: this.trader,
      });
    }
    const candidates = allIntents.filter((i) => {
      if (!i) return false;
      if (i.status === 'open') return true;
      if (
        i.status === 'locked' &&
        i.winningSolver === this.trader &&
        i.fundedFromSolverInbound === true &&
        !i.deliveryClaim?.txid
      ) {
        return true;
      }
      if (
        i.status === 'locked' &&
        i.winningSolver !== this.trader &&
        Number(i.auctionEndsAtRound || 0) >= currentRound &&
        Number(i.auctionEndsAtRound || 0) > 0
      ) {
        return true;
      }
      return false;
    });

    const solverAddrs = this._allSolverAddresses();
    const actions = [];

    for (const intent of candidates) {
      const maxCap = this.maxIntentAtomicByAsset[intent.inputAsset];
      if (maxCap !== undefined && BigInt(intent.amountIn) > BigInt(maxCap)) {
        actions.push({ clusterId: clusterKey, intentId: intent.id, status: 'skipped', reason: 'exceeds_asset_exposure_cap' });
        continue;
      }

      const quoteRes = await this.router.quoteBestRoute({
        inputAsset: intent.inputAsset,
        outputAsset: intent.outputAsset,
        amountInAtomic: BigInt(intent.amountIn),
      });
      if (!quoteRes.ok || !quoteRes.best) {
        actions.push({ clusterId: clusterKey, intentId: intent.id, status: 'skipped', reason: 'no_external_liquidity_quote' });
        continue;
      }

      const best = quoteRes.best;
      const minOut = BigInt(intent.minAmountOut);
      let netOut = BigInt(best.netSolverOutAtomic);

      if (
        intent.activateXahAccount &&
        intent.outputAsset === 'EVR' &&
        this.chainStateProvider &&
        typeof this.chainStateProvider.inspectXahauDestination === 'function'
      ) {
        const destState = await this.chainStateProvider.inspectXahauDestination(intent.destAddr).catch(() => null);
        if (destState && (!destState.exists || !destState.hasEvrTrustline)) {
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
            actions.push({ clusterId: clusterKey, intentId: intent.id, status: 'skipped', reason: 'insufficient_output_for_xah_activation' });
            continue;
          }
          netOut = BigInt(bundle.netEvrAfterActivationAtomic);
        }
      }

      const isPreLockedBondedInbound = Boolean(
        intent.status === 'locked' &&
        intent.winningSolver === this.trader &&
        intent.fundedFromSolverInbound === true
      );
      const isOutbid = intent.status === 'locked' && !isPreLockedBondedInbound;
      let requiredFloor = minOut;
      if (isOutbid) {
        const prevPromised = BigInt(intent.promisedAmountOut || intent.minAmountOut);
        const bpsDelta = (prevPromised * this.minOutbidBps) / BPS_DENOM;
        requiredFloor = prevPromised + (bpsDelta > 0n ? bpsDelta : 1n);
      }
      if (!isPreLockedBondedInbound && netOut < requiredFloor) {
        actions.push({
          clusterId: clusterKey,
          intentId: intent.id,
          status: 'skipped',
          reason: isOutbid ? 'cannot_beat_active_federated_bid' : 'quote_below_user_min_out',
        });
        continue;
      }

      const surplus = netOut > minOut ? netOut - minOut : 0n;
      const edgeBps = minOut > 0n ? (surplus * BPS_DENOM) / minOut : 0n;
      if (!isPreLockedBondedInbound && edgeBps < this.minEdgeBps) {
        actions.push({ clusterId: clusterKey, intentId: intent.id, status: 'skipped', reason: 'edge_below_min_threshold' });
        continue;
      }

      const promisedAmountOut = isPreLockedBondedInbound
        ? BigInt(intent.promisedAmountOut || intent.minAmountOut)
        : (this.deliverBestNetOut ? netOut : requiredFloor);
      const wantL1Payout = !intent.fundedFromSolverInbound && (!cluster.isLocal || this.localSolverPayoutMode === 'l1');
      const solverPayoutAddr = wantL1Payout ? (solverAddrs[intent.inputChain] || null) : null;
      if (!cluster.isLocal && !intent.fundedFromSolverInbound && !solverPayoutAddr) {
        actions.push({ clusterId: clusterKey, intentId: intent.id, status: 'skipped', reason: `missing_solver_l1_payout_addr:${intent.inputChain}` });
        continue;
      }

      if (dryRun) {
        actions.push({
          clusterId: clusterKey,
          intentId: intent.id,
          status: isOutbid ? 'planned_outbid' : 'planned',
          venue: best.venue,
          promisedAmountOut: promisedAmountOut.toString(),
          solverPayoutMode: intent.fundedFromSolverInbound ? 'direct_inbound' : (solverPayoutAddr ? 'l1' : 'balance'),
        });
        continue;
      }

      const solverSourceAddr = solverAddrs[intent.destChain] || null;
      let lockRes = { ok: true, preLockedBondedInbound: true };
      if (!isPreLockedBondedInbound) {
        lockRes = await this._submitCluster(client, clusterKey, {
          action: isOutbid ? 'bid_rfq_intent' : 'lock_rfq_intent',
          intentId: intent.id,
          promisedAmountOut: promisedAmountOut.toString(),
          solverPayoutMode: solverPayoutAddr ? 'l1' : 'balance',
          ...(solverPayoutAddr ? { solverPayoutAddr } : {}),
          ...(solverSourceAddr ? { solverSourceAddr } : {}),
        });
      }

      // Zero-trust BFT quorum ownership verification before sending native L1 funds (fail closed!)
      const verifyRes = await this._queryCluster(client, { type: 'rfq_intent', intentId: intent.id }).catch(() => null);
      const lockedIntent = verifyRes?.intent || null;
      if (!lockedIntent || lockedIntent.winningSolver !== this.trader) {
        if (intent.quoteId && this.quoteResponder) {
          await this.quoteResponder.completeIntentReservation(intent.id, {
            clusterId: clusterKey,
            quoteId: intent.quoteId,
          });
        }
        actions.push({
          clusterId: clusterKey,
          intentId: intent.id,
          status: 'skipped',
          reason: lockedIntent
            ? `lost_federated_lock_race:${lockedIntent.winningSolver || 'none'}`
            : 'lost_or_unverified_federated_lock',
        });
        continue;
      }
      const auctionEnd = Number(lockedIntent.auctionEndsAtRound || 0);
      const curRoundCheck = Number(verifyRes?.lastRound ?? currentRound ?? 0);
      if (auctionEnd > 0 && curRoundCheck <= auctionEnd) {
        actions.push({
          clusterId: clusterKey,
          intentId: intent.id,
          status: 'awaiting_auction_close',
          auctionEndsAtRound: auctionEnd,
          currentRound: curRoundCheck,
        });
        continue;
      }

      if (this.quoteResponder) {
        await this.quoteResponder.lockReservationForIntent(lockedIntent || intent, {
          clusterId: clusterKey,
          promisedAmountOut,
        });
      }

      let sourceRes = null;
      if (this.sourceLiquidity) {
        sourceRes = await this.sourceLiquidity({ cluster, intent, quote: best, promisedAmountOut });
      } else if (this.autoSourceOnShortfall) {
        const feeBuf = BigInt(this.deliveryFeeBufferByAsset[intent.outputAsset] || 0n);
        const avail = this.chainStateProvider && solverSourceAddr
          ? await this.chainStateProvider.fetchAssetBalance({ asset: intent.outputAsset, address: solverSourceAddr })
          : 0n;
        if (avail < promisedAmountOut + feeBuf) {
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
        throw new Error('FederatedSolverMesh requires deliveryExecutor in live mode');
      }
      let deliveryParams = typeof txParamsByChain === 'function'
        ? await txParamsByChain(intent, best, cluster)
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
          requiredAmountAtomic: promisedAmountOut,
        });
      }

      const delivery = await this.deliveryExecutor.deliver({
        intentId: intent.id,
        outputAsset: intent.outputAsset,
        destChain: intent.destChain,
        destAddr: intent.destAddr,
        amountAtomic: promisedAmountOut,
        activateXahAccount: Boolean(intent.activateXahAccount),
        txParams: deliveryParams || {},
      });
      if (intent.destChain === 'XMR' && this.chainStateProvider && typeof this.chainStateProvider.recordXmrBroadcastTxid === 'function') {
        this.chainStateProvider.recordXmrBroadcastTxid(delivery.txid, deliveryParams?._selectedKeys || []);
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

      const submitRes = await this._submitCluster(client, clusterKey, claimPayload);
      if (this.quoteResponder) {
        await this.quoteResponder.markDeliverySubmitted(intent.id, {
          clusterId: clusterKey,
          quoteId: intent.quoteId || null,
          txid: delivery.txid,
          outputAsset: intent.outputAsset,
        });
      }
      this.logger(
        `[federation-mesh] Delivered ${intent.id} on ${clusterKey} (${intent.inputAsset}->${intent.outputAsset}) via ${best.venue} tx=${delivery.txid}`
      );
      actions.push({
        clusterId: clusterKey,
        intentId: intent.id,
        status: 'delivery_submitted',
        wasOutbid: isOutbid,
        venue: best.venue,
        promisedAmountOut: promisedAmountOut.toString(),
        solverPayoutMode: solverPayoutAddr ? 'l1' : 'balance',
        deliveryTxid: delivery.txid,
        deliveryVout: delivery.vout ?? 0,
        lockRes,
        sourceRes,
        submitRes,
      });
    }

    return { clusterId: clusterKey, skipped: false, candidateCount: candidates.length, actions };
  }

  async runCycle({ dryRun = false, txParamsByChain = {} } = {}) {
    const clusters = await this.discoverClusters();
    const announcements = await this.announceToPeers(clusters);
    const perCluster = [];
    const allActions = [];
    for (const cluster of clusters) {
      try {
        const res = await this._solveCluster(cluster, { dryRun, txParamsByChain });
        perCluster.push(res);
        allActions.push(...(res.actions || []));
      } catch (err) {
        perCluster.push({
          clusterId: this._clusterKey(cluster),
          skipped: true,
          error: err?.message || String(err),
          actions: [],
        });
      }
    }
    return {
      clustersScanned: clusters.length,
      announcements,
      perCluster,
      actions: allActions,
    };
  }
}

class SolverQuoteResponder {
  constructor({
    secretKeyHex,
    router,
    peerUrls = [],
    clusterId = null,
    httpClient = httpRequest,
    chainStateProvider = null,
    inventoryProvider = null,
    wallets = {},
    solverSourceAddresses = {},
    config = null,
    deliveryFeeBufferByAsset = {},
    xahActivationDrops = 1_700_000n,
    inventoryCacheTtlMs = 1500,
    requireSpendableInventory = undefined,
    quoteTtlMs = 45_000,
    minEdgeBps = 15,
    evrBoostMode = false,
    evrBoostEdgeBps = 5,
    maxIntentAtomicByAsset = {},
    waitMs = 3500,
    maxIssuedQuotes = 256,
    routeCacheTtlMs = 2000,
    reservationStore = null,
    reservationFilePath = null,
    stateDir = null,
    walletFilePath = null,
    scopeKey = null,
    lockedSwapHoldMs = 15 * 60 * 1000,
    slowChainLockedHoldMs = 30 * 60 * 1000,
    allowBondedInbound = true,
    allowJitSourcingQuote = false,
    jitFundingAssets = ['USDC_SOL', 'SOL', 'XRP', 'ETH', 'BTC', 'XAH'],
    nowFn = () => Date.now(),
    logger = () => {},
  } = {}) {
    if (!secretKeyHex) throw new Error('SolverQuoteResponder requires secretKeyHex');
    if (!router) throw new Error('SolverQuoteResponder requires router');
    const derived = deriveTraderIdentity(secretKeyHex);
    this.solverId = derived.traderId;
    this.publicKeyHex = derived.publicKeyHex;
    this.secretKeyHex = secretKeyHex;
    this.router = router;
    this.clusterId = clusterId || null;
    this.httpClient = httpClient;
    this.chainStateProvider = chainStateProvider || null;
    this.inventoryProvider = typeof inventoryProvider === 'function' ? inventoryProvider : null;
    this.wallets = resolveMeshSolverWallets(wallets);
    this.solverSourceAddresses = { ...solverSourceAddresses };
    this.config = config || router?.config || null;
    this.deliveryFeeBufferByAsset = { ...deliveryFeeBufferByAsset };
    this.xahActivationDrops = BigInt(xahActivationDrops ?? 1_700_000n);
    this.inventoryCacheTtlMs = Math.max(0, Number(inventoryCacheTtlMs ?? 1500));
    this.requireSpendableInventory = requireSpendableInventory !== undefined
      ? Boolean(requireSpendableInventory)
      : Boolean(this.chainStateProvider || this.inventoryProvider);
    this.quoteTtlMs = Math.max(5_000, Math.min(300_000, Number(quoteTtlMs || 45_000)));
    this.minEdgeBps = Math.max(0, Math.min(5000, Number(minEdgeBps ?? 15)));
    this.evrBoostMode = Boolean(evrBoostMode);
    this.evrBoostEdgeBps = Math.max(0, Math.min(500, Number(evrBoostEdgeBps ?? 5)));
    this.maxIntentAtomicByAsset = { ...maxIntentAtomicByAsset };
    this.waitMs = Math.max(250, Math.min(5000, Number(waitMs || 3500)));
    this.maxIssuedQuotes = Math.max(16, Number(maxIssuedQuotes || 256));
    this.routeCacheTtlMs = Math.max(0, Number(routeCacheTtlMs ?? 2000));
    this.lockedSwapHoldMs = Math.max(60_000, Number(lockedSwapHoldMs || 15 * 60 * 1000));
    this.slowChainLockedHoldMs = Math.max(this.lockedSwapHoldMs, Number(slowChainLockedHoldMs || 30 * 60 * 1000));
    this.allowBondedInbound = this.evrBoostMode ? true : (allowBondedInbound !== false);
    this.allowJitSourcingQuote = this.evrBoostMode ? true : Boolean(allowJitSourcingQuote);
    const defaultJitAssets = ['USDC_SOL', 'SOL', 'XRP', 'ETH', 'BTC', 'XAH'];
    this.jitFundingAssets = Array.isArray(jitFundingAssets) && jitFundingAssets.length > 0
      ? [...new Set([...jitFundingAssets.map((a) => String(a || '').trim().toUpperCase()).filter(Boolean), ...(this.evrBoostMode ? ['XAH'] : [])])]
      : defaultJitAssets;
    this.nowFn = typeof nowFn === 'function' ? nowFn : () => Date.now();
    this.logger = logger;

    this.scopeKey = scopeKey || computeSolverWalletScopeKey({
      solverId: this.solverId,
      wallets: this.wallets,
      solverSourceAddresses: this.solverSourceAddresses,
      walletFilePath,
    });
    if (reservationStore) {
      this.reservationStore = reservationStore;
      this.reservationFilePath = reservationStore.filePath || null;
    } else if (reservationFilePath) {
      this.reservationFilePath = path.resolve(reservationFilePath);
      this.reservationStore = new AtomicFileReservationStore({
        filePath: this.reservationFilePath,
        scopeKey: this.scopeKey,
        solverId: this.solverId,
        logger: this.logger,
      });
    } else if (stateDir) {
      this.reservationFilePath = path.join(path.resolve(stateDir), `solver-reservations-${this.scopeKey}.json`);
      this.reservationStore = new AtomicFileReservationStore({
        filePath: this.reservationFilePath,
        scopeKey: this.scopeKey,
        solverId: this.solverId,
        logger: this.logger,
      });
    } else {
      this.reservationFilePath = null;
      this.reservationStore = new InMemoryReservationStore();
    }

    this.issuedQuotes = new Map();
    this.activeReservations = new Map();
    this._intentToReservationKey = new Map();
    this._inventoryCache = new Map();
    this._routeCache = new Map();
    this._reserveLock = Promise.resolve();
    this._storeOpTail = Promise.resolve();
    this._initialized = false;
    this._initPromise = null;
    this.quotingPaused = false;
    this.pauseReason = null;
    this.pauseError = null;
    this.pausedAtMs = null;
    this._peerUrls = new Set();
    this._activeLoops = new Map();
    this._running = false;
    this.setPeerUrls(peerUrls);
  }

  isQuotingPaused() {
    return Boolean(this.quotingPaused);
  }

  pauseQuoting(reason = 'manual_pause', err = null) {
    const reasonStr = String(reason || 'manual_pause');
    const errMsg = err ? (err.message || String(err)) : null;
    const changed = !this.quotingPaused || this.pauseReason !== reasonStr || this.pauseError !== errMsg;
    this.quotingPaused = true;
    this.pauseReason = reasonStr;
    this.pauseError = errMsg;
    if (!this.pausedAtMs) this.pausedAtMs = Number(this.nowFn());
    if (changed) {
      this.logger(
        `[quote-responder] Quoting PAUSED (${reasonStr})${errMsg ? `: ${errMsg}` : ''}`
      );
    }
    return {
      quotingPaused: this.quotingPaused,
      pauseReason: this.pauseReason,
      pauseError: this.pauseError,
      pausedAtMs: this.pausedAtMs,
    };
  }

  resumeQuoting() {
    if (this.reservationStore?.corrupted === true) {
      const err =
        this.reservationStore.corruptionError ||
        Object.assign(new Error('Cannot resume quoting while reservation store is corrupted'), {
          code: RESERVATION_STORE_CORRUPTED,
        });
      throw err;
    }
    this.quotingPaused = false;
    this.pauseReason = null;
    this.pauseError = null;
    this.pausedAtMs = null;
    return true;
  }

  async recoverCorruptedStore({ intentsByCluster = {}, archiveCorruptedFile = true } = {}) {
    return this._withReserveLock(async () => {
      const nowMs = Number(this.nowFn());
      let backupFilePath = null;
      if (archiveCorruptedFile && typeof this.reservationStore?.archiveAndReset === 'function') {
        const resetRes = await this.reservationStore.archiveAndReset({
          initialReservations: {},
          nowMs,
        });
        backupFilePath = resetRes?.backupFilePath || null;
      } else if (this.reservationStore?.corrupted === true) {
        const err =
          this.reservationStore.corruptionError ||
          Object.assign(new Error('Reservation store is corrupted and does not support archiveAndReset'), {
            code: RESERVATION_STORE_CORRUPTED,
          });
        throw err;
      }

      this.activeReservations.clear();
      this._intentToReservationKey.clear();
      this._inventoryCache.clear();
      this._initialized = true;

      let adoptedCount = 0;
      const entries = intentsByCluster instanceof Map
        ? [...intentsByCluster.entries()]
        : Object.entries(intentsByCluster || {});
      for (const [cid, intents] of entries) {
        const list = Array.isArray(intents) ? intents : [];
        for (const intent of list) {
          if (!intent || !intent.id) continue;
          if (intent.winningSolver && intent.winningSolver !== this.solverId) continue;
          if (intent.status !== 'locked' && intent.status !== 'delivery_submitted') continue;
          const outAmt = intent.promisedAmountOut ?? intent.minAmountOut;
          if (!intent.outputAsset || outAmt === undefined || outAmt === null) continue;
          const req = this.computeRequiredInventory({
            outputAsset: intent.outputAsset,
            guaranteedOutAtomic: outAmt,
            activateXahAccount: Boolean(intent.activateXahAccount),
          });
          const amountsByAsset = {};
          for (const [asset, amtBig] of Object.entries(req)) {
            amountsByAsset[asset] = amtBig.toString();
          }
          const holdMs = this._holdTtlForAsset(intent.outputAsset);
          const key = intent.quoteId || `intent:${cid || 'local'}:${intent.id}`;
          const adopted = cloneReservationRecord({
            quoteId: key,
            status: intent.status,
            intentId: intent.id,
            clusterId: cid || this.clusterId || null,
            deliveryTxid: intent.deliveryTxid || null,
            createdAtMs: nowMs,
            updatedAtMs: nowMs,
            expiresAtMs: nowMs + holdMs,
            inputAsset: intent.inputAsset || '',
            outputAsset: intent.outputAsset,
            amountsByAsset,
          });
          this.activeReservations.set(key, adopted);
          this._indexReservation(adopted);
          await this.reservationStore.upsert(adopted);
          adoptedCount += 1;
        }
      }

      this.resumeQuoting();
      this.logger(
        `[quote-responder] Recovered reservation store (backup=${backupFilePath || 'none'}, adoptedActiveSwaps=${adoptedCount}); quoting resumed`
      );
      return { ok: true, backupFilePath, adoptedCount };
    }, { skipInit: true, skipSharedSync: true });
  }

  async _safeStoreWrite(fn) {
    if (this.reservationStore?.corrupted === true) {
      this.pauseQuoting('corrupted_reservation_store', this.reservationStore.corruptionError);
      return { ok: false, skipped: true };
    }
    try {
      const value = await fn();
      return { ok: true, value };
    } catch (err) {
      if (err?.code === RESERVATION_STORE_CORRUPTED) {
        this.pauseQuoting('corrupted_reservation_store', err);
        return { ok: false, corrupted: true, error: err };
      }
      throw err;
    }
  }

  _enqueueStoreOp(fn) {
    const run = this._storeOpTail.then(fn, fn);
    this._storeOpTail = run.then(() => undefined, () => undefined);
    return run;
  }

  async flush() {
    await this._reserveLock;
    await this._storeOpTail;
  }

  _intentIndexKey(intentId, clusterId = null) {
    return `${clusterId ? String(clusterId) : ''}:${String(intentId || '')}`;
  }

  _indexReservation(rec) {
    if (!rec || !rec.intentId) return;
    this._intentToReservationKey.set(this._intentIndexKey(rec.intentId, rec.clusterId), rec.quoteId);
    this._intentToReservationKey.set(this._intentIndexKey(rec.intentId, null), rec.quoteId);
  }

  _unindexReservation(rec) {
    if (!rec || !rec.intentId) return;
    const exact = this._intentIndexKey(rec.intentId, rec.clusterId);
    if (this._intentToReservationKey.get(exact) === rec.quoteId) {
      this._intentToReservationKey.delete(exact);
    }
    const bare = this._intentIndexKey(rec.intentId, null);
    if (this._intentToReservationKey.get(bare) === rec.quoteId) {
      this._intentToReservationKey.delete(bare);
    }
  }

  _findReservationKeyForIntent(intentId, clusterId = null, quoteId = null) {
    if (quoteId && this.activeReservations.has(quoteId)) return quoteId;
    if (intentId) {
      const exact = this._intentToReservationKey.get(this._intentIndexKey(intentId, clusterId));
      if (exact && this.activeReservations.has(exact)) return exact;
      const bare = this._intentToReservationKey.get(this._intentIndexKey(intentId, null));
      if (bare && this.activeReservations.has(bare)) return bare;
      for (const [k, rec] of this.activeReservations.entries()) {
        if (rec?.intentId === intentId && (!clusterId || !rec.clusterId || rec.clusterId === clusterId)) {
          return k;
        }
      }
    }
    return null;
  }

  _holdTtlForAsset(outputAsset, overrideMs = null) {
    if (overrideMs !== null && overrideMs !== undefined && Number.isFinite(Number(overrideMs)) && Number(overrideMs) > 0) {
      return Number(overrideMs);
    }
    const chain = this._chainForAsset(outputAsset);
    return SLOW_FINALITY_CHAINS.has(chain) ? this.slowChainLockedHoldMs : this.lockedSwapHoldMs;
  }

  async _syncFromStore(nowMs = Number(this.nowFn())) {
    if (this.reservationStore?.corrupted === true) {
      this.pauseQuoting('corrupted_reservation_store', this.reservationStore.corruptionError);
      return { ok: false, paused: true, pauseReason: this.pauseReason, loaded: 0, pruned: 0 };
    }
    let rawLoaded;
    try {
      rawLoaded = await this.reservationStore.loadAll(this.scopeKey);
    } catch (err) {
      const reason = err?.code === RESERVATION_STORE_CORRUPTED
        ? 'corrupted_reservation_store'
        : 'reservation_store_error';
      this.pauseQuoting(reason, err);
      return { ok: false, paused: true, pauseReason: this.pauseReason, error: err?.message || String(err), loaded: 0, pruned: 0 };
    }
    const list = Array.isArray(rawLoaded)
      ? rawLoaded
      : (rawLoaded && typeof rawLoaded === 'object' ? Object.values(rawLoaded) : []);
    this.activeReservations.clear();
    this._intentToReservationKey.clear();
    let expiredCount = 0;
    for (const item of list) {
      let rec;
      try {
        rec = validateReservationRecordStrict(item);
      } catch (err) {
        this.activeReservations.clear();
        this._intentToReservationKey.clear();
        this.pauseQuoting('corrupted_reservation_store', err);
        return { ok: false, paused: true, pauseReason: this.pauseReason, error: err?.message || String(err), loaded: 0, pruned: 0 };
      }
      if (Number(rec.expiresAtMs || 0) <= nowMs) {
        expiredCount += 1;
        continue;
      }
      this.activeReservations.set(rec.quoteId, rec);
      this._indexReservation(rec);
    }
    if (expiredCount > 0) {
      try {
        if (typeof this.reservationStore.pruneExpired === 'function') {
          await this.reservationStore.pruneExpired(nowMs, this.scopeKey);
        } else {
          for (const item of list) {
            if (item?.quoteId && Number(item.expiresAtMs || 0) <= nowMs) {
              await this.reservationStore.remove(item.quoteId, this.scopeKey);
            }
          }
        }
      } catch (err) {
        if (err?.code === RESERVATION_STORE_CORRUPTED) {
          this.pauseQuoting('corrupted_reservation_store', err);
          return { ok: false, paused: true, pauseReason: this.pauseReason, error: err?.message || String(err), loaded: 0, pruned: 0 };
        }
        throw err;
      }
    }
    return { ok: true, paused: false, loaded: this.activeReservations.size, pruned: expiredCount };
  }

  async init() {
    if (this._initialized) {
      return {
        ok: !this.quotingPaused,
        paused: this.quotingPaused,
        pauseReason: this.pauseReason,
        loaded: this.activeReservations.size,
        pruned: 0,
      };
    }
    if (!this._initPromise) {
      this._initPromise = (async () => {
        if (
          this.requireSpendableInventory &&
          this.reservationStore?.shared === true &&
          typeof this.reservationStore.tryReserve !== 'function'
        ) {
          this.pauseQuoting(
            'non_transactional_shared_store',
            new Error('shared=true reservationStore must implement atomic tryReserve() to prevent cross-server double-reservation')
          );
          this._initialized = true;
          return { ok: false, paused: true, pauseReason: this.pauseReason, loaded: 0, pruned: 0 };
        }
        const res = await this._syncFromStore(Number(this.nowFn()));
        this._initialized = true;
        return res;
      })().catch((err) => {
        this._initPromise = null;
        throw err;
      });
    }
    return this._initPromise;
  }

  _withReserveLock(fn, { skipInit = false, skipSharedSync = false } = {}) {
    const exec = async () => {
      if (!skipInit && !this._initialized) {
        await this.init();
      }
      if (!skipSharedSync && !this.quotingPaused && this.reservationStore?.shared === true) {
        await this._syncFromStore(Number(this.nowFn()));
      }
      return fn();
    };
    const run = this._reserveLock.then(exec, exec);
    this._reserveLock = run.then(() => undefined, () => undefined);
    return run;
  }

  _chainForAsset(asset) {
    const up = String(asset || '').trim().toUpperCase();
    return String(this.config?.assets?.[up]?.chain || ASSET_DEFAULT_CHAIN[up] || up).toUpperCase();
  }

  _sourceAddressForChain(chain) {
    const c = String(chain || '').trim().toUpperCase();
    return this.solverSourceAddresses[c] || this.wallets[c]?.address || this.wallets[c]?.account || null;
  }

  pruneExpiredReservations(nowMs = this.nowFn()) {
    const refNow = Number(nowMs);
    const removed = [];
    for (const [qId, rec] of this.activeReservations.entries()) {
      if (!rec || Number(rec.expiresAtMs || 0) <= refNow) {
        this.activeReservations.delete(qId);
        this._unindexReservation(rec);
        removed.push(qId);
      }
    }
    if (removed.length > 0 && !this.reservationStore?.corrupted && typeof this.reservationStore?.pruneExpired === 'function') {
      this._enqueueStoreOp(() => this._safeStoreWrite(() => this.reservationStore.pruneExpired(refNow, this.scopeKey))).catch((err) => {
        this.logger(`[quote-responder] Reservation prune persist warning: ${err?.message || err}`);
      });
    }
    return removed;
  }

  async _pruneExpiredPersist(nowMs = Number(this.nowFn())) {
    const refNow = Number(nowMs);
    const removed = [];
    for (const [qId, rec] of this.activeReservations.entries()) {
      if (!rec || Number(rec.expiresAtMs || 0) <= refNow) {
        this.activeReservations.delete(qId);
        this._unindexReservation(rec);
        removed.push(qId);
      }
    }
    if (removed.length > 0) {
      await this._safeStoreWrite(async () => {
        if (typeof this.reservationStore.pruneExpired === 'function') {
          await this.reservationStore.pruneExpired(refNow, this.scopeKey);
        } else {
          for (const qId of removed) {
            await this.reservationStore.remove(qId, this.scopeKey);
          }
        }
      });
    }
    return removed;
  }

  getReservedAtomic(asset, nowMs = this.nowFn()) {
    this.pruneExpiredReservations(nowMs);
    const up = String(asset || '').trim().toUpperCase();
    let total = 0n;
    for (const rec of this.activeReservations.values()) {
      const v = rec?.amountsByAsset?.[up];
      if (v !== undefined && v !== null) total += BigInt(v);
    }
    return total;
  }

  getReservationSummary(nowMs = this.nowFn()) {
    this.pruneExpiredReservations(nowMs);
    const reservedByAsset = {};
    let lockedCount = 0;
    let deliverySubmittedCount = 0;
    for (const rec of this.activeReservations.values()) {
      if (rec.status === 'locked') lockedCount += 1;
      else if (rec.status === 'delivery_submitted') deliverySubmittedCount += 1;
      for (const [asset, amtStr] of Object.entries(rec.amountsByAsset || {})) {
        reservedByAsset[asset] = (BigInt(reservedByAsset[asset] || '0') + BigInt(amtStr || '0')).toString();
      }
    }
    return {
      scopeKey: this.scopeKey,
      quotingPaused: this.quotingPaused,
      pauseReason: this.pauseReason,
      pauseError: this.pauseError,
      pausedAtMs: this.pausedAtMs,
      activeQuotesCount: this.activeReservations.size,
      lockedSwapsCount: lockedCount,
      deliverySubmittedCount,
      reservedByAsset,
    };
  }

  releaseReservation(quoteId) {
    const rec = this.activeReservations.get(quoteId);
    if (!rec) return false;
    this.activeReservations.delete(quoteId);
    this._unindexReservation(rec);
    for (const asset of Object.keys(rec.amountsByAsset || {})) {
      this._inventoryCache.delete(asset);
    }
    if (!this.reservationStore?.corrupted) {
      this._enqueueStoreOp(() => this._safeStoreWrite(() => this.reservationStore.remove(quoteId, this.scopeKey))).catch((err) => {
        this.logger(`[quote-responder] Reservation remove persist warning: ${err?.message || err}`);
      });
    }
    return true;
  }

  async lockReservationForIntent(intent, { clusterId = null, promisedAmountOut = null, holdTtlMs = null } = {}) {
    if (!intent || !intent.id) return null;
    return this._withReserveLock(async () => {
      const nowMs = Number(this.nowFn());
      const resolvedCluster = clusterId || intent.clusterId || this.clusterId || null;
      const existingKey = this._findReservationKeyForIntent(intent.id, resolvedCluster, intent.quoteId || null);
      const existing = existingKey ? this.activeReservations.get(existingKey) : null;
      const key = existingKey || intent.quoteId || `intent:${resolvedCluster || 'local'}:${intent.id}`;
      const outputAsset = String(intent.outputAsset || existing?.outputAsset || '').trim().toUpperCase();
      const inputAsset = String(intent.inputAsset || existing?.inputAsset || '').trim().toUpperCase();
      const outAmt = promisedAmountOut ?? intent.promisedAmountOut ?? intent.minAmountOut ?? null;

      let amountsByAsset = existing?.amountsByAsset ? { ...existing.amountsByAsset } : {};
      if (outputAsset && outAmt !== null && outAmt !== undefined) {
        const req = this.computeRequiredInventory({
          outputAsset,
          guaranteedOutAtomic: outAmt,
          activateXahAccount: Boolean(intent.activateXahAccount),
        });
        amountsByAsset = {};
        for (const [asset, amtBig] of Object.entries(req)) {
          amountsByAsset[asset] = amtBig.toString();
        }
      }

      const holdMs = this._holdTtlForAsset(outputAsset, holdTtlMs);
      const rec = cloneReservationRecord({
        quoteId: key,
        status: existing?.status === 'delivery_submitted' ? 'delivery_submitted' : 'locked',
        intentId: intent.id,
        clusterId: resolvedCluster || existing?.clusterId || null,
        deliveryTxid: existing?.deliveryTxid || null,
        createdAtMs: existing?.createdAtMs || nowMs,
        updatedAtMs: nowMs,
        expiresAtMs: Math.max(Number(existing?.expiresAtMs || 0), nowMs + holdMs),
        inputAsset,
        outputAsset,
        amountsByAsset,
      });
      this.activeReservations.set(key, rec);
      this._indexReservation(rec);
      for (const asset of Object.keys(rec.amountsByAsset || {})) {
        this._inventoryCache.delete(asset);
      }
      await this._safeStoreWrite(() => this.reservationStore.upsert(rec, this.scopeKey));
      return cloneReservationRecord(rec);
    });
  }

  async markDeliverySubmitted(intentId, { clusterId = null, quoteId = null, txid = null, outputAsset = null, holdTtlMs = null } = {}) {
    if (!intentId && !quoteId) return null;
    return this._withReserveLock(async () => {
      const nowMs = Number(this.nowFn());
      const key = this._findReservationKeyForIntent(intentId, clusterId, quoteId);
      if (!key) return null;
      const existing = this.activeReservations.get(key);
      if (!existing) return null;
      const outAsset = String(outputAsset || existing.outputAsset || '').trim().toUpperCase();
      const holdMs = this._holdTtlForAsset(outAsset, holdTtlMs);
      const rec = cloneReservationRecord({
        ...existing,
        status: 'delivery_submitted',
        intentId: intentId || existing.intentId,
        clusterId: clusterId || existing.clusterId,
        deliveryTxid: txid || existing.deliveryTxid || null,
        updatedAtMs: nowMs,
        expiresAtMs: Math.max(Number(existing.expiresAtMs || 0), nowMs + holdMs),
      });
      this.activeReservations.set(key, rec);
      this._indexReservation(rec);
      for (const asset of Object.keys(rec.amountsByAsset || {})) {
        this._inventoryCache.delete(asset);
      }
      await this._safeStoreWrite(() => this.reservationStore.upsert(rec, this.scopeKey));
      return cloneReservationRecord(rec);
    });
  }

  async completeIntentReservation(intentId, { clusterId = null, quoteId = null } = {}) {
    if (!intentId && !quoteId) return false;
    return this._withReserveLock(async () => {
      const key = this._findReservationKeyForIntent(intentId, clusterId, quoteId);
      if (!key) return false;
      const rec = this.activeReservations.get(key);
      if (!rec) return false;
      this.activeReservations.delete(key);
      this._unindexReservation(rec);
      for (const asset of Object.keys(rec.amountsByAsset || {})) {
        this._inventoryCache.delete(asset);
      }
      await this._safeStoreWrite(() => this.reservationStore.remove(key, this.scopeKey));
      return true;
    });
  }

  async reconcileClusterIntents({
    clusterId = null,
    intents = [],
    solverId = this.solverId,
    holdTtlMs = null,
  } = {}) {
    return this._withReserveLock(async () => {
      const nowMs = Number(this.nowFn());
      const prunedIds = await this._pruneExpiredPersist(nowMs);
      const stats = {
        kept: 0,
        extended: 0,
        adopted: 0,
        released: 0,
        pruned: prunedIds.length,
      };
      const list = Array.isArray(intents) ? intents : [];
      const byIntentId = new Map();
      const byQuoteId = new Map();
      for (const it of list) {
        if (!it || !it.id) continue;
        byIntentId.set(it.id, it);
        if (it.quoteId) byQuoteId.set(it.quoteId, it);
      }

      const toRemove = [];
      const toUpsert = [];

      for (const [key, rec] of this.activeReservations.entries()) {
        const matchesCluster = !clusterId || !rec.clusterId || rec.clusterId === clusterId;
        if (!matchesCluster) continue;
        const intent = (rec.intentId && byIntentId.get(rec.intentId)) || byQuoteId.get(key) || null;
        if (!intent) continue;

        const isTerminal = TERMINAL_INTENT_STATUSES.has(String(intent.status || '').toLowerCase());
        const outbid = Boolean(intent.winningSolver && intent.winningSolver !== solverId);
        if (isTerminal || outbid) {
          toRemove.push({ key, rec });
          continue;
        }
        const isOurActive =
          (intent.status === 'locked' || intent.status === 'delivery_submitted') &&
          intent.winningSolver === solverId;
        if (isOurActive) {
          const holdMs = this._holdTtlForAsset(intent.outputAsset || rec.outputAsset, holdTtlMs);
          const nextExpiry = Math.max(Number(rec.expiresAtMs || 0), nowMs + holdMs);
          const needsUpdate =
            rec.status !== intent.status ||
            rec.intentId !== intent.id ||
            (clusterId && rec.clusterId !== clusterId) ||
            nextExpiry > Number(rec.expiresAtMs || 0);
          if (needsUpdate) {
            const updated = cloneReservationRecord({
              ...rec,
              status: intent.status,
              intentId: intent.id,
              clusterId: clusterId || rec.clusterId || null,
              deliveryTxid: intent.deliveryTxid || rec.deliveryTxid || null,
              updatedAtMs: nowMs,
              expiresAtMs: nextExpiry,
            });
            toUpsert.push({ key, rec: updated });
            stats.extended += 1;
          } else {
            stats.kept += 1;
          }
        }
      }

      for (const { key, rec } of toRemove) {
        this.activeReservations.delete(key);
        this._unindexReservation(rec);
        for (const asset of Object.keys(rec.amountsByAsset || {})) {
          this._inventoryCache.delete(asset);
        }
        await this._safeStoreWrite(() => this.reservationStore.remove(key, this.scopeKey));
        stats.released += 1;
      }

      for (const { key, rec } of toUpsert) {
        this.activeReservations.set(key, rec);
        this._indexReservation(rec);
        await this._safeStoreWrite(() => this.reservationStore.upsert(rec, this.scopeKey));
      }

      // Adopt any active locked/delivery_submitted intent owned by this solver not yet tracked (e.g. crash recovery)
      for (const intent of list) {
        if (!intent || !intent.id) continue;
        if (intent.winningSolver !== solverId) continue;
        if (intent.status !== 'locked' && intent.status !== 'delivery_submitted') continue;
        const existingKey = this._findReservationKeyForIntent(intent.id, clusterId, intent.quoteId || null);
        if (existingKey) continue;
        const outAmt = intent.promisedAmountOut ?? intent.minAmountOut;
        if (!intent.outputAsset || outAmt === undefined || outAmt === null) continue;
        const req = this.computeRequiredInventory({
          outputAsset: intent.outputAsset,
          guaranteedOutAtomic: outAmt,
          activateXahAccount: Boolean(intent.activateXahAccount),
        });
        const amountsByAsset = {};
        for (const [asset, amtBig] of Object.entries(req)) {
          amountsByAsset[asset] = amtBig.toString();
        }
        const holdMs = this._holdTtlForAsset(intent.outputAsset, holdTtlMs);
        const key = intent.quoteId || `intent:${clusterId || 'local'}:${intent.id}`;
        const adopted = cloneReservationRecord({
          quoteId: key,
          status: intent.status,
          intentId: intent.id,
          clusterId: clusterId || this.clusterId || null,
          deliveryTxid: intent.deliveryTxid || null,
          createdAtMs: nowMs,
          updatedAtMs: nowMs,
          expiresAtMs: nowMs + holdMs,
          inputAsset: intent.inputAsset || '',
          outputAsset: intent.outputAsset,
          amountsByAsset,
        });
        this.activeReservations.set(key, adopted);
        this._indexReservation(adopted);
        for (const asset of Object.keys(adopted.amountsByAsset || {})) {
          this._inventoryCache.delete(asset);
        }
        await this._safeStoreWrite(() => this.reservationStore.upsert(adopted, this.scopeKey));
        stats.adopted += 1;
      }

      return stats;
    });
  }

  computeRequiredInventory({ outputAsset, guaranteedOutAtomic, activateXahAccount = false }) {
    const outUp = String(outputAsset || '').trim().toUpperCase();
    const outBig = BigInt(guaranteedOutAtomic);
    const feeBuf = BigInt(
      this.deliveryFeeBufferByAsset[outUp] !== undefined
        ? this.deliveryFeeBufferByAsset[outUp]
        : (DEFAULT_QUOTE_FEE_BUFFER_BY_ASSET[outUp] ?? 0n)
    );
    const required = { [outUp]: outBig + feeBuf };

    if (outUp === 'EVR') {
      const xahGasBuf = BigInt(
        this.deliveryFeeBufferByAsset.XAH !== undefined
          ? this.deliveryFeeBufferByAsset.XAH
          : (DEFAULT_QUOTE_FEE_BUFFER_BY_ASSET.XAH ?? 15_000n)
      );
      const xahNeeded = (activateXahAccount ? this.xahActivationDrops : 0n) + xahGasBuf;
      required.XAH = (required.XAH || 0n) + xahNeeded;
    }
    return required;
  }

  async _fetchLiveSpendableAtomic(asset, nowMs) {
    const up = String(asset || '').trim().toUpperCase();
    const chain = this._chainForAsset(up);
    const address = this._sourceAddressForChain(chain);
    const cached = this._inventoryCache.get(up);
    if (cached && this.inventoryCacheTtlMs > 0 && nowMs - cached.atMs < this.inventoryCacheTtlMs) {
      return cached.spendableAtomic;
    }
    let rawVal = 0n;
    try {
      if (this.inventoryProvider) {
        rawVal = await this.inventoryProvider({ asset: up, chain, address });
      } else if (this.chainStateProvider && typeof this.chainStateProvider.fetchAssetBalance === 'function') {
        rawVal = await this.chainStateProvider.fetchAssetBalance({ asset: up, address });
      } else {
        return 0n;
      }
    } catch (err) {
      this.logger(`[quote-responder] Live spendable balance check failed for ${up}: ${err?.message || err}`);
      return 0n;
    }
    let spendableAtomic = 0n;
    try {
      const parsed = BigInt(rawVal ?? 0n);
      spendableAtomic = parsed > 0n ? parsed : 0n;
    } catch {
      spendableAtomic = 0n;
    }
    if (this.inventoryCacheTtlMs > 0) {
      this._inventoryCache.set(up, { atMs: nowMs, spendableAtomic });
    }
    return spendableAtomic;
  }

  setPeerUrls(urls = []) {
    const normalized = [...new Set((urls || []).map(normalizePeerUrl).filter(Boolean))];
    this._peerUrls = new Set(normalized);
    if (this._running) {
      for (const base of this._peerUrls) {
        if (!this._activeLoops.has(base)) {
          this._spawnPeerLoop(base);
        }
      }
    }
  }

  async quoteAndSignRequest(reqObj, { clusterId = null } = {}) {
    if (this.quotingPaused) return null;
    if (!reqObj || typeof reqObj !== 'object') return null;
    const inputAsset = String(reqObj.inputAsset || '').trim().toUpperCase();
    const outputAsset = String(reqObj.outputAsset || '').trim().toUpperCase();
    if (!inputAsset || !outputAsset || inputAsset === outputAsset) return null;

    const inChain = this._chainForAsset(inputAsset);
    const hasInputVault =
      DEFAULT_VAULT_INPUT_CHAINS.has(inChain) ||
      Boolean(this.config?.vaultAccounts?.[inChain]) ||
      Boolean(reqObj.vaultAddresses?.[inChain]) ||
      reqObj.allowNonVaultInput === true;
    const solverInboundAddr = this._sourceAddressForChain(inChain);
    const useBondedInbound = Boolean(
      reqObj.executionMode !== 'passthrough_upstream' &&
      !hasInputVault &&
      this.allowBondedInbound &&
      solverInboundAddr
    );
    if (reqObj.executionMode !== 'passthrough_upstream' && !hasInputVault && !useBondedInbound) {
      return null;
    }

    let amountInBig;
    try {
      amountInBig = BigInt(reqObj.amountInAtomic ?? reqObj.amountIn ?? '0');
    } catch {
      return null;
    }
    if (amountInBig <= 0n) return null;

    const maxCap = this.maxIntentAtomicByAsset[inputAsset];
    if (maxCap !== undefined && amountInBig > BigInt(maxCap)) return null;

    const wantActivateXah = Boolean(reqObj.activateXahAccount && outputAsset === 'EVR');
    const cacheKey = `${inputAsset}:${outputAsset}:${amountInBig.toString()}:${wantActivateXah ? '1' : '0'}`;
    const routeCheckNow = Number(this.nowFn());
    let bestQuoteData = null;

    const cached = this._routeCache.get(cacheKey);
    if (cached && this.routeCacheTtlMs > 0 && routeCheckNow - cached.atMs < this.routeCacheTtlMs) {
      bestQuoteData = cached.data;
    } else {
      const quoteRes = await this.router.quoteBestRoute({
        inputAsset,
        outputAsset,
        amountInAtomic: amountInBig,
        maxHops: Number(this.config?.maxSwapHops ?? 4),
      });
      if (!quoteRes?.ok || !quoteRes.best) return null;
      let netOut = BigInt(quoteRes.best.netSolverOutAtomic ?? quoteRes.best.amountOutAtomic ?? '0');
      if (netOut <= 0n) return null;
      const effectiveEdgeBps = (this.evrBoostMode && (outputAsset === 'EVR' || outputAsset === 'XAH'))
        ? Math.min(this.minEdgeBps, this.evrBoostEdgeBps)
        : this.minEdgeBps;
      if (effectiveEdgeBps > 0) {
        netOut = (netOut * (BPS_DENOM - BigInt(effectiveEdgeBps))) / BPS_DENOM;
      }
      if (netOut <= 0n) return null;

      if (wantActivateXah) {
        let pxXah = 0.032;
        let pxEvr = 0.14;
        const xahEvrQ = await this.router.quoteBestRoute({
          inputAsset: 'XAH',
          outputAsset: 'EVR',
          amountInAtomic: 1_000_000n,
        }).catch(() => null);
        if (xahEvrQ?.ok && xahEvrQ.best && BigInt(xahEvrQ.best.amountOutAtomic || '0') > 0n) {
          pxXah = Number(xahEvrQ.best.amountOutAtomic) / 1e6;
          pxEvr = 1.0;
        }
        const bundle = computeXahActivationBundle({
          activateXahWallet: true,
          outputAsset: 'EVR',
          grossOutAtomic: netOut,
          getUsdPrice: (s) => (s === 'XAH' ? pxXah : pxEvr),
          reserveXah: 1.2,
          starterGasXah: 0.5,
        });
        if (!bundle || !bundle.coversActivation) return null;
        netOut = BigInt(bundle.netEvrAfterActivationAtomic);
        if (netOut <= 0n) return null;
      }

      const resolvedRoute = Array.isArray(quoteRes.best.route) && quoteRes.best.route.length >= 2
        ? quoteRes.best.route
        : [inputAsset, outputAsset];
      bestQuoteData = {
        guaranteedOutAtomic: netOut.toString(),
        venue: String(quoteRes.best.venue || 'direct_l1_solver'),
        route: resolvedRoute,
        hopCount: Math.max(1, resolvedRoute.length - 1),
        legs: Array.isArray(quoteRes.best.legs) && quoteRes.best.legs.length > 0 ? quoteRes.best.legs : undefined,
      };
      if (this.routeCacheTtlMs > 0) {
        if (this._routeCache.size >= 128) {
          const oldestKey = this._routeCache.keys().next().value;
          if (oldestKey) this._routeCache.delete(oldestKey);
        }
        this._routeCache.set(cacheKey, { atMs: routeCheckNow, data: bestQuoteData });
      }
    }

    return this._withReserveLock(async () => {
      if (this.quotingPaused) {
        return null;
      }
      const nowMs = Number(this.nowFn());

      let requiredByAsset = null;
      const spendableByAsset = {};
      let jitSourcedFrom = null;
      if (this.requireSpendableInventory) {
        if (!this.inventoryProvider && !this.chainStateProvider) {
          this.logger('[quote-responder] Refusing to sign quote: requireSpendableInventory=true without inventory/chainStateProvider');
          return null;
        }
        if (this.reservationStore?.shared === true && typeof this.reservationStore.tryReserve !== 'function') {
          this.pauseQuoting(
            'non_transactional_shared_store',
            new Error('shared=true reservationStore must implement atomic tryReserve() to prevent cross-server double-reservation')
          );
          return null;
        }
        requiredByAsset = this.computeRequiredInventory({
          outputAsset,
          guaranteedOutAtomic: bestQuoteData.guaranteedOutAtomic,
          activateXahAccount: wantActivateXah,
        });
        for (const asset of Object.keys(requiredByAsset)) {
          const liveSpendable = await this._fetchLiveSpendableAtomic(asset, nowMs);
          spendableByAsset[asset] = liveSpendable.toString();
        }
        // If direct outputAsset spendable balance is insufficient AND JIT sourcing from solver
        // funding assets is enabled, check whether a liquid funding asset can source outputAsset!
        const directOutLive = BigInt(spendableByAsset[outputAsset] || '0');
        const directOutReserved = this.getReservedAtomic(outputAsset, nowMs);
        const directOutFree = directOutLive > directOutReserved ? (directOutLive - directOutReserved) : 0n;
        if (directOutFree < requiredByAsset[outputAsset] && this.allowJitSourcingQuote) {
          const outNeeded = requiredByAsset[outputAsset];
          for (const fundAsset of this.jitFundingAssets) {
            if (fundAsset === outputAsset) continue;
            const fundLive = await this._fetchLiveSpendableAtomic(fundAsset, nowMs);
            const fundReserved = this.getReservedAtomic(fundAsset, nowMs);
            const fundFree = fundLive > fundReserved ? (fundLive - fundReserved) : 0n;
            if (fundFree <= 0n) continue;
            // Quote how much outputAsset we get per unit of fundAsset, then compute required fundAsset + 3% buffer
            const fundDec = Number(this.config?.assets?.[fundAsset]?.decimals ?? 6);
            const probeIn = 10n ** BigInt(Math.max(0, Math.min(18, fundDec)));
            const probeQ = await this.router.quoteBestRoute({
              inputAsset: fundAsset,
              outputAsset,
              amountInAtomic: probeIn,
            }).catch(() => null);
            const probeOut = BigInt(probeQ?.best?.amountOutAtomic || '0');
            if (probeOut <= 0n) continue;
            const estFundNeeded = ((outNeeded * probeIn + probeOut - 1n) / probeOut) * 10300n / 10000n;
            if (estFundNeeded > 0n && fundFree >= estFundNeeded) {
              const nextReq = { ...requiredByAsset };
              delete nextReq[outputAsset];
              nextReq[fundAsset] = (nextReq[fundAsset] || 0n) + estFundNeeded;
              requiredByAsset = nextReq;
              spendableByAsset[fundAsset] = fundLive.toString();
              jitSourcedFrom = fundAsset;
              break;
            }
          }
        }
      }

      const preQuoteId = `sq_${crypto.randomBytes(8).toString('hex')}`;
      const signed = signExecutableSolverQuote(
        {
          quoteId: preQuoteId,
          clusterId: clusterId || reqObj.clusterId || this.clusterId || null,
          executionMode: useBondedInbound ? 'rfq_bonded_inbound' : 'rfq_vault',
          ...(useBondedInbound
            ? {
                depositAddress: solverInboundAddr,
                depositMemo: `SDEX1:IN:${preQuoteId}`,
              }
            : {}),
          inputAsset,
          outputAsset,
          amountInAtomic: amountInBig.toString(),
          guaranteedOutAtomic: bestQuoteData.guaranteedOutAtomic,
          activateXahAccount: wantActivateXah,
          venue: jitSourcedFrom ? `${bestQuoteData.venue}+jit(${jitSourcedFrom})` : bestQuoteData.venue,
          route: bestQuoteData.route,
          hopCount: bestQuoteData.hopCount,
          ...(Array.isArray(bestQuoteData.legs) ? { legs: bestQuoteData.legs } : {}),
          issuedAtMs: nowMs,
          expiresAtMs: nowMs + this.quoteTtlMs,
          ttlMs: this.quoteTtlMs,
        },
        this.secretKeyHex
      );

      if (this.requireSpendableInventory && requiredByAsset) {
        const amountsByAsset = {};
        for (const [asset, amtBig] of Object.entries(requiredByAsset)) {
          amountsByAsset[asset] = amtBig.toString();
        }
        const rec = cloneReservationRecord({
          quoteId: signed.quoteId,
          status: 'quoted',
          intentId: null,
          clusterId: signed.clusterId || null,
          deliveryTxid: null,
          createdAtMs: nowMs,
          updatedAtMs: nowMs,
          expiresAtMs: signed.expiresAtMs,
          inputAsset,
          outputAsset,
          amountsByAsset,
        });

        if (typeof this.reservationStore.tryReserve === 'function') {
          let txRes;
          try {
            txRes = await this.reservationStore.tryReserve({
              scopeKey: this.scopeKey,
              reservation: rec,
              spendableByAsset,
              maxActiveReservations: this.maxIssuedQuotes,
              nowMs,
            });
          } catch (err) {
            const reason = err?.code === RESERVATION_STORE_CORRUPTED
              ? 'corrupted_reservation_store'
              : 'reservation_store_error';
            this.pauseQuoting(reason, err);
            return null;
          }
          if (!txRes?.ok) {
            if (txRes?.reason === 'insufficient_spendable_inventory') {
              this.logger(
                `[quote-responder] Insufficient spendable ${txRes.asset || outputAsset} for ${inputAsset}->${outputAsset} quote ` +
                `(live=${txRes.liveSpendable ?? '?'}, reserved=${txRes.reserved ?? '?'}, needed=${txRes.needed ?? '?'})`
              );
            } else {
              this.logger(
                `[quote-responder] Atomic reservation rejected for ${inputAsset}->${outputAsset}: ${txRes?.reason || 'rejected'}`
              );
            }
            return null;
          }
          this.pruneExpiredReservations(nowMs);
          this.activeReservations.set(signed.quoteId, rec);
        } else {
          // Single-process legacy custom store without tryReserve (shared=true is rejected above)
          await this._pruneExpiredPersist(nowMs);
          if (this.quotingPaused) return null;
          if (this.activeReservations.size >= this.maxIssuedQuotes) {
            this.logger('[quote-responder] Refusing to sign quote: active soft-reservation cap reached');
            return null;
          }
          for (const [asset, neededBig] of Object.entries(requiredByAsset)) {
            const liveSpendable = BigInt(spendableByAsset[asset] || '0');
            const reservedBig = this.getReservedAtomic(asset, nowMs);
            const netFreeBig = liveSpendable > reservedBig ? (liveSpendable - reservedBig) : 0n;
            if (netFreeBig < neededBig) {
              this.logger(
                `[quote-responder] Insufficient spendable ${asset} for ${inputAsset}->${outputAsset} quote ` +
                `(free=${netFreeBig}, needed=${neededBig}, live=${liveSpendable}, reserved=${reservedBig})`
              );
              return null;
            }
          }
          try {
            await this.reservationStore.upsert(rec, this.scopeKey);
          } catch (err) {
            const reason = err?.code === RESERVATION_STORE_CORRUPTED
              ? 'corrupted_reservation_store'
              : 'reservation_store_error';
            this.pauseQuoting(reason, err);
            return null;
          }
          this.activeReservations.set(signed.quoteId, rec);
        }
      }

      if (this.issuedQuotes.size >= this.maxIssuedQuotes) {
        const oldestId = this.issuedQuotes.keys().next().value;
        if (oldestId) this.issuedQuotes.delete(oldestId);
      }
      this.issuedQuotes.set(signed.quoteId, signed);
      return signed;
    }, { skipSharedSync: typeof this.reservationStore?.tryReserve === 'function' });
  }

  async pollPeerOnce(peerBase) {
    if (!this._initialized) {
      await this.init();
    }
    if (this.quotingPaused) {
      return { ok: false, paused: true, pauseReason: this.pauseReason, answered: 0 };
    }
    const base = normalizePeerUrl(peerBase);
    if (!base) return { ok: false, answered: 0 };
    const url = `${base}/api/federation/quote-requests?solverId=${encodeURIComponent(this.solverId)}&waitMs=${this.waitMs}`;
    const res = await this.httpClient(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs: this.waitMs + 4000,
    });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      return { ok: false, answered: 0, statusCode: res.statusCode };
    }
    const data = JSON.parse(res.text || '{}');
    const requests = Array.isArray(data?.requests) ? data.requests : [];
    let answered = 0;
    for (const reqObj of requests) {
      let signed = null;
      try {
        signed = await this.quoteAndSignRequest(reqObj, { clusterId: reqObj.clusterId || null });
        if (!signed) continue;
        const postRes = await this.httpClient(`${base}/api/federation/quote-response`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ requestId: reqObj.requestId, quote: signed }),
          timeoutMs: 4000,
        });
        if (postRes.statusCode >= 200 && postRes.statusCode < 300) {
          answered += 1;
        } else {
          this.releaseReservation(signed.quoteId);
        }
      } catch (err) {
        if (signed?.quoteId) this.releaseReservation(signed.quoteId);
        this.logger(`[quote-responder] Request ${reqObj?.requestId || '?'} warning: ${err?.message || err}`);
      }
    }
    return { ok: true, answered, requestsCount: requests.length };
  }

  _spawnPeerLoop(base) {
    if (this._activeLoops.has(base)) return;
    const loopState = { timer: null };
    this._activeLoops.set(base, loopState);

    const run = async () => {
      while (this._running && this._peerUrls.has(base)) {
        const startedAt = Date.now();
        let backoffMs = 0;
        let sawRequests = false;
        try {
          const pollRes = await this.pollPeerOnce(base);
          sawRequests = Number(pollRes?.requestsCount || pollRes?.answered || 0) > 0;
          if (pollRes?.paused) backoffMs = 1000;
          else if (pollRes && pollRes.ok === false) backoffMs = 300;
        } catch {
          backoffMs = 300;
        }
        const elapsed = Date.now() - startedAt;
        if (!sawRequests && elapsed < 250 && backoffMs < 250 - elapsed) {
          backoffMs = 250 - elapsed;
        }
        if (backoffMs > 0 && this._running) {
          await new Promise((resolve) => {
            loopState.timer = setTimeout(resolve, backoffMs);
            if (typeof loopState.timer.unref === 'function') loopState.timer.unref();
          });
          loopState.timer = null;
        }
      }
      this._activeLoops.delete(base);
    };
    run();
  }

  start() {
    if (this._running) return this;
    this._running = true;
    this.init().catch((err) => {
      this.logger(`[quote-responder] Reservation store startup hydrate warning: ${err?.message || err}`);
    });
    for (const base of this._peerUrls) {
      this._spawnPeerLoop(base);
    }
    return this;
  }

  stop() {
    this._running = false;
    for (const loopState of this._activeLoops.values()) {
      if (loopState.timer) clearTimeout(loopState.timer);
    }
    this._activeLoops.clear();
    if (typeof this.reservationStore?.close === 'function') {
      Promise.resolve(this.reservationStore.close()).catch(() => {});
    }
  }
}

module.exports = {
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
  resolveMeshSolverWallets,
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
};
