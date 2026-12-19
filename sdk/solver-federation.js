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

const BPS_DENOM = 10000n;
const SLOW_FINALITY_CHAINS = new Set(['XMR', 'BTC', 'LTC', 'ZEC', 'DASH', 'ADA']);
const TERMINAL_INTENT_STATUSES = new Set(['settled', 'cancelled', 'expired', 'refunded', 'failed']);

const DEFAULT_QUOTE_FEE_BUFFER_BY_ASSET = {
  XMR: 60_000_000n,
  XAH: 15_000n,
  XRP: 15_000n,
  BTC: 3_000n,
  LTC: 10_000n,
  ZEC: 10_000n,
  DASH: 10_000n,
  SOL: 15_000n,
  ADA: 250_000n,
  ALGO: 2_000n,
  NEAR: 100_000n,
  XLM: 10_000n,
};

const ASSET_DEFAULT_CHAIN = {
  EVR: 'XAH',
  RLUSD: 'XRP',
  USDC_XRP: 'XRP',
  USDC_SOL: 'SOL',
  EURC_SOL: 'SOL',
  USDC_XLM: 'XLM',
  USDC_ALGO: 'ALGO',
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
      ? [...new Set(payload.supportedAssets.map((a) => String(a || '').trim().toUpperCase()).filter(Boolean))].slice(0, 32)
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

function resolveMeshSolverWallets(wallets = {}) {
  const out = {};
  for (const [k, v] of Object.entries(wallets || {})) {
    if (!v || typeof v !== 'object') continue;
    const up = String(k).toUpperCase();
    if (['BTC', 'LTC', 'XMR', 'ZEC', 'DASH', 'SOL', 'ALGO', 'NEAR', 'ADA', 'XRP', 'XAH', 'XLM'].includes(up)) {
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

/**
 * Default pluggable in-memory reservation store implementing the SolverReservationStore contract:
 *   - async loadAll() -> Reservation[]
 *   - async upsert(reservation) -> Reservation
 *   - async remove(quoteId) -> boolean
 *   - async pruneExpired(nowMs) -> string[] (removed quoteIds)
 *   - async close() -> void
 * Multi-server LPs can pass any Redis/Postgres implementation with this interface (set `shared = true`
 * to refresh cross-instance reservations inside each check-and-reserve critical section).
 */
class InMemoryReservationStore {
  constructor() {
    this._records = new Map();
    this.shared = false;
  }

  async loadAll() {
    return [...this._records.values()].map(cloneReservationRecord);
  }

  async upsert(reservation) {
    const cloned = cloneReservationRecord(reservation);
    if (!cloned || !cloned.quoteId) throw new Error('InMemoryReservationStore.upsert requires reservation.quoteId');
    this._records.set(cloned.quoteId, cloned);
    return cloneReservationRecord(cloned);
  }

  async remove(quoteId) {
    return this._records.delete(String(quoteId || ''));
  }

  async pruneExpired(nowMs = Date.now()) {
    const refNow = Number(nowMs);
    const removed = [];
    for (const [k, rec] of this._records.entries()) {
      if (!rec || Number(rec.expiresAtMs || 0) <= refNow) {
        this._records.delete(k);
        removed.push(k);
      }
    }
    return removed;
  }

  async close() {}
}

/**
 * Crash-safe atomic 0600 JSON reservation store keyed by wallet/solver scope.
 * Writes via unique temp file -> explicit chmod 0600 -> atomic rename into place.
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
    this._cache = null;
  }

  _readDiskMap() {
    if (!fs.existsSync(this.filePath)) return {};
    try {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      if (!raw || !raw.trim()) return {};
      const parsed = JSON.parse(raw);
      const source = parsed && typeof parsed === 'object' && parsed.reservations && typeof parsed.reservations === 'object'
        ? parsed.reservations
        : (parsed && typeof parsed === 'object' ? parsed : {});
      const out = {};
      for (const [k, v] of Object.entries(source)) {
        const cloned = cloneReservationRecord({ ...v, quoteId: v?.quoteId || k });
        if (cloned && cloned.quoteId) out[cloned.quoteId] = cloned;
      }
      return out;
    } catch (err) {
      this.logger(`[reservation-store] Warning: could not parse ${this.filePath} (${err?.message || err}); starting fresh`);
      return {};
    }
  }

  _writeDiskMap(mapObj) {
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
    if (this._cache === null) {
      this._cache = this._readDiskMap();
    }
    return this._cache;
  }

  async loadAll() {
    this._cache = this._readDiskMap();
    return Object.values(this._cache).map(cloneReservationRecord);
  }

  async upsert(reservation) {
    const cloned = cloneReservationRecord(reservation);
    if (!cloned || !cloned.quoteId) {
      throw new Error('AtomicFileReservationStore.upsert requires reservation.quoteId');
    }
    const mapObj = this._ensureCache();
    mapObj[cloned.quoteId] = cloned;
    this._writeDiskMap(mapObj);
    return cloneReservationRecord(cloned);
  }

  async remove(quoteId) {
    const key = String(quoteId || '');
    const mapObj = this._ensureCache();
    if (!Object.prototype.hasOwnProperty.call(mapObj, key)) return false;
    delete mapObj[key];
    this._writeDiskMap(mapObj);
    return true;
  }

  async pruneExpired(nowMs = Date.now()) {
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
  }

  async close() {}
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
    clusters = [],
    peerUrls = [],
    httpClient = httpRequest,
    createQuorumClient = null,
    minRemoteQuorumThreshold = 3,
    allowedCodeHashes = null,
    maxProtocolFeeBps = 100,
    maxIntentAtomicByAsset = {},
    minEdgeBps = 15,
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
    this.staticClusters = Array.isArray(clusters) ? clusters.map((c) => ({ ...c })) : [];
    this.peerUrls = [...new Set((peerUrls || []).map(normalizePeerUrl).filter(Boolean))];
    this.httpClient = httpClient;
    this.createQuorumClient = typeof createQuorumClient === 'function' ? createQuorumClient : null;
    this.minRemoteQuorumThreshold = Math.max(1, Number(minRemoteQuorumThreshold || 3));
    this.allowedCodeHashes = allowedCodeHashes
      ? new Set([...allowedCodeHashes].map((h) => String(h).trim().toLowerCase()).filter(Boolean))
      : null;
    this.maxProtocolFeeBps = Math.max(0, Number(maxProtocolFeeBps ?? 100));
    this.maxIntentAtomicByAsset = { ...maxIntentAtomicByAsset };
    this.minEdgeBps = BigInt(Math.max(0, Number(minEdgeBps ?? 15)));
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
    for (const peerBase of this.peerUrls) {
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
        ...this.peerUrls,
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
    if (this.allowedCodeHashes && this.allowedCodeHashes.size > 0) {
      const ch = String(cluster.codeHash || '').trim().toLowerCase();
      if (!ch || !this.allowedCodeHashes.has(ch)) {
        return { ok: false, reason: 'remote_code_hash_not_allowlisted' };
      }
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

      const isOutbid = intent.status === 'locked';
      let requiredFloor = minOut;
      if (isOutbid) {
        const prevPromised = BigInt(intent.promisedAmountOut || intent.minAmountOut);
        const bpsDelta = (prevPromised * this.minOutbidBps) / BPS_DENOM;
        requiredFloor = prevPromised + (bpsDelta > 0n ? bpsDelta : 1n);
      }
      if (netOut < requiredFloor) {
        actions.push({
          clusterId: clusterKey,
          intentId: intent.id,
          status: 'skipped',
          reason: isOutbid ? 'cannot_beat_active_federated_bid' : 'quote_below_user_min_out',
        });
        continue;
      }

      const surplus = netOut - minOut;
      const edgeBps = minOut > 0n ? (surplus * BPS_DENOM) / minOut : 0n;
      if (edgeBps < this.minEdgeBps) {
        actions.push({ clusterId: clusterKey, intentId: intent.id, status: 'skipped', reason: 'edge_below_min_threshold' });
        continue;
      }

      const promisedAmountOut = this.deliverBestNetOut ? netOut : requiredFloor;
      const wantL1Payout = !cluster.isLocal || this.localSolverPayoutMode === 'l1';
      const solverPayoutAddr = wantL1Payout ? (solverAddrs[intent.inputChain] || null) : null;
      if (!cluster.isLocal && !solverPayoutAddr) {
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
          solverPayoutMode: solverPayoutAddr ? 'l1' : 'balance',
        });
        continue;
      }

      const solverSourceAddr = solverAddrs[intent.destChain] || null;
      const lockRes = await this._submitCluster(client, clusterKey, {
        action: isOutbid ? 'bid_rfq_intent' : 'lock_rfq_intent',
        intentId: intent.id,
        promisedAmountOut: promisedAmountOut.toString(),
        solverPayoutMode: solverPayoutAddr ? 'l1' : 'balance',
        ...(solverPayoutAddr ? { solverPayoutAddr } : {}),
        ...(solverSourceAddr ? { solverSourceAddr } : {}),
      });

      // Zero-trust BFT quorum ownership verification before sending native L1 funds
      const verifyRes = await this._queryCluster(client, { type: 'rfq_intent', intentId: intent.id }).catch(() => null);
      const lockedIntent = verifyRes?.intent || null;
      if (lockedIntent && lockedIntent.winningSolver !== this.trader) {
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
          reason: `lost_federated_lock_race:${lockedIntent.winningSolver || 'none'}`,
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
    this.maxIntentAtomicByAsset = { ...maxIntentAtomicByAsset };
    this.waitMs = Math.max(250, Math.min(5000, Number(waitMs || 3500)));
    this.maxIssuedQuotes = Math.max(16, Number(maxIssuedQuotes || 256));
    this.routeCacheTtlMs = Math.max(0, Number(routeCacheTtlMs ?? 2000));
    this.lockedSwapHoldMs = Math.max(60_000, Number(lockedSwapHoldMs || 15 * 60 * 1000));
    this.slowChainLockedHoldMs = Math.max(this.lockedSwapHoldMs, Number(slowChainLockedHoldMs || 30 * 60 * 1000));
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
    this._peerUrls = new Set();
    this._activeLoops = new Map();
    this._running = false;
    this.setPeerUrls(peerUrls);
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
    const rawLoaded = await this.reservationStore.loadAll();
    const list = Array.isArray(rawLoaded)
      ? rawLoaded
      : (rawLoaded && typeof rawLoaded === 'object' ? Object.values(rawLoaded) : []);
    this.activeReservations.clear();
    this._intentToReservationKey.clear();
    let expiredCount = 0;
    for (const item of list) {
      const rec = cloneReservationRecord(item);
      if (!rec || !rec.quoteId) continue;
      if (Number(rec.expiresAtMs || 0) <= nowMs) {
        expiredCount += 1;
        continue;
      }
      this.activeReservations.set(rec.quoteId, rec);
      this._indexReservation(rec);
    }
    if (expiredCount > 0) {
      if (typeof this.reservationStore.pruneExpired === 'function') {
        await this.reservationStore.pruneExpired(nowMs);
      } else {
        for (const item of list) {
          if (item?.quoteId && Number(item.expiresAtMs || 0) <= nowMs) {
            await this.reservationStore.remove(item.quoteId);
          }
        }
      }
    }
    return { loaded: this.activeReservations.size, pruned: expiredCount };
  }

  async init() {
    if (this._initialized) return { loaded: this.activeReservations.size, pruned: 0 };
    if (!this._initPromise) {
      this._initPromise = (async () => {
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

  _withReserveLock(fn) {
    const run = this._reserveLock.then(async () => {
      if (!this._initialized) {
        await this.init();
      }
      if (this.reservationStore?.shared === true) {
        await this._syncFromStore(Number(this.nowFn()));
      }
      return fn();
    }, async () => {
      if (!this._initialized) {
        await this.init();
      }
      if (this.reservationStore?.shared === true) {
        await this._syncFromStore(Number(this.nowFn()));
      }
      return fn();
    });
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
    if (removed.length > 0 && typeof this.reservationStore?.pruneExpired === 'function') {
      this._enqueueStoreOp(() => this.reservationStore.pruneExpired(refNow)).catch((err) => {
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
      if (typeof this.reservationStore.pruneExpired === 'function') {
        await this.reservationStore.pruneExpired(refNow);
      } else {
        for (const qId of removed) {
          await this.reservationStore.remove(qId);
        }
      }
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
    this._enqueueStoreOp(() => this.reservationStore.remove(quoteId)).catch((err) => {
      this.logger(`[quote-responder] Reservation remove persist warning: ${err?.message || err}`);
    });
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
      await this.reservationStore.upsert(rec);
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
      await this.reservationStore.upsert(rec);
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
      await this.reservationStore.remove(key);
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
        await this.reservationStore.remove(key);
        stats.released += 1;
      }

      for (const { key, rec } of toUpsert) {
        this.activeReservations.set(key, rec);
        this._indexReservation(rec);
        await this.reservationStore.upsert(rec);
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
        await this.reservationStore.upsert(adopted);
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
    if (!reqObj || typeof reqObj !== 'object') return null;
    const inputAsset = String(reqObj.inputAsset || '').trim().toUpperCase();
    const outputAsset = String(reqObj.outputAsset || '').trim().toUpperCase();
    if (!inputAsset || !outputAsset || inputAsset === outputAsset) return null;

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
      });
      if (!quoteRes?.ok || !quoteRes.best) return null;
      let netOut = BigInt(quoteRes.best.netSolverOutAtomic ?? quoteRes.best.amountOutAtomic ?? '0');
      if (netOut <= 0n) return null;
      if (this.minEdgeBps > 0) {
        netOut = (netOut * (BPS_DENOM - BigInt(this.minEdgeBps))) / BPS_DENOM;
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

      bestQuoteData = {
        guaranteedOutAtomic: netOut.toString(),
        venue: String(quoteRes.best.venue || 'direct_l1_solver'),
        route: Array.isArray(quoteRes.best.route) && quoteRes.best.route.length >= 2
          ? quoteRes.best.route
          : [inputAsset, outputAsset],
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
      const nowMs = Number(this.nowFn());
      await this._pruneExpiredPersist(nowMs);

      let requiredByAsset = null;
      if (this.requireSpendableInventory) {
        if (!this.inventoryProvider && !this.chainStateProvider) {
          this.logger('[quote-responder] Refusing to sign quote: requireSpendableInventory=true without inventory/chainStateProvider');
          return null;
        }
        if (this.activeReservations.size >= this.maxIssuedQuotes) {
          this.logger('[quote-responder] Refusing to sign quote: active soft-reservation cap reached');
          return null;
        }
        requiredByAsset = this.computeRequiredInventory({
          outputAsset,
          guaranteedOutAtomic: bestQuoteData.guaranteedOutAtomic,
          activateXahAccount: wantActivateXah,
        });
        for (const [asset, neededBig] of Object.entries(requiredByAsset)) {
          const liveSpendable = await this._fetchLiveSpendableAtomic(asset, nowMs);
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
      }

      const signed = signExecutableSolverQuote(
        {
          clusterId: clusterId || reqObj.clusterId || this.clusterId || null,
          inputAsset,
          outputAsset,
          amountInAtomic: amountInBig.toString(),
          guaranteedOutAtomic: bestQuoteData.guaranteedOutAtomic,
          activateXahAccount: wantActivateXah,
          venue: bestQuoteData.venue,
          route: bestQuoteData.route,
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
        this.activeReservations.set(signed.quoteId, rec);
        await this.reservationStore.upsert(rec);
      }

      if (this.issuedQuotes.size >= this.maxIssuedQuotes) {
        const oldestId = this.issuedQuotes.keys().next().value;
        if (oldestId) this.issuedQuotes.delete(oldestId);
      }
      this.issuedQuotes.set(signed.quoteId, signed);
      return signed;
    });
  }

  async pollPeerOnce(peerBase) {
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
    return { ok: true, answered };
  }

  _spawnPeerLoop(base) {
    if (this._activeLoops.has(base)) return;
    const loopState = { timer: null };
    this._activeLoops.set(base, loopState);

    const run = async () => {
      while (this._running && this._peerUrls.has(base)) {
        try {
          await this.pollPeerOnce(base);
        } catch {
          if (!this._running) break;
          await new Promise((resolve) => {
            loopState.timer = setTimeout(resolve, 300);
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
  signFederationAnnouncement,
  verifyFederationAnnouncement,
  normalizePeerUrl,
  computeSolverWalletScopeKey,
  InMemoryReservationStore,
  AtomicFileReservationStore,
  WalletScopedLock,
  isPidAlive,
  SolverQuoteResponder,
  FederatedSolverMesh,
  signExecutableSolverQuote,
  verifyExecutableSolverQuote,
};
