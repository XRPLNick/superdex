'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { canonicalStringify } = require('./core/superdex');
const { executeMultiHopSwap } = require('./core/matcher');
const { executeRound, loadStateOrInit, writeJsonAtomic } = require('./round');
const { computeSrcCodeHash, verifySealedCodeHash } = require('./bridge/mesh-bridge');
const { NplBroker } = require('./bridge/npl-bus');
const { SuperDexLiveBridge, mergeRpcConfigSecrets } = require('./bridge/rpc-adapters');
const {
  inspectKeyDirPosture,
  inspectPathMountInfo,
  loadEnclaveRpcSecrets,
  provisionValidatorRamKek,
} = require('./crypto/enclave');

const ROUND_WATCHDOG_MS = 240_000;
const READ_QUERY_TYPES = new Set([
  'status',
  'orderbook',
  'pool',
  'balance',
  'vaults',
  'sync_peers',
  'info',
  'ilp_quote',
  'ilp_stream',
  'rfq_intents',
  'rfq_intent',
  'solver_federation',
  'evr_flywheel',
]);

function sanitizePublicRfqIntent(intent) {
  if (!intent || typeof intent !== 'object') return null;
  const copy = { ...intent };
  if (copy.deliveryClaim && typeof copy.deliveryClaim === 'object') {
    const { txKeyPrivHex, txKeyNonceHex, ...pubClaim } = copy.deliveryClaim;
    copy.deliveryClaim = {
      ...pubClaim,
      hasMoneroTxKeyProof: Boolean(txKeyPrivHex || txKeyNonceHex),
    };
  }
  return copy;
}

/**
 * Resolves per-node secret (`keyDir`) and local daemon cache (`cacheDir`) directories
 * strictly OUTSIDE HotPocket's FUSE `contract_fs` mount so per-node secrets never
 * enter consensus state hashing (`stateHash`).
 *
 * On Safe Enclave hosts deployed with `--vol--keys` or `--vol1--var___tmp`, automatically
 * prefers the isolated Docker volume (`/keys` or `/var/tmp/superdex-keys` when `/var/tmp`
 * is a dedicated volume mount in `/proc/self/mountinfo`), strictly outside `/contract`.
 */
function resolveRuntimeDirs(
  stateDir,
  {
    isolatedVolumeDir = '/keys',
    fallbackIsolatedMountDir = '/var/tmp',
    isolatedSubdirName = 'superdex-keys',
    preferIsolatedVolume = false,
    mountInfoText = null,
  } = {}
) {
  let defaultRoot;
  const marker = `${path.sep}contract_fs${path.sep}`;
  const inContractFs = stateDir.includes(marker);
  if (inContractFs) {
    defaultRoot = stateDir.split(marker)[0];
  } else {
    defaultRoot = path.resolve(stateDir, '..');
  }

  let resolvedKeyDir = process.env.SUPERDEX_KEY_DIR || null;
  if (!resolvedKeyDir && (inContractFs || preferIsolatedVolume) && isolatedVolumeDir) {
    try {
      if (fs.existsSync(isolatedVolumeDir)) {
        fs.accessSync(isolatedVolumeDir, fs.constants.W_OK);
        resolvedKeyDir = isolatedVolumeDir;
      }
    } catch {
      resolvedKeyDir = null;
    }
  }

  if (
    !resolvedKeyDir &&
    ((inContractFs && defaultRoot === '/contract') || preferIsolatedVolume || mountInfoText !== null) &&
    fallbackIsolatedMountDir
  ) {
    try {
      const mountTarget = path.resolve(String(fallbackIsolatedMountDir));
      const mi = inspectPathMountInfo(mountTarget, mountInfoText);
      const mp = mi?.mountPoint || null;
      const isDedicatedOutsideContract =
        Boolean(mp) &&
        mp !== '/' &&
        mp !== '/contract' &&
        !mp.startsWith('/contract/');
      if (isDedicatedOutsideContract && fs.existsSync(mountTarget)) {
        const candidate = path.join(mountTarget, isolatedSubdirName || 'superdex-keys');
        fs.mkdirSync(candidate, { recursive: true, mode: 0o700 });
        try {
          fs.chmodSync(candidate, 0o700);
        } catch {
          // ignore if chmod restricted
        }
        fs.accessSync(candidate, fs.constants.W_OK);
        resolvedKeyDir = candidate;
      }
    } catch {
      resolvedKeyDir = null;
    }
  }

  return {
    keyDir: resolvedKeyDir || path.join(defaultRoot, 'keys'),
    cacheDir: process.env.SUPERDEX_CACHE_DIR || path.join(defaultRoot, 'cache'),
  };
}

function loadSuperDexConfig(baseDir = __dirname) {
  const candidates = [
    path.join(process.cwd(), 'superdex.config.json'),
    path.join(baseDir, 'superdex.config.json'),
    path.join(baseDir, '..', 'superdex.config.json'),
    path.join(process.cwd(), '..', 'superdex.config.json'),
    path.join(baseDir, '..', 'config', 'superdex.config.example.json'),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      return { config: JSON.parse(fs.readFileSync(p, 'utf8')), configPath: p };
    }
  }
  throw new Error(`superdex.config.json not found (searched: ${candidates.join(', ')})`);
}

function handleReadRequest(state, config, req, codeHash = null, extra = {}) {
  const type = req.type || req.query || (req.t === 'info' ? 'info' : null);
  if (type === 'info') {
    const ilpPrefix = config.ilpAddressPrefix || 'g.superdex';
    const defaultAsset = config.ilpDefaultAsset || 'XAH';
    return {
      ok: true,
      t: 'info',
      type: 'info',
      address: ilpPrefix,
      clusterId: state.clusterId,
      assetCode: defaultAsset,
      assetScale: Number(config?.assets?.[defaultAsset]?.decimals ?? 6),
      supportedAssets: Object.keys(config?.assets || {}),
      vaultAddresses: state.vaultAddresses,
      activeIlpStreamsCount: Object.values(state.ilpStreams || {}).filter((s) => s.status === 'open').length,
      lastRound: state.lastRound,
      codeHash,
    };
  }
  if (type === 'ilp_quote') {
    const inputAsset = String(req.inputAsset || '').trim().toUpperCase();
    const outputAsset = String(req.outputAsset || '').trim().toUpperCase();
    if (!inputAsset || !outputAsset || !req.amountIn) {
      return { ok: false, error: 'missing_quote_parameters' };
    }
    try {
      const scratch = JSON.parse(JSON.stringify(state));
      const res = executeMultiHopSwap(scratch, config, {
        trader: '__quote__',
        inputAsset,
        outputAsset,
        route: Array.isArray(req.route) ? req.route : null,
        amountIn: req.amountIn,
        minOut: 0n,
        useBalance: false,
        maxHops: Number(req.maxHops ?? config?.maxSwapHops ?? 4),
      });
      return {
        ok: Boolean(res.ok),
        type: 'ilp_quote',
        inputAsset,
        outputAsset,
        amountIn: String(req.amountIn),
        amountInUsed: res.amountInUsed ? res.amountInUsed.toString() : '0',
        amountOut: res.amountOut ? res.amountOut.toString() : '0',
        route: res.route || null,
        hopsCount: res.hopsCount || 0,
        hops: res.hops || [],
        error: res.error || null,
      };
    } catch (err) {
      return { ok: false, type: 'ilp_quote', error: err.message };
    }
  }
  if (type === 'ilp_stream') {
    const sessionId = String(req.sessionId || '').trim();
    if (!sessionId) return { ok: false, error: 'missing_session_id' };
    const session = state.ilpStreams?.[sessionId];
    if (!session) return { ok: false, error: 'unknown_ilp_stream' };
    // Never leak sharedSecretHex or receiptSeedHex on readonly queries
    const { sharedSecretHex, receiptSeedHex, ...publicSession } = session;
    return {
      ok: true,
      type: 'ilp_stream',
      stream: publicSession,
    };
  }
  if (type === 'rfq_intents') {
    const statusFilter = req.status ? String(req.status).trim().toLowerCase() : null;
    const inFilter = req.inputAsset ? String(req.inputAsset).trim().toUpperCase() : null;
    const outFilter = req.outputAsset ? String(req.outputAsset).trim().toUpperCase() : null;
    const list = Object.values(state.rfqIntents || {})
      .filter((i) => {
        if (!i) return false;
        if (statusFilter && i.status !== statusFilter) return false;
        if (inFilter && i.inputAsset !== inFilter) return false;
        if (outFilter && i.outputAsset !== outFilter) return false;
        return true;
      })
      .sort((a, b) => Number(a.createdRound || 0) - Number(b.createdRound || 0) || (a.id < b.id ? -1 : 1))
      .slice(0, 200)
      .map(sanitizePublicRfqIntent);
    return {
      ok: true,
      type: 'rfq_intents',
      intents: list,
    };
  }
  if (type === 'rfq_intent') {
    const intentId = String(req.intentId || '').trim();
    if (!intentId) return { ok: false, error: 'missing_intent_id' };
    const intent = state.rfqIntents?.[intentId];
    if (!intent) return { ok: false, error: 'unknown_rfq_intent' };
    return {
      ok: true,
      type: 'rfq_intent',
      intent: sanitizePublicRfqIntent(intent),
    };
  }
  if (type === 'solver_federation') {
    const solvers = Object.values(state.solverRegistry || {})
      .filter(Boolean)
      .sort((a, b) => Number(b.fillsSettled || 0) - Number(a.fillsSettled || 0) || (a.solverId < b.solverId ? -1 : 1));
    return {
      ok: true,
      type: 'solver_federation',
      rfqAuctionWindowRounds: Number(config.rfqAuctionWindowRounds ?? 0),
      rfqMinOutbidBps: Number(config.rfqMinOutbidBps ?? 10),
      rfqProtocolFeeBps: Number(config.rfqProtocolFeeBps ?? config.ammBaseFeeBps ?? 20),
      solvers,
    };
  }
  if (type === 'evr_flywheel') {
    return {
      ok: true,
      type: 'evr_flywheel',
      zeroFeeEvrXahAcquisition: config.zeroFeeEvrXahAcquisition === true,
      continuousEvrBuyback: config.continuousEvrBuyback === true,
      evrTreasuryReserveTargetAtomic: String(config.evrTreasuryReserveTargetAtomic || '5000000000'),
      evrBuybackMaxPerRoundAtomic: String(config.evrBuybackMaxPerRoundAtomic || '25000000'),
      treasuryEvrAtomic: String(state.treasuryBalances?.EVR || '0'),
      treasuryXahAtomic: String(state.treasuryBalances?.XAH || '0'),
      evrFlywheelStats: state.evrFlywheelStats || {
        totalEvrVolumeOutAtomic: '0',
        totalXahVolumeOutAtomic: '0',
        totalXahActivatedAccounts: 0,
        totalXahLockedReserveDrops: '0',
        totalFeesConvertedToEvrAtomic: '0',
        totalEvrLeaseMomentsFundedAtomic: '0',
        zeroFeePromoSwapsCount: 0,
      },
      lastRound: state.lastRound,
    };
  }
  if (type === 'status') {
    return {
      ok: true,
      type: 'status',
      clusterId: state.clusterId,
      nodePublicKey: extra.nodePublicKey || null,
      lclSeqNo: extra.lclSeqNo ?? state.lastRound,
      unlSize: extra.unlSize ?? null,
      clusterLocked: Boolean(state.clusterLocked),
      pendingClusterLock: state.pendingClusterLock || null,
      lastRound: state.lastRound,
      lastTimestampMs: state.lastTimestampMs,
      vaultAddresses: state.vaultAddresses,
      vaultScriptPubKeyHex: state.vaultScriptPubKeyHex,
      vaultLtcScriptPubKeyHex: state.vaultLtcScriptPubKeyHex || null,
      vaultKasScriptPubKeyHex: state.vaultKasScriptPubKeyHex || null,
      vaultAdaAddressHex: state.vaultAdaAddressHex || null,
      signerList: state.signerList || null,
      vaultTotals: state.vaultTotals,
      treasuryBalances: state.treasuryBalances || {},
      evrFlywheelStats: state.evrFlywheelStats || null,
      quarantinedSigners: state.quarantinedUntilRound,
      heir: state.heir,
      lastWillActive: state.lastWillActive,
      safeEnclave: extra.safeEnclave || null,
      rpcDiagnostics: extra.rpcDiagnostics || null,
      codeHash,
    };
  }
  if (type === 'orderbook') {
    const pair = req.pair;
    if (!pair) return { ok: false, error: 'missing_pair' };
    const book = state.orderbooks[pair] || { bids: [], asks: [] };
    return {
      ok: true,
      type: 'orderbook',
      pair,
      bids: book.bids.slice(0, 50),
      asks: book.asks.slice(0, 50),
    };
  }
  if (type === 'pool') {
    const pair = req.pair;
    if (!pair) return { ok: false, error: 'missing_pair' };
    const pool = state.pools[pair] || null;
    return { ok: true, type: 'pool', pair, pool };
  }
  if (type === 'balance') {
    const trader = req.trader;
    if (!trader) return { ok: false, error: 'missing_trader' };
    return {
      ok: true,
      type: 'balance',
      trader,
      available: state.balances[trader] || {},
      locked: state.lockedBalances[trader] || {},
    };
  }
  if (type === 'vaults') {
    const availUtxos = Object.values(state.btcUtxos || {}).filter((u) => u.status === 'available');
    const availLtcUtxos = Object.values(state.ltcUtxos || {}).filter((u) => u.status === 'available');
    const availAdaUtxos = Object.values(state.adaUtxos || {}).filter((u) => u.status === 'available');
    const availXmrOutputs = Object.values(state.xmrOutputs || {}).filter(
      (u) => u.status === 'available' && u.globalIndex !== null && u.globalIndex !== undefined
    );
    return {
      ok: true,
      type: 'vaults',
      vaultAddresses: state.vaultAddresses,
      signerList: state.signerList || null,
      vaultTotals: state.vaultTotals,
      treasuryBalances: state.treasuryBalances || {},
      availableBtcUtxoShards: availUtxos.length,
      availableLtcUtxoShards: availLtcUtxos.length,
      availableAdaUtxoShards: availAdaUtxos.length,
      availableXmrOutputShards: availXmrOutputs.length,
      availableXmrSubaddresses: Object.keys(state.xmrSubaddressPool || {}).length,
      activeDepositIntentsCount: Object.keys(state.depositIntents || {}).length,
      activeRfqIntentsCount: Object.values(state.rfqIntents || {}).filter(
        (i) => i && (i.status === 'open' || i.status === 'locked' || i.status === 'delivery_submitted')
      ).length,
      activeIlpStreamsCount: Object.values(state.ilpStreams || {}).filter((s) => s.status === 'open').length,
      delayedWithdrawalsCount: (state.delayedWithdrawals || []).length,
      safeEnclave: extra.safeEnclave || null,
    };
  }
  return { ok: false, error: `unsupported_read_query:${type}` };
}

function parseUserPayload(raw) {
  const text = Buffer.isBuffer(raw) || raw instanceof Uint8Array ? Buffer.from(raw).toString('utf8') : String(raw);
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('invalid_json_object');
  }
  // Strip internal HotPocket auth markers so untrusted callers cannot spoof them
  delete parsed._hpAuthenticated;
  delete parsed._hpUserPubKey;
  delete parsed._everlinkWire;
  delete parsed._everlinkClaimCh;
  delete parsed._everlinkClaimAmt;
  delete parsed._userPubKey;
  return parsed;
}

function readJsonSafe(filePath, fallback = null) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

/**
 * Syncs full K_N HotPocket peer endpoints via `ctx.updatePeers` using the sealed
 * `config.genesisBootstrap.nodesByPubKey` manifest, persisting cache strictly outside `contract_fs`.
 */
async function ensureGenesisMeshPeers(ctx, config, keyDir, { force = false } = {}) {
  const nodesByPubKey = config?.genesisBootstrap?.nodesByPubKey;
  if (!nodesByPubKey || typeof nodesByPubKey !== 'object') {
    return { skipped: true, reason: 'no_genesis_bootstrap' };
  }
  const myPk = String(ctx?.publicKey || '').trim().toLowerCase();
  const rawPeers = nodesByPubKey[myPk]?.knownPeers;
  const knownPeers = Array.isArray(rawPeers)
    ? Array.from(new Set(rawPeers.map((p) => String(p || '').trim()).filter(Boolean))).sort()
    : [];
  if (knownPeers.length === 0) {
    return { skipped: true, reason: 'no_known_peers_for_node', nodePublicKey: myPk };
  }
  if (typeof ctx?.updatePeers !== 'function') {
    return { skipped: true, reason: 'update_peers_unavailable', knownPeers };
  }
  const syncFile = path.join(keyDir, 'peers-synced.json');
  if (!force) {
    const prev = readJsonSafe(syncFile, null);
    const prevPeers = Array.isArray(prev?.knownPeers) ? prev.knownPeers.slice().sort() : [];
    if (
      prev?.nodePublicKey === myPk &&
      prevPeers.length === knownPeers.length &&
      prevPeers.every((p, i) => p === knownPeers[i])
    ) {
      return { updated: false, alreadySynced: true, knownPeers };
    }
  }
  await ctx.updatePeers(knownPeers, []);
  try {
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    const tmp = `${syncFile}.${process.pid}.tmp`;
    fs.writeFileSync(
      tmp,
      JSON.stringify({ updatedAt: new Date().toISOString(), nodePublicKey: myPk, knownPeers }, null, 2),
      { mode: 0o600 }
    );
    fs.renameSync(tmp, syncFile);
  } catch {
    // non-fatal outside writable container
  }
  return { updated: true, knownPeers };
}

/**
 * Writes `../patch.cfg` strictly outside HotPocket `stateDir` (`contract_fs`)
 * during the one-time Genesis UNL expansion & threshold lock-in ladder.
 */
function writePatchCfgOutsideStateDir(stateDir, { unl, roundtime, threshold, consensusMode = 'public', nplMode = 'public' }) {
  const patchPath = path.resolve(stateDir, '..', 'patch.cfg');
  const existing = readJsonSafe(patchPath, {}) || {};
  const sortedUnl = Array.from(
    new Set((unl || []).map((k) => String(k || '').trim().toLowerCase()).filter((k) => /^ed[0-9a-f]{64}$/.test(k)))
  ).sort();
  if (sortedUnl.length === 0) throw new Error('empty_valid_unl');

  const nextPatch = {
    bin_path: existing.bin_path || '/usr/bin/node',
    bin_args: existing.bin_args || 'index.js',
    ...(existing.environment && typeof existing.environment === 'object' ? { environment: existing.environment } : {}),
    version: existing.version || '1.0.0',
    max_input_ledger_offset: Number(existing.max_input_ledger_offset || 10),
    unl: sortedUnl,
    consensus: {
      mode: consensusMode,
      roundtime: Number(roundtime || existing.consensus?.roundtime || 4000),
      stage_slice: Number(existing.consensus?.stage_slice || 25),
      threshold: Number(threshold),
    },
    npl: {
      mode: nplMode,
    },
    ...(existing.round_limits && typeof existing.round_limits === 'object' ? { round_limits: existing.round_limits } : {}),
  };
  fs.writeFileSync(patchPath, JSON.stringify(nextPatch, null, 2) + '\n', { mode: 0o664 });
  return nextPatch;
}

function verifyHpOwnerSignature(payloadObj, signatureHex, ownerPubKeyHex) {
  try {
    if (!payloadObj || typeof payloadObj !== 'object' || typeof signatureHex !== 'string' || typeof ownerPubKeyHex !== 'string') {
      return false;
    }
    const cleanPub = ownerPubKeyHex.trim().toLowerCase();
    const rawPubHex = cleanPub.length === 66 && cleanPub.startsWith('ed') ? cleanPub.slice(2) : cleanPub;
    if (!/^[0-9a-f]{64}$/.test(rawPubHex)) return false;
    const cleanSig = signatureHex.trim().toLowerCase();
    if (!/^[0-9a-f]{128}$/.test(cleanSig)) return false;
    const msg = Buffer.from(canonicalStringify(payloadObj), 'utf8');
    return ed25519.verify(
      Uint8Array.from(Buffer.from(cleanSig, 'hex')),
      Uint8Array.from(msg),
      Uint8Array.from(Buffer.from(rawPubHex, 'hex'))
    );
  } catch {
    return false;
  }
}

/**
 * Live HotPocket contract round handler (supports both real `hpcore` ctx and multi-node test ctx).
 */
async function runHotPocketRound(ctx, {
  stateDir = process.cwd(),
  keyDir = null,
  srcDir = __dirname,
  bundleFile = __filename,
  config,
  bridge = null,
  logger = () => {},
} = {}) {
  const dirs = resolveRuntimeDirs(stateDir);
  const resolvedKeyDir = keyDir || dirs.keyDir;
  const codeHash = verifySealedCodeHash(srcDir, config.expectedCodeHash || null, bundleFile);
  const stateFile = path.join(stateDir, 'state.json');
  const pendingIntentsFile = path.join(resolvedKeyDir, 'pending-intents.json');

  // Self-sync K_N mesh peers strictly outside contract_fs when genesisBootstrap is configured
  await ensureGenesisMeshPeers(ctx, config, resolvedKeyDir).catch(() => {});

  const enclavePostureOpts = { ...(config.safeEnclave || {}), stateDir };
  let rpcDiagnostics = null;
  try {
    const diagFile = path.join(dirs.cacheDir, 'rpc-diag.json');
    if (fs.existsSync(diagFile)) {
      rpcDiagnostics = JSON.parse(fs.readFileSync(diagFile, 'utf8'));
    }
  } catch {
    rpcDiagnostics = null;
  }
  const statusExtra = {
    nodePublicKey: ctx.publicKey ? String(ctx.publicKey).toLowerCase() : null,
    lclSeqNo: Number(ctx.lclSeqNo || 0),
    unlSize: ctx.unl && typeof ctx.unl.list === 'function' ? ctx.unl.list().length : null,
    safeEnclave: inspectKeyDirPosture(resolvedKeyDir, enclavePostureOpts),
    rpcDiagnostics,
  };

  // hpcore-0.6.6 consensus_fallback execution: cluster stalled below quorum — heal peers & return without mutating state.json!
  if (ctx.mode === 'consensus_fallback') {
    const nonConsensusRounds = Number(ctx.nonConsensusRounds ?? ctx.non_consensus_rounds ?? 0);
    await ensureGenesisMeshPeers(ctx, config, resolvedKeyDir, { force: true }).catch(() => {});
    logger(`consensus_fallback lcl=${ctx.lclSeqNo} non_consensus_rounds=${nonConsensusRounds}`);
    return { fallback: true, nonConsensusRounds };
  }

  // Collect connected users sorted deterministically by publicKey
  const users = (ctx.users ? ctx.users.list() : [])
    .slice()
    .sort((a, b) => (a.publicKey < b.publicKey ? -1 : a.publicKey > b.publicKey ? 1 : 0));

  const parsedByUser = [];
  for (const user of users) {
    for (const inp of user.inputs || []) {
      const raw = await ctx.users.read(inp);
      try {
        const msg = parseUserPayload(raw);
        parsedByUser.push({ user, msg });
      } catch {
        await user.send(Buffer.from(JSON.stringify({ ok: false, error: 'invalid_json' }), 'utf8'));
      }
    }
  }

  // Readonly request: zero NPL traffic, zero consensus state writes
  if (ctx.readonly) {
    const state = loadStateOrInit(stateFile, config, {});
    for (const { user, msg } of parsedByUser) {
      const qType = msg.type || msg.query;
      if (qType === 'enclave_provision_kek') {
        const ownerPubKeyHex = config?.genesisBootstrap?.ownerPubKeyHex || config?.safeEnclave?.ownerPubKeyHex || null;
        try {
          const provRes = provisionValidatorRamKek({
            payload: msg.payload,
            signatureHex: msg.signatureHex,
            ownerPubKeyHex,
            expectedContractId: ctx.contractId || null,
            nodePublicKey: ctx.publicKey,
            nodePrivateKey: ctx.privateKey,
            verifyOwnerSigFn: verifyHpOwnerSignature,
            enclaveOpts: config.safeEnclave || {},
            nowMs: Date.now(),
          });
          await user.send(Buffer.from(JSON.stringify({
            ok: true,
            type: 'enclave_provision_kek',
            nodePublicKey: statusExtra.nodePublicKey,
            kekSource: provRes.kekSource,
            safeEnclave: inspectKeyDirPosture(resolvedKeyDir, enclavePostureOpts),
          }), 'utf8'));
        } catch (err) {
          await user.send(Buffer.from(JSON.stringify({
            ok: false,
            type: 'enclave_provision_kek',
            nodePublicKey: statusExtra.nodePublicKey,
            error: err.message,
          }), 'utf8'));
        }
        continue;
      }
      if (qType === 'sync_peers') {
        const ps = await ensureGenesisMeshPeers(ctx, config, resolvedKeyDir, { force: true }).catch((err) => ({
          updated: false,
          error: err.message,
        }));
        await user.send(Buffer.from(JSON.stringify({
          ok: !ps.error,
          type: 'sync_peers',
          nodePublicKey: statusExtra.nodePublicKey,
          ...ps,
        }), 'utf8'));
        continue;
      }
      const resp = handleReadRequest(state, config, msg, codeHash, statusExtra);
      await user.send(Buffer.from(JSON.stringify(resp), 'utf8'));
    }
    return { readonly: true, state };
  }

  // Consensus round:
  try {
    const wdRes = ensureEmbeddedWebDaemon(stateDir, resolvedKeyDir);
    if (wdRes && wdRes.error) {
      logger(`web-daemon bootstrap warning: ${wdRes.error}`);
    }
  } catch (err) {
    logger(`web-daemon bootstrap exception: ${err?.message || err}`);
  }
  const broker = new NplBroker(ctx);
  let preState = loadStateOrInit(stateFile, config, {});
  let preStateDirty = false;

  // Deterministic Genesis 3-step threshold lock-in ladder (20% public -> 60% public -> 80% private + permanent lock)
  if (preState.pendingClusterLock) {
    const fin = preState.pendingClusterLock;
    const curLcl = Number(ctx.lclSeqNo || 0);
    if (fin.midThreshold && !fin.midApplied && curLcl >= Number(fin.midAtLcl || 0) && curLcl < Number(fin.activateAtLcl || 0)) {
      writePatchCfgOutsideStateDir(stateDir, {
        unl: fin.unl,
        roundtime: fin.roundtime,
        threshold: fin.midThreshold,
        consensusMode: 'public',
        nplMode: 'public',
      });
      fin.midApplied = true;
      preStateDirty = true;
    } else if (curLcl >= Number(fin.activateAtLcl || 0)) {
      writePatchCfgOutsideStateDir(stateDir, {
        unl: fin.unl,
        roundtime: fin.roundtime,
        threshold: fin.finalThreshold,
        consensusMode: fin.finalConsensusMode || 'private',
        nplMode: fin.finalNplMode || 'private',
      });
      delete preState.pendingClusterLock;
      preState.clusterLocked = true;
      preState.clusterLockedAtLcl = curLcl;
      preStateDirty = true;
    }
  }

  // Separate read queries, one-time genesis activation, and state-mutating trading inputs
  const readQueries = [];
  const userInputs = [];
  for (const item of parsedByUser) {
    if (
      item.msg.type === 'enclave_provision_kek' ||
      item.msg.query === 'enclave_provision_kek' ||
      item.msg.action === 'enclave_provision_kek'
    ) {
      await item.user.send(Buffer.from(JSON.stringify({
        ok: false,
        type: 'enclave_provision_kek',
        error: 'kek_provision_requires_readonly_channel',
      }), 'utf8'));
      continue;
    }
    if (item.msg.action === 'activate_cluster_unl') {
      const gb = config?.genesisBootstrap;
      if (!gb || !gb.ownerPubKeyHex || !Array.isArray(gb.targetUnl) || gb.targetUnl.length < 2) {
        await item.user.send(Buffer.from(JSON.stringify({
          ok: false,
          action: 'activate_cluster_unl',
          error: 'genesis_bootstrap_not_configured',
        }), 'utf8'));
        continue;
      }
      if (preState.clusterLocked || preState.pendingClusterLock) {
        await item.user.send(Buffer.from(JSON.stringify({
          ok: false,
          action: 'activate_cluster_unl',
          error: 'cluster_already_locked',
        }), 'utf8'));
        continue;
      }
      const expectedOwner = String(gb.ownerPubKeyHex).trim().toLowerCase();
      const senderPub = String(item.user.publicKey || '').trim().toLowerCase();
      if (senderPub !== expectedOwner || !verifyHpOwnerSignature(item.msg.payload, item.msg.signatureHex, expectedOwner)) {
        await item.user.send(Buffer.from(JSON.stringify({
          ok: false,
          action: 'activate_cluster_unl',
          error: 'unauthorized_owner_signature',
        }), 'utf8'));
        continue;
      }
      const targetUnl = Array.from(
        new Set(gb.targetUnl.map((k) => String(k || '').trim().toLowerCase()).filter((k) => /^ed[0-9a-f]{64}$/.test(k)))
      ).sort();
      if (targetUnl.length < 2) {
        await item.user.send(Buffer.from(JSON.stringify({
          ok: false,
          action: 'activate_cluster_unl',
          error: 'invalid_target_unl',
        }), 'utf8'));
        continue;
      }
      const baseLcl = Number(ctx.lclSeqNo || 0);
      const roundtime = Number(gb.roundtimeMs || 4000);
      const finalThreshold = Number(gb.finalThresholdPct || 80);
      const midThreshold = targetUnl.length >= 4 && finalThreshold > 60 ? 60 : 0;
      const midAfter = Number(gb.midAfterLedgers || 6);
      const finalizeAfter = Number(gb.finalizeAfterLedgers || 14);

      writePatchCfgOutsideStateDir(stateDir, {
        unl: targetUnl,
        roundtime,
        threshold: 20,
        consensusMode: 'public',
        nplMode: 'public',
      });
      preState.pendingClusterLock = {
        unl: targetUnl,
        roundtime,
        midThreshold,
        midApplied: false,
        midAtLcl: baseLcl + midAfter,
        finalThreshold,
        activateAtLcl: baseLcl + finalizeAfter,
        finalConsensusMode: gb.finalConsensusMode || 'private',
        finalNplMode: gb.finalNplMode || 'private',
      };
      preStateDirty = true;
      await item.user.send(Buffer.from(JSON.stringify({
        ok: true,
        action: 'activate_cluster_unl',
        unlSize: targetUnl.length,
        tempThreshold: 20,
        midThreshold: midThreshold || null,
        midAtLcl: midThreshold ? baseLcl + midAfter : null,
        finalThreshold,
        finalizeAtLcl: baseLcl + finalizeAfter,
      }), 'utf8'));
      continue;
    }

    if (!item.msg.action && (READ_QUERY_TYPES.has(item.msg.type || item.msg.query) || item.msg.t === 'info')) {
      readQueries.push(item);
    } else if (!item.msg.action && item.msg.t === 'claim') {
      userInputs.push({
        action: 'everlink_claim',
        ch: item.msg.ch,
        amt: item.msg.amt,
        sig: item.msg.sig,
        bind: item.msg.bind,
        trader: item.user.publicKey,
        _userPubKey: item.user.publicKey,
        _hpAuthenticated: true,
        _hpUserPubKey: item.user.publicKey,
        _everlinkWire: true,
        _everlinkClaimCh: item.msg.ch,
        _everlinkClaimAmt: item.msg.amt,
      });
    } else if (!item.msg.action && item.msg.t === 'ilp') {
      userInputs.push({
        action: 'ilp_prepare',
        id: item.msg.id,
        p: item.msg.p,
        trader: item.user.publicKey,
        _userPubKey: item.user.publicKey,
        _hpAuthenticated: true,
        _hpUserPubKey: item.user.publicKey,
        _everlinkWire: true,
      });
    } else {
      userInputs.push({
        ...item.msg,
        trader: item.msg.trader || item.user.publicKey,
        _userPubKey: item.user.publicKey,
        _hpAuthenticated: true,
        _hpUserPubKey: item.user.publicKey,
      });
    }
  }

  if (preStateDirty) {
    writeJsonAtomic(stateFile, preState);
  }

  let nplObservationMessages = [];
  let frostBlamedNodes = [];
  let initOpts = {};

  if (bridge) {
    const prep = await bridge.prepareRound(ctx, broker, preState, config);
    nplObservationMessages = prep.nplObservationMessages || [];
    frostBlamedNodes = prep.frostBlamedNodes || [];
    if (prep.vaultInit) {
      initOpts = prep.vaultInit;
      if (fs.existsSync(stateFile)) {
        // Anti-key-wipe seal: only populate missing/empty vault fields; NEVER overwrite already-sealed vault addresses!
        const nextVaultAddrs = { ...(preState.vaultAddresses || {}) };
        for (const [ch, addr] of Object.entries(prep.vaultInit.vaultAddresses || {})) {
          if (!nextVaultAddrs[ch] && addr) nextVaultAddrs[ch] = addr;
        }
        preState.vaultAddresses = nextVaultAddrs;
        if (!preState.vaultScriptPubKeyHex && prep.vaultInit.vaultScriptPubKeyHex) {
          preState.vaultScriptPubKeyHex = prep.vaultInit.vaultScriptPubKeyHex;
        }
        if (!preState.vaultLtcScriptPubKeyHex && prep.vaultInit.vaultLtcScriptPubKeyHex) {
          preState.vaultLtcScriptPubKeyHex = prep.vaultInit.vaultLtcScriptPubKeyHex;
        }
        if (!preState.vaultKasScriptPubKeyHex && prep.vaultInit.vaultKasScriptPubKeyHex) {
          preState.vaultKasScriptPubKeyHex = prep.vaultInit.vaultKasScriptPubKeyHex;
        }
        if (!preState.vaultAdaAddressHex && prep.vaultInit.vaultAdaAddressHex) {
          preState.vaultAdaAddressHex = prep.vaultInit.vaultAdaAddressHex;
        }
        if (
          (!preState.xmrSubaddressPool || Object.keys(preState.xmrSubaddressPool).length === 0) &&
          prep.vaultInit.xmrSubaddressPool &&
          Object.keys(prep.vaultInit.xmrSubaddressPool).length > 0
        ) {
          preState.xmrSubaddressPool = { ...prep.vaultInit.xmrSubaddressPool };
        }
        if (!preState.signerList && prep.vaultInit.signerList) preState.signerList = prep.vaultInit.signerList;
        writeJsonAtomic(stateFile, preState);
      }
    }
  }

  const res = await executeRound({
    stateFile,
    pendingIntentsFile,
    srcDir,
    bundleFile,
    config,
    initOpts,
    lclSeqNo: Number(ctx.lclSeqNo),
    timestampMs: Number(ctx.timestamp),
    userInputs: userInputs.map(({ _userPubKey, _everlinkWire, _everlinkClaimCh, _everlinkClaimAmt, ...clean }) => clean),
    nplObservationMessages,
    validUnlPubKeys: broker.members,
    frostBlamedNodes,
    submitIntents: bridge
      ? (intents, postState) => bridge.submitIntents(ctx, broker, intents, postState, config)
      : async () => [],
  });

  // Answer any read queries piggybacked on consensus round
  for (const { user, msg } of readQueries) {
    if ((msg.type || msg.query) === 'sync_peers') {
      const ps = await ensureGenesisMeshPeers(ctx, config, resolvedKeyDir, { force: true }).catch((err) => ({
        updated: false,
        error: err.message,
      }));
      await user.send(Buffer.from(JSON.stringify({
        ok: !ps.error,
        type: 'sync_peers',
        nodePublicKey: statusExtra.nodePublicKey,
        ...ps,
      }), 'utf8'));
      continue;
    }
    await user.send(Buffer.from(JSON.stringify(handleReadRequest(res.state, config, msg, codeHash, statusExtra)), 'utf8'));
  }

  // Deliver deterministic round outputs back to connected users who submitted actions
  const usersByPub = new Map(users.map((u) => [u.publicKey, u]));
  const inputsByUserPub = new Map();
  for (const inp of userInputs) {
    if (!inputsByUserPub.has(inp._userPubKey)) inputsByUserPub.set(inp._userPubKey, []);
    inputsByUserPub.get(inp._userPubKey).push(inp);
  }
  for (const [pubKey, inps] of inputsByUserPub.entries()) {
    const u = usersByPub.get(pubKey);
    if (!u) continue;
    const traderIds = new Set(inps.map((i) => i.trader));
    const hasEverlinkWire = inps.some((i) => i._everlinkWire);
    const hasStandardAction = inps.some((i) => !i._everlinkWire);
    const myOutputs = res.outputs.filter((o) => !o.trader || traderIds.has(o.trader));

    if (hasEverlinkWire) {
      const claimInputs = inps.filter((i) => i._everlinkWire && i.action === 'everlink_claim');
      let claimRejIdx = 0;
      for (const o of myOutputs) {
        if (o.everlinkReply) {
          await u.send(Buffer.from(JSON.stringify(o.everlinkReply), 'utf8'));
        } else if (o.type === 'action_rejected' && o.action === 'everlink_claim') {
          const ci = claimInputs[claimRejIdx++] || {};
          await u.send(Buffer.from(JSON.stringify({
            t: 'claim_ack',
            ch: ci._everlinkClaimCh ? String(ci._everlinkClaimCh).toUpperCase() : null,
            amt: ci._everlinkClaimAmt ? String(ci._everlinkClaimAmt) : null,
            ok: false,
            error: o.error,
          }), 'utf8'));
        }
      }
    }

    if (hasStandardAction) {
      await u.send(Buffer.from(JSON.stringify({
        ok: true,
        lclSeqNo: Number(ctx.lclSeqNo),
        outputs: myOutputs,
      }), 'utf8'));
    }
  }

  logger(`round lcl=${ctx.lclSeqNo} outputs=${res.outputs.length} intents=${res.intents.length}`);
  return res;
}

/**
 * Self-healing bootstrapper for the all-in-one Evernode-hosted Web Terminal &
 * Private Operator Dashboard daemon (`deploy/sashimono-web-daemon.js`).
 * Copies `.superdex-web/**` strictly OUTSIDE `contract_fs` (`/contract/web-terminal`)
 * without ever writing inside `stateDir`, keeping `stateHash` 100% deterministic.
 */
function copyDirRecursiveSync(srcDir, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursiveSync(srcPath, dstPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function ensureEmbeddedWebDaemon(stateDir, keyDir = null) {
  const bundleWebDir = path.join(stateDir, '.superdex-web');
  const bundledDaemon = path.join(bundleWebDir, 'sashimono-web-daemon.js');
  if (!fs.existsSync(bundledDaemon)) {
    return { skipped: true, reason: 'no_embedded_web_bundle' };
  }

  const marker = `${path.sep}contract_fs${path.sep}`;
  const contractRoot = stateDir.includes(marker)
    ? stateDir.split(marker)[0]
    : path.resolve(stateDir, '..');
  const targetDir = path.join(contractRoot, 'web-terminal');
  const pidFile = path.join(targetDir, 'web-daemon.pid');

  try {
    if (fs.existsSync(pidFile)) {
      const pid = parseInt(fs.readFileSync(pidFile, 'utf8').trim(), 10);
      if (Number.isInteger(pid) && pid > 1) {
        process.kill(pid, 0);
        const statPath = `/proc/${pid}/stat`;
        const isZombie = fs.existsSync(statPath) && /\)\s+Z\b/.test(fs.readFileSync(statPath, 'utf8'));
        const cmdlinePath = `/proc/${pid}/cmdline`;
        if (!isZombie && (!fs.existsSync(cmdlinePath) || fs.readFileSync(cmdlinePath, 'utf8').includes('sashimono-web-daemon.js'))) {
          return { running: true, pid };
        }
      }
    }
  } catch {
    // stale PID — fall through to relaunch
  }

  copyDirRecursiveSync(bundleWebDir, targetDir);
  const daemonEntry = path.join(targetDir, 'sashimono-web-daemon.js');
  const cacheDir = process.env.SUPERDEX_CACHE_DIR || path.join(contractRoot, 'cache');
  fs.mkdirSync(cacheDir, { recursive: true });
  const logFile = path.join(cacheDir, 'web-daemon.log');
  const inContractFs = stateDir.includes(marker);
  const resolvedStateFile = inContractFs
    ? path.join(contractRoot, 'contract_fs', 'seed', 'state', 'state.json')
    : path.join(stateDir, 'state.json');

  // Scrub every inherited FD >= 3 (especially hpcore control/ro/user/npl pipes) and detach
  // into a new session outside FUSE contract_fs so hpcore readonly/consensus workers never stall.
  // Note: Ubuntu dash only supports single-digit FD redirections (0..9); prefer /bin/bash so
  // multi-digit FDs (>= 10) are cleanly closed instead of triggering dash `exec: 12: not found`.
  const shellBin = fs.existsSync('/bin/bash')
    ? '/bin/bash'
    : fs.existsSync('/usr/bin/bash')
      ? '/usr/bin/bash'
      : '/bin/sh';
  const isBash = shellBin.endsWith('bash');

  const fdScrubLines = isBash
    ? [
        'if [ -d "/proc/$$/fd" ]; then',
        '  for p in /proc/$$/fd/*; do',
        '    fd=${p##*/}',
        '    case "$fd" in ""|*[!0-9]*) continue ;; esac',
        '    [ "$fd" -gt 2 ] && eval "exec ${fd}>&-" 2>/dev/null || true',
        '  done',
        'else',
        '  fd=3',
        '  while [ "$fd" -lt 128 ]; do',
        '    eval "exec ${fd}>&-" 2>/dev/null || true',
        '    fd=$((fd + 1))',
        '  done',
        'fi',
      ]
    : [
        'for fd in 3 4 5 6 7 8 9; do',
        '  eval "exec ${fd}>&-" 2>/dev/null || true',
        'done',
      ];

  const launcherScript = [
    'cd "$SUPERDEX_WEB_TARGET" || exit 1',
    ...fdScrubLines,
    'if [ -x /usr/bin/setsid ]; then',
    '  /usr/bin/setsid "$SUPERDEX_NODE_BIN" "$SUPERDEX_DAEMON_ENTRY" >>"$SUPERDEX_WEB_LOG" 2>&1 </dev/null &',
    'elif command -v setsid >/dev/null 2>&1; then',
    '  setsid "$SUPERDEX_NODE_BIN" "$SUPERDEX_DAEMON_ENTRY" >>"$SUPERDEX_WEB_LOG" 2>&1 </dev/null &',
    'elif [ -x /usr/bin/nohup ]; then',
    '  /usr/bin/nohup "$SUPERDEX_NODE_BIN" "$SUPERDEX_DAEMON_ENTRY" >>"$SUPERDEX_WEB_LOG" 2>&1 </dev/null &',
    'else',
    '  "$SUPERDEX_NODE_BIN" "$SUPERDEX_DAEMON_ENTRY" >>"$SUPERDEX_WEB_LOG" 2>&1 </dev/null &',
    'fi',
    'printf "%s\\n" "$!" > "$SUPERDEX_WEB_PID"',
  ].join('\n');

  const basePath = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
  const cleanEnv = { ...process.env };
  for (const k of Object.keys(cleanEnv)) {
    if (k === 'SUPERDEX_KEY_DIR' || k.startsWith('SUPERDEX_ENCLAVE_')) {
      delete cleanEnv[k];
    }
  }
  const sp = spawnSync(shellBin, ['-c', launcherScript], {
    cwd: targetDir,
    stdio: ['ignore', 'ignore', 'pipe'],
    encoding: 'utf8',
    timeout: 5000,
    env: {
      ...cleanEnv,
      PATH: process.env.PATH ? `${basePath}:${process.env.PATH}` : basePath,
      CONTRACT_DIR: contractRoot,
      SUPERDEX_STATE_FILE: resolvedStateFile,
      SUPERDEX_WEB_TARGET: targetDir,
      SUPERDEX_NODE_BIN: process.execPath,
      SUPERDEX_DAEMON_ENTRY: daemonEntry,
      SUPERDEX_WEB_LOG: logFile,
      SUPERDEX_WEB_PID: pidFile,
    },
  });

  let launchedPid = null;
  try {
    const parsedPid = parseInt(fs.readFileSync(pidFile, 'utf8').trim(), 10);
    if (Number.isInteger(parsedPid) && parsedPid > 1) launchedPid = parsedPid;
  } catch {
    // ignore pid read failure
  }
  const errDetail = sp.error
    ? sp.error.message
    : sp.status !== 0
      ? `exit=${sp.status} stderr=${String(sp.stderr || '').trim()}`
      : null;
  return { launched: Boolean(launchedPid && !errDetail), pid: launchedPid, targetDir, ...(errDetail ? { error: errDetail } : {}) };
}

/**
 * Production HotPocket contract entrypoint (`node index.js` spawned by `hpcore` / Sashimono).
 */
async function startHotPocketContract() {
  const HotPocket = require('hotpocket-nodejs-contract');
  const { config } = loadSuperDexConfig(__dirname);
  const stateDir = process.cwd();
  const { keyDir, cacheDir } = resolveRuntimeDirs(stateDir);

  const rpcSecrets = loadEnclaveRpcSecrets(config.safeEnclave?.rpcSecretsPath || null);
  const mergedRpcConfig = mergeRpcConfigSecrets(config.rpc || {}, rpcSecrets, process.env);

  const bridge = new SuperDexLiveBridge({
    keyDir,
    cacheDir,
    rpcConfig: mergedRpcConfig,
    timeoutMs: Number(config.nplTimeoutMs ?? 4000),
  });

  const handler = async (ctx) => {
    const watchdog = setTimeout(() => {
      console.error('superdex: round watchdog exceeded; terminating');
      process.kill(process.pid, 'SIGKILL');
    }, ROUND_WATCHDOG_MS);
    if (watchdog.unref) watchdog.unref();
    try {
      await runHotPocketRound(ctx, {
        stateDir,
        keyDir,
        srcDir: __dirname,
        bundleFile: __filename,
        config,
        bridge,
        logger: (msg) => console.log(`[superdex] ${msg}`),
      });
    } finally {
      clearTimeout(watchdog);
    }
  };

  const hpc = new HotPocket.Contract();
  // forceTerminate=true sends SIGINT (SIG_DFL) after handler & pendingTasks settle,
  // bypassing libuv's blocking uv_fs_read worker thread on npl_fd in Node 20.
  await hpc.init(handler, HotPocket.clientProtocols.json, true);
}

module.exports = {
  resolveRuntimeDirs,
  ensureEmbeddedWebDaemon,
  loadSuperDexConfig,
  handleReadRequest,
  ensureGenesisMeshPeers,
  writePatchCfgOutsideStateDir,
  verifyHpOwnerSignature,
  runHotPocketRound,
  startHotPocketContract,
  computeSrcCodeHash,
};
