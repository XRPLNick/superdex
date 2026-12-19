#!/usr/bin/env node
'use strict';

/**
 * SuperDex Master-Key Retirement & MultiSign Lockdown (`retire-master.js`)
 *
 * Zero-bloat zero-xrpl.js tool that permanently transitions Xahau, XRPL, and Stellar
 * vault accounts from single-key bootstrap control to pure M-of-N HotPocket cluster MultiSign:
 *   - XRP / XAH:
 *       1. Probes live `hpcore` nodes over TLS `wss://` (`hotpocket-js-client`) and refuses to
 *          proceed unless >= quorum nodes answer with identical `vaultAddresses[chain]` & `signerList`.
 *       2. Submits `SignerListSet` (`SignerQuorum`, `N` cluster signers) & waits for validated ledger.
 *       3. Submits irreversible `AccountSet` (`SetFlag: 4` = `asfDisableMaster`) signed by the master key.
 *       4. Polls `account_info` (`validated`) until `(Flags & 0x00100000) !== 0` (`lsfDisableMaster`)
 *          and writes proof JSON.
 *   - XLM (Stellar):
 *       1. Probes live `hpcore` nodes over TLS `wss://` for identical `vaultAddresses.XLM` & `stellarSigners`.
 *       2. Submits one atomic multi-op `SetOptions` XDR tx adding all `N` cluster Ed25519 signers
 *          (weight 1) and locking `masterWeight = 0` with `low/med/highThreshold = quorum`.
 *       3. Verifies on Horizon `GET /accounts/{vault}` that `master_key` weight === 0 and writes proof JSON.
 */

const fs = require('fs');
const path = require('path');
const HotPocket = require('hotpocket-js-client');
const {
  buildXrplSignerListSet,
  buildXrplDisableMasterAccountSet,
  signXrplSingleSigAny,
  buildStellarLockVaultTx,
  signStellarTx,
  attachStellarSignatures,
  computeStellarTxHash,
} = require('../../src/chains/tx-codecs');
const { httpRequest, XrplRpcAdapter, StellarHorizonAdapter } = require('../../src/bridge/rpc-adapters');

const LSF_DISABLE_MASTER = 0x00100000;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function withTimeout(promise, ms, label) {
  let t;
  const gate = new Promise((_, rej) => {
    t = setTimeout(() => rej(new Error(`${label} timed out after ${ms}ms`)), ms);
  });
  return Promise.race([promise, gate]).finally(() => clearTimeout(t));
}

async function waitForValidatedCondition(fn, { timeoutMs = 30000, intervalMs = 1200, label = 'ledger condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastVal = null;
  while (Date.now() < deadline) {
    lastVal = await fn();
    if (lastVal) return lastVal;
    await sleep(intervalMs);
  }
  throw new Error(`Timed out waiting for validated ${label}`);
}

async function queryHpNodeStatus(wsUrl, timeoutMs = 8000) {
  const keys = await HotPocket.generateKeys();
  const client = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: timeoutMs,
  });
  const ok = await withTimeout(client.connect(), timeoutMs, `connect ${wsUrl}`);
  if (!ok) return null;
  try {
    const raw = await withTimeout(
      client.submitContractReadRequest(JSON.stringify({ type: 'status' })),
      timeoutMs,
      `read status ${wsUrl}`
    );
    let val = raw;
    while (typeof val === 'string') val = JSON.parse(val);
    return val;
  } finally {
    await client.close().catch(() => {});
  }
}

async function probeQuorumStatuses(clusterNodes, chain, signerField, { queryNodeStatusFn = queryHpNodeStatus } = {}) {
  if (!Array.isArray(clusterNodes) || clusterNodes.length < 2) {
    throw new Error('retire-master requires clusterNodes array (length >= 2)');
  }

  const statuses = [];
  for (const node of clusterNodes) {
    const st = await queryNodeStatusFn(node.wsUrl).catch(() => null);
    if (st && st.ok && st.vaultAddresses?.[chain] && st.signerList?.[signerField]?.length >= 2) {
      statuses.push({ node, st });
    }
  }
  if (statuses.length === 0) {
    throw new Error(`No live hpcore nodes answered with initialized ${chain} vault & signerList`);
  }
  return statuses;
}

async function retireMasterKey({
  clusterNodes,
  chain = 'XRP',
  rpcUrl,
  masterPrivKeyHex,
  masterSecret = null,
  expectedVaultAccount = null,
  networkId = undefined,
  feeDrops = null,
  outFile = null,
  pollIntervalMs = 1200,
  queryNodeStatusFn = queryHpNodeStatus,
  logger = console.log,
} = {}) {
  if (!Array.isArray(clusterNodes) || clusterNodes.length < 2) {
    throw new Error('retireMasterKey requires clusterNodes array (length >= 2)');
  }
  const secret = masterSecret || masterPrivKeyHex;
  if (!secret) throw new Error('masterPrivKeyHex or masterSecret is required');
  if (!rpcUrl) throw new Error('rpcUrl is required');
  const resolvedFeeDrops = feeDrops || (String(chain).toUpperCase() === 'XAH' ? '2000' : '200');

  // 1. Live cluster quorum probe over wss://
  const statuses = await probeQuorumStatuses(clusterNodes, chain, 'xrplSigners', { queryNodeStatusFn });

  const ref = statuses[0].st;
  const vaultAccount = expectedVaultAccount || ref.vaultAddresses[chain];
  const quorum = Number(ref.signerList.quorum);
  const signers = [...ref.signerList.xrplSigners].sort();

  if (quorum < 2 || signers.length < 2 || quorum > signers.length) {
    throw new Error(`Refusing to retire master key: unsafe signerList (quorum=${quorum}, signers=${signers.length})`);
  }

  const matching = statuses.filter(
    ({ st }) =>
      st.vaultAddresses[chain] === vaultAccount &&
      Number(st.signerList.quorum) === quorum &&
      JSON.stringify([...st.signerList.xrplSigners].sort()) === JSON.stringify(signers)
  );
  if (matching.length < quorum) {
    throw new Error(`Only ${matching.length} live nodes agree on ${chain} vault/signerList; need >= ${quorum}`);
  }

  logger(`[retire-master:${chain}] ${matching.length}/${clusterNodes.length} live hpcore nodes verified (${vaultAccount}, quorum ${quorum}-of-${signers.length})`);

  const matchesDesiredSignerList = (lists) => {
    if (!Array.isArray(lists) || lists.length === 0) return false;
    const sl = lists[0];
    if (Number(sl?.SignerQuorum) !== quorum) return false;
    const entries = (sl?.SignerEntries || [])
      .map((e) => e?.SignerEntry?.Account || e?.Account || '')
      .filter(Boolean)
      .sort();
    return entries.length === signers.length && JSON.stringify(entries) === JSON.stringify(signers);
  };

  const rpc = new XrplRpcAdapter({ chain, rpcUrl, vaultAccount, timeoutMs: 12000 });
  const infoBefore = await rpc.rpc('account_info', {
    account: vaultAccount,
    signer_lists: true,
    ledger_index: 'validated',
  });
  let seq = Number(infoBefore.account_data.Sequence);
  const flagsBefore = Number(infoBefore.account_data.Flags || 0);
  const existingLists = infoBefore.signer_lists || infoBefore.account_data.signer_lists || [];

  if ((flagsBefore & LSF_DISABLE_MASTER) !== 0) {
    if (!matchesDesiredSignerList(existingLists)) {
      throw new Error(
        `${chain} vault ${vaultAccount} already has lsfDisableMaster=true under a stale SignerList that does not match live cluster quorum`
      );
    }
    return { chain, vaultAccount, alreadyDisabled: true, lsfDisableMaster: true, quorum, signers };
  }

  // 2. Install or update SignerListSet on ledger if not matching current cluster quorum & signers
  let signerListTxHash = null;
  if (!matchesDesiredSignerList(existingLists)) {
    const slTx = buildXrplSignerListSet({
      account: vaultAccount,
      signerQuorum: quorum,
      signers: signers.map((account) => ({ account, weight: 1 })),
      feeDrops: resolvedFeeDrops,
      sequence: seq,
      networkId,
    });
    const signedSl = signXrplSingleSigAny(slTx, secret);
    const subSl = await rpc.submitMultiSigned(signedSl.txBlobHex);
    if (!subSl.ok) throw new Error(`SignerListSet failed on ${chain}: ${subSl.error}`);
    signerListTxHash = signedSl.txHash;
    logger(`[retire-master:${chain}] SignerListSet submitted (${quorum}-of-${signers.length}): ${signerListTxHash.slice(0, 16)}...`);
  }

  // Verify exact SignerList is visible on a VALIDATED ledger BEFORE disabling master key!
  const checkSl = await waitForValidatedCondition(
    async () => {
      const info = await rpc.rpc('account_info', {
        account: vaultAccount,
        signer_lists: true,
        ledger_index: 'validated',
      });
      const slList = info.signer_lists || info.account_data.signer_lists || [];
      if (matchesDesiredSignerList(slList)) return info;
      return null;
    },
    { timeoutMs: 35000, intervalMs: pollIntervalMs, label: `${chain} SignerListSet` }
  );

  // 3. Final master-key transaction: irreversible AccountSet asfDisableMaster (SetFlag: 4)
  const disableTx = buildXrplDisableMasterAccountSet({
    account: vaultAccount,
    feeDrops: resolvedFeeDrops,
    sequence: Number(checkSl.account_data.Sequence),
    networkId,
  });
  const signedDisable = signXrplSingleSigAny(disableTx, secret);
  const subDisable = await rpc.submitMultiSigned(signedDisable.txBlobHex);
  if (!subDisable.ok) throw new Error(`asfDisableMaster failed on ${chain}: ${subDisable.error}`);

  // 4. Confirm lsfDisableMaster (0x00100000) is set on a VALIDATED ledger
  const infoAfter = await waitForValidatedCondition(
    async () => {
      const info = await rpc.rpc('account_info', {
        account: vaultAccount,
        signer_lists: true,
        ledger_index: 'validated',
      });
      const flags = Number(info.account_data.Flags || 0);
      if ((flags & LSF_DISABLE_MASTER) !== 0) return info;
      return null;
    },
    { timeoutMs: 35000, intervalMs: pollIntervalMs, label: `${chain} lsfDisableMaster` }
  );
  const flagsAfter = Number(infoAfter.account_data.Flags || 0);

  const proof = {
    chain,
    vaultAccount,
    quorum,
    signers,
    liveNodesVerified: matching.length,
    signerListTxHash,
    disableMasterTxHash: signedDisable.txHash,
    flagsAfter,
    lsfDisableMaster: true,
    retiredAt: new Date().toISOString(),
  };

  if (outFile) {
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    fs.writeFileSync(outFile, JSON.stringify(proof, null, 2) + '\n');
  }
  logger(`[retire-master:${chain}] lsfDisableMaster=TRUE verified! Master key permanently retired (${signedDisable.txHash.slice(0, 16)}...)`);
  return proof;
}

async function retireStellarMasterKey({
  clusterNodes,
  horizonUrl,
  masterPrivKeyHex,
  expectedVaultAccount = null,
  networkPassphrase = 'Test SDF Network ; September 2015',
  outFile = null,
  pollIntervalMs = 1500,
  queryNodeStatusFn = queryHpNodeStatus,
  logger = console.log,
} = {}) {
  if (!Array.isArray(clusterNodes) || clusterNodes.length < 2) {
    throw new Error('retireStellarMasterKey requires clusterNodes array (length >= 2)');
  }
  if (!masterPrivKeyHex) throw new Error('masterPrivKeyHex is required for Stellar vault lockdown');
  if (!horizonUrl) throw new Error('horizonUrl is required for Stellar vault lockdown');

  // 1. Live cluster quorum probe over wss://
  const statuses = await probeQuorumStatuses(clusterNodes, 'XLM', 'stellarSigners', { queryNodeStatusFn });
  const ref = statuses[0].st;
  const vaultAccount = expectedVaultAccount || ref.vaultAddresses.XLM;
  const quorum = Number(ref.signerList.quorum);
  const signers = [...ref.signerList.stellarSigners].sort();

  if (quorum < 2 || signers.length < 2 || quorum > signers.length) {
    throw new Error(`Refusing to lock Stellar vault: unsafe signerList (quorum=${quorum}, signers=${signers.length})`);
  }

  const matching = statuses.filter(
    ({ st }) =>
      st.vaultAddresses.XLM === vaultAccount &&
      Number(st.signerList.quorum) === quorum &&
      JSON.stringify([...st.signerList.stellarSigners].sort()) === JSON.stringify(signers)
  );
  if (matching.length < quorum) {
    throw new Error(`Only ${matching.length} live nodes agree on XLM vault/signerList; need >= ${quorum}`);
  }

  logger(`[retire-master:XLM] ${matching.length}/${clusterNodes.length} live hpcore nodes verified (${vaultAccount}, quorum ${quorum}-of-${signers.length})`);

  const cleanUrl = horizonUrl.replace(/\/+$/, '');
  const fetchAcct = async () => {
    const r = await httpRequest(`${cleanUrl}/accounts/${vaultAccount}`, { method: 'GET', timeoutMs: 12000 });
    if (r.statusCode !== 200) throw new Error(`Horizon GET account failed (${r.statusCode}): ${r.text.slice(0, 120)}`);
    return JSON.parse(r.text);
  };

  const matchesDesiredStellarSigners = (acct) => {
    const th = acct?.thresholds || {};
    if (
      Number(th.low_threshold) !== quorum ||
      Number(th.med_threshold) !== quorum ||
      Number(th.high_threshold) !== quorum
    ) {
      return false;
    }
    const acctSigners = Array.isArray(acct?.signers) ? acct.signers : [];
    const master = acctSigners.find((s) => s.key === vaultAccount);
    if (!master || Number(master.weight) !== 0) return false;
    const activeSigners = acctSigners.filter((s) => Number(s.weight) > 0);
    if (activeSigners.length !== signers.length) return false;
    if (activeSigners.some((s) => Number(s.weight) !== 1)) return false;
    const activeKeys = activeSigners.map((s) => s.key).sort();
    return JSON.stringify(activeKeys) === JSON.stringify(signers);
  };

  const before = await fetchAcct();
  const masterBefore = (before.signers || []).find((s) => s.key === vaultAccount);
  if (masterBefore && Number(masterBefore.weight) === 0) {
    if (!matchesDesiredStellarSigners(before)) {
      throw new Error(
        `Stellar vault ${vaultAccount} already has master_weight=0 under a stale signer set that does not match live cluster quorum`
      );
    }
    return { chain: 'XLM', vaultAccount, alreadyDisabled: true, masterWeightAfter: 0, quorum, signers };
  }

  // 2. Submit single atomic multi-op SetOptions transaction adding all N signers + masterWeight=0
  const seq = BigInt(before.sequence) + 1n;
  const txXdr = buildStellarLockVaultTx({
    source: vaultAccount,
    sequence: seq,
    signers,
    quorum,
  });
  const privBuf = Buffer.isBuffer(masterPrivKeyHex) ? masterPrivKeyHex : Buffer.from(masterPrivKeyHex, 'hex');
  const sig = signStellarTx(txXdr, privBuf, networkPassphrase);
  const envelope = attachStellarSignatures(txXdr, [sig]);
  const expectedHash = computeStellarTxHash(txXdr, networkPassphrase).toString('hex');

  const adapter = new StellarHorizonAdapter({
    horizonUrl: cleanUrl,
    vaultAccount,
    networkPassphrase,
    timeoutMs: 20000,
  });
  const sub = await adapter.submitEnvelope(envelope, expectedHash);
  if (!sub.ok) throw new Error(`Stellar lock vault failed: ${sub.error}`);

  // 3. Verify on Horizon that master_key weight === 0, thresholds === quorum, and exact cluster signers installed
  const after = await waitForValidatedCondition(
    async () => {
      const acct = await fetchAcct();
      if (matchesDesiredStellarSigners(acct)) {
        return acct;
      }
      return null;
    },
    { timeoutMs: 30000, intervalMs: pollIntervalMs, label: 'Stellar masterWeight=0 lockdown' }
  );

  const proof = {
    chain: 'XLM',
    vaultAccount,
    quorum,
    signers,
    liveNodesVerified: matching.length,
    lockTxHash: sub.txHash || expectedHash,
    thresholdsAfter: after.thresholds,
    masterWeightAfter: 0,
    retiredAt: new Date().toISOString(),
  };

  if (outFile) {
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    fs.writeFileSync(outFile, JSON.stringify(proof, null, 2) + '\n');
  }
  logger(`[retire-master:XLM] master_weight=0 & thresholds=${quorum} verified! Stellar master key permanently retired (${proof.lockTxHash.slice(0, 16)}...)`);
  return proof;
}

if (require.main === module) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const clusterPath = process.argv[2] || path.join(__dirname, '..', '..', '.local-cluster', 'cluster.json');
  const chain = (process.argv[3] || 'XRP').toUpperCase();
  const masterSecret = process.env.SUPERDEX_MASTER_SECRET || process.env.SUPERDEX_MASTER_PRIV_HEX;
  if (!masterSecret) {
    console.error('Usage: SUPERDEX_MASTER_SECRET=<64-hex|sSeed> node deploy/local/retire-master.js [cluster.json] [XRP|XAH|XLM]');
    process.exit(2);
  }
  const cluster = JSON.parse(fs.readFileSync(clusterPath, 'utf8'));
  const outFile = path.join(path.dirname(clusterPath), `retire-master.${chain.toLowerCase()}.proof.json`);

  const run = chain === 'XLM'
    ? retireStellarMasterKey({
        clusterNodes: cluster.nodes,
        horizonUrl: cluster.rpc?.xlm?.horizonUrl,
        masterPrivKeyHex: masterSecret,
        networkPassphrase: cluster.rpc?.xlm?.networkPassphrase || 'Test SDF Network ; September 2015',
        outFile,
      })
    : retireMasterKey({
        clusterNodes: cluster.nodes,
        chain,
        rpcUrl: cluster.rpc?.[chain.toLowerCase()]?.rpcUrl,
        masterSecret,
        networkId: chain === 'XAH' ? (cluster.rpc?.xah?.networkId ?? 21337) : undefined,
        outFile,
      });

  run.catch((err) => {
    console.error('retire-master failed:', err.message);
    process.exit(1);
  });
}

module.exports = {
  queryHpNodeStatus,
  retireMasterKey,
  retireStellarMasterKey,
};
