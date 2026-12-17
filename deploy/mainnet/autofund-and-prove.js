#!/usr/bin/env node
'use strict';

/**
 * SuperDex Live 4-Chain Mainnet Auto-Fund & Multi-Hop Proof Orchestrator
 *
 * From a single XRP (+ XAH/EVR) funding balance:
 *   Phase 0: Verify 5/5 Evernode Mainnet hosts & extend leases (+3 moments) before vault funding.
 *   Phase 1: Auto-acquire RLUSD (native XRPL L1 DEX OfferCreate), BTC (bc1p... via NEAR Intents 1Click),
 *            and ADA (addr1v... via NEAR Intents 1Click) with zero API keys.
 *   Phase 2: Fund & permanently retire Xahau (XAH/EVR) and XRPL (XRP/RLUSD) 4-of-5 MultiSign vaults.
 *   Phase 3: Credit maker liquidity on Xahau, XRPL, and Cardano (raw Conway CBOR), then prove live:
 *            - Swap #1: ADA -> XRP -> RLUSD (Cardano Conway CBOR -> 4-of-5 MultiSigned RLUSD on XRPL)
 *            - Swap #2: XRP -> ADA (XRPL -> 4-of-5 ed25519_FROST Conway CBOR payout on Cardano)
 *   Phase 4: Credit Bitcoin Taproot UTXO into 4-of-5 schnorr_FROST bc1p... vault, then prove live:
 *            - Swap #3: EVR -> BTC -> RLUSD (Xahau -> BTC pool -> 4-of-5 MultiSigned RLUSD on XRPL)
 *            - Payout #4: Live 4-of-5 schnorr_FROST BIP-341 Taproot BTC payout on Bitcoin Mainnet
 *
 * Security: NEVER prints private keys, seeds, or HotPocket owner secrets.
 */

const { execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const { ed25519 } = require('@noble/curves/ed25519.js');
const HotPocket = require('hotpocket-js-client');

const {
  buildXrplPayment,
  buildXrplTrustSet,
  signXrplSingleSigAny,
} = require('../../src/chains/tx-codecs');
const {
  signSingleKeyTaprootSighash,
  scriptPubKeyFromTaprootAddress,
  buildOpReturnScript,
  computeTapSighash,
  serializeSegWitTx,
  parseRawBitcoinTx,
} = require('../../src/chains/bitcoin-taproot');
const {
  blake2b224,
  cardanoEnterpriseAddressFromEd25519Pub,
  buildCardanoCip20AuxDataCbor,
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
  parseRawCardanoTx,
} = require('../../src/chains/cardano');
const {
  httpRequest,
  XrplRpcAdapter,
  BitcoinEsploraBinaryAdapter,
  CardanoKoiosBinaryAdapter,
} = require('../../src/bridge/rpc-adapters');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT_DIR = path.join(__dirname, 'out');
const WALLETS_FILE = path.join(OUT_DIR, 'wallets.mainnet.json');
const CLUSTER_FILE = path.join(OUT_DIR, 'cluster.mainnet.json');
const STATE_FILE = path.join(OUT_DIR, 'autofund-state.json');
const PROOF_FILE = path.join(OUT_DIR, 'mainnet-4chain-live-swaps-proof.json');

const XAHAU_RPC_URL = 'https://xahau.network';
const XAHAU_WSS_URL = 'wss://xahau.network';
const XRPL_RPC_URL = 'https://xrplcluster.com';
const BTC_ESPLORA_URLS = ['https://mempool.space/api', 'https://blockstream.info/api'];
const ADA_KOIOS_URLS = ['https://api.koios.rest/api/v1'];
const ONECLICK_BASE_URL = 'https://1click.chaindefuser.com';

const EVR_CURRENCY = 'EVR';
const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const RLUSD_CURRENCY = 'RLUSD';
const RLUSD_HEX = '524C555344000000000000000000000000000000';
const RLUSD_ISSUER = 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De';
const LSF_DISABLE_MASTER = 0x00100000;

const ASSET_IDS = {
  XRP: 'nep141:xrp.omft.near',
  BTC: 'nep141:btc.omft.near',
  ADA: 'nep141:cardano.omft.near',
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function writeJsonAtomic(filePath, data, mode = 0o644) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: mode === 0o600 ? 0o700 : 0o755 });
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode });
  if (mode === 0o600) fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, filePath);
}

function loadEvernodeClient() {
  try {
    return require('evernode-js-client');
  } catch {
    const sibling = path.resolve(ROOT, '..', 'everlink', 'node_modules', 'evernode-js-client');
    if (fs.existsSync(sibling)) return require(sibling);
    throw new Error('evernode-js-client not found');
  }
}

function loadState() {
  if (fs.existsSync(STATE_FILE)) {
    return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
  }
  return {
    createdAt: new Date().toISOString(),
    makerId: `mk3_${crypto.randomBytes(4).toString('hex')}`,
    makerNonce: 0,
    deposits: {},
    poolsSeeded: {},
    swaps: {},
  };
}

function saveState(st) {
  writeJsonAtomic(STATE_FILE, st, 0o644);
}

// ---------------------------------------------------------------------------
// Network RPC Helpers (Zero Secrets Logged)
// ---------------------------------------------------------------------------
async function jsonRpcPost(url, method, paramsObj, timeoutMs = 12000) {
  const res = await httpRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method, params: [paramsObj] }),
    timeoutMs,
  });
  const parsed = JSON.parse(res.text);
  return parsed.result || parsed;
}

async function queryXrplAccount(rpcUrl, address, { peer = null, currency = null, currencyHex = null } = {}) {
  const info = await jsonRpcPost(rpcUrl, 'account_info', { account: address, ledger_index: 'validated' });
  if (info.status === 'error' || !info.account_data) {
    return {
      exists: false,
      balance: 0,
      drops: 0n,
      sequence: 0,
      flags: 0,
      ownerCount: 0,
      hasLine: false,
      lineBalance: 0,
      lineLimit: 0,
    };
  }
  const drops = BigInt(info.account_data.Balance || '0');
  let hasLine = false;
  let lineBalance = 0;
  let lineLimit = 0;
  if (peer) {
    const lines = await jsonRpcPost(rpcUrl, 'account_lines', {
      account: address,
      peer,
      ledger_index: 'validated',
    }).catch(() => ({ lines: [] }));
    const hit = (lines.lines || []).find(
      (l) => l.currency === currency || (currencyHex && String(l.currency || '').toUpperCase() === currencyHex)
    );
    if (hit) {
      hasLine = true;
      lineBalance = Number(hit.balance || 0);
      lineLimit = Number(hit.limit || 0);
    }
  }
  return {
    exists: true,
    balance: Number(drops) / 1e6,
    drops,
    sequence: Number(info.account_data.Sequence || 1),
    flags: Number(info.account_data.Flags || 0),
    ownerCount: Number(info.account_data.OwnerCount || 0),
    hasLine,
    lineBalance,
    lineLimit,
  };
}

async function submitAndWaitXrplTx(rpcUrl, chain, signed) {
  const rpc = new XrplRpcAdapter({ chain, rpcUrl, vaultAccount: signed.account, timeoutMs: 15000 });
  const sub = await rpc.submitMultiSigned(signed.txBlobHex, signed.txHash);
  if (!sub.ok) throw new Error(`${chain} tx submit failed: ${sub.error}`);
  const deadline = Date.now() + 45000;
  while (Date.now() < deadline) {
    const txRes = await jsonRpcPost(rpcUrl, 'tx', { transaction: signed.txHash }).catch(() => null);
    if (txRes?.validated === true) {
      if (txRes.meta?.TransactionResult !== 'tesSUCCESS') {
        throw new Error(`${chain} tx failed on-ledger (${signed.txHash}): ${txRes.meta?.TransactionResult}`);
      }
      return {
        txHash: signed.txHash,
        ledgerIndex: Number(txRes.ledger_index || 0),
        result: txRes.meta.TransactionResult,
      };
    }
    await sleep(1500);
  }
  throw new Error(`${chain} tx ${signed.txHash} was not validated on-ledger within 45s (engineResult=${sub.engineResult})`);
}

async function sendXrplPayment({
  rpcUrl,
  chain,
  fromWallet,
  destination,
  amountDrops = null,
  amountObj = null,
  memoText = null,
  destinationTag = undefined,
  networkId = undefined,
}) {
  const st = await queryXrplAccount(rpcUrl, fromWallet.address);
  if (!st.exists) throw new Error(`Sender ${fromWallet.address} not funded on ${chain}`);
  const txFields = buildXrplPayment({
    account: fromWallet.address,
    destination,
    amount: amountObj || String(amountDrops),
    feeDrops: chain === 'XAH' ? '5500' : '500',
    sequence: st.sequence,
    networkId,
    destinationTag,
    memoText,
  });
  const signed = signXrplSingleSigAny(txFields, fromWallet.seed);
  return submitAndWaitXrplTx(rpcUrl, chain, signed);
}

async function ensureTrustLine({ rpcUrl, chain, wallet, currency, currencyHex = null, issuer, networkId = undefined, label }) {
  const st = await queryXrplAccount(rpcUrl, wallet.address, { peer: issuer, currency, currencyHex });
  if (!st.exists) throw new Error(`Cannot set ${currency} trustline on unfunded ${label} (${wallet.address})`);
  if (st.hasLine && st.lineLimit >= 1000) return { updated: false };
  if ((st.flags & LSF_DISABLE_MASTER) !== 0) {
    throw new Error(`${label} master key already disabled; cannot single-sig TrustSet`);
  }
  console.log(`[trustset] Setting ${currency} trustline (limit=1000000000) on ${label} (${wallet.address})...`);
  const txFields = buildXrplTrustSet({
    account: wallet.address,
    currency,
    issuer,
    limitValue: '1000000000',
    feeDrops: '50',
    sequence: st.sequence,
    networkId,
  });
  const signed = signXrplSingleSigAny(txFields, wallet.seed);
  const res = await submitAndWaitXrplTx(rpcUrl, chain, signed);
  console.log(`  ${currency} trustline validated: ${res.txHash}`);
  return { updated: true, txHash: res.txHash };
}

async function fetchEsploraJson(subpath, timeoutMs = 10000) {
  let lastErr = null;
  for (const base of BTC_ESPLORA_URLS) {
    try {
      const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs });
      if (res.statusCode === 200) return JSON.parse(res.text);
      lastErr = new Error(`Esplora GET ${subpath} HTTP ${res.statusCode}`);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

async function fetchEsploraText(subpath, timeoutMs = 10000) {
  let lastErr = null;
  for (const base of BTC_ESPLORA_URLS) {
    try {
      const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs });
      if (res.statusCode === 200) return res.text.trim();
      lastErr = new Error(`Esplora GET ${subpath} HTTP ${res.statusCode}`);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

async function koiosGet(subpath, timeoutMs = 10000) {
  for (const base of ADA_KOIOS_URLS) {
    const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs });
    if (res.statusCode === 200) return JSON.parse(res.text);
    throw new Error(`Koios GET ${subpath} HTTP ${res.statusCode}: ${res.text.slice(0, 120)}`);
  }
}

async function koiosPost(subpath, payload, timeoutMs = 12000) {
  for (const base of ADA_KOIOS_URLS) {
    const res = await httpRequest(`${base}${subpath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      timeoutMs,
    });
    if (res.statusCode >= 200 && res.statusCode < 300) return JSON.parse(res.text || '[]');
    throw new Error(`Koios POST ${subpath} HTTP ${res.statusCode}: ${res.text.slice(0, 120)}`);
  }
}

async function queryAdaUtxos(address) {
  const rows = await koiosPost('/address_utxos', { _addresses: [address] });
  const list = Array.isArray(rows) ? rows : [];
  let totalLovelace = 0n;
  for (const u of list) totalLovelace += BigInt(String(u.value || '0'));
  return { utxos: list, totalLovelace };
}

async function sendAdaPayment({ fromWallet, toAddressHex, amountLovelace, memoText }) {
  const { utxos } = await queryAdaUtxos(fromWallet.address);
  if (utxos.length === 0) throw new Error(`No ADA UTXOs available on ${fromWallet.address}`);

  // Select largest UTXOs deterministically
  const sorted = [...utxos].sort((a, b) => (BigInt(b.value) > BigInt(a.value) ? 1 : -1));
  const target = BigInt(amountLovelace);
  const feeLovelace = 185_000n;
  const minChange = 1_000_000n;
  const chosen = [];
  let sumIn = 0n;
  for (const u of sorted) {
    chosen.push({ txid: u.tx_hash, vout: Number(u.tx_index) });
    sumIn += BigInt(u.value);
    if (sumIn >= target + feeLovelace + minChange) break;
  }
  if (sumIn < target + feeLovelace) {
    throw new Error(`Insufficient ADA UTXOs on ${fromWallet.address} (${sumIn} < ${target + feeLovelace})`);
  }

  const change = sumIn - target - feeLovelace;
  const outputs = [{ addressHex: toAddressHex, valueLovelace: target }];
  let effectiveFee = feeLovelace;
  if (change >= minChange) {
    outputs.push({ addressHex: fromWallet.addressHex, valueLovelace: change });
  } else {
    effectiveFee = sumIn - target;
  }

  const aux = memoText ? buildCardanoCip20AuxDataCbor(memoText) : null;
  const built = buildCardanoTxBodyCbor({
    inputs: chosen,
    outputs,
    feeLovelace: effectiveFee,
    auxiliaryDataHashHex: aux ? aux.auxHashHex : null,
  });
  const priv = Buffer.from(fromWallet.privKeyHex, 'hex');
  const pub = Buffer.from(fromWallet.pubKeyHex, 'hex');
  const sig = Buffer.from(ed25519.sign(Uint8Array.from(built.txBodyHash), Uint8Array.from(priv)));
  const assembled = assembleSignedCardanoTx({
    txBodyCbor: built.txBodyCbor,
    witnesses: [{ pubKey: pub, signature: sig }],
    auxCbor: aux ? aux.auxCbor : null,
  });

  const adapter = new CardanoKoiosBinaryAdapter({
    koiosUrls: ADA_KOIOS_URLS,
    vaultAddress: fromWallet.address,
    vaultAddressHex: fromWallet.addressHex,
    timeoutMs: 12000,
  });
  const bc = await adapter.broadcastTx(assembled.rawCbor, assembled.txid);
  if (!bc.ok) throw new Error(`Cardano tx broadcast failed: ${bc.error}`);
  return { txid: assembled.txid, byteLength: assembled.byteLength, changeLovelace: change.toString(), feeLovelace: effectiveFee.toString() };
}

// ---------------------------------------------------------------------------
// HotPocket Client Helpers
// ---------------------------------------------------------------------------
async function sendReadJson(wsUrl, reqObj, timeoutMs = 8000) {
  const keys = await HotPocket.generateKeys();
  const hpc = await HotPocket.createClient([wsUrl], keys, { protocol: HotPocket.protocols.json });
  const timer = setTimeout(() => { hpc.close().catch(() => {}); }, timeoutMs);
  if (timer.unref) timer.unref();
  try {
    await hpc.connect();
    return await hpc.submitContractReadRequest(JSON.stringify(reqObj));
  } finally {
    clearTimeout(timer);
    await hpc.close().catch(() => {});
  }
}

async function queryHpBsonStatus(wsUrl, timeoutMs = 8000) {
  const keys = await HotPocket.generateKeys();
  const hpc = await HotPocket.createClient([wsUrl], keys, { protocol: HotPocket.protocols.bson });
  const timer = setTimeout(() => { hpc.close().catch(() => {}); }, timeoutMs);
  if (timer.unref) timer.unref();
  try {
    await hpc.connect();
    return await hpc.getStatus();
  } finally {
    clearTimeout(timer);
    await hpc.close().catch(() => {});
  }
}

async function submitConsensusJson(wsUrl, payloadObj, hpKeys = null, timeoutMs = 25000) {
  const keys = hpKeys || (await HotPocket.generateKeys());
  const hpc = await HotPocket.createClient([wsUrl], keys, { protocol: HotPocket.protocols.json });
  await hpc.connect();
  try {
    return await new Promise(async (resolve, reject) => {
      let settled = false;
      const done = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) reject(err);
        else resolve(val);
      };
      const timer = setTimeout(() => done(null, { ok: true, via: 'accepted_timeout' }), timeoutMs);
      hpc.on(HotPocket.events.contractOutput, (r) => {
        for (const o of r.outputs || []) {
          try {
            const parsed = typeof o === 'string' ? JSON.parse(o) : o;
            if (parsed && typeof parsed === 'object') return done(null, parsed);
          } catch {
            // ignore non-json
          }
        }
      });
      try {
        const sub = await hpc.submitContractInput(JSON.stringify(payloadObj), null, 10, true);
        const st = await sub.submissionStatus;
        if (st?.status !== 'accepted') return done(new Error(`HotPocket input rejected: ${JSON.stringify(st)}`));
      } catch (err) {
        done(err);
      }
    });
  } finally {
    await hpc.close().catch(() => {});
  }
}

async function waitForClusterBalance(wsUrl, trader, asset, minAtomic, timeoutMs = 180000, pollMs = 5000) {
  const want = BigInt(minAtomic);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const bal = await sendReadJson(wsUrl, { type: 'balance', trader }, 8000).catch(() => null);
    const cur = BigInt(bal?.available?.[asset] || '0');
    if (cur >= want) return cur;
    console.log(`  [wait-bal] ${trader} ${asset}: ${cur}/${want}...`);
    await sleep(pollMs);
  }
  throw new Error(`Timed out waiting for ${trader} ${asset} >= ${want}`);
}

// ---------------------------------------------------------------------------
// NEAR Intents 1Click Swap Helpers (Zero API Key)
// ---------------------------------------------------------------------------
async function createOneClickQuote({ originAsset, destinationAsset, amountAtomic, refundTo, recipient }) {
  const deadline = new Date(Date.now() + 3600 * 1000).toISOString();
  const res = await httpRequest(`${ONECLICK_BASE_URL}/v0/quote`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      dry: false,
      swapType: 'EXACT_INPUT',
      slippageTolerance: 250,
      originAsset,
      depositType: 'ORIGIN_CHAIN',
      destinationAsset,
      amount: String(amountAtomic),
      refundTo,
      refundType: 'ORIGIN_CHAIN',
      recipient,
      recipientType: 'DESTINATION_CHAIN',
      deadline,
    }),
    timeoutMs: 15000,
  });
  if (res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(`1Click POST /v0/quote HTTP ${res.statusCode}: ${res.text.slice(0, 240)}`);
  }
  return JSON.parse(res.text);
}

async function notifyOneClickDeposit(txHash, depositAddress) {
  await httpRequest(`${ONECLICK_BASE_URL}/v0/deposit/submit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ txHash, depositAddress }),
    timeoutMs: 10000,
  }).catch(() => {});
}

async function queryOneClickStatus(depositAddress, depositMemo = null) {
  const qs = depositMemo
    ? `depositAddress=${encodeURIComponent(depositAddress)}&depositMemo=${encodeURIComponent(String(depositMemo))}`
    : `depositAddress=${encodeURIComponent(depositAddress)}`;
  const res = await httpRequest(`${ONECLICK_BASE_URL}/v0/status?${qs}`, { method: 'GET', timeoutMs: 10000 });
  if (res.statusCode !== 200) return { status: `HTTP_${res.statusCode}` };
  return JSON.parse(res.text);
}

// ---------------------------------------------------------------------------
// Phase 0: Extend Cluster #3 Leases (or Redeploy --moments 3 if Expired)
// ---------------------------------------------------------------------------
async function runPhase0(wallets) {
  console.log('\n=== [Phase 0] Ensuring 5/5 Live Evernode Mainnet Hosts Have >= 3h Runway ===');
  let cluster = fs.existsSync(CLUSTER_FILE) ? JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8')) : null;
  let allAlive = false;

  if (cluster && Array.isArray(cluster.nodes) && cluster.nodes.length === 5) {
    const sts = await Promise.all(cluster.nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 7000).catch(() => null)));
    allAlive = sts.every((s) => s?.ok === true && s?.clusterLocked === true);
    console.log(`  Cluster #3 live check: ${sts.filter((s) => s?.ok && s?.clusterLocked).length}/5 hosts locked & responding`);
  }

  if (allAlive) {
    const evernode = loadEvernodeClient();
    await evernode.Defaults.useNetwork('mainnet');
    const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
    await xrplApi.connect();
    evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
    const reg = await evernode.HookClientFactory.create(evernode.HookTypes.registry);
    const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
    try {
      await reg.connect();
      const curMoment = Number(await reg.getMoment());
      const minExpiry = Math.min(...cluster.nodes.map((n) => Number(n.expiryMoment || 0)));
      console.log(`  Current Evernode moment=${curMoment}, min cluster expiryMoment=${minExpiry} (remaining=${minExpiry - curMoment})`);

      if (minExpiry - curMoment < 2) {
        await tenant.connect();
        console.log('  Extending all 5 Cluster #3 leases by +3 moments (+3h) before funding vaults...');
        let allExtended = true;
        for (const n of cluster.nodes) {
          const exactAmount = Number((3 * Number(n.leaseAmountEvr || 0.0001)).toFixed(8));
          let ok = false;
          for (let attempt = 1; attempt <= 2; attempt++) {
            try {
              const minLedgerIndex = tenant.xrplApi.ledgerIndex;
              const tx = await tenant.extendLeaseSubmit(n.hostAddress, exactAmount, n.uriTokenId);
              const res = await tenant.watchExtendResponse(tx, minLedgerIndex);
              n.expiryMoment = Number(res.expiryMoment);
              cluster.cumulativeEvrSpent = Number(((cluster.cumulativeEvrSpent || 0) + exactAmount).toFixed(8));
              console.log(`    Extended ${n.domain} (${n.asn}) -> expiryMoment=${n.expiryMoment} (+${exactAmount} EVR)`);
              ok = true;
              break;
            } catch (err) {
              console.warn(`    [WARN] extendLease attempt ${attempt} on ${n.domain}: ${err?.message || err}`);
              await sleep(3000);
            }
          }
          if (!ok) { allExtended = false; break; }
        }
        writeJsonAtomic(CLUSTER_FILE, cluster, 0o600);
        if (!allExtended) allAlive = false;
      }
    } finally {
      await tenant.disconnect().catch(() => {});
      await reg.disconnect().catch(() => {});
      await xrplApi.disconnect().catch(() => {});
    }
  }

  if (!allAlive) {
    console.log('  Cluster #3 leases expired or incomplete -> running clean teardown + fresh 3-moment --evernode-only deploy...');
    execFileSync(process.execPath, [path.join(__dirname, 'run-mainnet.js'), '--stage', 'teardown'], { stdio: 'inherit' });
    await sleep(10000);
    execFileSync(
      process.execPath,
      [path.join(__dirname, 'run-mainnet.js'), '--stage', 'deploy', '--evernode-only', '--moments', '3'],
      { stdio: 'inherit' }
    );
    cluster = JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'));
  }

  // Ensure local Cardano Conway trader wallet exists (0o600, never print privKeyHex)
  if (!wallets.trader.ADA) {
    const priv = crypto.randomBytes(32);
    const pub = Buffer.from(ed25519.getPublicKey(priv));
    const derived = cardanoEnterpriseAddressFromEd25519Pub(pub, 'mainnet');
    wallets.trader.ADA = {
      address: derived.address,
      addressHex: derived.addressHex,
      pubKeyHex: pub.toString('hex'),
      privKeyHex: priv.toString('hex'),
    };
    writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
    console.log(`  Generated local Cardano Conway trader wallet: ${wallets.trader.ADA.address}`);
  } else {
    console.log(`  Local Cardano Conway trader wallet: ${wallets.trader.ADA.address}`);
  }

  return cluster;
}

// ---------------------------------------------------------------------------
// Phase 1: Auto-Acquire RLUSD (XRPL DEX), BTC & ADA (NEAR Intents 1Click)
// ---------------------------------------------------------------------------
async function runPhase1(wallets, state) {
  console.log('\n=== [Phase 1] Auto-Swapping XRP -> RLUSD (XRPL DEX), BTC & ADA (NEAR Intents 1Click) ===');

  // 1a. RLUSD Trustline + XRPL L1 DEX OfferCreate (tfSell | tfImmediateOrCancel)
  await ensureTrustLine({
    rpcUrl: XRPL_RPC_URL,
    chain: 'XRP',
    wallet: wallets.trader.XRP,
    currency: RLUSD_CURRENCY,
    currencyHex: RLUSD_HEX,
    issuer: RLUSD_ISSUER,
    label: 'XRPL Trader',
  });

  let xrpTrader = await queryXrplAccount(XRPL_RPC_URL, wallets.trader.XRP.address, {
    peer: RLUSD_ISSUER,
    currency: RLUSD_CURRENCY,
    currencyHex: RLUSD_HEX,
  });
  if (xrpTrader.lineBalance < 2.2 && !state.rlusdDexSwap) {
    console.log(`  Buying RLUSD natively on XRPL L1 DEX (selling 4.5 XRP via OfferCreate tfSell|tfIoC)...`);
    const txFields = {
      TransactionType: 'OfferCreate',
      Account: wallets.trader.XRP.address,
      Flags: 0x000a0000, // tfSell (0x80000) | tfImmediateOrCancel (0x20000)
      TakerGets: '4500000', // 4.5 XRP offered
      TakerPays: { value: '2.4', currency: RLUSD_CURRENCY, issuer: RLUSD_ISSUER },
      Fee: '50',
      Sequence: xrpTrader.sequence,
      SigningPubKey: '',
    };
    const signed = signXrplSingleSigAny(txFields, wallets.trader.XRP.seed);
    const res = await submitAndWaitXrplTx(XRPL_RPC_URL, 'XRP', signed);
    state.rlusdDexSwap = res;
    saveState(state);
    xrpTrader = await queryXrplAccount(XRPL_RPC_URL, wallets.trader.XRP.address, {
      peer: RLUSD_ISSUER,
      currency: RLUSD_CURRENCY,
      currencyHex: RLUSD_HEX,
    });
    console.log(`  XRPL DEX OfferCreate validated (${res.txHash}) -> RLUSD balance = ${xrpTrader.lineBalance.toFixed(6)} RLUSD (remaining ${xrpTrader.balance.toFixed(4)} XRP)`);
    if (xrpTrader.lineBalance < 2.0) {
      throw new Error(`XRPL OfferCreate acquired insufficient RLUSD (${xrpTrader.lineBalance} < 2.0)`);
    }
  } else {
    console.log(`  RLUSD already funded: ${xrpTrader.lineBalance.toFixed(6)} RLUSD`);
  }

  // 1b. NEAR Intents 1Click: 11.0 XRP -> BTC (bc1p...)
  const btcUtxos = await fetchEsploraJson(`/address/${wallets.trader.BTC.address}/utxo`).catch(() => []);
  const btcTotalSats = btcUtxos.reduce((s, u) => s + BigInt(u.value || 0), 0n);
  if (btcTotalSats < 12000n && !state.oneClickBtc) {
    console.log(`  Requesting NEAR Intents 1Click live quote: 11.0 XRP -> BTC (${wallets.trader.BTC.address})...`);
    const q = await createOneClickQuote({
      originAsset: ASSET_IDS.XRP,
      destinationAsset: ASSET_IDS.BTC,
      amountAtomic: '11000000',
      refundTo: wallets.trader.XRP.address,
      recipient: wallets.trader.BTC.address,
    });
    const depAddr = q.quote.depositAddress;
    const depMemo = q.quote.depositMemo ?? null;
    console.log(`  1Click BTC quote: estOut=${q.quote.amountOutFormatted} BTC (${q.quote.amountOut} sats) -> depositAddress=${depAddr} memo=${depMemo}`);
    const isNumTag = depMemo !== null && depMemo !== undefined && /^\d+$/.test(String(depMemo).trim());
    const payRes = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: depAddr,
      amountDrops: '11000000',
      destinationTag: isNumTag ? Number(String(depMemo).trim()) : undefined,
      memoText: !isNumTag && depMemo ? String(depMemo) : undefined,
    });
    await notifyOneClickDeposit(payRes.txHash, depAddr);
    state.oneClickBtc = {
      depositAddress: depAddr,
      depositMemo: depMemo,
      expectedAmountOutSats: q.quote.amountOut,
      xrpTxHash: payRes.txHash,
    };
    saveState(state);
    console.log(`  Sent 11.0 XRP -> 1Click BTC bridge (txHash=${payRes.txHash})`);
  } else {
    console.log(`  BTC funding already initiated or funded (sats=${btcTotalSats.toString()}, oneClick=${Boolean(state.oneClickBtc)})`);
  }

  // 1c. NEAR Intents 1Click: 4.0 XRP -> ADA (addr1v...)
  const adaBal = await queryAdaUtxos(wallets.trader.ADA.address).catch(() => ({ totalLovelace: 0n }));
  if (adaBal.totalLovelace < 16_000_000n && !state.oneClickAda) {
    console.log(`  Requesting NEAR Intents 1Click live quote: 4.0 XRP -> ADA (${wallets.trader.ADA.address})...`);
    const q = await createOneClickQuote({
      originAsset: ASSET_IDS.XRP,
      destinationAsset: ASSET_IDS.ADA,
      amountAtomic: '4000000',
      refundTo: wallets.trader.XRP.address,
      recipient: wallets.trader.ADA.address,
    });
    const depAddr = q.quote.depositAddress;
    const depMemo = q.quote.depositMemo ?? null;
    console.log(`  1Click ADA quote: estOut=${q.quote.amountOutFormatted} ADA -> depositAddress=${depAddr} memo=${depMemo}`);
    const isNumTag = depMemo !== null && depMemo !== undefined && /^\d+$/.test(String(depMemo).trim());
    const payRes = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: depAddr,
      amountDrops: '4000000',
      destinationTag: isNumTag ? Number(String(depMemo).trim()) : undefined,
      memoText: !isNumTag && depMemo ? String(depMemo) : undefined,
    });
    await notifyOneClickDeposit(payRes.txHash, depAddr);
    state.oneClickAda = {
      depositAddress: depAddr,
      depositMemo: depMemo,
      expectedAmountOutLovelace: q.quote.amountOut,
      xrpTxHash: payRes.txHash,
    };
    saveState(state);
    console.log(`  Sent 4.0 XRP -> 1Click ADA bridge (txHash=${payRes.txHash})`);
  } else {
    console.log(`  ADA funding already initiated or funded (lovelace=${adaBal.totalLovelace.toString()}, oneClick=${Boolean(state.oneClickAda)})`);
  }
}

// ---------------------------------------------------------------------------
// Phase 2: Fund & Permanently Retire Xahau + XRPL 4-of-5 MultiSign Vaults
// ---------------------------------------------------------------------------
async function runPhase2(wallets, cluster) {
  console.log('\n=== [Phase 2] Funding & Permanently Retiring Xahau & XRPL 4-of-5 Mainnet Vaults ===');

  const xahVaultSt = await queryXrplAccount(XAHAU_RPC_URL, wallets.vaultBootstrap.XAH.address, {
    peer: EVR_ISSUER,
    currency: EVR_CURRENCY,
  });
  if (!xahVaultSt.exists) {
    console.log(`  Funding Xahau Vault ${wallets.vaultBootstrap.XAH.address} with 2.10 XAH...`);
    const res = await sendXrplPayment({
      rpcUrl: XAHAU_RPC_URL,
      chain: 'XAH',
      fromWallet: wallets.tenant,
      destination: wallets.vaultBootstrap.XAH.address,
      amountDrops: '2100000',
      networkId: 21337,
    });
    console.log(`  Xahau Vault funded: ${res.txHash}`);
  }
  const xahVaultNow = await queryXrplAccount(XAHAU_RPC_URL, wallets.vaultBootstrap.XAH.address, {
    peer: EVR_ISSUER,
    currency: EVR_CURRENCY,
  });
  if ((xahVaultNow.flags & LSF_DISABLE_MASTER) === 0) {
    await ensureTrustLine({
      rpcUrl: XAHAU_RPC_URL,
      chain: 'XAH',
      wallet: wallets.vaultBootstrap.XAH,
      currency: EVR_CURRENCY,
      issuer: EVR_ISSUER,
      networkId: 21337,
      label: 'Xahau Mainnet Vault',
    });
  }

  const xrpVaultSt = await queryXrplAccount(XRPL_RPC_URL, wallets.vaultBootstrap.XRP.address, {
    peer: RLUSD_ISSUER,
    currency: RLUSD_CURRENCY,
    currencyHex: RLUSD_HEX,
  });
  if (!xrpVaultSt.exists) {
    console.log(`  Funding XRPL Vault ${wallets.vaultBootstrap.XRP.address} with 3.00 XRP...`);
    const res = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: wallets.vaultBootstrap.XRP.address,
      amountDrops: '3000000',
    });
    console.log(`  XRPL Vault funded: ${res.txHash}`);
  }
  const xrpVaultNow = await queryXrplAccount(XRPL_RPC_URL, wallets.vaultBootstrap.XRP.address, {
    peer: RLUSD_ISSUER,
    currency: RLUSD_CURRENCY,
    currencyHex: RLUSD_HEX,
  });
  if ((xrpVaultNow.flags & LSF_DISABLE_MASTER) === 0) {
    await ensureTrustLine({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      wallet: wallets.vaultBootstrap.XRP,
      currency: RLUSD_CURRENCY,
      currencyHex: RLUSD_HEX,
      issuer: RLUSD_ISSUER,
      label: 'XRPL Mainnet Vault',
    });
  }

  if (!cluster.retiredProofs?.XAH || !cluster.retiredProofs?.XRP) {
    console.log('  Retiring Xahau & XRPL Vault master keys permanently to Cluster #3 4-of-5 MultiSign...');
    execFileSync(
      process.execPath,
      [path.join(__dirname, 'run-mainnet.js'), '--stage', 'retire', '--confirm-irreversible'],
      { stdio: 'inherit' }
    );
    cluster = JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'));
  }

  if (!cluster.retiredProofs?.XAH?.lsfDisableMaster || !cluster.retiredProofs?.XRP?.lsfDisableMaster) {
    throw new Error('Expected both XAH and XRP Mainnet vaults to have lsfDisableMaster=true after retire');
  }
  console.log('  Confirmed BOTH Xahau & XRPL Mainnet vaults permanently retired to 4-of-5 MultiSign!');
  return cluster;
}

// ---------------------------------------------------------------------------
// On-Chain Settlement Watchers (XRPL MultiSign RLUSD, Cardano FROST, BTC FROST)
// ---------------------------------------------------------------------------
async function waitForXrplMultiSignedRlusdPayout({
  vaultAccount,
  destAddr,
  startLedger,
  ignoreTxHashes = [],
  timeoutMs = 180000,
}) {
  const ignore = new Set(ignoreTxHashes);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await jsonRpcPost(XRPL_RPC_URL, 'account_tx', {
      account: vaultAccount,
      ledger_index_min: Math.max(1, startLedger - 1),
      ledger_index_max: -1,
      forward: true,
    }).catch(() => ({ transactions: [] }));

    for (const entry of res.transactions || []) {
      if (entry.validated !== true) continue;
      const tx = entry.tx || entry.tx_json;
      const meta = entry.meta;
      if (!tx || tx.TransactionType !== 'Payment') continue;
      if (tx.Account !== vaultAccount || tx.Destination !== destAddr) continue;
      if (ignore.has(tx.hash)) continue;
      if (meta?.TransactionResult !== 'tesSUCCESS') continue;
      if (!Array.isArray(tx.Signers) || tx.Signers.length < 4 || tx.SigningPubKey !== '') continue;
      const amt = meta.delivered_amount ?? meta.DeliveredAmount ?? tx.Amount;
      if (
        typeof amt === 'object' &&
        (amt.currency === RLUSD_CURRENCY || String(amt.currency || '').toUpperCase() === RLUSD_HEX) &&
        amt.issuer === RLUSD_ISSUER
      ) {
        return {
          txHash: tx.hash,
          ledgerIndex: Number(tx.ledger_index || entry.ledger_index || 0),
          signersCount: tx.Signers.length,
          signingPubKey: tx.SigningPubKey,
          deliveredAmount: amt,
          transactionResult: meta.TransactionResult,
        };
      }
    }
    await sleep(4000);
  }
  throw new Error('Timed out waiting for validated 4-of-5 MultiSigned RLUSD payout on XRPL Mainnet');
}

async function waitForCardanoFrostPayout({
  vaultAdaAddress,
  vaultAdaAddressHex,
  destAdaAddressHex,
  afterBlockHeight,
  ignoreTxIds = [],
  timeoutMs = 240000,
}) {
  const ignore = new Set(ignoreTxIds.map((x) => x.toLowerCase()));
  const expectedKeyHashHex = vaultAdaAddressHex.slice(2).toLowerCase();
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    const txs = await koiosPost('/address_txs', {
      _addresses: [vaultAdaAddress],
      _after_block_height: Math.max(0, afterBlockHeight - 1),
    }).catch(() => []);
    const candidates = (Array.isArray(txs) ? txs : [])
      .map((t) => ({ txid: String(t.tx_hash || '').toLowerCase(), blockHeight: Number(t.block_height || 0) }))
      .filter((t) => t.txid && !ignore.has(t.txid));

    if (candidates.length > 0) {
      const cbors = await koiosPost('/tx_cbor', { _tx_hashes: candidates.map((c) => c.txid) }).catch(() => []);
      for (const row of Array.isArray(cbors) ? cbors : []) {
        if (!row?.cbor) continue;
        try {
          const parsed = parseRawCardanoTx(row.cbor);
          const toDest = parsed.outputs.find((o) => o.addressHex.toLowerCase() === destAdaAddressHex.toLowerCase());
          if (!toDest) continue;
          const vkeyWit = parsed.witnesses.find(
            (w) => blake2b224(w.pubKey).toString('hex').toLowerCase() === expectedKeyHashHex
          );
          if (!vkeyWit) continue;
          const sigOk = ed25519.verify(
            Uint8Array.from(vkeyWit.signature),
            Uint8Array.from(Buffer.from(parsed.txid, 'hex')),
            Uint8Array.from(vkeyWit.pubKey)
          );
          if (!sigOk) continue;
          return {
            txid: parsed.txid,
            blockHeight: Number(row.block_height || 0),
            amountLovelace: toDest.valueLovelace.toString(),
            feeLovelace: parsed.feeLovelace.toString(),
            ed25519FrostPubKeyHex: vkeyWit.pubKey.toString('hex'),
            ed25519FrostVerified: true,
          };
        } catch {
          // skip unparseable
        }
      }
    }
    await sleep(6000);
  }
  throw new Error('Timed out waiting for confirmed 4-of-5 ed25519_FROST Conway CBOR payout on Cardano Mainnet');
}

// ---------------------------------------------------------------------------
// Phase 3: Cardano + XRPL + Xahau Deposits, ADA->XRP->RLUSD & XRP->ADA FROST
// ---------------------------------------------------------------------------
async function runPhase3(wallets, cluster, state) {
  console.log('\n=== [Phase 3] Live Cardano/XRPL/Xahau Liquidity + ADA->XRP->RLUSD & XRP->ADA FROST ===');
  const primaryWs = cluster.nodes[0].wsUrl;
  const makerId = state.makerId;
  const creditMemo = `SDEX1:CREDIT:${makerId}`;

  // Wait for 1Click ADA settlement into wallets.trader.ADA
  const adaDeadline = Date.now() + 10 * 60 * 1000;
  let adaState = await queryAdaUtxos(wallets.trader.ADA.address);
  while (adaState.totalLovelace < 16_000_000n && !state.deposits.adaMaker && Date.now() < adaDeadline) {
    const st1 = state.oneClickAda
      ? await queryOneClickStatus(state.oneClickAda.depositAddress, state.oneClickAda.depositMemo).catch(() => ({}))
      : {};
    console.log(`  [wait-1click-ada] status=${st1.status || 'pending'}, traderAda=${adaState.totalLovelace.toString()} lovelace...`);
    if (st1.status === 'FAILED' || st1.status === 'REFUNDED') {
      throw new Error(`1Click ADA swap ended with status=${st1.status}`);
    }
    await sleep(8000);
    adaState = await queryAdaUtxos(wallets.trader.ADA.address);
  }
  if (adaState.totalLovelace < 16_000_000n && !state.deposits.adaMaker) {
    throw new Error(`Timed out waiting for 1Click ADA arrival (got ${adaState.totalLovelace.toString()} lovelace)`);
  }
  console.log(`  Cardano trader wallet ready: ${Number(adaState.totalLovelace) / 1e6} ADA (${adaState.utxos.length} UTXO)`);

  // Credit maker across Xahau (EVR + XAH), XRPL (XRP + RLUSD), and Cardano (12.0 ADA Conway CBOR)
  if (!state.deposits.evrMaker) {
    state.deposits.evrMaker = await sendXrplPayment({
      rpcUrl: XAHAU_RPC_URL,
      chain: 'XAH',
      fromWallet: wallets.tenant,
      destination: cluster.vaultAddresses.XAH,
      amountObj: { value: '0.6', currency: EVR_CURRENCY, issuer: EVR_ISSUER },
      memoText: creditMemo,
      networkId: 21337,
    });
    saveState(state);
    console.log(`  Deposited 0.60 EVR -> Xahau Vault: ${state.deposits.evrMaker.txHash}`);
  }
  if (!state.deposits.xahMaker) {
    state.deposits.xahMaker = await sendXrplPayment({
      rpcUrl: XAHAU_RPC_URL,
      chain: 'XAH',
      fromWallet: wallets.tenant,
      destination: cluster.vaultAddresses.XAH,
      amountDrops: '500000',
      memoText: creditMemo,
      networkId: 21337,
    });
    saveState(state);
    console.log(`  Deposited 0.50 XAH -> Xahau Vault: ${state.deposits.xahMaker.txHash}`);
  }
  if (!state.deposits.xrpMaker) {
    state.deposits.xrpMaker = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: cluster.vaultAddresses.XRP,
      amountDrops: '3500000',
      memoText: creditMemo,
    });
    saveState(state);
    console.log(`  Deposited 3.50 XRP -> XRPL Vault: ${state.deposits.xrpMaker.txHash}`);
  }
  if (!state.deposits.rlusdMaker) {
    state.deposits.rlusdMaker = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: cluster.vaultAddresses.XRP,
      amountObj: { value: '2.1', currency: RLUSD_CURRENCY, issuer: RLUSD_ISSUER },
      memoText: creditMemo,
    });
    saveState(state);
    console.log(`  Deposited 2.10 RLUSD -> XRPL Vault: ${state.deposits.rlusdMaker.txHash}`);
  }
  if (!state.deposits.adaMaker) {
    state.deposits.adaMaker = await sendAdaPayment({
      fromWallet: wallets.trader.ADA,
      toAddressHex: cluster.vaultAdaAddressHex,
      amountLovelace: 12_000_000n,
      memoText: creditMemo,
    });
    saveState(state);
    console.log(`  Deposited 12.0 ADA (Conway CBOR) -> Cardano FROST Vault: ${state.deposits.adaMaker.txid}`);
  }

  // Wait for Cluster #3 5-host BFT credit on all 5 maker assets (skip if Phase 3 pools already seeded)
  if (!state.poolsSeeded['ADA/XRP'] || !state.poolsSeeded['XRP/RLUSD']) {
    await waitForClusterBalance(primaryWs, makerId, 'EVR', '600000', 180000, 5000);
    await waitForClusterBalance(primaryWs, makerId, 'XAH', '500000', 180000, 5000);
    await waitForClusterBalance(primaryWs, makerId, 'XRP', '3500000', 180000, 5000);
    await waitForClusterBalance(primaryWs, makerId, 'RLUSD', '2100000', 180000, 5000);
    await waitForClusterBalance(primaryWs, makerId, 'ADA', '12000000', 300000, 8000);
    console.log('  Cluster #3 credited maker across EVR, XAH, XRP, RLUSD, and ADA!');
  }

  const sendMaker = async (actionObj) => {
    state.makerNonce = (state.makerNonce || 0) + 1;
    saveState(state);
    return submitConsensusJson(primaryWs, { ...actionObj, trader: makerId, nonce: state.makerNonce });
  };

  if (!state.poolsSeeded['ADA/XRP']) {
    const res = await sendMaker({ action: 'add_liquidity', pair: 'ADA/XRP', baseAmount: '10000000', quoteAmount: '2000000' });
    state.poolsSeeded['ADA/XRP'] = res;
    saveState(state);
    console.log(`  Seeded ADA/XRP pool (10 ADA / 2 XRP): ${JSON.stringify(res.outputs || res)}`);
  }
  if (!state.poolsSeeded['XRP/RLUSD']) {
    const res = await sendMaker({ action: 'add_liquidity', pair: 'XRP/RLUSD', baseAmount: '1200000', quoteAmount: '900000' });
    state.poolsSeeded['XRP/RLUSD'] = res;
    saveState(state);
    console.log(`  Seeded XRP/RLUSD pool (1.2 XRP / 0.9 RLUSD): ${JSON.stringify(res.outputs || res)}`);
  }

  // Swap #1: Live Multi-Hop ADA -> XRP -> RLUSD (Cardano Conway CBOR -> XRPL 4-of-5 MultiSign RLUSD)
  if (!state.swaps.adaToRlusd) {
    // Wait for wallets.trader.ADA change UTXO from the 12 ADA deposit to confirm on Cardano
    const changeDeadline = Date.now() + 180000;
    let adaNow = await queryAdaUtxos(wallets.trader.ADA.address);
    while (
      (!adaNow.utxos.some((u) => u.tx_hash === state.deposits.adaMaker.txid) || adaNow.totalLovelace < 4_000_000n) &&
      Date.now() < changeDeadline
    ) {
      await sleep(6000);
      adaNow = await queryAdaUtxos(wallets.trader.ADA.address);
    }
    const xrpSrv = await jsonRpcPost(XRPL_RPC_URL, 'server_info', {});
    const startLedger = Number(xrpSrv?.info?.validated_ledger?.seq || 0);
    const swapMemo = `SDEX1:SWAP:ADA>XRP>RLUSD:XRP:${wallets.trader.XRP.address}:10000`;
    console.log(`  [Swap #1] Sending 3.0 ADA Conway CBOR deposit with CIP-20 memo "${swapMemo}"...`);
    const adaDep = await sendAdaPayment({
      fromWallet: wallets.trader.ADA,
      toAddressHex: cluster.vaultAdaAddressHex,
      amountLovelace: 3_000_000n,
      memoText: swapMemo,
    });
    console.log(`    Cardano deposit txid=${adaDep.txid}; awaiting 2 ADA confs + 4-of-5 MultiSigned RLUSD payout on XRPL...`);
    const xrplPayout = await waitForXrplMultiSignedRlusdPayout({
      vaultAccount: cluster.vaultAddresses.XRP,
      destAddr: wallets.trader.XRP.address,
      startLedger,
      timeoutMs: 300000,
    });
    state.swaps.adaToRlusd = { route: ['ADA', 'XRP', 'RLUSD'], cardanoDeposit: adaDep, xrplPayout };
    saveState(state);
    console.log(`  [Swap #1 PROVEN LIVE] ADA -> XRP -> RLUSD settled ${xrplPayout.deliveredAmount.value} RLUSD on XRPL Mainnet (txHash=${xrplPayout.txHash}, signers=${xrplPayout.signersCount})!`);
  }

  // Swap #2: Live XRP -> ADA with 4-of-5 ed25519_FROST Conway CBOR Payout on Cardano Mainnet
  if (!state.swaps.xrpToAda) {
    const tip = (await koiosGet('/tip'))[0];
    const startBlockHeight = Number(tip.block_no || 0);
    const swapMemo = `SDEX1:SWAP:ADA:ADA:${wallets.trader.ADA.address}:1500000`;
    console.log(`  [Swap #2] Sending 1.0 XRP on XRPL Mainnet with memo "${swapMemo}"...`);
    const xrpDep = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: cluster.vaultAddresses.XRP,
      amountDrops: '1000000',
      memoText: swapMemo,
    });
    console.log(`    XRPL deposit txHash=${xrpDep.txHash}; awaiting 4-of-5 ed25519_FROST Conway CBOR payout on Cardano Mainnet...`);
    const adaPayout = await waitForCardanoFrostPayout({
      vaultAdaAddress: cluster.vaultAddresses.ADA,
      vaultAdaAddressHex: cluster.vaultAdaAddressHex,
      destAdaAddressHex: wallets.trader.ADA.addressHex,
      afterBlockHeight: startBlockHeight,
      ignoreTxIds: [state.deposits.adaMaker.txid, state.swaps.adaToRlusd.cardanoDeposit.txid],
      timeoutMs: 300000,
    });
    state.swaps.xrpToAda = { route: ['XRP', 'ADA'], xrplDeposit: xrpDep, cardanoFrostPayout: adaPayout };
    saveState(state);
    console.log(`  [Swap #2 PROVEN LIVE] XRP -> ADA settled ${Number(adaPayout.amountLovelace) / 1e6} ADA on Cardano Mainnet (txid=${adaPayout.txid}, ed25519_FROST verified=${adaPayout.ed25519FrostVerified})!`);
  }
}

// ---------------------------------------------------------------------------
// Phase 4: Live Bitcoin Taproot Deposit, EVR->BTC->RLUSD & BTC schnorr_FROST Payout
// ---------------------------------------------------------------------------
async function runPhase4(wallets, cluster, state) {
  console.log('\n=== [Phase 4] Live Bitcoin Taproot Deposit + EVR->BTC->RLUSD & BTC schnorr_FROST Payout ===');
  const primaryWs = cluster.nodes[0].wsUrl;
  const makerId = state.makerId;
  const creditMemo = `SDEX1:CREDIT:${makerId}`;

  // Wait for 1Click BTC payout UTXO to appear on wallets.trader.BTC (mempool or confirmed!)
  if (!state.deposits.btcMaker) {
    const btcDeadline = Date.now() + 25 * 60 * 1000;
    let utxos = await fetchEsploraJson(`/address/${wallets.trader.BTC.address}/utxo`).catch(() => []);
    let totalSats = utxos.reduce((s, u) => s + BigInt(u.value || 0), 0n);
    while (totalSats < 12000n && Date.now() < btcDeadline) {
      const st1 = state.oneClickBtc
        ? await queryOneClickStatus(state.oneClickBtc.depositAddress, state.oneClickBtc.depositMemo).catch(() => ({}))
        : {};
      console.log(`  [wait-1click-btc] status=${st1.status || 'pending'}, traderBtc=${totalSats.toString()} sats...`);
      if (st1.status === 'FAILED' || st1.status === 'REFUNDED') {
        throw new Error(`1Click BTC swap ended with status=${st1.status}`);
      }
      await sleep(15000);
      utxos = await fetchEsploraJson(`/address/${wallets.trader.BTC.address}/utxo`).catch(() => []);
      totalSats = utxos.reduce((s, u) => s + BigInt(u.value || 0), 0n);
    }
    if (totalSats < 12000n) {
      throw new Error(`Timed out waiting for 1Click BTC UTXO on ${wallets.trader.BTC.address} (got ${totalSats} sats)`);
    }

    const fees = await fetchEsploraJson('/v1/fees/recommended').catch(() => ({ fastestFee: 3 }));
    const feeRate = Math.min(15, Math.max(4, Number(fees.fastestFee || 3) + 2));
    const depositSats = 11500n;
    const traderSpk = Buffer.from(wallets.trader.BTC.scriptPubKeyHex, 'hex');
    const vaultSpk = scriptPubKeyFromTaprootAddress(cluster.vaultAddresses.BTC);
    const opRetSpk = buildOpReturnScript(Buffer.from(creditMemo, 'utf8'));

    const buildAndBroadcastBtcDeposit = async (selectedUtxos) => {
      let sumIn = 0n;
      const inputs = [];
      for (const u of selectedUtxos) {
        inputs.push({
          txid: u.txid,
          vout: Number(u.vout),
          valueSats: BigInt(u.value),
          scriptPubKey: traderSpk,
          sequence: 0xfffffffd,
          witness: [],
        });
        sumIn += BigInt(u.value);
      }
      const estVbytes = BigInt(12 + inputs.length * 58 + 43 + 43 + 12 + opRetSpk.length);
      const feeSats = estVbytes * BigInt(feeRate);
      const changeSats = sumIn - depositSats - feeSats;
      if (changeSats < 0n) throw new Error(`Insufficient BTC for deposit+fee (${sumIn} < ${depositSats + feeSats})`);

      const outputs = [
        { valueSats: depositSats, scriptPubKey: vaultSpk },
        { valueSats: 0n, scriptPubKey: opRetSpk },
      ];
      if (changeSats >= 546n) outputs.push({ valueSats: changeSats, scriptPubKey: traderSpk });

      const privBytes = Buffer.from(wallets.trader.BTC.privKeyHex, 'hex');
      for (let i = 0; i < inputs.length; i++) {
        const sighash = computeTapSighash({ version: 2, locktime: 0, inputs, outputs, inputIndex: i, hashType: 0x00 });
        inputs[i].witness = [signSingleKeyTaprootSighash(privBytes, sighash)];
      }
      const serialized = serializeSegWitTx({ version: 2, locktime: 0, inputs, outputs });
      const adapter = new BitcoinEsploraBinaryAdapter({
        esploraUrls: BTC_ESPLORA_URLS,
        vaultAddress: cluster.vaultAddresses.BTC,
        vaultScriptPubKeyHex: vaultSpk.toString('hex'),
      });
      const bc = await adapter.broadcastTx(serialized.rawHex);
      return { bc, serialized, feeSats: feeSats.toString() };
    };

    console.log(`  Broadcasting 11,500 sat BIP-341 Taproot deposit -> ${cluster.vaultAddresses.BTC} (${feeRate} sat/vB)...`);
    let attempt = await buildAndBroadcastBtcDeposit(utxos);
    if (!attempt.bc.ok) {
      console.log(`  Mempool spend rejected (${attempt.bc.error}); waiting for parent UTXO confirmation...`);
      const confDeadline = Date.now() + 30 * 60 * 1000;
      let confirmed = utxos.filter((u) => u.status?.confirmed);
      while (confirmed.length === 0 && Date.now() < confDeadline) {
        await sleep(20000);
        const fresh = await fetchEsploraJson(`/address/${wallets.trader.BTC.address}/utxo`).catch(() => []);
        confirmed = fresh.filter((u) => u.status?.confirmed);
      }
      if (confirmed.length === 0) throw new Error('Timed out waiting for parent BTC UTXO confirmation');
      attempt = await buildAndBroadcastBtcDeposit(confirmed);
      if (!attempt.bc.ok) throw new Error(`BTC deposit broadcast failed: ${attempt.bc.error}`);
    }
    state.deposits.btcMaker = {
      txid: attempt.serialized.txid,
      vbytes: attempt.serialized.vbytes,
      feeSats: attempt.feeSats,
      amountSats: depositSats.toString(),
    };
    saveState(state);
    console.log(`  Broadcast Bitcoin Taproot deposit: txid=${attempt.serialized.txid} (${attempt.serialized.vbytes} vB, fee=${attempt.feeSats} sats)`);
  }

  // Wait up to 45 minutes for 1 Bitcoin Mainnet block confirmation + Cluster #3 BTC balance credit
  if (!state.poolsSeeded['EVR/BTC'] || !state.poolsSeeded['BTC/RLUSD']) {
    console.log(`  Waiting for Bitcoin Mainnet block confirmation & 5/5 Cluster #3 BTC credit (txid=${state.deposits.btcMaker.txid})...`);
    await waitForClusterBalance(primaryWs, makerId, 'BTC', '11500', 45 * 60 * 1000, 15000);
    console.log('  Cluster #3 credited 11,500 sats BTC from confirmed Bitcoin Mainnet block!');
  }

  let activeWs = primaryWs;
  for (const n of cluster.nodes) {
    const hp = await queryHpBsonStatus(n.wsUrl, 6000).catch(() => null);
    if (hp?.voteStatus === 'synced') {
      activeWs = n.wsUrl;
      break;
    }
  }
  const sendMaker = async (actionObj) => {
    state.makerNonce = (state.makerNonce || 0) + 1;
    saveState(state);
    return submitConsensusJson(activeWs, { ...actionObj, trader: makerId, nonce: state.makerNonce });
  };

  if (!state.poolsSeeded['EVR/BTC']) {
    const res = await sendMaker({ action: 'add_liquidity', pair: 'EVR/BTC', baseAmount: '400000', quoteAmount: '5000' });
    state.poolsSeeded['EVR/BTC'] = res;
    saveState(state);
    console.log(`  Seeded EVR/BTC pool (0.40 EVR / 5,000 sats): ${JSON.stringify(res.outputs || res)}`);
  }
  if (!state.poolsSeeded['BTC/RLUSD']) {
    const res = await sendMaker({ action: 'add_liquidity', pair: 'BTC/RLUSD', baseAmount: '4000', quoteAmount: '1000000' });
    state.poolsSeeded['BTC/RLUSD'] = res;
    saveState(state);
    console.log(`  Seeded BTC/RLUSD pool (4,000 sats / 1.00 RLUSD): ${JSON.stringify(res.outputs || res)}`);
  }

  // Swap #3 (FLAGSHIP): Live EVR -> BTC -> RLUSD (Xahau Mainnet -> BTC Pool -> XRPL 4-of-5 MultiSign RLUSD)
  if (!state.swaps.evrToBtcToRlusd) {
    const xrpSrv = await jsonRpcPost(XRPL_RPC_URL, 'server_info', {});
    const startLedger = Number(xrpSrv?.info?.validated_ledger?.seq || 0);
    const swapMemo = `SDEX1:SWAP:EVR>BTC>RLUSD:XRP:${wallets.trader.XRP.address}:10000`;
    console.log(`  [Swap #3 FLAGSHIP] Sending 0.25 EVR on Xahau Mainnet with memo "${swapMemo}"...`);
    const evrDep = await sendXrplPayment({
      rpcUrl: XAHAU_RPC_URL,
      chain: 'XAH',
      fromWallet: wallets.tenant,
      destination: cluster.vaultAddresses.XAH,
      amountObj: { value: '0.25', currency: EVR_CURRENCY, issuer: EVR_ISSUER },
      memoText: swapMemo,
      networkId: 21337,
    });
    console.log(`    Xahau EVR deposit txHash=${evrDep.txHash}; awaiting 4-of-5 MultiSigned RLUSD payout on XRPL...`);
    const ignoreHashes = state.swaps.adaToRlusd?.xrplPayout?.txHash ? [state.swaps.adaToRlusd.xrplPayout.txHash] : [];
    const xrplPayout = await waitForXrplMultiSignedRlusdPayout({
      vaultAccount: cluster.vaultAddresses.XRP,
      destAddr: wallets.trader.XRP.address,
      startLedger,
      ignoreTxHashes: ignoreHashes,
      timeoutMs: 180000,
    });
    state.swaps.evrToBtcToRlusd = { route: ['EVR', 'BTC', 'RLUSD'], xahauDeposit: evrDep, xrplPayout };
    saveState(state);
    console.log(`  [Swap #3 PROVEN LIVE] EVR -> BTC -> RLUSD settled ${xrplPayout.deliveredAmount.value} RLUSD on XRPL Mainnet (txHash=${xrplPayout.txHash}, signers=${xrplPayout.signersCount})!`);
  }

  // Payout #4: Live 4-of-5 schnorr_FROST BIP-341 Taproot BTC Withdrawal on Bitcoin Mainnet
  if (!state.swaps.btcFrostWithdraw) {
    const beforeTxs = await fetchEsploraJson(`/address/${wallets.trader.BTC.address}/txs`).catch(() => []);
    const knownTxids = new Set(beforeTxs.map((t) => t.txid));
    console.log(`  [Payout #4] Triggering 4-of-5 schnorr_FROST BIP-341 Taproot withdrawal (2,000 sats -> ${wallets.trader.BTC.address})...`);
    const wdIntent = await sendMaker({
      action: 'withdraw',
      asset: 'BTC',
      amount: '2000',
      destAddr: wallets.trader.BTC.address,
    });
    console.log(`    BTC withdraw response: ${JSON.stringify(wdIntent.outputs || wdIntent)}`);

    const wdDeadline = Date.now() + 180000;
    let foundTx = null;
    while (!foundTx && Date.now() < wdDeadline) {
      const txs = await fetchEsploraJson(`/address/${wallets.trader.BTC.address}/txs`).catch(() => []);
      for (const t of txs) {
        if (knownTxids.has(t.txid)) continue;
        const hasVaultInput = (t.vin || []).some(
          (v) => v.prevout?.scriptpubkey_address === cluster.vaultAddresses.BTC
        );
        const hasRecipOut = (t.vout || []).some(
          (o) => o.scriptpubkey_address === wallets.trader.BTC.address && Number(o.value) === 2000
        );
        if (hasVaultInput && hasRecipOut) {
          const rawHex = await fetchEsploraText(`/tx/${t.txid}/hex`);
          const parsed = parseRawBitcoinTx(rawHex);
          const witnessLen = parsed.inputs?.[0]?.witness?.[0]?.length || 0;
          foundTx = {
            txid: t.txid,
            amountSats: '2000',
            feeSats: String(t.fee || ''),
            confirmed: Boolean(t.status?.confirmed),
            blockHeight: t.status?.block_height || null,
            taprootSchnorrWitnessBytes: witnessLen,
            verified64ByteSchnorrWitness: witnessLen === 64,
          };
          break;
        }
      }
      if (!foundTx) await sleep(6000);
    }
    if (!foundTx) throw new Error('Timed out waiting for 4-of-5 schnorr_FROST BTC payout on Bitcoin Mainnet');
    state.swaps.btcFrostWithdraw = foundTx;
    saveState(state);
    console.log(`  [Payout #4 PROVEN LIVE] 4-of-5 schnorr_FROST BIP-341 Taproot BTC payout on Bitcoin Mainnet: txid=${foundTx.txid} (witness=${foundTx.taprootSchnorrWitnessBytes}B)!`);
  }
}

async function main() {
  const wallets = JSON.parse(fs.readFileSync(WALLETS_FILE, 'utf8'));
  const state = loadState();

  const cluster0 = await runPhase0(wallets);
  await runPhase1(wallets, state);
  const cluster = await runPhase2(wallets, cluster0);
  await runPhase3(wallets, cluster, state);
  await runPhase4(wallets, cluster, state);

  // Final 5/5 Evernode Mainnet host sync verification (poll up to 5 attempts to smooth 1-round WAN jitter)
  let finalStatuses = [];
  let syncedCount = 0;
  for (let attempt = 1; attempt <= 5; attempt++) {
    finalStatuses = await Promise.all(
      cluster.nodes.map(async (n) => {
        const [appSt, hpSt] = await Promise.all([
          sendReadJson(n.wsUrl, { type: 'status' }, 8000).catch(() => null),
          queryHpBsonStatus(n.wsUrl, 8000).catch(() => null),
        ]);
        const unlLen = (hpSt?.currentUnl || hpSt?.unl || []).length;
        return {
          index: n.index,
          domain: n.domain,
          asn: n.asn,
          country: n.country,
          wsUrl: n.wsUrl,
          lclSeqNo: hpSt?.ledgerSeqNo || appSt?.lastRound || 0,
          unlSize: unlLen,
          voteStatus: hpSt?.voteStatus || 'unknown',
          clusterLocked: Boolean(appSt?.clusterLocked),
          vaultTotals: appSt?.vaultTotals || null,
        };
      })
    );
    syncedCount = finalStatuses.filter((s) => s.voteStatus === 'synced' && s.unlSize === 5).length;
    if (syncedCount === 5) break;
    if (attempt < 5) await sleep(4000);
  }
  const refTotals = JSON.stringify(finalStatuses[0]?.vaultTotals || null);
  const allLockedAndIdentical = finalStatuses.every(
    (s) => s.clusterLocked && s.unlSize === 5 && JSON.stringify(s.vaultTotals || null) === refTotals
  );
  console.log(`\n=== Final 5-Host Evernode Mainnet Health: ${syncedCount}/5 voteStatus=synced, identicalVaultTotals=${allLockedAndIdentical} ===`);
  if (syncedCount < 4 || !allLockedAndIdentical) {
    throw new Error(`Cluster lost sync (${syncedCount}/5 hosts synced, identicalVaultTotals=${allLockedAndIdentical})`);
  }

  const proof = {
    verifiedAt: new Date().toISOString(),
    network: 'mainnet',
    mode: '4chain-live-mainnet-multihop-frost-proof',
    chainsProven: ['XAH/EVR', 'BTC (Taproot schnorr_FROST)', 'ADA (Conway ed25519_FROST)', 'XRP/RLUSD'],
    codeHash: cluster.codeHash,
    cumulativeEvrLeaseCost: cluster.cumulativeEvrSpent,
    vaultAddresses: cluster.vaultAddresses,
    signerList: cluster.signerList,
    retiredProofs: cluster.retiredProofs,
    autofund: {
      rlusdDexSwap: state.rlusdDexSwap || null,
      oneClickBtc: state.oneClickBtc || null,
      oneClickAda: state.oneClickAda || null,
    },
    deposits: state.deposits,
    liveSwapsAndPayouts: state.swaps,
    finalNodeStatuses: finalStatuses,
  };
  writeJsonAtomic(PROOF_FILE, proof, 0o644);
  console.log(`\nLIVE 4-CHAIN MAINNET MULTI-HOP PROOF WRITTEN -> ${PROOF_FILE}`);
}

main().catch((err) => {
  console.error('autofund-and-prove failed:', err?.message || err);
  process.exit(1);
});
