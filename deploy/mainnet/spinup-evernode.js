#!/usr/bin/env node
'use strict';

/**
 * SuperDex All-in-One Evernode Mainnet Spin-Up & Autonomous Zero-Prefund JIT Aggregator
 *
 * The exact, universal 1-command launcher invoked by `npm run up -- --mode evernode`:
 *   1. Generates 0o600 non-custodial wallets if missing (only a single Xahau address needs funding;
 *      zero pre-funded vaults on BTC/XMR/SOL/ADA/etc. required!).
 *   2. Auto-sets EVR trustline, auto-buys required EVR on Xahau Mainnet Native DEX while preserving
 *      Xahau ledger reserves, and ensures the Xahau entry vault is active.
 *   3. Leases N BGP-ASN-diverse PKI-verified `evrPanel` Safe Enclave hosts with CA-trusted
 *      Let's Encrypt TLS and public `gp_tcp_port`.
 *   4. Uploads the sealed all-in-one 12-chain / 18-asset SuperDex bundle (HotPocket BFT contract +
 *      Website Trading Terminal `/` + SHA-256 token-gated Private Operator Dashboard `/operator`).
 *   5. Verifies pre-KEK fail-closed boot, provisions distinct per-validator 32-byte KEKs via
 *      owner-signed `crypto_box_seal` directly into kernel `tmpfs` (`/dev/shm`), locks private BFT
 *      quorum, verifies 5/5 AES-256-GCM sealed key files per node, and verifies CA-trusted HTTPS
 *      on every validator's `https://<evernode-domain>:<gp_tcp_port>/`.
 *   6. Starts the built-in Zero-Prefund JIT Liquidity Aggregator Solver loop (`SuperDexJitSolver`)
 *      routing across Xahau DEX, XRPL DEX, NEAR Intents 1Click, THORChain, Solana Jupiter, and
 *      Kraken/Bitrue Spot (including native Monero RingCT v2 & atomic Xahau XLS-55d Remit!).
 *
 * Security: NEVER prints or logs private keys, seeds, Monero spend/view keys, KEKs, or tokens.
 */

const crypto = require('crypto');
const dns = require('dns');
const fs = require('fs');
const https = require('https');
const net = require('net');
const path = require('path');
const tls = require('tls');

const { ed25519 } = require('@noble/curves/ed25519.js');
const HotPocket = require('hotpocket-js-client');

const { canonicalStringify } = require('../../src/core/superdex');
const {
  TF_IMMEDIATE_OR_CANCEL,
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  deriveClassicAddressFromEd25519Pub,
  encodeStellarPublicKey,
  buildXrplPayment,
  buildXrplOfferCreate,
  buildXrplTrustSet,
  buildXahauRemit,
  signXrplSingleSigAny,
  buildStellarChangeTrustTx,
  signStellarTx,
  attachStellarSignatures,
  computeStellarTxHash,
} = require('../../src/chains/tx-codecs');
const { deriveSingleKeyTaprootWallet } = require('../../src/chains/bitcoin-taproot');
const { generateMoneroStandardWallet } = require('../../src/chains/monero');
const {
  buildSafeEnclaveImageRef,
  normalizeAndValidateCustomDomain,
  sealKekForValidatorNode,
  inspectPublicEvrPanelTelemetry,
} = require('../../src/crypto/enclave');
const { httpRequest, StellarHorizonAdapter } = require('../../src/bridge/rpc-adapters');
const { assessQuorumTrust } = require('../../src/bridge/quorum-guard');
const { fetchVerifiedEvrPanelDirectory } = require('../testnet/discover-hosts');
const { buildSashimonoBundle, uploadSashimonoBundle } = require('../testnet/sashimono-bundle');
const { sha256Hex } = require('../sashimono-web-daemon');
const { retireMasterKey, retireStellarMasterKey } = require('../local/retire-master');
const { generateTraderIdentity, signSuperDexAction } = require('../../sdk/superdex-client');
const {
  XrplNativeDexVenue,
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
  SolverQuoteResponder,
  FederatedSolverMesh,
  WalletScopedLock,
  signFederationAnnouncement,
} = require('../../sdk/keeper');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT_DIR = path.join(__dirname, 'out');
const WALLETS_FILE = path.join(OUT_DIR, 'wallets.mainnet.json');
const FUNDING_SUMMARY_FILE = path.join(OUT_DIR, 'funding-addresses.json');
const ACTIVE_CLUSTER_FILE = path.join(OUT_DIR, 'cluster.mainnet.json');
const OPERATOR_TOKEN_FILE = path.join(ROOT, '.superdex-operator-token');
const OPERATOR_TOKEN_OUT_FILE = path.join(OUT_DIR, 'operator-token.txt');
const MAINNET_CONFIG_PATH = path.join(ROOT, 'config', 'superdex.config.mainnet.json');

const XAHAU_RPC_URL = 'https://xahau.network';
const XAHAU_WSS_URL = 'wss://xahau.network';
const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const XRPL_RPC_URL = 'https://xrplcluster.com';
const RLUSD_ISSUER = 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De';
const RLUSD_HEX = '524C555344000000000000000000000000000000';
const STELLAR_HORIZON_URL = 'https://horizon.stellar.org';
const STELLAR_PASSPHRASE = 'Public Global Stellar Network ; September 2015';
const USDC_XLM_ISSUER = 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN';
const LSF_DISABLE_MASTER = 0x00100000;
const ALL_VAULT_CHAINS = Object.freeze(['BTC', 'LTC', 'XMR', 'ADA', 'SOL', 'ALGO', 'NEAR', 'XAH', 'XRP', 'XLM']);
const XMR_RPC_URLS = [
  'http://node.sethforprivacy.com:18089',
  'http://nodes.hashvault.pro:18081',
  'http://xmr-node.cakewallet.com:18081',
  'http://node.monerodevs.org:18089',
];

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
    throw new Error('evernode-js-client not found. Run: npm install');
  }
}

function readGitShaSafe() {
  try {
    const { execFileSync } = require('child_process');
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return null;
  }
}

function readPkgVersionSafe() {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version || '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function generateXrplWallet() {
  const seed = encodeXrplEd25519Seed(crypto.randomBytes(16));
  const kp = deriveXrplKeypairFromSecret(seed);
  return { address: kp.account, seed, pubKeyHex: kp.signingPubKeyHex };
}

function generateStellarWallet() {
  const priv = crypto.randomBytes(32);
  const pub = Buffer.from(ed25519.getPublicKey(priv));
  return { address: encodeStellarPublicKey(pub), privKeyHex: priv.toString('hex'), pubKeyHex: pub.toString('hex') };
}

function generateBtcTaprootWallet() {
  const priv = crypto.randomBytes(32);
  const w = deriveSingleKeyTaprootWallet(priv, { network: 'mainnet' });
  return {
    address: w.address,
    privKeyHex: priv.toString('hex'),
    internalPubXHex: w.internalPubXHex,
    outputPubXHex: w.outputPubXHex,
    scriptPubKeyHex: w.scriptPubKeyHex,
  };
}

function generateHpOwnerKeypair() {
  const priv = crypto.randomBytes(32);
  const pub = Buffer.from(ed25519.getPublicKey(priv));
  return {
    publicKeyHex: `ed${pub.toString('hex')}`,
    privateKeyHex: `ed${priv.toString('hex')}${pub.toString('hex')}`,
    rawPrivHex: priv.toString('hex'),
  };
}

function signHpOwnerPayload(payloadObj, rawPrivHex) {
  const msg = Buffer.from(canonicalStringify(payloadObj), 'utf8');
  return Buffer.from(ed25519.sign(Uint8Array.from(msg), Uint8Array.from(Buffer.from(rawPrivHex, 'hex')))).toString('hex');
}

async function jsonRpcPost(url, method, params, timeoutMs = 12000) {
  const res = await httpRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method, params: [params] }),
    timeoutMs,
  });
  if (res.statusCode < 200 || res.statusCode >= 300) throw new Error(`HTTP ${res.statusCode} ${url}`);
  const parsed = JSON.parse(res.text || '{}');
  return parsed.result || parsed;
}

async function queryXrplAccount(rpcUrl, address, lineFilter = null) {
  const info = await jsonRpcPost(rpcUrl, 'account_info', { account: address, ledger_index: 'validated' });
  if (info.status === 'error' || !info.account_data) {
    return {
      exists: false,
      balance: 0,
      drops: '0',
      sequence: 0,
      ownerCount: 0,
      flags: 0,
      ledgerIndex: Number(info.ledger_index || 0),
      hasLine: false,
      lineBalance: 0,
      lineBalanceStr: '0',
      lineLimit: 0,
    };
  }
  const drops = info.account_data.Balance || '0';
  const out = {
    exists: true,
    balance: Number(drops) / 1e6,
    drops,
    sequence: Number(info.account_data.Sequence || 0),
    ownerCount: Number(info.account_data.OwnerCount || 0),
    flags: Number(info.account_data.Flags || 0),
    ledgerIndex: Number(info.ledger_index || 0),
    hasLine: false,
    lineBalance: 0,
    lineBalanceStr: '0',
    lineLimit: 0,
  };
  if (lineFilter) {
    const lines = await jsonRpcPost(rpcUrl, 'account_lines', {
      account: address,
      peer: lineFilter.peer,
      ledger_index: 'validated',
    });
    const hit = (lines.lines || []).find((l) => l.currency === lineFilter.currency);
    if (hit) {
      out.hasLine = true;
      out.lineBalance = Number(hit.balance || 0);
      out.lineBalanceStr = String(hit.balance || '0');
      out.lineLimit = Number(hit.limit || 0);
    }
  }
  return out;
}

async function queryStellarAccount(horizonUrl, address) {
  try {
    const cleanUrl = String(horizonUrl || '').replace(/\/+$/, '');
    const res = await httpRequest(`${cleanUrl}/accounts/${address}`, { method: 'GET', timeoutMs: 10000 });
    if (res.statusCode !== 200) {
      return {
        exists: false,
        balance: 0,
        stroops: 0n,
        sequence: 0n,
        signers: [],
        thresholds: null,
        hasUsdcLine: false,
        masterWeight: 1,
      };
    }
    const acct = JSON.parse(res.text || '{}');
    const balances = Array.isArray(acct.balances) ? acct.balances : [];
    const native = balances.find((b) => b.asset_type === 'native');
    const balNum = native ? Number(native.balance || 0) : 0;
    const stroops = native ? BigInt(Math.round(balNum * 1e7)) : 0n;
    const hasUsdcLine = balances.some(
      (b) => b.asset_code === 'USDC' && b.asset_issuer === USDC_XLM_ISSUER
    );
    const signers = Array.isArray(acct.signers) ? acct.signers : [];
    const masterSigner = signers.find((s) => s.key === address);
    const masterWeight = masterSigner ? Number(masterSigner.weight) : 1;
    return {
      exists: true,
      balance: balNum,
      stroops,
      sequence: BigInt(acct.sequence || '0'),
      signers,
      thresholds: acct.thresholds || null,
      hasUsdcLine,
      masterWeight,
    };
  } catch {
    return {
      exists: false,
      balance: 0,
      stroops: 0n,
      sequence: 0n,
      signers: [],
      thresholds: null,
      hasUsdcLine: false,
      masterWeight: 1,
    };
  }
}

function rotateRetiredVaultBootstrapIfNeeded(
  wallets,
  chain,
  isRetiredOnLedger = false,
  { walletsFilePath = WALLETS_FILE } = {}
) {
  if (!wallets || typeof wallets !== 'object') {
    throw new Error('rotateRetiredVaultBootstrapIfNeeded requires wallets object');
  }
  wallets.vaultBootstrap = wallets.vaultBootstrap || {};
  const entry = wallets.vaultBootstrap[chain];
  const hasSecret = chain === 'XLM' ? Boolean(entry?.privKeyHex) : Boolean(entry?.seed);
  const needsRotate = !entry || entry.masterKeyRetired === true || !hasSecret || isRetiredOnLedger === true;
  if (!needsRotate) {
    return { rotated: false, previousAddress: entry.address, wallet: entry };
  }
  const previousAddress = entry?.address || null;
  if (previousAddress) {
    wallets.archivedVaults = Array.isArray(wallets.archivedVaults) ? wallets.archivedVaults : [];
    wallets.archivedVaults.push({
      chain,
      address: previousAddress,
      masterKeyRetired: true,
      archivedAt: new Date().toISOString(),
    });
  }
  const fresh = chain === 'XLM' ? generateStellarWallet() : generateXrplWallet();
  wallets.vaultBootstrap[chain] = fresh;
  if (walletsFilePath) {
    writeJsonAtomic(walletsFilePath, wallets, 0o600);
  }
  return { rotated: true, previousAddress, wallet: fresh };
}

async function submitAndWaitXrplTx(rpcUrl, chainLabel, signed) {
  const sub = await jsonRpcPost(rpcUrl, 'submit', { tx_blob: signed.txBlobHex });
  const eng = sub.engine_result || sub.error || 'unknown';
  const hash = (sub.tx_json?.hash || signed.txHash || '').toUpperCase();
  if (eng !== 'tesSUCCESS' && eng !== 'terQUEUED' && eng !== 'tefALREADY') {
    throw new Error(`${chainLabel} submit failed (${eng}): ${sub.engine_result_message || ''}`);
  }
  const deadline = Date.now() + 45000;
  while (Date.now() < deadline) {
    await sleep(2000);
    const txRes = await jsonRpcPost(rpcUrl, 'tx', { transaction: hash }).catch(() => null);
    if (txRes?.validated === true) {
      const tr = txRes.meta?.TransactionResult || 'unknown';
      if (tr !== 'tesSUCCESS') throw new Error(`${chainLabel} tx ${hash} validated with ${tr}`);
      return {
        txHash: hash,
        ledgerIndex: Number(txRes.ledger_index || txRes.tx_json?.ledger_index || 0),
        tx: txRes.tx_json || txRes,
        meta: txRes.meta,
      };
    }
  }
  throw new Error(`${chainLabel} tx ${hash} did not validate within 45s`);
}

async function getMoneroTipHeightSafe() {
  for (const base of XMR_RPC_URLS) {
    try {
      const res = await httpRequest(`${base}/json_rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: '0', method: 'get_info', params: {} }),
        timeoutMs: 8000,
      });
      const parsed = JSON.parse(res.text || '{}');
      if (parsed?.result?.height) return Math.max(0, Number(parsed.result.height) - 1);
    } catch {
      // try next node
    }
  }
  return 0;
}

async function getMoneroFeeParamsSafe() {
  for (const base of XMR_RPC_URLS) {
    try {
      const res = await httpRequest(`${base}/json_rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: '0', method: 'get_fee_estimate', params: { grace_blocks: 10 } }),
        timeoutMs: 8000,
      });
      const r = JSON.parse(res.text || '{}')?.result;
      if (r?.fee) {
        return { feePerBytePiconero: BigInt(r.fee), quantizationMask: BigInt(r.quantization_mask || 10000) };
      }
    } catch {
      // try next
    }
  }
  return { feePerBytePiconero: 20000n, quantizationMask: 10000n };
}

function checkTcpPort(host, port, timeoutMs = 4500) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host, port });
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(ok);
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
  });
}

function verifyPublicTlsCert(hostIpOrDomain, port, servername, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const sock = tls.connect({
      host: hostIpOrDomain,
      port: Number(port),
      servername,
      rejectUnauthorized: true,
      timeout: timeoutMs,
    });
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(ok);
    };
    sock.once('secureConnect', () => finish(Boolean(sock.authorized)));
    sock.once('error', () => finish(false));
    sock.once('timeout', () => finish(false));
  });
}

const DEFAULT_KNOWN_BROKEN_DOMAINS = Object.freeze([
  'nodethecode.com',
  'evernode.vip',
  'aholtonode.com',
  'nodeharbor.dev',
  'bitbuster.dev',
  'evernodehub.dev',
]);

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'net.uk', 'ac.uk', 'gov.uk',
  'com.au', 'net.au', 'org.au',
  'co.nz', 'org.nz',
  'co.jp', 'ne.jp', 'or.jp',
  'com.br', 'net.br',
  'co.za', 'com.sg', 'co.kr', 'co.in',
  'com.mx', 'com.tr', 'com.hk', 'com.tw',
  'co.il', 'com.ar', 'com.co', 'com.my',
]);

function extractRegistrableDomain(domain) {
  const clean = String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!clean || net.isIP(clean) !== 0) return '';
  const parts = clean.split('.').filter(Boolean);
  if (parts.length < 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (parts.length >= 3 && MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function createFleetDiscoveryBlacklist({ initialDomains = [], initialAsns = [], initialAddresses = [] } = {}) {
  const domains = new Set(
    (initialDomains || []).map((d) => extractRegistrableDomain(d)).filter(Boolean)
  );
  const asns = new Set(
    (initialAsns || []).map((a) => String(a || '').trim().toUpperCase()).filter(Boolean)
  );
  const addresses = new Set(
    (initialAddresses || []).map((a) => String(a || '').trim()).filter(Boolean)
  );
  const reasons = new Map();

  function skipAddress(address, reason = 'skipped') {
    const cleanAddr = String(address || '').trim();
    if (!cleanAddr) return false;
    const added = !addresses.has(cleanAddr);
    addresses.add(cleanAddr);
    reasons.set(`address:${cleanAddr}`, String(reason || 'skipped'));
    return added;
  }

  function blacklistFleet(host, reason = 'verification_failed', { includeDomain = true, includeAsn = true } = {}) {
    const addr = String(host?.address || host?.hostAddress || '').trim();
    const rootDomain = extractRegistrableDomain(host?.rootDomain || host?.domain || '');
    const asn = String(host?.asn || '').trim().toUpperCase();
    const cleanReason = String(reason || 'verification_failed');

    if (addr) {
      addresses.add(addr);
      reasons.set(`address:${addr}`, cleanReason);
    }

    let domainAdded = false;
    if (includeDomain && rootDomain) {
      domainAdded = !domains.has(rootDomain);
      domains.add(rootDomain);
      reasons.set(`domain:${rootDomain}`, cleanReason);
    }

    let asnAdded = false;
    if (includeAsn && asn) {
      asnAdded = !asns.has(asn);
      asns.add(asn);
      reasons.set(`asn:${asn}`, cleanReason);
    }

    return { domainAdded, asnAdded, rootDomain, asn, reason: cleanReason };
  }

  function isBlocked(host) {
    const addr = String(host?.address || host?.hostAddress || '').trim();
    if (addr && addresses.has(addr)) {
      return { blocked: true, scope: 'address', reason: reasons.get(`address:${addr}`) || 'host_skipped' };
    }
    const rootDomain = extractRegistrableDomain(host?.rootDomain || host?.domain || '');
    if (rootDomain && domains.has(rootDomain)) {
      return { blocked: true, scope: 'domain', reason: reasons.get(`domain:${rootDomain}`) || `blacklisted_domain:${rootDomain}` };
    }
    const asn = String(host?.asn || '').trim().toUpperCase();
    if (asn && asns.has(asn)) {
      return { blocked: true, scope: 'asn', reason: reasons.get(`asn:${asn}`) || `blacklisted_asn:${asn}` };
    }
    return { blocked: false, scope: null, reason: null };
  }

  return {
    domains,
    asns,
    addresses,
    reasons,
    skipAddress,
    blacklistFleet,
    isBlocked,
  };
}

function inferCandidateSashimonoUserPorts(domain) {
  const firstLabel = String(domain || '').trim().toLowerCase().split('.')[0] || '';
  const match = firstLabel.match(/(\d+)$/);
  if (match) {
    const n = Number(match[1]);
    if (Number.isInteger(n) && n >= 1 && n <= 355) {
      return [30000 + n * 100 + 21, 30000 + n * 100 + 22, 30000 + n * 100 + 23];
    }
  }
  return [26201];
}

const RAW_SOCKET_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'ECONNRESET',
  'EPIPE',
  'ENOTFOUND',
  'EAI_AGAIN',
  'ECONNABORTED',
  'ENETDOWN',
  'EHOSTDOWN',
  'ERR_SOCKET_CLOSED',
]);

function isTlsVerificationError(err) {
  if (!err) return false;
  const code = String(err.code || '').toUpperCase();
  if (RAW_SOCKET_ERROR_CODES.has(code)) return false;
  if (/^(CERT_|UNABLE_TO_|DEPTH_ZERO_|SELF_SIGNED_|ERR_TLS_CERT_|ERR_TLS_HANDSHAKE|HOSTNAME_MISMATCH|INVALID_PURPOSE)/.test(code)) {
    return true;
  }
  const msg = String(err.message || '');
  if (/socket hang up|disconnected before secure tls connection|socket closed|econnreset|etimedout|econnrefused/i.test(msg)) {
    return false;
  }
  return /certificate|self[- ]signed|unable to verify|altname|hostname|expired|untrusted|sslv3 alert|tlsv1 alert|handshake failure/i.test(msg);
}

function probeTlsTrustState(hostIpOrDomain, port, servername, { timeoutMs = 3500, ca = undefined, tlsConnectFn = tls.connect } = {}) {
  return new Promise((resolve) => {
    let done = false;
    let sock = null;
    const finish = (result) => {
      if (done) return;
      done = true;
      try { if (sock && typeof sock.destroy === 'function') sock.destroy(); } catch { /* ignore */ }
      resolve(result);
    };
    try {
      const opts = {
        host: hostIpOrDomain,
        port: Number(port),
        servername,
        rejectUnauthorized: true,
        timeout: timeoutMs,
      };
      if (ca !== undefined) opts.ca = ca;
      sock = tlsConnectFn(opts);
    } catch (err) {
      finish({
        status: isTlsVerificationError(err) ? 'untrusted' : 'unreachable',
        code: err?.code || null,
        message: err?.message || String(err),
      });
      return;
    }
    sock.once('secureConnect', () => {
      if (sock.authorized === true) {
        finish({ status: 'trusted', code: null, message: null });
      } else {
        const authErr = String(sock.authorizationError || 'TLS_UNAUTHORIZED');
        finish({ status: 'untrusted', code: authErr, message: authErr });
      }
    });
    sock.once('error', (err) => {
      finish({
        status: isTlsVerificationError(err) ? 'untrusted' : 'unreachable',
        code: err?.code || null,
        message: err?.message || String(err),
      });
    });
    sock.once('timeout', () => {
      finish({ status: 'unreachable', code: 'ETIMEDOUT', message: 'TLS probe timeout' });
    });
  });
}

async function probeCandidatePreLeaseTls(
  host,
  {
    httpsPort = 443,
    timeoutMs = 3200,
    sashimonoPortTimeoutMs = 1400,
    ca = undefined,
    probeTlsFn = probeTlsTrustState,
    checkTcpFn = checkTcpPort,
  } = {}
) {
  const directTarget = host?.ip || host?.domain;
  const sni = host?.domain || host?.ip;
  if (!directTarget || !sni) {
    return { ok: true, stage: 'unreachable', sashimonoVerified: false, inconclusive: true, reason: null };
  }

  let res443 = await probeTlsFn(directTarget, httpsPort, sni, { timeoutMs, ca });
  if (res443.status === 'untrusted') {
    return {
      ok: false,
      stage: 'https_443',
      sashimonoVerified: false,
      inconclusive: false,
      reason: res443.code || 'tls_443_untrusted',
    };
  }
  if (res443.status === 'unreachable' && host?.ip && host?.domain && host.ip !== host.domain) {
    const domainRes = await probeTlsFn(host.domain, httpsPort, host.domain, { timeoutMs, ca });
    if (domainRes.status === 'untrusted') {
      return {
        ok: false,
        stage: 'https_443',
        sashimonoVerified: false,
        inconclusive: false,
        reason: domainRes.code || 'tls_443_untrusted',
      };
    }
    res443 = domainRes;
  }

  const usedInferredEvrPanelPorts = !Array.isArray(host?.candidateUserPorts) && Number(host?.activeInstances || 0) > 0;
  const candidatePorts = Array.isArray(host?.candidateUserPorts)
    ? host.candidateUserPorts
    : (usedInferredEvrPanelPorts ? inferCandidateSashimonoUserPorts(host?.domain) : []);

  if (candidatePorts.length > 0) {
    const portResults = await Promise.all(
      candidatePorts.map(async (port) => ({
        port: Number(port),
        ...(await probeTlsFn(directTarget, port, sni, { timeoutMs: sashimonoPortTimeoutMs, ca })),
      }))
    );
    const untrustedPort = portResults.find((r) => r.status === 'untrusted');
    if (untrustedPort) {
      return {
        ok: false,
        stage: 'sashimono_user_port',
        sashimonoVerified: false,
        inconclusive: false,
        reason: untrustedPort.code || 'sashimono_tls_untrusted',
      };
    }
    const trustedPorts = portResults.filter((r) => r.status === 'trusted');
    if (trustedPorts.length > 0) {
      if (usedInferredEvrPanelPorts) {
        const evrPanelTrusted = trustedPorts.filter(
          (r) => r.port >= 30121 && (r.port % 100) >= 21 && (r.port % 100) <= 25
        );
        if (evrPanelTrusted.length > 0) {
          const peerChecks = await Promise.all(
            evrPanelTrusted.map((r) => checkTcpFn(directTarget, r.port - 10, sashimonoPortTimeoutMs))
          );
          if (!peerChecks.some(Boolean)) {
            return {
              ok: false,
              stage: 'sashimono_peer_port',
              sashimonoVerified: false,
              inconclusive: false,
              reason: 'sashimono_peer_port_unreachable',
            };
          }
        }
      }
      return {
        ok: true,
        stage: 'sashimono_user_port',
        sashimonoVerified: true,
        inconclusive: false,
        reason: null,
      };
    }
  }

  if (res443.status === 'trusted') {
    return { ok: true, stage: 'https_443', sashimonoVerified: false, inconclusive: false, reason: null };
  }
  return { ok: true, stage: 'unreachable', sashimonoVerified: false, inconclusive: true, reason: null };
}

function handlePostLeaseVerificationResult(host, { portsOk, gpTcpPort, tlsTrusted }, fleetBlacklist) {
  if (portsOk && tlsTrusted) {
    return { accepted: true, blacklistResult: null };
  }
  const failReason = !portsOk ? `portsOk=false(gpTcpPort=${gpTcpPort})` : 'caTrustedTls=false';
  const blacklistResult = fleetBlacklist.blacklistFleet(host, failReason, {
    includeDomain: true,
    includeAsn: true,
  });
  return { accepted: false, blacklistResult };
}

function canSelectHostForDiversity(
  host,
  {
    usedAddresses,
    usedIp,
    ipCounts,
    usedS16,
    slash16Counts,
    usedDom,
    domainCounts,
    asnCounts,
    maxPerIp = 1,
    maxPerDomain = 1,
    maxPerAsn = 1,
    maxPerSlash16 = 1,
    primaryIp = null,
  } = {}
) {
  if (!host) return false;
  const addr = String(host.address || host.hostAddress || '').trim();
  if (usedAddresses && addr && usedAddresses.has(addr)) return false;
  const ipCap = Math.max(1, Number(maxPerIp || 1));
  if (host.ip) {
    if (ipCap > 1 && primaryIp && host.ip === primaryIp) return false;
    if (ipCounts) {
      if ((ipCounts.get(host.ip) || 0) >= ipCap) return false;
    } else if (usedIp && ipCap <= 1 && usedIp.has(host.ip)) {
      return false;
    }
  }
  const dom = host.rootDomain || extractRegistrableDomain(host.domain || '');
  const domCap = Math.max(1, Number(maxPerDomain || 1));
  if (dom) {
    if (domainCounts) {
      if ((domainCounts.get(dom) || 0) >= domCap) return false;
    } else if (usedDom && domCap <= 1 && usedDom.has(dom)) {
      return false;
    }
  }
  const s16Cap = Math.max(1, Number(maxPerSlash16 || 1));
  if (host.slash16) {
    if (slash16Counts) {
      if ((slash16Counts.get(host.slash16) || 0) >= s16Cap) return false;
    } else if (usedS16 && s16Cap <= 1 && usedS16.has(host.slash16)) {
      return false;
    }
  }
  const asn = String(host.asn || '').trim().toUpperCase();
  const asnCap = Math.max(1, Number(maxPerAsn || 1));
  if (asnCounts && asn && (asnCounts.get(asn) || 0) >= asnCap) return false;
  return true;
}

function strictHttpsGet(urlStr, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = https.request(
      {
        hostname: u.hostname,
        port: Number(u.port || 443),
        path: `${u.pathname}${u.search}`,
        method: 'GET',
        servername: u.hostname,
        rejectUnauthorized: true,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ statusCode: res.statusCode || 0, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error(`HTTPS timeout: ${urlStr}`)));
    req.end();
  });
}

async function fetchHostPublicApiTelemetry(domain) {
  try {
    const res = await httpRequest(`https://${domain}/api`, { method: 'GET', timeoutMs: 8000, rejectUnauthorized: false });
    if (res.statusCode < 200 || res.statusCode >= 300) return { ok: false, statusCode: res.statusCode };
    return inspectPublicEvrPanelTelemetry(JSON.parse(res.text || '{}'));
  } catch (err) {
    return { ok: false, error: err?.message || String(err) };
  }
}

async function queryBootstrapNodeStatus(wsUrl, nodePubKey = null, timeoutMs = 7000) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const hpKeys = await HotPocket.generateKeys();
  const client = await HotPocket.createClient([wsUrl], hpKeys, {
    protocol: HotPocket.protocols.json,
    connectTimeoutMs: timeoutMs,
    serverPubKey: nodePubKey || undefined,
  });
  try {
    if (!(await client.connect())) return null;
    const stat = await Promise.race([
      client.getStatus(),
      new Promise((_, rej) => setTimeout(() => rej(new Error('getStatus timeout')), timeoutMs)),
    ]);
    return {
      ledgerSeqNo: Number(stat?.ledgerSeqNo || 0),
      voteStatus: stat?.voteStatus || 'unknown',
      peerList: Array.isArray(stat?.peers) ? stat.peers : [],
    };
  } finally {
    await client.close().catch(() => {});
  }
}

function peerListMatchesNode(peerList, targetNode) {
  if (!Array.isArray(peerList)) return false;
  return peerList.some((p) => {
    const s = String(p || '');
    return (targetNode.ip && s.includes(targetNode.ip)) || (targetNode.domain && s.includes(targetNode.domain));
  });
}

async function sendReadJson(wsUrl, queryObj, timeoutMs = 8000) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const hpKeys = await HotPocket.generateKeys();
  const client = await HotPocket.createClient([wsUrl], hpKeys, {
    protocol: HotPocket.protocols.json,
    connectTimeoutMs: timeoutMs,
  });
  try {
    if (!(await client.connect())) throw new Error(`connect failed: ${wsUrl}`);
    const raw = await Promise.race([
      client.submitContractReadRequest(JSON.stringify(queryObj)),
      new Promise((_, rej) => setTimeout(() => rej(new Error(`read_timeout:${wsUrl}`)), timeoutMs)),
    ]);
    return typeof raw === 'string' ? JSON.parse(raw) : raw;
  } finally {
    await client.close().catch(() => {});
  }
}

async function submitConsensusInputs(wsUrl, payloadObj, hpKeys = null, timeoutMs = 45000, minReplies = 1) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const keys = hpKeys || (await HotPocket.generateKeys());
  const client = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.json,
    connectTimeoutMs: 10000,
  });
  try {
    if (!(await client.connect())) throw new Error(`connect failed: ${wsUrl}`);
    const replies = [];
    let resolved = false;
    const replyPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!resolved) {
          resolved = true;
          reject(new Error(`consensus_output_timeout:${wsUrl}`));
        }
      }, timeoutMs);
      client.on(HotPocket.events.contractOutput, (ev) => {
        for (const out of ev.outputs || []) {
          try {
            replies.push(typeof out === 'string' ? JSON.parse(out) : JSON.parse(Buffer.from(out).toString('utf8')));
          } catch {
            replies.push({ raw: String(out) });
          }
        }
        if (replies.length >= minReplies && !resolved) {
          resolved = true;
          clearTimeout(timer);
          resolve(replies);
        }
      });
    });
    const inputRes = await client.submitContractInput(JSON.stringify(payloadObj));
    await inputRes.submissionStatus;
    const outs = await replyPromise;
    return { ok: true, replies: outs };
  } finally {
    await client.close().catch(() => {});
  }
}

async function readFromHealthyNode(nodes, queryObj, timeoutMs = 8000) {
  let lastErr = null;
  for (const n of nodes) {
    try {
      const r = await sendReadJson(n.wsUrl, queryObj, timeoutMs);
      if (r && r.ok !== false) return r;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('All cluster nodes failed read');
}

async function submitToHealthyNode(nodes, signedPayload, label = 'action') {
  let lastErr = null;
  for (let attempt = 0; attempt < Math.max(4, nodes.length * 2); attempt++) {
    const target = nodes[attempt % nodes.length];
    try {
      const res = await submitConsensusInputs(target.wsUrl, signedPayload, null, 45000, 1);
      if (res.replies && res.replies.length > 0) return res.replies[0];
    } catch (err) {
      lastErr = err;
      await sleep(2500);
    }
  }
  throw lastErr || new Error(`${label} failed across all nodes`);
}

async function burnUnlistedUriTokensOnTenant(tenant, tenantAddress, keepIds = new Set()) {
  const ao = await jsonRpcPost(XAHAU_RPC_URL, 'account_objects', {
    account: tenantAddress,
    type: 'uri_token',
    limit: 50,
    ledger_index: 'validated',
  }).catch(() => ({ account_objects: [] }));
  const burned = [];
  for (const obj of ao.account_objects || []) {
    const id = String(obj.index || '').toUpperCase();
    if (!id || keepIds.has(id)) continue;
    try {
      await tenant.xrplAccount.burnUriToken(id);
      burned.push(id);
    } catch {
      // ignore if already burned by host
    }
  }
  return burned;
}

async function burnLingeringUriTokens(wallets, keepIds = new Set()) {
  const evernode = loadEvernodeClient();
  await evernode.Defaults.useNetwork('mainnet');
  const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
  await xrplApi.connect();
  evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
  const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
  try {
    await tenant.connect();
    return await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, keepIds);
  } finally {
    await tenant.disconnect().catch(() => {});
    await xrplApi.disconnect().catch(() => {});
  }
}

async function safeExtendLease(tenant, hostAddress, extraMoments, leaseAmountEvr, uriTokenId) {
  const exactAmount = Number((extraMoments * leaseAmountEvr).toFixed(8));
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const minLedgerIndex = tenant.xrplApi.ledgerIndex;
      const tx = await tenant.extendLeaseSubmit(hostAddress, exactAmount, uriTokenId);
      const res = await tenant.watchExtendResponse(tx, minLedgerIndex);
      if (Number.isFinite(Number(res?.expiryMoment)) && Number(res.expiryMoment) > 0) return res;
      throw new Error(`Invalid expiryMoment: ${JSON.stringify(res)}`);
    } catch (err) {
      if (attempt === 3) throw err;
      await sleep(3500);
    }
  }
}

async function ensureAllChainWallets() {
  fs.mkdirSync(OUT_DIR, { recursive: true, mode: 0o700 });
  let wallets = fs.existsSync(WALLETS_FILE)
    ? JSON.parse(fs.readFileSync(WALLETS_FILE, 'utf8'))
    : null;
  let created = false;
  let dirty = false;

  if (!wallets) {
    created = true;
    dirty = true;
    const xmrTip = await getMoneroTipHeightSafe();
    const xmrW = generateMoneroStandardWallet({ network: 'mainnet' });
    wallets = {
      createdAt: new Date().toISOString(),
      network: 'mainnet',
      tenant: generateXrplWallet(),
      trader: {
        XRP: generateXrplWallet(),
        XLM: generateStellarWallet(),
        BTC: generateBtcTaprootWallet(),
        XMR: {
          address: xmrW.address,
          spendPrivHex: xmrW.spendPrivHex,
          spendPubHex: xmrW.spendPubHex,
          viewPrivHex: xmrW.viewPrivHex,
          viewPubHex: xmrW.viewPubHex,
          network: 'mainnet',
          createdAtHeight: xmrTip,
        },
      },
      vaultBootstrap: {
        XAH: generateXrplWallet(),
        XRP: generateXrplWallet(),
        XLM: generateStellarWallet(),
      },
      hpOwner: generateHpOwnerKeypair(),
    };
  } else {
    wallets.trader = wallets.trader || {};
    if (!wallets.trader.XMR) {
      const xmrTip = await getMoneroTipHeightSafe();
      const xmrW = generateMoneroStandardWallet({ network: 'mainnet' });
      wallets.trader.XMR = {
        address: xmrW.address,
        spendPrivHex: xmrW.spendPrivHex,
        spendPubHex: xmrW.spendPubHex,
        viewPrivHex: xmrW.viewPrivHex,
        viewPubHex: xmrW.viewPubHex,
        network: 'mainnet',
        createdAtHeight: xmrTip,
      };
      dirty = true;
    }
    if (!wallets.hpOwner?.publicKeyHex || !wallets.hpOwner?.privateKeyHex || !wallets.hpOwner?.rawPrivHex) {
      wallets.hpOwner = generateHpOwnerKeypair();
      dirty = true;
    }
  }

  if (dirty) {
    writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
    writeJsonAtomic(
      FUNDING_SUMMARY_FILE,
      {
        createdAt: wallets.createdAt,
        network: 'mainnet',
        mode: 'zero-prefund-evernode-all-in-one',
        note: 'Fund ONLY the single Xahau Mainnet address below (~4 XAH). SuperDex automatically sets its EVR trustline, buys EVR on Xahau Native DEX, spins up your all-in-one Evernode Safe Enclave cluster (Contract + Website Terminal UI + Private /operator Dashboard), and runs the 12-chain Zero-Prefund JIT Liquidity Aggregator Solver.',
        xahauOperatorAddress: wallets.tenant.address,
        customDomainInstancePubKeyTxt: wallets.hpOwner?.publicKeyHex || null,
        recommendedXah: '4 XAH (covers 2-3 Safe Enclave leases, Xahau vault reserve & automatic EVR DEX top-up)',
        optionalSolverFloatAddresses: {
          XMR: wallets.trader.XMR?.address || null,
          BTC: wallets.trader.BTC?.address || null,
          XRP: wallets.trader.XRP?.address || null,
          XLM: wallets.trader.XLM?.address || null,
        },
      },
      0o644
    );
  }
  return { wallets, created };
}

function shouldDisplayOperatorTokenInTerminal({
  showOperatorToken = false,
  isTTY = Boolean(process.stdout && process.stdout.isTTY),
  env = process.env,
} = {}) {
  if (showOperatorToken === true) return true;
  if (!isTTY) return false;
  if (String(env?.CI || '').trim().toLowerCase() === 'true') return false;
  if (String(env?.SUPERDEX_HIDE_OPERATOR_TOKEN || '').trim() === '1') return false;
  return true;
}

async function verifyCustomDomainTxtAuthorization(
  domain,
  ownerPublicKeyHex,
  { resolveTxtFn = dns.promises.resolveTxt } = {}
) {
  const cleanDomain = normalizeAndValidateCustomDomain(domain);
  const expected = String(ownerPublicKeyHex || '').trim();
  if (!expected || expected.length < 16) {
    throw new Error('verifyCustomDomainTxtAuthorization requires ownerPublicKeyHex');
  }
  let records = [];
  try {
    const raw = await resolveTxtFn(cleanDomain);
    if (Array.isArray(raw)) {
      records = raw.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks || '')));
    }
  } catch {
    records = [];
  }
  const ok = records.some((r) => r.includes(expected));
  return {
    ok,
    domain: cleanDomain,
    ownerPublicKeyHex: expected,
    records,
  };
}

async function syncCloudflareClusterDns({
  domain,
  ownerPublicKeyHex,
  nodes = [],
  apiToken,
  zoneId = null,
  apiBase = 'https://api.cloudflare.com/client/v4',
  httpClient = httpRequest,
  logger = console.log,
} = {}) {
  const cleanDomain = normalizeAndValidateCustomDomain(domain);
  const token = String(apiToken || '').trim();
  if (!token) throw new Error('syncCloudflareClusterDns requires Cloudflare apiToken');
  const cleanOwnerPub = String(ownerPublicKeyHex || '').trim();
  if (!cleanOwnerPub) throw new Error('syncCloudflareClusterDns requires ownerPublicKeyHex');

  const cleanBase = String(apiBase || 'https://api.cloudflare.com/client/v4').replace(/\/+$/, '');
  const cfApi = async (method, subPath, payload = null) => {
    const res = await httpClient(`${cleanBase}${subPath}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: payload !== null ? JSON.stringify(payload) : null,
      timeoutMs: 12000,
    });
    let parsed = null;
    try {
      parsed = JSON.parse(res.text || '{}');
    } catch {
      parsed = null;
    }
    if (res.statusCode < 200 || res.statusCode >= 300 || !parsed || parsed.success !== true) {
      const errMsg = parsed?.errors?.map((e) => e.message).join('; ') || `HTTP ${res.statusCode}`;
      throw new Error(`Cloudflare DNS API ${method} ${subPath} failed: ${errMsg}`);
    }
    return parsed.result;
  };

  let resolvedZoneId = zoneId ? String(zoneId).trim() : '';
  if (!resolvedZoneId) {
    const rootDomain = extractRegistrableDomain(cleanDomain);
    const zones = await cfApi('GET', `/zones?name=${encodeURIComponent(rootDomain)}`);
    if (!Array.isArray(zones) || zones.length === 0 || !zones[0]?.id) {
      throw new Error(`Cloudflare zone not found for "${rootDomain}"`);
    }
    resolvedZoneId = String(zones[0].id);
  }

  const targetIps = [...new Set((nodes || []).map((n) => String(n?.ip || '').trim()).filter((ip) => net.isIPv4(ip)))];
  const targetDomains = [...new Set(
    (nodes || [])
      .map((n) => String(n?.domain || '').trim().toLowerCase().replace(/\.+$/, ''))
      .filter(Boolean)
  )];
  const acmeChallengeName = `_acme-challenge.${cleanDomain}`;

  // 1. Ensure INSTANCE_PUBKEY TXT record exists on cleanDomain
  const existingTxt = await cfApi(
    'GET',
    `/zones/${resolvedZoneId}/dns_records?type=TXT&name=${encodeURIComponent(cleanDomain)}&per_page=100`
  );
  const hasTxt = (Array.isArray(existingTxt) ? existingTxt : []).some((r) =>
    String(r?.content || '').includes(cleanOwnerPub)
  );
  if (!hasTxt) {
    await cfApi('POST', `/zones/${resolvedZoneId}/dns_records`, {
      type: 'TXT',
      name: cleanDomain,
      content: cleanOwnerPub,
      ttl: 60,
    });
  }

  // 2. Sync unproxied round-robin A records on cleanDomain (DNS-only so evrPanel hosts terminate TLS directly)
  const existingA = await cfApi(
    'GET',
    `/zones/${resolvedZoneId}/dns_records?type=A&name=${encodeURIComponent(cleanDomain)}&per_page=100`
  );
  const existingAList = Array.isArray(existingA) ? existingA : [];
  const existingIpSet = new Set(existingAList.map((r) => String(r?.content || '').trim()));
  const targetIpSet = new Set(targetIps);
  for (const ip of targetIps) {
    if (!existingIpSet.has(ip)) {
      await cfApi('POST', `/zones/${resolvedZoneId}/dns_records`, {
        type: 'A',
        name: cleanDomain,
        content: ip,
        ttl: 60,
        proxied: false,
      });
    }
  }
  let removedA = 0;
  for (const rec of existingAList) {
    const recIp = String(rec?.content || '').trim();
    if (!targetIpSet.has(recIp) && rec?.id) {
      await cfApi('DELETE', `/zones/${resolvedZoneId}/dns_records/${rec.id}`);
      removedA += 1;
    }
  }

  // 3. Sync _acme-challenge.<cleanDomain> NS delegation records pointing to all leased Evernode hostnames
  const existingNs = await cfApi(
    'GET',
    `/zones/${resolvedZoneId}/dns_records?type=NS&name=${encodeURIComponent(acmeChallengeName)}&per_page=100`
  );
  const existingNsList = Array.isArray(existingNs) ? existingNs : [];
  const existingNsSet = new Set(existingNsList.map((r) => String(r?.content || '').trim().toLowerCase().replace(/\.+$/, '')));
  const targetNsSet = new Set(targetDomains);
  for (const hostDom of targetDomains) {
    if (!existingNsSet.has(hostDom)) {
      await cfApi('POST', `/zones/${resolvedZoneId}/dns_records`, {
        type: 'NS',
        name: acmeChallengeName,
        content: hostDom,
        ttl: 60,
      });
    }
  }
  let removedNs = 0;
  for (const rec of existingNsList) {
    const recHost = String(rec?.content || '').trim().toLowerCase().replace(/\.+$/, '');
    if (!targetNsSet.has(recHost) && rec?.id) {
      await cfApi('DELETE', `/zones/${resolvedZoneId}/dns_records/${rec.id}`);
      removedNs += 1;
    }
  }

  logger(
    `  [DNS] Cloudflare round-robin synced for ${cleanDomain}: ` +
    `TXT(INSTANCE_PUBKEY)=ok, A=${targetIps.length} IP(s) (-${removedA} stale), ` +
    `NS(${acmeChallengeName})=${targetDomains.length} host(s) (-${removedNs} stale)`
  );

  return {
    ok: true,
    zoneId: resolvedZoneId,
    domain: cleanDomain,
    txtAuthorized: true,
    aRecords: targetIps,
    nsRecords: targetDomains,
    removedA,
    removedNs,
  };
}

function loadOrCreateOperatorToken() {
  let token = '';
  if (fs.existsSync(OPERATOR_TOKEN_FILE)) {
    token = fs.readFileSync(OPERATOR_TOKEN_FILE, 'utf8').trim();
  }
  if (!token || token.length < 32) {
    token = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(OPERATOR_TOKEN_FILE, `${token}\n`, { mode: 0o600 });
    fs.chmodSync(OPERATOR_TOKEN_FILE, 0o600);
  }
  fs.mkdirSync(OUT_DIR, { recursive: true, mode: 0o700 });
  fs.writeFileSync(OPERATOR_TOKEN_OUT_FILE, `${token}\n`, { mode: 0o600 });
  fs.chmodSync(OPERATOR_TOKEN_OUT_FILE, 0o600);
  return token;
}

async function teardownActiveCluster() {
  if (!fs.existsSync(WALLETS_FILE)) {
    console.log('[evernode:teardown] No wallets.mainnet.json found.');
    return;
  }
  const wallets = JSON.parse(fs.readFileSync(WALLETS_FILE, 'utf8'));
  if (fs.existsSync(ACTIVE_CLUSTER_FILE)) {
    const c = JSON.parse(fs.readFileSync(ACTIVE_CLUSTER_FILE, 'utf8'));
    const evernode = loadEvernodeClient();
    await evernode.Defaults.useNetwork('mainnet');
    const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
    await xrplApi.connect();
    evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
    const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
    try {
      await tenant.connect();
      for (const n of c.nodes || []) {
        if (!n.uriTokenId) continue;
        try {
          await tenant.terminateLease(n.uriTokenId);
          console.log(`  [teardown] Terminated ${n.uriTokenId} (${n.domain})`);
        } catch (err) {
          console.warn(`  [teardown] ${n.domain}: ${err?.message || err}`);
        }
      }
    } finally {
      await tenant.disconnect().catch(() => {});
      await xrplApi.disconnect().catch(() => {});
    }
  }
  await sleep(3000);
  const burned = await burnLingeringUriTokens(wallets);
  console.log(`[evernode:teardown] Complete (burned ${burned.length} lingering URITokens).`);
}

function buildAllVenuesRouter(config, { protocolFeeBps = 25, solverSpreadBps = 30 } = {}) {
  let krakenClient = null;
  if (process.env.KRAKEN_API_KEY && process.env.KRAKEN_API_SECRET) {
    const withdrawalKeys = process.env.KRAKEN_WITHDRAW_KEYS_JSON
      ? JSON.parse(process.env.KRAKEN_WITHDRAW_KEYS_JSON)
      : {};
    krakenClient = new KrakenSpotPrivateClient({
      apiKey: process.env.KRAKEN_API_KEY,
      apiSecret: process.env.KRAKEN_API_SECRET,
      withdrawalKeys,
    });
  }
  let bitrueClient = null;
  if (process.env.BITRUE_API_KEY && process.env.BITRUE_API_SECRET) {
    bitrueClient = new BitrueSpotPrivateClient({
      apiKey: process.env.BITRUE_API_KEY,
      apiSecret: process.env.BITRUE_API_SECRET,
    });
  }
  const venues = [
    new XrplNativeDexVenue({ chain: 'XAH', rpcUrl: XAHAU_RPC_URL, config }),
    new XrplNativeDexVenue({ chain: 'XRP', rpcUrl: config?.rpc?.xrp?.rpcUrl || 'https://xrplcluster.com', config }),
    new NearIntents1ClickVenue({ config }),
    new ThorchainMayaVenue({ config }),
    new SolanaJupiterVenue({ config }),
    new PublicSpotOrderbookVenue({ config, krakenClient, bitrueClient }),
  ];
  return new LiquidityAggregatorRouter({
    config,
    venues,
    pivotAssets: ['XAH', 'RLUSD', 'XRP', 'BTC', 'USDC_SOL'],
    protocolFeeBps,
    solverSpreadBps,
  });
}

async function runAutonomousJitSolver({
  cluster,
  wallets,
  mainnetCfg,
  feeBps = 25,
  solverIntervalMs = 12000,
  federationPeers = [],
} = {}) {
  const nodes = Array.isArray(cluster?.nodes) ? cluster.nodes : [];
  if (nodes.length === 0) {
    throw new Error('No active Evernode nodes found in cluster manifest. Run `npm run up -- --mode evernode` first.');
  }
  const peersList = Array.isArray(federationPeers) ? federationPeers.filter(Boolean) : [];
  console.log(
    peersList.length > 0
      ? `\n[Phase 4] Starting Autonomous 12-Chain JIT & Shared Solver Federation Mesh (${peersList.length} peer cluster(s))...`
      : '\n[Phase 4] Starting Autonomous 12-Chain Zero-Prefund JIT Liquidity Aggregator Solver...'
  );
  const solverWallets = resolveSolverWallets(wallets);
  const solverId = generateTraderIdentity();
  const walletLock = new WalletScopedLock({
    stateDir: OUT_DIR,
    walletFilePath: WALLETS_FILE,
    solverId: solverId.traderId,
    wallets: solverWallets,
    logger: (msg) => console.log(`  ${msg}`),
  });
  walletLock.acquire();
  let quoteResponder = null;
  let stopped = false;
  const stopAll = () => {
    stopped = true;
    if (quoteResponder) quoteResponder.stop();
    try {
      walletLock.release();
    } catch {
      // ignore release errors on shutdown
    }
  };
  try {
  const router = buildAllVenuesRouter(mainnetCfg, { protocolFeeBps: Number(feeBps || 25), solverSpreadBps: 25 });
  const xmrCacheFiles = [
    path.join(OUT_DIR, 'solver-xmr-cache.json'),
    path.join(OUT_DIR, 'trader-xmr-cache.json'),
    path.join(OUT_DIR, 'cluster6-solver-xmr-cache.json'),
    path.join(OUT_DIR, 'cluster7-xmr-cache.json'),
  ];
  const chainStateProvider = new SolverChainStateProvider({
    config: mainnetCfg,
    wallets: solverWallets,
    xmrCacheFile: path.join(OUT_DIR, 'solver-xmr-cache.json'),
    xmrCacheFiles,
    xmrKnownTxids: [
      'baed5cc4521438adc9347a63dafb30eb0ad864459d2b8ca7136e1d44e407b6b1',
      '6487d14c77ed8b8469f07bb1760fee28481494258dbd3ec0ad2ff1f114444e40',
      'da1906b824a29cf8bf07a2fcf21482e4fe65824992d9632e83e5b8c39d9776e2',
    ],
  });
  const broadcasters = createDefaultBroadcasters({ config: mainnetCfg });
  const deliveryExecutor = new DirectL1DeliveryExecutor({
    config: mainnetCfg,
    wallets: solverWallets,
    broadcasters,
    chainStateProvider,
  });
  const clusterClientAdapter = {
    query: (q) => readFromHealthyNode(nodes, q, 8000),
    submit: (signedPayload) => submitToHealthyNode(nodes, signedPayload, signedPayload?.action || 'rfq_action'),
  };
  const solver = peersList.length > 0
    ? new FederatedSolverMesh({
        trader: solverId.traderId,
        secretKeyHex: solverId.secretKeyHex,
        label: `${cluster.clusterId || 'superdex'}-local-solver`,
        router,
        wallets: solverWallets,
        chainStateProvider,
        deliveryExecutor,
        clusters: [{
          clusterId: cluster.clusterId || 'superdex-local',
          webUrl: nodes[0]?.webUrl || null,
          endpoints: nodes.map((n) => n.wsUrl).filter(Boolean),
          quorumThreshold: cluster.quorumThreshold || nodes.length,
          isLocal: true,
          client: clusterClientAdapter,
        }],
        peerUrls: peersList,
        autoSourceOnShortfall: true,
        autoRebalanceAfterFill: Boolean(process.env.KRAKEN_API_KEY || process.env.BITRUE_API_KEY),
        pollUpstreamSettlement: true,
        withdrawSpotToL1: Boolean(process.env.KRAKEN_WITHDRAW_KEYS_JSON),
        localSolverPayoutMode: 'balance',
        minEdgeBps: 0,
        deliverBestNetOut: true,
        stateDir: OUT_DIR,
        walletFilePath: WALLETS_FILE,
        logger: (msg) => console.log(`  [federation-mesh] ${msg}`),
      })
    : new SuperDexJitSolver({
        config: mainnetCfg,
        trader: solverId.traderId,
        secretKeyHex: solverId.secretKeyHex,
        superdexClient: clusterClientAdapter,
        router,
        wallets: solverWallets,
        chainStateProvider,
        deliveryExecutor,
        autoSourceOnShortfall: true,
        autoRebalanceAfterFill: Boolean(process.env.KRAKEN_API_KEY || process.env.BITRUE_API_KEY),
        pollUpstreamSettlement: true,
        withdrawSpotToL1: Boolean(process.env.KRAKEN_WITHDRAW_KEYS_JSON),
        solverPayoutMode: 'balance',
        minEdgeBps: 0,
        deliverBestNetOut: true,
        logger: (msg) => console.log(`  [jit-solver] ${msg}`),
      });

  // Periodic signed solver heartbeat announcement to local Evernode web daemon(s) for /operator visibility
  let lastLocalAnnounceMs = 0;
  const announceLocalHeartbeat = async () => {
    const now = Date.now();
    if (now - lastLocalAnnounceMs < 60_000) return;
    lastLocalAnnounceMs = now;
    const signed = signFederationAnnouncement({
      clusterId: cluster.clusterId || null,
      label: `${cluster.clusterId || 'superdex'}-local-solver`,
      supportedAssets: Object.keys(mainnetCfg?.assets || {}),
      venues: ['xrpl_dex:XAH', 'xrpl_dex:XRP', 'near_1click', 'thorchain', 'jupiter', 'spot_orderbook'],
      minEdgeBps: 0,
      timestampMs: now,
    }, solverId.secretKeyHex);
    for (const n of nodes) {
      if (!n.webUrl) continue;
      await httpRequest(`${n.webUrl}/api/federation/announce`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(signed),
        timeoutMs: 6000,
      }).catch(() => {});
    }
  };

  const localWebUrls = nodes.map((n) => n.webUrl).filter(Boolean);
  const quotePeerUrls = [...new Set([...localWebUrls, ...peersList])];
  if (solver instanceof FederatedSolverMesh) {
    await solver.quoteResponder.init();
    solver.quoteResponder.setPeerUrls(quotePeerUrls);
    solver.startQuoteResponder();
    quoteResponder = solver.quoteResponder;
  } else if (quotePeerUrls.length > 0) {
    quoteResponder = new SolverQuoteResponder({
      secretKeyHex: solverId.secretKeyHex,
      router,
      peerUrls: quotePeerUrls,
      clusterId: cluster.clusterId || null,
      chainStateProvider,
      wallets: solverWallets,
      config: mainnetCfg,
      requireSpendableInventory: true,
      stateDir: OUT_DIR,
      walletFilePath: WALLETS_FILE,
      minEdgeBps: 0,
      logger: (msg) => console.log(`  [quote-responder] ${msg}`),
    });
    await quoteResponder.init();
    solver.quoteResponder = quoteResponder;
    quoteResponder.start();
  }

  if (quoteResponder && quoteResponder.isQuotingPaused()) {
    console.warn(
      `  [WARN] Solver quoting is PAUSED (${quoteResponder.pauseReason}): ${quoteResponder.pauseError || quoteResponder.reservationFilePath}. ` +
      'Existing locked swaps will continue settling; inspect or recover the reservation file before resuming quotes.'
    );
  }

  console.log(
    `  [jit-solver] Connected to ${nodes.length}/${nodes.length} Evernode validators · ` +
    `executable quote responder ${quoteResponder?.isQuotingPaused() ? 'PAUSED' : 'active'} (${quotePeerUrls.length} endpoint(s), lock=${path.basename(walletLock.lockFilePath)}) · ` +
    `polling open RFQ intents every ${Math.round(solverIntervalMs / 1000)}s (Press Ctrl+C to stop).`
  );
  process.on('SIGINT', stopAll);
  process.on('SIGTERM', stopAll);

  let cycleNum = 0;
  while (!stopped) {
    cycleNum += 1;
    try {
      await announceLocalHeartbeat();
      const report = await solver.runCycle({ dryRun: false });
      for (const act of report.actions || []) {
        if (act.status === 'delivery_submitted') {
          console.log(`  [jit-solver] Delivered ${act.intentId} via ${act.venue} -> tx=${act.deliveryTxid} (promised=${act.promisedAmountOut})`);
        } else if (act.status === 'skipped' && (cycleNum === 1 || cycleNum % 10 === 0)) {
          console.log(`  [jit-solver] Skipped ${act.intentId}: ${act.reason}`);
        }
      }
    } catch (err) {
      console.error(`  [jit-solver] Cycle #${cycleNum} warning: ${err?.message || err}`);
    }
    if (!stopped) await sleep(Math.max(3000, Number(solverIntervalMs || 12000)));
  }
  } finally {
    process.removeListener('SIGINT', stopAll);
    process.removeListener('SIGTERM', stopAll);
    stopAll();
  }
  return cluster;
}

async function retireOperatorXahauVault({
  nodes,
  xahVaultAddr,
  vaultSeed,
  xahVaultFlags = 0,
  rpcUrl = XAHAU_RPC_URL,
  networkId = 21337,
  feeDrops = '2000',
  outDir = OUT_DIR,
  pollIntervalMs = 1200,
  queryNodeStatusFn = undefined,
  retireMasterKeyFn = retireMasterKey,
  logger = console.log,
} = {}) {
  if (!Array.isArray(nodes) || nodes.length < 2) {
    throw new Error('retireOperatorXahauVault requires at least 2 active cluster nodes');
  }
  if (!xahVaultAddr) throw new Error('retireOperatorXahauVault requires xahVaultAddr');
  if (!vaultSeed) throw new Error('retireOperatorXahauVault requires vaultSeed');

  const proof = await retireMasterKeyFn({
    clusterNodes: nodes,
    chain: 'XAH',
    rpcUrl,
    masterSecret: vaultSeed,
    expectedVaultAccount: xahVaultAddr,
    networkId,
    feeDrops,
    outFile: outDir ? path.join(outDir, 'retire-master.xah.proof.json') : null,
    pollIntervalMs,
    ...(queryNodeStatusFn ? { queryNodeStatusFn } : {}),
    logger,
  });
  if (!proof || proof.lsfDisableMaster !== true) {
    throw new Error(`Xahau vault master-key retirement failed verification on ${xahVaultAddr}`);
  }
  return proof;
}

async function retireAndVerifyAllApplicableVaults({
  nodes,
  finalStatuses,
  configuredVaultAccounts = {},
  recoveryPubXHex = null,
  wallets = null,
  walletsFilePath = null,
  xahRpcUrl = XAHAU_RPC_URL,
  xrpRpcUrl = XRPL_RPC_URL,
  xlmHorizonUrl = STELLAR_HORIZON_URL,
  xlmPassphrase = STELLAR_PASSPHRASE,
  targetClusterSize = 2,
  outDir = OUT_DIR,
  pollIntervalMs = 1200,
  queryNodeStatusFn = undefined,
  retireMasterKeyFn = retireMasterKey,
  retireStellarMasterKeyFn = retireStellarMasterKey,
  logger = console.log,
} = {}) {
  // 1. Forbid any single-key Taproot CSV recovery leaf on BTC / LTC
  if (recoveryPubXHex != null && String(recoveryPubXHex).trim() !== '') {
    throw new Error(
      'Zero-operator-custody violation: single-key Taproot recoveryPubXHex is forbidden on mainnet vaults'
    );
  }

  // 2. Verify full cluster agreement on all 10 vault addresses and complete L1 signer sets
  if (!Array.isArray(nodes) || nodes.length < 2) {
    throw new Error('retireAndVerifyAllApplicableVaults requires at least 2 active cluster nodes');
  }
  if (!Array.isArray(finalStatuses) || finalStatuses.length !== nodes.length) {
    throw new Error('retireAndVerifyAllApplicableVaults requires finalStatuses from every validator node');
  }
  const minSigners = Math.max(2, Number(targetClusterSize || nodes.length));
  const refStatus = finalStatuses[0];
  const refVaults = refStatus?.vaultAddresses || {};
  for (const chain of ALL_VAULT_CHAINS) {
    if (!refVaults[chain] || typeof refVaults[chain] !== 'string') {
      throw new Error(`Missing cluster vault address for ${chain} after DKG lock`);
    }
  }
  const xrplSignersCount = refStatus?.signerList?.xrplSigners?.length || 0;
  const stellarSignersCount = refStatus?.signerList?.stellarSigners?.length || 0;
  if (xrplSignersCount < minSigners || stellarSignersCount < minSigners) {
    throw new Error(
      `Cannot retire vault master keys: insufficient cluster signers ` +
      `(xrpl=${xrplSignersCount}, stellar=${stellarSignersCount}, required>=${minSigners})`
    );
  }
  for (let i = 1; i < finalStatuses.length; i++) {
    const peerVaults = finalStatuses[i]?.vaultAddresses || {};
    for (const chain of ALL_VAULT_CHAINS) {
      if (peerVaults[chain] !== refVaults[chain]) {
        throw new Error(
          `Cluster vault address mismatch on ${chain} between validator #1 (${refVaults[chain]}) and validator #${i + 1} (${peerVaults[chain]})`
        );
      }
    }
  }

  // 3. Fail-closed master-key retirement on every configured MultiSign bootstrap vault (XAH, XRP, XLM)
  const retiredProofs = {};
  const scrubbedChains = [];

  const scrubBootstrapSecret = (chain, proof) => {
    const entry = wallets?.vaultBootstrap?.[chain];
    if (!entry) return;
    if (chain === 'XLM') {
      delete entry.privKeyHex;
      entry.privKeyHex = null;
    } else {
      delete entry.seed;
      entry.seed = null;
    }
    entry.masterKeyRetired = true;
    entry.retiredAt = proof?.retiredAt || new Date().toISOString();
    scrubbedChains.push(chain);
  };

  if (configuredVaultAccounts?.XAH) {
    if (refVaults.XAH !== configuredVaultAccounts.XAH) {
      throw new Error(`XAH vault mismatch: cluster=${refVaults.XAH}, configured=${configuredVaultAccounts.XAH}`);
    }
    const proof = await retireOperatorXahauVault({
      nodes,
      xahVaultAddr: configuredVaultAccounts.XAH,
      vaultSeed: wallets?.vaultBootstrap?.XAH?.seed,
      rpcUrl: xahRpcUrl,
      networkId: 21337,
      feeDrops: '2000',
      outDir,
      pollIntervalMs,
      queryNodeStatusFn,
      retireMasterKeyFn,
      logger,
    });
    retiredProofs.XAH = proof;
    scrubBootstrapSecret('XAH', proof);
  }

  if (configuredVaultAccounts?.XRP) {
    if (refVaults.XRP !== configuredVaultAccounts.XRP) {
      throw new Error(`XRP vault mismatch: cluster=${refVaults.XRP}, configured=${configuredVaultAccounts.XRP}`);
    }
    const xrpSeed = wallets?.vaultBootstrap?.XRP?.seed;
    if (!xrpSeed) {
      throw new Error(`Cannot retire XRP vault master key on ${configuredVaultAccounts.XRP}: missing bootstrap seed`);
    }
    const proof = await retireMasterKeyFn({
      clusterNodes: nodes,
      chain: 'XRP',
      rpcUrl: xrpRpcUrl,
      masterSecret: xrpSeed,
      expectedVaultAccount: configuredVaultAccounts.XRP,
      feeDrops: '2000',
      outFile: outDir ? path.join(outDir, 'retire-master.xrp.proof.json') : null,
      pollIntervalMs,
      ...(queryNodeStatusFn ? { queryNodeStatusFn } : {}),
      logger,
    });
    if (!proof || proof.lsfDisableMaster !== true) {
      throw new Error(`XRPL vault master-key retirement failed verification on ${configuredVaultAccounts.XRP}`);
    }
    retiredProofs.XRP = proof;
    scrubBootstrapSecret('XRP', proof);
  }

  if (configuredVaultAccounts?.XLM) {
    if (refVaults.XLM !== configuredVaultAccounts.XLM) {
      throw new Error(`XLM vault mismatch: cluster=${refVaults.XLM}, configured=${configuredVaultAccounts.XLM}`);
    }
    const xlmPrivHex = wallets?.vaultBootstrap?.XLM?.privKeyHex;
    if (!xlmPrivHex) {
      throw new Error(`Cannot retire XLM vault master key on ${configuredVaultAccounts.XLM}: missing bootstrap privKeyHex`);
    }
    const proof = await retireStellarMasterKeyFn({
      clusterNodes: nodes,
      horizonUrl: xlmHorizonUrl,
      masterPrivKeyHex: xlmPrivHex,
      expectedVaultAccount: configuredVaultAccounts.XLM,
      networkPassphrase: xlmPassphrase,
      outFile: outDir ? path.join(outDir, 'retire-master.xlm.proof.json') : null,
      pollIntervalMs,
      ...(queryNodeStatusFn ? { queryNodeStatusFn } : {}),
      logger,
    });
    if (!proof || proof.masterWeightAfter !== 0) {
      throw new Error(`Stellar vault master-key retirement failed verification on ${configuredVaultAccounts.XLM}`);
    }
    retiredProofs.XLM = proof;
    scrubBootstrapSecret('XLM', proof);
  }

  if (scrubbedChains.length > 0 && wallets && walletsFilePath) {
    writeJsonAtomic(walletsFilePath, wallets, 0o600);
  }

  // 4. Cross-chain zero-operator-custody audit across ALL 10 vault chains
  const operatorControlledAddresses = new Set();
  if (wallets?.tenant?.seed && wallets?.tenant?.address) {
    operatorControlledAddresses.add(wallets.tenant.address);
  }
  if (wallets?.trader?.XRP?.seed && wallets?.trader?.XRP?.address) {
    operatorControlledAddresses.add(wallets.trader.XRP.address);
  }
  if (wallets?.trader?.XLM?.privKeyHex && wallets?.trader?.XLM?.address) {
    operatorControlledAddresses.add(wallets.trader.XLM.address);
  }
  if (wallets?.trader?.BTC?.privKeyHex && wallets?.trader?.BTC?.address) {
    operatorControlledAddresses.add(wallets.trader.BTC.address);
  }
  if (wallets?.trader?.XMR?.spendPrivHex && wallets?.trader?.XMR?.address) {
    operatorControlledAddresses.add(wallets.trader.XMR.address);
  }
  for (const chain of ['XAH', 'XRP', 'XLM']) {
    const entry = wallets?.vaultBootstrap?.[chain];
    if (entry?.address && !retiredProofs[chain]) {
      operatorControlledAddresses.add(entry.address);
    }
  }

  const custodyModelByChain = {};
  for (const chain of ALL_VAULT_CHAINS) {
    const addr = refVaults[chain];
    if (operatorControlledAddresses.has(addr)) {
      throw new Error(
        `Zero-operator-custody violation on ${chain} vault (${addr}): matches unretired single-key operator wallet`
      );
    }
    if (retiredProofs[chain]) {
      custodyModelByChain[chain] = 'multisig_master_retired';
    } else if (configuredVaultAccounts?.[chain]) {
      throw new Error(`Configured MultiSign vault ${chain} (${addr}) lacks verified master-key retirement proof`);
    } else {
      custodyModelByChain[chain] = 'frost_dkg_masterless';
    }
  }
  custodyModelByChain.ZEC = 'direct_l1_solver_no_vault';
  custodyModelByChain.DASH = 'direct_l1_solver_no_vault';

  const retiredList = Object.keys(retiredProofs);
  const masterlessList = ALL_VAULT_CHAINS.filter((c) => custodyModelByChain[c] === 'frost_dkg_masterless');
  logger(
    `  [Vault Lock] All 10/10 chain vaults verified zero-operator-custody ` +
    `(retired=[${retiredList.join(', ') || 'none'}], masterlessFrost=[${masterlessList.join(', ')}], scrubbed=[${scrubbedChains.join(', ') || 'none'}])`
  );

  return {
    ok: true,
    retiredProofs,
    scrubbedChains,
    custodyModelByChain,
  };
}

const QUORUM_PROFILES = {
  canary: {
    profile: 'canary',
    clusterSize: 2,
    quorumThreshold: 2,
    hpThresholdPct: 80,
    label: '2-of-2 Canary (0 crash fault tolerance)',
  },
  standard: {
    profile: 'standard',
    clusterSize: 4,
    quorumThreshold: 3,
    hpThresholdPct: 75,
    label: '3-of-4 Standard BFT (f=1 fault tolerance, 3-ASN collusion bound)',
  },
  compact: {
    profile: 'compact',
    clusterSize: 5,
    quorumThreshold: 4,
    hpThresholdPct: 80,
    label: '4-of-5 Compact BFT (f=1 fault tolerance, 4-ASN collusion bound)',
  },
  sovereign: {
    profile: 'sovereign',
    clusterSize: 7,
    quorumThreshold: 5,
    hpThresholdPct: 72,
    label: '5-of-7 Sovereign BFT (f=2 fault tolerance, 5-ASN collusion bound)',
  },
  production: {
    profile: 'production',
    clusterSize: 10,
    quorumThreshold: 7,
    hpThresholdPct: 70,
    label: '7-of-10 Production BFT (f=3 fault tolerance, 7-ASN collusion bound)',
  },
};

function resolveQuorumProfile({ replicas = null, quorumProfile = 'production' } = {}) {
  const hasExplicitReplicas = replicas !== null && replicas !== undefined && Number.isFinite(Number(replicas)) && Number(replicas) > 0;
  if (hasExplicitReplicas) {
    const clusterSize = Math.max(2, Math.min(15, Math.floor(Number(replicas))));
    const quorumThreshold = clusterSize === 2 ? 2 : Math.floor((clusterSize * 2) / 3) + 1;
    const hpThresholdPct = clusterSize === 2 ? 80 : Math.ceil((quorumThreshold / clusterSize) * 100);
    const tier = clusterSize <= 2 ? 'canary' : (clusterSize <= 4 ? 'standard' : (clusterSize <= 6 ? 'compact' : (clusterSize <= 9 ? 'sovereign' : 'production')));
    return {
      profile: tier,
      clusterSize,
      quorumThreshold,
      hpThresholdPct,
      label: `${quorumThreshold}-of-${clusterSize} ${tier.toUpperCase()} BFT`,
    };
  }
  const key = String(quorumProfile || 'production').trim().toLowerCase();
  return { ...(QUORUM_PROFILES[key] || QUORUM_PROFILES.production) };
}

function computeQuorumSecurityPosture({ quorumSize = 10, quorumThreshold = 7, nodes = [] } = {}) {
  const n = Math.max(1, Number(quorumSize || (Array.isArray(nodes) ? nodes.length : 1) || 1));
  const t = Math.max(1, Math.min(n, Number(quorumThreshold || n)));
  const crashFaultTolerance = Math.max(0, n - t);
  const byzantineFaultTolerance = n >= 4 ? Math.floor((n - 1) / 3) : 0;
  const list = Array.isArray(nodes) ? nodes : [];
  const uniqueAsns = new Set(list.map((nd) => nd && nd.asn).filter(Boolean)).size;
  const uniqueSubnets = new Set(list.map((nd) => nd && nd.slash16).filter(Boolean)).size;
  const asnCountMap = new Map();
  const subnetCountMap = new Map();
  for (const nd of list) {
    const asn = nd && nd.asn ? String(nd.asn).trim().toUpperCase() : '';
    if (asn) asnCountMap.set(asn, (asnCountMap.get(asn) || 0) + 1);
    const s16 = nd && nd.slash16 ? String(nd.slash16).trim() : '';
    if (s16) subnetCountMap.set(s16, (subnetCountMap.get(s16) || 0) + 1);
  }
  const maxAsnConcentration = asnCountMap.size > 0 ? Math.max(...asnCountMap.values()) : 0;
  const maxSubnetConcentration = subnetCountMap.size > 0 ? Math.max(...subnetCountMap.values()) : 0;
  const maxAllowedPerAsn = n >= 8 ? 2 : 1;
  const subnetCheckOk =
    uniqueSubnets === 0 ||
    (maxSubnetConcentration <= maxAllowedPerAsn && uniqueSubnets >= Math.min(list.length, Math.ceil(n / maxAllowedPerAsn)));
  const asnDiverse = list.length === 0
    ? true
    : (
        maxAsnConcentration > 0 &&
        maxAsnConcentration <= maxAllowedPerAsn &&
        uniqueAsns >= Math.min(list.length, Math.ceil(n / maxAllowedPerAsn)) &&
        subnetCheckOk
      );
  const tier = n <= 2 ? 'canary' : (n <= 4 ? 'standard' : (n <= 6 ? 'compact' : (n <= 9 ? 'sovereign' : 'production')));
  const productionGrade = n >= 4 && t >= 3 && crashFaultTolerance >= 1;
  const recommendation = !productionGrade
    ? 'Canary quorum has 0 crash fault tolerance (1 offline host halts consensus). Upgrade to 7-of-10 (--quorum-profile production) for production BFT.'
    : (n >= 10
      ? (list.length > 0 && uniqueSubnets > 0
        ? `Production 7-of-10 BFT active (tolerates 3 simultaneous validator failures across ${uniqueAsns} BGP ASNs / ${uniqueSubnets} distinct /16 subnets).`
        : 'Production 7-of-10 BFT active (tolerates 3 simultaneous validator failures across 10 distinct BGP ASNs).')
      : (n >= 7
        ? 'Sovereign 5-of-7 BFT active (tolerates 2 simultaneous validator failures). Upgrade to 7-of-10 (--quorum-profile production) for f=3 fault tolerance.'
        : 'Compact/Standard BFT active (f=1 fault tolerance). Upgrade to 7-of-10 (--quorum-profile production) for f=3 fault tolerance and 7-ASN collusion bound.'));
  return {
    quorumSize: n,
    quorumThreshold: t,
    crashFaultTolerance,
    byzantineFaultTolerance,
    uniqueAsns,
    uniqueSubnets,
    asnDiverse,
    tier,
    productionGrade,
    recommendation,
  };
}

async function spinupEvernode({
  replicas = null,
  quorumProfile = 'production',
  moments = 2,
  feeBps = 25,
  domain = null,
  cloudflareToken = process.env.CLOUDFLARE_API_TOKEN || null,
  cloudflareZoneId = process.env.CLOUDFLARE_ZONE_ID || null,
  skipDnsCheck = false,
  showOperatorToken = false,
  deployOnly = false,
  solverOnly = false,
  teardown = false,
  federationPeers = [],
  solverIntervalMs = 12000,
  minEvrTarget = 0.055,
} = {}) {
  if (teardown) {
    await teardownActiveCluster();
    return { tornDown: true };
  }
  if (solverOnly) {
    if (!fs.existsSync(ACTIVE_CLUSTER_FILE)) {
      throw new Error(`No cluster manifest found at ${ACTIVE_CLUSTER_FILE}. Run \`npm run up -- --mode evernode\` first.`);
    }
    const savedCluster = JSON.parse(fs.readFileSync(ACTIVE_CLUSTER_FILE, 'utf8'));
    const { wallets } = await ensureAllChainWallets();
    const mainnetCfg = JSON.parse(fs.readFileSync(MAINNET_CONFIG_PATH, 'utf8'));
    mainnetCfg.quorumThreshold = savedCluster.quorumThreshold || 7;
    mainnetCfg.quorumSize = savedCluster.quorumSize || (savedCluster.nodes || []).length || 10;
    mainnetCfg.rfqProtocolFeeBps = Number(feeBps || 25);
    return runAutonomousJitSolver({ cluster: savedCluster, wallets, mainnetCfg, feeBps, solverIntervalMs, federationPeers });
  }

  const resolvedQuorum = resolveQuorumProfile({ replicas, quorumProfile });
  const targetClusterSize = resolvedQuorum.clusterSize;
  const targetQuorum = resolvedQuorum.quorumThreshold;
  const targetThresholdPct = resolvedQuorum.hpThresholdPct;
  const targetMoments = Math.max(1, Math.min(12, Number(moments || 2)));
  const customDomain = domain ? normalizeAndValidateCustomDomain(domain) : null;

  console.log('========================================================================');
  console.log('  SUPERDEX — All-in-One Evernode Mainnet Spin-Up (Zero-Prefund + UI)');
  console.log(`  Quorum Profile: ${resolvedQuorum.label}`);
  if (customDomain) {
    console.log(`  Cluster Domain: https://${customDomain}/ (--domain--${customDomain} round-robin)`);
  }
  console.log('========================================================================');
  if (resolvedQuorum.profile === 'canary') {
    console.log('  [Security Notice] 2-of-2 canary mode has 0 crash fault tolerance (1 offline host halts consensus).');
    console.log('                    Use default `--quorum-profile production` (7-of-10) or `sovereign` (5-of-7) for production.');
  }

  const { wallets, created } = await ensureAllChainWallets();
  const ownerKeys = (wallets.hpOwner?.publicKeyHex && wallets.hpOwner?.privateKeyHex && wallets.hpOwner?.rawPrivHex)
    ? wallets.hpOwner
    : generateHpOwnerKeypair();

  if (customDomain && !cloudflareToken && !skipDnsCheck) {
    const txtCheck = await verifyCustomDomainTxtAuthorization(customDomain, ownerKeys.publicKeyHex);
    if (!txtCheck.ok) {
      console.log(`\n[DNS Setup Required] Authorize your custom round-robin cluster domain (${customDomain}):`);
      console.log(`  1. Add a DNS TXT record on "${customDomain}" containing your persistent INSTANCE_PUBKEY:`);
      console.log(`       Type : TXT`);
      console.log(`       Name : ${customDomain}`);
      console.log(`       Value: ${ownerKeys.publicKeyHex}`);
      console.log('  2. Optional (100% automatic 10-host round-robin A + _acme-challenge NS sync):');
      console.log('       Export CLOUDFLARE_API_TOKEN=<zone-dns-edit-token> and re-run with --domain ' + customDomain);
      console.log('     Or after setting the TXT record manually, re-run (or pass --skip-dns-check while propagating):');
      console.log(`       npm run up -- --mode evernode --domain ${customDomain}\n`);
      return {
        needsDnsAuthorization: true,
        domain: customDomain,
        instancePubKeyTxt: ownerKeys.publicKeyHex,
      };
    }
    console.log(`[Phase 0] Verified DNS TXT authorization for ${customDomain} (INSTANCE_PUBKEY matched).`);
  }
  const minRequiredXah = Number((1.0 + 0.2 * (1 + targetClusterSize) + 0.05).toFixed(4));
  const recommendedXah = Math.max(4, Math.ceil(minRequiredXah + 2));
  let xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });

  if (created || !xahTenant.exists || xahTenant.balance < minRequiredXah) {
    console.log('\n[Setup Required] Fund your single Xahau Mainnet operator address:');
    console.log(`  Xahau Mainnet Address : ${wallets.tenant.address}`);
    console.log(`  Current Balance       : ${xahTenant.balance.toFixed(6)} XAH | ${xahTenant.lineBalanceStr} EVR`);
    console.log(`  Minimum Required      : >= ${minRequiredXah} XAH (recommended: ${recommendedXah} XAH for ${targetQuorum}-of-${targetClusterSize}; EVR is bought automatically on Xahau DEX)`);
    console.log(`  Zero Vault Pre-Fund   : BTC, XMR, SOL, ADA, XRP, XLM, LTC, ALGO, NEAR, ZEC & DASH require $0 pre-funded vaults!`);
    console.log('\nOnce funded, re-run:');
    console.log('  npm run up -- --mode evernode\n');
    return { needsFunding: true, xahauAddress: wallets.tenant.address };
  }

  // 1. Clean orphaned partial leases & URITokens + ensure EVR trustline + ensure Xahau entry vault
  if (fs.existsSync(ACTIVE_CLUSTER_FILE)) {
    try {
      const priorCluster = JSON.parse(fs.readFileSync(ACTIVE_CLUSTER_FILE, 'utf8'));
      if (priorCluster && priorCluster.clusterLocked !== true && Array.isArray(priorCluster.nodes) && priorCluster.nodes.length > 0) {
        console.log(`[Phase 0] Cleaning up ${priorCluster.nodes.length} partial lease(s) from prior incomplete spin-up...`);
        await teardownActiveCluster().catch(() => {});
        try { fs.rmSync(ACTIVE_CLUSTER_FILE, { force: true }); } catch { /* ignore */ }
        xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
      }
    } catch {
      // ignore unreadable cluster manifest
    }
  }
  const burnedPrior = await burnLingeringUriTokens(wallets);
  if (burnedPrior.length > 0) {
    console.log(`[Phase 0] Burned ${burnedPrior.length} lingering URIToken(s) to reclaim XAH reserve.`);
    await sleep(2500);
    xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
  }

  if (!xahTenant.hasLine) {
    console.log('[Phase 0] Setting EVR trustline on Xahau operator wallet...');
    const tsTx = buildXrplTrustSet({
      account: wallets.tenant.address,
      currency: 'EVR',
      issuer: EVR_ISSUER,
      limitValue: '1000000000',
      feeDrops: '50',
      sequence: xahTenant.sequence,
      networkId: 21337,
    });
    await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(tsTx, wallets.tenant.seed));
    xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
  }

  let xahVaultAddr = wallets.vaultBootstrap.XAH.address;
  let xahVaultInfo = await queryXrplAccount(XAHAU_RPC_URL, xahVaultAddr, { peer: EVR_ISSUER, currency: 'EVR' });
  const xahRot = rotateRetiredVaultBootstrapIfNeeded(
    wallets,
    'XAH',
    xahVaultInfo.exists && (xahVaultInfo.flags & LSF_DISABLE_MASTER) !== 0,
    { walletsFilePath: WALLETS_FILE }
  );
  if (xahRot.rotated) {
    console.log(`[Phase 0] Rotated previously retired Xahau vault (${xahRot.previousAddress}) -> fresh vault ${xahRot.wallet.address}`);
    xahVaultAddr = xahRot.wallet.address;
    xahVaultInfo = await queryXrplAccount(XAHAU_RPC_URL, xahVaultAddr, { peer: EVR_ISSUER, currency: 'EVR' });
  }
  if (!xahVaultInfo.exists || !xahVaultInfo.hasLine) {
    if (xahTenant.balance < minRequiredXah + 1.55) {
      throw new Error(
        `First-time Xahau vault bootstrap (${xahVaultAddr}) requires >= ${(minRequiredXah + 1.55).toFixed(2)} XAH on ${wallets.tenant.address} (have ${xahTenant.balance.toFixed(4)} XAH)`
      );
    }
    console.log(`[Phase 0] Activating Xahau entry vault ${xahVaultAddr} via atomic XLS-55d Remit (1.50 XAH reserve for SignerList + EVR)...`);
    // Ensure tiny EVR exists first to seed the vault trustline atomically
    if (xahTenant.lineBalance < 0.005) {
      const buyTiny = buildXrplOfferCreate({
        account: wallets.tenant.address,
        takerPays: { currency: 'EVR', issuer: EVR_ISSUER, value: '0.01' },
        takerGets: '80000',
        flags: TF_IMMEDIATE_OR_CANCEL,
        feeDrops: '50',
        sequence: xahTenant.sequence,
        networkId: 21337,
      });
      await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(buyTiny, wallets.tenant.seed));
      xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
    }
    const actVaultTx = buildXahauRemit({
      account: wallets.tenant.address,
      destination: xahVaultAddr,
      amounts: ['300000', { currency: 'EVR', issuer: EVR_ISSUER, value: '0.001' }],
      feeDrops: '200',
      sequence: xahTenant.sequence,
      networkId: 21337,
    });
    await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(actVaultTx, wallets.tenant.seed));
    xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
    xahVaultInfo = await queryXrplAccount(XAHAU_RPC_URL, xahVaultAddr, { peer: EVR_ISSUER, currency: 'EVR' });
  }
  if (xahVaultInfo.exists && xahVaultInfo.balance < 1.48) {
    const topUpDrops = String(Math.max(50_000, Math.ceil((1.50 - xahVaultInfo.balance) * 1e6)));
    const topUpXah = Number(topUpDrops) / 1e6;
    if (xahTenant.balance - topUpXah < minRequiredXah) {
      throw new Error(
        `Xahau vault ${xahVaultAddr} holds ${xahVaultInfo.balance.toFixed(4)} XAH (< 1.50 XAH needed for SignerListSet + asfDisableMaster), ` +
        `and operator wallet ${wallets.tenant.address} (${xahTenant.balance.toFixed(4)} XAH) needs >= ${(minRequiredXah + topUpXah).toFixed(4)} XAH`
      );
    }
    console.log(`[Phase 0] Topping up Xahau vault ${xahVaultAddr} (+${topUpXah.toFixed(4)} XAH -> 1.50 XAH for MultiSign reserve)...`);
    const topUpTx = buildXrplPayment({
      account: wallets.tenant.address,
      destination: xahVaultAddr,
      amount: topUpDrops,
      feeDrops: '50',
      sequence: xahTenant.sequence,
      networkId: 21337,
      memoText: 'SDEX:VAULT_RESERVE',
    });
    await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(topUpTx, wallets.tenant.seed));
    xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
    xahVaultInfo = await queryXrplAccount(XAHAU_RPC_URL, xahVaultAddr, { peer: EVR_ISSUER, currency: 'EVR' });
  }
  if (xahVaultInfo.exists && (xahVaultInfo.flags & LSF_DISABLE_MASTER) === 0 && (!xahVaultInfo.hasLine || Number(xahVaultInfo.lineLimit || 0) < 1_000_000)) {
    console.log(`[Phase 0] Authorizing EVR trustline limit (1B EVR) on Xahau vault ${xahVaultAddr} before master-key retirement...`);
    const vaultEvrLineTx = buildXrplTrustSet({
      account: xahVaultAddr,
      currency: 'EVR',
      issuer: EVR_ISSUER,
      limitValue: '1000000000',
      feeDrops: '50',
      sequence: xahVaultInfo.sequence,
      networkId: 21337,
    });
    await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(vaultEvrLineTx, wallets.vaultBootstrap.XAH.seed));
    xahVaultInfo = await queryXrplAccount(XAHAU_RPC_URL, xahVaultAddr, { peer: EVR_ISSUER, currency: 'EVR' });
  }

  // Probe optional funded MultiSign bootstrap vaults for XRP & XLM; when unfunded ($0 default),
  // omit them from configuredVaultAccounts so the cluster derives born-masterless ed25519_FROST vaults!
  let xrpVaultInfo = await queryXrplAccount(
    XRPL_RPC_URL,
    wallets.vaultBootstrap.XRP.address,
    { peer: RLUSD_ISSUER, currency: RLUSD_HEX }
  ).catch(() => ({ exists: false, balance: 0, flags: 0, sequence: 0, hasLine: false, lineLimit: 0 }));
  const xrpRot = rotateRetiredVaultBootstrapIfNeeded(
    wallets,
    'XRP',
    xrpVaultInfo.exists && (xrpVaultInfo.flags & LSF_DISABLE_MASTER) !== 0,
    { walletsFilePath: WALLETS_FILE }
  );
  if (xrpRot.rotated) {
    console.log(`[Phase 0] Rotated previously retired XRPL vault (${xrpRot.previousAddress}) -> fresh bootstrap ${xrpRot.wallet.address}`);
    xrpVaultInfo = { exists: false, balance: 0, flags: 0, sequence: 0, hasLine: false, lineLimit: 0 };
  }
  let xrpBootstrapActive = Boolean(xrpVaultInfo.exists && xrpVaultInfo.balance >= 1.50);
  if (xrpBootstrapActive && (!xrpVaultInfo.hasLine || Number(xrpVaultInfo.lineLimit || 0) < 1_000_000)) {
    console.log(`[Phase 0] Setting RLUSD trustline on funded XRPL vault ${wallets.vaultBootstrap.XRP.address} before master-key retirement...`);
    const rlusdTx = buildXrplTrustSet({
      account: wallets.vaultBootstrap.XRP.address,
      currency: RLUSD_HEX,
      issuer: RLUSD_ISSUER,
      limitValue: '1000000000',
      feeDrops: '50',
      sequence: xrpVaultInfo.sequence,
    });
    await submitAndWaitXrplTx(XRPL_RPC_URL, 'XRP', signXrplSingleSigAny(rlusdTx, wallets.vaultBootstrap.XRP.seed));
  }

  let xlmVaultInfo = await queryStellarAccount(STELLAR_HORIZON_URL, wallets.vaultBootstrap.XLM.address);
  const xlmRot = rotateRetiredVaultBootstrapIfNeeded(
    wallets,
    'XLM',
    xlmVaultInfo.exists && xlmVaultInfo.masterWeight === 0,
    { walletsFilePath: WALLETS_FILE }
  );
  if (xlmRot.rotated) {
    console.log(`[Phase 0] Rotated previously retired Stellar vault (${xlmRot.previousAddress}) -> fresh bootstrap ${xlmRot.wallet.address}`);
    xlmVaultInfo = { exists: false, balance: 0, stroops: 0n, sequence: 0n, signers: [], thresholds: null, hasUsdcLine: false, masterWeight: 1 };
  }
  const minXlmReserveForMultisig = (3 + targetClusterSize) * 0.5 + 0.15;
  let xlmBootstrapActive = Boolean(xlmVaultInfo.exists && xlmVaultInfo.balance >= minXlmReserveForMultisig);
  if (xlmBootstrapActive && !xlmVaultInfo.hasUsdcLine) {
    console.log(`[Phase 0] Setting USDC trustline on funded Stellar vault ${wallets.vaultBootstrap.XLM.address} before master-key retirement...`);
    const ctXdr = buildStellarChangeTrustTx({
      source: wallets.vaultBootstrap.XLM.address,
      asset: { code: 'USDC', issuer: USDC_XLM_ISSUER },
      feeStroops: 200,
      sequence: xlmVaultInfo.sequence + 1n,
    });
    const privBuf = Buffer.from(wallets.vaultBootstrap.XLM.privKeyHex, 'hex');
    const ctSig = signStellarTx(ctXdr, privBuf, STELLAR_PASSPHRASE);
    const ctEnv = attachStellarSignatures(ctXdr, [ctSig]);
    const ctHash = computeStellarTxHash(ctXdr, STELLAR_PASSPHRASE).toString('hex');
    const xlmAdapter = new StellarHorizonAdapter({
      horizonUrl: STELLAR_HORIZON_URL,
      vaultAccount: wallets.vaultBootstrap.XLM.address,
      networkPassphrase: STELLAR_PASSPHRASE,
      timeoutMs: 20000,
    });
    const ctSub = await xlmAdapter.submitEnvelope(ctEnv, ctHash);
    if (!ctSub.ok) {
      throw new Error(`Stellar USDC ChangeTrust failed on ${wallets.vaultBootstrap.XLM.address}: ${ctSub.error}`);
    }
  }
  const configuredVaultAccounts = {
    XAH: xahVaultAddr,
    ...(xrpBootstrapActive ? { XRP: wallets.vaultBootstrap.XRP.address } : {}),
    ...(xlmBootstrapActive ? { XLM: wallets.vaultBootstrap.XLM.address } : {}),
  };

  // Auto-buy EVR on Xahau Mainnet Native DEX if needed while preserving XLS-55d Remit XAH headroom
  const targetEvr = Math.max(Number(minEvrTarget || 0.055), Number((targetClusterSize * targetMoments * 0.0055).toFixed(4)));
  const reserveFloorXah = 1.0 + 0.2 * (1 + targetClusterSize);
  const freeXah = Math.max(0, xahTenant.balance - reserveFloorXah - 0.02);
  const minLeaseEvr = Math.max(0.015, targetClusterSize * targetMoments * 0.003);
  if ((xahTenant.lineBalance < minLeaseEvr && freeXah > 0.05) || (xahTenant.lineBalance < targetEvr && freeXah > 1.85)) {
    const deficitEvr = Number(Math.min(targetEvr - xahTenant.lineBalance, Math.max(0.004, (freeXah * 0.22) / 5.0)).toFixed(6));
    if (deficitEvr >= 0.001) {
      const maxXahDrops = String(Math.floor(Math.min(freeXah * 0.45, deficitEvr * 6.5) * 1e6));
      console.log(`[Phase 0] Buying ${deficitEvr} EVR on Xahau Mainnet Native DEX (max ${(Number(maxXahDrops) / 1e6).toFixed(4)} XAH)...`);
      const buyEvrTx = buildXrplOfferCreate({
        account: wallets.tenant.address,
        takerPays: { currency: 'EVR', issuer: EVR_ISSUER, value: String(deficitEvr) },
        takerGets: maxXahDrops,
        flags: TF_IMMEDIATE_OR_CANCEL,
        feeDrops: '50',
        sequence: xahTenant.sequence,
        networkId: 21337,
      });
      const buyRes = await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(buyEvrTx, wallets.tenant.seed));
      xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
      console.log(`  [OK] Xahau DEX OfferCreate ${buyRes.txHash} -> ${xahTenant.balance.toFixed(6)} XAH | ${xahTenant.lineBalanceStr} EVR`);
    }
  }
  console.log(`[Phase 0] Operator ${wallets.tenant.address}: ${xahTenant.balance.toFixed(6)} XAH | ${xahTenant.lineBalanceStr} EVR | Vault ${xahVaultAddr}`);

  // 2. Discover & lease BGP-ASN-diverse Safe Enclave hosts with CA-trusted TLS + gp_tcp_port
  console.log(`\n[Phase 1] Discovering & leasing ${targetClusterSize} ASN-diverse evrPanel Safe Enclave hosts (${targetMoments} moments each)...`);
  let evrPanelDir = new Map();
  for (let attempt = 1; attempt <= 3; attempt++) {
    evrPanelDir = await fetchVerifiedEvrPanelDirectory().catch(() => new Map());
    if (evrPanelDir.size > 0) break;
    await sleep(2500);
  }
  const dirList = [...evrPanelDir.values()].filter(
    (h) => h.domain && h.resolvedIp && h.asnNumber && h.availableInstances > 0 && /^(3\.|2\.99)/.test(String(h.evrPanelVersion || ''))
  );
  const badAsns = new Set(['AS5617', 'AS11525', 'AS400427']);
  const badIps = new Set();
  const envExcludes = String(process.env.SUPERDEX_EXCLUDE_HOSTS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const isExcludedHost = (h) =>
    badIps.has(h.ip) ||
    envExcludes.some((ex) => String(h.domain || '').toLowerCase().includes(ex) || String(h.ip || '').includes(ex));

  const fleetBlacklist = createFleetDiscoveryBlacklist({
    initialDomains: process.env.SUPERDEX_ALLOW_BROKEN_DOMAINS === '1' ? [] : DEFAULT_KNOWN_BROKEN_DOMAINS,
  });

  const prioritized = dirList
    .map((h) => ({
      address: h.address,
      domain: h.domain,
      ip: h.resolvedIp,
      asn: h.asnNumber,
      countryCode: h.countryCode || '--',
      evrPanelVersion: String(h.evrPanelVersion || ''),
      isV31: String(h.evrPanelVersion || '').startsWith('3.'),
      clusterable: h.clusterable === 1,
      freeSlots: h.availableInstances,
      activeInstances: Math.max(0, Number(h.activeInstances || 0)),
      leaseEvr: Number(h.leaseAmount || 0.01),
      slash16: h.resolvedIp.split('.').slice(0, 2).join('.'),
      rootDomain: extractRegistrableDomain(h.domain),
    }))
    .sort(
      (a, b) =>
        (badAsns.has(a.asn) ? 1 : 0) - (badAsns.has(b.asn) ? 1 : 0) ||
        a.leaseEvr - b.leaseEvr ||
        (b.isV31 ? 1 : 0) - (a.isV31 ? 1 : 0) ||
        (a.freeSlots < 3 ? 0 : 1) - (b.freeSlots < 3 ? 0 : 1) ||
        b.freeSlots - a.freeSlots
    );

  const perAsnCount = new Map();
  const perDomainCount = new Map();
  const shortlist = [];
  for (const h of prioritized) {
    if (isExcludedHost(h) || fleetBlacklist.isBlocked(h).blocked) continue;
    const asnCount = perAsnCount.get(h.asn) || 0;
    const domCount = h.rootDomain ? (perDomainCount.get(h.rootDomain) || 0) : 0;
    if (asnCount >= 8 || (h.rootDomain && domCount >= 3)) continue;
    perAsnCount.set(h.asn, asnCount + 1);
    if (h.rootDomain) perDomainCount.set(h.rootDomain, domCount + 1);
    shortlist.push(h);
  }

  const enrichedHosts = [];
  for (let i = 0; i < shortlist.length; i += 12) {
    const batch = shortlist.slice(i, i + 12);
    const checked = await Promise.all(
      batch.map(async (h) => {
        try {
          const [res, apiProbe] = await Promise.all([
            jsonRpcPost(XAHAU_RPC_URL, 'account_objects', {
              account: h.address,
              type: 'uri_token',
              limit: 50,
              ledger_index: 'validated',
            }, 6000),
            (async () => {
              const tApi0 = Date.now();
              const r = await httpRequest(`https://${h.domain}/api`, {
                method: 'GET',
                timeoutMs: 5000,
                rejectUnauthorized: false,
              }).catch(() => null);
              return { res: r, latencyMs: Date.now() - tApi0 };
            })(),
          ]);
          const apiRes = apiProbe.res;
          const apiLatencyMs = apiProbe.latencyMs;
          const apiOk = Boolean(apiRes && apiRes.statusCode >= 200 && apiRes.statusCode < 300 && apiLatencyMs <= 4500);
          let apiJson = null;
          if (apiOk) {
            try {
              apiJson = JSON.parse(apiRes.text || '{}');
            } catch {
              apiJson = null;
            }
          }
          const activeInstances = Math.max(Number(h.activeInstances || 0), Number(apiJson?.activeInstances || 0));
          const offers = (res.account_objects || []).filter(
            (o) => o.Owner === h.address && o.Amount !== undefined && o.Amount !== null && !o.Destination && typeof o.Amount === 'object' && o.Amount.currency === 'EVR'
          );
          const minEvr = offers.length > 0 ? Number(offers[0].Amount.value) : 0.01;
          let preTls = { ok: true, stage: 'skipped', sashimonoVerified: false, inconclusive: true, reason: null };
          if (apiOk && offers.length > 0) {
            preTls = await probeCandidatePreLeaseTls({ ...h, activeInstances });
            if (!preTls.ok) {
              fleetBlacklist.blacklistFleet(h, `pre_lease_${preTls.stage}:${preTls.reason}`, {
                includeDomain: true,
                includeAsn: preTls.stage === 'sashimono_user_port',
              });
            }
          }
          return {
            ...h,
            activeInstances,
            openOffers: offers.length,
            leaseEvr: minEvr,
            apiOk,
            apiLatencyMs,
            preLeaseTlsOk: preTls.ok,
            preLeaseTlsStage: preTls.stage,
            preLeaseSashimonoTlsVerified: Boolean(preTls.sashimonoVerified),
          };
        } catch {
          return {
            ...h,
            openOffers: 0,
            apiOk: false,
            apiLatencyMs: 9999,
            preLeaseTlsOk: false,
            preLeaseTlsStage: 'error',
            preLeaseSashimonoTlsVerified: false,
          };
        }
      })
    );
    enrichedHosts.push(...checked);
  }

  const preTlsRejected = enrichedHosts.filter((h) => h.preLeaseTlsOk === false && h.apiOk === true);
  if (preTlsRejected.length > 0) {
    console.log(
      `  [Phase 1] Free pre-lease TLS check excluded ${preTlsRejected.length} candidate(s) at 0 EVR cost` +
      ` (domains=[${[...fleetBlacklist.domains].join(', ') || 'none'}], asns=[${[...fleetBlacklist.asns].join(', ') || 'none'}])`
    );
  }

  const maxLeasePerHost = Math.max(0.001, Math.min(0.01, xahTenant.lineBalance / targetMoments));
  const affordable = enrichedHosts.filter(
    (h) =>
      h.openOffers > 0 &&
      h.apiOk === true &&
      h.preLeaseTlsOk !== false &&
      !isExcludedHost(h) &&
      !fleetBlacklist.isBlocked(h).blocked &&
      Number(h.leaseEvr || 0) <= maxLeasePerHost
  );
  const v31Candidates = affordable
    .filter((h) => h.isV31)
    .sort(
      (a, b) =>
        (badAsns.has(a.asn) ? 1 : 0) - (badAsns.has(b.asn) ? 1 : 0) ||
        a.leaseEvr - b.leaseEvr ||
        (b.preLeaseSashimonoTlsVerified ? 1 : 0) - (a.preLeaseSashimonoTlsVerified ? 1 : 0) ||
        a.apiLatencyMs - b.apiLatencyMs ||
        b.openOffers - a.openOffers
    );
  const v299Candidates = affordable
    .filter((h) => !h.isV31)
    .sort(
      (a, b) =>
        (badAsns.has(a.asn) ? 1 : 0) - (badAsns.has(b.asn) ? 1 : 0) ||
        a.leaseEvr - b.leaseEvr ||
        (b.preLeaseSashimonoTlsVerified ? 1 : 0) - (a.preLeaseSashimonoTlsVerified ? 1 : 0) ||
        a.apiLatencyMs - b.apiLatencyMs ||
        (b.clusterable ? 1 : 0) - (a.clusterable ? 1 : 0) ||
        b.openOffers - a.openOffers
    );
  const queue = v299Candidates.length > 0
    ? [v299Candidates[0], ...v31Candidates, ...v299Candidates.slice(1)]
    : [...v31Candidates];
  console.log(`  Found ${v31Candidates.length} evrPanel v3.1 + ${v299Candidates.length} evrPanel 2.99x Safe Enclave candidates (<= ${maxLeasePerHost.toFixed(4)} EVR/moment)`);

  const evernode = loadEvernodeClient();
  await evernode.Defaults.useNetwork('mainnet');
  const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
  await xrplApi.connect();
  evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
  const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });

  const clusterId = `superdex-mainnet-${crypto.randomBytes(3).toString('hex')}`;
  const sharedContractId = crypto.randomUUID();
  const nodes = [];
  let cumulativeEvrSpent = 0;

  if (customDomain && cloudflareToken) {
    const preStageNodes = queue.slice(0, targetClusterSize);
    if (preStageNodes.length > 0) {
      console.log(`  [Phase 1] Pre-staging Cloudflare round-robin DNS (TXT + A + _acme-challenge NS) for ${customDomain}...`);
      await syncCloudflareClusterDns({
        domain: customDomain,
        ownerPublicKeyHex: ownerKeys.publicKeyHex,
        nodes: preStageNodes,
        apiToken: cloudflareToken,
        zoneId: cloudflareZoneId,
      });
      await sleep(3000);
    }
  }

  const saveCluster = (extra = {}) => {
    const doc = {
      createdAt: new Date().toISOString(),
      clusterId,
      network: 'mainnet',
      contractId: sharedContractId,
      ownerPublicKey: ownerKeys.publicKeyHex,
      customDomain: customDomain || null,
      quorumThreshold: targetQuorum,
      quorumSize: targetClusterSize,
      xahauVaultAddress: xahVaultAddr,
      nodes,
      cumulativeEvrSpent,
      ...extra,
    };
    writeJsonAtomic(ACTIVE_CLUSTER_FILE, doc, 0o600);
    return doc;
  };

  try {
    await tenant.connect();
    await tenant.prepareAccount();

    const usedAddresses = new Set();
    const ipCounts = new Map();
    const slash16Counts = new Map();
    const domainCounts = new Map();
    const asnCounts = new Map();
    const inboundVerified = new Set();
    const addUsed = (n) => {
      const addr = String(n.hostAddress || n.address || '').trim();
      if (addr) usedAddresses.add(addr);
      if (n.ip) ipCounts.set(n.ip, (ipCounts.get(n.ip) || 0) + 1);
      if (n.slash16) slash16Counts.set(n.slash16, (slash16Counts.get(n.slash16) || 0) + 1);
      if (n.rootDomain) domainCounts.set(n.rootDomain, (domainCounts.get(n.rootDomain) || 0) + 1);
      const asn = String(n.asn || '').trim().toUpperCase();
      if (asn) asnCounts.set(asn, (asnCounts.get(asn) || 0) + 1);
    };
    const removeUsed = (n) => {
      const addr = String(n.hostAddress || n.address || '').trim();
      if (addr) usedAddresses.delete(addr);
      if (n.ip) {
        const nextIp = (ipCounts.get(n.ip) || 0) - 1;
        if (nextIp <= 0) ipCounts.delete(n.ip);
        else ipCounts.set(n.ip, nextIp);
      }
      if (n.slash16) {
        const nextS16 = (slash16Counts.get(n.slash16) || 0) - 1;
        if (nextS16 <= 0) slash16Counts.delete(n.slash16);
        else slash16Counts.set(n.slash16, nextS16);
      }
      if (n.rootDomain) {
        const nextDom = (domainCounts.get(n.rootDomain) || 0) - 1;
        if (nextDom <= 0) domainCounts.delete(n.rootDomain);
        else domainCounts.set(n.rootDomain, nextDom);
      }
      const asn = String(n.asn || '').trim().toUpperCase();
      if (asn) {
        const next = (asnCounts.get(asn) || 0) - 1;
        if (next <= 0) asnCounts.delete(asn);
        else asnCounts.set(asn, next);
      }
    };

    const maxDiversityCap = targetClusterSize >= 8 ? Math.min(2, Math.max(1, targetQuorum - 1)) : 1;
    const diversityPasses = maxDiversityCap > 1
      ? [
          { pass: 1, maxPerAsn: 1, maxPerSlash16: 1, maxPerDomain: 1, maxPerIp: 1 },
          { pass: 2, maxPerAsn: maxDiversityCap, maxPerSlash16: 1, maxPerDomain: 1, maxPerIp: 1 },
          { pass: 3, maxPerAsn: maxDiversityCap, maxPerSlash16: maxDiversityCap, maxPerDomain: 1, maxPerIp: 1 },
          { pass: 4, maxPerAsn: maxDiversityCap, maxPerSlash16: maxDiversityCap, maxPerDomain: maxDiversityCap, maxPerIp: maxDiversityCap },
        ]
      : [{ pass: 1, maxPerAsn: 1, maxPerSlash16: 1, maxPerDomain: 1, maxPerIp: 1 }];
    let passIdx = 0;
    let deferredPassQueue = [];

    while (nodes.length < targetClusterSize) {
      if (queue.length === 0) {
        if (passIdx + 1 < diversityPasses.length && deferredPassQueue.length > 0) {
          passIdx += 1;
          const nextPass = diversityPasses[passIdx];
          console.log(
            `  [Phase 1] Pass ${nextPass.pass - 1} exhausted at ${nodes.length}/${targetClusterSize}; ` +
            `filling remaining ${targetClusterSize - nodes.length} slot(s) ` +
            `(maxPerAsn=${nextPass.maxPerAsn}, maxPerSubnet=${nextPass.maxPerSlash16}, maxPerDomain=${nextPass.maxPerDomain}, quorum-guard compliant)...`
          );
          queue.push(...deferredPassQueue);
          deferredPassQueue = [];
        } else {
          break;
        }
      }

      const activePass = diversityPasses[passIdx];
      const host = queue.shift();
      if (fleetBlacklist.isBlocked(host).blocked) continue;
      if (usedAddresses.has(host.address)) continue;
      if (
        !canSelectHostForDiversity(host, {
          usedAddresses,
          ipCounts,
          slash16Counts,
          domainCounts,
          asnCounts,
          maxPerIp: activePass.maxPerIp,
          maxPerDomain: activePass.maxPerDomain,
          maxPerAsn: activePass.maxPerAsn,
          maxPerSlash16: activePass.maxPerSlash16,
          primaryIp: nodes[0]?.ip || null,
        })
      ) {
        if (passIdx + 1 < diversityPasses.length) {
          deferredPassQueue.push(host);
        }
        continue;
      }

      const singleMomentEvr = Number(host.leaseEvr || 0);
      const committedExtendEvr = (targetMoments - 1) * nodes.reduce((sum, n) => sum + Number(n.leaseAmountEvr || 0), 0);
      const remainingEvrBudget = Number(xahTenant.lineBalance || 0) - cumulativeEvrSpent - committedExtendEvr;
      if (Number(xahTenant.lineBalance || 0) > 0 && singleMomentEvr * targetMoments > remainingEvrBudget + 1e-9) continue;

      const deployImage = buildSafeEnclaveImageRef({
        baseImage: 'evernode/sashimono:hp.0.6.5-beta-ubt.20.04-njs.20',
        secLevel: host.isV31 ? 'mid' : null,
        domain: customDomain || null,
        extend: 'all',
        volumes: ['var'],
        secrets: ['superdex_kek'],
        numberedSwitches: true,
      });

      const idx = nodes.length + 1;
      const initialKnownPeers = nodes.length === 0 ? [] : [`${nodes[0].ip}:${nodes[0].peerPort}`];
      const genesisConsensus = { mode: 'public', roundtime: 8000, threshold: targetThresholdPct };
      const requirement = {
        owner_pubkey: ownerKeys.publicKeyHex,
        contract_id: sharedContractId,
        image: deployImage,
        config: nodes.length === 0
          ? { contract: { consensus: genesisConsensus }, mesh: { msg_forwarding: true } }
          : { contract: { unl: [nodes[0].nodePublicKey], consensus: genesisConsensus }, mesh: { known_peers: initialKnownPeers, msg_forwarding: true } },
      };

      console.log(`  [lease ${idx}/${targetClusterSize}] ${host.domain} (${host.asn}, ${host.countryCode}, evrPanel=${host.evrPanelVersion}, ${singleMomentEvr.toFixed(5)} EVR/moment)...`);
      let res;
      try {
        res = await tenant.acquireLease(host.address, requirement, { timeout: 240000 });
      } catch (err) {
        console.warn(`    [WARN] acquireLease failed on ${host.domain}: ${err?.message || err}`);
        fleetBlacklist.skipAddress(host.address, 'acquire_lease_failed');
        await sleep(3000);
        await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set(nodes.map((n) => String(n.uriTokenId).toUpperCase())));
        continue;
      }

      const inst = res.instance;
      cumulativeEvrSpent += singleMomentEvr;
      const hostAddr = inst.domain || host.domain || inst.ip;
      const gpTcpPort = Number(inst.gp_tcp_port || inst.gp_tcp_port1 || 0);
      let portsOk = false;
      if (gpTcpPort > 0) {
        for (let pAttempt = 1; pAttempt <= 3; pAttempt++) {
          const uOk = await checkTcpPort(host.ip || hostAddr, inst.user_port);
          const pOk = uOk ? await checkTcpPort(host.ip || hostAddr, inst.peer_port) : false;
          if (uOk && pOk) {
            portsOk = true;
            break;
          }
          if (pAttempt < 3) await sleep(2500);
        }
      }
      const tlsTrusted = portsOk ? await verifyPublicTlsCert(host.ip || hostAddr, inst.user_port, hostAddr) : false;
      const verification = handlePostLeaseVerificationResult(host, { portsOk, gpTcpPort, tlsTrusted }, fleetBlacklist);
      if (!verification.accepted) {
        const bl = verification.blacklistResult;
        const skippedSiblings = [...queue, ...deferredPassQueue].filter((q) =>
          (bl.rootDomain && q.rootDomain === bl.rootDomain) ||
          (bl.asn && String(q.asn || '').trim().toUpperCase() === bl.asn)
        ).length;
        console.warn(
          `    [WARN] ${host.domain} rejected (portsOk=${portsOk}, gpTcpPort=${gpTcpPort}, caTrustedTls=${tlsTrusted}); ` +
          `blacklisting domain=${bl.rootDomain || 'n/a'} & asn=${bl.asn || 'n/a'} (skipping ${skippedSiblings} queued sibling(s)) and terminating...`
        );
        await tenant.terminateLease(inst.name).catch(() => {});
        await sleep(4000);
        await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set(nodes.map((n) => String(n.uriTokenId).toUpperCase())));
        continue;
      }

      const hostTelemetry = await fetchHostPublicApiTelemetry(hostAddr);
      const nodeRec = {
        index: idx,
        hostAddress: host.address,
        domain: hostAddr,
        ip: host.ip,
        slash16: host.slash16,
        rootDomain: host.rootDomain,
        asn: host.asn,
        country: host.countryCode,
        evrPanelVersion: host.evrPanelVersion,
        image: deployImage,
        leaseAmountEvr: singleMomentEvr,
        uriTokenId: inst.name,
        nodePublicKey: String(inst.pubkey || '').toLowerCase(),
        userPort: Number(inst.user_port),
        peerPort: Number(inst.peer_port),
        gpTcpPort,
        wsUrl: `wss://${hostAddr}:${Number(inst.user_port)}`,
        webUrl: `https://${hostAddr}:${gpTcpPort}`,
        caTrustedTls: tlsTrusted,
        hostApiTelemetry: hostTelemetry,
      };

      if (nodes.length >= 1) {
        const deadline = Date.now() + 30000;
        let primaryOk = false;
        while (Date.now() < deadline) {
          await sleep(3000);
          const st = await queryBootstrapNodeStatus(nodeRec.wsUrl, nodeRec.nodePublicKey, 7000).catch(() => null);
          if (peerListMatchesNode(st?.peerList || [], nodes[0])) {
            primaryOk = true;
            break;
          }
        }
        if (!primaryOk) {
          if (!inboundVerified.has(nodes[0].uriTokenId)) {
            console.warn(`    [WARN] Primary ${nodes[0].domain} not inbound reachable; re-electing`);
            fleetBlacklist.skipAddress(nodes[0].hostAddress, 'primary_inbound_unreachable');
            await tenant.terminateLease(nodes[0].uriTokenId).catch(() => {});
            await tenant.terminateLease(nodeRec.uriTokenId).catch(() => {});
            removeUsed(nodes[0]);
            nodes.length = 0;
            queue.unshift(host);
            await sleep(4500);
            await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set());
            continue;
          }
          fleetBlacklist.skipAddress(host.address, 'peer_mesh_unreachable');
          await tenant.terminateLease(nodeRec.uriTokenId).catch(() => {});
          await sleep(4500);
          await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set(nodes.map((n) => String(n.uriTokenId).toUpperCase())));
          continue;
        }
        inboundVerified.add(nodes[0].uriTokenId);
      }

      addUsed(nodeRec);
      nodes.push(nodeRec);
      nodes.forEach((n, i) => { n.index = i + 1; });
      saveCluster();
      console.log(`    [OK ${nodeRec.index}/${targetClusterSize}] ${nodeRec.domain} (${nodeRec.asn}, evrPanel=${nodeRec.evrPanelVersion}) -> ${nodeRec.wsUrl} & ${nodeRec.webUrl}/`);
    }

    if (nodes.length < targetClusterSize) {
      if (nodes.length > 0) {
        console.warn(`  [Phase 1] Insufficient Safe Enclave hosts (${nodes.length}/${targetClusterSize}); terminating ${nodes.length} partial lease(s) to reclaim XAH reserve...`);
        for (const n of nodes) {
          if (!n.uriTokenId) continue;
          await tenant.terminateLease(n.uriTokenId).catch(() => {});
        }
        await sleep(3000);
        await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set());
      }
      try { fs.rmSync(ACTIVE_CLUSTER_FILE, { force: true }); } catch { /* ignore */ }
      throw new Error(`Only acquired ${nodes.length}/${targetClusterSize} ASN-diverse Safe Enclave hosts with CA-trusted TLS + gp_tcp_port`);
    }

    const trustCheck = assessQuorumTrust(
      nodes.map((n) => ({
        pubKeyHex: n.nodePublicKey,
        ip: n.ip,
        asn: n.asn,
        domain: n.domain,
        daemonSynced: true,
      })),
      {
        quorumThreshold: targetQuorum,
        maxPerSubnet: maxDiversityCap,
        maxPerDomain: diversityPasses[passIdx]?.maxPerDomain || 1,
        maxPerAsn: maxDiversityCap,
      }
    );
    if (!trustCheck.trusted) {
      for (const n of nodes) {
        if (n.uriTokenId) await tenant.terminateLease(n.uriTokenId).catch(() => {});
      }
      await sleep(3000);
      await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set());
      try { fs.rmSync(ACTIVE_CLUSTER_FILE, { force: true }); } catch { /* ignore */ }
      throw new Error(`Cluster cohort failed quorum-guard diversity check: ${JSON.stringify(trustCheck.violations)}`);
    }

    if (targetMoments > 1) {
      console.log(`  Extending all ${nodes.length} leases by +${targetMoments - 1} moment(s)...`);
      for (const n of nodes) {
        const ext = await safeExtendLease(tenant, n.hostAddress, targetMoments - 1, n.leaseAmountEvr, n.uriTokenId);
        cumulativeEvrSpent += (targetMoments - 1) * n.leaseAmountEvr;
        n.expiryMoment = Number(ext.expiryMoment);
        console.log(`    [extend] ${n.domain} -> expiryMoment=${n.expiryMoment}`);
      }
      saveCluster();
    }

    if (customDomain) {
      if (cloudflareToken) {
        await syncCloudflareClusterDns({
          domain: customDomain,
          ownerPublicKeyHex: ownerKeys.publicKeyHex,
          nodes,
          apiToken: cloudflareToken,
          zoneId: cloudflareZoneId,
        });
      } else {
        console.log(`\n  [DNS] Configure round-robin DNS records for ${customDomain} across your ${nodes.length} validators:`);
        console.log(`        TXT ${customDomain} -> ${ownerKeys.publicKeyHex}`);
        for (const n of nodes) {
          console.log(`        A   ${customDomain} -> ${n.ip}  (DNS-only / unproxied)`);
        }
        for (const n of nodes) {
          console.log(`        NS  _acme-challenge.${customDomain} -> ${n.domain}`);
        }
      }
    }
  } finally {
    await tenant.disconnect().catch(() => {});
    await xrplApi.disconnect().catch(() => {});
  }

  // 3. Build & upload all-in-one 12-chain / 18-asset Sashimono bundle (Contract + Web UI + Private /operator)
  const [xahBaselineInfo, xmrStartHeight, feeParams] = await Promise.all([
    queryXrplAccount(XAHAU_RPC_URL, xahVaultAddr),
    getMoneroTipHeightSafe(),
    getMoneroFeeParamsSafe(),
  ]);
  const xahStartLedger = xahBaselineInfo.ledgerIndex;
  const sortedUnl = nodes.map((n) => n.nodePublicKey).sort();
  const nodesByPubKey = {};
  for (const n of nodes) {
    nodesByPubKey[n.nodePublicKey] = {
      index: n.index,
      knownPeers: nodes.filter((o) => o.index !== n.index).map((o) => `${o.ip}:${o.peerPort}`),
    };
  }

  const operatorToken = loadOrCreateOperatorToken();
  const operatorTokenSha256 = sha256Hex(operatorToken);

  const clusterWebMeta = {
    version: readPkgVersionSafe(),
    commitSha: readGitShaSafe(),
    repo: 'XRPLNick/superdex',
    branch: 'main',
    mode: 'evernode',
    hostedOnEvernode: true,
    clusterId,
    customDomain: customDomain || null,
    publicUrl: customDomain ? `https://${customDomain}/` : `${nodes[0].webUrl}/`,
    quorumThreshold: targetQuorum,
    endpoints: nodes.map((n) => n.wsUrl),
    vaultAddresses: { ...configuredVaultAccounts },
    nodes: nodes.map((n) => ({
      index: n.index,
      domain: n.domain,
      asn: n.asn,
      country: n.country,
      evrPanelVersion: n.evrPanelVersion,
      wsUrl: n.wsUrl,
      webUrl: n.webUrl,
      expiryMoment: n.expiryMoment,
    })),
    operatorTokenSha256,
  };

  const mainnetCfg = JSON.parse(fs.readFileSync(MAINNET_CONFIG_PATH, 'utf8'));
  const bundle = buildSashimonoBundle({
    rootDir: ROOT,
    configPath: MAINNET_CONFIG_PATH,
    includeWebTerminal: true,
    clusterWebMeta,
    configOverrides: {
      clusterId,
      quorumSize: targetClusterSize,
      quorumThreshold: targetQuorum,
      requireUserSignatures: true,
      enableJitRfq: true,
      rfqProtocolFeeBps: Number(feeBps || 25),
      xmrFeePerBytePiconero: feeParams.feePerBytePiconero.toString(),
      xmrFeeQuantizationMask: feeParams.quantizationMask.toString(),
      zeroOperatorCustody: true,
      masterlessFrostVaults: true,
      vaultAccounts: configuredVaultAccounts,
      recoveryPubXHex: null,
      rpc: {
        ...mainnetCfg.rpc,
        pollEveryRounds: 2,
        xah: { rpcUrl: XAHAU_RPC_URL, networkId: 21337, baseFeeDrops: 50, startLedger: xahStartLedger },
        xmr: { rpcUrls: XMR_RPC_URLS, startHeight: xmrStartHeight, maxBlocksPerRound: 3 },
      },
      safeEnclave: {
        requireKek: true,
        kekPath: '/run/secrets/superdex_kek',
        rpcSecretsPath: '/run/secrets/superdex_rpc',
      },
      nplTimeoutMs: 6500,
      genesisBootstrap: {
        ownerPubKeyHex: ownerKeys.publicKeyHex,
        targetUnl: sortedUnl,
        nodesByPubKey,
        roundtimeMs: 5000,
        midAfterLedgers: 4,
        finalizeAfterLedgers: 8,
        finalThresholdPct: targetThresholdPct,
        finalConsensusMode: 'private',
        finalNplMode: 'private',
      },
    },
    unl: [nodes[0].nodePublicKey],
    knownPeers: nodes.slice(1).map((n) => `${n.ip}:${n.peerPort}`),
    roundtime: 5000,
    thresholdPct: targetThresholdPct,
    consensusMode: 'public',
    nplMode: 'public',
    outDir: path.join(OUT_DIR, 'dist-evernode'),
    outZipPath: path.join(OUT_DIR, 'superdex-evernode-bundle.zip'),
  });
  console.log(`\n[Phase 2] Built all-in-one Sashimono bundle (${bundle.zipKb} KiB, codeHash=${bundle.codeHash.slice(0, 16)}...)`);

  const syncDeadline = Date.now() + 90000;
  while (Date.now() < syncDeadline) {
    const checks = await Promise.all(nodes.map((n) => queryBootstrapNodeStatus(n.wsUrl, n.nodePublicKey, 7000).catch(() => null)));
    if (checks.every((c) => c && c.ledgerSeqNo >= 2 && c.voteStatus === 'synced')) {
      const mod100 = checks[0].ledgerSeqNo % 100;
      if (mod100 >= 92 || mod100 <= 2) {
        await sleep(12000);
        continue;
      }
      break;
    }
    await sleep(4000);
  }

  await uploadSashimonoBundle({
    wsUrl: nodes[0].wsUrl,
    ownerPrivateKeyHex: ownerKeys.privateKeyHex,
    zipBuffer: bundle.zipBuffer,
    contractId: sharedContractId,
    nodePubKey: nodes[0].nodePublicKey,
  });

  // Phase A: HPFS sync + Pre-KEK fail-closed check
  const phaseADeadline = Date.now() + 240000;
  let preKekStatuses = [];
  while (Date.now() < phaseADeadline) {
    preKekStatuses = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 7000).catch(() => null)));
    console.log(`  [phase-A] ${preKekStatuses.map((s, i) => (s?.ok && s.codeHash === bundle.codeHash ? `n${i + 1}:READY` : `n${i + 1}:sync`)).join(' | ')}`);
    if (preKekStatuses.every((s) => s?.ok && s.codeHash === bundle.codeHash)) break;
    await sleep(4000);
  }
  if (!preKekStatuses.every((s) => s?.ok && s.codeHash === bundle.codeHash)) {
    throw new Error(`Timed out waiting for ${targetClusterSize}/${targetClusterSize} hpfs sync`);
  }

  // Provision distinct per-validator 32-byte KEKs directly into kernel tmpfs (/dev/shm)
  for (const n of nodes) {
    const kekBuf = crypto.randomBytes(32);
    const sealed = sealKekForValidatorNode(kekBuf, n.nodePublicKey);
    kekBuf.fill(0);
    const payload = {
      action: 'enclave_provision_kek',
      contractId: sharedContractId,
      nodePublicKey: n.nodePublicKey,
      sealedKekBase64: sealed.sealedBase64,
      timestampMs: Date.now(),
    };
    const signatureHex = signHpOwnerPayload(payload, ownerKeys.rawPrivHex);
    let provResp = null;
    for (let attempt = 1; attempt <= 3; attempt++) {
      provResp = await sendReadJson(n.wsUrl, { type: 'enclave_provision_kek', payload, signatureHex }, 10000).catch((e) => ({ ok: false, error: e.message }));
      if (provResp?.ok) break;
      await sleep(2500);
    }
    if (!provResp?.ok || !provResp?.safeEnclave?.kekPresent) {
      throw new Error(`In-RAM KEK provisioning failed on ${n.domain}: ${JSON.stringify(provResp)}`);
    }
    console.log(`  [Safe Enclave] ${n.domain}: KEK sealed in kernel ${provResp.kekSource}`);
  }

  await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'sync_peers' }, 7000).catch(() => null)));
  await sleep(6000);
  await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'sync_peers' }, 7000).catch(() => null)));

  const actPayload = {
    action: 'activate_cluster_unl',
    clusterId,
    targetUnl: sortedUnl,
    timestampMs: Date.now(),
  };
  await submitConsensusInputs(
    nodes[0].wsUrl,
    {
      action: 'activate_cluster_unl',
      payload: actPayload,
      signatureHex: signHpOwnerPayload(actPayload, ownerKeys.rawPrivHex),
    },
    {
      publicKey: Buffer.from(ownerKeys.publicKeyHex, 'hex'),
      privateKey: Buffer.from(ownerKeys.privateKeyHex, 'hex'),
    },
    45000,
    1
  );

  const lockDeadline = Date.now() + 240000;
  let finalStatuses = [];
  while (Date.now() < lockDeadline) {
    await sleep(6000);
    finalStatuses = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 7000).catch(() => null)));
    console.log(
      `  [lock+dkg] ${finalStatuses
        .map((s, i) => `n${i + 1}:unl=${s?.unlSize || 0},lock=${Boolean(s?.clusterLocked)},sealed=${s?.safeEnclave?.filesSealed || 0}/${s?.safeEnclave?.filesTotal || 0}`)
        .join(' | ')}`
    );
    if (
      finalStatuses.every(
        (s) =>
          s?.ok &&
          s.clusterLocked === true &&
          s.vaultAddresses?.XMR &&
          s.safeEnclave?.kekPresent === true &&
          s.safeEnclave?.filesTotal === 5 &&
          s.safeEnclave?.filesSealed === 5 &&
          s.safeEnclave?.allSealed === true
      )
    ) {
      break;
    }
  }
  if (!finalStatuses.every((s) => s?.ok && s.clusterLocked === true && s.vaultAddresses?.XMR && s.safeEnclave?.allSealed === true)) {
    throw new Error(`Safe Enclave + DKG lock failed: ${JSON.stringify(finalStatuses.map((s) => s?.safeEnclave))}`);
  }

  // Fail-closed multi-chain vault lockdown: retire master keys on all configured MultiSign vaults
  // (XAH, plus XRP/XLM if funded), scrub retired bootstrap secrets, and audit all 10 vault chains
  console.log(`  [Vault Lock] Enforcing ${targetQuorum}-of-${targetClusterSize} zero-operator-custody across all applicable vaults...`);
  const vaultCustody = await retireAndVerifyAllApplicableVaults({
    nodes,
    finalStatuses,
    configuredVaultAccounts,
    recoveryPubXHex: null,
    wallets,
    walletsFilePath: WALLETS_FILE,
    xahRpcUrl: XAHAU_RPC_URL,
    xrpRpcUrl: XRPL_RPC_URL,
    xlmHorizonUrl: STELLAR_HORIZON_URL,
    xlmPassphrase: STELLAR_PASSPHRASE,
    targetClusterSize,
    outDir: OUT_DIR,
  });

  // Verify post-DKG round advancement + Xahau RPC polling
  const dkgRound = Math.max(...finalStatuses.map((s) => Number(s?.lastRound || 0)));
  for (let attempt = 1; attempt <= 6; attempt++) {
    await sleep(9000);
    const diag = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 8000).catch(() => null)));
    console.log(
      `  [rpc-diag ${attempt}] ${diag
        .map((s, i) => `n${i + 1}:r=${s?.lastRound ?? '?'}(>${dkgRound}),xah=${s?.rpcDiagnostics?.chains?.XAH?.ok},xmr=${s?.rpcDiagnostics?.chains?.XMR?.ok}`)
        .join(' | ')}`
    );
    if (diag.every((s) => s?.rpcDiagnostics?.chains?.XAH?.ok === true && Number(s?.lastRound || 0) > dkgRound)) break;
  }

  // Verify CA-trusted HTTPS on every validator's Evernode-hosted Web Terminal + /operator 401 gate
  console.log('\n[Phase 3] Verifying All-in-One Evernode-Hosted Website Terminal UI & Private /operator Gate...');
  const webVerifyDeadline = Date.now() + 90000;
  const webChecks = new Array(nodes.length).fill(false);
  while (Date.now() < webVerifyDeadline) {
    for (let i = 0; i < nodes.length; i++) {
      if (webChecks[i]) continue;
      try {
        const [metaRes, opGateRes] = await Promise.all([
          strictHttpsGet(`${nodes[i].webUrl}/superdex-meta.json`, 8000),
          strictHttpsGet(`${nodes[i].webUrl}/operator`, 8000),
        ]);
        if (metaRes.statusCode === 200 && opGateRes.statusCode === 401) {
          const parsedMeta = JSON.parse(metaRes.text || '{}');
          if (Array.isArray(parsedMeta.endpoints) && parsedMeta.endpoints.length >= targetClusterSize && !metaRes.text.includes(operatorToken)) {
            webChecks[i] = true;
            console.log(`  [OK] Validator #${i + 1} Live HTTPS: ${nodes[i].webUrl}/  |  Operator Gate: ${nodes[i].webUrl}/operator (401 verified)`);
          }
        }
      } catch {
        // daemon still coming up
      }
    }
    if (webChecks.every(Boolean)) break;
    await sleep(4000);
  }
  if (!webChecks[0]) {
    throw new Error(`Evernode-hosted Web Terminal failed CA-trusted HTTPS check on ${nodes[0].webUrl}`);
  }

  let customDomainReady = false;
  if (customDomain) {
    try {
      const [domMeta, domGate] = await Promise.all([
        strictHttpsGet(`https://${customDomain}/superdex-meta.json`, 8000),
        strictHttpsGet(`https://${customDomain}/operator`, 8000),
      ]);
      if (domMeta.statusCode === 200 && domGate.statusCode === 401) {
        customDomainReady = true;
        console.log(`  [OK] Round-Robin Domain HTTPS: https://${customDomain}/  |  Operator Gate: https://${customDomain}/operator (401 verified)`);
      }
    } catch {
      console.log(`  [INFO] Custom domain https://${customDomain}/ TLS/DNS still propagating (evrPanel auto-issues via _acme-challenge NS & syncs across all ${nodes.length} hosts).`);
    }
  }

  const savedCluster = saveCluster({
    codeHash: bundle.codeHash,
    clusterLocked: true,
    xmrVaultPrimary: finalStatuses[0].vaultAddresses.XMR,
    vaultAddresses: finalStatuses[0].vaultAddresses,
    vaultCustody,
    safeEnclaveSummary: finalStatuses.map((s) => s.safeEnclave),
    webHosting: {
      hostedOnEvernode: true,
      tlsTrustedByPublicCa: true,
      customDomain: customDomain || null,
      customDomainReady,
      publicUrl: customDomain ? `https://${customDomain}/` : `${nodes[0].webUrl}/`,
      operatorUrl: customDomain ? `https://${customDomain}/operator` : `${nodes[0].webUrl}/operator`,
      urls: nodes.map((n) => `${n.webUrl}/`),
      operatorUrls: nodes.map((n) => `${n.webUrl}/operator`),
    },
  });

  const displayTokenInTerminal = shouldDisplayOperatorTokenInTerminal({ showOperatorToken });
  console.log('\n========================================================================');
  console.log('  SUPERDEX IS LIVE ON EVERNODE MAINNET (ALL-IN-ONE)');
  console.log('========================================================================');
  if (customDomain) {
    console.log(`  Cluster Round-Robin Trading UI : https://${customDomain}/  (round-robins across ${nodes.length} validators)`);
    console.log(`  Cluster Round-Robin Operator UI: https://${customDomain}/operator`);
  }
  for (const n of nodes) {
    console.log(`  Validator #${n.index} Public Trading UI  : ${n.webUrl}/`);
    console.log(`  Validator #${n.index} Private Operator UI: ${n.webUrl}/operator`);
  }
  console.log(`  Operator Token (0600 file)     : ${OPERATOR_TOKEN_FILE}`);
  if (displayTokenInTerminal) {
    console.log(`  Operator Login Token (PRIVATE) : ${operatorToken}`);
    console.log('                                   [LOCAL TTY ONLY — REDACT BEFORE SHARING LOGS]');
  } else {
    console.log('  Operator Login Token           : (hidden in non-TTY output — run `npm run operator:token` to view)');
  }
  console.log(`  Quorum Security Posture        : ${resolvedQuorum.label}`);
  console.log(`  Vault Custody Verification     : 10/10 zero-operator-custody (retired=[${Object.keys(vaultCustody.retiredProofs).join(', ')}], masterlessFrost=all remaining)`);
  console.log(`  Zero-Prefund Vaults            : ALL 12 chains / 18 assets ($0 vault pre-funding)`);
  console.log(`  Safe Enclave Keys Sealed       : ${finalStatuses.reduce((a, s) => a + Number(s.safeEnclave?.filesSealed || 0), 0)}/${finalStatuses.reduce((a, s) => a + Number(s.safeEnclave?.filesTotal || 0), 0)} AES-256-GCM`);
  console.log(`  [WEB_TERMINAL_READY] ${customDomain ? `https://${customDomain}/` : `${nodes[0].webUrl}/`}`);

  if (deployOnly) {
    return savedCluster;
  }

  // 4. Launch Built-In Autonomous Zero-Prefund JIT Liquidity Aggregator & Federated Solver
  return runAutonomousJitSolver({ cluster: savedCluster, wallets, mainnetCfg, feeBps, solverIntervalMs, federationPeers });
}

if (require.main === module) {
  const argv = process.argv.slice(2);
  const opts = {
    replicas: null,
    quorumProfile: 'production',
    moments: 2,
    feeBps: 25,
    domain: null,
    cloudflareToken: process.env.CLOUDFLARE_API_TOKEN || null,
    cloudflareZoneId: process.env.CLOUDFLARE_ZONE_ID || null,
    skipDnsCheck: argv.includes('--skip-dns-check'),
    showOperatorToken: argv.includes('--show-operator-token'),
    federationPeers: [],
    deployOnly: argv.includes('--deploy-only'),
    solverOnly: argv.includes('--solver-only'),
    teardown: argv.includes('--teardown'),
  };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--replicas' && argv[i + 1]) opts.replicas = Number(argv[++i]);
    else if (argv[i] === '--quorum-profile' && argv[i + 1]) opts.quorumProfile = String(argv[++i]).trim().toLowerCase();
    else if (argv[i] === '--moments' && argv[i + 1]) opts.moments = Number(argv[++i]);
    else if (argv[i] === '--fee-bps' && argv[i + 1]) opts.feeBps = Number(argv[++i]);
    else if (argv[i] === '--domain' && argv[i + 1]) opts.domain = String(argv[++i]).trim();
    else if (argv[i] === '--cloudflare-token' && argv[i + 1]) opts.cloudflareToken = String(argv[++i]).trim();
    else if (argv[i] === '--cloudflare-zone-id' && argv[i + 1]) opts.cloudflareZoneId = String(argv[++i]).trim();
    else if (argv[i] === '--federation-peers' && argv[i + 1]) {
      opts.federationPeers = String(argv[++i]).split(',').map((s) => s.trim()).filter(Boolean);
    }
    else if (argv[i] === '--interval-ms' && argv[i + 1]) opts.solverIntervalMs = Number(argv[++i]);
  }
  spinupEvernode(opts).catch((err) => {
    console.error('[superdex:evernode] fatal:', err?.message || err);
    process.exit(1);
  });
}

module.exports = {
  QUORUM_PROFILES,
  DEFAULT_KNOWN_BROKEN_DOMAINS,
  resolveQuorumProfile,
  computeQuorumSecurityPosture,
  extractRegistrableDomain,
  createFleetDiscoveryBlacklist,
  inferCandidateSashimonoUserPorts,
  probeTlsTrustState,
  probeCandidatePreLeaseTls,
  handlePostLeaseVerificationResult,
  canSelectHostForDiversity,
  spinupEvernode,
  retireOperatorXahauVault,
  retireAndVerifyAllApplicableVaults,
  rotateRetiredVaultBootstrapIfNeeded,
  runAutonomousJitSolver,
  teardownActiveCluster,
  ensureAllChainWallets,
  loadOrCreateOperatorToken,
  shouldDisplayOperatorTokenInTerminal,
  verifyCustomDomainTxtAuthorization,
  syncCloudflareClusterDns,
  buildAllVenuesRouter,
};
