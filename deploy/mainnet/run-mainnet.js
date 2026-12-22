#!/usr/bin/env node
'use strict';

/**
 * SuperDex Staged Live Evernode Mainnet WAN Deployment & 4-Chain Micro-Canary Orchestrator
 *
 * Stages:
 *   --stage init             Generate git-ignored 0o600 wallets & print ONLY the 4 public funding addresses.
 *   --stage preflight        Check live Mainnet balances, auto-set EVR trustline if XAH funded, and run
 *                            5-host BGP-ASN/subnet/domain diversity preflight (0 EVR / 0 XAH spent on leases).
 *   --stage deploy           Acquire 5 ASN-diverse Evernode Mainnet Sashimono leases (1-moment inbound P2P
 *                            probe -> extendLease), activate Mainnet Vault bootstrap accounts, upload sealed
 *                            SuperDex bundle, sync K_5 peers, lock 4-of-5 80% private BFT, verify 5/5 DKG.
 *   --stage retire           (--confirm-irreversible) Permanently retire XAH, XRP, XLM Vault master keys
 *                            to 4-of-5 MultiSign (`SignerListSet` + `asfDisableMaster` / `masterWeight=0`).
 *   --stage canary           Execute live Mainnet micro-canary deposits, AMM/CLOB cross-chain swaps, and
 *                            4-of-5 MultiSigned + schnorr_FROST BIP-341 Taproot withdrawals; write proof JSON.
 *   --stage sweep-pre-retire Sweep any unretired Vault bootstrap balances back to tenant/trader wallets.
 *   --stage teardown         Terminate all active Evernode Mainnet leases to reclaim refundable XAH reserves.
 */

const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');

const { ed25519 } = require('@noble/curves/ed25519.js');
const HotPocket = require('hotpocket-js-client');

const { canonicalStringify } = require('../../src/core/superdex');
const { priceFromHumanDecimal } = require('../../src/core/amounts');
const {
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  encodeStellarPublicKey,
  buildXrplPayment,
  buildXrplTrustSet,
  signXrplSingleSigAny,
  buildStellarCreateAccountTx,
  buildStellarPaymentTx,
  signStellarTx,
  attachStellarSignatures,
  computeStellarTxHash,
} = require('../../src/chains/tx-codecs');
const {
  deriveSingleKeyTaprootWallet,
  signSingleKeyTaprootSighash,
  scriptPubKeyFromTaprootAddress,
  buildOpReturnScript,
  computeTapSighash,
  serializeSegWitTx,
} = require('../../src/chains/bitcoin-taproot');
const {
  httpRequest,
  XrplRpcAdapter,
  StellarHorizonAdapter,
  BitcoinEsploraBinaryAdapter,
} = require('../../src/bridge/rpc-adapters');
const {
  DEFAULT_SAFE_ENCLAVE_IMAGE,
  buildSafeEnclaveImageRef,
  verifySafeEnclaveAttestation,
  openSwarmSealedKey,
} = require('../../src/crypto/enclave');
const { discoverEvernodeHosts } = require('../testnet/discover-hosts');
const { buildSashimonoBundle, uploadSashimonoBundle } = require('../testnet/sashimono-bundle');
const { queryHpNodeStatus, retireMasterKey, retireStellarMasterKey } = require('../local/retire-master');
const { generateTraderIdentity, signSuperDexAction } = require('../../sdk/superdex-client');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT_DIR = path.join(__dirname, 'out');
const WALLETS_FILE = path.join(OUT_DIR, 'wallets.mainnet.json');
const FUNDING_SUMMARY_FILE = path.join(OUT_DIR, 'funding-addresses.json');
const CLUSTER_FILE = path.join(OUT_DIR, 'cluster.mainnet.json');
const PROOF_FILE = path.join(OUT_DIR, 'mainnet-proof.json');
const MAINNET_CONFIG_PATH = path.join(ROOT, 'config', 'superdex.config.mainnet.json');

const EVR_CURRENCY = 'EVR';
const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const RLUSD_CURRENCY = 'RLUSD';
const RLUSD_CURRENCY_HEX = '524C555344000000000000000000000000000000';
const RLUSD_ISSUER = 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De';
const XAHAU_RPC_URL = 'https://xahau.network';
const XAHAU_WSS_URL = 'wss://xahau.network';
const XRPL_RPC_URL = 'https://xrplcluster.com';
const STELLAR_HORIZON_URL = 'https://horizon.stellar.org';
const STELLAR_PASSPHRASE = 'Public Global Stellar Network ; September 2015';
const BTC_ESPLORA_URLS = ['https://mempool.space/api', 'https://blockstream.info/api'];
const ADA_KOIOS_URLS = ['https://api.koios.rest/api/v1'];
const SASHIMONO_IMAGE = process.env.SUPERDEX_SASHIMONO_IMAGE || 'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20';

const LSF_DISABLE_MASTER = 0x00100000;

const RECOMMENDED_FUNDING = {
  XAH: 10,
  EVR: 2,
  XRP: 6,
  XLM: 10,
  BTC_SATS: 15000,
};

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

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
    const siblingPath = path.resolve(ROOT, '..', 'everlink', 'node_modules', 'evernode-js-client');
    if (fs.existsSync(siblingPath)) {
      return require(siblingPath);
    }
    throw new Error('evernode-js-client not found. Install it as a devDependency or ensure ../everlink/node_modules/evernode-js-client exists.');
  }
}

function parseArgs(argv) {
  const opts = {
    stage: 'preflight',
    moments: 336,
    replicas: 10,
    maxBudgetEvr: 2.0,
    confirmIrreversible: false,
    forceNewWallets: false,
    evernodeOnly: false,
    skipBtc: false,
    safeEnclave: false,
    autonomous: false,
    enclaveOnly: false,
    secLevel: 'high',
    secLevelExplicit: false,
    requireTee: false,
    image: null,
    toXah: null,
    toXrp: null,
    toXlm: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--stage' && argv[i + 1]) opts.stage = argv[++i].toLowerCase();
    else if (a === '--moments' && argv[i + 1]) opts.moments = Math.max(1, Number(argv[++i]));
    else if (a === '--replicas' && argv[i + 1]) opts.replicas = Math.max(3, Number(argv[++i]));
    else if (a === '--max-budget-evr' && argv[i + 1]) opts.maxBudgetEvr = Number(argv[++i]);
    else if (a === '--confirm-irreversible') opts.confirmIrreversible = true;
    else if (a === '--defer-retire') opts.deferRetire = true;
    else if (a === '--force-new-wallets') opts.forceNewWallets = true;
    else if (a === '--evernode-only') opts.evernodeOnly = true;
    else if (a === '--skip-btc') opts.skipBtc = true;
    else if (a === '--safe-enclave') opts.safeEnclave = true;
    else if (a === '--autonomous') opts.autonomous = true;
    else if (a === '--enclave-only') opts.enclaveOnly = true;
    else if (a === '--seclevel' && argv[i + 1]) {
      opts.secLevel = argv[++i].toLowerCase();
      opts.secLevelExplicit = true;
    }
    else if (a === '--require-tee') opts.requireTee = true;
    else if (a === '--image' && argv[i + 1]) opts.image = argv[++i];
    else if (a === '--to-xah' && argv[i + 1]) opts.toXah = argv[++i];
    else if (a === '--to-xrp' && argv[i + 1]) opts.toXrp = argv[++i];
    else if (a === '--to-xlm' && argv[i + 1]) opts.toXlm = argv[++i];
  }
  // Autonomous Safe Enclave defaults to `--seclevel--mid` (auto-unlocks across reboots
  // with zero human operator bottleneck while enforcing authz.py, AppArmor & Yama ptrace_scope=3)
  if (opts.safeEnclave && opts.autonomous && !opts.secLevelExplicit) {
    opts.secLevel = 'mid';
  }
  return opts;
}

// ---------------------------------------------------------------------------
// Wallet Generation (0o600, Zero Secret Printing)
// ---------------------------------------------------------------------------
function generateXrplWallet() {
  const seed = encodeXrplEd25519Seed(crypto.randomBytes(16));
  const kp = deriveXrplKeypairFromSecret(seed);
  return {
    address: kp.account,
    seed,
    pubKeyHex: kp.signingPubKeyHex,
  };
}

function generateStellarWallet() {
  const priv = crypto.randomBytes(32);
  const pub = Buffer.from(ed25519.getPublicKey(priv));
  return {
    address: encodeStellarPublicKey(pub),
    privKeyHex: priv.toString('hex'),
    pubKeyHex: pub.toString('hex'),
  };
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

function loadWalletsOrThrow() {
  if (!fs.existsSync(WALLETS_FILE)) {
    throw new Error(`Mainnet wallets file not found at ${WALLETS_FILE}. Run: npm run mainnet:init`);
  }
  return JSON.parse(fs.readFileSync(WALLETS_FILE, 'utf8'));
}

function buildPublicFundingSummary(wallets) {
  return {
    createdAt: wallets.createdAt,
    network: 'mainnet',
    note: 'Send micro-canary funds ONLY to the 4 public funding addresses below. Vault bootstrap accounts are activated automatically during --stage deploy and remain locally sweepable until --stage retire --confirm-irreversible.',
    fundingAddresses: {
      xahauTenantAndTrader: {
        chain: 'Xahau Mainnet (NetworkID 21337)',
        address: wallets.tenant.address,
        recommended: `${RECOMMENDED_FUNDING.XAH} XAH + ${RECOMMENDED_FUNDING.EVR} EVR`,
        evrIssuer: EVR_ISSUER,
        notes: 'Send XAH first if your wallet needs an EVR trustline; running `npm run mainnet:status` auto-sets the EVR trustline immediately.',
      },
      xrplTrader: {
        chain: 'XRPL Mainnet',
        address: wallets.trader.XRP.address,
        recommended: `${RECOMMENDED_FUNDING.XRP} XRP`,
        notes: 'Automatically funds the XRPL Vault (3 XRP) + keeps 3 XRP for canary deposit/swap/withdrawal.',
      },
      stellarTrader: {
        chain: 'Stellar Pubnet',
        address: wallets.trader.XLM.address,
        recommended: `${RECOMMENDED_FUNDING.XLM} XLM`,
        notes: 'Automatically CreateAccounts the Stellar Vault (5 XLM for 5 signers + reserve) + keeps 5 XLM for canary deposit/swap/withdrawal.',
      },
      bitcoinTaprootTraderAndCsvRecovery: {
        chain: 'Bitcoin Mainnet (BIP-341 Taproot)',
        address: wallets.trader.BTC.address,
        recommended: `${(RECOMMENDED_FUNDING.BTC_SATS / 1e8).toFixed(5)} BTC (${RECOMMENDED_FUNDING.BTC_SATS} sats)`,
        notes: 'Also stamped as the 2,016-block OP_CSV MAST emergency recovery key for the 5-host schnorr_FROST bc1p... Vault.',
      },
    },
    internalVaultBootstrapAddresses: {
      XAH: wallets.vaultBootstrap.XAH.address,
      XRP: wallets.vaultBootstrap.XRP.address,
      XLM: wallets.vaultBootstrap.XLM.address,
      BTC: 'Derived live on the 5 Evernode Mainnet hosts via 4-of-5 schnorr_FROST DKG',
      ADA: 'Derived live on the 5 Evernode Mainnet hosts via 4-of-5 ed25519_FROST Conway DKG',
    },
  };
}

function stageInit(opts) {
  fs.mkdirSync(OUT_DIR, { recursive: true, mode: 0o700 });
  if (fs.existsSync(WALLETS_FILE) && !opts.forceNewWallets) {
    const existing = loadWalletsOrThrow();
    const summary = buildPublicFundingSummary(existing);
    writeJsonAtomic(FUNDING_SUMMARY_FILE, summary, 0o644);
    console.log(`[mainnet:init] Existing 0o600 wallets preserved at ${WALLETS_FILE} (pass --force-new-wallets to regenerate).`);
    printFundingTable(summary);
    return summary;
  }

  const wallets = {
    createdAt: new Date().toISOString(),
    network: 'mainnet',
    tenant: generateXrplWallet(),
    trader: {
      XRP: generateXrplWallet(),
      XLM: generateStellarWallet(),
      BTC: generateBtcTaprootWallet(),
    },
    vaultBootstrap: {
      XAH: generateXrplWallet(),
      XRP: generateXrplWallet(),
      XLM: generateStellarWallet(),
    },
  };

  writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
  const summary = buildPublicFundingSummary(wallets);
  writeJsonAtomic(FUNDING_SUMMARY_FILE, summary, 0o644);

  console.log(`[mainnet:init] Generated git-ignored 0o600 wallets -> ${WALLETS_FILE}`);
  console.log(`[mainnet:init] Public funding summary written -> ${FUNDING_SUMMARY_FILE}`);
  printFundingTable(summary);
  return summary;
}

function printFundingTable(summary) {
  const f = summary.fundingAddresses;
  console.log('\n=== SuperDex Mainnet Micro-Canary Funding Addresses (4 Public Addresses) ===');
  console.log(`  1. Xahau Mainnet  : ${f.xahauTenantAndTrader.address}`);
  console.log(`     Recommended    : ${f.xahauTenantAndTrader.recommended}`);
  console.log(`  2. XRPL Mainnet   : ${f.xrplTrader.address}`);
  console.log(`     Recommended    : ${f.xrplTrader.recommended}`);
  console.log(`  3. Stellar Pubnet : ${f.stellarTrader.address}`);
  console.log(`     Recommended    : ${f.stellarTrader.recommended}`);
  console.log(`  4. Bitcoin Mainnet: ${f.bitcoinTaprootTraderAndCsvRecovery.address}`);
  console.log(`     Recommended    : ${f.bitcoinTaprootTraderAndCsvRecovery.recommended}`);
  console.log('============================================================================\n');
}

// ---------------------------------------------------------------------------
// Live Mainnet Balance & Reserve Helpers
// ---------------------------------------------------------------------------
async function jsonRpcPost(url, method, paramsObj, timeoutMs = 10000) {
  const res = await httpRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method, params: [paramsObj] }),
    timeoutMs,
  });
  const parsed = JSON.parse(res.text);
  return parsed.result || parsed;
}

async function queryXrplAccountState(rpcUrl, address, { checkEvr = false, checkRlusd = false } = {}) {
  try {
    const info = await jsonRpcPost(rpcUrl, 'account_info', {
      account: address,
      ledger_index: 'validated',
    });
    if (info.status === 'error' || !info.account_data) {
      return {
        exists: false,
        balance: 0,
        drops: 0n,
        ownerCount: 0,
        sequence: 0,
        flags: 0,
        evrBalance: 0,
        evrLimit: 0,
        hasEvrTrustLine: false,
        rlusdBalance: 0,
        rlusdLimit: 0,
        hasRlusdTrustLine: false,
        ledgerIndex: Number(info.ledger_index || 0),
      };
    }
    const drops = BigInt(info.account_data.Balance || '0');
    let evrBalance = 0;
    let evrLimit = 0;
    let hasEvrTrustLine = false;
    if (checkEvr) {
      const linesRes = await jsonRpcPost(rpcUrl, 'account_lines', {
        account: address,
        peer: EVR_ISSUER,
        ledger_index: 'validated',
      }).catch(() => ({ lines: [] }));
      const evrLine = (linesRes.lines || []).find((l) => l.currency === EVR_CURRENCY);
      if (evrLine) {
        hasEvrTrustLine = true;
        evrBalance = Number(evrLine.balance || 0);
        evrLimit = Number(evrLine.limit || 0);
      }
    }
    let rlusdBalance = 0;
    let rlusdLimit = 0;
    let hasRlusdTrustLine = false;
    if (checkRlusd) {
      const linesRes = await jsonRpcPost(rpcUrl, 'account_lines', {
        account: address,
        peer: RLUSD_ISSUER,
        ledger_index: 'validated',
      }).catch(() => ({ lines: [] }));
      const rlusdLine = (linesRes.lines || []).find(
        (l) => l.currency === RLUSD_CURRENCY || String(l.currency || '').toUpperCase() === RLUSD_CURRENCY_HEX
      );
      if (rlusdLine) {
        hasRlusdTrustLine = true;
        rlusdBalance = Number(rlusdLine.balance || 0);
        rlusdLimit = Number(rlusdLine.limit || 0);
      }
    }
    return {
      exists: true,
      balance: Number(drops) / 1e6,
      drops,
      ownerCount: Number(info.account_data.OwnerCount || 0),
      sequence: Number(info.account_data.Sequence || 1),
      flags: Number(info.account_data.Flags || 0),
      evrBalance,
      evrLimit,
      hasEvrTrustLine,
      rlusdBalance,
      rlusdLimit,
      hasRlusdTrustLine,
      ledgerIndex: Number(info.ledger_index || 0),
    };
  } catch (err) {
    return {
      exists: false,
      balance: 0,
      drops: 0n,
      ownerCount: 0,
      sequence: 0,
      flags: 0,
      evrBalance: 0,
      evrLimit: 0,
      hasEvrTrustLine: false,
      rlusdBalance: 0,
      rlusdLimit: 0,
      hasRlusdTrustLine: false,
      error: err.message,
    };
  }
}

async function queryStellarAccountState(horizonUrl, address) {
  try {
    const res = await httpRequest(`${horizonUrl}/accounts/${address}`, { method: 'GET', timeoutMs: 10000 });
    if (res.statusCode !== 200) {
      return { exists: false, balance: 0, stroops: 0n, sequence: 0n, signers: [] };
    }
    const acct = JSON.parse(res.text);
    const native = (acct.balances || []).find((b) => b.asset_type === 'native');
    const balNum = native ? Number(native.balance) : 0;
    const stroops = native ? BigInt(Math.round(balNum * 1e7)) : 0n;
    return {
      exists: true,
      balance: balNum,
      stroops,
      sequence: BigInt(acct.sequence || '0'),
      signers: acct.signers || [],
      thresholds: acct.thresholds || null,
    };
  } catch (err) {
    return { exists: false, balance: 0, stroops: 0n, sequence: 0n, signers: [], error: err.message };
  }
}

async function fetchEsploraJson(subpath, timeoutMs = 10000) {
  let lastErr = null;
  for (const base of BTC_ESPLORA_URLS) {
    try {
      const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs });
      if (res.statusCode === 200) return JSON.parse(res.text);
      lastErr = new Error(`HTTP ${res.statusCode} ${subpath}`);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`Esplora failed for ${subpath}`);
}

async function fetchKoiosTipHeight(timeoutMs = 10000) {
  let lastErr = null;
  for (const base of ADA_KOIOS_URLS) {
    try {
      const res = await httpRequest(`${base}/tip`, { method: 'GET', timeoutMs });
      if (res.statusCode === 200) {
        const arr = JSON.parse(res.text);
        const blockNo = Number(arr?.[0]?.block_no || 0);
        if (Number.isInteger(blockNo) && blockNo > 0) return blockNo;
      }
      lastErr = new Error(`Koios GET /tip HTTP ${res.statusCode}`);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('Koios GET /tip failed');
}

async function fetchEsploraText(subpath, timeoutMs = 10000) {
  let lastErr = null;
  for (const base of BTC_ESPLORA_URLS) {
    try {
      const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs });
      if (res.statusCode === 200) return res.text.trim();
      lastErr = new Error(`HTTP ${res.statusCode} ${subpath}`);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`Esplora failed for ${subpath}`);
}

async function fetchKoiosTipHeight(timeoutMs = 10000) {
  let lastErr = null;
  for (const base of ADA_KOIOS_URLS) {
    try {
      const res = await httpRequest(`${base}/tip`, { method: 'GET', timeoutMs });
      if (res.statusCode === 200) {
        const arr = JSON.parse(res.text);
        const blockNo = Number(arr?.[0]?.block_no || 0);
        if (Number.isInteger(blockNo) && blockNo > 0) return blockNo;
      }
      lastErr = new Error(`Koios GET /tip HTTP ${res.statusCode}`);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('Koios GET /tip failed');
}

async function queryBitcoinAddressState(address) {
  try {
    const [utxos, tipHeightStr] = await Promise.all([
      fetchEsploraJson(`/address/${address}/utxo`),
      fetchEsploraText('/blocks/tip/height'),
    ]);
    const list = Array.isArray(utxos) ? utxos : [];
    let confirmedSats = 0n;
    let unconfirmedSats = 0n;
    for (const u of list) {
      const v = BigInt(u.value || 0);
      if (u.status?.confirmed) confirmedSats += v;
      else unconfirmedSats += v;
    }
    return {
      exists: list.length > 0,
      utxos: list,
      confirmedSats,
      unconfirmedSats,
      totalSats: confirmedSats + unconfirmedSats,
      tipHeight: Number(tipHeightStr),
    };
  } catch (err) {
    return { exists: false, utxos: [], confirmedSats: 0n, unconfirmedSats: 0n, totalSats: 0n, tipHeight: 0, error: err.message };
  }
}

async function ensureAccountEvrTrustLine({ wallet, label = 'account', minLimit = 1000 }) {
  const st = await queryXrplAccountState(XAHAU_RPC_URL, wallet.address, { checkEvr: true });
  if (!st.exists) throw new Error(`Cannot set EVR trustline on unfunded ${label} (${wallet.address})`);
  if (st.hasEvrTrustLine && st.evrLimit >= minLimit) return { updated: false, txHash: null };
  if ((st.flags & LSF_DISABLE_MASTER) !== 0) {
    throw new Error(`${label} (${wallet.address}) master key is disabled; cannot single-sig TrustSet`);
  }
  console.log(`[mainnet:xahau] Setting EVR trustline (limit=1000000000) on ${label} (${wallet.address})...`);
  const rpc = new XrplRpcAdapter({ chain: 'XAH', rpcUrl: XAHAU_RPC_URL, vaultAccount: wallet.address, timeoutMs: 12000 });
  const txFields = buildXrplTrustSet({
    account: wallet.address,
    currency: EVR_CURRENCY,
    issuer: EVR_ISSUER,
    limitValue: '1000000000',
    feeDrops: '50',
    sequence: st.sequence,
    networkId: 21337,
  });
  const signed = signXrplSingleSigAny(txFields, wallet.seed);
  const sub = await rpc.submitMultiSigned(signed.txBlobHex);
  if (!sub.ok) throw new Error(`EVR TrustSet failed on ${label}: ${sub.error}`);
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const txRes = await jsonRpcPost(XAHAU_RPC_URL, 'tx', { transaction: signed.txHash }).catch(() => null);
    if (txRes?.validated === true) {
      if (txRes.meta?.TransactionResult !== 'tesSUCCESS') {
        throw new Error(`EVR TrustSet failed on-ledger for ${label}: ${txRes.meta?.TransactionResult}`);
      }
      console.log(`  EVR trustline validated on ${label}: ${signed.txHash}`);
      return { updated: true, txHash: signed.txHash };
    }
    await sleep(1500);
  }
  return { updated: true, txHash: signed.txHash };
}

async function ensureXrplAccountRlusdTrustLine({ wallet, label = 'XRPL Mainnet Vault', minLimit = 1000 }) {
  const st = await queryXrplAccountState(XRPL_RPC_URL, wallet.address, { checkRlusd: true });
  if (!st.exists) throw new Error(`Cannot set RLUSD trustline on unfunded ${label} (${wallet.address})`);
  if (st.hasRlusdTrustLine && st.rlusdLimit >= minLimit) return { updated: false, txHash: null };
  if ((st.flags & LSF_DISABLE_MASTER) !== 0) {
    throw new Error(`${label} (${wallet.address}) master key is disabled; cannot single-sig RLUSD TrustSet`);
  }
  console.log(`[mainnet:xrpl] Setting RLUSD trustline (limit=1000000000) on ${label} (${wallet.address})...`);
  const rpc = new XrplRpcAdapter({ chain: 'XRP', rpcUrl: XRPL_RPC_URL, vaultAccount: wallet.address, timeoutMs: 12000 });
  const txFields = buildXrplTrustSet({
    account: wallet.address,
    currency: RLUSD_CURRENCY,
    issuer: RLUSD_ISSUER,
    limitValue: '1000000000',
    feeDrops: '50',
    sequence: st.sequence,
  });
  const signed = signXrplSingleSigAny(txFields, wallet.seed);
  const sub = await rpc.submitMultiSigned(signed.txBlobHex, signed.txHash);
  if (!sub.ok) throw new Error(`RLUSD TrustSet failed on ${label}: ${sub.error}`);
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const txRes = await jsonRpcPost(XRPL_RPC_URL, 'tx', { transaction: signed.txHash }).catch(() => null);
    if (txRes?.validated === true) {
      if (txRes.meta?.TransactionResult !== 'tesSUCCESS') {
        throw new Error(`RLUSD TrustSet failed on-ledger for ${label}: ${txRes.meta?.TransactionResult}`);
      }
      console.log(`  RLUSD trustline validated on ${label}: ${signed.txHash}`);
      return { updated: true, txHash: signed.txHash };
    }
    await sleep(1500);
  }
  return { updated: true, txHash: signed.txHash };
}

async function countOpenLeaseOffers(hostAddress) {
  try {
    const res = await jsonRpcPost(XAHAU_RPC_URL, 'account_objects', {
      account: hostAddress,
      type: 'uri_token',
      limit: 100,
      ledger_index: 'validated',
    }, 6000);
    const objs = res.account_objects || [];
    return objs.filter((o) => o.Amount !== undefined && o.Amount !== null).length;
  } catch {
    return 0;
  }
}

async function discoverReadyMainnetHosts(replicas = 10, maxCandidates = 250, { enclaveOnly = false, requireTee = false } = {}) {
  const report = await discoverEvernodeHosts({
    network: 'mainnet',
    count: Math.max(replicas * 10, 50),
    probePorts: false,
    enclaveOnly,
    requireTee,
    maxCandidates,
    logger: () => {},
  });

  // Verify live open URIToken lease offers & reasonable lease price on each candidate
  const enriched = await Promise.all(
    report.selectedHosts.map(async (h) => {
      const openOffers = await countOpenLeaseOffers(h.address);
      return {
        ...h,
        openOffers,
        slash16: h.ip ? h.ip.split('.').slice(0, 2).join('.') : '',
        rootDomain: h.domain ? h.domain.toLowerCase().split('.').slice(-2).join('.') : '',
      };
    })
  );

  const leaseable = enriched
    .filter((h) => h.openOffers > 0 && Number(h.leaseEvr || 0) >= 0 && Number(h.leaseEvr || 0) <= 0.5 && h.asn)
    .sort((a, b) => (b.hostReputation || 0) - (a.hostReputation || 0) || a.leaseEvr - b.leaseEvr);

  const primary = [];
  const backups = [];
  const seenIp = new Set();
  const seenS16 = new Set();
  const seenDom = new Set();
  const seenAsn = new Set();
  for (const h of leaseable) {
    if (seenIp.has(h.ip) || seenS16.has(h.slash16) || seenDom.has(h.rootDomain) || seenAsn.has(h.asn)) continue;
    seenIp.add(h.ip);
    seenS16.add(h.slash16);
    seenDom.add(h.rootDomain);
    seenAsn.add(h.asn);
    if (primary.length < replicas) primary.push(h);
    else backups.push(h);
  }

  return {
    totalRegistered: report.totalRegistered,
    totalWithFreeSlots: report.totalWithFreeSlots,
    quorumTrust: report.quorumTrust,
    primary,
    backups,
  };
}

// ---------------------------------------------------------------------------
// Stage: preflight (Zero-Spend Balance Check + Auto EVR Trustline + Host Audit)
// ---------------------------------------------------------------------------
async function stagePreflight(opts) {
  const wallets = loadWalletsOrThrow();
  console.log('[mainnet:preflight] Querying live Mainnet L1 balances & Evernode Xahau host registry...');

  const [xahTenant0, xrpTrader, xlmTrader, btcTrader, hostScan] = await Promise.all([
    queryXrplAccountState(XAHAU_RPC_URL, wallets.tenant.address, { checkEvr: true }),
    queryXrplAccountState(XRPL_RPC_URL, wallets.trader.XRP.address),
    queryStellarAccountState(STELLAR_HORIZON_URL, wallets.trader.XLM.address),
    queryBitcoinAddressState(wallets.trader.BTC.address),
    discoverReadyMainnetHosts(opts.replicas, 250, {
      enclaveOnly: Boolean(opts.enclaveOnly || opts.requireTee),
      requireTee: Boolean(opts.requireTee),
    }),
  ]);

  let xahTenant = xahTenant0;
  if (xahTenant.exists && xahTenant.balance >= 2.0 && (!xahTenant.hasEvrTrustLine || xahTenant.evrLimit < 1000)) {
    await ensureAccountEvrTrustLine({ wallet: wallets.tenant, label: 'tenant' });
    xahTenant = await queryXrplAccountState(XAHAU_RPC_URL, wallets.tenant.address, { checkEvr: true });
  }

  const evrPerMoment = hostScan.primary.reduce((s, h) => s + Number(h.leaseEvr || 0), 0);
  const totalEstEvr = evrPerMoment * opts.moments;
  const xahBaseReserve = 1.0 + 0.2 * xahTenant.ownerCount + (xahTenant.hasEvrTrustLine ? 0 : 0.2);
  const xahLeaseReserve = 0.2 * opts.replicas;
  const xahNeededForEvernode = xahBaseReserve + xahLeaseReserve + 0.5;
  const xahNeededFull = xahNeededForEvernode + 4.5; // +3.0 Vault + 1.5 Canary deposit

  console.log('\n=== Live Mainnet Balances & Readiness ===');
  console.log(
    `  1. Xahau Tenant/Trader (${wallets.tenant.address}):\n` +
    `     XAH: ${xahTenant.balance.toFixed(4)} XAH (${xahTenant.balance >= xahNeededFull ? 'READY' : `NEED ~${RECOMMENDED_FUNDING.XAH} XAH`}) | ` +
    `EVR TrustLine: ${xahTenant.hasEvrTrustLine ? 'SET' : 'AUTO-SETS ONCE XAH LANDS'} | ` +
    `EVR: ${xahTenant.evrBalance.toFixed(4)} EVR (${xahTenant.evrBalance >= Math.max(0.05, totalEstEvr) ? 'READY' : `NEED ~${RECOMMENDED_FUNDING.EVR} EVR`})`
  );
  console.log(
    `  2. XRPL Trader         (${wallets.trader.XRP.address}):\n` +
    `     XRP: ${xrpTrader.balance.toFixed(4)} XRP (${xrpTrader.balance >= 5.0 ? 'READY' : `NEED ~${RECOMMENDED_FUNDING.XRP} XRP`})`
  );
  console.log(
    `  3. Stellar Trader      (${wallets.trader.XLM.address}):\n` +
    `     XLM: ${xlmTrader.balance.toFixed(4)} XLM (${xlmTrader.balance >= 8.0 ? 'READY' : `NEED ~${RECOMMENDED_FUNDING.XLM} XLM`})`
  );
  console.log(
    `  4. Bitcoin Taproot     (${wallets.trader.BTC.address}):\n` +
    `     BTC: ${btcTrader.confirmedSats.toString()} confirmed sats (+${btcTrader.unconfirmedSats.toString()} unconfirmed) | tip=#${btcTrader.tipHeight} ` +
    `(${btcTrader.confirmedSats >= 12000n ? 'READY' : `NEED ~${RECOMMENDED_FUNDING.BTC_SATS} sats (0.00015 BTC)`})`
  );

  console.log(`\n=== Live Evernode Mainnet 5-Host Diversity Preflight (${hostScan.totalRegistered} registered, ${hostScan.totalWithFreeSlots} with free slots) ===`);
  for (let i = 0; i < hostScan.primary.length; i++) {
    const h = hostScan.primary[i];
    console.log(
      `  [${i + 1}] ${h.address} | ${String(h.domain).padEnd(28)} | ${String(h.ip).padEnd(15)} | ` +
      `${String(h.asn).padEnd(8)} | ${h.countryCode || '--'} | v${h.version} | rep=${h.hostReputation} | ` +
      `offers=${h.openOffers} | ${Number(h.leaseEvr).toFixed(5)} EVR/moment`
    );
  }
  console.log(`  Backup ASN-diverse pool : ${hostScan.backups.length} additional qualifying hosts`);
  console.log(`  assessQuorumTrust       : trusted=${hostScan.quorumTrust.trusted}`);
  console.log(`  Estimated Lease Cost    : ${evrPerMoment.toFixed(5)} EVR/moment -> ${totalEstEvr.toFixed(5)} EVR for ${opts.moments} moments (~${opts.moments}h) across ${hostScan.primary.length} hosts`);
  console.log(`  Refundable XAH Reserve  : +${xahLeaseReserve.toFixed(2)} XAH (${opts.replicas} x 0.20 XAH URIToken leases, reclaimed on --stage teardown)`);
  console.log('\n[mainnet:preflight] Zero XAH/EVR spent on leases.');

  return {
    balances: {
      xah: xahTenant.balance,
      evr: xahTenant.evrBalance,
      hasEvrTrustLine: xahTenant.hasEvrTrustLine,
      xrp: xrpTrader.balance,
      xlm: xlmTrader.balance,
      btcConfirmedSats: btcTrader.confirmedSats.toString(),
      btcUnconfirmedSats: btcTrader.unconfirmedSats.toString(),
    },
    hostScan,
    totalEstEvr,
  };
}

// ---------------------------------------------------------------------------
// HotPocket WAN Helpers (TCP Probe, BSON Status, K_5 Graph, Extend Lease)
// ---------------------------------------------------------------------------
function checkTcpPort(host, port, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port: Number(port), timeout: timeoutMs }, () => {
      sock.destroy();
      resolve({ ok: true });
    });
    sock.on('error', (err) => {
      sock.destroy();
      resolve({ ok: false, error: err?.code || err?.message || 'tcp_error' });
    });
    sock.on('timeout', () => {
      sock.destroy();
      resolve({ ok: false, error: 'TIMEOUT' });
    });
  });
}

async function checkHostPortsReachable(host, ports) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    const results = await Promise.all(ports.map(async (p) => ({ port: Number(p), ...(await checkTcpPort(host, p, 5000)) })));
    if (results.every((r) => r.ok)) return { ok: true, results };
    if (attempt < 2) await sleep(2000);
  }
  return { ok: false };
}

function peerListMatchesNode(peerList, targetNode) {
  if (!Array.isArray(peerList) || !targetNode) return false;
  const port = Number(targetNode.peerPort);
  const targets = new Set(
    [
      targetNode.ip ? `${String(targetNode.ip).trim().toLowerCase()}:${port}` : '',
      targetNode.domain ? `${String(targetNode.domain).trim().toLowerCase()}:${port}` : '',
    ].filter(Boolean)
  );
  return peerList.some((p) => targets.has(String(p || '').trim().toLowerCase()));
}

function computeBidirectionalPeerDegrees(nodes, peerListsByIndex) {
  const endpointToIndex = new Map();
  for (const n of nodes) {
    const port = Number(n.peerPort);
    if (n.ip && port) endpointToIndex.set(`${String(n.ip).trim().toLowerCase()}:${port}`, n.index);
    if (n.domain && port) endpointToIndex.set(`${String(n.domain).trim().toLowerCase()}:${port}`, n.index);
  }
  const edges = new Set();
  const adj = new Map(nodes.map((n) => [n.index, new Set()]));
  for (const [rawIdx, list] of Object.entries(peerListsByIndex || {})) {
    const idx = Number(rawIdx);
    if (!adj.has(idx)) continue;
    for (const rawPeer of Array.isArray(list) ? list : []) {
      const targetIdx = endpointToIndex.get(String(rawPeer || '').trim().toLowerCase());
      if (targetIdx === undefined || targetIdx === idx) continue;
      edges.add(`${Math.min(idx, targetIdx)}-${Math.max(idx, targetIdx)}`);
      adj.get(idx).add(targetIdx);
      adj.get(targetIdx).add(idx);
    }
  }
  const degreesByIndex = {};
  for (const [idx, set] of adj.entries()) degreesByIndex[idx] = set.size;
  return {
    edgeCount: edges.size,
    maxEdges: (nodes.length * Math.max(0, nodes.length - 1)) / 2,
    degreesByIndex,
  };
}

async function queryBootstrapNodeStatus(wsUrl, nodePubKey, timeoutMs = 8000) {
  const prevTls = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  if (nodePubKey) process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const keys = await HotPocket.generateKeys();
  let hpc;
  try {
    hpc = await HotPocket.createClient([wsUrl], keys, {
      protocol: HotPocket.protocols.bson,
      connectionTimeoutMs: timeoutMs,
      ...(nodePubKey ? { trustedServerKeys: [nodePubKey] } : {}),
    });
    if (!(await hpc.connect())) return null;
  } finally {
    if (prevTls === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prevTls;
  }
  try {
    const st = await hpc.getStatus();
    if (!st) return null;
    const peerList = Array.isArray(st.peers) ? st.peers.map((p) => String(p).trim()).filter(Boolean) : [];
    return {
      ledgerSeqNo: Number(st.ledgerSeqNo || 0),
      peersCount: peerList.length,
      peerList,
      unlCount: Array.isArray(st.currentUnl) ? st.currentUnl.length : 0,
      voteStatus: String(st.voteStatus || 'unknown'),
    };
  } finally {
    await hpc.close().catch(() => {});
  }
}

async function sendReadJson(wsUrl, payloadObj, timeoutMs = 8000) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const keys = await HotPocket.generateKeys();
  const hpc = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: timeoutMs,
  });
  if (!(await hpc.connect())) return null;
  try {
    const raw = await Promise.race([
      hpc.submitContractReadRequest(JSON.stringify(payloadObj)),
      new Promise((_, rej) => setTimeout(() => rej(new Error('read_timeout')), timeoutMs)),
    ]);
    let val = raw;
    while (typeof val === 'string') val = JSON.parse(val);
    return val;
  } finally {
    await hpc.close().catch(() => {});
  }
}

async function submitConsensusJson(wsUrl, payloadObj, hpKeys = null, timeoutMs = 45000) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const keys = hpKeys || (await HotPocket.generateKeys());
  const hpc = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: 12000,
  });
  if (!(await hpc.connect())) throw new Error(`Failed connecting to ${wsUrl}`);
  try {
    return await new Promise(async (resolve, reject) => {
      let done = false;
      let postAccept = null;
      const finish = (err, val) => {
        if (done) return;
        done = true;
        clearTimeout(hardTimer);
        if (postAccept) clearTimeout(postAccept);
        hpc.removeListener?.(HotPocket.events.contractOutput, onOut);
        hpc.removeListener?.(HotPocket.events.unlChange, onUnl);
        if (err) reject(err);
        else resolve(val);
      };
      const hardTimer = setTimeout(() => finish(new Error(`Consensus input timed out on ${wsUrl}`)), timeoutMs);
      const onUnl = () => finish(null, { ok: true, via: 'unlChange' });
      const onOut = (res) => {
        for (const out of res.outputs || []) {
          try {
            let parsed = Buffer.isBuffer(out) ? out.toString('utf8') : out;
            while (typeof parsed === 'string') parsed = JSON.parse(parsed);
            if (parsed && typeof parsed === 'object') return finish(null, parsed);
          } catch {
            // ignore non-json
          }
        }
      };
      hpc.on(HotPocket.events.contractOutput, onOut);
      hpc.on(HotPocket.events.unlChange, onUnl);
      try {
        const sub = await hpc.submitContractInput(JSON.stringify(payloadObj), null, 10, true);
        const st = await sub.submissionStatus;
        if (st?.status !== 'accepted') return finish(new Error(`Input rejected: ${JSON.stringify(st)}`));
        postAccept = setTimeout(() => finish(null, { ok: true, via: 'accepted_transitioning' }), 15000);
      } catch (err) {
        finish(err);
      }
    });
  } finally {
    await hpc.close().catch(() => {});
  }
}

async function safeExtendLease(tenant, hostAddress, extraMoments, leaseAmountEvr, instanceName) {
  const exactAmount = Number((extraMoments * leaseAmountEvr).toFixed(8));
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const minLedgerIndex = tenant.xrplApi.ledgerIndex;
      const tx = await tenant.extendLeaseSubmit(hostAddress, exactAmount, instanceName);
      const res = await tenant.watchExtendResponse(tx, minLedgerIndex);
      if (Number.isFinite(Number(res?.expiryMoment)) && Number(res.expiryMoment) > 0) return res;
      throw new Error(`Invalid expiryMoment: ${JSON.stringify(res)}`);
    } catch (err) {
      if (attempt === 3) throw err;
      await sleep(4000);
    }
  }
}

// ---------------------------------------------------------------------------
// L1 Mainnet Payment / Vault Bootstrap Funding Helpers
// ---------------------------------------------------------------------------
async function sendXrplSingleSigPayment({ rpcUrl, chain, fromWallet, destination, amountDrops = null, amountObj = null, memoText = null, networkId = undefined }) {
  const rpc = new XrplRpcAdapter({ chain, rpcUrl, vaultAccount: fromWallet.address, timeoutMs: 12000 });
  const { sequence } = await rpc.getValidatedAccountSeq();
  const txFields = buildXrplPayment({
    account: fromWallet.address,
    destination,
    amount: amountObj || String(amountDrops),
    feeDrops: '50',
    sequence,
    networkId,
    memoText,
  });
  const signed = signXrplSingleSigAny(txFields, fromWallet.seed);
  const sub = await rpc.submitMultiSigned(signed.txBlobHex);
  if (!sub.ok) throw new Error(`${chain} payment failed: ${sub.error}`);
  // Wait for validated ledger
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const txRes = await jsonRpcPost(rpcUrl, 'tx', { transaction: signed.txHash }).catch(() => null);
    if (txRes?.validated === true) {
      if (txRes.meta?.TransactionResult !== 'tesSUCCESS') {
        throw new Error(`${chain} payment failed on-ledger: ${txRes.meta?.TransactionResult}`);
      }
      return { txHash: signed.txHash, ledgerIndex: Number(txRes.ledger_index || 0) };
    }
    await sleep(1500);
  }
  return { txHash: signed.txHash, ledgerIndex: 0 };
}

async function sendStellarSingleSigTx({ fromWallet, txXdrBytes }) {
  const sig = signStellarTx(txXdrBytes, Buffer.from(fromWallet.privKeyHex, 'hex'), STELLAR_PASSPHRASE);
  const envelope = attachStellarSignatures(txXdrBytes, [sig]);
  const expectedHash = computeStellarTxHash(txXdrBytes, STELLAR_PASSPHRASE).toString('hex');
  const horizon = new StellarHorizonAdapter({
    horizonUrl: STELLAR_HORIZON_URL,
    vaultAccount: fromWallet.address,
    networkPassphrase: STELLAR_PASSPHRASE,
    timeoutMs: 15000,
  });
  const sub = await horizon.submitEnvelope(envelope, expectedHash);
  if (!sub.ok) throw new Error(`Stellar tx failed: ${sub.error}`);
  return { txHash: sub.txHash || expectedHash };
}

async function ensureMainnetVaultBootstrapsFunded(wallets, opts) {
  const funded = { XAH: false, XRP: false, XLM: false };

  const archiveAndRotate = (chain, generatorFn) => {
    const prev = wallets.vaultBootstrap[chain];
    console.log(`[mainnet:deploy] Previous ${chain} Vault ${prev?.address || 'n/a'} already retired -> rotating fresh ${chain} Vault bootstrap key...`);
    wallets.archivedVaults = [
      ...(Array.isArray(wallets.archivedVaults) ? wallets.archivedVaults : []),
      { chain, address: prev?.address || null, masterKeyRetired: true, archivedAt: new Date().toISOString() },
    ];
    wallets.vaultBootstrap[chain] = generatorFn();
    writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
    writeJsonAtomic(FUNDING_SUMMARY_FILE, buildPublicFundingSummary(wallets), 0o644);
  };

  // Always check whether the previous Xahau Vault master key was already permanently retired
  // (even in --evernode-only mode), so the new cluster gets a fresh unretired XAH bootstrap key!
  let xahVault = await queryXrplAccountState(XAHAU_RPC_URL, wallets.vaultBootstrap.XAH.address, { checkEvr: true });
  if (
    wallets.vaultBootstrap.XAH.masterKeyRetired === true ||
    !wallets.vaultBootstrap.XAH.seed ||
    (xahVault.exists && (xahVault.flags & LSF_DISABLE_MASTER) !== 0)
  ) {
    archiveAndRotate('XAH', generateXrplWallet);
    xahVault = { exists: false, balance: 0, flags: 0, hasEvrTrustLine: false, evrLimit: 0 };
  }

  if (opts.evernodeOnly) return funded;

  let [xrpVault, xlmVault, xahTenant, xrpTrader, xlmTrader] = await Promise.all([
    queryXrplAccountState(XRPL_RPC_URL, wallets.vaultBootstrap.XRP.address),
    queryStellarAccountState(STELLAR_HORIZON_URL, wallets.vaultBootstrap.XLM.address),
    queryXrplAccountState(XAHAU_RPC_URL, wallets.tenant.address, { checkEvr: true }),
    queryXrplAccountState(XRPL_RPC_URL, wallets.trader.XRP.address),
    queryStellarAccountState(STELLAR_HORIZON_URL, wallets.trader.XLM.address),
  ]);

  if (
    wallets.vaultBootstrap.XRP.masterKeyRetired === true ||
    !wallets.vaultBootstrap.XRP.seed ||
    (xrpVault.exists && (xrpVault.flags & LSF_DISABLE_MASTER) !== 0)
  ) {
    archiveAndRotate('XRP', generateXrplWallet);
    xrpVault = { exists: false, balance: 0, flags: 0 };
  }

  const xlmMasterSigner = (xlmVault.signers || []).find((s) => s.key === wallets.vaultBootstrap.XLM.address);
  if (
    wallets.vaultBootstrap.XLM.masterKeyRetired === true ||
    !wallets.vaultBootstrap.XLM.privKeyHex ||
    (xlmVault.exists && xlmMasterSigner && Number(xlmMasterSigner.weight) === 0)
  ) {
    archiveAndRotate('XLM', generateStellarWallet);
    xlmVault = { exists: false, balance: 0, stroops: 0n, sequence: 0n, signers: [] };
  }

  if (!xahVault.exists && xahTenant.balance >= 4.0) {
    console.log(`[mainnet:deploy] Activating Xahau Vault ${wallets.vaultBootstrap.XAH.address} with 1.8 XAH...`);
    const res = await sendXrplSingleSigPayment({
      rpcUrl: XAHAU_RPC_URL,
      chain: 'XAH',
      fromWallet: wallets.tenant,
      destination: wallets.vaultBootstrap.XAH.address,
      amountDrops: '1800000',
      networkId: 21337,
    });
    console.log(`  Xahau Vault funded: ${res.txHash}`);
    funded.XAH = true;
  } else if (xahVault.exists) {
    if (xahVault.balance < 1.48 && xahTenant.balance >= 3.8) {
      const topUpDrops = String(Math.max(50_000, Math.ceil((1.55 - xahVault.balance) * 1e6)));
      console.log(`[mainnet:deploy] Topping up Xahau Vault ${wallets.vaultBootstrap.XAH.address} (+${(Number(topUpDrops) / 1e6).toFixed(4)} XAH for SignerList reserve)...`);
      const res = await sendXrplSingleSigPayment({
        rpcUrl: XAHAU_RPC_URL,
        chain: 'XAH',
        fromWallet: wallets.tenant,
        destination: wallets.vaultBootstrap.XAH.address,
        amountDrops: topUpDrops,
        networkId: 21337,
      });
      console.log(`  Xahau Vault reserve topped up: ${res.txHash}`);
    }
    funded.XAH = true;
  }

  // Ensure Xahau Mainnet Vault holds an EVR trustline BEFORE master-key retirement so EVR/XAH trading works natively!
  if (funded.XAH) {
    const xahVaultNow = await queryXrplAccountState(XAHAU_RPC_URL, wallets.vaultBootstrap.XAH.address, { checkEvr: true });
    if ((xahVaultNow.flags & LSF_DISABLE_MASTER) === 0 && (!xahVaultNow.hasEvrTrustLine || xahVaultNow.evrLimit < 1000)) {
      await ensureAccountEvrTrustLine({ wallet: wallets.vaultBootstrap.XAH, label: 'Xahau Mainnet Vault' });
    }
  }

  if (!xrpVault.exists && xrpTrader.balance >= 4.5) {
    console.log(`[mainnet:deploy] Activating XRPL Vault ${wallets.vaultBootstrap.XRP.address} with 3.0 XRP...`);
    const res = await sendXrplSingleSigPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: wallets.vaultBootstrap.XRP.address,
      amountDrops: '3000000',
    });
    console.log(`  XRPL Vault funded: ${res.txHash}`);
    funded.XRP = true;
  } else if (xrpVault.exists) {
    funded.XRP = true;
  }

  // Ensure XRPL Mainnet Vault holds an RLUSD trustline BEFORE master-key retirement so RLUSD swaps settle natively!
  if (funded.XRP) {
    const xrpVaultNow = await queryXrplAccountState(XRPL_RPC_URL, wallets.vaultBootstrap.XRP.address, { checkRlusd: true });
    if ((xrpVaultNow.flags & LSF_DISABLE_MASTER) === 0 && (!xrpVaultNow.hasRlusdTrustLine || xrpVaultNow.rlusdLimit < 1000)) {
      await ensureXrplAccountRlusdTrustLine({ wallet: wallets.vaultBootstrap.XRP, label: 'XRPL Mainnet Vault' });
    }
  }

  if (!xlmVault.exists && xlmTrader.balance >= 7.0) {
    console.log(`[mainnet:deploy] CreateAccount Stellar Vault ${wallets.vaultBootstrap.XLM.address} with 5.0 XLM...`);
    const txXdr = buildStellarCreateAccountTx({
      source: wallets.trader.XLM.address,
      destination: wallets.vaultBootstrap.XLM.address,
      startingBalanceStroops: 50_000_000n,
      feeStroops: 200,
      sequence: xlmTrader.sequence + 1n,
    });
    const res = await sendStellarSingleSigTx({ fromWallet: wallets.trader.XLM, txXdrBytes: txXdr });
    console.log(`  Stellar Vault funded: ${res.txHash}`);
    funded.XLM = true;
  } else if (xlmVault.exists) {
    funded.XLM = true;
  }

  return funded;
}

// ---------------------------------------------------------------------------
// Stage: deploy (Acquire 5 ASN-Diverse Hosts -> Upload Bundle -> K_5 -> 80% Lock -> 5/5 DKG)
// ---------------------------------------------------------------------------
async function stageDeploy(opts) {
  const wallets = loadWalletsOrThrow();
  const pre = await stagePreflight(opts);
  const minXah = opts.evernodeOnly ? 3.5 : 4.8;
  if (pre.balances.xah < minXah) {
    throw new Error(`Insufficient XAH on ${wallets.tenant.address} (${pre.balances.xah.toFixed(4)} < ${minXah} XAH).`);
  }
  if (pre.balances.evr < Math.max(0.001, pre.totalEstEvr)) {
    throw new Error(`Insufficient EVR on ${wallets.tenant.address} (${pre.balances.evr.toFixed(4)} < ${pre.totalEstEvr.toFixed(4)} EVR).`);
  }

  const evernode = loadEvernodeClient();
  await evernode.Defaults.useNetwork('mainnet');
  const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
  await xrplApi.connect();
  evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });

  const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
  await tenant.connect();

  const sharedContractId = crypto.randomUUID();
  const ownerKeys = generateHpOwnerKeypair();
  const allPrimaryV3 = (pre.hostScan.primary || []).length > 0 &&
    pre.hostScan.primary.every((h) => String(h.evrPanelVersion || '').startsWith('3.'));
  const deployImage = opts.safeEnclave
    ? buildSafeEnclaveImageRef({
        baseImage: opts.image || (allPrimaryV3 ? DEFAULT_SAFE_ENCLAVE_IMAGE : SASHIMONO_IMAGE),
        secLevel: opts.secLevel || 'high',
        secrets: ['superdex_kek'],
        volumes: ['keys'],
        extend: 'all',
      })
    : (opts.image || SASHIMONO_IMAGE);
  const nodes = [];
  let cumulativeEvrSpent = 0;

  const saveClusterCheckpoint = (extra = {}) => {
      const secretsFile = `${CLUSTER_FILE}.secrets.json`;
      writeJsonAtomic(secretsFile, {
        ownerPrivateKey: ownerKeys.privateKeyHex,
        ownerRawPrivHex: ownerKeys.rawPrivHex,
        enclaveKeksByPubKey: Object.fromEntries(
          nodes.filter((n) => n.enclaveKekHex).map((n) => [n.nodePublicKey, n.enclaveKekHex])
        ),
      }, 0o600);
      const data = {
      createdAt: new Date().toISOString(),
      network: 'mainnet',
      image: deployImage,
      safeEnclave: Boolean(opts.safeEnclave),
      secLevel: opts.safeEnclave ? (opts.secLevel || 'high') : null,
      contractId: sharedContractId,
      ownerPublicKey: ownerKeys.publicKeyHex,
      secretsFile,
      unl: nodes.map((n) => n.nodePublicKey).sort(),
      nodes: nodes.map(({ enclaveKekHex: _dropKek, ...pubNode }) => pubNode),
      cumulativeEvrSpent,
      ...extra,
    };
    writeJsonAtomic(CLUSTER_FILE, data, 0o600);
    return data;
  };

  saveClusterCheckpoint();

  try {
    await tenant.prepareAccount();
    const queue = [...pre.hostScan.primary, ...pre.hostScan.backups];
    const usedIp = new Set();
    const usedS16 = new Set();
    const usedDom = new Set();
    const usedAsn = new Set();
    const skipped = new Set();
    const inboundVerified = new Set();

    const addUsed = (n) => { usedIp.add(n.ip); usedS16.add(n.slash16); usedDom.add(n.rootDomain); usedAsn.add(n.asn); };
    const removeUsed = (n) => { usedIp.delete(n.ip); usedS16.delete(n.slash16); usedDom.delete(n.rootDomain); usedAsn.delete(n.asn); };
    const reindex = () => nodes.forEach((n, i) => { n.index = i + 1; });

    while (queue.length > 0 && nodes.length < opts.replicas) {
      const host = queue.shift();
      if (skipped.has(host.address)) continue;
      if (usedIp.has(host.ip) || usedS16.has(host.slash16) || usedDom.has(host.rootDomain) || usedAsn.has(host.asn)) continue;

      const singleMomentEvr = Number(host.leaseEvr || 0);
      if (cumulativeEvrSpent + singleMomentEvr > opts.maxBudgetEvr) {
        throw new Error(`EVR ceiling reached (${cumulativeEvrSpent.toFixed(5)} + ${singleMomentEvr.toFixed(5)} > ${opts.maxBudgetEvr} EVR)`);
      }

      const idx = nodes.length + 1;
      const targetPeer = nodes.length >= 2 ? (nodes.slice(1).find((p) => !inboundVerified.has(p.uriTokenId)) || nodes[1]) : null;
      const initialKnownPeers = nodes.length === 0
        ? []
        : targetPeer
          ? [`${nodes[0].ip}:${nodes[0].peerPort}`, `${targetPeer.ip}:${targetPeer.peerPort}`]
          : [`${nodes[0].ip}:${nodes[0].peerPort}`];

      const genesisConsensus = { mode: 'public', roundtime: 6000, threshold: 80 };
      const requirement = {
        owner_pubkey: ownerKeys.publicKeyHex,
        contract_id: sharedContractId,
        image: deployImage,
        config: nodes.length === 0
          ? {
              contract: { consensus: genesisConsensus },
              mesh: { msg_forwarding: true },
            }
          : {
              contract: { unl: [nodes[0].nodePublicKey], consensus: genesisConsensus },
              mesh: { known_peers: initialKnownPeers, msg_forwarding: true },
            },
      };

      console.log(`\n[mainnet:deploy] Acquiring 1-moment probe lease ${idx}/${opts.replicas} on ${host.domain} (${host.asn}, ${singleMomentEvr.toFixed(5)} EVR)...`);
      let res;
      try {
        res = await tenant.acquireLease(host.address, requirement, { timeout: 180000 });
      } catch (err) {
        console.warn(`  [WARN] acquireLease failed on ${host.domain}: ${err?.message || err}; skipping host.`);
        skipped.add(host.address);
        continue;
      }

      const inst = res.instance;
      cumulativeEvrSpent += singleMomentEvr;
      const hostAddr = inst.domain || host.domain || inst.ip;
      const portCheck = await checkHostPortsReachable(host.ip || hostAddr, [Number(inst.user_port), Number(inst.peer_port)]);
      if (!portCheck.ok) {
        console.warn(`  [WARN] ${host.domain} ports unreachable; terminating 1-moment lease ${inst.name}...`);
        skipped.add(host.address);
        await tenant.terminateLease(inst.name).catch(() => {});
        await sleep(5000);
        continue;
      }

      const nodeRec = {
        index: idx,
        hostAddress: host.address,
        domain: hostAddr,
        ip: host.ip,
        slash16: host.slash16,
        rootDomain: host.rootDomain,
        asn: host.asn,
        country: host.countryCode,
        sashimonoVersion: host.version,
        leaseAmountEvr: singleMomentEvr,
        uriTokenId: inst.name,
        nodePublicKey: String(inst.pubkey || '').toLowerCase(),
        userPort: Number(inst.user_port),
        peerPort: Number(inst.peer_port),
        wsUrl: `wss://${hostAddr}:${Number(inst.user_port)}`,
        expiryMoment: null,
      };

      // Verify live WAN hpcore inbound P2P reachability before extending leases
      if (nodes.length >= 1) {
        const deadline = Date.now() + 20000;
        let primaryOk = false;
        let targetOk = !targetPeer || inboundVerified.has(targetPeer.uriTokenId);
        while (Date.now() < deadline) {
          await sleep(3000);
          const st = await queryBootstrapNodeStatus(nodeRec.wsUrl, nodeRec.nodePublicKey, 6000).catch(() => null);
          const pl = st?.peerList || [];
          if (peerListMatchesNode(pl, nodes[0])) primaryOk = true;
          if (targetPeer && peerListMatchesNode(pl, targetPeer)) targetOk = true;
          if (primaryOk && targetOk) break;
        }
        if (!primaryOk) {
          if (!inboundVerified.has(nodes[0].uriTokenId) && nodes.length === 1) {
            console.warn(`  [WARN] Primary ${nodes[0].domain} did not accept inbound P2P; terminating both and re-electing...`);
            skipped.add(nodes[0].hostAddress);
            await tenant.terminateLease(nodes[0].uriTokenId).catch(() => {});
            await tenant.terminateLease(nodeRec.uriTokenId).catch(() => {});
            removeUsed(nodes[0]);
            nodes.length = 0;
            saveClusterCheckpoint();
            queue.unshift(host);
            await sleep(5000);
            continue;
          }
          console.warn(`  [WARN] Candidate ${nodeRec.domain} failed outbound P2P to Primary; terminating lease...`);
          skipped.add(host.address);
          await tenant.terminateLease(nodeRec.uriTokenId).catch(() => {});
          await sleep(5000);
          continue;
        }
        if (!inboundVerified.has(nodes[0].uriTokenId)) {
          inboundVerified.add(nodes[0].uriTokenId);
          console.log(`  [INBOUND OK] Primary ${nodes[0].domain} (${nodes[0].asn}) verified inbound-reachable!`);
        }
        if (targetPeer && !inboundVerified.has(targetPeer.uriTokenId)) {
          if (targetOk) {
            inboundVerified.add(targetPeer.uriTokenId);
            console.log(`  [INBOUND OK] ${targetPeer.domain} (${targetPeer.asn}) verified inbound-reachable!`);
          } else {
            console.warn(`  [WARN] ${targetPeer.domain} is outbound-only NAT; replacing with ${nodeRec.domain}...`);
            skipped.add(targetPeer.hostAddress);
            await tenant.terminateLease(targetPeer.uriTokenId).catch(() => {});
            const rmIdx = nodes.findIndex((p) => p.uriTokenId === targetPeer.uriTokenId);
            if (rmIdx !== -1) nodes.splice(rmIdx, 1);
            removeUsed(targetPeer);
            addUsed(nodeRec);
            nodes.push(nodeRec);
            reindex();
            saveClusterCheckpoint();
            await sleep(5000);
            continue;
          }
        }
      }

      if (opts.safeEnclave && !nodeRec.enclaveKekHex) {
        nodeRec.enclaveKekHex = crypto.randomBytes(32).toString('hex');
      }
      addUsed(nodeRec);
      nodes.push(nodeRec);
      reindex();
      saveClusterCheckpoint();
      console.log(`  Acquired slot ${nodeRec.index}/${opts.replicas}: ${nodeRec.uriTokenId} | ${nodeRec.wsUrl} | ${nodeRec.asn}`);
    }

    if (nodes.length < opts.replicas) {
      throw new Error(`Only acquired ${nodes.length}/${opts.replicas} inbound-verified ASN-diverse Evernode leases.`);
    }

    if (opts.moments > 1) {
      console.log(`\n[mainnet:deploy] Extending ${nodes.length} verified leases by +${opts.moments - 1} moment(s)...`);
      for (const n of nodes) {
        const extEvr = (opts.moments - 1) * n.leaseAmountEvr;
        if (cumulativeEvrSpent + extEvr > opts.maxBudgetEvr) continue;
        try {
          const ext = await safeExtendLease(tenant, n.hostAddress, opts.moments - 1, n.leaseAmountEvr, n.uriTokenId);
          n.expiryMoment = Number(ext.expiryMoment);
          cumulativeEvrSpent += extEvr;
          saveClusterCheckpoint();
        } catch (err) {
          console.warn(`  [WARN] extendLease failed on ${n.domain}: ${err?.message || err}`);
        }
      }
    }
  } finally {
    await tenant.disconnect().catch(() => {});
    await xrplApi.disconnect().catch(() => {});
  }

  // Activate Mainnet Vault Bootstrap accounts & capture current validated L1 ledger baselines
  const fundedChains = await ensureMainnetVaultBootstrapsFunded(wallets, opts);
  const [xahInfo, xrpInfo, btcTipStr, adaStartHeight] = await Promise.all([
    jsonRpcPost(XAHAU_RPC_URL, 'server_info', {}).catch(() => null),
    jsonRpcPost(XRPL_RPC_URL, 'server_info', {}).catch(() => null),
    fetchEsploraText('/blocks/tip/height').catch(() => null),
    fetchKoiosTipHeight().catch(() => null),
  ]);
  const xahStartLedger = Number(xahInfo?.info?.validated_ledger?.seq || 0) || null;
  const xrpStartLedger = Number(xrpInfo?.info?.validated_ledger?.seq || 0) || null;
  const btcStartHeight = btcTipStr ? Number(btcTipStr) : null;

  // Build sealed Sashimono bundle with Genesis Bootstrap manifest (1 -> 5 UNL + K_5 peers -> 80% private lock)
  const sortedUnl = nodes.map((n) => n.nodePublicKey).sort();
  const nodesByPubKey = {};
  for (const n of nodes) {
    nodesByPubKey[n.nodePublicKey] = {
      index: n.index,
      knownPeers: nodes.filter((o) => o.index !== n.index).map((o) => `${o.ip}:${o.peerPort}`),
    };
  }

  const configuredVaultAccounts = {
    ...(fundedChains.XAH ? { XAH: wallets.vaultBootstrap.XAH.address } : {}),
    ...(fundedChains.XRP ? { XRP: wallets.vaultBootstrap.XRP.address } : {}),
    ...(fundedChains.XLM ? { XLM: wallets.vaultBootstrap.XLM.address } : {}),
  };

  const mainnetCfg = JSON.parse(fs.readFileSync(MAINNET_CONFIG_PATH, 'utf8'));
  const bundle = buildSashimonoBundle({
    rootDir: ROOT,
    configPath: MAINNET_CONFIG_PATH,
    configOverrides: {
      zeroOperatorCustody: true,
      masterlessFrostVaults: true,
      vaultAccounts: configuredVaultAccounts,
      recoveryPubXHex: null,
      rpc: {
        ...mainnetCfg.rpc,
        btc: { ...mainnetCfg.rpc.btc, startHeight: btcStartHeight },
        xah: { ...mainnetCfg.rpc.xah, startLedger: xahStartLedger },
        xrp: { ...mainnetCfg.rpc.xrp, startLedger: xrpStartLedger },
        ada: { ...(mainnetCfg.rpc.ada || { koiosUrls: ADA_KOIOS_URLS }), startHeight: adaStartHeight },
      },
      nplTimeoutMs: 4500,
      ...(opts.safeEnclave
        ? {
            safeEnclave: {
              requireKek: (opts.secLevel || 'high') !== 'none',
              rejectUnsealedOnDisk: (opts.secLevel || 'high') !== 'none',
              kekPath: '/run/secrets/superdex_kek',
              rpcSecretsPath: '/run/secrets/superdex_rpc',
            },
          }
        : {}),
      genesisBootstrap: {
        ownerPubKeyHex: ownerKeys.publicKeyHex,
        targetUnl: sortedUnl,
        nodesByPubKey,
        roundtimeMs: 6000,
        midAfterLedgers: 6,
        finalizeAfterLedgers: 14,
        finalThresholdPct: 80,
        finalConsensusMode: 'private',
        finalNplMode: 'private',
      },
    },
    unl: [nodes[0].nodePublicKey],
    knownPeers: nodes.slice(1).map((n) => `${n.ip}:${n.peerPort}`),
    roundtime: 6000,
    thresholdPct: 80,
    consensusMode: 'public',
    nplMode: 'public',
    outDir: path.join(OUT_DIR, 'dist-mainnet'),
    outZipPath: path.join(OUT_DIR, 'superdex-mainnet-bundle.zip'),
  });

  console.log(`\n[mainnet:deploy] Sealed Mainnet Sashimono bundle (${bundle.zipKb} KiB, codeHash=${bundle.codeHash.slice(0, 16)}...)`);

  // Wait for Genesis sync away from 100-ledger shard rollover
  const syncDeadline = Date.now() + 90000;
  while (Date.now() < syncDeadline) {
    const checks = await Promise.all(nodes.map((n) => queryBootstrapNodeStatus(n.wsUrl, n.nodePublicKey, 7000).catch(() => null)));
    const allSynced = checks.every((c) => c && c.ledgerSeqNo >= 2 && c.voteStatus === 'synced');
    if (allSynced) {
      const mod100 = checks[0].ledgerSeqNo % 100;
      if (mod100 >= 93 || mod100 <= 2) {
        console.log(`  [genesis-sync] Primary LCL #${checks[0].ledgerSeqNo} near 100-ledger shard boundary; waiting 15s...`);
        await sleep(15000);
        continue;
      }
      break;
    }
    await sleep(4000);
  }

  // Upload bundle via BSON bootstrap to Primary Node 1
  console.log(`[mainnet:deploy] Uploading SuperDex bundle to Primary Node 1 (${nodes[0].wsUrl})...`);
  const upRes = await uploadSashimonoBundle({
    wsUrl: nodes[0].wsUrl,
    ownerPrivateKeyHex: ownerKeys.privateKeyHex,
    zipBuffer: bundle.zipBuffer,
    contractId: sharedContractId,
    nodePubKey: nodes[0].nodePublicKey,
  });
  console.log(`  Primary upload response: ${JSON.stringify(upRes)}`);

  // Phase A: Wait for all 5 hosts to hpfs-sync /state and answer WSS { type: 'status' } with matching codeHash
  console.log('\n[Phase A] Waiting for all 5 Evernode Mainnet hosts to hpfs-sync sealed SuperDex contract...');
  const phaseADeadline = Date.now() + 240000;
  let allCodeSynced = false;
  while (Date.now() < phaseADeadline) {
    const sts = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 6000).catch(() => null)));
    console.log(
      `  [phase-A] ${sts.map((s, i) => (s?.ok && s.codeHash === bundle.codeHash ? `n${i + 1}:READY(LCL#${s.lclSeqNo})` : `n${i + 1}:syncing`)).join(' | ')}`
    );
    if (sts.every((s) => s?.ok && s.codeHash === bundle.codeHash)) {
      allCodeSynced = true;
      break;
    }
    await sleep(4000);
  }
  if (!allCodeSynced) throw new Error('Timed out waiting for all 5 Evernode hosts to hpfs-sync sealed SuperDex bundle');

  // Phase A.5: Sync bidirectional K_5 peer mesh
  console.log('\n[Phase A.5] Synchronizing full K_5 bidirectional HotPocket P2P peer mesh...');
  await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'sync_peers' }, 6000).catch(() => null)));
  const meshDeadline = Date.now() + 45000;
  while (Date.now() < meshDeadline) {
    await sleep(3000);
    const checks = await Promise.all(nodes.map((n) => queryBootstrapNodeStatus(n.wsUrl, n.nodePublicKey, 6000).catch(() => null)));
    const peerMap = Object.fromEntries(nodes.map((n, i) => [n.index, checks[i]?.peerList || []]));
    const graph = computeBidirectionalPeerDegrees(nodes, peerMap);
    console.log(`  [phase-A.5] edges=${graph.edgeCount}/${graph.maxEdges} | degrees=${JSON.stringify(graph.degreesByIndex)}`);
    if (graph.edgeCount === graph.maxEdges) break;
    await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'sync_peers' }, 6000).catch(() => null)));
  }

  // Phase B: Submit one-time owner-signed activate_cluster_unl to Primary Node 1
  console.log('\n[Phase B] Expanding UNL 1 -> 5 and initiating 20% -> 60% -> 80% private BFT permanent lock...');
  const ownerHpKeys = await HotPocket.generateKeys(ownerKeys.privateKeyHex);
  const actPayload = { contractId: sharedContractId, targetUnl: sortedUnl, nonce: crypto.randomUUID(), ts: Date.now() };
  const actSig = signHpOwnerPayload(actPayload, ownerKeys.rawPrivHex);
  const actRes = await submitConsensusJson(
    nodes[0].wsUrl,
    { action: 'activate_cluster_unl', payload: actPayload, signatureHex: actSig },
    ownerHpKeys
  );
  console.log(`  Phase B response: ${JSON.stringify(actRes)}`);

  // Phase C: Wait for all 5 WAN hosts to permanently lock 80% private BFT & complete 4-of-5 dual-curve FROST DKG
  console.log('\n[Phase C] Waiting for 5/5 WAN convergence: clusterLocked=true, UNL=5, 4-of-5 schnorr_FROST bc1p... + ed25519_FROST addr1v... DKG...');
  const phaseCDeadline = Date.now() + 240000;
  let finalStatuses = null;
  while (Date.now() < phaseCDeadline) {
    const sts = await Promise.all(
      nodes.map(async (n) => {
        const [appSt, hpSt] = await Promise.all([
          sendReadJson(n.wsUrl, { type: 'status' }, 7000).catch(() => null),
          queryBootstrapNodeStatus(n.wsUrl, n.nodePublicKey, 7000).catch(() => null),
        ]);
        if (!appSt) return null;
        return {
          ...appSt,
          lclSeqNo: hpSt?.ledgerSeqNo || appSt.lastRound || 0,
          unlSize: hpSt?.unlCount || appSt.unlSize || 0,
        };
      })
    );
    console.log(
      `  [phase-C] ${sts.map((s, i) => (s?.ok ? `n${i + 1}:LCL#${s.lclSeqNo}(unl=${s.unlSize},lock=${s.clusterLocked},btc=${s.vaultAddresses?.BTC ? s.vaultAddresses.BTC.slice(0, 12) + '...' : 'dkg'},ada=${s.vaultAddresses?.ADA ? s.vaultAddresses.ADA.slice(0, 13) + '...' : 'dkg'})` : `n${i + 1}:wait`)).join(' | ')}`
    );
    const ref = sts[0];
    if (
      ref?.ok &&
      ref.clusterLocked &&
      ref.unlSize === opts.replicas &&
      ref.vaultAddresses?.BTC &&
      ref.vaultAddresses?.ADA &&
      ref.vaultAddresses.ADA.startsWith('addr1v') &&
      ref.signerList?.xrplSigners?.length === opts.replicas &&
      sts.every(
        (s) =>
          s?.ok &&
          s.clusterLocked &&
          s.unlSize === opts.replicas &&
          s.vaultAddresses?.BTC === ref.vaultAddresses.BTC &&
          s.vaultAddresses?.ADA === ref.vaultAddresses.ADA &&
          JSON.stringify(s.signerList) === JSON.stringify(ref.signerList)
      )
    ) {
      finalStatuses = sts;
      break;
    }
    await sleep(5000);
  }
  if (!finalStatuses) {
    throw new Error('Timed out waiting for all 5 Evernode Mainnet hosts to lock 80% private BFT and complete 4-of-5 FROST DKG');
  }

  const ref = finalStatuses[0];
  const saved = saveClusterCheckpoint({
    codeHash: bundle.codeHash,
    clusterLocked: true,
    fundedChains,
    configuredVaultAccounts,
    vaultAddresses: ref.vaultAddresses,
    vaultScriptPubKeyHex: ref.vaultScriptPubKeyHex,
    vaultAdaAddressHex: ref.vaultAdaAddressHex || null,
    signerList: ref.signerList,
    rpc: {
      xah: { rpcUrl: XAHAU_RPC_URL, networkId: 21337, startLedger: xahStartLedger },
      xrp: { rpcUrl: XRPL_RPC_URL, startLedger: xrpStartLedger },
      xlm: { horizonUrl: STELLAR_HORIZON_URL, networkPassphrase: STELLAR_PASSPHRASE },
      btc: { esploraUrls: BTC_ESPLORA_URLS, startHeight: btcStartHeight },
      ada: { koiosUrls: ADA_KOIOS_URLS, startHeight: adaStartHeight },
    },
  });

  if (!opts.deferRetire && Object.keys(configuredVaultAccounts).length > 0) {
    console.log('\n[mainnet:deploy] Enforcing immediate fail-closed master-key retirement across all funded MultiSign vaults...');
    await stageRetire({ ...opts, confirmIrreversible: true });
  }

  console.log('\n=== Evernode Mainnet WAN SuperDex Cluster LIVE & LOCKED ===');
  console.log(`  BTC Taproot Vault (schnorr_FROST, pure key-path): ${ref.vaultAddresses.BTC}`);
  console.log(`  ADA Conway Vault  (ed25519_FROST)               : ${ref.vaultAddresses.ADA || 'n/a'}`);
  console.log(`  XAH Vault (${configuredVaultAccounts.XAH ? 'MultiSign' : 'ed25519_FROST masterless'}) : ${ref.vaultAddresses.XAH}`);
  console.log(`  XRP Vault (${configuredVaultAccounts.XRP ? 'MultiSign' : 'ed25519_FROST masterless'}) : ${ref.vaultAddresses.XRP}`);
  console.log(`  XLM Vault (${configuredVaultAccounts.XLM ? 'MultiSign' : 'ed25519_FROST masterless'}) : ${ref.vaultAddresses.XLM}`);
  console.log(`  Cluster Manifest (0o600)                        : ${CLUSTER_FILE}`);
  if (opts.deferRetire) {
    console.log('  Next step: npm run mainnet:retire -- --confirm-irreversible');
  } else {
    console.log('  Next step: npm run mainnet:canary');
  }
  return saved;
}

// ---------------------------------------------------------------------------
// Stage: retire (Gated Master-Key Retirement on XAH, XRP, XLM Mainnet Vaults)
// ---------------------------------------------------------------------------
async function stageRetire(opts) {
  if (!opts.confirmIrreversible) {
    throw new Error('Refusing to permanently disable Vault master keys without explicit --confirm-irreversible flag.');
  }
  const wallets = loadWalletsOrThrow();
  if (!fs.existsSync(CLUSTER_FILE)) throw new Error(`Cluster file missing: ${CLUSTER_FILE}`);
  const cluster = JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'));
  if (!cluster.clusterLocked || !cluster.signerList) {
    throw new Error('Cluster is not locked or DKG signerList is missing. Complete --stage deploy first.');
  }

  const configured = cluster.configuredVaultAccounts || {
    XAH: cluster.vaultAddresses?.XAH === wallets.vaultBootstrap?.XAH?.address ? wallets.vaultBootstrap.XAH.address : null,
    XRP: cluster.vaultAddresses?.XRP === wallets.vaultBootstrap?.XRP?.address ? wallets.vaultBootstrap.XRP.address : null,
    XLM: cluster.vaultAddresses?.XLM === wallets.vaultBootstrap?.XLM?.address ? wallets.vaultBootstrap.XLM.address : null,
  };

  const [xahVault, xrpVault, xlmVault] = await Promise.all([
    configured.XAH ? queryXrplAccountState(XAHAU_RPC_URL, configured.XAH) : Promise.resolve({ exists: false }),
    configured.XRP ? queryXrplAccountState(XRPL_RPC_URL, configured.XRP) : Promise.resolve({ exists: false }),
    configured.XLM ? queryStellarAccountState(STELLAR_HORIZON_URL, configured.XLM) : Promise.resolve({ exists: false }),
  ]);

  const proofs = {};
  const scrubSecret = (chain, proof) => {
    const entry = wallets.vaultBootstrap?.[chain];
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
  };

  if (configured.XAH) {
    if (!xahVault.exists) throw new Error(`Configured XAH bootstrap vault ${configured.XAH} is unfunded on-ledger; refusing to skip retirement.`);
    proofs.XAH = await retireMasterKey({
      clusterNodes: cluster.nodes,
      chain: 'XAH',
      rpcUrl: XAHAU_RPC_URL,
      masterSecret: wallets.vaultBootstrap.XAH.seed,
      expectedVaultAccount: configured.XAH,
      networkId: 21337,
      outFile: path.join(OUT_DIR, 'retire-master.xah.proof.json'),
    });
    scrubSecret('XAH', proofs.XAH);
  }

  if (configured.XRP) {
    if (!xrpVault.exists) throw new Error(`Configured XRP bootstrap vault ${configured.XRP} is unfunded on-ledger; refusing to skip retirement.`);
    proofs.XRP = await retireMasterKey({
      clusterNodes: cluster.nodes,
      chain: 'XRP',
      rpcUrl: XRPL_RPC_URL,
      masterSecret: wallets.vaultBootstrap.XRP.seed,
      expectedVaultAccount: configured.XRP,
      outFile: path.join(OUT_DIR, 'retire-master.xrp.proof.json'),
    });
    scrubSecret('XRP', proofs.XRP);
  }

  if (configured.XLM) {
    if (!xlmVault.exists) throw new Error(`Configured XLM bootstrap vault ${configured.XLM} is unfunded on-ledger; refusing to skip retirement.`);
    proofs.XLM = await retireStellarMasterKey({
      clusterNodes: cluster.nodes,
      horizonUrl: STELLAR_HORIZON_URL,
      masterPrivKeyHex: wallets.vaultBootstrap.XLM.privKeyHex,
      expectedVaultAccount: configured.XLM,
      networkPassphrase: STELLAR_PASSPHRASE,
      outFile: path.join(OUT_DIR, 'retire-master.xlm.proof.json'),
    });
    scrubSecret('XLM', proofs.XLM);
  }

  const retiredKeys = Object.keys(proofs);
  if (retiredKeys.length === 0 && Object.values(configured).some(Boolean)) {
    throw new Error('No funded Mainnet Vault bootstrap accounts found on-ledger to retire.');
  }

  // Verify zero unretired bootstrap addresses remain in cluster.vaultAddresses
  for (const chain of ['XAH', 'XRP', 'XLM']) {
    const bsAddr = wallets.vaultBootstrap?.[chain]?.address;
    if (bsAddr && cluster.vaultAddresses?.[chain] === bsAddr && !proofs[chain]) {
      throw new Error(`Zero-operator-custody violation: ${chain} vault ${bsAddr} matches unretired bootstrap wallet`);
    }
  }

  if (retiredKeys.length > 0) {
    writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
  }
  cluster.retiredProofs = { ...(cluster.retiredProofs || {}), ...proofs };
  writeJsonAtomic(CLUSTER_FILE, cluster, 0o600);
  console.log(`\n[mainnet:retire] Retired Mainnet Vault(s) [${retiredKeys.join(', ') || 'none (all masterless FROST)'}] permanently and scrubbed bootstrap secrets!`);
  console.log('  Next step: npm run mainnet:canary');
  return proofs;
}

// ---------------------------------------------------------------------------
// Stage: canary (Live Mainnet Deposits -> Hybrid Swaps -> 4-of-5 Withdrawals)
// ---------------------------------------------------------------------------
async function waitForBalance(wsUrl, traderPub, asset, minAtomic, timeoutMs = 120000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const bal = await sendReadJson(wsUrl, { type: 'balance', trader: traderPub }, 8000).catch(() => null);
    const avail = BigInt(bal?.available?.[asset] || '0');
    if (avail >= BigInt(minAtomic)) return avail;
    await sleep(4000);
  }
  throw new Error(`Timed out waiting for ${asset} balance >= ${minAtomic} on ${wsUrl}`);
}

async function sendMainnetBtcDeposit({ btcWallet, vaultBtcAddress, amountSats, memoText, feeRateSatPerVb = 3 }) {
  const state = await queryBitcoinAddressState(btcWallet.address);
  const confirmedUtxos = state.utxos.filter((u) => u.status?.confirmed);
  if (confirmedUtxos.length === 0) throw new Error('No confirmed BTC UTXOs on trader.BTC wallet');

  let totalIn = 0n;
  const inputs = [];
  const traderSpk = Buffer.from(btcWallet.scriptPubKeyHex, 'hex');
  for (const u of confirmedUtxos) {
    inputs.push({
      txid: u.txid,
      vout: Number(u.vout),
      valueSats: BigInt(u.value),
      scriptPubKey: traderSpk,
      sequence: 0xfffffffd,
      witness: [],
    });
    totalIn += BigInt(u.value);
    if (totalIn >= BigInt(amountSats) + 2000n) break;
  }

  const vaultSpk = scriptPubKeyFromTaprootAddress(vaultBtcAddress);
  const opRetSpk = buildOpReturnScript(Buffer.from(memoText, 'utf8'));
  const estVbytes = BigInt(12 + inputs.length * 58 + 43 + 43 + 12 + opRetSpk.length);
  const feeSats = estVbytes * BigInt(feeRateSatPerVb);
  const changeSats = totalIn - BigInt(amountSats) - feeSats;
  if (changeSats < 0n) throw new Error(`Insufficient BTC balance (${totalIn} < ${BigInt(amountSats) + feeSats})`);

  const outputs = [
    { valueSats: BigInt(amountSats), scriptPubKey: vaultSpk },
    { valueSats: 0n, scriptPubKey: opRetSpk },
  ];
  if (changeSats >= 546n) outputs.push({ valueSats: changeSats, scriptPubKey: traderSpk });

  const privBytes = Buffer.from(btcWallet.privKeyHex, 'hex');
  for (let i = 0; i < inputs.length; i++) {
    const sighash = computeTapSighash({ version: 2, locktime: 0, inputs, outputs, inputIndex: i, hashType: 0x00 });
    inputs[i].witness = [signSingleKeyTaprootSighash(privBytes, sighash)];
  }
  const serialized = serializeSegWitTx({ version: 2, locktime: 0, inputs, outputs });
  const adapter = new BitcoinEsploraBinaryAdapter({
    esploraUrls: BTC_ESPLORA_URLS,
    vaultAddress: vaultBtcAddress,
    vaultScriptPubKeyHex: vaultSpk.toString('hex'),
  });
  const bc = await adapter.broadcastTx(serialized.rawHex);
  if (!bc.ok) throw new Error(`BTC deposit broadcast failed: ${bc.error}`);
  return { txid: serialized.txid, vbytes: serialized.vbytes, feeSats: feeSats.toString() };
}

async function waitForXahauMultiSignPayouts({ vaultAccount, destAddr, startLedger, expectedAssets, timeoutMs = 120000 }) {
  const found = {};
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await jsonRpcPost(XAHAU_RPC_URL, 'account_tx', {
      account: vaultAccount,
      ledger_index_min: startLedger,
      ledger_index_max: -1,
      forward: true,
    }).catch(() => ({ transactions: [] }));

    for (const entry of res.transactions || []) {
      if (entry.validated !== true) continue;
      const tx = entry.tx || entry.tx_json;
      const meta = entry.meta;
      if (!tx || tx.TransactionType !== 'Payment') continue;
      if (tx.Account !== vaultAccount || tx.Destination !== destAddr) continue;
      if (meta?.TransactionResult !== 'tesSUCCESS') continue;
      if (!Array.isArray(tx.Signers) || tx.Signers.length < 4 || tx.SigningPubKey !== '') continue;

      const isEvr = typeof tx.Amount === 'object' && tx.Amount?.currency === EVR_CURRENCY && tx.Amount?.issuer === EVR_ISSUER;
      const isXah = typeof tx.Amount === 'string';
      const asset = isEvr ? 'EVR' : (isXah ? 'XAH' : null);
      if (asset && expectedAssets.includes(asset) && !found[asset]) {
        found[asset] = {
          txHash: tx.hash,
          ledgerIndex: Number(tx.ledger_index || entry.ledger_index || 0),
          signersCount: tx.Signers.length,
          signingPubKey: tx.SigningPubKey,
          amount: tx.Amount,
          deliveredAmount: meta.delivered_amount ?? meta.DeliveredAmount ?? tx.Amount,
          transactionResult: meta.TransactionResult,
        };
      }
    }

    if (expectedAssets.every((a) => Boolean(found[a]))) return found;
    await sleep(3000);
  }
  throw new Error(`Timed out waiting for validated 4-of-5 MultiSigned Xahau payout(s): missing ${expectedAssets.filter((a) => !found[a]).join(', ')}`);
}

// Live Mainnet Micro-Canary (runs native Xahau EVR/XAH Hybrid CLOB + AMM mode, plus XRP/XLM/BTC if funded)
async function runStageCanary(opts) {
  const wallets = loadWalletsOrThrow();
  if (!fs.existsSync(CLUSTER_FILE)) throw new Error(`Cluster file missing: ${CLUSTER_FILE}`);
  const cluster = JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'));
  const primaryWs = cluster.nodes[0].wsUrl;

  // Fail-closed pre-deposit custody audit: verify every MultiSign bootstrap vault has master key retired on-ledger
  const [xahVaultCheck, xrpVaultCheck, xlmVaultCheck] = await Promise.all([
    cluster.vaultAddresses?.XAH === wallets.vaultBootstrap?.XAH?.address
      ? queryXrplAccountState(XAHAU_RPC_URL, cluster.vaultAddresses.XAH)
      : Promise.resolve(null),
    cluster.vaultAddresses?.XRP === wallets.vaultBootstrap?.XRP?.address
      ? queryXrplAccountState(XRPL_RPC_URL, cluster.vaultAddresses.XRP)
      : Promise.resolve(null),
    cluster.vaultAddresses?.XLM === wallets.vaultBootstrap?.XLM?.address
      ? queryStellarAccountState(STELLAR_HORIZON_URL, cluster.vaultAddresses.XLM)
      : Promise.resolve(null),
  ]);
  if (xahVaultCheck && (!xahVaultCheck.exists || (xahVaultCheck.flags & LSF_DISABLE_MASTER) === 0)) {
    throw new Error(`Refusing canary deposits: XAH vault ${cluster.vaultAddresses.XAH} does NOT have lsfDisableMaster=true on-ledger`);
  }
  if (xrpVaultCheck && (!xrpVaultCheck.exists || (xrpVaultCheck.flags & LSF_DISABLE_MASTER) === 0)) {
    throw new Error(`Refusing canary deposits: XRP vault ${cluster.vaultAddresses.XRP} does NOT have lsfDisableMaster=true on-ledger`);
  }
  if (xlmVaultCheck) {
    const xlmMaster = (xlmVaultCheck.signers || []).find((s) => s.key === cluster.vaultAddresses.XLM);
    if (!xlmVaultCheck.exists || !xlmMaster || Number(xlmMaster.weight) !== 0) {
      throw new Error(`Refusing canary deposits: XLM vault ${cluster.vaultAddresses.XLM} does NOT have master_weight=0 on-ledger`);
    }
  }

  const [xahTenant, xrpTrader, xlmTrader, btcState] = await Promise.all([
    queryXrplAccountState(XAHAU_RPC_URL, wallets.tenant.address, { checkEvr: true }),
    queryXrplAccountState(XRPL_RPC_URL, wallets.trader.XRP.address),
    queryStellarAccountState(STELLAR_HORIZON_URL, wallets.trader.XLM.address),
    !opts.skipBtc ? queryBitcoinAddressState(wallets.trader.BTC.address) : Promise.resolve({ confirmedSats: 0n }),
  ]);

  if (xahTenant.balance < 3.2 || xahTenant.evrBalance < 0.5) {
    throw new Error(`Insufficient XAH/EVR on tenant (${xahTenant.balance} XAH, ${xahTenant.evrBalance} EVR) for EVR/XAH Mainnet canary.`);
  }

  const makerHpKeys = await HotPocket.generateKeys();
  const takerHpKeys = await HotPocket.generateKeys();
  const makerIdentity = generateTraderIdentity();
  const takerIdentity = generateTraderIdentity();
  const makerId = makerIdentity.traderId;
  const takerId = takerIdentity.traderId;
  const makerMemo = `SDEX1:CREDIT:${makerId}`;
  const takerMemo = `SDEX1:CREDIT:${takerId}`;

  const deposits = {};
  console.log(`[mainnet:canary] Executing live Xahau Mainnet EVR/XAH deposits into 4-of-5 Vault ${cluster.vaultAddresses.XAH}...`);
  deposits.EVR_maker = await sendXrplSingleSigPayment({
    rpcUrl: XAHAU_RPC_URL,
    chain: 'XAH',
    fromWallet: wallets.tenant,
    destination: cluster.vaultAddresses.XAH,
    amountObj: { value: '0.5', currency: EVR_CURRENCY, issuer: EVR_ISSUER },
    memoText: makerMemo,
    networkId: 21337,
  });
  console.log(`  EVR deposit (0.5 EVR -> ${makerId}): ${deposits.EVR_maker.txHash}`);

  deposits.XAH_maker = await sendXrplSingleSigPayment({
    rpcUrl: XAHAU_RPC_URL,
    chain: 'XAH',
    fromWallet: wallets.tenant,
    destination: cluster.vaultAddresses.XAH,
    amountDrops: '500000',
    memoText: makerMemo,
    networkId: 21337,
  });
  console.log(`  XAH deposit (0.5 XAH -> ${makerId}): ${deposits.XAH_maker.txHash}`);

  deposits.XAH_taker = await sendXrplSingleSigPayment({
    rpcUrl: XAHAU_RPC_URL,
    chain: 'XAH',
    fromWallet: wallets.tenant,
    destination: cluster.vaultAddresses.XAH,
    amountDrops: '500000',
    memoText: takerMemo,
    networkId: 21337,
  });
  console.log(`  XAH deposit (0.5 XAH -> ${takerId}): ${deposits.XAH_taker.txHash}`);

  const activeChains = ['XAH'];
  if (xrpTrader.balance >= 2.5 && cluster.retiredProofs?.XRP) {
    deposits.XRP_taker = await sendXrplSingleSigPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: cluster.vaultAddresses.XRP,
      amountDrops: '1200000',
      memoText: takerMemo,
    });
    activeChains.push('XRP');
    console.log(`  XRP deposit (1.2 XRP -> ${takerId}): ${deposits.XRP_taker.txHash}`);
  } else {
    console.log('  XRP / XLM / BTC skipped (unfunded) -> running full native Xahau EVR/XAH Hybrid CLOB + AMM Mainnet canary.');
  }

  let btcActive = false;
  if (!opts.skipBtc && btcState.confirmedSats >= 12000n) {
    deposits.BTC_taker = await sendMainnetBtcDeposit({
      btcWallet: wallets.trader.BTC,
      vaultBtcAddress: cluster.vaultAddresses.BTC,
      amountSats: 10000,
      memoText: takerMemo,
      feeRateSatPerVb: 3,
    });
    btcActive = true;
    activeChains.push('BTC');
    console.log(`  BTC Taproot deposit (10,000 sats -> ${takerId}): ${deposits.BTC_taker.txid}`);
  }

  console.log('[mainnet:canary] Waiting for 4-of-5 WAN Evernode Mainnet validators to observe & credit deposits...');
  await waitForBalance(primaryWs, makerId, 'EVR', '500000', 120000);
  await waitForBalance(primaryWs, makerId, 'XAH', '500000', 120000);
  await waitForBalance(primaryWs, takerId, 'XAH', '500000', 120000);
  console.log('  4-of-5 WAN balances credited (maker: 0.5 EVR + 0.5 XAH | taker: 0.5 XAH)!');

  let makerNonce = 0;
  let takerNonce = 0;
  const sendMaker = (actionObj) =>
    submitConsensusJson(
      primaryWs,
      signSuperDexAction({ ...actionObj, trader: makerId, nonce: ++makerNonce }, makerIdentity.secretKeyHex),
      makerHpKeys
    );
  const sendTaker = (actionObj) =>
    submitConsensusJson(
      primaryWs,
      signSuperDexAction({ ...actionObj, trader: takerId, nonce: ++takerNonce }, takerIdentity.secretKeyHex),
      takerHpKeys
    );

  console.log('[mainnet:canary] Step 1/3: Seeding EVR/XAH slip-based AMM pool (0.25 EVR + 0.25 XAH)...');
  const addLiq = await sendMaker({ action: 'add_liquidity', pair: 'EVR/XAH', baseAmount: '250000', quoteAmount: '250000' });
  console.log(`  AMM liquidity output: ${JSON.stringify(addLiq?.outputs || addLiq)}`);

  console.log('[mainnet:canary] Step 2/3: Placing POST_ONLY CLOB sell order (0.10 EVR @ 1.0 XAH/EVR)...');
  const placeOrd = await sendMaker({
    action: 'place_order',
    pair: 'EVR/XAH',
    side: 'sell',
    baseAmount: '100000',
    priceScaled: priceFromHumanDecimal('1', 6, 6).toString(),
    timeInForce: 'POST_ONLY',
  });
  console.log(`  CLOB order output   : ${JSON.stringify(placeOrd?.outputs || placeOrd)}`);

  console.log('[mainnet:canary] Step 3/3: Executing interleaved Hybrid CLOB + AMM swap (0.20 XAH -> EVR)...');
  const swap = await sendTaker({
    action: 'swap',
    inputAsset: 'XAH',
    outputAsset: 'EVR',
    amountIn: '200000',
    minOut: '1',
  });
  console.log(`  Hybrid swap output  : ${JSON.stringify(swap?.outputs || swap)}`);
  const swapOut = (swap?.outputs || []).find((o) => o.type === 'swap_executed');
  if (!swapOut || !swapOut.ok || BigInt(swapOut.clobOut || '0') <= 0n || BigInt(swapOut.ammOut || '0') <= 0n) {
    throw new Error(`Expected interleaved CLOB+AMM fill with clobOut>0 & ammOut>0; got ${JSON.stringify(swap)}`);
  }
  console.log(`  PROVEN INTERLEAVED HYBRID FILL: clobOut=${swapOut.clobOut} atomic EVR + ammOut=${swapOut.ammOut} atomic EVR = ${swapOut.amountOut} total EVR!`);

  const xahInfoBeforeWd = await jsonRpcPost(XAHAU_RPC_URL, 'server_info', {});
  const withdrawStartLedger = Number(xahInfoBeforeWd?.info?.validated_ledger?.seq || 0);

  console.log(`\n[mainnet:canary] Triggering live 4-of-5 MultiSigned withdrawals (0.15 EVR + 0.20 XAH -> ${wallets.tenant.address})...`);
  const wdEvr = await sendTaker({ action: 'withdraw', asset: 'EVR', amount: '150000', destAddr: wallets.tenant.address });
  console.log(`  EVR withdraw intent : ${JSON.stringify(wdEvr?.outputs || wdEvr)}`);
  await sleep(6500);
  const wdXah = await sendMaker({ action: 'withdraw', asset: 'XAH', amount: '200000', destAddr: wallets.tenant.address });
  console.log(`  XAH withdraw intent : ${JSON.stringify(wdXah?.outputs || wdXah)}`);

  console.log('[mainnet:canary] Verifying BOTH 4-of-5 MultiSigned Xahau Mainnet settlement TXs on-ledger...');
  const settledXahau = await waitForXahauMultiSignPayouts({
    vaultAccount: cluster.vaultAddresses.XAH,
    destAddr: wallets.tenant.address,
    startLedger: withdrawStartLedger,
    expectedAssets: ['EVR', 'XAH'],
    timeoutMs: 120000,
  });
  console.log(`  VALIDATED 4-of-5 MultiSigned EVR Payout: ${settledXahau.EVR.txHash} (ledger #${settledXahau.EVR.ledgerIndex}, signers=${settledXahau.EVR.signersCount})`);
  console.log(`  VALIDATED 4-of-5 MultiSigned XAH Payout: ${settledXahau.XAH.txHash} (ledger #${settledXahau.XAH.ledgerIndex}, signers=${settledXahau.XAH.signersCount})`);

  const finalStatuses = await Promise.all(
    cluster.nodes.map(async (n) => {
      const [appSt, hpSt] = await Promise.all([
        sendReadJson(n.wsUrl, { type: 'status' }, 7000).catch(() => null),
        queryBootstrapNodeStatus(n.wsUrl, n.nodePublicKey, 7000).catch(() => null),
      ]);
      return { appSt, hpSt };
    })
  );
  const syncedCount = finalStatuses.filter(({ hpSt }) => hpSt?.voteStatus === 'synced').length;
  console.log(`[mainnet:canary] Post-withdrawal cluster health: ${syncedCount}/${cluster.nodes.length} hosts voteStatus=synced!`);
  if (syncedCount < cluster.nodes.length) {
    throw new Error(`Cluster lost sync after MultiSigned withdrawals (${syncedCount}/${cluster.nodes.length} synced)`);
  }

  const proof = {
    verifiedAt: new Date().toISOString(),
    network: 'mainnet',
    mode: 'xahau-evernode-evr-xah-live-mainnet',
    activeChains,
    codeHash: cluster.codeHash,
    cumulativeEvrLeaseCost: cluster.cumulativeEvrSpent,
    nodes: cluster.nodes.map((n) => ({
      index: n.index,
      hostAddress: n.hostAddress,
      domain: n.domain,
      ip: n.ip,
      asn: n.asn,
      country: n.country,
      uriTokenId: n.uriTokenId,
      wsUrl: n.wsUrl,
    })),
    vaultAddresses: cluster.vaultAddresses,
    signerList: cluster.signerList,
    retiredProofs: cluster.retiredProofs || null,
    canary: {
      makerId,
      takerId,
      deposits,
      addLiquidity: addLiq,
      placeOrder: placeOrd,
      hybridSwap: swapOut,
      withdrawalIntents: { EVR: wdEvr, XAH: wdXah },
      settledOnLedgerMultiSign: settledXahau,
    },
    finalNodeStatuses: finalStatuses.map(({ appSt, hpSt }, i) => ({
      index: i + 1,
      lclSeqNo: hpSt?.ledgerSeqNo || appSt?.lastRound || 0,
      unlSize: hpSt?.unlCount || 0,
      voteStatus: hpSt?.voteStatus || 'unknown',
      peersCount: hpSt?.peersCount || 0,
      clusterLocked: Boolean(appSt?.clusterLocked),
      vaultTotals: appSt?.vaultTotals || null,
      btcTaprootVault: appSt?.vaultAddresses?.BTC || null,
      xahVault: appSt?.vaultAddresses?.XAH || null,
    })),
  };
  writeJsonAtomic(PROOF_FILE, proof, 0o644);
  console.log(`\n[mainnet:canary] LIVE EVERNODE MAINNET PROOF WRITTEN -> ${PROOF_FILE}`);
  return proof;
}

// ---------------------------------------------------------------------------
// Stage: sweep-pre-retire & teardown (Emergency & Post-Test Safety Tools)
// ---------------------------------------------------------------------------
async function stageSweepPreRetire(opts) {
  const wallets = loadWalletsOrThrow();
  const destXah = opts.toXah || wallets.tenant.address;
  const destXrp = opts.toXrp || wallets.trader.XRP.address;
  const destXlm = opts.toXlm || wallets.trader.XLM.address;

  const [xahVault, xrpVault, xlmVault] = await Promise.all([
    queryXrplAccountState(XAHAU_RPC_URL, wallets.vaultBootstrap.XAH.address),
    queryXrplAccountState(XRPL_RPC_URL, wallets.vaultBootstrap.XRP.address),
    queryStellarAccountState(STELLAR_HORIZON_URL, wallets.vaultBootstrap.XLM.address),
  ]);

  if (xahVault.exists && (xahVault.flags & LSF_DISABLE_MASTER) === 0) {
    const reserveDrops = BigInt(Math.round((1.0 + 0.2 * xahVault.ownerCount) * 1e6)) + 50000n;
    if (xahVault.drops > reserveDrops) {
      const sendDrops = xahVault.drops - reserveDrops;
      const res = await sendXrplSingleSigPayment({
        rpcUrl: XAHAU_RPC_URL,
        chain: 'XAH',
        fromWallet: wallets.vaultBootstrap.XAH,
        destination: destXah,
        amountDrops: sendDrops.toString(),
        networkId: 21337,
      });
      console.log(`[mainnet:sweep] Swept ${Number(sendDrops) / 1e6} XAH -> ${destXah} (${res.txHash})`);
    }
  } else if (xahVault.exists) {
    console.log('[mainnet:sweep] XAH Vault master key is already disabled (controlled by 4-of-5 MultiSign).');
  }

  if (xrpVault.exists && (xrpVault.flags & LSF_DISABLE_MASTER) === 0) {
    const reserveDrops = BigInt(Math.round((1.0 + 0.2 * xrpVault.ownerCount) * 1e6)) + 50000n;
    if (xrpVault.drops > reserveDrops) {
      const sendDrops = xrpVault.drops - reserveDrops;
      const res = await sendXrplSingleSigPayment({
        rpcUrl: XRPL_RPC_URL,
        chain: 'XRP',
        fromWallet: wallets.vaultBootstrap.XRP,
        destination: destXrp,
        amountDrops: sendDrops.toString(),
      });
      console.log(`[mainnet:sweep] Swept ${Number(sendDrops) / 1e6} XRP -> ${destXrp} (${res.txHash})`);
    }
  } else if (xrpVault.exists) {
    console.log('[mainnet:sweep] XRP Vault master key is already disabled (controlled by 4-of-5 MultiSign).');
  }

  const masterSigner = (xlmVault.signers || []).find((s) => s.key === wallets.vaultBootstrap.XLM.address);
  if (xlmVault.exists && (!masterSigner || Number(masterSigner.weight) > 0)) {
    const reserveStroops = 10_500_000n; // 1.05 XLM safe base reserve + fee
    if (xlmVault.stroops > reserveStroops) {
      const sendStroops = xlmVault.stroops - reserveStroops;
      const txXdr = buildStellarPaymentTx({
        source: wallets.vaultBootstrap.XLM.address,
        destination: destXlm,
        amountStroops: sendStroops,
        feeStroops: 200,
        sequence: xlmVault.sequence + 1n,
      });
      const res = await sendStellarSingleSigTx({ fromWallet: wallets.vaultBootstrap.XLM, txXdrBytes: txXdr });
      console.log(`[mainnet:sweep] Swept ${Number(sendStroops) / 1e7} XLM -> ${destXlm} (${res.txHash})`);
    }
  } else if (xlmVault.exists) {
    console.log('[mainnet:sweep] XLM Vault master weight is already 0 (controlled by 4-of-5 MultiSign).');
  }
}

/**
 * Verifies a Safe Enclave host's RSA-PSS signed `hostHardening` Integrity Check before
 * unsealing `swmkey_instanceKey` locally and unlocking Docker Swarm (plus optional
 * `superdex_kek` / `superdex_rpc` secret rotation). Fails closed on ANY confinement drift!
 */
async function attestAndUnlockSafeEnclaveNode({
  hostUrl,
  uriTokenId,
  ownerRawPrivHex,
  kekHex = null,
  rpcSecrets = null,
  requireTee = false,
  requireSignature = true,
  allowedApiHashes = null,
  allowedSshHashes = null,
  httpReq = httpRequest,
  timeoutMs = 10000,
}) {
  const base = String(hostUrl || '').replace(/\/+$/, '');
  if (!base) throw new Error('hostUrl is required for Safe Enclave unlock');
  if (!uriTokenId) throw new Error('uriTokenId is required for Safe Enclave unlock');

  // 1. Fetch & verify RSA-PSS signed Integrity Check before transmitting any secret
  const intRes = await httpReq(`${base}/integrity`, { method: 'GET', timeoutMs });
  if (intRes.statusCode < 200 || intRes.statusCode >= 300) {
    throw new Error(`Integrity Check HTTP ${intRes.statusCode} on ${base}`);
  }
  const intBody = JSON.parse(intRes.text || '{}');
  const reportObj = intBody.payload || intBody;
  const signedRaw = typeof intBody.rawPayload === 'string'
    ? intBody.rawPayload
    : (intBody.payload ? JSON.stringify(intBody.payload) : intRes.text);

  const att = verifySafeEnclaveAttestation(reportObj, {
    signatureBase64: intBody.signature || intBody.signatureBase64 || null,
    publicKeyPem: intBody.publicKeyPem || intBody.publicKey || null,
    signedRaw,
    requireSignature,
    requireTee,
    allowedApiHashes,
    allowedSshHashes,
  });
  if (!att.ok) {
    return {
      ok: false,
      unlocked: false,
      secretsRotated: false,
      attestation: att,
      error: `safe_enclave_attestation_failed:${att.errors.join(',')}`,
    };
  }

  // 2. Fetch or extract sealed SWMKEY (`swmkey_instanceKey`) and decrypt locally with tenant Ed25519 key
  let sealedKeyB64 = intBody.swmkey_instanceKey || null;
  if (!sealedKeyB64) {
    const keyRes = await httpReq(`${base}/api-swarmunlock?container=${encodeURIComponent(uriTokenId)}`, {
      method: 'GET',
      timeoutMs,
    });
    if (keyRes.statusCode < 200 || keyRes.statusCode >= 300) {
      throw new Error(`Failed to fetch sealed Swarm key (HTTP ${keyRes.statusCode})`);
    }
    const keyJson = JSON.parse(keyRes.text || '{}');
    sealedKeyB64 = keyJson.swmkey_instanceKey || keyJson.sealedKey || null;
  }
  if (!sealedKeyB64) {
    throw new Error('Host did not return swmkey_instanceKey sealed ciphertext');
  }

  const swarmUnlockKey = openSwarmSealedKey(sealedKeyB64, ownerRawPrivHex, { validateSwarmKeyFormat: true });

  // 3. Submit decrypted Swarm unlock key over HTTPS ONLY after attestation verified
  const unlockRes = await httpReq(`${base}/api-swarmunlock`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ container: uriTokenId, unlockKey: swarmUnlockKey }),
    timeoutMs,
  });
  if (unlockRes.statusCode < 200 || unlockRes.statusCode >= 300) {
    throw new Error(`Swarm unlock POST failed (HTTP ${unlockRes.statusCode}): ${unlockRes.text?.slice(0, 160) || ''}`);
  }

  // 4. Rotate per-node Swarm secrets (`superdex_kek` / `superdex_rpc`) after verified unlock
  let secretsRotated = false;
  if (kekHex || rpcSecrets) {
    const secretsPayload = {};
    if (kekHex) secretsPayload.superdex_kek = kekHex;
    if (rpcSecrets) {
      secretsPayload.superdex_rpc = typeof rpcSecrets === 'string' ? rpcSecrets : JSON.stringify(rpcSecrets);
    }
    const secRes = await httpReq(`${base}/api-secrets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ container: uriTokenId, secrets: secretsPayload }),
      timeoutMs,
    });
    if (secRes.statusCode < 200 || secRes.statusCode >= 300) {
      throw new Error(`Safe Enclave secret rotation failed (HTTP ${secRes.statusCode})`);
    }
    secretsRotated = true;
  }

  return {
    ok: true,
    unlocked: true,
    secretsRotated,
    attestation: att,
  };
}

async function stageUnlock(opts) {
  if (!fs.existsSync(CLUSTER_FILE)) {
    throw new Error(`No cluster file found at ${CLUSTER_FILE}; run --stage deploy --safe-enclave first.`);
  }
  const cluster = JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'));
  const results = [];
  for (const n of cluster.nodes || []) {
    const hostUrl = n.enclaveApiUrl || `https://${n.domain}:3000`;
    console.log(`[mainnet:unlock] Attesting & unlocking Safe Enclave node #${n.index} (${n.domain})...`);
    const r = await attestAndUnlockSafeEnclaveNode({
      hostUrl,
      uriTokenId: n.uriTokenId,
      ownerRawPrivHex: cluster.ownerRawPrivHex,
      kekHex: n.enclaveKekHex || null,
      requireTee: opts.requireTee,
    });
    if (!r.ok) {
      console.error(`  [BLOCKED] ${n.domain} failed attestation: ${r.error}`);
    } else {
      console.log(`  [UNLOCKED] ${n.domain} (tee=${r.attestation.teeType}, secretsRotated=${r.secretsRotated})`);
    }
    results.push({ node: n.domain, ...r });
  }
  return results;
}

async function stageTeardown() {
  const wallets = loadWalletsOrThrow();
  if (!fs.existsSync(CLUSTER_FILE)) {
    console.log(`[mainnet:teardown] No cluster file found at ${CLUSTER_FILE}; nothing to terminate.`);
    return;
  }
  const cluster = JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'));
  const evernode = loadEvernodeClient();
  await evernode.Defaults.useNetwork('mainnet');
  const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
  await xrplApi.connect();
  evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
  const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
  try {
    await tenant.connect();
    for (const n of cluster.nodes || []) {
      if (!n.uriTokenId) continue;
      try {
        await tenant.terminateLease(n.uriTokenId);
        console.log(`[mainnet:teardown] Terminated Evernode lease ${n.uriTokenId} (${n.domain})`);
      } catch (err) {
        console.warn(`[mainnet:teardown] Could not terminate ${n.uriTokenId}: ${err?.message || err}`);
      }
    }
  } finally {
    await tenant.disconnect().catch(() => {});
    await xrplApi.disconnect().catch(() => {});
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.stage === 'init') {
    stageInit(opts);
  } else if (opts.stage === 'preflight' || opts.stage === 'status') {
    await stagePreflight(opts);
  } else if (opts.stage === 'deploy') {
    await stageDeploy(opts);
  } else if (opts.stage === 'unlock') {
    await stageUnlock(opts);
  } else if (opts.stage === 'retire') {
    await stageRetire(opts);
  } else if (opts.stage === 'canary') {
    await runStageCanary(opts);
  } else if (opts.stage === 'sweep-pre-retire' || opts.stage === 'sweep') {
    await stageSweepPreRetire(opts);
  } else if (opts.stage === 'teardown') {
    await stageTeardown();
  } else {
    throw new Error(`Unknown stage "${opts.stage}". Supported: init | preflight | deploy | unlock | retire | canary | sweep-pre-retire | teardown`);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error('run-mainnet failed:', err?.message || err);
    process.exit(1);
  });
}

module.exports = {
  parseArgs,
  buildPublicFundingSummary,
  computeBidirectionalPeerDegrees,
  generateXrplWallet,
  generateStellarWallet,
  generateBtcTaprootWallet,
  generateHpOwnerKeypair,
  signHpOwnerPayload,
  attestAndUnlockSafeEnclaveNode,
};
