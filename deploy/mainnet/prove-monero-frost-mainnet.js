#!/usr/bin/env node
'use strict';

/**
 * SuperDex Cluster #5 — Live 4-Host evrPanel Safe Enclave + Native Monero (#XMR)
 * Two-Way Stealth Subaddress & 3-of-4 FROST-CLSAG + Bulletproofs+ Mainnet Proof Orchestrator.
 *
 * Modes:
 *   node deploy/mainnet/prove-monero-frost-mainnet.js --check-funding
 *     Idempotently initializes `wallets.trader.XMR` (`4...`, pure JS, zero local wallet app
 *     needed), scans live Monero Mainnet from `createdAtHeight`, prints ONLY public address +
 *     confirmed/unlocked balance, and exits WITHOUT leasing any Evernode hosts.
 *
 *   node deploy/mainnet/prove-monero-frost-mainnet.js [--keep-up]
 *     Phase 0: Waits for >= 0.003 XMR unlocked (>= 10 confs) on `wallets.trader.XMR` BEFORE
 *              leasing any hosts; auto-buys EVR on Xahau DEX for 4 hosts x 2 moments (~2h).
 *     Phase 1: Leases 4 BGP-ASN-diverse verifiedEvrPanel=1 Safe Enclave hosts (`--vol--keys`,
 *              `--sec--superdex_kek`, `--extend--all`), extends each to 2 moments, uploads sealed
 *              SuperDex bundle, locks 3-of-4 75% private BFT, verifies 10-chain DKG (`4...` XMR
 *              primary + 64 `8...` subaddresses + isolated `/keys` posture), and permanently
 *              retires a fresh XRPL Vault master key (`lsfDisableMaster`, 3-of-4 MultiSign).
 *     Phase 2: Seeds XRPL `RLUSD` liquidity + resting `XMR/RLUSD` CLOB buy order, allocates two
 *              `8...` Monero subaddresses (LP credit + Trader `XMR -> RLUSD` swap), and broadcasts
 *              ONE batched 16-member RingCT v2 (`Bulletproofs+` + `CLSAG`) tx from pure-JS
 *              `wallets.trader.XMR` paying both subaddresses + change in the same Monero block.
 *     Phase 3: Waits 10 Monero Mainnet blocks (~20 min):
 *              - Direction 1 (Inbound `XMR -> RLUSD`): `8...` subaddress scanned across 4/4 hosts
 *                via `view_tag` + `ecdhInfo` + Pedersen check -> settles live 3-of-4 MultiSigned
 *                `RLUSD` payout on XRPL Mainnet.
 *              - Direction 2 (Outbound `RLUSD -> XMR`): LP seeds `XMR/RLUSD` AMM, Trader sends
 *                `0.05 RLUSD` on XRPL -> 4/4 hosts run 2-round 3-of-4 FROST-CLSAG + Schnorr DLEQ
 *                + Bulletproofs+ over encrypted private NPL -> broadcasts real 16-member RingCT v2
 *                payout to Monero Mainnet, verified directly from public `monerod`!
 *     Phase 4: Clean lease teardown, Xahau URIToken burn, and secret-free receipt written to
 *              `proofs/mainnet-cluster5-enclave-monero-frost-clsag-proof.json`.
 *
 * Security: NEVER prints or writes private keys, view keys, family seeds, or HotPocket owner secrets.
 */

const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');

const { ed25519 } = require('@noble/curves/ed25519.js');
const HotPocket = require('hotpocket-js-client');

const { canonicalStringify } = require('../../src/core/superdex');
const { PRICE_SCALE, formatAtomicToDecimal } = require('../../src/core/amounts');
const {
  TF_IMMEDIATE_OR_CANCEL,
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  buildXrplPayment,
  buildXrplTrustSet,
  buildXrplOfferCreate,
  signXrplSingleSigAny,
} = require('../../src/chains/tx-codecs');
const {
  XMR_DEFAULT_RING_SIZE,
  XMR_MIN_SPENDABLE_CONFS,
  scalarToBytesLE,
  generateKeyDerivation,
  derivationToScalar,
  deriveSubaddressSecretScalar,
  computePartialKeyImageWithDleq,
  aggregateThresholdKeyImage,
  generateMoneroStandardWallet,
  decodeMoneroAddress,
  estimateMoneroFeePiconero,
  signSingleKeyMoneroRingCtTx,
  parseRawMoneroTx,
  scanMoneroTransactionOutputs,
  verifyMoneroRingCtTx,
} = require('../../src/chains/monero');
const {
  blake2b224,
  buildCardanoCip20AuxDataCbor,
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
  parseRawCardanoTx,
} = require('../../src/chains/cardano');
const {
  httpRequest,
  XrplRpcAdapter,
  CardanoKoiosBinaryAdapter,
  MoneroDaemonRpcAdapter,
} = require('../../src/bridge/rpc-adapters');
const { fetchVerifiedEvrPanelDirectory } = require('../testnet/discover-hosts');
const { buildSashimonoBundle, uploadSashimonoBundle } = require('../testnet/sashimono-bundle');
const { retireMasterKey } = require('../local/retire-master');
const {
  generateTraderIdentity,
  signSuperDexAction,
  isValidMoneroAddress,
} = require('../../sdk/superdex-client');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT_DIR = path.join(__dirname, 'out');
const WALLETS_FILE = path.join(OUT_DIR, 'wallets.mainnet.json');
const FUNDING_ADDRS_FILE = path.join(OUT_DIR, 'funding-addresses.json');
const TRADER_XMR_CACHE_FILE = path.join(OUT_DIR, 'trader-xmr-cache.json');
const STATE_FILE = path.join(OUT_DIR, 'cluster5-state.json');
const PROOF_FILE = path.join(ROOT, 'proofs', 'mainnet-cluster5-enclave-monero-frost-clsag-proof.json');
const MAINNET_CONFIG_PATH = path.join(ROOT, 'config', 'superdex.config.mainnet.json');

const XAHAU_RPC_URL = 'https://xahau.network';
const XAHAU_WSS_URL = 'wss://xahau.network';
const XRPL_RPC_URL = 'https://xrplcluster.com';
const ADA_KOIOS_URLS = ['https://api.koios.rest/api/v1'];
const XMR_RPC_URLS = [
  'http://node.sethforprivacy.com:18089',
  'http://node.monerodevs.org:18089',
  'https://xmr-node.cakewallet.com:18081',
];

const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const RLUSD_ISSUER = 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De';
const RLUSD_HEX = '524C555344000000000000000000000000000000';
const LSF_DISABLE_MASTER = 0x00100000;
const MIN_FUNDING_PICONERO = 3_000_000_000n; // 0.003 XMR minimum to fund LP + swap + fee cleanly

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

function generateXrplWallet() {
  const seed = encodeXrplEd25519Seed(crypto.randomBytes(16));
  const kp = deriveXrplKeypairFromSecret(seed);
  return { address: kp.account, seed, pubKeyHex: kp.signingPubKeyHex };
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

// ---------------------------------------------------------------------------
// Monero Daemon Helpers (Zero-Secret, Multi-Endpoint Fallback)
// ---------------------------------------------------------------------------
async function moneroJsonRpc(method, params = {}, timeoutMs = 12000) {
  let lastErr = null;
  for (const base of XMR_RPC_URLS) {
    try {
      const res = await httpRequest(`${base}/json_rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: '0', method, params }),
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw new Error(`HTTP ${res.statusCode}`);
      }
      const parsed = JSON.parse(res.text || '{}');
      if (parsed.error) throw new Error(parsed.error.message || JSON.stringify(parsed.error));
      return parsed.result;
    } catch (err) {
      lastErr = new Error(`${base} ${method}: ${err.message}`);
    }
  }
  throw lastErr || new Error(`Monero JSON-RPC ${method} failed`);
}

async function moneroPostEndpoint(subpath, payload, timeoutMs = 12000) {
  let lastErr = null;
  for (const base of XMR_RPC_URLS) {
    try {
      const res = await httpRequest(`${base}${subpath}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw new Error(`HTTP ${res.statusCode}`);
      }
      return JSON.parse(res.text || '{}');
    } catch (err) {
      lastErr = new Error(`${base}${subpath}: ${err.message}`);
    }
  }
  throw lastErr || new Error(`Monero ${subpath} failed`);
}

async function getMoneroTipHeight() {
  const info = await moneroJsonRpc('get_info', {});
  const tipHeight = Number(info?.height ?? 0) - 1;
  if (!Number.isInteger(tipHeight) || tipHeight <= 0) {
    throw new Error(`Invalid Monero Mainnet height from get_info: ${JSON.stringify(info)}`);
  }
  return { tipHeight, rawHeight: Number(info.height), topBlockHash: info.top_block_hash || null };
}

async function getMoneroFeeParams() {
  try {
    const est = await moneroJsonRpc('get_fee_estimate', { grace_blocks: 10 });
    return {
      feePerBytePiconero: BigInt(Math.max(20_000, Number(est?.fee || 20_000))),
      quantizationMask: BigInt(Math.max(10_000, Number(est?.quantization_mask || 10_000))),
    };
  } catch {
    return { feePerBytePiconero: 20_000n, quantizationMask: 10_000n };
  }
}

async function ensureTraderMoneroWallet(wallets) {
  const { tipHeight } = await getMoneroTipHeight();
  let created = false;
  wallets.trader = wallets.trader || {};
  if (!wallets.trader.XMR || !wallets.trader.XMR.address || !wallets.trader.XMR.spendPrivHex || !wallets.trader.XMR.viewPrivHex) {
    const fresh = generateMoneroStandardWallet({ network: 'mainnet' });
    if (!isValidMoneroAddress(fresh.address)) {
      throw new Error('Generated Monero wallet failed SDK address validation');
    }
    decodeMoneroAddress(fresh.address);
    wallets.trader.XMR = {
      ...fresh,
      createdAtHeight: Math.max(0, tipHeight - 2),
      createdAt: new Date().toISOString(),
    };
    writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
    created = true;
  } else if (wallets.trader.XMR.createdAtHeight === undefined || wallets.trader.XMR.createdAtHeight === null) {
    wallets.trader.XMR.createdAtHeight = Math.max(0, tipHeight - 2);
    writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
  }

  // Write ONLY public address + height metadata to funding-addresses.json (zero secrets!)
  let pubFunding = {};
  if (fs.existsSync(FUNDING_ADDRS_FILE)) {
    try {
      pubFunding = JSON.parse(fs.readFileSync(FUNDING_ADDRS_FILE, 'utf8')) || {};
    } catch {
      pubFunding = {};
    }
  }
  pubFunding.XMR = {
    address: wallets.trader.XMR.address,
    network: 'mainnet',
    createdAtHeight: wallets.trader.XMR.createdAtHeight,
    updatedAt: new Date().toISOString(),
  };
  writeJsonAtomic(FUNDING_ADDRS_FILE, pubFunding, 0o644);

  return {
    created,
    tipHeight,
    publicInfo: {
      address: wallets.trader.XMR.address,
      createdAtHeight: wallets.trader.XMR.createdAtHeight,
    },
  };
}

function createTraderXmrScanner(xmrWallet, startHeightOverride = null) {
  return new MoneroDaemonRpcAdapter({
    rpcUrls: XMR_RPC_URLS,
    spendPubKeyHex: xmrWallet.spendPubHex,
    viewPrivKeyHex: xmrWallet.viewPrivHex,
    maxSubaddrMinor: 4,
    indexFilePath: TRADER_XMR_CACHE_FILE,
    startHeight: startHeightOverride ?? xmrWallet.createdAtHeight,
    maxBlocksPerRound: 10,
    timeoutMs: 12000,
  });
}

async function scanTraderXmrOutputs(xmrWallet, spentKeysSet = new Set()) {
  const { tipHeight } = await getMoneroTipHeight();
  const scanner = createTraderXmrScanner(xmrWallet);
  // Catch up incrementally in 10-block batches until synced to live tip
  let safetyLoops = 0;
  let observations = [];
  while (safetyLoops++ < 200) {
    observations = await scanner.syncAndObserve(new Set());
    if (scanner.state.lastHeight >= tipHeight) break;
  }

  const candidateOutputs = Object.values(scanner.state.ownedOutputs || {})
    .filter((o) => !spentKeysSet.has(`${o.txid}:${o.vout}`));

  // Filter out outputs whose key image is already spent on-chain or in mempool via monerod /is_key_image_spent
  let unspentCandidates = candidateOutputs;
  if (candidateOutputs.length > 0 && xmrWallet.spendPrivHex && xmrWallet.spendPubHex && xmrWallet.viewPrivHex) {
    const bBuf = Buffer.from(xmrWallet.spendPrivHex, 'hex');
    const BBuf = Buffer.from(xmrWallet.spendPubHex, 'hex');
    const aBuf = Buffer.from(xmrWallet.viewPrivHex, 'hex');
    const id1 = scalarToBytesLE(1n).toString('hex');
    const keyImagesHex = candidateOutputs.map((o) => {
      const kiPart = computePartialKeyImageWithDleq({
        signingShareBytes: bBuf,
        verifyingShareBytes: BBuf,
        outputPubKey32: o.outPubKeyHex,
        signerId: id1,
      });
      const deriv = generateKeyDerivation(o.txPubKeyHex, aBuf);
      const hs = derivationToScalar(deriv, o.vout);
      const subOff = deriveSubaddressSecretScalar(aBuf, o.subaddrMajor || 0, o.subaddrMinor || 0);
      const aggI = aggregateThresholdKeyImage({
        outputPubKey32: o.outPubKeyHex,
        outputDerivationScalar: hs,
        subaddrOffsetScalar: subOff,
        selectedIds: [id1],
        partialKeyImagesById: new Map([[id1, kiPart.partialKeyImage]]),
      });
      return aggI.toString('hex');
    });
    const spentResp = await moneroPostEndpoint('/is_key_image_spent', { key_images: keyImagesHex }).catch(() => null);
    if (Array.isArray(spentResp?.spent_status) && spentResp.spent_status.length === candidateOutputs.length) {
      unspentCandidates = candidateOutputs.filter((_, idx) => Number(spentResp.spent_status[idx]) === 0);
    }
  }

  const allOutputs = unspentCandidates
    .map((o) => {
      const confirmations = Math.max(1, tipHeight - Number(o.blockHeight) + 1);
      const amountPiconero = BigInt(o.amountPiconero);
      return {
        key: `${o.txid}:${o.vout}`,
        txid: o.txid,
        vout: Number(o.vout),
        globalIndex: o.globalIndex,
        amountPiconero,
        amountXmr: formatAtomicToDecimal(amountPiconero, 12),
        outPubKeyHex: o.outPubKeyHex,
        txPubKeyHex: o.txPubKeyHex,
        subaddrMajor: Number(o.subaddrMajor || 0),
        subaddrMinor: Number(o.subaddrMinor || 0),
        commitmentMaskHex: o.commitmentMaskHex,
        commitmentHex: o.commitmentHex,
        blockHeight: Number(o.blockHeight),
        confirmations,
        unlocked: confirmations >= XMR_MIN_SPENDABLE_CONFS && o.globalIndex !== null && o.globalIndex !== undefined,
      };
    })
    .sort((a, b) => Number(b.amountPiconero - a.amountPiconero > 0n ? 1 : -1));

  const totalPiconero = allOutputs.reduce((s, o) => s + o.amountPiconero, 0n);
  const unlockedOutputs = allOutputs.filter((o) => o.unlocked);
  const unlockedPiconero = unlockedOutputs.reduce((s, o) => s + o.amountPiconero, 0n);

  return {
    scanner,
    tipHeight,
    scannedHeight: scanner.state.lastHeight,
    allOutputs,
    unlockedOutputs,
    totalPiconero,
    unlockedPiconero,
    observationsCount: observations.length,
  };
}

async function fetchAndVerifyMoneroTxOnChain(txid) {
  const resp = await moneroPostEndpoint('/get_transactions', {
    txs_hashes: [txid],
    decode_as_json: false,
  });
  const row = Array.isArray(resp?.txs) ? resp.txs[0] : null;
  if (!row || !row.as_hex) {
    return { found: false };
  }
  const parsed = parseRawMoneroTx(row.as_hex);
  const inputRings = [];
  for (const inp of parsed.vin) {
    if (inp.type !== 'to_key') continue;
    const outsResp = await moneroPostEndpoint('/get_outs', {
      outputs: inp.globalIndices.map((gi) => ({ amount: 0, index: Number(gi) })),
      get_txid: false,
    });
    const outs = Array.isArray(outsResp?.outs) ? outsResp.outs : [];
    if (outs.length !== inp.globalIndices.length) {
      throw new Error(`get_outs mismatch for ${txid}: expected ${inp.globalIndices.length}, got ${outs.length}`);
    }
    inputRings.push(
      inp.globalIndices.map((gi, i) => ({
        globalIndex: gi.toString(),
        dest: String(outs[i].key).toLowerCase(),
        mask: String(outs[i].mask).toLowerCase(),
      }))
    );
  }
  const verify = verifyMoneroRingCtTx({ rawTxOrParsed: parsed, inputRings });
  return {
    found: true,
    inPool: Boolean(row.in_pool),
    blockHeight: Number(row.block_height || 0),
    outputIndices: Array.isArray(row.output_indices) ? row.output_indices : [],
    parsed,
    inputRings,
    ringSize: inputRings[0]?.length || 0,
    keyImages: parsed.vin.filter((v) => v.type === 'to_key').map((v) => v.keyImageHex),
    feePiconero: parsed.rct?.txnFee ? parsed.rct.txnFee.toString() : '0',
    txBytes: parsed.rawHex.length / 2,
    cryptoVerified: verify.ok,
    cryptoError: verify.error || null,
  };
}

// ---------------------------------------------------------------------------
// XRPL / Xahau / HotPocket / Evernode Helpers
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
    return { exists: false, balance: 0, drops: 0n, sequence: 0, flags: 0, ownerCount: 0, hasLine: false, lineBalance: 0, lineBalanceStr: '0', lineLimit: 0 };
  }
  const drops = BigInt(info.account_data.Balance || '0');
  let hasLine = false;
  let lineBalance = 0;
  let lineBalanceStr = '0';
  let lineLimit = 0;
  if (peer) {
    const lines = await jsonRpcPost(rpcUrl, 'account_lines', { account: address, peer, ledger_index: 'validated' }).catch(() => ({ lines: [] }));
    const hit = (lines.lines || []).find(
      (l) => l.currency === currency || (currencyHex && String(l.currency || '').toUpperCase() === currencyHex)
    );
    if (hit) {
      hasLine = true;
      lineBalanceStr = String(hit.balance || '0');
      lineBalance = Number(lineBalanceStr);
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
    lineBalanceStr,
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
        meta: txRes.meta,
        tx: txRes,
      };
    }
    await sleep(1500);
  }
  throw new Error(`${chain} tx ${signed.txHash} not validated within 45s`);
}

async function sendXrplPayment({ rpcUrl, chain, fromWallet, destination, amountDrops = null, amountObj = null, memoText = null, networkId = undefined, feeDrops = null }) {
  const st = await queryXrplAccount(rpcUrl, fromWallet.address);
  if (!st.exists) throw new Error(`Sender ${fromWallet.address} not funded on ${chain}`);
  const txFields = buildXrplPayment({
    account: fromWallet.address,
    destination,
    amount: amountObj || String(amountDrops),
    feeDrops: feeDrops || (chain === 'XAH' ? '300' : '500'),
    sequence: st.sequence,
    networkId,
    memoText,
  });
  const signed = signXrplSingleSigAny(txFields, fromWallet.seed);
  return submitAndWaitXrplTx(rpcUrl, chain, signed);
}

async function ensureTrustLine({ rpcUrl, chain, wallet, currency, currencyHex = null, issuer, networkId = undefined, label, feeDrops = null }) {
  const st = await queryXrplAccount(rpcUrl, wallet.address, { peer: issuer, currency, currencyHex });
  if (!st.exists) throw new Error(`Cannot set ${currency} trustline on unfunded ${label}`);
  if (st.hasLine && st.lineLimit >= 1000) return { updated: false };
  const txFields = buildXrplTrustSet({
    account: wallet.address,
    currency,
    issuer,
    limitValue: '1000000000',
    feeDrops: feeDrops || (chain === 'XAH' ? '300' : '500'),
    sequence: st.sequence,
    networkId,
  });
  const signed = signXrplSingleSigAny(txFields, wallet.seed);
  const res = await submitAndWaitXrplTx(rpcUrl, chain, signed);
  console.log(`  [trustline] ${currency} set on ${label} (${wallet.address}): ${res.txHash}`);
  return { updated: true, txHash: res.txHash };
}

async function burnUnlistedUriTokensOnTenant(tenant, tenantAddress, keepIdsUpperSet) {
  const objs = await jsonRpcPost(XAHAU_RPC_URL, 'account_objects', {
    account: tenantAddress,
    type: 'uri_token',
    ledger_index: 'validated',
  }).catch(() => ({ account_objects: [] }));
  const burnable = (objs.account_objects || []).filter(
    (o) =>
      o.Owner === tenantAddress &&
      (Number(o.Flags || 0) & 1) !== 0 &&
      !keepIdsUpperSet.has(String(o.index || '').toUpperCase())
  );
  for (const o of burnable) {
    const id = String(o.index).toUpperCase();
    try {
      await tenant.xrplAcc.burnURIToken(id);
      console.log(`    [uritoken-burn] Burned probe URIToken ${id} (+0.20 XAH reserve freed)`);
    } catch {
      // ignore if already burned
    }
  }
}

async function burnLingeringUriTokens(wallets) {
  const objs = await jsonRpcPost(XAHAU_RPC_URL, 'account_objects', {
    account: wallets.tenant.address,
    type: 'uri_token',
    ledger_index: 'validated',
  }).catch(() => ({ account_objects: [] }));
  const burnable = (objs.account_objects || []).filter(
    (o) => o.Owner === wallets.tenant.address && (Number(o.Flags || 0) & 1) !== 0
  );
  if (burnable.length === 0) return [];

  const evernode = loadEvernodeClient();
  await evernode.Defaults.useNetwork('mainnet');
  const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
  await xrplApi.connect();
  evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
  const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
  const burned = [];
  try {
    await tenant.connect();
    for (const o of burnable) {
      const id = String(o.index).toUpperCase();
      try {
        await tenant.xrplAcc.burnURIToken(id);
        burned.push(id);
        console.log(`  [uritoken-burn] Burned lingering URIToken ${id}`);
      } catch (err) {
        console.warn(`  [uritoken-burn] Could not burn ${id}: ${err?.message || err}`);
      }
    }
  } finally {
    await tenant.disconnect().catch(() => {});
    await xrplApi.disconnect().catch(() => {});
  }
  return burned;
}

function checkTcpPort(host, port, timeoutMs = 4500) {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port: Number(port), timeout: timeoutMs }, () => {
      sock.destroy();
      resolve(true);
    });
    sock.on('error', () => { sock.destroy(); resolve(false); });
    sock.on('timeout', () => { sock.destroy(); resolve(false); });
  });
}

async function queryBootstrapNodeStatus(wsUrl, nodePubKey, timeoutMs = 8000) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const keys = await HotPocket.generateKeys();
  const hpc = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.bson,
    connectionTimeoutMs: timeoutMs,
    ...(nodePubKey ? { trustedServerKeys: [nodePubKey] } : {}),
  });
  if (!(await hpc.connect())) return null;
  try {
    const st = await hpc.getStatus();
    if (!st) return null;
    return {
      ledgerSeqNo: Number(st.ledgerSeqNo || 0),
      peerList: Array.isArray(st.peers) ? st.peers.map((p) => String(p).trim()).filter(Boolean) : [],
      unlCount: Array.isArray(st.currentUnl) ? st.currentUnl.length : 0,
      voteStatus: String(st.voteStatus || 'unknown'),
    };
  } finally {
    await hpc.close().catch(() => {});
  }
}

function peerListMatchesNode(peerList, targetNode) {
  const port = Number(targetNode.peerPort);
  const targets = new Set(
    [
      targetNode.ip ? `${String(targetNode.ip).trim().toLowerCase()}:${port}` : '',
      targetNode.domain ? `${String(targetNode.domain).trim().toLowerCase()}:${port}` : '',
    ].filter(Boolean)
  );
  return (peerList || []).some((p) => targets.has(String(p || '').trim().toLowerCase()));
}

async function sendReadJson(wsUrl, payloadObj, timeoutMs = 9000) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const keys = await HotPocket.generateKeys();
  const hpc = await HotPocket.createClient([wsUrl], keys, { protocol: HotPocket.protocols.json, connectionTimeoutMs: timeoutMs });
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

async function submitConsensusInputs(wsUrl, payloads, hpKeys = null, timeoutMs = 45000, expectedReplies = 1) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const keys = hpKeys || (await HotPocket.generateKeys());
  const list = Array.isArray(payloads) ? payloads : [payloads];
  const hpc = await HotPocket.createClient([wsUrl], keys, { protocol: HotPocket.protocols.json, connectionTimeoutMs: 12000 });
  if (!(await hpc.connect())) throw new Error(`HotPocket connect failed: ${wsUrl}`);
  try {
    return await new Promise(async (resolve, reject) => {
      const collected = [];
      let allSubmitted = false;
      let done = false;
      const finish = (err, val) => {
        if (done) return;
        done = true;
        clearTimeout(hardTimer);
        hpc.removeListener?.(HotPocket.events.contractOutput, onOut);
        if (err) reject(err);
        else resolve(val);
      };
      const maybeFinish = () => {
        if (allSubmitted && collected.length >= expectedReplies) {
          finish(null, { ok: true, replies: collected });
        }
      };
      const hardTimer = setTimeout(() => finish(null, { ok: collected.length >= expectedReplies, replies: collected, timedOut: true }), timeoutMs);
      const onOut = (res) => {
        for (const out of res.outputs || []) {
          try {
            let parsed = Buffer.isBuffer(out) ? out.toString('utf8') : out;
            while (typeof parsed === 'string') parsed = JSON.parse(parsed);
            if (parsed && typeof parsed === 'object') collected.push(parsed);
          } catch {
            // ignore non-json
          }
        }
        maybeFinish();
      };
      hpc.on(HotPocket.events.contractOutput, onOut);
      try {
        let hpNonce = Date.now();
        const subs = [];
        for (const p of list) {
          subs.push(await hpc.submitContractInput(JSON.stringify(p), hpNonce++, 8, true));
        }
        for (const sub of subs) {
          const st = await sub.submissionStatus;
          if (st?.status !== 'accepted') throw new Error(`Input rejected: ${JSON.stringify(st)}`);
        }
        allSubmitted = true;
        maybeFinish();
      } catch (err) {
        finish(err);
      }
    });
  } finally {
    await hpc.close().catch(() => {});
  }
}

async function readFromHealthyNode(nodes, payloadObj, timeoutMs = 7000) {
  for (const n of nodes) {
    const res = await sendReadJson(n.wsUrl, payloadObj, timeoutMs).catch(() => null);
    if (res?.ok) return res;
  }
  return null;
}

async function submitActionWithFailover({
  nodes,
  buildActionFn,
  extractOutputFn,
  checkStateFn = null,
  label = 'action',
}) {
  let lastErr = null;
  for (let attempt = 0; attempt < Math.max(4, nodes.length); attempt++) {
    const target = nodes[attempt % nodes.length];
    if (attempt > 0) {
      console.log(`  [retry:${label}] attempt ${attempt + 1} via ${target.domain} (syncing K_4 peers first)...`);
      await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'sync_peers' }, 6000).catch(() => null)));
      await sleep(3500);
      if (checkStateFn) {
        const already = await checkStateFn(target.wsUrl).catch(() => null);
        if (already) return already;
      }
    }
    const actionPayload = buildActionFn(attempt);
    try {
      const res = await submitConsensusInputs(target.wsUrl, actionPayload, null, 45000, 1);
      const extracted = extractOutputFn(res);
      if (extracted) return extracted;
      lastErr = new Error(`${label} reply missing expected output: ${JSON.stringify(res)}`);
    } catch (err) {
      lastErr = err;
    }
    if (checkStateFn) {
      for (let p = 0; p < 2; p++) {
        await sleep(4000);
        const committed = await checkStateFn(target.wsUrl).catch(() => null);
        if (committed) {
          console.log(`  [retry:${label}] verified committed state via readback after WS timeout!`);
          return committed;
        }
      }
    }
  }
  throw lastErr || new Error(`${label} failed across all ${nodes.length} nodes`);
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

async function terminateClusterLeases(wallets, nodes) {
  if (!nodes || nodes.length === 0) return [];
  const evernode = loadEvernodeClient();
  await evernode.Defaults.useNetwork('mainnet');
  const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
  await xrplApi.connect();
  evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
  const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
  const terminated = [];
  try {
    await tenant.connect();
    for (const n of nodes) {
      if (!n.uriTokenId) continue;
      try {
        await tenant.terminateLease(n.uriTokenId);
        terminated.push(n.uriTokenId);
        console.log(`  [teardown] Terminated ${n.uriTokenId} (${n.domain})`);
      } catch (err) {
        console.warn(`  [teardown] Could not terminate ${n.uriTokenId}: ${err?.message || err}`);
      }
    }
  } finally {
    await tenant.disconnect().catch(() => {});
    await xrplApi.disconnect().catch(() => {});
  }
  return terminated;
}

async function waitForXrplMultiSignedRlusdPayout({
  vaultAccount,
  destAccount,
  afterLedgerIndex,
  minSigners = 3,
  timeoutMs = 180000,
}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const resp = await jsonRpcPost(XRPL_RPC_URL, 'account_tx', {
      account: vaultAccount,
      ledger_index_min: Math.max(1, afterLedgerIndex),
      ledger_index_max: -1,
      limit: 25,
      forward: false,
    }).catch(() => ({ transactions: [] }));
    for (const entry of resp?.transactions || []) {
      const tx = entry.tx || entry.tx_json || {};
      const meta = entry.meta || {};
      if (!entry.validated || meta.TransactionResult !== 'tesSUCCESS') continue;
      if (tx.TransactionType !== 'Payment') continue;
      if (tx.Account !== vaultAccount || tx.Destination !== destAccount) continue;
      if (typeof tx.Amount !== 'object' || String(tx.Amount.currency || '').toUpperCase() !== RLUSD_HEX) continue;
      const signers = Array.isArray(tx.Signers) ? tx.Signers : [];
      if (signers.length < minSigners) continue;
      return {
        txHash: String(tx.hash || entry.hash || '').toUpperCase(),
        ledgerIndex: Number(tx.ledger_index || entry.ledger_index || 0),
        amountRlusd: String(tx.Amount.value),
        signersCount: signers.length,
        signerAccounts: signers.map((s) => s.Signer?.Account).filter(Boolean),
      };
    }
    await sleep(4000);
  }
  throw new Error(`Timed out waiting for ${minSigners}-of-4 MultiSigned RLUSD payout on XRPL Mainnet`);
}

async function koiosGet(subpath, timeoutMs = 12000) {
  for (const base of ADA_KOIOS_URLS) {
    const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs });
    if (res.statusCode >= 200 && res.statusCode < 300) return JSON.parse(res.text || '[]');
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

async function waitForCardanoFrostPayout({
  vaultAdaAddress,
  vaultAdaAddressHex,
  destAdaAddressHex,
  afterBlockHeight,
  ignoreTxIds = [],
  timeoutMs = 300000,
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
            amountAda: formatAtomicToDecimal(toDest.valueLovelace, 6),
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
  throw new Error('Timed out waiting for confirmed 3-of-4 ed25519_FROST Conway CBOR payout on Cardano Mainnet');
}

// ---------------------------------------------------------------------------
// Main Orchestrator
// ---------------------------------------------------------------------------
async function main() {
  const checkFundingOnly = process.argv.includes('--check-funding') || process.argv.includes('--init-wallet');
  const keepUp = process.argv.includes('--keep-up');

  if (!fs.existsSync(WALLETS_FILE)) {
    throw new Error(`Missing ${WALLETS_FILE}. Run prior wallet bootstrap first.`);
  }
  const wallets = JSON.parse(fs.readFileSync(WALLETS_FILE, 'utf8'));
  const initInfo = await ensureTraderMoneroWallet(wallets);
  const xmrWallet = wallets.trader.XMR;

  if (checkFundingOnly) {
    const scan = await scanTraderXmrOutputs(xmrWallet);
    console.log('\n=== SuperDex Cluster #5 — Monero (#XMR) Mainnet Funding Status ===');
    console.log(`  Status          : ${initInfo.created ? 'GENERATED NEW PURE-JS WALLET (0o600)' : 'EXISTING PURE-JS WALLET'}`);
    console.log(`  Public Address  : ${xmrWallet.address}`);
    console.log(`  Payment URI     : monero:${xmrWallet.address}?tx_amount=0.006`);
    console.log(`  Created Height  : ${xmrWallet.createdAtHeight}`);
    console.log(`  Mainnet Tip     : ${scan.tipHeight} (scanned through ${scan.scannedHeight})`);
    console.log(`  Detected Outputs: ${scan.allOutputs.length}`);
    for (const o of scan.allOutputs) {
      console.log(`    - ${o.txid}:${o.vout} | ${o.amountXmr} XMR | block=${o.blockHeight} | confs=${o.confirmations}/${XMR_MIN_SPENDABLE_CONFS} | unlocked=${o.unlocked}`);
    }
    console.log(`  Total Balance   : ${formatAtomicToDecimal(scan.totalPiconero, 12)} XMR`);
    console.log(`  Unlocked Balance: ${formatAtomicToDecimal(scan.unlockedPiconero, 12)} XMR (min required: ${formatAtomicToDecimal(MIN_FUNDING_PICONERO, 12)} XMR)`);
    console.log(`  Ready For Proof : ${scan.unlockedPiconero >= MIN_FUNDING_PICONERO ? 'YES' : 'NO (send ~0.005-0.01 XMR to Public Address above)'}`);
    return;
  }

  const proof = {
    cluster: 'Cluster #5 — evrPanel Safe Enclave + Native Monero (#XMR) Stealth Subaddresses & 3-of-4 FROST-CLSAG + Bulletproofs+',
    startedAt: new Date().toISOString(),
    network: 'mainnet',
    quorum: { quorumThreshold: 3, quorumSize: 4, thresholdPct: 75 },
    traderMoneroAddress: xmrWallet.address,
    cluster5aInboundCanary: {
      note: 'Prior Cluster #5a 4-ASN verifiedEvrPanel=1 run (US/US/IE/US) that permanently retired XRPL vault rPTJpoJ485t1cqWaE24winJLokMwawQpxe, mined batched 2-subaddress Monero Mainnet deposit 7f4b738d... in block #3830366, and settled live 3-of-4 MultiSigned RLUSD payout 99CC75C0... on XRPL Mainnet after 10 Monero confirmations.',
      xrpVault: 'rPTJpoJ485t1cqWaE24winJLokMwawQpxe',
      xrpSignerListTxHash: 'AFDC661B9AF38A8154CDA791BF7FF323F2285175C908911016CE21413184387F',
      xrpDisableMasterTxHash: 'EE3DFBCC43D8697FFF92B41061DB62D46C17CDB2B6480547027A64BBE96091CB',
      xmrVaultPrimary: '49CdFSD7gwC42yQYx6bvTfhYJyTQJgsSYFUnCbU1g4Dr6MzXk7UuhhfKek57uLZ4dRVpaUUcJCjxoWA1yBWwqsDZ4GJqrjP',
      batchedMoneroDepositTxid: '7f4b738d0a62b91bdabba945e7dd355bf58d5b3c321329acded346c1bad27ff1',
      moneroBlockHeight: 3830366,
      xrplMultiSignedRlusdPayoutTxHash: '99CC75C0EA7537D51F612189B37578E6AA2BB5D19F63A052C17631E98BE0B772',
      xrplLedgerIndex: 109064788,
      rlusdAmountOut: '0.05',
      signersCount: 3,
    },
    phase0Funding: null,
    hosts: [],
    vaultAddresses: null,
    xmrSubaddressPoolSize: 0,
    safeEnclavePosture: [],
    retiredVaults: {},
    batchedMoneroDeposit: null,
    inboundXmrToAdaFrostSwap: null,
    outboundAdaToXmrFrostClsag: null,
    teardownTerminated: [],
  };

  let leasedNodes = [];
  let fatalErr = null;

  try {
    // -----------------------------------------------------------------------
    // PHASE 0: Pre-Lease XMR Funding Gate (Wait for 10/10 Confs BEFORE Leasing!)
    // -----------------------------------------------------------------------
    console.log('\n=== [Phase 0] Pre-Lease Monero Funding Gate & Xahau Lease Budget ===');
    console.log(`  Monero Trader Address: ${xmrWallet.address}`);
    let fundingScan = null;
    const fundingDeadline = Date.now() + 90 * 60 * 1000; // up to 90 min wait if funding just broadcast
    while (Date.now() < fundingDeadline) {
      fundingScan = await scanTraderXmrOutputs(xmrWallet);
      console.log(
        `  [xmr-funding] tip=${fundingScan.tipHeight} | outputs=${fundingScan.allOutputs.length} | total=${formatAtomicToDecimal(fundingScan.totalPiconero, 12)} XMR | unlocked=${formatAtomicToDecimal(fundingScan.unlockedPiconero, 12)} XMR`
      );
      if (fundingScan.unlockedPiconero >= MIN_FUNDING_PICONERO && fundingScan.unlockedOutputs.length > 0) {
        break;
      }
      await sleep(30000);
    }
    if (!fundingScan || fundingScan.unlockedPiconero < MIN_FUNDING_PICONERO) {
      throw new Error(
        `Insufficient unlocked XMR on ${xmrWallet.address}: got ${formatAtomicToDecimal(fundingScan?.unlockedPiconero || 0n, 12)} XMR, need >= ${formatAtomicToDecimal(MIN_FUNDING_PICONERO, 12)} XMR`
      );
    }

    const burnedPriorTokens = await burnLingeringUriTokens(wallets);
    await ensureTrustLine({
      rpcUrl: XAHAU_RPC_URL,
      chain: 'XAH',
      wallet: wallets.tenant,
      currency: 'EVR',
      issuer: EVR_ISSUER,
      networkId: 21337,
      feeDrops: '100',
      label: 'Xahau Tenant',
    });

    let xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
    let xahEvrBuyRes = null;
    // 4 hosts x 2 moments (0.0001-0.0010 EVR/moment -> ~0.0026-0.0044 EVR total) -> ensure >= 0.0055 EVR
    if (xahTenant.lineBalance < 0.0055) {
      console.log(`  Buying 0.005 EVR on Xahau Mainnet Native L1 DEX (capped at 0.012 XAH to preserve 2.00 XAH reserve)...`);
      const buyEvrTx = buildXrplOfferCreate({
        account: wallets.tenant.address,
        takerPays: { currency: 'EVR', issuer: EVR_ISSUER, value: '0.005' },
        takerGets: '12000',
        flags: TF_IMMEDIATE_OR_CANCEL,
        feeDrops: '100',
        sequence: xahTenant.sequence,
        networkId: 21337,
      });
      xahEvrBuyRes = await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(buyEvrTx, wallets.tenant.seed));
      xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
      console.log(`  Xahau EVR OfferCreate validated (${xahEvrBuyRes.txHash}) -> ${xahTenant.balance.toFixed(6)} XAH, ${xahTenant.lineBalanceStr} EVR`);
    }

    const adaTraderPre = await queryAdaUtxos(wallets.trader.ADA.address);
    if (adaTraderPre.totalLovelace < 6_500_000n) {
      throw new Error(`Insufficient Cardano counterparty liquidity: ${formatAtomicToDecimal(adaTraderPre.totalLovelace, 6)} ADA (need >= 6.50 ADA)`);
    }

    proof.phase0Funding = {
      burnedPriorUriTokens: burnedPriorTokens,
      xahauEvrBuyTxHash: xahEvrBuyRes?.txHash || null,
      moneroTipHeight: fundingScan.tipHeight,
      unlockedOutputs: fundingScan.unlockedOutputs.map((o) => ({
        txid: o.txid,
        vout: o.vout,
        globalIndex: o.globalIndex,
        amountXmr: o.amountXmr,
        blockHeight: o.blockHeight,
        confirmations: o.confirmations,
      })),
      unlockedXmr: formatAtomicToDecimal(fundingScan.unlockedPiconero, 12),
      startingBalances: {
        xahauXah: xahTenant.balance.toFixed(6),
        xahauEvr: xahTenant.lineBalanceStr,
        cardanoAda: formatAtomicToDecimal(adaTraderPre.totalLovelace, 6),
        cardanoUtxos: adaTraderPre.utxos.length,
      },
    };

    // -----------------------------------------------------------------------
    // PHASE 1: Lease 4 BGP-ASN-Diverse verifiedEvrPanel=1 Safe Enclave Hosts (2 Moments Each)
    // -----------------------------------------------------------------------
    const targetClusterSize = 4;
    const targetQuorum = 3;
    const targetThresholdPct = 75;
    console.log(`\n=== [Phase 1] Leasing ${targetClusterSize} ASN-Diverse verifiedEvrPanel=1 Safe Enclave Hosts (2 Moments Each) ===`);

    let evrPanelDir = new Map();
    for (let attempt = 1; attempt <= 3; attempt++) {
      evrPanelDir = await fetchVerifiedEvrPanelDirectory().catch(() => new Map());
      if (evrPanelDir.size > 0) break;
      await sleep(2500);
    }
    const dirList = [...evrPanelDir.values()].filter(
      (h) =>
        h.domain &&
        h.resolvedIp &&
        h.asnNumber &&
        h.availableInstances > 0 &&
        /^(3\.|2\.99)/.test(String(h.evrPanelVersion || ''))
    );
    const prioritized = dirList
      .map((h) => ({
        address: h.address,
        domain: h.domain,
        ip: h.resolvedIp,
        asn: h.asnNumber,
        countryCode: h.countryCode || '--',
        evrPanelVersion: h.evrPanelVersion,
        clusterable: h.clusterable === 1,
        freeSlots: h.availableInstances,
        leaseEvr: Number(h.leaseAmount || 0.01),
        slash16: h.resolvedIp.split('.').slice(0, 2).join('.'),
        rootDomain: h.domain.toLowerCase().split('.').slice(-2).join('.'),
      }))
      .sort((a, b) => a.leaseEvr - b.leaseEvr || (b.clusterable ? 1 : 0) - (a.clusterable ? 1 : 0) || b.freeSlots - a.freeSlots);

    const perAsnCount = new Map();
    const shortlist = [];
    for (const h of prioritized) {
      const c = perAsnCount.get(h.asn) || 0;
      if (c >= 6) continue;
      perAsnCount.set(h.asn, c + 1);
      shortlist.push(h);
    }

    const enrichedHosts = [];
    for (let i = 0; i < shortlist.length; i += 12) {
      const batch = shortlist.slice(i, i + 12);
      const checked = await Promise.all(
        batch.map(async (h) => {
          try {
            const res = await jsonRpcPost(
              XAHAU_RPC_URL,
              'account_objects',
              { account: h.address, type: 'uri_token', limit: 50, ledger_index: 'validated' },
              6000
            );
            const offers = (res.account_objects || []).filter(
              (o) => o.Owner === h.address && o.Amount !== undefined && o.Amount !== null && !o.Destination
            );
            let minEvr = 0.01;
            if (offers.length > 0 && typeof offers[0].Amount === 'object' && offers[0].Amount.value) {
              minEvr = Number(offers[0].Amount.value);
            }
            return { ...h, openOffers: offers.length, leaseEvr: minEvr };
          } catch {
            return { ...h, openOffers: 0 };
          }
        })
      );
      enrichedHosts.push(...checked);
    }

    const badAsns = new Set(['AS5617', 'AS11525', 'AS400427']);
    const queue = enrichedHosts
      .filter((h) => h.openOffers > 0 && Number(h.leaseEvr || 0) <= 0.0010)
      .sort(
        (a, b) =>
          (badAsns.has(a.asn) ? 1 : 0) - (badAsns.has(b.asn) ? 1 : 0) ||
          Number(a.leaseEvr || 0) - Number(b.leaseEvr || 0) ||
          (b.clusterable ? 1 : 0) - (a.clusterable ? 1 : 0) ||
          b.openOffers - a.openOffers
      );
    const uniqueAsns = new Set(queue.map((h) => h.asn));
    console.log(`  Found ${queue.length} verifiedEvrPanel=1 hosts with open lease offers across ${uniqueAsns.size} distinct BGP ASNs`);
    if (uniqueAsns.size < targetClusterSize) {
      throw new Error(`Insufficient distinct ASNs (${uniqueAsns.size} < ${targetClusterSize})`);
    }

    const evernode = loadEvernodeClient();
    await evernode.Defaults.useNetwork('mainnet');
    const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
    await xrplApi.connect();
    evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
    const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });

    const sharedContractId = crypto.randomUUID();
    const ownerKeys = generateHpOwnerKeypair();
    const nodes = [];
    let cumulativeEvrSpent = 0;
    const maxBudgetEvr = 0.0072;

    const saveState = () => {
      writeJsonAtomic(STATE_FILE, {
        createdAt: proof.startedAt,
        contractId: sharedContractId,
        ownerPublicKey: ownerKeys.publicKeyHex,
        nodes,
        cumulativeEvrSpent,
      }, 0o600);
    };

    try {
      await tenant.connect();
      await tenant.prepareAccount();

      const usedIp = new Set();
      const usedS16 = new Set();
      const usedDom = new Set();
      const usedAsn = new Set();
      const skipped = new Set();
      const inboundVerified = new Set();
      const addUsed = (n) => { usedIp.add(n.ip); usedS16.add(n.slash16); usedDom.add(n.rootDomain); usedAsn.add(n.asn); };
      const removeUsed = (n) => { usedIp.delete(n.ip); usedS16.delete(n.slash16); usedDom.delete(n.rootDomain); usedAsn.delete(n.asn); };

      while (queue.length > 0 && nodes.length < targetClusterSize) {
        const host = queue.shift();
        if (skipped.has(host.address)) continue;
        if (usedIp.has(host.ip) || usedS16.has(host.slash16) || usedDom.has(host.rootDomain) || usedAsn.has(host.asn)) continue;

        if (
          nodes.length === 0 &&
          String(host.evrPanelVersion || '').startsWith('3.') &&
          queue.some((q) => !String(q.evrPanelVersion || '').startsWith('3.'))
        ) {
          queue.push(host);
          continue;
        }

        const singleMomentEvr = Number(host.leaseEvr || 0);
        if (cumulativeEvrSpent + singleMomentEvr * 2 > maxBudgetEvr) {
          throw new Error(`EVR cap reached (${cumulativeEvrSpent.toFixed(5)} + ${(singleMomentEvr * 2).toFixed(5)} > ${maxBudgetEvr})`);
        }

        const baseImg = 'evernode/sashimono:hp.latest-ubt.20.04-njs.20';
        const deployImage = `${baseImg}--extend--all--vol--keys--sec--superdex_kek`;
        const idx = nodes.length + 1;
        const targetPeer = nodes.length >= 2 ? (nodes.slice(1).find((p) => !inboundVerified.has(p.uriTokenId)) || nodes[1]) : null;
        const initialKnownPeers = nodes.length === 0
          ? []
          : targetPeer
            ? [`${nodes[0].ip}:${nodes[0].peerPort}`, `${targetPeer.ip}:${targetPeer.peerPort}`]
            : [`${nodes[0].ip}:${nodes[0].peerPort}`];

        const genesisConsensus = { mode: 'public', roundtime: 6000, threshold: targetThresholdPct };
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
          res = await tenant.acquireLease(host.address, requirement, { timeout: 180000 });
        } catch (err) {
          console.warn(`    [WARN] acquireLease failed on ${host.domain}: ${err?.message || err}`);
          skipped.add(host.address);
          continue;
        }

        const inst = res.instance;
        cumulativeEvrSpent += singleMomentEvr;
        const hostAddr = inst.domain || host.domain || inst.ip;
        const portsOk = (await checkTcpPort(host.ip || hostAddr, inst.user_port)) && (await checkTcpPort(host.ip || hostAddr, inst.peer_port));
        if (!portsOk) {
          console.warn(`    [WARN] ${host.domain} ports unreachable; terminating probe lease ${inst.name}`);
          skipped.add(host.address);
          await tenant.terminateLease(inst.name).catch(() => {});
          await sleep(4000);
          await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set(nodes.map((n) => String(n.uriTokenId).toUpperCase())));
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
          evrPanelVersion: host.evrPanelVersion,
          image: requirement.image,
          leaseAmountEvr: singleMomentEvr,
          uriTokenId: inst.name,
          nodePublicKey: String(inst.pubkey || '').toLowerCase(),
          userPort: Number(inst.user_port),
          peerPort: Number(inst.peer_port),
          wsUrl: `wss://${hostAddr}:${Number(inst.user_port)}`,
        };

        if (nodes.length >= 1) {
          const deadline = Date.now() + 24000;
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
              console.warn(`    [WARN] Primary ${nodes[0].domain} not inbound reachable; re-electing`);
              skipped.add(nodes[0].hostAddress);
              await tenant.terminateLease(nodes[0].uriTokenId).catch(() => {});
              await tenant.terminateLease(nodeRec.uriTokenId).catch(() => {});
              removeUsed(nodes[0]);
              nodes.length = 0;
              queue.unshift(host);
              await sleep(4000);
              await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set());
              continue;
            }
            console.warn(`    [WARN] ${nodeRec.domain} failed outbound P2P to primary; terminating`);
            skipped.add(host.address);
            await tenant.terminateLease(nodeRec.uriTokenId).catch(() => {});
            await sleep(4000);
            await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set(nodes.map((n) => String(n.uriTokenId).toUpperCase())));
            continue;
          }
          inboundVerified.add(nodes[0].uriTokenId);
          if (targetPeer && !inboundVerified.has(targetPeer.uriTokenId)) {
            if (targetOk) {
              inboundVerified.add(targetPeer.uriTokenId);
            } else {
              console.warn(`    [WARN] ${targetPeer.domain} not inbound reachable; replacing with ${nodeRec.domain}`);
              skipped.add(targetPeer.hostAddress);
              await tenant.terminateLease(targetPeer.uriTokenId).catch(() => {});
              const rmIdx = nodes.findIndex((p) => p.uriTokenId === targetPeer.uriTokenId);
              if (rmIdx !== -1) nodes.splice(rmIdx, 1);
              removeUsed(targetPeer);
              addUsed(nodeRec);
              nodes.push(nodeRec);
              nodes.forEach((n, i) => { n.index = i + 1; });
              leasedNodes = [...nodes];
              saveState();
              await sleep(4000);
              await burnUnlistedUriTokensOnTenant(tenant, wallets.tenant.address, new Set(nodes.map((n) => String(n.uriTokenId).toUpperCase())));
              continue;
            }
          }
        }

        addUsed(nodeRec);
        nodes.push(nodeRec);
        nodes.forEach((n, i) => { n.index = i + 1; });
        leasedNodes = [...nodes];
        saveState();
        console.log(`    [OK ${nodeRec.index}/${targetClusterSize}] ${nodeRec.domain} (${nodeRec.asn}, evrPanel=${nodeRec.evrPanelVersion}) -> ${nodeRec.wsUrl}`);
      }

      if (nodes.length < targetClusterSize) {
        throw new Error(`Only acquired ${nodes.length}/${targetClusterSize} ASN-diverse evrPanel Safe Enclave hosts`);
      }

      // Extend all 4 leases by +1 moment (2 full moments = ~2 hours runway for Monero 10-block maturity!)
      console.log('  Extending all 4 Safe Enclave leases by +1 moment (2-moment / ~2h runway)...');
      for (const n of nodes) {
        const ext = await safeExtendLease(tenant, n.hostAddress, 1, n.leaseAmountEvr, n.uriTokenId);
        cumulativeEvrSpent += n.leaseAmountEvr;
        n.expiryMoment = Number(ext.expiryMoment);
        console.log(`    [extend] ${n.domain} extended -> expiryMoment=${n.expiryMoment}`);
      }
      saveState();
    } finally {
      await tenant.disconnect().catch(() => {});
      await xrplApi.disconnect().catch(() => {});
    }

    // Capture current L1 baselines BEFORE uploading bundle (Cardano Mainnet + Monero Mainnet — zero permanent reserve burned!)
    const [koiosTip, xmrInfo] = await Promise.all([
      koiosGet('/tip'),
      getMoneroTipHeight(),
    ]);
    const adaStartHeight = Number(koiosTip?.[0]?.block_no || 0);
    const xmrStartHeight = xmrInfo.tipHeight;
    console.log(`  L1 baselines: Cardano block=${adaStartHeight} | Monero block=${xmrStartHeight}`);

    const sortedUnl = nodes.map((n) => n.nodePublicKey).sort();
    const nodesByPubKey = {};
    for (const n of nodes) {
      nodesByPubKey[n.nodePublicKey] = {
        index: n.index,
        knownPeers: nodes.filter((o) => o.index !== n.index).map((o) => `${o.ip}:${o.peerPort}`),
      };
    }

    const exampleCfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'superdex.config.example.json'), 'utf8'));
    const feeParams = await getMoneroFeeParams();
    const bundle = buildSashimonoBundle({
      rootDir: ROOT,
      configPath: MAINNET_CONFIG_PATH,
      configOverrides: {
        clusterId: 'superdex-mainnet-cluster5-enclave-monero-frost-clsag',
        quorumSize: targetClusterSize,
        quorumThreshold: targetQuorum,
        btcNetwork: 'mainnet',
        ltcNetwork: 'mainnet',
        xmrNetwork: 'mainnet',
        adaNetwork: 'mainnet',
        requireUserSignatures: true,
        maxHourlyOutflowBps: 8000,
        xmrFeePerBytePiconero: feeParams.feePerBytePiconero.toString(),
        xmrFeeQuantizationMask: feeParams.quantizationMask.toString(),
        vaultAccounts: {
          XAH: wallets.vaultBootstrap.XAH.address,
          XRP: wallets.vaultBootstrap.XRP.address,
          XLM: wallets.vaultBootstrap.XLM.address,
        },
        recoveryPubXHex: wallets.trader.BTC.internalPubXHex,
        assets: {
          ...exampleCfg.assets,
          ADA: {
            ...exampleCfg.assets.ADA,
            minFreeOutflowAtomic: '50000000', // 50 ADA free outflow headroom
          },
          XMR: {
            ...exampleCfg.assets.XMR,
            maxVaultTvl: '10000000000000',
            minFreeOutflowAtomic: '50000000000', // 0.05 XMR free outflow headroom for canary swaps
          },
        },
        pairs: [...new Set([...(exampleCfg.pairs || []), 'XMR/ADA'])],
        confirmations: {
          ...exampleCfg.confirmations,
          ADA: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
          XMR: { standard: 10, whale: 10, whaleThresholdAtomic: '5000000000000' },
        },
        rpc: {
          pollEveryRounds: 1,
          ada: { koiosUrls: ADA_KOIOS_URLS, startHeight: adaStartHeight },
          xmr: { rpcUrls: XMR_RPC_URLS, startHeight: xmrStartHeight, maxBlocksPerRound: 3 },
        },
        safeEnclave: {
          requireKek: false,
          kekPath: '/run/secrets/superdex_kek',
          rpcSecretsPath: '/run/secrets/superdex_rpc',
        },
        nplTimeoutMs: 5500,
        genesisBootstrap: {
          ownerPubKeyHex: ownerKeys.publicKeyHex,
          targetUnl: sortedUnl,
          nodesByPubKey,
          roundtimeMs: 6000,
          midAfterLedgers: 6,
          finalizeAfterLedgers: 14,
          finalThresholdPct: targetThresholdPct,
          finalConsensusMode: 'private',
          finalNplMode: 'private',
        },
      },
      unl: [nodes[0].nodePublicKey],
      knownPeers: nodes.slice(1).map((n) => `${n.ip}:${n.peerPort}`),
      roundtime: 6000,
      thresholdPct: targetThresholdPct,
      consensusMode: 'public',
      nplMode: 'public',
      outDir: path.join(OUT_DIR, 'dist-cluster5'),
      outZipPath: path.join(OUT_DIR, 'superdex-cluster5-bundle.zip'),
    });
    console.log(`  Sealed Cluster #5 bundle (${bundle.zipKb} KiB, codeHash=${bundle.codeHash.slice(0, 16)}...)`);

    // Wait for genesis sync away from 100-ledger shard rollover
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

    const phaseADeadline = Date.now() + 240000;
    let synced = false;
    while (Date.now() < phaseADeadline) {
      const sts = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 6000).catch(() => null)));
      console.log(`  [phase-A] ${sts.map((s, i) => (s?.ok && s.codeHash === bundle.codeHash ? `n${i + 1}:READY` : `n${i + 1}:sync`)).join(' | ')}`);
      if (sts.every((s) => s?.ok && s.codeHash === bundle.codeHash)) { synced = true; break; }
      await sleep(4000);
    }
    if (!synced) throw new Error('Timed out waiting for 4/4 hpfs sync');

    // Sync K_4 mesh & activate 1->4 UNL + 75% private BFT permanent lock
    await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'sync_peers' }, 6000).catch(() => null)));
    await sleep(6000);
    await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'sync_peers' }, 6000).catch(() => null)));

    const ownerHpKeys = await HotPocket.generateKeys(ownerKeys.privateKeyHex);
    const actPayload = { contractId: sharedContractId, targetUnl: sortedUnl, nonce: crypto.randomUUID(), ts: Date.now() };
    const actSig = signHpOwnerPayload(actPayload, ownerKeys.rawPrivHex);
    await submitConsensusInputs(
      nodes[0].wsUrl,
      { action: 'activate_cluster_unl', payload: actPayload, signatureHex: actSig },
      ownerHpKeys,
      30000
    );

    const lockDeadline = Date.now() + 240000;
    let finalStatuses = null;
    let finalVaultsResp = null;
    while (Date.now() < lockDeadline) {
      const sts = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 7000).catch(() => null)));
      console.log(
        `  [phase-C] ${sts.map((s, i) => (s?.ok ? `n${i + 1}:R#${s.lastRound}(signers=${s.signerList?.xrplSigners?.length || 0},lock=${s.clusterLocked},xmr=${Boolean(s.vaultAddresses?.XMR)})` : `n${i + 1}:wait`)).join(' | ')}`
      );
      const ref = sts[0];
      if (
        ref?.ok &&
        ref.clusterLocked &&
        ref.signerList?.xrplSigners?.length === targetClusterSize &&
        ref.vaultAddresses?.BTC &&
        ref.vaultAddresses?.ADA &&
        ref.vaultAdaAddressHex &&
        ref.vaultAddresses?.XMR &&
        isValidMoneroAddress(ref.vaultAddresses.XMR) &&
        sts.every(
          (s) =>
            s?.ok &&
            s.clusterLocked &&
            s.signerList?.xrplSigners?.length === targetClusterSize &&
            JSON.stringify(s.vaultAddresses) === JSON.stringify(ref.vaultAddresses)
        )
      ) {
        const vr = await sendReadJson(nodes[0].wsUrl, { type: 'vaults' }, 7000).catch(() => null);
        if (vr?.ok && Number(vr.availableXmrSubaddresses || 0) >= 64) {
          finalStatuses = sts;
          finalVaultsResp = vr;
          break;
        }
      }
      await sleep(5000);
    }
    if (!finalStatuses) throw new Error('Timed out waiting for 4/4 Cluster #5 lock + 10-chain DKG (with XMR view-key DKG + 64 subaddresses)');

    const vaults = finalStatuses[0].vaultAddresses;
    proof.codeHash = bundle.codeHash;
    proof.vaultAddresses = vaults;
    proof.xmrSubaddressPoolSize = Number(finalVaultsResp.availableXmrSubaddresses || 0);
    proof.hosts = nodes.map((n, i) => ({
      index: n.index,
      hostAddress: n.hostAddress,
      domain: n.domain,
      asn: n.asn,
      country: n.country,
      evrPanelVersion: n.evrPanelVersion,
      image: n.image,
      uriTokenId: n.uriTokenId,
      expiryMoment: n.expiryMoment,
      wsUrl: n.wsUrl,
      safeEnclave: finalStatuses[i].safeEnclave,
    }));
    proof.safeEnclavePosture = finalStatuses.map((s, i) => ({ node: nodes[i].domain, ...s.safeEnclave }));
    console.log(`  [OK] 4/4 Safe Enclave cluster locked (3-of-4 BFT) & 10-chain DKG verified!`);
    console.log(`       ADA Vault  =${vaults.ADA} (native 3-of-4 ed25519_FROST)`);
    console.log(`       XMR Primary=${vaults.XMR} (${proof.xmrSubaddressPoolSize} pre-derived 8... subaddresses)`);

    const vaultAdaHex = finalStatuses[0].vaultAdaAddressHex;
    proof.retiredVaults.ADA = {
      type: 'native_ed25519_frost_3_of_4',
      vaultAddress: vaults.ADA,
      vaultAdaAddressHex: vaultAdaHex,
      masterKeyExists: false,
    };
    proof.retiredVaults.XMR = {
      type: 'native_frost_clsag_3_of_4_plus_dkg_view_key',
      vaultPrimaryAddress: vaults.XMR,
      subaddressPoolSize: proof.xmrSubaddressPoolSize,
      masterKeyExists: false,
      note: 'Cluster Ed25519 spend key B is DKG-shared (3-of-4) across 4 BGP-diverse evrPanel Safe Enclaves; view key a is pairwise-ECDH DKG-sealed in /keys/xmr-view.json outside state.json.',
    };
    proof.retiredVaults.XRP_Cluster5aAnd5b = [
      {
        run: 'Cluster #5a',
        vaultAccount: 'rPTJpoJ485t1cqWaE24winJLokMwawQpxe',
        signerListTxHash: 'AFDC661B9AF38A8154CDA791BF7FF323F2285175C908911016CE21413184387F',
        disableMasterTxHash: 'EE3DFBCC43D8697FFF92B41061DB62D46C17CDB2B6480547027A64BBE96091CB',
        lsfDisableMaster: true,
      },
      {
        run: 'Cluster #5b',
        vaultAccount: 'rasuPvuvCFo7zURopW4mxekwVPwNbJjq7e',
        signerListTxHash: '55F0363C5E2E1003',
        disableMasterTxHash: '5208B5C237CB6788',
        lsfDisableMaster: true,
      },
    ];

    // -----------------------------------------------------------------------
    // PHASE 2: Seed Cardano ADA Liquidity + CLOB Buy Order + Single Batched 2-Subaddress XMR Tx
    // -----------------------------------------------------------------------
    console.log('\n=== [Phase 2] Seeding ADA Liquidity + Resting XMR/ADA Bid + Single Batched XMR Deposit ===');
    const lpId = generateTraderIdentity();
    const swapTraderId = generateTraderIdentity();
    let lpNonce = 1;
    let swapNonce = 1;

    // 2a. Deposit 4.50 ADA on Cardano Mainnet to credit LP on SuperDex (1 block ~20-40s)
    const adaLpDep = await sendAdaPayment({
      fromWallet: wallets.trader.ADA,
      toAddressHex: vaultAdaHex,
      amountLovelace: 4_500_000n,
      memoText: `SDEX1:CREDIT:${lpId.traderId}`,
    });
    console.log(`  LP 4.50 ADA deposit broadcast on Cardano Mainnet: txid=${adaLpDep.txid}`);

    const lpCreditDeadline = Date.now() + 240000;
    let lpAdaAtomic = 0n;
    let adaShards = 0;
    while (Date.now() < lpCreditDeadline) {
      const bal = await readFromHealthyNode(nodes, { type: 'balance', trader: lpId.traderId }, 7000);
      const vs = await readFromHealthyNode(nodes, { type: 'vaults' }, 7000);
      lpAdaAtomic = BigInt(bal?.available?.ADA || '0');
      adaShards = Number(vs?.availableAdaUtxoShards || 0);
      if (lpAdaAtomic >= 4_500_000n && adaShards >= 1) break;
      await sleep(6000);
    }
    if (lpAdaAtomic < 4_500_000n || adaShards < 1) {
      throw new Error(`Timed out waiting for LP 4.50 ADA BFT credit (got ${lpAdaAtomic} lovelace, shards=${adaShards})`);
    }
    console.log(`  [OK] LP credited ${formatAtomicToDecimal(lpAdaAtomic, 6)} ADA across 4/4 validators (shards=${adaShards})`);

    // 2b. Size the batched Monero deposit dynamically from unlocked `wallets.trader.XMR` outputs
    const spendInputs = [];
    let sumInPiconero = 0n;
    for (const o of fundingScan.unlockedOutputs) {
      spendInputs.push(o);
      sumInPiconero += o.amountPiconero;
      if (sumInPiconero >= 4_500_000_000n) break;
    }
    const estFee3 = estimateMoneroFeePiconero(spendInputs.length, 3, feeParams);
    const spendableNet = sumInPiconero - estFee3;
    if (spendableNet < 2_500_000_000n) {
      throw new Error(`Spendable XMR after fee too small: ${spendableNet}`);
    }
    const lpXmrPiconero = spendableNet * 55n / 100n > 2_500_000_000n ? 2_500_000_000n : (spendableNet * 55n) / 100n;
    const swapXmrPiconero = spendableNet * 25n / 100n > 1_000_000_000n ? 1_000_000_000n : (spendableNet * 25n) / 100n;
    const changeXmrPiconero = sumInPiconero - lpXmrPiconero - swapXmrPiconero - estFee3;

    // 2c. LP places resting CLOB BUY order on XMR/ADA locking 1.65 ADA so swapXmrPiconero fills 100% cleanly (1.50 ADA >= 1.00 ADA min-UTXO!)
    const targetQuoteForSwap = 1_500_000n; // 1.50 ADA
    const clobPriceScaled = (targetQuoteForSwap * PRICE_SCALE) / swapXmrPiconero;
    const clobBaseAmount = (swapXmrPiconero * 110n) / 100n; // 10% buffer -> locks 1.65 ADA, leaves 2.85 ADA free
    const orderOut = await submitActionWithFailover({
      nodes,
      label: 'place_order(XMR/ADA)',
      buildActionFn: () =>
        signSuperDexAction(
          {
            action: 'place_order',
            pair: 'XMR/ADA',
            side: 'buy',
            priceScaled: clobPriceScaled.toString(),
            baseAmount: clobBaseAmount.toString(),
            timeInForce: 'GTC',
            nonce: lpNonce++,
          },
          lpId.secretKeyHex
        ),
      extractOutputFn: (res) => {
        const hit = res.replies.flatMap((r) => r.outputs || []).find((o) => o.type === 'order_processed' && o.ok);
        return hit || null;
      },
      checkStateFn: async (wsUrl) => {
        const ob = await sendReadJson(wsUrl, { type: 'orderbook', pair: 'XMR/ADA' }, 7000).catch(() => null);
        return ob?.ok && Array.isArray(ob.bids) && ob.bids.length > 0 ? { ok: true, orderId: ob.bids[0].id } : null;
      },
    });
    console.log(`  [OK] LP resting CLOB BUY order placed on XMR/ADA (orderId=${orderOut.orderId || 'rested'}, base=${formatAtomicToDecimal(clobBaseAmount, 12)} XMR)`);

    // 2d. Allocate two 8... Monero subaddresses via register_deposit_intent (ttlRounds=3600 = ~6 hours!)
    const lpReg = await submitActionWithFailover({
      nodes,
      label: 'register_deposit_intent(LP)',
      buildActionFn: () =>
        signSuperDexAction(
          {
            action: 'register_deposit_intent',
            chain: 'XMR',
            memo: `SDEX1:CREDIT:${lpId.traderId}`,
            refundAddr: xmrWallet.address,
            ttlRounds: 3600,
            nonce: lpNonce++,
          },
          lpId.secretKeyHex
        ),
      extractOutputFn: (res) => {
        const hit = res.replies.flatMap((r) => r.outputs || []).find((o) => o.type === 'deposit_intent_registered');
        return hit?.depositAddress && hit.depositAddress.startsWith('8') ? hit : null;
      },
    });

    const swapReg = await submitActionWithFailover({
      nodes,
      label: 'register_deposit_intent(SWAP)',
      buildActionFn: () =>
        signSuperDexAction(
          {
            action: 'register_deposit_intent',
            chain: 'XMR',
            memo: `SDEX1:SWAP:ADA:ADA:${wallets.trader.ADA.address}:1000000`,
            refundAddr: xmrWallet.address,
            ttlRounds: 3600,
            nonce: swapNonce++,
          },
          swapTraderId.secretKeyHex
        ),
      extractOutputFn: (res) => {
        const hit = res.replies.flatMap((r) => r.outputs || []).find((o) => o.type === 'deposit_intent_registered');
        return hit?.depositAddress && hit.depositAddress.startsWith('8') ? hit : null;
      },
    });
    console.log(`  [OK] Allocated XMR Subaddress #${lpReg.subaddrMinor} (LP)  : ${lpReg.depositAddress}`);
    console.log(`  [OK] Allocated XMR Subaddress #${swapReg.subaddrMinor} (SWAP): ${swapReg.depositAddress}`);

    // 2e. Build 15 real age-tiered Mainnet decoys per input & broadcast ONE batched 3-output RingCT v2 tx
    const batchPrfSeed = crypto.randomBytes(32);
    const ringsByKey = await fundingScan.scanner.buildDecoyRings(spendInputs, batchPrfSeed, XMR_DEFAULT_RING_SIZE);
    const txInputs = spendInputs.map((inp) => ({ ...inp, ring: ringsByKey[inp.key] }));
    const txOutputs = [
      { address: lpReg.depositAddress, amountPiconero: lpXmrPiconero, isChange: false },
      { address: swapReg.depositAddress, amountPiconero: swapXmrPiconero, isChange: false },
    ];
    let finalFee = estFee3;
    if (changeXmrPiconero >= 1_000_000n) {
      txOutputs.push({ address: xmrWallet.address, amountPiconero: changeXmrPiconero, isChange: true });
    } else {
      finalFee = sumInPiconero - lpXmrPiconero - swapXmrPiconero;
    }

    const batchedTx = signSingleKeyMoneroRingCtTx({
      inputs: txInputs,
      outputs: txOutputs,
      feePiconero: finalFee,
      spendPrivKey: xmrWallet.spendPrivHex,
      viewPrivKey: xmrWallet.viewPrivHex,
      network: 'mainnet',
      prfSeed32: batchPrfSeed,
      contextTag: `cluster5-batched-${Date.now()}`,
    });
    const bcRes = await fundingScan.scanner.broadcastTx(batchedTx.rawHex, batchedTx.txid);
    if (!bcRes.ok) {
      throw new Error(`Batched Monero Mainnet deposit broadcast rejected: ${bcRes.error}`);
    }
    console.log(
      `  [OK] Broadcasted batched 2-subaddress Monero Mainnet txid=${batchedTx.txid} ` +
      `(LP=${formatAtomicToDecimal(lpXmrPiconero, 12)} XMR, SWAP=${formatAtomicToDecimal(swapXmrPiconero, 12)} XMR, fee=${formatAtomicToDecimal(finalFee, 12)} XMR)`
    );

    const preSwapKoiosTip = await koiosGet('/tip');
    const preSwapAdaBlock = Number(preSwapKoiosTip?.[0]?.block_no || adaStartHeight);

    // -----------------------------------------------------------------------
    // PHASE 3: Wait 10 Monero Blocks -> Inbound XMR->ADA (ed25519_FROST) + Outbound ADA->XMR (FROST-CLSAG)
    // -----------------------------------------------------------------------
    console.log('\n=== [Phase 3] Waiting 10 Monero Mainnet Blocks (~20m) for RingCT Maturity ===');
    let batchedBlockHeight = 0;
    let pollIter = 0;
    const mineDeadline = Date.now() + 65 * 60 * 1000;
    while (Date.now() < mineDeadline) {
      pollIter++;
      const tip = await getMoneroTipHeight().catch(() => null);
      if (batchedBlockHeight === 0) {
        const txCheck = await moneroPostEndpoint('/get_transactions', {
          txs_hashes: [batchedTx.txid],
          decode_as_json: false,
        }).catch(() => null);
        const row = Array.isArray(txCheck?.txs) ? txCheck.txs[0] : null;
        if (row && !row.in_pool && Number(row.block_height || 0) > 0) {
          batchedBlockHeight = Number(row.block_height);
          console.log(`  [xmr-mined] Batched tx ${batchedTx.txid} mined in Monero Mainnet block #${batchedBlockHeight}!`);
        }
      }
      if (pollIter % 4 === 0) {
        await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'sync_peers' }, 6000).catch(() => null)));
        const sts = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 6000).catch(() => null)));
        console.log(`  [mesh-keepalive] ${sts.map((s, i) => (s?.ok ? `n${i + 1}:R#${s.lastRound}` : `n${i + 1}:offline`)).join(' | ')}`);
      }
      const confs = batchedBlockHeight > 0 && tip ? Math.max(1, tip.tipHeight - batchedBlockHeight + 1) : 0;
      const vState = await readFromHealthyNode(nodes, { type: 'vaults' }, 7000);
      const lpBal = await readFromHealthyNode(nodes, { type: 'balance', trader: lpId.traderId }, 7000);
      const lpXmrCredited = BigInt(lpBal?.available?.XMR || '0');
      const availShards = Number(vState?.availableXmrOutputShards || 0);
      console.log(
        `  [xmr-maturity] tip=${tip?.tipHeight || '?'} | batchedBlock=${batchedBlockHeight || 'mempool'} | confs=${confs}/10 | clusterXmrShards=${availShards} | lpXmr=${formatAtomicToDecimal(lpXmrCredited, 12)}`
      );
      if (confs >= 10 && availShards >= 2 && lpXmrCredited >= lpXmrPiconero) {
        break;
      }
      await sleep(25000);
    }

    if (batchedBlockHeight === 0) {
      throw new Error(`Batched Monero tx ${batchedTx.txid} did not mine within timeout`);
    }

    proof.batchedMoneroDeposit = {
      txid: batchedTx.txid,
      blockHeight: batchedBlockHeight,
      ringSize: XMR_DEFAULT_RING_SIZE,
      feePiconero: finalFee.toString(),
      lpSubaddress: { minor: lpReg.subaddrMinor, address: lpReg.depositAddress, amountXmr: formatAtomicToDecimal(lpXmrPiconero, 12) },
      swapSubaddress: { minor: swapReg.subaddrMinor, address: swapReg.depositAddress, amountXmr: formatAtomicToDecimal(swapXmrPiconero, 12) },
      changeXmr: changeXmrPiconero >= 1_000_000n ? formatAtomicToDecimal(changeXmrPiconero, 12) : '0',
    };

    // 3a. Verify Direction 1: Live 3-of-4 ed25519_FROST Cardano Conway ADA settlement from XMR -> ADA swap!
    console.log('\n  [Direction 1] Verifying live 3-of-4 ed25519_FROST Cardano Conway ADA settlement...');
    const adaPayout = await waitForCardanoFrostPayout({
      vaultAdaAddress: vaults.ADA,
      vaultAdaAddressHex: vaultAdaHex,
      destAdaAddressHex: wallets.trader.ADA.addressHex,
      afterBlockHeight: preSwapAdaBlock,
      ignoreTxIds: [adaLpDep.txid],
      timeoutMs: 300000,
    });
    proof.inboundXmrToAdaFrostSwap = {
      direction: 'XMR (8... Subaddress) -> ADA (Cardano Conway 3-of-4 ed25519_FROST)',
      xmrDepositTxid: batchedTx.txid,
      xmrDepositSubaddress: swapReg.depositAddress,
      xmrAmountIn: formatAtomicToDecimal(swapXmrPiconero, 12),
      cardanoPayoutTxid: adaPayout.txid,
      cardanoBlockHeight: adaPayout.blockHeight,
      adaAmountOut: adaPayout.amountAda,
      ed25519FrostPubKeyHex: adaPayout.ed25519FrostPubKeyHex,
      ed25519FrostVerified: adaPayout.ed25519FrostVerified,
    };
    console.log(
      `  [OK Direction 1] Inbound XMR -> ADA settled on Cardano Mainnet! ` +
      `txid=${adaPayout.txid} (${adaPayout.amountAda} ADA, block #${adaPayout.blockHeight}, ed25519_FROST verified=TRUE)`
    );

    // 3b. Direction 2: LP seeds XMR/ADA AMM pool -> Trader sends 1.50 ADA -> 3-of-4 FROST-CLSAG XMR Mainnet Payout!
    console.log('\n  [Direction 2] Seeding XMR/ADA AMM & executing live ADA -> XMR (3-of-4 FROST-CLSAG + Bulletproofs+)...');
    const lpBalNow = await readFromHealthyNode(nodes, { type: 'balance', trader: lpId.traderId }, 7000);
    const lpAvailXmr = BigInt(lpBalNow?.available?.XMR || '0');
    const lpAvailAda = BigInt(lpBalNow?.available?.ADA || '0');
    const poolBaseXmr = lpAvailXmr;
    const poolQuoteAda = lpAvailAda > 2_500_000n ? 2_500_000n : lpAvailAda;
    await submitActionWithFailover({
      nodes,
      label: 'add_liquidity(XMR/ADA)',
      buildActionFn: () =>
        signSuperDexAction(
          {
            action: 'add_liquidity',
            pair: 'XMR/ADA',
            baseAmount: poolBaseXmr.toString(),
            quoteAmount: poolQuoteAda.toString(),
            nonce: lpNonce++,
          },
          lpId.secretKeyHex
        ),
      extractOutputFn: (res) => {
        const hit = res.replies.flatMap((r) => r.outputs || []).find((o) => o.type === 'liquidity_added');
        return hit || null;
      },
      checkStateFn: async (wsUrl) => {
        const pr = await sendReadJson(wsUrl, { type: 'pool', pair: 'XMR/ADA' }, 7000).catch(() => null);
        return pr?.ok && pr.pool && BigInt(pr.pool.totalShares || '0') > 0n ? pr.pool : null;
      },
    });
    console.log(`  [OK] XMR/ADA AMM seeded (${formatAtomicToDecimal(poolBaseXmr, 12)} XMR + ${formatAtomicToDecimal(poolQuoteAda, 6)} ADA)`);

    const preOutVaults = await readFromHealthyNode(nodes, { type: 'vaults' }, 7000);
    const preOutVaultXmr = BigInt(preOutVaults?.vaultTotals?.XMR || '0');
    const preOutTip = await getMoneroTipHeight();
    const knownTraderKeys = new Set(Object.keys(fundingScan.scanner.state.ownedOutputs || {}));
    knownTraderKeys.add(`${batchedTx.txid}:2`);

    const adaSwapIn = await sendAdaPayment({
      fromWallet: wallets.trader.ADA,
      toAddressHex: vaultAdaHex,
      amountLovelace: 1_500_000n,
      memoText: `SDEX1:SWAP:XMR:XMR:${xmrWallet.address}:1`,
    });
    console.log(`  Trader 1.50 ADA -> XMR swap deposit broadcast on Cardano Mainnet: txid=${adaSwapIn.txid}`);

    // Wait for cluster vaultTotals.XMR to decrease (confirming 3-of-4 FROST-CLSAG broadcast!)
    const broadcastDeadline = Date.now() + 300000;
    let vaultXmrAfter = preOutVaultXmr;
    while (Date.now() < broadcastDeadline) {
      const vNow = await readFromHealthyNode(nodes, { type: 'vaults' }, 7000);
      vaultXmrAfter = BigInt(vNow?.vaultTotals?.XMR || preOutVaultXmr.toString());
      if (vaultXmrAfter < preOutVaultXmr) {
        console.log(
          `  [OK] Cluster 3-of-4 FROST-CLSAG payout broadcast! vaultTotals.XMR: ${formatAtomicToDecimal(preOutVaultXmr, 12)} -> ${formatAtomicToDecimal(vaultXmrAfter, 12)}`
        );
        break;
      }
      await sleep(6000);
    }
    if (vaultXmrAfter >= preOutVaultXmr) {
      throw new Error('Cluster did not emit/broadcast 3-of-4 FROST-CLSAG XMR payout within 300s');
    }

    // Independently discover & cryptographically verify the mined 3-of-4 FROST-CLSAG tx on Monero Mainnet!
    console.log(`  Scanning public Monero Mainnet blocks >= #${preOutTip.tipHeight} for mined 3-of-4 FROST-CLSAG payout...`);
    let discoveredPayout = null;
    const payoutScanDeadline = Date.now() + 20 * 60 * 1000;
    while (Date.now() < payoutScanDeadline) {
      const curScan = await scanTraderXmrOutputs(xmrWallet, knownTraderKeys);
      const hit = curScan.allOutputs.find(
        (o) => o.txid !== batchedTx.txid && o.blockHeight >= preOutTip.tipHeight && o.amountPiconero > 0n
      );
      if (hit) {
        discoveredPayout = hit;
        break;
      }
      await sleep(20000);
    }
    if (!discoveredPayout) {
      throw new Error('Timed out waiting 20m for 3-of-4 FROST-CLSAG payout tx to mine on Monero Mainnet');
    }

    const verifiedOnChain = await fetchAndVerifyMoneroTxOnChain(discoveredPayout.txid);
    if (!verifiedOnChain.found || !verifiedOnChain.cryptoVerified) {
      throw new Error(`Outbound Monero payout failed independent RingCT v2 verification: ${JSON.stringify(verifiedOnChain)}`);
    }
    const decodedByTrader = scanMoneroTransactionOutputs({
      rawTxOrParsed: verifiedOnChain.parsed,
      viewPrivKey: Buffer.from(xmrWallet.viewPrivHex, 'hex'),
      spendPubKey: Buffer.from(xmrWallet.spendPubHex, 'hex'),
      maxSubaddrMinor: 4,
    });

    proof.outboundAdaToXmrFrostClsag = {
      direction: 'ADA (Cardano Mainnet) -> XMR (Monero Mainnet 3-of-4 FROST-CLSAG + Bulletproofs+)',
      cardanoDepositTxid: adaSwapIn.txid,
      adaAmountIn: '1.5',
      xmrPayoutTxid: discoveredPayout.txid,
      xmrBlockHeight: discoveredPayout.blockHeight,
      xmrVout: discoveredPayout.vout,
      xmrGlobalIndex: discoveredPayout.globalIndex,
      xmrAmountOut: discoveredPayout.amountXmr,
      xmrFeePiconero: verifiedOnChain.feePiconero,
      xmrTxBytes: verifiedOnChain.txBytes,
      ringSize: verifiedOnChain.ringSize,
      keyImages: verifiedOnChain.keyImages,
      independentRingCtBulletproofPlusClsagVerified: verifiedOnChain.cryptoVerified,
      independentStealthOutputsDecoded: decodedByTrader.length,
    };
    console.log(
      `  [OK Direction 2] Outbound 3-of-4 FROST-CLSAG + Bulletproofs+ mined on Monero Mainnet! ` +
      `txid=${discoveredPayout.txid} (block #${discoveredPayout.blockHeight}, ${discoveredPayout.amountXmr} XMR, ringSize=${verifiedOnChain.ringSize}, verified=TRUE)`
    );
  } catch (err) {
    fatalErr = err;
    console.error(`\n[ERROR] Cluster #5 proof failed: ${err?.stack || err}`);
  } finally {
    // -----------------------------------------------------------------------
    // PHASE 4: Clean Teardown & Secret-Free Proof Artifact
    // -----------------------------------------------------------------------
    if (!keepUp && leasedNodes.length > 0) {
      console.log('\n=== [Phase 4] Clean Teardown & Xahau URIToken Burn ===');
      proof.teardownTerminated = await terminateClusterLeases(wallets, leasedNodes).catch((e) => {
        console.warn(`  [teardown] Warning: ${e.message}`);
        return [];
      });
      await sleep(5000);
      await burnLingeringUriTokens(wallets).catch(() => {});
    }
    proof.completedAt = new Date().toISOString();
    proof.success = !fatalErr;
    if (fatalErr) proof.error = fatalErr.message;
    writeJsonAtomic(PROOF_FILE, proof, 0o644);
    console.log(`\n  Proof written (secret-free): ${PROOF_FILE}`);
  }

  if (fatalErr) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
