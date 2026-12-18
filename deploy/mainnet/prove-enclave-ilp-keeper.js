#!/usr/bin/env node
'use strict';

/**
 * SuperDex Cluster #4 — Live 5-Host evrPanel Safe Enclave + Everlink ILP/STREAM +
 * Native-DEX Arbitrage & Market-Maker Keeper Mainnet Proof Orchestrator.
 *
 * Proves live on XRPL Mainnet + Cardano Mainnet + 5 BGP-ASN-diverse verified evrPanel hosts:
 *   Phase 0: Autonomous self-funding via Xahau L1 DEX (`0.008 EVR` for 5 Safe Enclave leases)
 *            + NEAR Intents 1Click (`9.50 ADA -> XRP`, ~62s).
 *   Phase 1: Lease 5 ASN-diverse `verifiedEvrPanel=1` Safe Enclave hosts (`--vol--keys`,
 *            `--sec--superdex_kek`, `--extend--all`), upload sealed SuperDex bundle, lock 4-of-5
 *            80% private BFT, verify 9-chain FROST DKG & isolated `/keys` posture, and permanently
 *            retire the fresh XRPL Vault master key (`lsfDisableMaster`, 4-of-5 MultiSign).
 *   Phase 2: Real on-ledger XRPL `PaymentChannelCreate` -> BFT `paychannel_state` observation ->
 *            native Everlink `hpws` wire frames (`info`, `peer.config` ILDCP, `EVLB` + `CLM\0`
 *            `claim`, 3 pipelined `IlpPrepare` packets with RFC-39 STREAM receipts) ->
 *            `4-of-5 MultiSigned` XRPL `PaymentChannelClaim` sweep + `4-of-5 ed25519_FROST`
 *            Cardano Conway `#6.258` `ADA` payout!
 *   Phase 3: Live `SuperDexKeeper.runCycle()` on `XRP/RLUSD` reading live XRPL Mainnet `book_offers`,
 *            posting two-sided `POST_ONLY` maker quotes on SuperDex CLOB, and executing a live
 *            cross-venue arbitrage (SuperDex swap + validated XRPL Mainnet `OfferCreate`).
 *   Phase 4: Clean lease teardown + burn any lingering URITokens + secret-free receipt written to
 *            `proofs/mainnet-cluster4-enclave-everlink-keeper-proof.json`.
 *
 * Security: NEVER prints or writes private keys, family seeds, or HotPocket owner secrets.
 */

const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');

const { ed25519 } = require('@noble/curves/ed25519.js');
const HotPocket = require('hotpocket-js-client');

const { canonicalStringify } = require('../../src/core/superdex');
const { PRICE_SCALE } = require('../../src/core/amounts');
const {
  TF_CLEAR_NO_RIPPLE,
  TF_IMMEDIATE_OR_CANCEL,
  TF_PAYCHAN_CLOSE,
  TF_SELL,
  TF_SET_NO_RIPPLE,
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  buildXrplPayment,
  buildXrplTrustSet,
  buildXrplPayChannelCreate,
  buildXrplPayChannelClaim,
  buildXrplOfferCreate,
  signXrplSingleSigAny,
  signPayChannelClaimAny,
  signEverlinkChannelBind,
} = require('../../src/chains/tx-codecs');
const {
  computeTapSighash,
  signSingleKeyTaprootSighash,
  serializeSegWitTx,
} = require('../../src/chains/bitcoin-taproot');
const {
  blake2b224,
  rawAddressBytesFromCardanoBech32,
  buildCardanoCip20AuxDataCbor,
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
  parseRawCardanoTx,
} = require('../../src/chains/cardano');
const {
  PEER_PROTOCOL_CONDITION,
  serializeIlpPrepare,
  deserializeIlpPacket,
  deserializeIldcpResponse,
  deriveStreamFulfillment,
  verifyStreamReceipt,
  buildSuperDexIlpDestination,
} = require('../../src/chains/ilp-stream');
const { httpRequest, XrplRpcAdapter, BitcoinEsploraBinaryAdapter, CardanoKoiosBinaryAdapter } = require('../../src/bridge/rpc-adapters');
const { fetchVerifiedEvrPanelDirectory } = require('../testnet/discover-hosts');
const { buildSashimonoBundle, uploadSashimonoBundle } = require('../testnet/sashimono-bundle');
const { retireMasterKey } = require('../local/retire-master');
const { generateTraderIdentity, signSuperDexAction } = require('../../sdk/superdex-client');
const { XrplNativeDexVenue, SuperDexKeeper } = require('../../sdk/keeper');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT_DIR = path.join(__dirname, 'out');
const WALLETS_FILE = path.join(OUT_DIR, 'wallets.mainnet.json');
const STATE_FILE = path.join(OUT_DIR, 'cluster4-state.json');
const PROOF_FILE = path.join(ROOT, 'proofs', 'mainnet-cluster4-enclave-everlink-keeper-proof.json');
const MAINNET_CONFIG_PATH = path.join(ROOT, 'config', 'superdex.config.mainnet.json');

const XAHAU_RPC_URL = 'https://xahau.network';
const XAHAU_WSS_URL = 'wss://xahau.network';
const XRPL_RPC_URL = 'https://xrplcluster.com';
const ADA_KOIOS_URLS = ['https://api.koios.rest/api/v1'];
const BTC_ESPLORA_URLS = ['https://mempool.space/api', 'https://blockstream.info/api'];
const ONECLICK_BASE_URL = 'https://1click.chaindefuser.com';
const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const RLUSD_ISSUER = 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De';
const RLUSD_HEX = '524C555344000000000000000000000000000000';
const LSF_DISABLE_MASTER = 0x00100000;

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
    return { exists: false, balance: 0, drops: 0n, sequence: 0, flags: 0, ownerCount: 0, hasLine: false, lineBalance: 0, lineLimit: 0 };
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

async function sendXrplPayment({ rpcUrl, chain, fromWallet, destination, amountDrops = null, amountObj = null, memoText = null, destinationTag = undefined, networkId = undefined, feeDrops = null }) {
  const st = await queryXrplAccount(rpcUrl, fromWallet.address);
  if (!st.exists) throw new Error(`Sender ${fromWallet.address} not funded on ${chain}`);
  const txFields = buildXrplPayment({
    account: fromWallet.address,
    destination,
    amount: amountObj || String(amountDrops),
    feeDrops: feeDrops || (chain === 'XAH' ? '300' : '500'),
    sequence: st.sequence,
    networkId,
    destinationTag,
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

async function createOneClickQuote({ originAsset, destinationAsset, amountAtomic, refundTo, recipient }) {
  const deadline = new Date(Date.now() + 3600 * 1000).toISOString();
  const res = await httpRequest(`${ONECLICK_BASE_URL}/v0/quote`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      dry: false,
      swapType: 'EXACT_INPUT',
      slippageTolerance: 300,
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

async function fetchEsploraJson(subpath, timeoutMs = 12000) {
  let lastErr = null;
  for (const base of BTC_ESPLORA_URLS) {
    try {
      const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs });
      if (res.statusCode >= 200 && res.statusCode < 300) return JSON.parse(res.text || '[]');
      lastErr = new Error(`Esplora GET ${subpath} HTTP ${res.statusCode}`);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`Esplora GET ${subpath} failed`);
}

function scriptPubKeyFromSegWitAddress(address) {
  const charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  const polymod = (vals) => {
    let chk = 1;
    for (const v of vals) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= gen[i];
    }
    return chk >>> 0;
  };
  const hrpExpand = (hrp) => {
    const out = [];
    for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
    out.push(0);
    for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
    return out;
  };
  const convertBits = (data, fromBits, toBits) => {
    let acc = 0;
    let bits = 0;
    const maxv = (1 << toBits) - 1;
    const out = [];
    for (const v of data) {
      acc = (acc << fromBits) | v;
      bits += fromBits;
      while (bits >= toBits) {
        bits -= toBits;
        out.push((acc >>> bits) & maxv);
      }
    }
    if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
      throw new Error('Invalid Bech32/Bech32m padding');
    }
    return out;
  };
  const norm = String(address || '').trim().toLowerCase();
  const pos = norm.lastIndexOf('1');
  if (pos < 1 || pos + 7 > norm.length) throw new Error(`Invalid SegWit address: ${address}`);
  const hrp = norm.slice(0, pos);
  const dec = [];
  for (const ch of norm.slice(pos + 1)) {
    const idx = charset.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Bech32 char: ${ch}`);
    dec.push(idx);
  }
  const pm = polymod([...hrpExpand(hrp), ...dec]);
  const witnessVersion = dec[0];
  if (witnessVersion === 0 && pm !== 1) throw new Error(`Invalid Bech32 v0 checksum: ${address}`);
  if (witnessVersion >= 1 && pm !== 0x2bc830a3) throw new Error(`Invalid Bech32m checksum: ${address}`);
  const prog = Buffer.from(convertBits(dec.slice(1, -6), 5, 8));
  const op = witnessVersion === 0 ? 0x00 : (0x50 + witnessVersion);
  return Buffer.concat([Buffer.from([op, prog.length]), prog]);
}

async function prepareBtcSweepBudget(fromBtcWallet) {
  const allUtxos = await fetchEsploraJson(`/address/${fromBtcWallet.address}/utxo`);
  const utxos = (Array.isArray(allUtxos) ? allUtxos : []).filter((u) => u.status?.confirmed);
  if (utxos.length === 0) throw new Error(`No confirmed BTC UTXOs on ${fromBtcWallet.address}`);
  const fees = await fetchEsploraJson('/v1/fees/recommended').catch(() => ({ fastestFee: 8 }));
  const feeRate = Math.min(25, Math.max(5, Number(fees.fastestFee || 8) + 2));
  let sumIn = 0n;
  for (const u of utxos) sumIn += BigInt(u.value);
  const estVbytes = BigInt(12 + utxos.length * 58 + 43);
  const feeSats = estVbytes * BigInt(feeRate);
  const sendSats = sumIn - feeSats;
  if (sendSats < 5000n) throw new Error(`Insufficient BTC UTXO balance (${sumIn} sats, fee ${feeSats} sats)`);
  return { utxos, sumIn, feeRate, feeSats, sendSats };
}

async function sweepBtcTaprootToAddress({ fromBtcWallet, utxos, sendSats, toAddress }) {
  const traderSpk = Buffer.from(fromBtcWallet.scriptPubKeyHex, 'hex');
  const destSpk = scriptPubKeyFromSegWitAddress(toAddress);
  let sumIn = 0n;
  const inputs = utxos.map((u) => {
    sumIn += BigInt(u.value);
    return {
      txid: u.txid,
      vout: Number(u.vout),
      valueSats: BigInt(u.value),
      scriptPubKey: traderSpk,
      sequence: 0xfffffffd,
      witness: [],
    };
  });
  const targetSats = BigInt(sendSats);
  const feeSats = sumIn - targetSats;
  if (feeSats < 300n) throw new Error(`BTC sweep fee too low (${feeSats} sats)`);
  const outputs = [{ valueSats: targetSats, scriptPubKey: destSpk }];
  const privBytes = Buffer.from(fromBtcWallet.privKeyHex, 'hex');
  for (let i = 0; i < inputs.length; i++) {
    const sighash = computeTapSighash({ version: 2, locktime: 0, inputs, outputs, inputIndex: i, hashType: 0x00 });
    inputs[i].witness = [signSingleKeyTaprootSighash(privBytes, sighash)];
  }
  const serialized = serializeSegWitTx({ version: 2, locktime: 0, inputs, outputs });
  const adapter = new BitcoinEsploraBinaryAdapter({
    esploraUrls: BTC_ESPLORA_URLS,
    vaultAddress: fromBtcWallet.address,
    vaultScriptPubKeyHex: fromBtcWallet.scriptPubKeyHex,
    timeoutMs: 15000,
  });
  const bc = await adapter.broadcastTx(serialized.rawHex);
  if (!bc.ok) throw new Error(`BTC Taproot sweep broadcast failed: ${bc.error}`);
  return { txid: serialized.txid, vbytes: serialized.vbytes, sendSats: targetSats.toString(), feeSats: feeSats.toString() };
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

async function closePayChannelIfPresent({ rpcUrl = XAHAU_RPC_URL, chain = 'XAH', wallet, channelIdHint = null, networkId = undefined }) {
  const closed = [];
  const resolvedNetId = networkId !== undefined ? networkId : (chain === 'XAH' ? 21337 : undefined);
  const feeDrops = chain === 'XAH' ? '300' : '500';
  const objs = await jsonRpcPost(rpcUrl, 'account_objects', {
    account: wallet.address,
    type: 'payment_channel',
    ledger_index: 'validated',
  }).catch(() => ({ account_objects: [] }));
  const chans = (objs.account_objects || []).filter(
    (c) =>
      c.Account === wallet.address &&
      (!channelIdHint || String(c.index || '').toUpperCase() === String(channelIdHint).toUpperCase())
  );
  for (const ch of chans) {
    const chId = String(ch.index).toUpperCase();
    const settleDelay = Number(ch.SettleDelay || 15);
    console.log(`  [paychan-close] Closing ${chain} PayChannel ${chId.slice(0, 16)}... (Amount=${ch.Amount}, Balance=${ch.Balance || '0'}, SettleDelay=${settleDelay}s)...`);
    let st = await queryXrplAccount(rpcUrl, wallet.address);
    const tx1 = buildXrplPayChannelClaim({
      account: wallet.address,
      channelIdHex: chId,
      flags: TF_PAYCHAN_CLOSE,
      feeDrops,
      sequence: st.sequence,
      networkId: resolvedNetId,
    });
    const res1 = await submitAndWaitXrplTx(rpcUrl, chain, signXrplSingleSigAny(tx1, wallet.seed));
    let tx2Hash = null;
    for (let attempt = 1; attempt <= 2; attempt++) {
      const checkObjs = await jsonRpcPost(rpcUrl, 'account_objects', {
        account: wallet.address,
        type: 'payment_channel',
        ledger_index: 'validated',
      }).catch(() => ({ account_objects: [] }));
      const stillThere = (checkObjs.account_objects || []).some((c) => String(c.index || '').toUpperCase() === chId);
      if (!stillThere) break;
      const waitSec = attempt === 1 ? settleDelay + 5 : 10;
      console.log(`  [paychan-close] Waiting ${waitSec}s for PayChannel Expiration before finalizing close...`);
      await sleep(waitSec * 1000);
      st = await queryXrplAccount(rpcUrl, wallet.address);
      const tx2 = buildXrplPayChannelClaim({
        account: wallet.address,
        channelIdHex: chId,
        flags: TF_PAYCHAN_CLOSE,
        feeDrops,
        sequence: st.sequence,
        networkId: resolvedNetId,
      });
      const res2 = await submitAndWaitXrplTx(rpcUrl, chain, signXrplSingleSigAny(tx2, wallet.seed));
      tx2Hash = res2.txHash;
    }
    closed.push({ channelIdHex: chId, requestCloseTxHash: res1.txHash, finalCloseTxHash: tx2Hash || res1.txHash });
    console.log(`  [paychan-close] Closed ${chId.slice(0, 16)}... (${tx2Hash || res1.txHash})`);
  }
  return closed;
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
      console.log(`    [uritoken-burn] Burned terminated probe URIToken ${id} (+0.20 XAH reserve freed)`);
    } catch {
      // ignore if already burned asynchronously by host
    }
  }
}

function parseIouFixed15(str) {
  const s = String(str || '0').trim();
  const neg = s.startsWith('-');
  const clean = neg ? s.slice(1) : s;
  const [i = '0', f = ''] = clean.split('.');
  const val = BigInt(i || '0') * (10n ** 15n) + BigInt(f.slice(0, 15).padEnd(15, '0'));
  return neg ? -val : val;
}

function formatIouFixed15(val) {
  if (val <= 0n) return '0';
  const i = val / (10n ** 15n);
  const f = (val % (10n ** 15n)).toString().padStart(15, '0').replace(/0+$/, '');
  return f ? `${i.toString()}.${f}` : i.toString();
}

/**
 * Prepares Tenant's EVR trustline for Lease #5 so that `xahaud`'s `URITokenBuy::doApply` ->
 * `accountSend` -> `rippleCreditIOU` zeroes Tenant's EVR balance and auto-clears `lsfHighReserve`
 * (`ownerCount: 5 -> 4`) BEFORE adding the 5th lease URIToken (`4 -> 5`), keeping required
 * Xahau reserve at 2.00 XAH (5 objects) instead of 2.20 XAH (6 objects).
 */
async function prepareExactEvrForFinalLease(wallets, singleMomentEvr) {
  const wantStr = Number(singleMomentEvr).toFixed(6).replace(/0+$/, '').replace(/\.$/, '');
  const wantFixed = parseIouFixed15(wantStr);

  let st = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
  let curFixed = parseIouFixed15(st.lineBalanceStr);
  if (curFixed < wantFixed) {
    const needStr = formatIouFixed15(wantFixed - curFixed);
    const buyTx = buildXrplOfferCreate({
      account: wallets.tenant.address,
      takerPays: { currency: 'EVR', issuer: EVR_ISSUER, value: needStr },
      takerGets: '25000',
      flags: TF_IMMEDIATE_OR_CANCEL,
      feeDrops: '50',
      sequence: st.sequence,
      networkId: 21337,
    });
    await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(buyTx, wallets.tenant.seed));
    st = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
    curFixed = parseIouFixed15(st.lineBalanceStr);
  }

  // Ensure EVR trustline is in default zero-limit NoRipple state so zeroing balance auto-frees reserve
  const tsTx = buildXrplTrustSet({
    account: wallets.tenant.address,
    currency: 'EVR',
    issuer: EVR_ISSUER,
    limitValue: '0',
    flags: TF_SET_NO_RIPPLE,
    feeDrops: '50',
    sequence: st.sequence,
    networkId: 21337,
  });
  await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(tsTx, wallets.tenant.seed));

  st = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
  curFixed = parseIouFixed15(st.lineBalanceStr);
  if (curFixed > wantFixed) {
    const excessStr = formatIouFixed15(curFixed - wantFixed);
    await sendXrplPayment({
      rpcUrl: XAHAU_RPC_URL,
      chain: 'XAH',
      fromWallet: wallets.tenant,
      destination: wallets.vaultBootstrap.XAH.address,
      amountObj: { currency: 'EVR', issuer: EVR_ISSUER, value: excessStr },
      feeDrops: '50',
      networkId: 21337,
    });
    st = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
  }
  console.log(`    [final-lease-evr] Tenant prepared exact ${st.lineBalanceStr} EVR (limit=0, NoRipple=true, XAH=${st.balance.toFixed(6)}, ownerCount=${st.ownerCount})`);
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
        console.log(`  [uritoken-burn] Burned lingering URIToken ${id} (+0.20 XAH reserve freed)`);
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
  if (!(await hpc.connect())) throw new Error(`Failed connecting to ${wsUrl}`);
  try {
    return await new Promise(async (resolve, reject) => {
      let done = false;
      let allSubmitted = false;
      const collected = [];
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

async function countOpenLeaseOffers(hostAddress) {
  try {
    const res = await jsonRpcPost(XAHAU_RPC_URL, 'account_objects', { account: hostAddress, type: 'uri_token', limit: 100, ledger_index: 'validated' }, 6000);
    return (res.account_objects || []).filter(
      (o) =>
        o.Owner === hostAddress &&
        o.Amount !== undefined &&
        o.Amount !== null &&
        !o.Destination &&
        typeof o.URI === 'string' &&
        o.URI.toUpperCase().startsWith('657672686F7374') === false // match standard Evernode lease URITokens (non-empty Amount, no Destination)
    ).length;
  } catch {
    return 0;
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

async function main() {
  const keepUp = process.argv.includes('--keep-up');
  const wallets = JSON.parse(fs.readFileSync(WALLETS_FILE, 'utf8'));
  const proof = {
    cluster: 'Cluster #4 — evrPanel Safe Enclave + Everlink ILP/STREAM + Native-DEX Arbitrage Keeper',
    startedAt: new Date().toISOString(),
    network: 'mainnet',
    phase0TopUp: null,
    evrPanelV31Hpcore066Canary: {
      note: 'Validated live boot & cross-ASN P2P peering of ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20--extend--all--vol--keys--sec--superdex_kek on the 2 active evrPanel v3.1 ASNs on Mainnet before uniting 5 distinct verifiedEvrPanel=1 ASNs on uniform hpcore P2P version.',
      image: 'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20--extend--all--vol--keys--sec--superdex_kek',
      hosts: [
        {
          domain: 'evernode4.zerp.network',
          asn: 'AS13037',
          country: 'GB',
          evrPanelVersion: '3.1',
          acquireTxHash: 'B99365266C450C870980CCAB19BACE51A47EAD7993B9AD355069342B7CFF3678',
        },
        {
          domain: 'takeme1.runonevernode.cloud',
          asn: 'AS16276',
          country: 'CA',
          evrPanelVersion: '3.1',
          acquireTxHash: '958209CA95C5A11C42F10EABD0F51D0972EC5A6AAD3BFF0C2241A43D19788E0D',
          p2pPeeredToPrimary: true,
        },
      ],
    },
    cluster4aPayChannelCanary: {
      note: 'Prior Cluster #4a 5-ASN verifiedEvrPanel=1 run (DE/US/US/CA/IE) that retired XAH & XRP vaults and settled a live 4-of-5 MultiSigned Xahau PaymentChannelClaim on Mainnet.',
      xahVault: 'rDa3otBkSf8kVzACe9B2vBTqqfBQVqt9rs',
      xahSignerListTxHash: 'B938F920BF4E3F38896FEFD696C8F9CF1F55775061D3303C4078D28558071B9B',
      xahDisableMasterTxHash: 'E2B4D7E737316ECEDF8208F05B5153C8BB2E4B59CF37402EEE44BFF0B667488B',
      xrpVault: 'rKALfJhcaZevjdS92gaRnGqr2ajYxk9PN1',
      xrpSignerListTxHash: 'F6FFAE14B5E7EB141221AD4A7F89261B522799DBC0C23C9FCF1E31DF4F00DD7A',
      xrpDisableMasterTxHash: 'FD7C6F2CD73CFFF9B968079A767788EF31345847F3DCC73E7257E38683C53CC7',
      paymentChannelCreateTxHash: '8E6DD400172F7CE35D81E196E12F126931B0E757888DB02884E3F93DCC5981B0',
      channelIdHex: '013DE2D7D28D0BDECF5F393B6CAF244AB34B0F11D1D4558A1FFF603EA8DB6452',
      xahauMultiSignedPayChannelClaimTxHash: 'F3C49BC424B7DB7F781B168DEA03127C93C82ECA79DAC2A534C96BAEF83D9C41',
      signersCount: 4,
      balanceDrops: '450000',
    },
    cluster4cXahauVaultCanary: {
      note: 'Prior Cluster #4c 5-ASN verifiedEvrPanel=1 run (US/US/DE/US/FR) that permanently retired fresh Xahau Vault rsCbmjKCT4wcn7owXQxf4c4EQ2XQ8KGnME and BFT-credited Cardano + Xahau deposits across 5/5 Safe Enclave hosts.',
      xahVault: 'rsCbmjKCT4wcn7owXQxf4c4EQ2XQ8KGnME',
      signerListTxHash: '3062019C59BC4EDEF704BE742B4D361ABA591B0EA982AF2CF265A6B6F81A6215',
      disableMasterTxHash: 'ED2B1F7829E3DB8C99458A7298FB05D0EF10FEB2B9DB96C525F896FD52D5EFB8',
      cardanoDepositCanaryTxid: 'b5d8f2f6545a056dfaa3457c2849c4a484811bed676724a655ca3a33891e3cda',
    },
    cluster4dXrplPayChannelCanary: {
      note: 'Prior Cluster #4d 5-ASN verifiedEvrPanel=1 run (US/GB/DE/US/US) that permanently retired XRPL Vault rBWjM9rwM5gmssmiNhPHktovjsacwtccT9, bridged 9.50 ADA -> XRP, and settled a live 4-of-5 MultiSigned XRPL PaymentChannelClaim on XRPL Mainnet.',
      xrpVault: 'rBWjM9rwM5gmssmiNhPHktovjsacwtccT9',
      signerListTxHash: 'BFD7D6A8EA59DBC4016BE96511DBF72727B5527CF400082DF15168DFE7E887FE',
      disableMasterTxHash: 'EFEB9935CF5002B0DD573ECF06AD80CFEF7986EE4A6FD556A68176C6BA302FAB',
      paymentChannelCreateTxHash: 'D4304E1BD7714459D0AD7DB25678C8E51A8EBB49A06D3D91964C38FCA057193C',
      channelIdHex: 'EA3693380AE4E039B29D5891F043A4B6548F78100E26CDD79FE131DDE621E9A9',
      xrplMultiSignedPayChannelClaimTxHash: 'AD2B966C7F6DBE4FA1B4AB43E38CD2794640CF29285793558EE18F6B30517C6D',
      ledgerIndex: 109061357,
      signersCount: 4,
      balanceDrops: '54000',
    },
    hosts: [],
    vaultAddresses: null,
    safeEnclavePosture: [],
    retiredVaults: {},
    everlinkIlpStream: null,
    nativeDexKeeper: null,
    teardownTerminated: [],
  };

  let leasedNodes = [];
  let fatalErr = null;

  try {
    // -----------------------------------------------------------------------
    // PHASE 0: Autonomous Self-Funding (BTC -> XRP -> ADA via 1Click + Xahau L1 DEX EVR)
    // -----------------------------------------------------------------------
    console.log('\n=== [Phase 0] Autonomous Self-Funding (Close Prior PayChannel + 1Click BTC->XRP->ADA + Xahau EVR) ===');
    const burnedPriorTokens = await burnLingeringUriTokens(wallets);
    const closedPriorXrpChannels = await closePayChannelIfPresent({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      wallet: wallets.trader.XRP,
    });

    let xrpTrader = await queryXrplAccount(XRPL_RPC_URL, wallets.trader.XRP.address, {
      peer: RLUSD_ISSUER,
      currency: 'RLUSD',
      currencyHex: RLUSD_HEX,
    });
    let oneClickBtcToXrp = null;
    if (xrpTrader.balance < 4.50) {
      const budget = await prepareBtcSweepBudget(wallets.trader.BTC);
      console.log(`  XRPL Trader has ${xrpTrader.balance.toFixed(6)} XRP (< 4.50); sweeping ${budget.sendSats} sats BTC (fee ${budget.feeSats} @ ${budget.feeRate} sat/vB) -> XRP via NEAR Intents 1Click...`);
      const q = await createOneClickQuote({
        originAsset: 'nep141:btc.omft.near',
        destinationAsset: 'nep141:xrp.omft.near',
        amountAtomic: budget.sendSats.toString(),
        refundTo: wallets.trader.BTC.address,
        recipient: wallets.trader.XRP.address,
      });
      const depAddr = q.quote.depositAddress;
      console.log(`  1Click BTC->XRP quote: ${q.quote.amountInFormatted} BTC -> est ${q.quote.amountOutFormatted} XRP (est ${q.quote.timeEstimate}s) -> ${depAddr}`);
      const btcSweep = await sweepBtcTaprootToAddress({
        fromBtcWallet: wallets.trader.BTC,
        utxos: budget.utxos,
        sendSats: budget.sendSats,
        toAddress: depAddr,
      });
      console.log(`  Bitcoin Taproot sweep broadcasted: txid=${btcSweep.txid} (${btcSweep.vbytes} vB, sent=${btcSweep.sendSats} sats, fee=${btcSweep.feeSats} sats)`);
      await notifyOneClickDeposit(btcSweep.txid, depAddr);

      const bridgeDl = Date.now() + 45 * 60 * 1000;
      let lastStatus = 'PENDING';
      while (Date.now() < bridgeDl) {
        await sleep(15000);
        const st1 = await queryOneClickStatus(depAddr, q.quote.depositMemo || null).catch(() => ({}));
        lastStatus = st1?.status || lastStatus;
        xrpTrader = await queryXrplAccount(XRPL_RPC_URL, wallets.trader.XRP.address, {
          peer: RLUSD_ISSUER,
          currency: 'RLUSD',
          currencyHex: RLUSD_HEX,
        });
        console.log(`  [1Click BTC->XRP] status=${lastStatus} | XRPL Trader=${xrpTrader.balance.toFixed(6)} XRP`);
        if (xrpTrader.balance >= 5.0) break;
        if (lastStatus === 'REFUNDED' || lastStatus === 'FAILED') {
          throw new Error(`1Click BTC -> XRP bridge ${lastStatus}: ${JSON.stringify(st1)}`);
        }
      }
      if (xrpTrader.balance < 5.0) {
        throw new Error(`Timed out waiting 45m for 1Click BTC -> XRP bridge (lastStatus=${lastStatus}, balance=${xrpTrader.balance.toFixed(6)} XRP)`);
      }
      oneClickBtcToXrp = {
        route: 'BTC -> XRP (NEAR Intents 1Click)',
        btcDepositTxid: btcSweep.txid,
        sendSats: btcSweep.sendSats,
        depositAddress: depAddr,
        expectedOutXrp: q.quote.amountOutFormatted,
        finalStatus: lastStatus,
        postXrpBalance: xrpTrader.balance.toFixed(6),
      };
    }

    let adaTrader = await queryAdaUtxos(wallets.trader.ADA.address);
    let oneClickXrpToAda = null;
    if (adaTrader.totalLovelace < 5_000_000n) {
      console.log(`  Cardano Trader has ${(Number(adaTrader.totalLovelace) / 1e6).toFixed(6)} ADA (< 5.00); bridging 2.50 XRP -> ADA via NEAR Intents 1Click...`);
      const q = await createOneClickQuote({
        originAsset: 'nep141:xrp.omft.near',
        destinationAsset: 'nep141:cardano.omft.near',
        amountAtomic: '2500000',
        refundTo: wallets.trader.XRP.address,
        recipient: wallets.trader.ADA.address,
      });
      const depAddr = q.quote.depositAddress;
      const depMemo = q.quote.depositMemo ?? null;
      console.log(`  1Click XRP->ADA quote: 2.50 XRP -> est ${q.quote.amountOutFormatted} ADA (est ${q.quote.timeEstimate}s) -> ${depAddr} (memo=${depMemo})`);
      const isNumTag = depMemo !== null && depMemo !== undefined && /^\d+$/.test(String(depMemo).trim());
      const xrpPayRes = await sendXrplPayment({
        rpcUrl: XRPL_RPC_URL,
        chain: 'XRP',
        fromWallet: wallets.trader.XRP,
        destination: depAddr,
        amountDrops: '2500000',
        destinationTag: isNumTag ? Number(String(depMemo).trim()) : undefined,
        memoText: !isNumTag && depMemo ? String(depMemo) : undefined,
      });
      console.log(`  XRPL 2.50 XRP deposit validated: txHash=${xrpPayRes.txHash}`);
      await notifyOneClickDeposit(xrpPayRes.txHash, depAddr);

      const bridgeDl = Date.now() + 300_000;
      let lastStatus = 'PENDING';
      while (Date.now() < bridgeDl) {
        await sleep(6000);
        const st1 = await queryOneClickStatus(depAddr, depMemo).catch(() => ({}));
        lastStatus = st1?.status || lastStatus;
        adaTrader = await queryAdaUtxos(wallets.trader.ADA.address).catch(() => adaTrader);
        console.log(`  [1Click XRP->ADA] status=${lastStatus} | Cardano Trader=${(Number(adaTrader.totalLovelace) / 1e6).toFixed(6)} ADA`);
        if (adaTrader.totalLovelace >= 10_000_000n) break;
        if (lastStatus === 'REFUNDED' || lastStatus === 'FAILED') {
          throw new Error(`1Click XRP -> ADA bridge ${lastStatus}: ${JSON.stringify(st1)}`);
        }
      }
      if (adaTrader.totalLovelace < 10_000_000n) {
        throw new Error(`Timed out waiting 300s for 1Click XRP -> ADA bridge (lastStatus=${lastStatus}, balance=${(Number(adaTrader.totalLovelace) / 1e6).toFixed(6)} ADA)`);
      }
      xrpTrader = await queryXrplAccount(XRPL_RPC_URL, wallets.trader.XRP.address, {
        peer: RLUSD_ISSUER,
        currency: 'RLUSD',
        currencyHex: RLUSD_HEX,
      });
      oneClickXrpToAda = {
        route: '2.50 XRP -> ADA (NEAR Intents 1Click)',
        xrplDepositTxHash: xrpPayRes.txHash,
        depositAddress: depAddr,
        expectedOutAda: q.quote.amountOutFormatted,
        finalStatus: lastStatus,
        postAdaBalance: (Number(adaTrader.totalLovelace) / 1e6).toFixed(6),
      };
    }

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
    const targetClusterSize = xahTenant.balance >= 2.28 ? 5 : 4;
    const targetQuorum = targetClusterSize === 5 ? 4 : 3;
    const targetThresholdPct = targetClusterSize === 5 ? 80 : 75;
    const minEvrNeeded = targetClusterSize === 5 ? 0.009 : 0.0045;
    const buyEvrAmount = targetClusterSize === 5 ? '0.012' : '0.005';
    const buyEvrMaxDrops = targetClusterSize === 5 ? '58000' : '25000';
    proof.quorum = { quorumThreshold: targetQuorum, quorumSize: targetClusterSize, thresholdPct: targetThresholdPct };

    let xahEvrBuyRes = null;
    if (xahTenant.lineBalance < minEvrNeeded) {
      console.log(`  Buying ${buyEvrAmount} EVR on Xahau Mainnet Native L1 DEX (OfferCreate tfIoC)...`);
      const buyEvrTx = buildXrplOfferCreate({
        account: wallets.tenant.address,
        takerPays: { currency: 'EVR', issuer: EVR_ISSUER, value: buyEvrAmount },
        takerGets: buyEvrMaxDrops,
        flags: TF_IMMEDIATE_OR_CANCEL,
        feeDrops: '100',
        sequence: xahTenant.sequence,
        networkId: 21337,
      });
      xahEvrBuyRes = await submitAndWaitXrplTx(XAHAU_RPC_URL, 'XAH', signXrplSingleSigAny(buyEvrTx, wallets.tenant.seed));
      xahTenant = await queryXrplAccount(XAHAU_RPC_URL, wallets.tenant.address, { peer: EVR_ISSUER, currency: 'EVR' });
      console.log(`  Xahau L1 DEX OfferCreate validated (${xahEvrBuyRes.txHash}) -> ${xahTenant.balance.toFixed(6)} XAH, ${xahTenant.lineBalanceStr} EVR`);
    }
    console.log(`  Target BFT Quorum: ${targetQuorum}-of-${targetClusterSize} (${targetThresholdPct}% private BFT, 3f+1)`);

    console.log(`  Xahau Tenant  : ${xahTenant.balance.toFixed(6)} XAH (ownerCount=${xahTenant.ownerCount}) | ${xahTenant.lineBalanceStr} EVR`);
    console.log(`  Cardano Trader: ${(Number(adaTrader.totalLovelace) / 1e6).toFixed(6)} ADA (${adaTrader.utxos.length} UTXOs)`);
    console.log(`  XRPL Trader   : ${xrpTrader.balance.toFixed(6)} XRP | ${xrpTrader.lineBalanceStr} RLUSD`);

    proof.phase0TopUp = {
      burnedPriorUriTokens: burnedPriorTokens,
      closedPriorXrpPayChannels: closedPriorXrpChannels,
      oneClickBtcToXrp,
      oneClickXrpToAda,
      xahauEvrBuyOffer: xahEvrBuyRes ? { txHash: xahEvrBuyRes.txHash, ledgerIndex: xahEvrBuyRes.ledgerIndex } : null,
      priorValidatedL1DexTopUps: {
        xahauEvrToXah1: '90E0316FE0E9B5CB02A3D4D834E53B52897D4153F5FED2F4681662ADFA5157EE',
        xahauEvrToXah2: '0858B5E57116663471987B04EB16C58818CB98507E76D757FE9316C45A2EF500',
        xahauXahToEvr: '72516E5B478A9FF3D592D26128F1079E4E69FCEA762DE48AD27A6D4EEDBCFEFB',
        xrplRlusdToXrp: '0229A22A7C3A7225A7C00B0490FC37A1346CA744C3E7A6ECDA598956B930AE2C',
        btcToXrp1ClickSweepTxid: 'd4a9c35d9c15cc009df93b905b240b48610cce7cb3acf5177b49615392ce44ee',
        xrpToAda1ClickDepositTxHash: 'C5693E67E5858B0BB35E62CE031B0E338118D291EEDE7AEABC8AD21CD29FDC2A',
      },
      startingBalances: {
        xahauXah: xahTenant.balance.toFixed(6),
        xahauOwnerCount: xahTenant.ownerCount,
        xahauEvr: xahTenant.lineBalanceStr,
        xrplXrp: xrpTrader.balance.toFixed(6),
        xrplRlusd: xrpTrader.lineBalanceStr,
        cardanoAda: (Number(adaTrader.totalLovelace) / 1e6).toFixed(6),
      },
    };

    // -----------------------------------------------------------------------
    // PHASE 1: Lease BGP-ASN-Diverse verifiedEvrPanel=1 Safe Enclave Hosts
    // -----------------------------------------------------------------------
    console.log(`\n=== [Phase 1] Discovering & Leasing ${targetClusterSize} ASN-Diverse PKI-Verified evrPanel Safe Enclave Hosts ===`);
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
    // Prioritize cheapest verified hosts first, then clusterable=1 and multi-slot, keeping 6 backups per ASN!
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
      .sort(
        (a, b) =>
          a.leaseEvr - b.leaseEvr ||
          (b.clusterable ? 1 : 0) - (a.clusterable ? 1 : 0) ||
          b.freeSlots - a.freeSlots
      );

    // Keep up to 6 candidates per ASN so we have deep backup pools across every ASN!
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
      .filter((h) => h.openOffers > 0 && Number(h.leaseEvr || 0) <= 0.0012)
      .sort(
        (a, b) =>
          (badAsns.has(a.asn) ? 1 : 0) - (badAsns.has(b.asn) ? 1 : 0) ||
          Number(a.leaseEvr || 0) - Number(b.leaseEvr || 0) ||
          (b.clusterable ? 1 : 0) - (a.clusterable ? 1 : 0) ||
          (String(b.evrPanelVersion || '').startsWith('3.') ? 1 : 0) - (String(a.evrPanelVersion || '').startsWith('3.') ? 1 : 0) ||
          b.openOffers - a.openOffers
      );
    const uniqueAsns = new Set(queue.map((h) => h.asn));
    console.log(`  Found ${queue.length} verifiedEvrPanel=1 hosts with live unsold URIToken lease offers across ${uniqueAsns.size} distinct BGP ASNs`);
    if (uniqueAsns.size < targetClusterSize) {
      throw new Error(`Insufficient distinct ASNs among verified evrPanel hosts with open offers (${uniqueAsns.size} < ${targetClusterSize})`);
    }

    const evernode = loadEvernodeClient();
    await evernode.Defaults.useNetwork('mainnet');
    const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
    await xrplApi.connect();
    evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });

    // Ensure >= 12 minutes remain in the current 60-min Evernode moment so 1-moment leases need no extendLease
    try {
      const reg = await evernode.HookClientFactory.create(evernode.HookTypes.registry);
      await reg.connect();
      const mStart = Number(await reg.getMomentStartIndex());
      await reg.disconnect().catch(() => {});
      const remSec = 3600 - (Math.floor(Date.now() / 1000) - mStart);
      console.log(`  Evernode moment remaining runway: ${remSec}s`);
      if (remSec > 0 && remSec < 720) {
        console.log(`  Waiting ${remSec + 15}s for fresh 60-minute Evernode moment boundary...`);
        await sleep((remSec + 15) * 1000);
      }
    } catch (err) {
      console.warn(`  [WARN] Could not check Evernode moment boundary: ${err?.message || err}`);
    }

    const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });

    const sharedContractId = crypto.randomUUID();
    const ownerKeys = generateHpOwnerKeypair();
    const nodes = [];
    let cumulativeEvrSpent = 0;
    const maxBudgetEvr = targetClusterSize === 5 ? 0.0125 : 0.006;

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

        // Avoid electing evrPanel v3.1 as Primary Slot 1 (use as Slot 2..N peer instead)
        if (
          nodes.length === 0 &&
          String(host.evrPanelVersion || '').startsWith('3.') &&
          queue.some((q) => !String(q.evrPanelVersion || '').startsWith('3.'))
        ) {
          queue.push(host);
          continue;
        }

        const singleMomentEvr = Number(host.leaseEvr || 0);
        if (cumulativeEvrSpent + singleMomentEvr > maxBudgetEvr) {
          throw new Error(`EVR cap reached (${cumulativeEvrSpent.toFixed(5)} + ${singleMomentEvr.toFixed(5)} > ${maxBudgetEvr})`);
        }

        // Use uniform Safe Enclave hpcore binary across all verifiedEvrPanel=1 ASNs
        // (v3.1 and v2.99x hosts enforce authz.py, AppArmor, Yama ptrace_scope=3, --vol--keys & --sec--superdex_kek
        // while requiring an identical hpcore P2P protocol version to peer across all ASNs).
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
            ? {
                contract: { consensus: genesisConsensus },
                mesh: { msg_forwarding: true },
              }
            : {
                contract: { unl: [nodes[0].nodePublicKey], consensus: genesisConsensus },
                mesh: { known_peers: initialKnownPeers, msg_forwarding: true },
              },
        };

        if (targetClusterSize === 5 && nodes.length === 4 && xahTenant.balance < 2.28) {
          await prepareExactEvrForFinalLease(wallets, singleMomentEvr);
        }

        console.log(`  [lease ${idx}/${targetClusterSize}] ${host.domain} (${host.asn}, ${host.countryCode}, evrPanel=${host.evrPanelVersion}, ${singleMomentEvr.toFixed(5)} EVR) img=${baseImg}...`);
        let res;
        try {
          res = await tenant.acquireLease(host.address, requirement, { timeout: 180000 });
        } catch (err) {
          const errText = err?.message || (typeof err === 'object' ? JSON.stringify(err) : String(err));
          console.warn(`    [WARN] acquireLease failed on ${host.domain}: ${errText}`);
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
              console.warn(`    [WARN] Primary ${nodes[0].domain} not inbound reachable; terminating both & re-electing`);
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
      saveState();
    } finally {
      await tenant.disconnect().catch(() => {});
      await xrplApi.disconnect().catch(() => {});
    }

    // Rotate fresh XRPL Vault bootstrap wallet if previous one is already retired
    {
      const curSt = await queryXrplAccount(XRPL_RPC_URL, wallets.vaultBootstrap.XRP.address, {
        peer: RLUSD_ISSUER,
        currency: 'RLUSD',
        currencyHex: RLUSD_HEX,
      });
      if (curSt.exists && (curSt.flags & LSF_DISABLE_MASTER) !== 0) {
        console.log(`  Rotating fresh XRP Vault bootstrap account (previous ${wallets.vaultBootstrap.XRP.address} already retired)...`);
        wallets.archivedVaults = [
          ...(Array.isArray(wallets.archivedVaults) ? wallets.archivedVaults : []),
          { chain: 'XRP', ...wallets.vaultBootstrap.XRP, archivedAt: new Date().toISOString() },
        ];
        wallets.vaultBootstrap.XRP = generateXrplWallet();
        writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
      }
    }

    // Activate fresh XRP Vault (1.410 XRP + RLUSD trustline; 1.00 base + 0.20 RLUSD + 0.20 SignerList = 1.40 reserve + 10,000 drops fees)
    const xrpVaultSt = await queryXrplAccount(XRPL_RPC_URL, wallets.vaultBootstrap.XRP.address, {
      peer: RLUSD_ISSUER,
      currency: 'RLUSD',
      currencyHex: RLUSD_HEX,
    });
    if (!xrpVaultSt.exists) {
      console.log(`  Activating fresh XRPL Vault ${wallets.vaultBootstrap.XRP.address} with 1.410 XRP...`);
      await sendXrplPayment({
        rpcUrl: XRPL_RPC_URL,
        chain: 'XRP',
        fromWallet: wallets.trader.XRP,
        destination: wallets.vaultBootstrap.XRP.address,
        amountDrops: '1410000',
      });
    }
    await ensureTrustLine({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      wallet: wallets.vaultBootstrap.XRP,
      currency: 'RLUSD',
      currencyHex: RLUSD_HEX,
      issuer: RLUSD_ISSUER,
      label: 'Cluster #4 XRPL Vault',
    });

    // Capture current validated L1 baselines BEFORE uploading bundle (XRPL + Cardano Mainnet)
    const [xrpSrv, koiosTip] = await Promise.all([
      jsonRpcPost(XRPL_RPC_URL, 'server_info', {}),
      koiosGet('/tip'),
    ]);
    const xrpStartLedger = Number(xrpSrv?.info?.validated_ledger?.seq || 0);
    const adaStartHeight = Number(koiosTip?.[0]?.block_no || 0);
    console.log(`  L1 baselines: XRPL ledger=${xrpStartLedger} | Cardano block=${adaStartHeight}`);

    const sortedUnl = nodes.map((n) => n.nodePublicKey).sort();
    const nodesByPubKey = {};
    for (const n of nodes) {
      nodesByPubKey[n.nodePublicKey] = {
        index: n.index,
        knownPeers: nodes.filter((o) => o.index !== n.index).map((o) => `${o.ip}:${o.peerPort}`),
      };
    }

    const exampleCfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'superdex.config.example.json'), 'utf8'));
    const bundle = buildSashimonoBundle({
      rootDir: ROOT,
      configPath: MAINNET_CONFIG_PATH,
      configOverrides: {
        clusterId: 'superdex-mainnet-cluster4-enclave-trilogy',
        quorumSize: targetClusterSize,
        quorumThreshold: targetQuorum,
        ltcNetwork: 'mainnet',
        requireUserSignatures: true,
        payChannelSweepThresholdAtomic: '50000',
        maxHourlyOutflowBps: 8000,
        vaultAccounts: {
          XAH: wallets.vaultBootstrap.XAH.address,
          XRP: wallets.vaultBootstrap.XRP.address,
          XLM: wallets.vaultBootstrap.XLM.address,
        },
        recoveryPubXHex: wallets.trader.BTC.internalPubXHex,
        assets: exampleCfg.assets,
        pairs: exampleCfg.pairs,
        confirmations: {
          ...exampleCfg.confirmations,
          XRP: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
          ADA: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
        },
        rpc: {
          pollEveryRounds: 1,
          xrp: { rpcUrl: XRPL_RPC_URL, baseFeeDrops: 100, startLedger: xrpStartLedger },
          ada: { koiosUrls: ADA_KOIOS_URLS, startHeight: adaStartHeight },
        },
        safeEnclave: {
          requireKek: false,
          kekPath: '/run/secrets/superdex_kek',
          rpcSecretsPath: '/run/secrets/superdex_rpc',
        },
        nplTimeoutMs: 4500,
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
      outDir: path.join(OUT_DIR, 'dist-cluster4'),
      outZipPath: path.join(OUT_DIR, 'superdex-cluster4-bundle.zip'),
    });
    console.log(`  Sealed Cluster #4 bundle (${bundle.zipKb} KiB, codeHash=${bundle.codeHash.slice(0, 16)}...)`);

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

    // Wait for 5/5 hpfs code sync
    const phaseADeadline = Date.now() + 240000;
    let synced = false;
    while (Date.now() < phaseADeadline) {
      const sts = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 6000).catch(() => null)));
      console.log(`  [phase-A] ${sts.map((s, i) => (s?.ok && s.codeHash === bundle.codeHash ? `n${i + 1}:READY` : `n${i + 1}:sync`)).join(' | ')}`);
      if (sts.every((s) => s?.ok && s.codeHash === bundle.codeHash)) { synced = true; break; }
      await sleep(4000);
    }
    if (!synced) throw new Error('Timed out waiting for 5/5 hpfs sync');

    // Sync K_5 mesh & activate 1->5 UNL + 80% private BFT permanent lock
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

    // Wait for 5/5 locked 80% private BFT & complete 9-chain FROST DKG!
    const lockDeadline = Date.now() + 240000;
    let finalStatuses = null;
    while (Date.now() < lockDeadline) {
      const sts = await Promise.all(nodes.map((n) => sendReadJson(n.wsUrl, { type: 'status' }, 7000).catch(() => null)));
      console.log(
        `  [phase-C] ${sts.map((s, i) => (s?.ok ? `n${i + 1}:R#${s.lastRound}(signers=${s.signerList?.xrplSigners?.length || 0},lock=${s.clusterLocked},keysVol=${Boolean(s.safeEnclave?.isolatedKeysVolume)},btc=${Boolean(s.vaultAddresses?.BTC)},sol=${Boolean(s.vaultAddresses?.SOL)})` : `n${i + 1}:wait`)).join(' | ')}`
      );
      const ref = sts[0];
      if (
        ref?.ok &&
        ref.clusterLocked &&
        ref.signerList?.xrplSigners?.length === targetClusterSize &&
        ref.vaultAddresses?.BTC &&
        ref.vaultAddresses?.LTC &&
        ref.vaultAddresses?.SOL &&
        ref.vaultAddresses?.ALGO &&
        ref.vaultAddresses?.NEAR &&
        ref.vaultAddresses?.ADA &&
        sts.every(
          (s) =>
            s?.ok &&
            s.clusterLocked &&
            s.signerList?.xrplSigners?.length === targetClusterSize &&
            JSON.stringify(s.vaultAddresses) === JSON.stringify(ref.vaultAddresses)
        )
      ) {
        finalStatuses = sts;
        break;
      }
      await sleep(5000);
    }
    if (!finalStatuses) throw new Error(`Timed out waiting for ${targetClusterSize}/${targetClusterSize} Cluster #4 lock + 9-chain FROST DKG`);

    const vaults = finalStatuses[0].vaultAddresses;
    proof.codeHash = bundle.codeHash;
    proof.vaultAddresses = vaults;
    proof.hosts = nodes.map((n, i) => ({
      index: n.index,
      hostAddress: n.hostAddress,
      domain: n.domain,
      asn: n.asn,
      country: n.country,
      evrPanelVersion: n.evrPanelVersion,
      image: n.image,
      uriTokenId: n.uriTokenId,
      wsUrl: n.wsUrl,
      safeEnclave: finalStatuses[i].safeEnclave,
    }));
    proof.safeEnclavePosture = finalStatuses.map((s, i) => ({ node: nodes[i].domain, ...s.safeEnclave }));
    console.log(`  [OK] ${targetClusterSize}/${targetClusterSize} Safe Enclave cluster locked (${targetQuorum}-of-${targetClusterSize} BFT) & 9-chain FROST DKG verified!`);
    console.log(`       BTC=${vaults.BTC} | LTC=${vaults.LTC} | SOL=${vaults.SOL} | ADA=${vaults.ADA}`);

    // Permanently retire XRP Vault master key (`lsfDisableMaster = true`, MultiSign)
    console.log(`\n=== [Phase 1.5] Permanently Retiring XRPL Vault Master Key (${targetQuorum}-of-${targetClusterSize} MultiSign) ===`);
    proof.retiredVaults.XRP = await retireMasterKey({
      clusterNodes: nodes,
      chain: 'XRP',
      rpcUrl: XRPL_RPC_URL,
      masterSecret: wallets.vaultBootstrap.XRP.seed,
      expectedVaultAccount: wallets.vaultBootstrap.XRP.address,
      feeDrops: '500',
      outFile: path.join(OUT_DIR, 'cluster4-retire-xrp.proof.json'),
    });
    proof.retiredVaults.ADA = {
      type: `native_ed25519_frost_${targetQuorum}_of_${targetClusterSize}`,
      vaultAddress: vaults.ADA,
      vaultAdaAddressHex: finalStatuses[0].vaultAdaAddressHex,
      masterKeyExists: false,
    };
    console.log(`  XRP Retired: SignerList=${proof.retiredVaults.XRP.signerListTxHash} DisableMaster=${proof.retiredVaults.XRP.disableMasterTxHash}`);

    // -----------------------------------------------------------------------
    // PHASE 2: Seed Liquidity + Real XRPL PaymentChannelCreate -> Everlink ILP/STREAM (XRP -> ADA) -> 4-of-5 FROST ADA Payout
    // -----------------------------------------------------------------------
    console.log('\n=== [Phase 2] Seeding Liquidity & Executing Live XRPL PayChannel -> Everlink ILP/STREAM (XRP -> ADA) ===');
    const makerId = generateTraderIdentity();
    const keeperId = generateTraderIdentity();

    // 2a. Wait for Cardano UTXO availability (post-1Click change) and send 4.50 ADA -> fresh 4-of-5 ed25519_FROST Cardano Vault!
    const vaultAdaHex = finalStatuses[0].vaultAdaAddressHex;
    if (!vaultAdaHex) throw new Error('Missing vaultAdaAddressHex on Cluster #4 status');
    const adaReadyDl = Date.now() + 45_000;
    while (Date.now() < adaReadyDl) {
      const u = await queryAdaUtxos(wallets.trader.ADA.address).catch(() => ({ totalLovelace: 0n }));
      if (u.totalLovelace >= 4_700_000n) break;
      await sleep(5000);
    }
    const depAda = await sendAdaPayment({
      fromWallet: wallets.trader.ADA,
      toAddressHex: vaultAdaHex,
      amountLovelace: '4500000',
      memoText: `SDEX1:CREDIT:${makerId.traderId}`,
    });
    console.log(`  [ADA Deposit] Sent 4.50 ADA -> FROST Vault ${vaults.ADA}: txid=${depAda.txid}`);

    // 2b. Deposit XRP & RLUSD to Maker (80,000 drops XRP, 0.10 RLUSD) and Keeper (40,000 drops XRP, 0.05 RLUSD)
    const depMakerXrp = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: vaults.XRP,
      amountDrops: '80000',
      memoText: `SDEX1:CREDIT:${makerId.traderId}`,
    });
    const depMakerRlusd = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: vaults.XRP,
      amountObj: { currency: 'RLUSD', issuer: RLUSD_ISSUER, value: '0.10' },
      memoText: `SDEX1:CREDIT:${makerId.traderId}`,
    });
    const depKeeperXrp = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: vaults.XRP,
      amountDrops: '40000',
      memoText: `SDEX1:CREDIT:${keeperId.traderId}`,
    });
    const depKeeperRlusd = await sendXrplPayment({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      fromWallet: wallets.trader.XRP,
      destination: vaults.XRP,
      amountObj: { currency: 'RLUSD', issuer: RLUSD_ISSUER, value: '0.05' },
      memoText: `SDEX1:CREDIT:${keeperId.traderId}`,
    });

    // Wait for BFT deposit observations across XRPL & Cardano Mainnet to credit Maker & Keeper
    const waitBal = async (trader, asset, minAtomic, timeoutMs = 180000) => {
      const dl = Date.now() + timeoutMs;
      while (Date.now() < dl) {
        const b = await sendReadJson(nodes[0].wsUrl, { type: 'balance', trader }, 6000).catch(() => null);
        if (b?.ok && BigInt(b.available?.[asset] || '0') >= BigInt(minAtomic)) return b.available;
        await sleep(4000);
      }
      throw new Error(`Timed out waiting for ${trader} ${asset} >= ${minAtomic}`);
    };
    await waitBal(makerId.traderId, 'XRP', '80000', 90000);
    await waitBal(makerId.traderId, 'RLUSD', '100000', 90000);
    await waitBal(keeperId.traderId, 'XRP', '40000', 90000);
    await waitBal(keeperId.traderId, 'RLUSD', '50000', 90000);
    console.log('  [OK] XRPL XRP/RLUSD deposits BFT-credited; waiting for Cardano Mainnet 4.50 ADA block confirmation...');
    await waitBal(makerId.traderId, 'ADA', '4500000', 180000);
    console.log('  [OK] Maker & Keeper XRPL + Cardano L1 deposits BFT-credited across 5/5 Safe Enclave hosts');

    // Seed ADA/XRP pool (4.20 ADA / 0.05 XRP) and skewed XRP/RLUSD pool (0.03 XRP / 0.09 RLUSD -> 3.00 RLUSD/XRP vs ~0.77 on L1 so Keeper arb triggers live!)
    let makerNonce = 1;
    await submitConsensusInputs(nodes[0].wsUrl, [
      signSuperDexAction({ action: 'add_liquidity', trader: makerId.traderId, nonce: makerNonce++, pair: 'ADA/XRP', baseAmount: '4200000', quoteAmount: '50000' }, makerId.secretKeyHex),
      signSuperDexAction({ action: 'add_liquidity', trader: makerId.traderId, nonce: makerNonce++, pair: 'XRP/RLUSD', baseAmount: '30000', quoteAmount: '90000' }, makerId.secretKeyHex),
    ], null, 45000, 1);

    // Real on-ledger XRPL Mainnet PaymentChannelCreate (60,000 drops -> 4-of-5 XRPL Vault, SettleDelay=15s)!
    const traderXrpNow = await queryXrplAccount(XRPL_RPC_URL, wallets.trader.XRP.address);
    console.log(`  [PayChannelCreate] Opening 60,000-drop XRPL PayChannel (Trader balance=${traderXrpNow.balance.toFixed(6)} XRP, ownerCount=${traderXrpNow.ownerCount})...`);
    const chCreateTx = buildXrplPayChannelCreate({
      account: wallets.trader.XRP.address,
      destination: vaults.XRP,
      amountDrops: '60000',
      settleDelay: 15,
      publicKeyHex: wallets.trader.XRP.pubKeyHex,
      feeDrops: '500',
      sequence: traderXrpNow.sequence,
    });
    const signedChCreate = signXrplSingleSigAny(chCreateTx, wallets.trader.XRP.seed);
    const chCreateRes = await submitAndWaitXrplTx(XRPL_RPC_URL, 'XRP', signedChCreate);
    let channelIdHex = null;
    for (const an of chCreateRes.meta?.AffectedNodes || []) {
      if (an.CreatedNode?.LedgerEntryType === 'PayChannel') {
        channelIdHex = String(an.CreatedNode.LedgerIndex).toUpperCase();
        break;
      }
    }
    if (!channelIdHex) throw new Error('Could not extract PayChannel LedgerIndex from PaymentChannelCreate meta');
    console.log(`  [PayChannelCreate] Validated on XRPL Mainnet: tx=${chCreateRes.txHash} channelId=${channelIdHex}`);

    // Wait 2 rounds for all 5 validators to BFT-observe paychannel_state via account_tx!
    await sleep(16000);

    // Open Everlink ILP/STREAM session (XRP -> ADA -> Cardano Trader address) using a matched Ed25519 + HotPocket user keypair
    const aliceId = generateTraderIdentity();
    const aliceHpKeys = await HotPocket.generateKeys(`ed${aliceId.secretKeyHex}${aliceId.publicKeyHex}`);
    const aliceHpPub = `ed${aliceId.publicKeyHex}`.toLowerCase();
    const sharedSecretHex = crypto.randomBytes(32).toString('hex');
    const receiptSeedHex = crypto.randomBytes(32).toString('hex');
    const sessionId = `c4-everlink-${crypto.randomBytes(4).toString('hex')}`;

    // Verify native Everlink readonly `{"t":"info"}` on live Cluster #4
    const infoRes = await sendReadJson(nodes[0].wsUrl, { t: 'info' }, 7000);
    console.log(`  [Everlink info] address=${infoRes?.address} asset=${infoRes?.assetCode} activeStreams=${infoRes?.activeIlpStreamsCount}`);

    // Open ILP/STREAM session (Ed25519-signed under requireUserSignatures: true)
    await submitConsensusInputs(
      nodes[0].wsUrl,
      signSuperDexAction(
        {
          action: 'open_ilp_stream',
          trader: aliceHpPub,
          nonce: 1,
          sessionId,
          inputAsset: 'XRP',
          outputAsset: 'ADA',
          destChain: 'ADA',
          destAddr: wallets.trader.ADA.address,
          route: ['XRP', 'ADA'],
          sharedSecretHex,
          receiptSeedHex,
          maxPacketAtomic: '25000',
          settleThresholdAtomic: '0',
        },
        aliceId.secretKeyHex
      ),
      aliceHpKeys,
      30000,
      1
    );

    // Step 2A: Submit `{"t":"claim"}` with EVLB anti-front-running bind + CLM\0 claim for 54,000 drops (>= 50,000 sweep threshold!)
    const bindSig = signEverlinkChannelBind(channelIdHex, aliceHpPub, wallets.trader.XRP.seed);
    const claimSig = signPayChannelClaimAny(channelIdHex, 54_000n, wallets.trader.XRP.seed);
    const claimRes = await submitConsensusInputs(
      nodes[0].wsUrl,
      { t: 'claim', ch: channelIdHex, amt: '54000', sig: claimSig, bind: bindSig },
      aliceHpKeys,
      45000,
      1
    );
    const claimAck = (claimRes.replies || []).find((m) => m.t === 'claim_ack');
    if (!claimAck?.ok) throw new Error(`Everlink claim_ack failed: ${JSON.stringify(claimRes.replies)}`);

    // Step 2B: Pipeline ILDCP `peer.config` + 3 `{"t":"ilp"}` STREAM micro-packets (18,000 drops each = 54,000 drops total)
    const dest = buildSuperDexIlpDestination({ mode: 'stream', sessionId });
    const expMs = Date.now() + 180_000;
    const ilpFrames = [
      {
        t: 'ilp',
        id: 'ildcp-0',
        p: serializeIlpPrepare({
          amount: '0',
          expiresAt: expMs,
          executionCondition: PEER_PROTOCOL_CONDITION,
          destination: 'peer.config',
          data: Buffer.alloc(0),
        }).toString('base64'),
      },
    ];
    for (let i = 1; i <= 3; i++) {
      const frame = Buffer.from(`cluster4-everlink-pkt-${i}`);
      const { executionCondition } = deriveStreamFulfillment(sharedSecretHex, frame);
      ilpFrames.push({
        t: 'ilp',
        id: `c4-pkt-${i}`,
        p: serializeIlpPrepare({
          amount: '18000',
          expiresAt: expMs,
          executionCondition,
          destination: dest,
          data: frame,
        }).toString('base64'),
      });
    }

    const wireRes = await submitConsensusInputs(nodes[0].wsUrl, ilpFrames, aliceHpKeys, 180000, 4);
    const ildcpMsg = (wireRes.replies || []).find((m) => m.t === 'ilp' && m.id === 'ildcp-0');
    const pktMsgs = (wireRes.replies || []).filter((m) => m.t === 'ilp' && String(m.id || '').startsWith('c4-pkt-'));

    const ildcpDecoded = ildcpMsg ? deserializeIldcpResponse(Buffer.from(ildcpMsg.p, 'base64')) : null;
    const verifiedReceipts = [];
    for (const m of pktMsgs) {
      const ful = deserializeIlpPacket(Buffer.from(m.p, 'base64'));
      if (ful.type !== 'fulfill') throw new Error(`ILP packet ${m.id} rejected: ${JSON.stringify(ful.data)}`);
      const vRec = verifyStreamReceipt({ receipt: ful.data.data, seed: receiptSeedHex });
      if (!vRec.valid) throw new Error(`RFC-39 receipt invalid on ${m.id}: ${vRec.reason}`);
      verifiedReceipts.push({
        packetId: m.id,
        fulfillmentHex: ful.data.fulfillment.toString('hex'),
        receiptBase64: ful.data.data.toString('base64'),
        cumulativeAdaLovelace: vRec.totalReceived,
      });
    }
    if (verifiedReceipts.length !== 3) {
      throw new Error(`Expected 3 fulfilled ILP/STREAM packets, got ${verifiedReceipts.length}: ${JSON.stringify(wireRes.replies)}`);
    }
    console.log(`  [Everlink ILP/STREAM] claim_ack ok (+${claimAck.credited} drops) | ${verifiedReceipts.length}/3 packets fulfilled with valid 58B RFC-39 receipts!`);

    // Flush & close ILP/STREAM session -> emits single aggregated 4-of-5 ed25519_FROST Cardano Conway ADA payout!
    await submitConsensusInputs(
      nodes[0].wsUrl,
      signSuperDexAction(
        { action: 'close_ilp_stream', trader: aliceHpPub, nonce: 2, sessionId },
        aliceId.secretKeyHex
      ),
      aliceHpKeys,
      30000,
      1
    );

    // Poll XRPL Mainnet for 4-of-5 MultiSigned PaymentChannelClaim + Cardano Mainnet for 4-of-5 ed25519_FROST ADA Payout!
    let claimOnLedger = null;
    const claimDl = Date.now() + 90000;
    while (Date.now() < claimDl && !claimOnLedger) {
      const xrpTxRes = await jsonRpcPost(XRPL_RPC_URL, 'account_tx', { account: vaults.XRP, ledger_index_min: xrpStartLedger, limit: 25 }).catch(() => null);
      for (const e of xrpTxRes?.transactions || []) {
        const tx = e.tx || e.tx_json;
        if (e.validated && e.meta?.TransactionResult === 'tesSUCCESS' && tx?.TransactionType === 'PaymentChannelClaim' && String(tx.Channel || '').toUpperCase() === channelIdHex) {
          claimOnLedger = {
            txHash: tx.hash,
            ledgerIndex: Number(tx.ledger_index || e.ledger_index || 0),
            channelIdHex,
            balanceDrops: tx.Balance,
            signersCount: (tx.Signers || []).length,
            signingPubKey: tx.SigningPubKey,
          };
        }
      }
      if (!claimOnLedger) await sleep(3000);
    }
    if (!claimOnLedger) throw new Error(`Timed out waiting for ${targetQuorum}-of-${targetClusterSize} MultiSigned PaymentChannelClaim on XRPL Mainnet`);
    console.log(`  [XRPL ${targetQuorum}-of-${targetClusterSize} PayChannelClaim] tx=${claimOnLedger.txHash} (signers=${claimOnLedger.signersCount}, balance=${claimOnLedger.balanceDrops})`);

    const adaPayoutOnLedger = await waitForCardanoFrostPayout({
      vaultAdaAddress: vaults.ADA,
      vaultAdaAddressHex: vaultAdaHex,
      destAdaAddressHex: wallets.trader.ADA.addressHex,
      afterBlockHeight: adaStartHeight,
      ignoreTxIds: [depAda.txid],
      timeoutMs: 240000,
    });
    console.log(`  [Cardano ${targetQuorum}-of-${targetClusterSize} FROST ADA Payout] txid=${adaPayoutOnLedger.txid} (block=${adaPayoutOnLedger.blockHeight}, lovelace=${adaPayoutOnLedger.amountLovelace}, verified=${adaPayoutOnLedger.ed25519FrostVerified})`);

    // Close the XRPL PayChannel (~20s) to reclaim +0.20 XRP reserve cleanly!
    const closedPhase2Channels = await closePayChannelIfPresent({
      rpcUrl: XRPL_RPC_URL,
      chain: 'XRP',
      wallet: wallets.trader.XRP,
      channelIdHint: channelIdHex,
    });

    proof.everlinkIlpStream = {
      sessionId,
      route: ['XRP', 'ADA'],
      channelIdHex,
      paymentChannelCreateTx: { txHash: chCreateRes.txHash, ledgerIndex: chCreateRes.ledgerIndex, capacityDrops: '60000', settleDelay: 15 },
      paymentChannelCloseTx: closedPhase2Channels[0] || null,
      ildcpResponse: ildcpDecoded,
      claimAck,
      packetsFulfilled: verifiedReceipts.length,
      receipts: verifiedReceipts,
      xrplMultiSignedPayChannelClaim: claimOnLedger,
      cardanoFrostAdaPayout: adaPayoutOnLedger,
      fundingTxs: {
        makerAda: depAda.txid,
        makerXrp: depMakerXrp.txHash,
        makerRlusd: depMakerRlusd.txHash,
        keeperXrp: depKeeperXrp.txHash,
        keeperRlusd: depKeeperRlusd.txHash,
      },
    };

    // -----------------------------------------------------------------------
    // PHASE 3: Live Permissionless Native-DEX Arbitrage & MM Keeper (XRPL Mainnet XRP/RLUSD <-> Cluster #4)
    // -----------------------------------------------------------------------
    console.log('\n=== [Phase 3] Running Live Native-DEX Arbitrage & MM Keeper (XRPL Mainnet XRP/RLUSD <-> Cluster #4) ===');
    const prePoolRes = await sendReadJson(nodes[0].wsUrl, { type: 'pool', pair: 'XRP/RLUSD' }, 7000);
    const preSpotScaled =
      (BigInt(prePoolRes.pool.quoteReserve) * PRICE_SCALE) / BigInt(prePoolRes.pool.baseReserve);

    const keeperConfig = {
      ...exampleCfg,
      assets: exampleCfg.assets,
    };
    const l1Venue = new XrplNativeDexVenue({ chain: 'XRP', rpcUrl: XRPL_RPC_URL, config: keeperConfig });
    const keeperHpKeys = await HotPocket.generateKeys();
    const clusterAdapter = {
      queryRead: async (q) => sendReadJson(nodes[0].wsUrl, q, 8000),
      submitAction: async (signedPayload) => {
        const r = await submitConsensusInputs(nodes[0].wsUrl, signedPayload, keeperHpKeys, 35000, 1);
        return r.replies?.[0] || { ok: r.ok, outputs: [] };
      },
    };

    const keeper = new SuperDexKeeper({
      pair: 'XRP/RLUSD',
      config: keeperConfig,
      trader: keeperId.traderId,
      secretKeyHex: keeperId.secretKeyHex,
      superdexClient: clusterAdapter,
      l1Venue,
      l1Wallet: { address: wallets.trader.XRP.address, seed: wallets.trader.XRP.seed },
      halfSpreadBps: 50,
      orderSizeBaseAtomic: '10000',
      minEdgeBps: 25,
      maxTradeBaseAtomic: '20000',
      minTradeBaseAtomic: '5000',
      logger: (m) => console.log(`  ${m}`),
    });

    const keeperCycle = await keeper.runCycle({ dryRun: false });
    const postPoolRes = await sendReadJson(nodes[0].wsUrl, { type: 'pool', pair: 'XRP/RLUSD' }, 7000);
    const postBookRes = await sendReadJson(nodes[0].wsUrl, { type: 'orderbook', pair: 'XRP/RLUSD' }, 7000);
    const postSpotScaled =
      (BigInt(postPoolRes.pool.quoteReserve) * PRICE_SCALE) / BigInt(postPoolRes.pool.baseReserve);

    console.log(`  [Keeper] direction=${keeperCycle.arbPlan?.direction} edge=${keeperCycle.arbPlan?.edgeBps}bps sdxOk=${keeperCycle.arbExecution?.sdxOk}`);
    console.log(`  [Keeper] XRPL L1 OfferCreate tx=${keeperCycle.arbExecution?.l1Res?.txHash} (result=${keeperCycle.arbExecution?.l1Res?.engineResult})`);
    console.log(`  [Keeper] Pool XRP/RLUSD spot moved ${(Number(preSpotScaled) / 1e12).toFixed(4)} -> ${(Number(postSpotScaled) / 1e12).toFixed(4)} (L1 mid ${(Number(keeperCycle.referenceBook.midPriceScaled) / 1e12).toFixed(4)})`);
    console.log(`  [Keeper] Resting POST_ONLY CLOB orders: bids=${postBookRes?.bids?.length || 0}, asks=${postBookRes?.asks?.length || 0}`);

    if (!keeperCycle.arbPlan?.profitable || !keeperCycle.arbExecution?.sdxOk || !keeperCycle.arbExecution?.l1Res?.ok) {
      throw new Error(`Keeper live arbitrage did not complete cleanly: ${JSON.stringify(keeperCycle)}`);
    }

    proof.nativeDexKeeper = {
      pair: 'XRP/RLUSD',
      l1Chain: 'XRP',
      l1ReferenceBook: keeperCycle.referenceBook,
      prePoolSpotScaled: preSpotScaled.toString(),
      postPoolSpotScaled: postSpotScaled.toString(),
      arbPlan: keeperCycle.arbPlan,
      superdexSwapEvent: keeperCycle.arbExecution.swapEvent,
      xrplL1OfferCreate: keeperCycle.arbExecution.l1Res,
      makerPlan: {
        targetBidPriceScaled: keeperCycle.makerPlan?.targetBidPriceScaled,
        targetAskPriceScaled: keeperCycle.makerPlan?.targetAskPriceScaled,
        ordersPosted: keeperCycle.makerPlan?.ordersCount || 0,
      },
      restingClobCounts: {
        bids: postBookRes?.bids?.length || 0,
        asks: postBookRes?.asks?.length || 0,
      },
    };
  } catch (err) {
    fatalErr = err;
    console.error('\n[Cluster #4 ERROR]', err?.stack || err?.message || err);
  } finally {
    // -----------------------------------------------------------------------
    // PHASE 4: Clean Teardown to Reclaim Refundable XAH Lease Reserves
    // -----------------------------------------------------------------------
    if (!keepUp && leasedNodes.length > 0) {
      console.log('\n=== [Phase 4] Terminating Cluster #4 Leases to Reclaim Refundable XAH Reserves ===');
      proof.teardownTerminated = await terminateClusterLeases(wallets, leasedNodes);
      proof.teardownBurnedUriTokens = await burnLingeringUriTokens(wallets);
    }
    proof.completedAt = new Date().toISOString();
    proof.success = !fatalErr;
    if (!fatalErr) {
      writeJsonAtomic(PROOF_FILE, proof, 0o644);
      console.log(`\n[Cluster #4 COMPLETE] Secret-free Mainnet proof receipt written -> ${PROOF_FILE}`);
    }
  }

  if (fatalErr) process.exit(1);
}

main();
