'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const path = require('path');

const { canonicalStringify } = require('../core/superdex');
const { parseDecimalToAtomic, formatAtomicToDecimal } = require('../core/amounts');
const {
  resolveConfiguredAsset,
  buildRfqFillMemo,
  getRequiredConfirmations,
  normalizeChainTxid,
} = require('../core/vaults');
const {
  parseRawBitcoinTx,
  parseRawBitcoinBlock,
  computeTapSighash,
  serializeSegWitTx,
  scriptPubKeyFromAddress,
} = require('../chains/bitcoin-taproot');
const {
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
  parseRawCardanoTx,
  rawAddressBytesFromCardanoBech32,
} = require('../chains/cardano');
const {
  SPL_TOKEN_PROGRAM_ID,
  encodeSolanaBase58,
  findAssociatedTokenAddress,
  buildSolanaSolTransferMessage,
  buildSolanaSplTransferMessage,
  assembleSignedSolanaTx,
} = require('../chains/solana');
const {
  buildAlgorandPayTx,
  buildAlgorandAssetTransferTx,
  assembleSignedAlgorandFrostTx,
} = require('../chains/algorand');
const {
  buildNearTransferTx,
  buildNearFtTransferTx,
  assembleSignedNearTx,
} = require('../chains/near');
const {
  XMR_DEFAULT_RING_SIZE,
  parseRawMoneroTx,
  buildSubaddressLookup,
  scanMoneroTransactionOutputs,
  verifyMoneroDirectDelivery,
  hashToEc,
  pointToBytes,
} = require('../chains/monero');
const {
  zcashScriptPubKeyFromAddress,
  dashScriptPubKeyFromAddress,
  dogecoinScriptPubKeyFromAddress,
  parseRawZcashTransparentTx,
} = require('../chains/zcash-dash');
const { normalizeEvmAddressHex } = require('../chains/evm');
const {
  normalizeMoveAddress,
  buildMoveNativeTransferTxBytes,
  assembleSignedMoveFrostTx,
  extractMemoFromMoveTxJson,
} = require('../chains/sui-iota');
const {
  kaspaScriptPubKeyFromAddress,
  buildUnsignedKaspaTransfer,
  assembleSignedKaspaFrostTx,
} = require('../chains/kaspa');
const {
  decodePolkadotSs58,
  resolvePolkadotMetadataV14,
  buildPolkadotTransferExtrinsic,
  assembleSignedPolkadotExtrinsic,
  decodePolkadotTransferExtrinsic,
  verifyPolkadotExtrinsicSuccessInEvents,
} = require('../chains/polkadot');
const { parseProtonQuantityAtomic } = require('../chains/proton');
const { verifyCantonTransactionTree } = require('../chains/canton');
const {
  deriveClassicAddressFromEd25519Pub,
  encodeStellarPublicKey,
  buildXrplPayment,
  buildXahauRemit,
  buildXrplPayChannelClaim,
  buildStellarPaymentTx,
  prepareXrplEd25519SingleSign,
  assembleXrplEd25519SingleSignedTx,
  computeStellarTxHash,
  attachStellarSignatures,
  extractDeliveredAmount,
} = require('../chains/tx-codecs');
const {
  BitcoinVaultIndexer,
  parseXrplDepositObservation,
  parseXrplPayChannelObservation,
  parseStellarDepositObservation,
} = require('./mesh-bridge');
const {
  bftAgree,
  ensureClusterFrostKeys,
  signFrostOverNpl,
  signMoneroFrostClsagOverNpl,
  collectMultiSignOverNpl,
} = require('./npl-bus');
const { loadEnclaveKek } = require('../crypto/enclave');

// ---------------------------------------------------------------------------
// Minimal Outbound HTTP/HTTPS Client Helper (Zero Servers, Zero Dependencies)
// ---------------------------------------------------------------------------
function httpRequest(urlStr, { method = 'GET', headers = {}, body = null, timeoutMs = 5000, family = undefined } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const transport = u.protocol === 'https:' ? https : http;
    const reqHeaders = { ...headers };
    if (!reqHeaders['User-Agent'] && !reqHeaders['user-agent']) {
      reqHeaders['User-Agent'] = 'SuperDex-Validator/1.0';
    }
    const payload = body !== null && body !== undefined
      ? (Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'))
      : null;
    if (payload) reqHeaders['Content-Length'] = payload.length;

    const cleanHost = String(u.hostname || '').replace(/^\[|\]$/g, '');
    const resolvedFamily = family !== undefined ? family : (net.isIP(cleanHost) ? undefined : 4);

    const req = transport.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: `${u.pathname}${u.search}`,
        method,
        headers: reqHeaders,
        timeout: timeoutMs,
        ...(resolvedFamily ? { family: resolvedFamily } : {}),
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({ statusCode: res.statusCode, text });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`HTTP timeout after ${timeoutMs}ms: ${urlStr}`));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function jsonRpcCall(urlStr, method, params, { authHeader = null, timeoutMs = 5000 } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (authHeader) headers.Authorization = authHeader;
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  const res = await httpRequest(urlStr, { method: 'POST', headers, body, timeoutMs });
  let parsed;
  try {
    parsed = JSON.parse(res.text);
  } catch {
    throw new Error(`Invalid JSON-RPC response (${res.statusCode}) from ${urlStr}: ${res.text.slice(0, 120)}`);
  }
  if (parsed.error) {
    const errMsg = typeof parsed.error === 'string' ? parsed.error : (parsed.error.message || JSON.stringify(parsed.error));
    const err = new Error(`JSON-RPC ${method} error: ${errMsg}`);
    err.rpcError = parsed.error;
    throw err;
  }
  return parsed.result;
}

function isLocalDaemonUrl(urlStr) {
  try {
    const host = new URL(urlStr).hostname.toLowerCase();
    return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]' || host.endsWith('.local');
  } catch {
    return false;
  }
}

/**
 * Deep-merges node-local `/run/secrets/superdex_rpc` overrides into `baseRpc` in RAM
 * without ever mutating `config` inside HotPocket's replicated `contract_fs`.
 */
function mergeRpcConfigSecrets(baseRpc = {}, secretRpc = {}, env = process.env) {
  const out = JSON.parse(JSON.stringify(baseRpc || {}));
  if (secretRpc && typeof secretRpc === 'object' && !Array.isArray(secretRpc)) {
    for (const [k, v] of Object.entries(secretRpc)) {
      if (k === 'useHostXahauLocal') continue;
      if (v && typeof v === 'object' && !Array.isArray(v) && out[k] && typeof out[k] === 'object' && !Array.isArray(out[k])) {
        out[k] = { ...out[k], ...v };
      } else {
        out[k] = v;
      }
    }
  }
  if (secretRpc?.useHostXahauLocal === true && env?.XAHAU_NODE && isLocalDaemonUrl(env.XAHAU_NODE)) {
    out.xah = out.xah || {};
    const existing = normalizeEndpointList(out.xah.rpcUrls, out.xah.rpcUrl);
    out.xah.rpcUrls = normalizeEndpointList([env.XAHAU_NODE, ...existing], null);
  }
  return out;
}

/**
 * Normalizes a list of L1 endpoints so local co-located Sovereign Mesh daemons
 * (`127.0.0.1` / `localhost`) ALWAYS take priority over public HTTPS fallbacks.
 */
function normalizeEndpointList(urls, singleUrl = null) {
  const combined = [];
  if (Array.isArray(urls)) combined.push(...urls);
  if (singleUrl) combined.push(singleUrl);
  const deduped = Array.from(
    new Set(combined.map((u) => String(u || '').trim().replace(/\/+$/, '')).filter(Boolean))
  );
  return deduped.sort((a, b) => Number(isLocalDaemonUrl(b)) - Number(isLocalDaemonUrl(a)));
}

/**
 * Cross-verifies a read-only L1 query across independent endpoints when `minAgree >= 2`,
 * defeating single-provider public API spoofing / DNS hijack attacks.
 */
async function crossVerifyEndpoints(urls, fetchFn, minAgree = 1) {
  const list = normalizeEndpointList(urls);
  if (list.length === 0) throw new Error('No L1 endpoints configured');
  const required = Math.min(list.length, Math.max(1, Number(minAgree || 1)));
  if (required <= 1 || isLocalDaemonUrl(list[0])) {
    let lastErr = null;
    for (const u of list) {
      try {
        return await fetchFn(u);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error('All L1 endpoints failed');
  }

  const settled = await Promise.allSettled(list.map((u) => fetchFn(u)));
  const tally = new Map();
  let lastErr = null;
  for (const s of settled) {
    if (s.status !== 'fulfilled') {
      lastErr = s.reason;
      continue;
    }
    const key = canonicalStringify(s.value);
    const rec = tally.get(key) || { count: 0, value: s.value };
    rec.count += 1;
    tally.set(key, rec);
    if (rec.count >= required) return rec.value;
  }
  throw lastErr || new Error(`Multi-endpoint verification failed quorum (${required}/${list.length})`);
}

// ---------------------------------------------------------------------------
// 1. Local bitcoind / litecoind JSON-RPC Adapter (Raw Binary Block Scanning + -prune=550 Safe)
// ---------------------------------------------------------------------------
function hasExactSuperDexMemo(text, expectedMemo) {
  if (!expectedMemo) return true;
  const hay = String(text || '');
  const needle = String(expectedMemo).trim();
  if (!needle) return false;
  if (hay.trim() === needle) return true;
  const idx = hay.indexOf(needle);
  if (idx < 0) return false;
  const before = idx > 0 ? hay[idx - 1] : '';
  const after = idx + needle.length < hay.length ? hay[idx + needle.length] : '';
  const validBoundary = (ch) => !ch || !/[A-Za-z0-9:_-]/.test(ch);
  return validBoundary(before) && validBoundary(after);
}

class BitcoindRpcAdapter {
  constructor({
    rpcUrl,
    rpcUser = null,
    rpcPassword = null,
    vaultScriptPubKeyHex,
    chain = 'BTC',
    asset = null,
    indexFilePath = null,
    startHeight = null,
    maxBlocksPerRound = 25,
    timeoutMs = 5000,
  }) {
    this.chain = chain;
    this.asset = asset || chain;
    this.rpcUrl = rpcUrl;
    this.authHeader = rpcUser !== null && rpcPassword !== null
      ? `Basic ${Buffer.from(`${rpcUser}:${rpcPassword}`).toString('base64')}`
      : null;
    this.startHeight = startHeight;
    this.maxBlocksPerRound = maxBlocksPerRound;
    this.timeoutMs = timeoutMs;
    this.indexer = new BitcoinVaultIndexer({
      vaultScriptPubKeyHex,
      indexFilePath,
      chain: this.chain,
      asset: this.asset,
    });
  }

  rpc(method, params = []) {
    return jsonRpcCall(this.rpcUrl, method, params, {
      authHeader: this.authHeader,
      timeoutMs: this.timeoutMs,
    });
  }

  async syncAndObserve() {
    const tipHeight = Number(await this.rpc('getblockcount', []));
    let nextHeight;
    if (this.indexer.state.lastHeight >= 0) {
      nextHeight = this.indexer.state.lastHeight + 1;
    } else if (this.startHeight !== null && this.startHeight !== undefined) {
      nextHeight = Number(this.startHeight);
    } else {
      nextHeight = Math.max(0, tipHeight);
    }

    const endHeight = Math.min(tipHeight, nextHeight + this.maxBlocksPerRound - 1);
    for (let h = nextHeight; h <= endHeight; h++) {
      const blockHash = await this.rpc('getblockhash', [h]);
      const rawBlockHex = await this.rpc('getblock', [blockHash, 0]);
      const parsedBlock = parseRawBitcoinBlock(rawBlockHex);
      const idxRes = this.indexer.indexBlock({
        height: h,
        hash: parsedBlock.hash,
        prevHash: parsedBlock.prevHash,
        rawTxs: parsedBlock.rawTxs,
      });
      if (idxRes.reorgRolledBack) {
        h = Math.max(0, h - 2);
      }
    }

    return this.indexer.getDepositObservations(tipHeight, {
      processedSet: this._processedSet || null,
      pruneFinalized: true,
      maxBatch: 80,
    });
  }

  async broadcastTx(rawHex) {
    try {
      const txid = await this.rpc('sendrawtransaction', [rawHex]);
      return { ok: true, txid };
    } catch (err) {
      const msg = String(err.message || '').toLowerCase();
      if (msg.includes('already in block chain') || msg.includes('txn-already-known') || msg.includes('already in mempool')) {
        return { ok: true, txid: null, duplicate: true };
      }
      return { ok: false, error: err.message };
    }
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== this.chain) return null;
    const txid = normalizeChainTxid(this.chain, claim.txid);
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const requiredConfs = getRequiredConfirmations(config, this.chain, requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);
    const recipSpkHex = scriptPubKeyFromAddress(intent.destAddr).toString('hex').toLowerCase();

    const rawRes = await this.rpc('getrawtransaction', [txid, true]);
    const confs = Number(rawRes?.confirmations ?? 0);
    if (!rawRes?.hex || confs < requiredConfs) return null;

    const parsed = parseRawBitcoinTx(rawRes.hex);
    if (parsed.txid !== txid) return null;
    const hasMemo = (parsed.opReturns || []).some((buf) => buf.toString('utf8').trim() === expectedMemo);
    if (!hasMemo) return null;

    const candidates = claim.vout !== null && claim.vout !== undefined
      ? parsed.outputs.filter((o) => Number(o.vout) === Number(claim.vout))
      : parsed.outputs;
    for (const out of candidates) {
      if (out.scriptPubKeyHex.toLowerCase() === recipSpkHex && out.valueSats >= requiredAmt) {
        return {
          verified: true,
          txid: parsed.txid,
          vout: Number(out.vout),
          amountAtomic: out.valueSats.toString(),
        };
      }
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// 1b. Zero-Dependency Esplora Raw-Binary Bitcoin Adapter (Public WAN Host Fallback)
// ---------------------------------------------------------------------------
class BitcoinEsploraBinaryAdapter {
  constructor({
    esploraUrls = null,
    esploraUrl = null,
    vaultAddress,
    vaultScriptPubKeyHex,
    chain = 'BTC',
    asset = null,
    indexFilePath = null,
    startHeight = null,
    verifyQuorumSources = false,
    timeoutMs = 6000,
  }) {
    this.chain = chain;
    this.asset = asset || chain;
    this.urls = normalizeEndpointList(esploraUrls, esploraUrl);
    if (this.urls.length === 0) {
      throw new Error('BitcoinEsploraBinaryAdapter requires esploraUrls or esploraUrl');
    }
    this.verifyQuorumSources = Boolean(verifyQuorumSources);
    this.vaultAddress = vaultAddress;
    this.vaultScriptPubKeyHex = String(vaultScriptPubKeyHex).toLowerCase();
    this.cacheFile = indexFilePath;
    this.startHeight = startHeight;
    this.timeoutMs = timeoutMs;
    this.state = {
      minHeight: startHeight !== null && startHeight !== undefined ? Number(startHeight) : null,
      seenTxs: {}, // txid -> { height, blockHash, rawHex }
    };
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try {
        const saved = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8'));
        if (saved && typeof saved === 'object') {
          this.state = {
            minHeight: saved.minHeight ?? this.state.minHeight,
            seenTxs: saved.seenTxs && typeof saved.seenTxs === 'object' ? saved.seenTxs : {},
          };
        }
      } catch {
        // start fresh cache if corrupted
      }
    }
  }

  _saveCache() {
    if (!this.cacheFile) return;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.cacheFile);
  }

  async _getText(subpath) {
    let lastErr = null;
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs: this.timeoutMs });
        if (res.statusCode === 200) return res.text;
        lastErr = new Error(`Esplora GET ${subpath} HTTP ${res.statusCode}: ${res.text.slice(0, 120)}`);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Esplora GET ${subpath} failed`);
  }

  async _getJson(subpath) {
    const txt = await this._getText(subpath);
    return JSON.parse(txt);
  }

  async syncAndObserve() {
    const tipHeight = Number((await this._getText('/blocks/tip/height')).trim());
    if (!Number.isInteger(tipHeight) || tipHeight <= 0) {
      throw new Error(`Invalid Bitcoin tip height from Esplora: ${tipHeight}`);
    }
    let dirty = false;
    if (this.state.minHeight === null || this.state.minHeight === undefined) {
      this.state.minHeight = tipHeight;
      dirty = true;
    }

    const txList = await this._getJson(`/address/${this.vaultAddress}/txs`);
    const confirmed = (Array.isArray(txList) ? txList : [])
      .filter((tx) => tx?.status?.confirmed === true && Number(tx.status.block_height) >= this.state.minHeight)
      .sort((a, b) => Number(a.status.block_height) - Number(b.status.block_height));

    const canonicalHashes = new Map();
    const observations = [];

    for (const tx of confirmed) {
      const h = Number(tx.status.block_height);
      const claimedHash = String(tx.status.block_hash || '').toLowerCase();
      if (!canonicalHashes.has(h)) {
        const canon = (await this._getText(`/block-height/${h}`)).trim().toLowerCase();
        canonicalHashes.set(h, canon);
      }
      const canonicalHash = canonicalHashes.get(h);
      if (!canonicalHash || canonicalHash !== claimedHash) {
        if (this.state.seenTxs[tx.txid]) {
          delete this.state.seenTxs[tx.txid];
          dirty = true;
        }
        continue;
      }

      let rawHex = null;
      const cached = this.state.seenTxs[tx.txid];
      if (cached && cached.height === h && cached.blockHash === canonicalHash && typeof cached.rawHex === 'string') {
        rawHex = cached.rawHex;
      } else {
        rawHex = (await this._getText(`/tx/${tx.txid}/hex`)).trim().toLowerCase();
      }

      // Cryptographically parse raw SegWit bytes and verify double-SHA256 txid matches!
      let parsed;
      try {
        parsed = parseRawBitcoinTx(rawHex);
      } catch {
        continue;
      }
      if (parsed.txid !== String(tx.txid).toLowerCase()) {
        continue;
      }

      if (!cached || cached.blockHash !== canonicalHash || cached.height !== h) {
        this.state.seenTxs[parsed.txid] = { height: h, blockHash: canonicalHash, rawHex };
        dirty = true;
      }

      const memo = parsed.opReturns.length > 0 ? parsed.opReturns[0].toString('utf8') : null;
      const confirmations = Math.max(1, tipHeight - h + 1);
      for (const out of parsed.outputs) {
        if (out.scriptPubKeyHex.toLowerCase() !== this.vaultScriptPubKeyHex) continue;
        observations.push({
          type: 'l1_deposit',
          chain: this.chain,
          asset: this.asset,
          txid: parsed.txid,
          vout: out.vout,
          amountAtomic: out.valueSats.toString(),
          confirmations,
          blockHeight: h,
          memo,
          senderAddr: null,
          scriptPubKeyHex: this.vaultScriptPubKeyHex,
        });
      }
    }

    if (dirty) this._saveCache();
    return observations;
  }

  async broadcastTx(rawHex) {
    let lastErr = 'esplora_broadcast_failed';
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}/tx`, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain' },
          body: String(rawHex).trim(),
          timeoutMs: Math.max(this.timeoutMs, 10000),
        });
        if (res.statusCode >= 200 && res.statusCode < 300) {
          return { ok: true, txid: res.text.trim() };
        }
        const lower = String(res.text || '').toLowerCase();
        if (
          lower.includes('already in block chain') ||
          lower.includes('txn-already-known') ||
          lower.includes('already in mempool') ||
          lower.includes('transaction already in block chain')
        ) {
          return { ok: true, txid: null, duplicate: true };
        }
        lastErr = `HTTP ${res.statusCode}: ${res.text.slice(0, 180)}`;
      } catch (err) {
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== this.chain) return null;
    const txid = normalizeChainTxid(this.chain, claim.txid);
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const requiredConfs = getRequiredConfirmations(config, this.chain, requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);
    const recipSpkHex = scriptPubKeyFromAddress(intent.destAddr).toString('hex').toLowerCase();

    const tipHeight = Number((await this._getText('/blocks/tip/height')).trim());
    if (!Number.isInteger(tipHeight) || tipHeight <= 0) return null;
    const txInfo = await this._getJson(`/tx/${txid}`);
    if (txInfo?.status?.confirmed !== true) return null;
    const h = Number(txInfo.status.block_height);
    if (!Number.isInteger(h) || h < 0) return null;
    const confs = Math.max(1, tipHeight - h + 1);
    if (confs < requiredConfs) return null;

    const canonHash = (await this._getText(`/block-height/${h}`)).trim().toLowerCase();
    const claimedHash = String(txInfo.status.block_hash || '').toLowerCase();
    if (!canonHash || (claimedHash && canonHash !== claimedHash)) return null;

    const rawHex = (await this._getText(`/tx/${txid}/hex`)).trim().toLowerCase();
    const parsed = parseRawBitcoinTx(rawHex);
    if (parsed.txid !== txid) return null;
    const hasMemo = (parsed.opReturns || []).some((buf) => buf.toString('utf8').trim() === expectedMemo);
    if (!hasMemo) return null;

    const candidates = claim.vout !== null && claim.vout !== undefined
      ? parsed.outputs.filter((o) => Number(o.vout) === Number(claim.vout))
      : parsed.outputs;
    for (const out of candidates) {
      if (out.scriptPubKeyHex.toLowerCase() === recipSpkHex && out.valueSats >= requiredAmt) {
        return {
          verified: true,
          txid: parsed.txid,
          vout: Number(out.vout),
          amountAtomic: out.valueSats.toString(),
        };
      }
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// 2. Local xahaud / rippled JSON-RPC Adapter (Strict DeliveredAmount Guard)
// ---------------------------------------------------------------------------
class XrplRpcAdapter {
  constructor({
    chain = 'XAH',
    rpcUrl = null,
    rpcUrls = null,
    vaultAccount,
    config = null,
    cacheDir = null,
    startLedger = null,
    iouDecimals = 6,
    timeoutMs = 5000,
  }) {
    this.chain = chain;
    this.urls = normalizeEndpointList(rpcUrls, rpcUrl);
    this.rpcUrl = this.urls[0] || rpcUrl;
    this.vaultAccount = vaultAccount;
    this.config = config;
    this.iouDecimals = iouDecimals;
    this.timeoutMs = timeoutMs;
    this.cursorFile = cacheDir ? path.join(cacheDir, `${chain.toLowerCase()}-cursor.json`) : null;
    this.lastLedger = startLedger !== null && startLedger !== undefined ? Number(startLedger) : -1;
    if (this.cursorFile && fs.existsSync(this.cursorFile)) {
      try {
        this.lastLedger = Number(JSON.parse(fs.readFileSync(this.cursorFile, 'utf8')).lastLedger ?? this.lastLedger);
      } catch {
        // keep initial lastLedger
      }
    }
  }

  _saveCursor() {
    if (!this.cursorFile) return;
    fs.mkdirSync(path.dirname(this.cursorFile), { recursive: true });
    const tmp = `${this.cursorFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ lastLedger: this.lastLedger }));
    fs.renameSync(tmp, this.cursorFile);
  }

  async rpc(method, paramsObj) {
    const headers = { 'Content-Type': 'application/json' };
    const body = JSON.stringify({ method, params: [paramsObj] });
    const perUrlTimeout = Math.min(this.timeoutMs, 3500);
    let lastErr = null;
    for (let i = 0; i < this.urls.length; i++) {
      const url = this.urls[i];
      try {
        const res = await httpRequest(url, { method: 'POST', headers, body, timeoutMs: perUrlTimeout });
        const parsed = JSON.parse(res.text);
        const result = parsed.result || parsed;
        if (result.status === 'error') {
          lastErr = new Error(`XRPL/Xahau ${method} error: ${result.error_message || result.error}`);
          continue;
        }
        if (i > 0) {
          this.urls = [url, ...this.urls.filter((u) => u !== url)];
          this.rpcUrl = url;
        }
        return result;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`XRPL/Xahau ${method} failed`);
  }

  async observeDeposits() {
    const res = await this.rpc('account_tx', {
      account: this.vaultAccount,
      ledger_index_min: this.lastLedger >= 0 ? this.lastLedger : -1,
      ledger_index_max: -1,
      forward: true,
    });
    const observations = [];
    let maxLedger = this.lastLedger;
    for (const entry of res.transactions || []) {
      if (entry.validated !== true) continue;
      const tx = entry.tx || entry.tx_json;
      const meta = entry.meta;
      const obs = parseXrplDepositObservation({
        chain: this.chain,
        vaultAccount: this.vaultAccount,
        tx,
        meta,
        validated: true,
        iouDecimals: this.iouDecimals,
        config: this.config,
      });
      const li = Number(tx?.ledger_index ?? entry.ledger_index ?? -1);
      if (obs) {
        if (li > 0 && !obs.blockHeight) obs.blockHeight = li;
        observations.push(obs);
      }
      const chObs = parseXrplPayChannelObservation({
        chain: this.chain,
        vaultAccount: this.vaultAccount,
        tx,
        meta,
        validated: true,
        requireSettleDelay: Boolean(this.config?.requirePayChannelSettleDelay),
        nowUnixSec: Math.floor(Date.now() / 1000),
      });
      if (chObs) observations.push(chObs);
      if (li > maxLedger) maxLedger = li;
    }
    if (maxLedger >= 0 && maxLedger + 1 > this.lastLedger) {
      this.lastLedger = maxLedger + 1;
      this._saveCursor();
    }
    return observations;
  }

  async getValidatedAccountSeq() {
    const res = await this.rpc('account_info', {
      account: this.vaultAccount,
      ledger_index: 'validated',
    });
    return {
      sequence: Number(res.account_data?.Sequence ?? 1),
      ledgerIndex: Number(res.ledger_current_index ?? res.ledger_index ?? 0),
    };
  }

  async submitMultiSigned(txBlobHex, expectedTxHash = null) {
    const res = await this.rpc('submit', { tx_blob: txBlobHex });
    const engine = String(res.engine_result || '');
    const msg = res.engine_result_message ? `: ${res.engine_result_message}` : '';
    const ok = engine === 'tesSUCCESS' || engine === 'terQUEUED' || engine === 'tefALREADY';
    if (ok) {
      return {
        ok: true,
        engineResult: engine,
        txHash: res.tx_json?.hash || expectedTxHash || null,
        error: null,
      };
    }
    // Idempotent geo-anycast recovery: if a sibling validator's identical MultiSigned blob already
    // closed in a ledger (e.g. tefPAST_SEQ), verify the exact expectedTxHash directly via `tx` lookup.
    // Never treat hard failures (tec*, tem*, tel*) or unvalidated fee-claim txs as ok!
    const lookupHash = expectedTxHash || res.tx_json?.hash || null;
    const isHardFailure = engine.startsWith('tec') || engine.startsWith('tem') || engine.startsWith('tel');
    if (expectedTxHash && !isHardFailure) {
      try {
        const txRes = await this.rpc('tx', { transaction: expectedTxHash });
        const metaRes = txRes?.meta?.TransactionResult || txRes?.engine_result || null;
        const confirmedOk = txRes?.validated === true
          ? metaRes === 'tesSUCCESS'
          : (Boolean(txRes?.Account || txRes?.tx_json?.Account) && (!metaRes || metaRes === 'tesSUCCESS'));
        if (confirmedOk) {
          return {
            ok: true,
            engineResult: engine || 'tefALREADY_CONFIRMED',
            txHash: expectedTxHash,
            duplicate: true,
            error: null,
          };
        }
      } catch {
        // ignore follow-up lookup failure
      }
    }
    return {
      ok: false,
      engineResult: engine,
      txHash: lookupHash,
      error: engine ? `${engine}${msg}` : 'submit_failed',
    };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== this.chain) return null;
    const txid = normalizeChainTxid(this.chain, claim.txid);
    const effConfig = config || this.config;
    const assetCfg = effConfig?.assets?.[intent.outputAsset] || null;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    const res = await this.rpc('tx', { transaction: txid.toUpperCase() });
    if (res?.validated !== true) return null;
    const tx = res.tx_json || res;
    const meta = res.meta;
    if (!tx || !meta || tx.Destination !== intent.destAddr) return null;

    // Verify XRPL/Xahau MemoData contains exact SDEX1:FILL:<intentId>
    const memos = Array.isArray(tx.Memos) ? tx.Memos : [];
    const hasMemo = memos.some((m) => {
      const hex = m?.Memo?.MemoData;
      if (typeof hex !== 'string' || !/^[0-9a-fA-F]+$/.test(hex)) return false;
      return Buffer.from(hex, 'hex').toString('utf8').trim() === expectedMemo;
    });
    if (!hasMemo) return null;

    const nativeAsset = this.chain === 'XRP' ? 'XRP' : 'XAH';
    if (tx.TransactionType === 'Remit' && this.chain !== 'XAH') return null;
    const iouDecimals = Number(assetCfg?.decimals ?? this.iouDecimals);
    const desiredCurrency = intent.outputAsset === nativeAsset
      ? nativeAsset
      : (assetCfg?.onChainCode || intent.outputAsset);
    const desiredIssuer = intent.outputAsset === nativeAsset ? null : (assetCfg?.issuer || null);
    const delivered = extractDeliveredAmount(tx, meta, {
      nativeAsset,
      iouDecimals,
      desiredCurrency,
      desiredIssuer,
    });
    if (!delivered || delivered.atomic < requiredAmt) return null;

    if (intent.outputAsset === nativeAsset) {
      if (delivered.issuer !== null || delivered.currency !== nativeAsset) return null;
    } else {
      if (!assetCfg?.issuer || delivered.issuer !== assetCfg.issuer) return null;
      const resolved = effConfig
        ? resolveConfiguredAsset(effConfig, this.chain, delivered.currency, delivered.issuer)
        : delivered.currency;
      if (resolved !== intent.outputAsset) return null;
    }

    return {
      verified: true,
      txid,
      vout: 0,
      amountAtomic: delivered.atomic.toString(),
    };
  }
}

// ---------------------------------------------------------------------------
// 3. Local Stellar Horizon Adapter (Pure BigInt Stroops + XDR Envelope Broadcast)
// ---------------------------------------------------------------------------
class StellarHorizonAdapter {
  constructor({
    horizonUrl = null,
    horizonUrls = null,
    vaultAccount,
    config = null,
    networkPassphrase = 'Public Global Stellar Network ; September 2015',
    cacheDir = null,
    startCursor = null,
    timeoutMs = 5000,
  }) {
    this.urls = normalizeEndpointList(horizonUrls, horizonUrl);
    this.horizonUrl = this.urls[0] || String(horizonUrl || '').replace(/\/+$/, '');
    this.vaultAccount = vaultAccount;
    this.config = config;
    this.networkPassphrase = networkPassphrase;
    this.timeoutMs = timeoutMs;
    this.cursorFile = cacheDir ? path.join(cacheDir, 'xlm-cursor.json') : null;
    this.lastPagingToken = startCursor || null;
    if (this.cursorFile && fs.existsSync(this.cursorFile)) {
      try {
        this.lastPagingToken = JSON.parse(fs.readFileSync(this.cursorFile, 'utf8')).lastPagingToken || this.lastPagingToken;
      } catch {
        // keep initial cursor
      }
    }
  }

  _saveCursor() {
    if (!this.cursorFile || !this.lastPagingToken) return;
    fs.mkdirSync(path.dirname(this.cursorFile), { recursive: true });
    const tmp = `${this.cursorFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ lastPagingToken: this.lastPagingToken }));
    fs.renameSync(tmp, this.cursorFile);
  }

  async _getJson(subpath) {
    let lastErr = null;
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs: this.timeoutMs });
        if (res.statusCode === 200) return JSON.parse(res.text);
        lastErr = new Error(`Horizon GET ${subpath} HTTP ${res.statusCode}`);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Horizon GET ${subpath} failed`);
  }

  async observeDeposits() {
    const cursorPart = this.lastPagingToken ? `&cursor=${encodeURIComponent(this.lastPagingToken)}` : '';
    let body;
    try {
      body = await this._getJson(`/accounts/${this.vaultAccount}/payments?order=asc&limit=50&join=transactions${cursorPart}`);
    } catch {
      return [];
    }
    const records = body?._embedded?.records || body?.records || [];
    const observations = [];
    let advanced = false;
    for (const p of records) {
      if (p.paging_token && p.paging_token !== this.lastPagingToken) {
        this.lastPagingToken = p.paging_token;
        advanced = true;
      }
      if (p.transaction_successful !== true) continue;
      if (p.type !== 'payment' || p.to !== this.vaultAccount) continue;
      let assetKey = 'XLM';
      let issuer = null;
      if (p.asset_type === 'native') {
        assetKey = 'XLM';
      } else if (p.asset_type === 'credit_alphanum4' || p.asset_type === 'credit_alphanum12') {
        issuer = p.asset_issuer || null;
        assetKey = this.config
          ? resolveConfiguredAsset(this.config, 'XLM', p.asset_code, issuer)
          : p.asset_code;
        if (!assetKey) continue;
      } else {
        continue;
      }
      const decimals = Number(this.config?.assets?.[assetKey]?.decimals ?? 7);
      const stroops = parseDecimalToAtomic(String(p.amount), decimals);
      const memo = p.memo !== undefined && p.memo !== null ? p.memo : (p.transaction?.memo ?? null);
      const obs = parseStellarDepositObservation({
        vaultAccount: this.vaultAccount,
        txHash: p.transaction_hash,
        sourceAccount: p.from,
        destination: p.to,
        asset: assetKey,
        issuer,
        amountStroops: stroops,
        memo,
        closed: true,
      });
      if (obs) observations.push(obs);
    }
    if (advanced) this._saveCursor();
    return observations;
  }

  async getNextSequence() {
    const acct = await this._getJson(`/accounts/${this.vaultAccount}`);
    return BigInt(acct.sequence) + 1n;
  }

  async submitEnvelope(envelopeBuf, expectedTxHash = null) {
    const body = `tx=${encodeURIComponent(envelopeBuf.toString('base64'))}`;
    const res = await httpRequest(`${this.horizonUrl}/transactions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      timeoutMs: Math.max(this.timeoutMs, 15000),
    });
    const parsed = JSON.parse(res.text || '{}');
    if (res.statusCode >= 200 && res.statusCode < 300) {
      return { ok: true, txHash: parsed.hash || expectedTxHash || null };
    }
    // Idempotent handling when a sibling validator's identical multi-signed envelope landed first
    if (expectedTxHash) {
      try {
        const chk = await httpRequest(`${this.horizonUrl}/transactions/${expectedTxHash}`, {
          method: 'GET',
          timeoutMs: this.timeoutMs,
        });
        if (chk.statusCode === 200) {
          const txInfo = JSON.parse(chk.text || '{}');
          if (txInfo.successful !== false) {
            return { ok: true, txHash: expectedTxHash, duplicate: true };
          }
        }
      } catch {
        // ignore follow-up lookup failure
      }
    }
    const codes = parsed?.extras?.result_codes ? ` (${JSON.stringify(parsed.extras.result_codes)})` : '';
    return { ok: false, error: `${parsed.detail || `horizon_http_${res.statusCode}`}${codes}` };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'XLM') return null;
    const txid = normalizeChainTxid('XLM', claim.txid);
    const effConfig = config || this.config;
    const assetCfg = effConfig?.assets?.[intent.outputAsset] || null;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    const tx = await this._getJson(`/transactions/${txid}`);
    if (tx?.successful !== true) return null;
    if (String(tx.memo || '').trim() !== expectedMemo) return null;

    const opsBody = await this._getJson(`/transactions/${txid}/operations?limit=50`);
    const ops = opsBody?._embedded?.records || opsBody?.records || [];
    const decimals = Number(assetCfg?.decimals ?? 7);

    for (let idx = 0; idx < ops.length; idx++) {
      const op = ops[idx];
      if (!op || op.type !== 'payment' || op.transaction_successful === false) continue;
      if (op.to !== intent.destAddr) continue;

      if (intent.outputAsset === 'XLM') {
        if (op.asset_type !== 'native') continue;
      } else {
        if (op.asset_type !== 'credit_alphanum4' && op.asset_type !== 'credit_alphanum12') continue;
        if (!assetCfg?.issuer || op.asset_issuer !== assetCfg.issuer) continue;
        const resolved = effConfig
          ? resolveConfiguredAsset(effConfig, 'XLM', op.asset_code, op.asset_issuer)
          : op.asset_code;
        if (resolved !== intent.outputAsset) continue;
      }

      const atomic = parseDecimalToAtomic(String(op.amount || '0'), decimals);
      if (atomic >= requiredAmt) {
        return {
          verified: true,
          txid,
          vout: idx,
          amountAtomic: atomic.toString(),
        };
      }
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// 3b. Zero-Dependency Cardano Conway Raw-CBOR Koios Adapter (Zero API Keys)
// ---------------------------------------------------------------------------
class CardanoKoiosBinaryAdapter {
  constructor({
    koiosUrls = null,
    koiosUrl = null,
    vaultAddress,
    vaultAddressHex,
    indexFilePath = null,
    startHeight = null,
    timeoutMs = 6000,
  }) {
    const rawList = Array.isArray(koiosUrls) && koiosUrls.length > 0
      ? koiosUrls
      : (koiosUrl ? [koiosUrl] : []);
    this.urls = rawList.map((u) => String(u).replace(/\/+$/, '')).filter(Boolean);
    if (this.urls.length === 0) {
      throw new Error('CardanoKoiosBinaryAdapter requires koiosUrls or koiosUrl');
    }
    this.vaultAddress = vaultAddress;
    this.vaultAddressHex = String(vaultAddressHex).toLowerCase();
    this.cacheFile = indexFilePath;
    this.timeoutMs = timeoutMs;
    this.state = {
      minHeight: startHeight !== null && startHeight !== undefined ? Number(startHeight) : null,
      seenTxs: {}, // txHash -> { height, blockHash, cborHex }
    };
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try {
        const saved = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8'));
        if (saved && typeof saved === 'object') {
          this.state = {
            minHeight: saved.minHeight ?? this.state.minHeight,
            seenTxs: saved.seenTxs && typeof saved.seenTxs === 'object' ? saved.seenTxs : {},
          };
        }
      } catch {
        // start fresh cache if corrupted
      }
    }
  }

  _saveCache() {
    if (!this.cacheFile) return;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.cacheFile);
  }

  async _getJson(subpath) {
    let lastErr = null;
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs: this.timeoutMs });
        if (res.statusCode === 200) return JSON.parse(res.text);
        lastErr = new Error(`Koios GET ${subpath} HTTP ${res.statusCode}: ${res.text.slice(0, 120)}`);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Koios GET ${subpath} failed`);
  }

  async _postJson(subpath, payload) {
    let lastErr = null;
    const body = JSON.stringify(payload);
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}${subpath}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body,
          timeoutMs: this.timeoutMs,
        });
        if (res.statusCode >= 200 && res.statusCode < 300) return JSON.parse(res.text || '[]');
        lastErr = new Error(`Koios POST ${subpath} HTTP ${res.statusCode}: ${res.text.slice(0, 120)}`);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Koios POST ${subpath} failed`);
  }

  async syncAndObserve() {
    const tipArr = await this._getJson('/tip');
    const tipHeight = Number(tipArr?.[0]?.block_no ?? 0);
    if (!Number.isInteger(tipHeight) || tipHeight <= 0) {
      throw new Error(`Invalid Cardano tip block_no from Koios: ${tipHeight}`);
    }
    let dirty = false;
    if (this.state.minHeight === null || this.state.minHeight === undefined) {
      this.state.minHeight = tipHeight;
      dirty = true;
    }

    const txList = await this._postJson('/address_txs', {
      _addresses: [this.vaultAddress],
      _after_block_height: Math.max(0, this.state.minHeight - 1),
    });
    const confirmed = (Array.isArray(txList) ? txList : [])
      .filter((tx) => Number.isInteger(Number(tx?.block_height)) && Number(tx.block_height) >= this.state.minHeight && tx?.tx_hash)
      .sort((a, b) => Number(a.block_height) - Number(b.block_height) || String(a.tx_hash).localeCompare(String(b.tx_hash)));

    const missingHashes = [];
    for (const tx of confirmed) {
      const hash = String(tx.tx_hash).toLowerCase();
      const h = Number(tx.block_height);
      const cached = this.state.seenTxs[hash];
      if (!cached || cached.height !== h || typeof cached.cborHex !== 'string') {
        missingHashes.push(hash);
      }
    }

    const cborByHash = new Map();
    if (missingHashes.length > 0) {
      const fetched = await this._postJson('/tx_cbor', { _tx_hashes: missingHashes });
      for (const row of Array.isArray(fetched) ? fetched : []) {
        if (row?.tx_hash && typeof row?.cbor === 'string') {
          cborByHash.set(String(row.tx_hash).toLowerCase(), {
            cborHex: row.cbor.trim().toLowerCase(),
            blockHash: row.block_hash ? String(row.block_hash).toLowerCase() : null,
          });
        }
      }
    }

    const observations = [];
    for (const tx of confirmed) {
      const hash = String(tx.tx_hash).toLowerCase();
      const h = Number(tx.block_height);
      const cached = this.state.seenTxs[hash];
      const fetched = cborByHash.get(hash);
      const cborHex = (cached && cached.height === h && cached.cborHex) ? cached.cborHex : fetched?.cborHex;
      if (!cborHex) continue;

      // Cryptographically parse raw Conway/Shelley CBOR and verify Blake2b-256 txBody hash matches tx_hash!
      let parsed;
      try {
        parsed = parseRawCardanoTx(cborHex);
      } catch {
        continue;
      }
      if (parsed.txid !== hash || parsed.isValid === false) {
        continue;
      }

      if (!cached || cached.height !== h || cached.cborHex !== cborHex) {
        this.state.seenTxs[hash] = { height: h, blockHash: fetched?.blockHash || null, cborHex };
        dirty = true;
      }

      const confirmations = Math.max(1, tipHeight - h + 1);
      for (const out of parsed.outputs) {
        if (out.addressHex.toLowerCase() !== this.vaultAddressHex) continue;
        // Reject Cardano UTXOs carrying native multi-asset bundles (pure ADA payouts cannot spend them)
        if (out.hasMultiAsset || (Array.isArray(out.multiAssets) && out.multiAssets.length > 0)) continue;
        observations.push({
          type: 'l1_deposit',
          chain: 'ADA',
          asset: 'ADA',
          txid: parsed.txid,
          vout: out.vout,
          amountAtomic: out.valueLovelace.toString(),
          confirmations,
          blockHeight: h,
          memo: parsed.memo || null,
          senderAddr: null,
          addressHex: this.vaultAddressHex,
        });
      }
    }

    if (dirty) this._saveCache();
    return observations;
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || (intent.destChain !== 'ADA' && intent.destChain !== 'NIGHT')) return null;
    const txid = normalizeChainTxid(intent.destChain, claim.txid);
    const effConfig = config || this.config;
    const assetCfg = effConfig?.assets?.[intent.outputAsset] || null;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const requiredConfs = getRequiredConfirmations(effConfig, intent.destChain, requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);
    const recipHex = rawAddressBytesFromCardanoBech32(intent.destAddr).toString('hex').toLowerCase();

    const tipArr = await this._getJson('/tip');
    const tipHeight = Number(tipArr?.[0]?.block_no ?? 0);
    if (!Number.isInteger(tipHeight) || tipHeight <= 0) return null;

    const cborRows = await this._postJson('/tx_cbor', { _tx_hashes: [txid] });
    const row = (Array.isArray(cborRows) ? cborRows : []).find(
      (r) => String(r?.tx_hash || '').toLowerCase() === txid
    );
    if (!row || typeof row.cbor !== 'string') return null;

    let blockHeight = row.block_height !== undefined && row.block_height !== null ? Number(row.block_height) : null;
    if (!Number.isInteger(blockHeight) || blockHeight <= 0) {
      const infoRows = await this._postJson('/tx_info', { _tx_hashes: [txid] });
      const info = (Array.isArray(infoRows) ? infoRows : []).find(
        (r) => String(r?.tx_hash || '').toLowerCase() === txid
      );
      blockHeight = info?.block_height !== undefined ? Number(info.block_height) : null;
    }
    if (!Number.isInteger(blockHeight) || blockHeight <= 0) return null;
    const confs = Math.max(1, tipHeight - blockHeight + 1);
    if (confs < requiredConfs) return null;

    const parsed = parseRawCardanoTx(row.cbor.trim().toLowerCase());
    if (parsed.txid !== txid || parsed.isValid === false) return null;
    if (String(parsed.memo || '').trim() !== expectedMemo) return null;

    const candidates = claim.vout !== null && claim.vout !== undefined
      ? parsed.outputs.filter((o) => Number(o.vout) === Number(claim.vout))
      : parsed.outputs;

    const policyHex = assetCfg?.policyId ? String(assetCfg.policyId).trim().toLowerCase() : null;
    const targetAssetHex = policyHex
      ? String(assetCfg.assetNameHex || Buffer.from(assetCfg.onChainCode || intent.outputAsset || '', 'utf8').toString('hex')).toLowerCase()
      : null;

    for (const out of candidates) {
      if (out.addressHex.toLowerCase() !== recipHex) continue;
      if (policyHex) {
        let maTotal = 0n;
        for (const ma of out.multiAssets || []) {
          if (
            String(ma.policyIdHex || '').toLowerCase() === policyHex &&
            (!targetAssetHex || String(ma.assetNameHex || '').toLowerCase() === targetAssetHex)
          ) {
            maTotal += BigInt(ma.amount || 0);
          }
        }
        if (maTotal >= requiredAmt) {
          return {
            verified: true,
            txid: parsed.txid,
            vout: Number(out.vout),
            amountAtomic: maTotal.toString(),
          };
        }
      } else if (out.valueLovelace >= requiredAmt) {
        return {
          verified: true,
          txid: parsed.txid,
          vout: Number(out.vout),
          amountAtomic: out.valueLovelace.toString(),
        };
      }
    }
    return null;
  }

  async broadcastTx(rawCborBufOrHex, expectedTxId = null) {
    const rawBuf = Buffer.isBuffer(rawCborBufOrHex)
      ? rawCborBufOrHex
      : Buffer.from(String(rawCborBufOrHex).trim(), 'hex');
    let lastErr = 'koios_submittx_failed';
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}/submittx`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/cbor' },
          body: rawBuf,
          timeoutMs: Math.max(this.timeoutMs, 10000),
        });
        if (res.statusCode >= 200 && res.statusCode < 300) {
          const trimmed = String(res.text || '').trim();
          const txid = /^"?[0-9a-fA-F]{64}"?$/.test(trimmed)
            ? trimmed.replace(/^"|"$/g, '').toLowerCase()
            : expectedTxId;
          return { ok: true, txid };
        }
        const lower = String(res.text || '').toLowerCase();
        if (lower.includes('already') || lower.includes('duplicate')) {
          return { ok: true, txid: expectedTxId, duplicate: true };
        }
        lastErr = `HTTP ${res.statusCode}: ${res.text.slice(0, 180)}`;
      } catch (err) {
        lastErr = err.message;
      }
    }
    if (expectedTxId) {
      try {
        const rows = await this._postJson('/tx_cbor', { _tx_hashes: [expectedTxId] });
        if (Array.isArray(rows) && rows.some((r) => String(r?.tx_hash || '').toLowerCase() === expectedTxId.toLowerCase())) {
          return { ok: true, txid: expectedTxId, duplicate: true };
        }
      } catch {
        // ignore follow-up lookup error
      }
    }
    return { ok: false, error: lastErr };
  }
}

// ---------------------------------------------------------------------------
// 3c. Zero-Dependency Solana JSON-RPC Adapter (SOL + SPL USDC/EURC/PYUSD)
// ---------------------------------------------------------------------------
class SolanaRpcAdapter {
  constructor({
    rpcUrls = null,
    rpcUrl = null,
    vaultAddress,
    config = null,
    indexFilePath = null,
    verifyQuorumSources = false,
    timeoutMs = 6000,
  }) {
    this.urls = normalizeEndpointList(rpcUrls, rpcUrl);
    if (this.urls.length === 0) throw new Error('SolanaRpcAdapter requires rpcUrls or rpcUrl');
    this.vaultAddress = vaultAddress;
    this.config = config;
    this.verifyQuorumSources = Boolean(verifyQuorumSources);
    this.cacheFile = indexFilePath;
    this.timeoutMs = timeoutMs;
    this.seenSignatures = {};
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try {
        const saved = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8'));
        if (saved && typeof saved === 'object') this.seenSignatures = saved.seenSignatures || {};
      } catch {
        this.seenSignatures = {};
      }
    }
  }

  _saveCache() {
    if (!this.cacheFile) return;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ seenSignatures: this.seenSignatures }, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.cacheFile);
  }

  async _rpc(method, params = []) {
    return crossVerifyEndpoints(
      this.urls,
      (url) => jsonRpcCall(url, method, params, { timeoutMs: this.timeoutMs }),
      this.verifyQuorumSources ? 2 : 1
    );
  }

  async getLatestFinalizedBlockhash() {
    const res = await this._rpc('getLatestBlockhash', [{ commitment: 'finalized' }]);
    const bh = res?.value?.blockhash;
    if (!bh) throw new Error('Solana getLatestBlockhash returned empty blockhash');
    return bh;
  }

  _extractMemo(tx) {
    const instructions = tx?.transaction?.message?.instructions || [];
    for (const ix of instructions) {
      if (ix?.program === 'spl-memo' && typeof ix?.parsed === 'string') {
        return ix.parsed;
      }
    }
    for (const line of tx?.meta?.logMessages || []) {
      const m = String(line).match(/Program log: Memo \(len \d+\): "([^"]+)"/);
      if (m) return m[1];
    }
    return null;
  }

  async observeDeposits() {
    const watchAddrs = [this.vaultAddress];
    for (const cfg of Object.values(this.config?.assets || {})) {
      if (cfg?.chain === 'SOL' && cfg?.mint) {
        try {
          const ata = findAssociatedTokenAddress({
            ownerAddress: this.vaultAddress,
            mintAddress: cfg.mint,
            tokenProgramId: cfg.tokenProgram || SPL_TOKEN_PROGRAM_ID,
          });
          watchAddrs.push(ata.ataAddress);
        } catch {
          // ignore malformed mint
        }
      }
    }

    const sigSet = new Set();
    for (const addr of Array.from(new Set(watchAddrs))) {
      const sigs = await this._rpc('getSignaturesForAddress', [addr, { limit: 25, commitment: 'finalized' }]).catch(() => []);
      for (const s of Array.isArray(sigs) ? sigs : []) {
        if (!s?.signature || s.err !== null) continue;
        if (this.seenSignatures[s.signature]) continue;
        sigSet.add(s.signature);
      }
    }

    const observations = [];
    let dirty = false;
    for (const sig of [...sigSet].sort()) {
      const tx = await this._rpc('getTransaction', [
        sig,
        { commitment: 'finalized', encoding: 'jsonParsed', maxSupportedTransactionVersion: 0 },
      ]).catch(() => null);
      if (!tx || tx.meta?.err !== null) continue;

      const keys = (tx.transaction?.message?.accountKeys || []).map((k) => (typeof k === 'string' ? k : k.pubkey));
      const senderAddr = keys[0] || null;
      const memo = this._extractMemo(tx);
      const slot = Number(tx.slot || 0);

      // Native SOL lamport delta to vault (skip self-initiated outbound tx where feePayer === vault)
      const vaultIdx = keys.indexOf(this.vaultAddress);
      if (vaultIdx > 0 && Array.isArray(tx.meta?.preBalances) && Array.isArray(tx.meta?.postBalances)) {
        const delta = BigInt(tx.meta.postBalances[vaultIdx]) - BigInt(tx.meta.preBalances[vaultIdx]);
        if (delta > 0n) {
          observations.push({
            type: 'l1_deposit',
            chain: 'SOL',
            asset: 'SOL',
            txid: sig,
            vout: 0,
            amountAtomic: delta.toString(),
            confirmations: 1,
            blockHeight: slot,
            senderAddr,
            memo,
          });
        }
      }

      // SPL Token / Token-2022 balance deltas owned by vault
      const preByKey = new Map();
      for (const b of tx.meta?.preTokenBalances || []) {
        if (b.owner === this.vaultAddress && b.mint) {
          preByKey.set(`${b.accountIndex}:${b.mint}`, BigInt(b.uiTokenAmount?.amount || '0'));
        }
      }
      let tokenVout = 1;
      for (const b of tx.meta?.postTokenBalances || []) {
        if (b.owner !== this.vaultAddress || !b.mint) continue;
        const preAmt = preByKey.get(`${b.accountIndex}:${b.mint}`) || 0n;
        const postAmt = BigInt(b.uiTokenAmount?.amount || '0');
        const delta = postAmt - preAmt;
        if (delta > 0n && senderAddr !== this.vaultAddress) {
          const assetKey = this.config ? resolveConfiguredAsset(this.config, 'SOL', b.mint) : b.mint;
          if (!assetKey) continue;
          observations.push({
            type: 'l1_deposit',
            chain: 'SOL',
            asset: assetKey,
            mint: b.mint,
            txid: sig,
            vout: tokenVout++,
            amountAtomic: delta.toString(),
            confirmations: 1,
            blockHeight: slot,
            senderAddr,
            memo,
          });
        }
      }

      this.seenSignatures[sig] = slot || 1;
      dirty = true;
    }

    if (dirty) this._saveCache();
    return observations;
  }

  async broadcastTx(wireBase64, expectedTxId = null) {
    let lastErr = 'solana_broadcast_failed';
    for (const url of this.urls) {
      try {
        const txid = await jsonRpcCall(
          url,
          'sendTransaction',
          [wireBase64, { encoding: 'base64', preflightCommitment: 'confirmed' }],
          { timeoutMs: Math.max(this.timeoutMs, 10000) }
        );
        return { ok: true, txid: txid || expectedTxId };
      } catch (err) {
        const msg = String(err.message || '').toLowerCase();
        if (msg.includes('already been processed') || msg.includes('already processed')) {
          return { ok: true, txid: expectedTxId, duplicate: true };
        }
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'SOL') return null;
    const txid = normalizeChainTxid('SOL', claim.txid);
    const effConfig = config || this.config;
    const assetCfg = effConfig?.assets?.[intent.outputAsset] || null;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    const tx = await this._rpc('getTransaction', [
      txid,
      { commitment: 'finalized', encoding: 'jsonParsed', maxSupportedTransactionVersion: 0 },
    ]);
    if (!tx || tx.meta?.err !== null) return null;
    if (String(this._extractMemo(tx) || '').trim() !== expectedMemo) return null;

    if (intent.outputAsset === 'SOL') {
      const keys = (tx.transaction?.message?.accountKeys || []).map((k) => (typeof k === 'string' ? k : k.pubkey));
      const destIdx = keys.indexOf(intent.destAddr);
      if (destIdx < 0) return null;
      if (!Array.isArray(tx.meta?.preBalances) || !Array.isArray(tx.meta?.postBalances)) return null;
      const delta = BigInt(tx.meta.postBalances[destIdx]) - BigInt(tx.meta.preBalances[destIdx]);
      if (delta >= requiredAmt) {
        return { verified: true, txid, vout: 0, amountAtomic: delta.toString() };
      }
      return null;
    }

    if (!assetCfg?.mint) return null;
    const preByKey = new Map();
    for (const b of tx.meta?.preTokenBalances || []) {
      if (b.owner === intent.destAddr && b.mint === assetCfg.mint) {
        preByKey.set(`${b.accountIndex}:${b.mint}`, BigInt(b.uiTokenAmount?.amount || '0'));
      }
    }
    let totalDelta = 0n;
    for (const b of tx.meta?.postTokenBalances || []) {
      if (b.owner !== intent.destAddr || b.mint !== assetCfg.mint) continue;
      const preAmt = preByKey.get(`${b.accountIndex}:${b.mint}`) || 0n;
      const postAmt = BigInt(b.uiTokenAmount?.amount || '0');
      if (postAmt > preAmt) totalDelta += postAmt - preAmt;
    }
    if (totalDelta >= requiredAmt) {
      return { verified: true, txid, vout: 1, amountAtomic: totalDelta.toString() };
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// 3d. Zero-Dependency Algorand Algod + Indexer Adapter (ALGO + ASA USDC_ALGO)
// ---------------------------------------------------------------------------
class AlgorandRpcAdapter {
  constructor({
    algodUrls = null,
    algodUrl = null,
    indexerUrls = null,
    indexerUrl = null,
    vaultAddress,
    config = null,
    indexFilePath = null,
    startRound = null,
    timeoutMs = 6000,
  }) {
    this.algodUrls = normalizeEndpointList(algodUrls, algodUrl);
    this.indexerUrls = normalizeEndpointList(indexerUrls, indexerUrl);
    if (this.algodUrls.length === 0) throw new Error('AlgorandRpcAdapter requires algodUrls or algodUrl');
    if (this.indexerUrls.length === 0) this.indexerUrls = [...this.algodUrls];
    this.vaultAddress = vaultAddress;
    this.config = config;
    this.cacheFile = indexFilePath;
    this.timeoutMs = timeoutMs;
    this.lastRound = startRound !== null && startRound !== undefined ? Number(startRound) : 0;
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try {
        this.lastRound = Number(JSON.parse(fs.readFileSync(this.cacheFile, 'utf8')).lastRound ?? this.lastRound);
      } catch {
        // keep initial lastRound
      }
    }
  }

  _saveCache() {
    if (!this.cacheFile) return;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ lastRound: this.lastRound }), { mode: 0o600 });
    fs.renameSync(tmp, this.cacheFile);
  }

  async _getJson(urls, subpath) {
    let lastErr = null;
    for (const base of urls) {
      try {
        const res = await httpRequest(`${base}${subpath}`, { method: 'GET', timeoutMs: this.timeoutMs });
        if (res.statusCode === 200) return JSON.parse(res.text);
        lastErr = new Error(`Algorand GET ${subpath} HTTP ${res.statusCode}`);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Algorand GET ${subpath} failed`);
  }

  async getSuggestedParams() {
    const p = await this._getJson(this.algodUrls, '/v2/transactions/params');
    const firstValid = Number(p['last-round'] || p.lastRound || 1);
    return {
      firstValid,
      lastValid: firstValid + 1000,
      genesisId: String(p['genesis-id'] || p.genesisId || 'mainnet-v1.0'),
      genesisHashBase64: String(p['genesis-hash'] || p.genesisHash || ''),
      minFee: Number(p['min-fee'] || p.minFee || 1000),
    };
  }

  async observeDeposits() {
    const minRound = Math.max(1, this.lastRound + 1);
    let data;
    try {
      data = await this._getJson(
        this.indexerUrls,
        `/v2/accounts/${this.vaultAddress}/transactions?min-round=${minRound}&limit=50`
      );
    } catch {
      return [];
    }
    const txs = Array.isArray(data?.transactions) ? data.transactions : [];
    const observations = [];
    let maxRound = this.lastRound;

    for (const tx of txs) {
      const round = Number(tx['confirmed-round'] || 0);
      if (round <= 0) continue;
      if (round > maxRound) maxRound = round;
      const memo = typeof tx.note === 'string' && tx.note.length > 0
        ? Buffer.from(tx.note, 'base64').toString('utf8')
        : null;
      const senderAddr = tx.sender || null;
      if (senderAddr === this.vaultAddress) continue;

      if (tx['tx-type'] === 'pay' && tx['payment-transaction']?.receiver === this.vaultAddress) {
        const amt = BigInt(tx['payment-transaction'].amount || 0);
        if (amt > 0n) {
          observations.push({
            type: 'l1_deposit',
            chain: 'ALGO',
            asset: 'ALGO',
            txid: tx.id,
            vout: 0,
            amountAtomic: amt.toString(),
            confirmations: 1,
            blockHeight: round,
            senderAddr,
            memo,
          });
        }
      } else if (tx['tx-type'] === 'axfer' && tx['asset-transfer-transaction']?.receiver === this.vaultAddress) {
        const ax = tx['asset-transfer-transaction'];
        const amt = BigInt(ax.amount || 0);
        const asaId = ax['asset-id'];
        if (amt > 0n && asaId !== undefined) {
          const assetKey = this.config ? resolveConfiguredAsset(this.config, 'ALGO', String(asaId)) : String(asaId);
          if (!assetKey) continue;
          observations.push({
            type: 'l1_deposit',
            chain: 'ALGO',
            asset: assetKey,
            asaId: Number(asaId),
            txid: tx.id,
            vout: 0,
            amountAtomic: amt.toString(),
            confirmations: 1,
            blockHeight: round,
            senderAddr,
            memo,
          });
        }
      }
    }

    if (maxRound > this.lastRound) {
      this.lastRound = maxRound;
      this._saveCache();
    }
    return observations;
  }

  async broadcastTx(signedBytes, expectedTxId = null) {
    const rawBuf = Buffer.isBuffer(signedBytes) ? signedBytes : Buffer.from(signedBytes, 'base64');
    let lastErr = 'algorand_broadcast_failed';
    for (const base of this.algodUrls) {
      try {
        const res = await httpRequest(`${base}/v2/transactions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-binary' },
          body: rawBuf,
          timeoutMs: Math.max(this.timeoutMs, 10000),
        });
        if (res.statusCode >= 200 && res.statusCode < 300) {
          const parsed = JSON.parse(res.text || '{}');
          return { ok: true, txid: parsed.txId || expectedTxId };
        }
        const lower = String(res.text || '').toLowerCase();
        if (lower.includes('already in pool') || lower.includes('already in ledger')) {
          return { ok: true, txid: expectedTxId, duplicate: true };
        }
        lastErr = `HTTP ${res.statusCode}: ${res.text.slice(0, 160)}`;
      } catch (err) {
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'ALGO') return null;
    const txid = normalizeChainTxid('ALGO', claim.txid);
    const effConfig = config || this.config;
    const assetCfg = effConfig?.assets?.[intent.outputAsset] || null;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    const body = await this._getJson(this.indexerUrls, `/v2/transactions/${encodeURIComponent(txid)}`);
    const tx = body?.transaction || body;
    if (!tx || Number(tx['confirmed-round'] || 0) <= 0) return null;
    const memo = typeof tx.note === 'string' && tx.note.length > 0
      ? Buffer.from(tx.note, 'base64').toString('utf8').trim()
      : '';
    if (memo !== expectedMemo) return null;

    if (intent.outputAsset === 'ALGO') {
      if (tx['tx-type'] !== 'pay' || tx['payment-transaction']?.receiver !== intent.destAddr) return null;
      const amt = BigInt(tx['payment-transaction'].amount || 0);
      if (amt >= requiredAmt) {
        return { verified: true, txid, vout: 0, amountAtomic: amt.toString() };
      }
      return null;
    }

    if (assetCfg?.asaId === undefined || assetCfg?.asaId === null) return null;
    if (tx['tx-type'] !== 'axfer' || tx['asset-transfer-transaction']?.receiver !== intent.destAddr) return null;
    const ax = tx['asset-transfer-transaction'];
    if (Number(ax['asset-id']) !== Number(assetCfg.asaId)) return null;
    const amt = BigInt(ax.amount || 0);
    if (amt >= requiredAmt) {
      return { verified: true, txid, vout: 0, amountAtomic: amt.toString() };
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// 3e. Zero-Dependency NEAR Protocol JSON-RPC Adapter (NEAR + NEP-141)
// ---------------------------------------------------------------------------
class NearRpcAdapter {
  constructor({
    rpcUrls = null,
    rpcUrl = null,
    activityUrl = null,
    vaultAddress,
    config = null,
    indexFilePath = null,
    timeoutMs = 6000,
  }) {
    this.urls = normalizeEndpointList(rpcUrls, rpcUrl);
    if (this.urls.length === 0) throw new Error('NearRpcAdapter requires rpcUrls or rpcUrl');
    this.activityUrl = activityUrl ? String(activityUrl).replace(/\/+$/, '') : null;
    this.vaultAddress = String(vaultAddress).toLowerCase();
    this.config = config;
    this.cacheFile = indexFilePath;
    this.timeoutMs = timeoutMs;
    this.seenTxs = {};
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try {
        this.seenTxs = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8')).seenTxs || {};
      } catch {
        this.seenTxs = {};
      }
    }
  }

  _saveCache() {
    if (!this.cacheFile) return;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ seenTxs: this.seenTxs }, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.cacheFile);
  }

  async _rpc(method, params) {
    return crossVerifyEndpoints(this.urls, (url) => jsonRpcCall(url, method, params, { timeoutMs: this.timeoutMs }), 1);
  }

  async getAccessKeyNonceAndBlockHash() {
    const pubB58 = `ed25519:${encodeSolanaBase58(Buffer.from(this.vaultAddress, 'hex'))}`;
    const res = await this._rpc('query', {
      request_type: 'view_access_key',
      finality: 'final',
      account_id: this.vaultAddress,
      public_key: pubB58,
    });
    return {
      nonce: (BigInt(res.nonce || 0) + 1n).toString(),
      blockHash: res.block_hash,
    };
  }

  async observeDeposits() {
    if (!this.activityUrl) return [];
    let rows;
    try {
      const res = await httpRequest(`${this.activityUrl}/account/${this.vaultAddress}/activity`, {
        method: 'GET',
        timeoutMs: this.timeoutMs,
      });
      if (res.statusCode !== 200) return [];
      const parsed = JSON.parse(res.text || '[]');
      rows = Array.isArray(parsed) ? parsed : (parsed.transactions || parsed.txs || []);
    } catch {
      return [];
    }

    const observations = [];
    let dirty = false;
    for (const row of rows) {
      const hash = row?.hash || row?.txHash;
      const sender = row?.signer_id || row?.signerId;
      if (!hash || !sender || sender === this.vaultAddress || this.seenTxs[hash]) continue;
      // Cryptographically confirm finality directly against NEAR RPC before trusting indexer feed!
      const status = await this._rpc('EXPERIMENTAL_tx_status', {
        tx_hash: hash,
        sender_account_id: sender,
        wait_until: 'FINAL',
      }).catch(() => null);
      if (!status || status.status?.Failure) continue;
      const tx = status.transaction;
      if (!tx) continue;

      let vout = 0;
      for (const act of tx.actions || []) {
        if (act?.Transfer?.deposit && tx.receiver_id === this.vaultAddress) {
          const rawYocto = BigInt(act.Transfer.deposit);
          const nearDecimals = Number(this.config?.assets?.NEAR?.decimals ?? 8);
          const yoctoScale = nearDecimals < 24 ? 10n ** BigInt(24 - nearDecimals) : 1n;
          const amt = rawYocto / yoctoScale;
          if (amt > 0n) {
            observations.push({
              type: 'l1_deposit',
              chain: 'NEAR',
              asset: 'NEAR',
              txid: hash,
              vout: vout++,
              amountAtomic: amt.toString(),
              confirmations: 1,
              senderAddr: tx.signer_id,
              memo: row?.memo || null,
            });
          }
        } else if (act?.FunctionCall?.method_name === 'ft_transfer') {
          try {
            const args = JSON.parse(Buffer.from(act.FunctionCall.args, 'base64').toString('utf8'));
            if (args.receiver_id === this.vaultAddress && BigInt(args.amount || '0') > 0n) {
              const assetKey = this.config ? resolveConfiguredAsset(this.config, 'NEAR', tx.receiver_id) : tx.receiver_id;
              if (!assetKey) continue;
              observations.push({
                type: 'l1_deposit',
                chain: 'NEAR',
                asset: assetKey,
                tokenContract: tx.receiver_id,
                txid: hash,
                vout: vout++,
                amountAtomic: BigInt(args.amount).toString(),
                confirmations: 1,
                senderAddr: tx.signer_id,
                memo: args.memo || null,
              });
            }
          } catch {
            // ignore malformed JSON args
          }
        }
      }
      this.seenTxs[hash] = 1;
      dirty = true;
    }

    if (dirty) this._saveCache();
    return observations;
  }

  async broadcastTx(signedBase64, expectedTxId = null) {
    let lastErr = 'near_broadcast_failed';
    for (const url of this.urls) {
      try {
        const res = await jsonRpcCall(
          url,
          'send_tx',
          { signed_tx_base64: signedBase64, wait_until: 'EXECUTED_OPTIMISTIC' },
          { timeoutMs: Math.max(this.timeoutMs, 10000) }
        );
        return { ok: true, txid: res?.transaction?.hash || expectedTxId };
      } catch (err) {
        const msg = String(err.message || '').toLowerCase();
        if (msg.includes('already exists') || msg.includes('duplicate')) {
          return { ok: true, txid: expectedTxId, duplicate: true };
        }
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'NEAR') return null;
    const txid = normalizeChainTxid('NEAR', claim.txid);
    const sender = claim.senderAccountId || intent.solverSourceAddr;
    if (!sender) return null;

    const effConfig = config || this.config;
    const assetCfg = effConfig?.assets?.[intent.outputAsset] || null;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    const status = await this._rpc('EXPERIMENTAL_tx_status', {
      tx_hash: txid,
      sender_account_id: sender,
      wait_until: 'FINAL',
    });
    if (!status || status.status?.Failure || !status.transaction) return null;
    const tx = status.transaction;

    if (assetCfg?.tokenContract) {
      if (tx.receiver_id !== assetCfg.tokenContract) return null;
      for (let i = 0; i < (tx.actions || []).length; i++) {
        const act = tx.actions[i];
        if (act?.FunctionCall?.method_name !== 'ft_transfer') continue;
        let args;
        try {
          args = JSON.parse(Buffer.from(act.FunctionCall.args, 'base64').toString('utf8'));
        } catch {
          continue;
        }
        if (args.receiver_id !== intent.destAddr) continue;
        if (String(args.memo || '').trim() !== expectedMemo) continue;
        const amt = BigInt(args.amount || '0');
        if (amt >= requiredAmt) {
          return { verified: true, txid, vout: i, amountAtomic: amt.toString() };
        }
      }
      return null;
    }

    // Native NEAR Transfer: require solver pre-committed signer_id + block timestamp freshness (defeats historical replay!)
    if (!intent.solverSourceAddr || tx.signer_id !== intent.solverSourceAddr) return null;
    if (String(tx.receiver_id || '').toLowerCase() !== String(intent.destAddr).toLowerCase()) return null;

    const blockHash = status.transaction_outcome?.block_hash;
    if (!blockHash) return null;
    const blk = await this._rpc('block', { block_id: blockHash });
    const blockTsMs = blk?.header?.timestamp ? BigInt(blk.header.timestamp) / 1000000n : 0n;
    const minTsMs = BigInt(Math.max(0, Number(intent.createdTimestampMs || 0) - 60000));
    if (blockTsMs < minTsMs) return null;

    const nearDecimals = Number(effConfig?.assets?.NEAR?.decimals ?? 8);
    const yoctoScale = nearDecimals < 24 ? 10n ** BigInt(24 - nearDecimals) : 1n;
    for (let i = 0; i < (tx.actions || []).length; i++) {
      const act = tx.actions[i];
      if (!act?.Transfer?.deposit) continue;
      const amt = BigInt(act.Transfer.deposit) / yoctoScale;
      if (amt >= requiredAmt) {
        return { verified: true, txid, vout: i, amountAtomic: amt.toString() };
      }
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// 3f. Local-First Monero Daemon (`monerod`) RingCT v2 Adapter (Zero Wallet RPC)
// ---------------------------------------------------------------------------
class MoneroDaemonRpcAdapter {
  constructor({
    rpcUrls = null,
    rpcUrl = null,
    spendPubKeyHex,
    viewPrivKeyHex,
    maxSubaddrMinor = 128,
    indexFilePath = null,
    startHeight = null,
    maxBlocksPerRound = 20,
    verifyQuorumSources = false,
    timeoutMs = 6000,
  }) {
    this.urls = normalizeEndpointList(rpcUrls, rpcUrl);
    if (this.urls.length === 0) throw new Error('MoneroDaemonRpcAdapter requires rpcUrls or rpcUrl');
    const spendHex = spendPubKeyHex ? String(spendPubKeyHex).trim() : '';
    const viewHex = viewPrivKeyHex ? String(viewPrivKeyHex).trim() : '';
    this.spendPubKey = spendHex.length === 64 ? Buffer.from(spendHex, 'hex') : null;
    this.viewPrivKey = viewHex.length === 64 ? Buffer.from(viewHex, 'hex') : null;
    this.maxSubaddrMinor = Number(maxSubaddrMinor || 128);
    this.subaddressLookup = (this.spendPubKey && this.viewPrivKey)
      ? buildSubaddressLookup({
          spendPubKey: this.spendPubKey,
          viewPrivKey: this.viewPrivKey,
          maxMajor: 0,
          maxMinor: this.maxSubaddrMinor,
        })
      : new Map();
    this.cacheFile = indexFilePath;
    this.startHeight = startHeight;
    this.maxBlocksPerRound = maxBlocksPerRound !== undefined && maxBlocksPerRound !== null
      ? Math.max(0, Number(maxBlocksPerRound))
      : 20;
    this.verifyQuorumSources = Boolean(verifyQuorumSources);
    this.timeoutMs = timeoutMs;
    this.state = {
      lastHeight: -1,
      blockHashes: {}, // height -> hash
      ownedOutputs: {}, // "txid:vout" -> { txid, vout, globalIndex, amountPiconero, outPubKeyHex, txPubKeyHex, subaddrMajor, subaddrMinor, commitmentMaskHex, commitmentHex, memo, blockHeight }
    };
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try {
        const saved = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8'));
        if (saved && typeof saved === 'object') {
          this.state = {
            lastHeight: Number(saved.lastHeight ?? -1),
            blockHashes: saved.blockHashes && typeof saved.blockHashes === 'object' ? saved.blockHashes : {},
            ownedOutputs: saved.ownedOutputs && typeof saved.ownedOutputs === 'object' ? saved.ownedOutputs : {},
          };
        }
      } catch {
        // start fresh cache if corrupted
      }
    }
  }

  _saveCache() {
    if (!this.cacheFile) return;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.cacheFile);
  }

  async _jsonRpc(method, params = {}, minAgree = 1) {
    const reqAgree = this.verifyQuorumSources ? Math.max(minAgree, 2) : minAgree;
    return crossVerifyEndpoints(
      this.urls,
      async (base) => jsonRpcCall(`${base}/json_rpc`, method, params, { timeoutMs: this.timeoutMs }),
      reqAgree
    );
  }

  async _postEndpoint(subpath, payload, minAgree = 1) {
    const reqAgree = this.verifyQuorumSources ? Math.max(minAgree, 2) : minAgree;
    return crossVerifyEndpoints(
      this.urls,
      async (base) => {
        const res = await httpRequest(`${base}${subpath}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
          timeoutMs: this.timeoutMs,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) {
          throw new Error(`monerod ${subpath} HTTP ${res.statusCode}: ${res.text.slice(0, 120)}`);
        }
        return JSON.parse(res.text);
      },
      reqAgree
    );
  }

  async syncAndObserve(knownSelfChangeKeys = new Set()) {
    if (this.maxBlocksPerRound <= 0) return [];
    const info = await this._jsonRpc('get_info', {});
    const tipHeight = Number(info?.height ?? 0) - 1; // monerod height = count of blocks (top block index is height - 1)
    if (!Number.isInteger(tipHeight) || tipHeight < 0) return [];

    let nextHeight;
    if (this.state.lastHeight >= 0) {
      nextHeight = this.state.lastHeight + 1;
    } else if (this.startHeight !== null && this.startHeight !== undefined) {
      nextHeight = Number(this.startHeight);
    } else {
      nextHeight = tipHeight;
    }

    let dirty = false;
    const endHeight = Math.min(tipHeight, nextHeight + this.maxBlocksPerRound - 1);

    for (let h = nextHeight; h <= endHeight; h++) {
      const blk = await this._jsonRpc('get_block', { height: h });
      const header = blk?.block_header || {};
      const hash = String(header.hash || '').toLowerCase();
      const prevHash = String(header.prev_hash || '').toLowerCase();

      // Reorg defense: roll back if prev_hash disagrees with cached parent block hash
      if (h > 0 && this.state.blockHashes[h - 1] && prevHash && this.state.blockHashes[h - 1] !== prevHash) {
        const rollbackTo = Math.max(0, h - 2);
        for (const k of Object.keys(this.state.blockHashes)) {
          if (Number(k) > rollbackTo) delete this.state.blockHashes[k];
        }
        for (const [ok, rec] of Object.entries(this.state.ownedOutputs)) {
          if (Number(rec.blockHeight) > rollbackTo) delete this.state.ownedOutputs[ok];
        }
        this.state.lastHeight = rollbackTo;
        dirty = true;
        h = rollbackTo;
        continue;
      }

      this.state.blockHashes[h] = hash;
      this.state.lastHeight = h;
      dirty = true;

      let txHashes = Array.isArray(blk?.tx_hashes) ? blk.tx_hashes : [];
      if (txHashes.length === 0 && typeof blk?.json === 'string') {
        try {
          const parsedBlk = JSON.parse(blk.json);
          if (Array.isArray(parsedBlk?.tx_hashes)) txHashes = parsedBlk.tx_hashes;
        } catch {
          txHashes = [];
        }
      }

      if (txHashes.length > 0) {
        const txsResp = await this._postEndpoint('/get_transactions', {
          txs_hashes: txHashes,
          decode_as_json: false,
        });
        const txs = Array.isArray(txsResp?.txs) ? txsResp.txs : [];
        for (const t of txs) {
          if (t?.in_pool === true || t?.double_spend_seen === true) continue;
          const rawHex = String(t?.as_hex || '').trim().toLowerCase();
          if (!rawHex) continue;
          let parsed;
          try {
            parsed = parseRawMoneroTx(rawHex);
          } catch {
            continue;
          }
          const claimedHash = String(t?.tx_hash || '').toLowerCase();
          if (claimedHash && parsed.txid !== claimedHash) continue;

          const outIndices = Array.isArray(t?.output_indices) ? t.output_indices : [];
          const owned = scanMoneroTransactionOutputs({
            rawTxOrParsed: parsed,
            viewPrivKey: this.viewPrivKey,
            spendPubKey: this.spendPubKey,
            subaddressLookup: this.subaddressLookup,
          });
          for (const o of owned) {
            if (o.unlockTime !== undefined && BigInt(o.unlockTime) !== 0n) continue;
            const gIdx = outIndices[o.vout] !== undefined ? String(outIndices[o.vout]) : null;
            const key = `${o.txid}:${o.vout}`;
            this.state.ownedOutputs[key] = {
              txid: o.txid,
              vout: o.vout,
              globalIndex: gIdx,
              amountPiconero: o.amountPiconero.toString(),
              outPubKeyHex: o.outPubKeyHex,
              txPubKeyHex: o.txPubKeyHex,
              subaddrMajor: o.subaddrMajor,
              subaddrMinor: o.subaddrMinor,
              commitmentMaskHex: o.commitmentMaskHex,
              commitmentHex: o.commitmentHex,
              unlockTime: o.unlockTime || '0',
              memo: o.memo,
              blockHeight: h,
            };
          }
        }
      }
    }

    // Prune old blockHash entries (> 200 blocks old) to keep cache compact
    for (const k of Object.keys(this.state.blockHashes)) {
      if (Number(k) < tipHeight - 200) {
        delete this.state.blockHashes[k];
        dirty = true;
      }
    }
    if (dirty) this._saveCache();

    const selfSet = knownSelfChangeKeys instanceof Set ? knownSelfChangeKeys : new Set(knownSelfChangeKeys || []);
    const observations = [];
    for (const rec of Object.values(this.state.ownedOutputs)) {
      const confirmations = Math.max(1, tipHeight - Number(rec.blockHeight) + 1);
      const key = `${rec.txid}:${rec.vout}`;
      if (selfSet.has(key)) {
        if (rec.globalIndex !== null && rec.globalIndex !== undefined) {
          observations.push({
            type: 'xmr_change_matured',
            chain: 'XMR',
            txid: rec.txid,
            vout: rec.vout,
            globalIndex: rec.globalIndex,
            amountAtomic: rec.amountPiconero,
            blockHeight: rec.blockHeight,
            confirmations,
          });
        }
        continue;
      }
      observations.push({
        type: 'l1_deposit',
        chain: 'XMR',
        asset: 'XMR',
        txid: rec.txid,
        vout: rec.vout,
        globalIndex: rec.globalIndex,
        amountAtomic: rec.amountPiconero,
        confirmations,
        blockHeight: rec.blockHeight,
        memo: rec.memo || null,
        senderAddr: null,
        outPubKeyHex: rec.outPubKeyHex,
        txPubKeyHex: rec.txPubKeyHex,
        subaddrMajor: rec.subaddrMajor,
        subaddrMinor: rec.subaddrMinor,
        commitmentMaskHex: rec.commitmentMaskHex,
        commitmentHex: rec.commitmentHex,
        unlockTime: rec.unlockTime || '0',
      });
    }
    return observations;
  }

  async buildDecoyRings(inputs, prfSeed32, ringSize = XMR_DEFAULT_RING_SIZE) {
    let cachedHistogramUnlocked = null;
    const getSmallChainUnlockedCount = async () => {
      if (cachedHistogramUnlocked !== null) return cachedHistogramUnlocked;
      try {
        const hist = await this._jsonRpc('get_output_histogram', {
          amounts: [0],
          min_count: 0,
          max_count: 0,
          unlocked: true,
          recent_cutoff: 0,
        });
        const entry = Array.isArray(hist?.histogram) ? hist.histogram[0] : null;
        cachedHistogramUnlocked = BigInt(Number(entry?.unlocked_instances || entry?.total_instances || 0));
      } catch {
        cachedHistogramUnlocked = 0n;
      }
      return cachedHistogramUnlocked;
    };

    const ringsByInputKey = {};
    for (let idx = 0; idx < inputs.length; idx++) {
      const inp = inputs[idx];
      const realIdx = BigInt(inp.globalIndex);
      const chosenSet = new Set([realIdx.toString()]);
      const decoyIndices = [];

      // On Mainnet/Stagenet (millions of RingCT outputs), derive the decoy pool upper bound
      // strictly from the consensus-agreed input globalIndex (`realIdx - 5000n`, >60 blocks old)
      // so every BFT node samples bit-identical, unlocked decoys even if a new block lands mid-round.
      const poolUpper = realIdx >= 20000n ? realIdx - 5000n : await getSmallChainUnlockedCount();

      if (poolUpper >= BigInt(ringSize + 4)) {
        let ctr = 0;
        if (poolUpper >= 1_000_000n && ringSize === XMR_DEFAULT_RING_SIZE) {
          // Monero v0.18 `tx_sanity_check.cpp` compliant 3-tier age-skewed distribution:
          // first 15 candidates are 9 recent + 4 medium + 2 historical, followed by 9 backups
          // (6 recent + 3 medium) in case any historical output is locked.
          const recentSpan = poolUpper / 10n < 500_000n ? poolUpper / 10n : 500_000n;
          const tierRecent = [poolUpper - recentSpan, poolUpper];
          const tierMed = [(poolUpper * 70n) / 100n, poolUpper - recentSpan];
          const tierHist = [(poolUpper * 15n) / 100n, (poolUpper * 70n) / 100n];
          const buckets = [
            ...Array(9).fill(tierRecent),
            ...Array(4).fill(tierMed),
            ...Array(2).fill(tierHist),
            ...Array(6).fill(tierRecent),
            ...Array(3).fill(tierMed),
          ];
          for (const [lo, hi] of buckets) {
            const span = hi - lo;
            if (span <= 1n) continue;
            for (let tries = 0; tries < 32; tries++) {
              const h = crypto
                .createHmac('sha256', prfSeed32)
                .update(`decoy:${inp.key}:${ctr++}`)
                .digest();
              const candBig = lo + (h.readBigUInt64LE(0) % span);
              const candStr = candBig.toString();
              if (!chosenSet.has(candStr)) {
                chosenSet.add(candStr);
                decoyIndices.push(Number(candBig));
                break;
              }
            }
          }
        } else {
          const maxDistinct = poolUpper > 100000n ? 24 : Number(poolUpper) - 1;
          const candidateBatch = Math.min(maxDistinct, Math.max(ringSize - 1, Math.min(24, maxDistinct)));
          while (decoyIndices.length < candidateBatch && ctr < 500) {
            const h = crypto
              .createHmac('sha256', prfSeed32)
              .update(`decoy:${inp.key}:${ctr++}`)
              .digest();
            const randU64 = h.readBigUInt64LE(0);
            const candBig = randU64 % poolUpper;
            const candStr = candBig.toString();
            if (!chosenSet.has(candStr)) {
              chosenSet.add(candStr);
              decoyIndices.push(Number(candBig));
            }
          }
        }
        const outsResp = await this._postEndpoint('/get_outs', {
          outputs: decoyIndices.map((index) => ({ amount: 0, index })),
          get_txid: false,
        });
        const fetched = Array.isArray(outsResp?.outs) ? outsResp.outs : [];
        if (fetched.length === decoyIndices.length) {
          const validDecoys = [];
          for (let i = 0; i < decoyIndices.length && validDecoys.length < ringSize - 1; i++) {
            const f = fetched[i];
            if (
              f &&
              f.unlocked !== false &&
              typeof f.key === 'string' &&
              /^[0-9a-f]{64}$/i.test(f.key) &&
              typeof f.mask === 'string' &&
              /^[0-9a-f]{64}$/i.test(f.mask)
            ) {
              validDecoys.push({
                globalIndex: String(decoyIndices[i]),
                dest: f.key.toLowerCase(),
                mask: f.mask.toLowerCase(),
              });
            }
          }
          if (validDecoys.length === ringSize - 1) {
            const ring = [
              ...validDecoys,
              {
                globalIndex: realIdx.toString(),
                dest: String(inp.outPubKeyHex).toLowerCase(),
                mask: String(inp.commitmentHex).toLowerCase(),
              },
            ];
            ring.sort((a, b) => (BigInt(a.globalIndex) < BigInt(b.globalIndex) ? -1 : 1));
            ringsByInputKey[inp.key] = ring;
            continue;
          }
        }
      }

      // Deterministic fallback decoys if daemon histogram is small/unavailable (unit/sim)
      ringsByInputKey[inp.key] = buildDeterministicFallbackRing(inp, prfSeed32, ringSize);
    }
    return ringsByInputKey;
  }

  async broadcastTx(rawHex, expectedTxid = null) {
    let lastErr = 'monero_broadcast_failed';
    let acceptedCount = 0;
    let duplicateSeen = false;
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}/send_raw_transaction`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tx_as_hex: rawHex, do_not_relay: false }),
          timeoutMs: Math.max(this.timeoutMs, 10000),
        });
        const parsed = JSON.parse(res.text || '{}');
        if (
          res.statusCode === 200 &&
          parsed.status === 'OK' &&
          !parsed.double_spend &&
          !parsed.invalid_input &&
          !parsed.invalid_output &&
          !parsed.fee_too_low &&
          !parsed.not_rct &&
          !parsed.sanity_check_failed
        ) {
          acceptedCount++;
          if (acceptedCount >= 2) break;
          continue;
        }
        const reason = String(parsed.reason || parsed.status || res.text).toLowerCase();
        if (reason.includes('already')) {
          duplicateSeen = true;
          continue;
        }
        lastErr = `monerod send_raw_transaction rejected (${base}): ${parsed.reason || (parsed.double_spend ? 'double_spend' : parsed.status || res.statusCode)}`;
      } catch (err) {
        lastErr = err.message;
      }
    }
    if (acceptedCount > 0) return { ok: true, txid: expectedTxid };
    if (duplicateSeen) return { ok: true, txid: expectedTxid, duplicate: true };
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'XMR') return null;
    if (!claim.txKeyNonceHex && !claim.txKeyPrivHex) return null;

    const txid = normalizeChainTxid('XMR', claim.txid);
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const requiredConfs = getRequiredConfirmations(config, 'XMR', requiredAmt);

    const info = await this._jsonRpc('get_info', {});
    const tipHeight = Number(info?.height ?? 0) - 1;
    if (!Number.isInteger(tipHeight) || tipHeight < 0) return null;

    const txsResp = await this._postEndpoint('/get_transactions', {
      txs_hashes: [txid],
      decode_as_json: false,
    });
    const t = (Array.isArray(txsResp?.txs) ? txsResp.txs : []).find(
      (row) => String(row?.tx_hash || '').toLowerCase() === txid
    );
    if (!t || t.in_pool === true || t.double_spend_seen === true || !t.as_hex) return null;

    const h = Number(t.block_height);
    if (!Number.isInteger(h) || h < 0) return null;
    const confs = Math.max(1, tipHeight - h + 1);
    if (confs < requiredConfs) return null;

    const check = verifyMoneroDirectDelivery({
      rawTxOrParsed: String(t.as_hex).trim().toLowerCase(),
      destAddress: intent.destAddr,
      minAmountPiconero: requiredAmt,
      txKeyPrivHex: claim.txKeyPrivHex || null,
      txKeyNonceHex: claim.txKeyNonceHex || null,
      intentId: intent.id,
      vout: claim.vout,
    });
    if (!check.ok || check.txid !== txid) return null;

    // For raw txKeyPrivHex (external monero-wallet-rpc without intent-bound nonce), enforce block timestamp freshness!
    if (!check.intentBound) {
      const hdr = await this._jsonRpc('get_block_header_by_height', { height: h });
      const blkTsMs = Number(hdr?.block_header?.timestamp || 0) * 1000;
      const minTsMs = Math.max(0, Number(intent.createdTimestampMs || 0) - 120000);
      if (blkTsMs < minTsMs) return null;
    }

    return {
      verified: true,
      txid: check.txid,
      vout: Number(check.vout),
      amountAtomic: check.amountPiconero.toString(),
    };
  }
}

function buildDeterministicFallbackRing(inp, prfSeed32, ringSize = XMR_DEFAULT_RING_SIZE) {
  const realIdx = BigInt(inp.globalIndex ?? 1000);
  const ring = [
    {
      globalIndex: realIdx.toString(),
      dest: String(inp.outPubKeyHex).toLowerCase(),
      mask: String(inp.commitmentHex).toLowerCase(),
    },
  ];
  const used = new Set([realIdx.toString()]);
  let cand = realIdx > BigInt(ringSize * 4) ? realIdx - BigInt(ringSize * 3) : 1n;
  for (let i = 0; ring.length < ringSize; i++) {
    while (used.has(cand.toString())) cand += 1n;
    used.add(cand.toString());
    const dHash = crypto.createHmac('sha256', prfSeed32).update(`syn-dest:${inp.key}:${i}`).digest();
    const mHash = crypto.createHmac('sha256', prfSeed32).update(`syn-mask:${inp.key}:${i}`).digest();
    ring.push({
      globalIndex: cand.toString(),
      dest: pointToBytes(hashToEc(dHash)).toString('hex'),
      mask: pointToBytes(hashToEc(mHash)).toString('hex'),
    });
    cand += 3n;
  }
  ring.sort((a, b) => (BigInt(a.globalIndex) < BigInt(b.globalIndex) ? -1 : 1));
  return ring;
}

// ---------------------------------------------------------------------------
// 4. Live SuperDex Multi-Chain Bridge (Per-Node Local Daemons + NPL BFT Voting)
// ---------------------------------------------------------------------------
class SuperDexLiveBridge {
  constructor({ keyDir, cacheDir = null, rpcConfig = {}, frostFaultMode = null, timeoutMs = 4000 } = {}) {
    this.keyDir = keyDir;
    this.cacheDir = cacheDir || keyDir;
    this.rpcConfig = rpcConfig;
    this.frostFaultMode = frostFaultMode;
    this.timeoutMs = timeoutMs;
    this.keys = null;
    this.adapters = {};
    this.blameFile = path.join(this.keyDir, 'pending-blame.json');
    this.journalFile = path.join(this.cacheDir, 'broadcast-journal.json');
  }

  _readBroadcastJournal() {
    if (!fs.existsSync(this.journalFile)) return {};
    try {
      const parsed = JSON.parse(fs.readFileSync(this.journalFile, 'utf8'));
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }

  _recordBroadcastJournal(intentId, entry) {
    try {
      fs.mkdirSync(this.cacheDir, { recursive: true });
      const journal = this._readBroadcastJournal();
      journal[intentId] = { ...entry, recordedAtMs: Date.now() };
      const keys = Object.keys(journal);
      if (keys.length > 500) {
        keys.sort((a, b) => Number(journal[a]?.recordedAtMs || 0) - Number(journal[b]?.recordedAtMs || 0));
        while (keys.length > 500) delete journal[keys.shift()];
      }
      const tmp = `${this.journalFile}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(journal), { mode: 0o600 });
      fs.renameSync(tmp, this.journalFile);
    } catch {
      // best effort local journal write
    }
  }

  _initAdapters(vaultAddresses, btcScriptPubKeyHex, adaAddressHex = null, ltcScriptPubKeyHex = null, config = null) {
    if (this.rpcConfig.btc?.rpcUrl && btcScriptPubKeyHex && !this.adapters.btc) {
      this.adapters.btc = new BitcoindRpcAdapter({
        ...this.rpcConfig.btc,
        chain: 'BTC',
        asset: 'BTC',
        vaultScriptPubKeyHex: btcScriptPubKeyHex,
        indexFilePath: path.join(this.cacheDir, 'btc-utxo-index.json'),
        timeoutMs: this.timeoutMs,
      });
    } else if (
      (this.rpcConfig.btc?.esploraUrl || (Array.isArray(this.rpcConfig.btc?.esploraUrls) && this.rpcConfig.btc.esploraUrls.length > 0)) &&
      vaultAddresses.BTC &&
      btcScriptPubKeyHex &&
      !this.adapters.btc
    ) {
      this.adapters.btc = new BitcoinEsploraBinaryAdapter({
        ...this.rpcConfig.btc,
        chain: 'BTC',
        asset: 'BTC',
        vaultAddress: vaultAddresses.BTC,
        vaultScriptPubKeyHex: btcScriptPubKeyHex,
        indexFilePath: path.join(this.cacheDir, 'btc-esplora-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    const effLtcSpk = ltcScriptPubKeyHex || btcScriptPubKeyHex;
    if (this.rpcConfig.ltc?.rpcUrl && effLtcSpk && !this.adapters.ltc) {
      this.adapters.ltc = new BitcoindRpcAdapter({
        ...this.rpcConfig.ltc,
        chain: 'LTC',
        asset: 'LTC',
        vaultScriptPubKeyHex: effLtcSpk,
        indexFilePath: path.join(this.cacheDir, 'ltc-utxo-index.json'),
        timeoutMs: this.timeoutMs,
      });
    } else if (
      (this.rpcConfig.ltc?.esploraUrl || (Array.isArray(this.rpcConfig.ltc?.esploraUrls) && this.rpcConfig.ltc.esploraUrls.length > 0)) &&
      vaultAddresses.LTC &&
      effLtcSpk &&
      !this.adapters.ltc
    ) {
      this.adapters.ltc = new BitcoinEsploraBinaryAdapter({
        ...this.rpcConfig.ltc,
        chain: 'LTC',
        asset: 'LTC',
        vaultAddress: vaultAddresses.LTC,
        vaultScriptPubKeyHex: effLtcSpk,
        indexFilePath: path.join(this.cacheDir, 'ltc-esplora-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.xah?.rpcUrl || this.rpcConfig.xah?.rpcUrls?.length) && vaultAddresses.XAH && !this.adapters.xah) {
      this.adapters.xah = new XrplRpcAdapter({
        chain: 'XAH',
        rpcUrl: this.rpcConfig.xah.rpcUrl,
        rpcUrls: this.rpcConfig.xah.rpcUrls,
        vaultAccount: vaultAddresses.XAH,
        config,
        cacheDir: this.cacheDir,
        startLedger: this.rpcConfig.xah.startLedger ?? null,
        timeoutMs: this.timeoutMs,
      });
    }
    if ((this.rpcConfig.xrp?.rpcUrl || this.rpcConfig.xrp?.rpcUrls?.length) && vaultAddresses.XRP && !this.adapters.xrp) {
      this.adapters.xrp = new XrplRpcAdapter({
        chain: 'XRP',
        rpcUrl: this.rpcConfig.xrp.rpcUrl,
        rpcUrls: this.rpcConfig.xrp.rpcUrls,
        vaultAccount: vaultAddresses.XRP,
        config,
        cacheDir: this.cacheDir,
        startLedger: this.rpcConfig.xrp.startLedger ?? null,
        timeoutMs: this.timeoutMs,
      });
    }
    if ((this.rpcConfig.xlm?.horizonUrl || this.rpcConfig.xlm?.horizonUrls?.length) && vaultAddresses.XLM && !this.adapters.xlm) {
      this.adapters.xlm = new StellarHorizonAdapter({
        horizonUrl: this.rpcConfig.xlm.horizonUrl,
        horizonUrls: this.rpcConfig.xlm.horizonUrls,
        vaultAccount: vaultAddresses.XLM,
        config,
        networkPassphrase: this.rpcConfig.xlm.networkPassphrase,
        cacheDir: this.cacheDir,
        startCursor: this.rpcConfig.xlm.startCursor ?? null,
        timeoutMs: this.timeoutMs,
      });
    }
    if (
      (this.rpcConfig.ada?.koiosUrl || (Array.isArray(this.rpcConfig.ada?.koiosUrls) && this.rpcConfig.ada.koiosUrls.length > 0)) &&
      vaultAddresses.ADA &&
      adaAddressHex &&
      !this.adapters.ada
    ) {
      this.adapters.ada = new CardanoKoiosBinaryAdapter({
        ...this.rpcConfig.ada,
        vaultAddress: vaultAddresses.ADA,
        vaultAddressHex: adaAddressHex,
        indexFilePath: path.join(this.cacheDir, 'ada-koios-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.sol?.rpcUrl || this.rpcConfig.sol?.rpcUrls?.length) && vaultAddresses.SOL && !this.adapters.sol) {
      this.adapters.sol = new SolanaRpcAdapter({
        ...this.rpcConfig.sol,
        vaultAddress: vaultAddresses.SOL,
        config,
        indexFilePath: path.join(this.cacheDir, 'sol-rpc-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.algo?.algodUrl || this.rpcConfig.algo?.algodUrls?.length) && vaultAddresses.ALGO && !this.adapters.algo) {
      this.adapters.algo = new AlgorandRpcAdapter({
        ...this.rpcConfig.algo,
        vaultAddress: vaultAddresses.ALGO,
        config,
        indexFilePath: path.join(this.cacheDir, 'algo-rpc-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.near?.rpcUrl || this.rpcConfig.near?.rpcUrls?.length) && vaultAddresses.NEAR && !this.adapters.near) {
      this.adapters.near = new NearRpcAdapter({
        ...this.rpcConfig.near,
        vaultAddress: vaultAddresses.NEAR,
        config,
        indexFilePath: path.join(this.cacheDir, 'near-rpc-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if (
      (this.rpcConfig.xmr?.rpcUrl || this.rpcConfig.xmr?.rpcUrls?.length) &&
      this.keys?.edPkg?.groupPubKey &&
      this.keys?.xmrViewPrivHex &&
      !this.adapters.xmr
    ) {
      this.adapters.xmr = new MoneroDaemonRpcAdapter({
        ...this.rpcConfig.xmr,
        spendPubKeyHex: Buffer.from(this.keys.edPkg.groupPubKey).toString('hex'),
        viewPrivKeyHex: this.keys.xmrViewPrivHex,
        maxSubaddrMinor: Number(config?.xmrSubaddressPoolSize ?? 128),
        indexFilePath: path.join(this.cacheDir, 'xmr-monerod-cache.json'),
        timeoutMs: Number(this.rpcConfig.xmr?.timeoutMs ?? Math.max(this.timeoutMs, 6000)),
      });
    }
    if ((this.rpcConfig.zec?.rpcUrl || this.rpcConfig.zec?.blockchairUrls?.length) && !this.adapters.zec) {
      this.adapters.zec = new ZcashDashRpcAdapter({
        chain: 'ZEC',
        ...this.rpcConfig.zec,
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.dash?.rpcUrl || this.rpcConfig.dash?.blockcypherUrls?.length || this.rpcConfig.dash?.insightUrls?.length) && !this.adapters.dash) {
      this.adapters.dash = new ZcashDashRpcAdapter({
        chain: 'DASH',
        ...this.rpcConfig.dash,
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.doge?.rpcUrl || this.rpcConfig.doge?.blockcypherUrls?.length) && !this.adapters.doge) {
      this.adapters.doge = new DogecoinRpcAdapter({
        ...this.rpcConfig.doge,
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    for (const evmChain of ['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR']) {
      const k = evmChain.toLowerCase();
      if ((this.rpcConfig[k]?.rpcUrl || this.rpcConfig[k]?.rpcUrls?.length) && !this.adapters[k]) {
        this.adapters[k] = new EvmRpcAdapter({
          chain: evmChain,
          ...this.rpcConfig[k],
          config,
          timeoutMs: Math.max(this.timeoutMs, 6000),
        });
      }
    }
    if ((this.rpcConfig.vet?.thorUrl || this.rpcConfig.vet?.thorUrls?.length || this.rpcConfig.vet?.rpcUrl) && !this.adapters.vet) {
      this.adapters.vet = new VechainThorAdapter({
        ...this.rpcConfig.vet,
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.atom?.lcdUrl || this.rpcConfig.atom?.lcdUrls?.length || this.rpcConfig.atom?.rpcUrl) && !this.adapters.atom) {
      this.adapters.atom = new CosmosLcdAdapter({
        ...this.rpcConfig.atom,
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.sui?.rpcUrl || this.rpcConfig.sui?.rpcUrls?.length) && !this.adapters.sui) {
      this.adapters.sui = new MoveRpcAdapter({
        chain: 'SUI',
        ...this.rpcConfig.sui,
        vaultAddress: vaultAddresses.SUI || null,
        indexFilePath: path.join(this.cacheDir, 'sui-rpc-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.iota?.rpcUrl || this.rpcConfig.iota?.rpcUrls?.length) && !this.adapters.iota) {
      this.adapters.iota = new MoveRpcAdapter({
        chain: 'IOTA',
        ...this.rpcConfig.iota,
        vaultAddress: vaultAddresses.IOTA || null,
        indexFilePath: path.join(this.cacheDir, 'iota-rpc-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.kas?.apiUrl || this.rpcConfig.kas?.apiUrls?.length || this.rpcConfig.kas?.rpcUrl) && !this.adapters.kas) {
      this.adapters.kas = new KaspaRestAdapter({
        ...this.rpcConfig.kas,
        vaultAddress: vaultAddresses.KAS || null,
        indexFilePath: path.join(this.cacheDir, 'kas-rest-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.dot?.rpcUrl || this.rpcConfig.dot?.rpcUrls?.length || this.rpcConfig.dot?.subscanUrls?.length) && !this.adapters.dot) {
      this.adapters.dot = new PolkadotRpcAdapter({
        ...this.rpcConfig.dot,
        vaultAddress: vaultAddresses.DOT || null,
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if ((this.rpcConfig.xpr?.rpcUrl || this.rpcConfig.xpr?.rpcUrls?.length) && !this.adapters.xpr) {
      this.adapters.xpr = new ProtonAntelopeAdapter({
        ...this.rpcConfig.xpr,
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    const ccUrl = this.rpcConfig.cc?.ledgerApiUrl || process.env.CANTON_LEDGER_API_URL || null;
    if (ccUrl && !this.adapters.cc) {
      this.adapters.cc = new CantonLedgerAdapter({
        ledgerApiUrl: ccUrl,
        authToken: this.rpcConfig.cc?.authToken || process.env.CANTON_LEDGER_JWT || null,
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
  }

  _consumeLocalPendingBlame() {
    if (!fs.existsSync(this.blameFile)) return [];
    try {
      const data = JSON.parse(fs.readFileSync(this.blameFile, 'utf8'));
      fs.unlinkSync(this.blameFile);
      return Array.isArray(data) ? data : [];
    } catch {
      return [];
    }
  }

  _saveLocalPendingBlame(blamedSigners) {
    if (!blamedSigners || blamedSigners.length === 0) return;
    fs.mkdirSync(this.keyDir, { recursive: true, mode: 0o700 });
    const existing = fs.existsSync(this.blameFile)
      ? JSON.parse(fs.readFileSync(this.blameFile, 'utf8'))
      : [];
    const merged = [...existing, ...blamedSigners.map((b) => ({ id: b.id, reason: b.reason }))];
    fs.writeFileSync(this.blameFile, JSON.stringify(merged), { mode: 0o600 });
  }

  async prepareRound(ctx, broker, state, config) {
    const targetUnlLen = Number(config.genesisBootstrap?.targetUnl?.length || 0);
    if (
      state.pendingClusterLock ||
      (state.clusterLockedAtLcl !== undefined && Number(ctx.lclSeqNo) <= Number(state.clusterLockedAtLcl)) ||
      (targetUnlLen > 1 && broker.members.length < targetUnlLen)
    ) {
      return { vaultInit: null, nplObservationMessages: [], frostBlamedNodes: [] };
    }

    if (config?.safeEnclave?.requireKek) {
      let kekCheck = null;
      try {
        kekCheck = loadEnclaveKek({ ...config.safeEnclave, requireKek: false });
      } catch {
        kekCheck = null;
      }
      if (!kekCheck) {
        return { vaultInit: null, nplObservationMessages: [], frostBlamedNodes: [], enclaveLocked: true };
      }
      kekCheck.fill(0);
    }

    const keys = await ensureClusterFrostKeys({
      ctx,
      broker,
      keyDir: this.keyDir,
      config,
      sealedVaultAddresses: state?.vaultAddresses || null,
      timeoutMs: this.timeoutMs,
    });
    this.keys = keys;

    let vaultInit = null;
    if (keys.ready) {
      this._initAdapters(keys.vaultAddresses, keys.btcScriptPubKeyHex, keys.adaAddressHex, keys.ltcScriptPubKeyHex, config);
      if (
        !state.vaultAddresses?.BTC ||
        state.vaultAddresses.BTC !== keys.vaultAddresses.BTC ||
        !state.vaultAddresses?.LTC ||
        state.vaultAddresses.LTC !== keys.vaultAddresses.LTC ||
        !state.vaultAddresses?.XMR ||
        state.vaultAddresses.XMR !== keys.vaultAddresses.XMR ||
        Object.keys(state.xmrSubaddressPool || {}).length === 0 ||
        !state.vaultAddresses?.SOL ||
        state.vaultAddresses.SOL !== keys.vaultAddresses.SOL ||
        !state.vaultAddresses?.ALGO ||
        state.vaultAddresses.ALGO !== keys.vaultAddresses.ALGO ||
        !state.vaultAddresses?.NEAR ||
        state.vaultAddresses.NEAR !== keys.vaultAddresses.NEAR ||
        !state.vaultAddresses?.ADA ||
        state.vaultAddresses.ADA !== keys.vaultAddresses.ADA ||
        !state.vaultAddresses?.KAS ||
        state.vaultAddresses.KAS !== keys.vaultAddresses.KAS ||
        !state.vaultAddresses?.SUI ||
        state.vaultAddresses.SUI !== keys.vaultAddresses.SUI ||
        !state.vaultAddresses?.IOTA ||
        state.vaultAddresses.IOTA !== keys.vaultAddresses.IOTA ||
        !state.vaultAddresses?.DOT ||
        state.vaultAddresses.DOT !== keys.vaultAddresses.DOT ||
        !state.vaultAdaAddressHex ||
        !state.signerList
      ) {
        vaultInit = {
          vaultAddresses: keys.vaultAddresses,
          vaultScriptPubKeyHex: keys.btcScriptPubKeyHex,
          vaultLtcScriptPubKeyHex: keys.ltcScriptPubKeyHex || keys.btcScriptPubKeyHex,
          vaultKasScriptPubKeyHex: keys.kasScriptPubKeyHex || null,
          vaultAdaAddressHex: keys.adaAddressHex || null,
          xmrSubaddressPool: keys.xmrSubaddressPool || {},
          signerList: keys.signerList || null,
        };
      }
    }

    // Poll enabled local L1 daemons (never let one unreachable daemon hang the round)
    const localObs = [];
    const pollTasks = [];
    const pollEvery = Math.max(1, Number(this.rpcConfig.pollEveryRounds ?? 1));
    const shouldPoll = Number(ctx.lclSeqNo) % pollEvery === 0;
    const rpcDiag = {
      lclSeqNo: Number(ctx.lclSeqNo || 0),
      updatedAtMs: Date.now(),
      chains: {},
      directVerify: { pendingCount: 0, verifiedCount: 0, lastError: null },
    };
    const safeDiagErr = (err) => String(err?.message || err || 'unknown_error').slice(0, 140);

    if (shouldPoll && this.adapters.btc) {
      pollTasks.push(this.adapters.btc.syncAndObserve().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.ltc) {
      pollTasks.push(this.adapters.ltc.syncAndObserve().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.xah) {
      pollTasks.push(
        this.adapters.xah
          .observeDeposits()
          .then((o) => {
            localObs.push(...o);
            rpcDiag.chains.XAH = { ok: true, lastLedger: this.adapters.xah.lastLedger, obsCount: o.length };
          })
          .catch((err) => {
            rpcDiag.chains.XAH = { ok: false, lastLedger: this.adapters.xah.lastLedger, error: safeDiagErr(err) };
          })
      );
    }
    if (shouldPoll && this.adapters.xrp) {
      pollTasks.push(
        this.adapters.xrp
          .observeDeposits()
          .then((o) => {
            localObs.push(...o);
            rpcDiag.chains.XRP = { ok: true, lastLedger: this.adapters.xrp.lastLedger, obsCount: o.length };
          })
          .catch((err) => {
            rpcDiag.chains.XRP = { ok: false, lastLedger: this.adapters.xrp.lastLedger, error: safeDiagErr(err) };
          })
      );
    }
    if (shouldPoll && this.adapters.xlm) {
      pollTasks.push(this.adapters.xlm.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.ada) {
      pollTasks.push(this.adapters.ada.syncAndObserve().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.sol) {
      pollTasks.push(this.adapters.sol.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.algo) {
      pollTasks.push(this.adapters.algo.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.near) {
      pollTasks.push(this.adapters.near.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.kas && typeof this.adapters.kas.observeDeposits === 'function') {
      pollTasks.push(this.adapters.kas.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.sui && typeof this.adapters.sui.observeDeposits === 'function') {
      pollTasks.push(this.adapters.sui.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.iota && typeof this.adapters.iota.observeDeposits === 'function') {
      pollTasks.push(this.adapters.iota.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.dot && typeof this.adapters.dot.observeDeposits === 'function') {
      pollTasks.push(this.adapters.dot.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.xmr) {
      const pendingChangeKeys = new Set(
        Object.values(state.xmrOutputs || {})
          .filter((u) => u && u.status === 'awaiting_maturity')
          .map((u) => u.key)
      );
      pollTasks.push(
        this.adapters.xmr
          .syncAndObserve(pendingChangeKeys)
          .then((o) => {
            localObs.push(...o);
            rpcDiag.chains.XMR = { ok: true, lastHeight: this.adapters.xmr.state?.lastHeight ?? -1, obsCount: o.length };
          })
          .catch((err) => {
            rpcDiag.chains.XMR = { ok: false, lastHeight: this.adapters.xmr.state?.lastHeight ?? -1, error: safeDiagErr(err) };
          })
      );
    }

    // Verify submitted JIT RFQ Direct-Delivery claims & Bonded-Inbound claims across ALL 27 L1 chains!
    const adapterByChain = {
      BTC: this.adapters.btc,
      LTC: this.adapters.ltc,
      XMR: this.adapters.xmr,
      ZEC: this.adapters.zec,
      DASH: this.adapters.dash,
      DOGE: this.adapters.doge,
      SOL: this.adapters.sol,
      ALGO: this.adapters.algo,
      NEAR: this.adapters.near,
      ADA: this.adapters.ada,
      NIGHT: this.adapters.ada,
      XRP: this.adapters.xrp,
      XAH: this.adapters.xah,
      XLM: this.adapters.xlm,
      ETH: this.adapters.eth,
      AVAX: this.adapters.avax,
      FLR: this.adapters.flr,
      XDC: this.adapters.xdc,
      HBAR: this.adapters.hbar,
      VET: this.adapters.vet,
      SUI: this.adapters.sui,
      IOTA: this.adapters.iota,
      ATOM: this.adapters.atom,
      DOT: this.adapters.dot,
      KAS: this.adapters.kas,
      XPR: this.adapters.xpr,
      CC: this.adapters.cc,
    };
    const pendingInboundClaims = Object.values(state.rfqIntents || {})
      .filter((i) => i && i.status === 'awaiting_inbound' && i.fundedFromSolverInbound && i.inboundClaim?.txid)
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    for (const intent of pendingInboundClaims) {
      const adapter = adapterByChain[intent.inputChain];
      if (!adapter || typeof adapter.verifyDirectDelivery !== 'function') continue;
      const syntheticInboundIntent = {
        id: intent.id,
        destChain: intent.inputChain,
        outputAsset: intent.inputAsset,
        destAddr: intent.inboundDepositAddr,
        promisedAmountOut: intent.amountIn,
        minAmountOut: intent.amountIn,
        expectedMemoOverride: intent.expectedInboundMemo,
        requireExactMemo: true,
        deliveryClaim: intent.inboundClaim,
        solverSourceAddr: null,
        createdTimestampMs: intent.createdTimestampMs,
      };
      pollTasks.push(
        adapter
          .verifyDirectDelivery(syntheticInboundIntent, config)
          .then((res) => {
            if (res && res.verified === true) {
              localObs.push({
                type: 'rfq_inbound_verified',
                intentId: intent.id,
                inputChain: intent.inputChain,
                asset: intent.inputAsset,
                txid: normalizeChainTxid(intent.inputChain, res.txid),
                vout: Number(res.vout ?? 0),
                amountAtomic: String(res.amountAtomic),
              });
            }
          })
          .catch((err) => {
            rpcDiag.directVerify.lastError = safeDiagErr(err);
          })
      );
    }
    const pendingDirectClaims = Object.values(state.rfqIntents || {})
      .filter((i) => i && i.status === 'delivery_submitted' && i.deliveryClaim?.txid)
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    rpcDiag.directVerify.pendingCount = pendingDirectClaims.length;
    for (const intent of pendingDirectClaims) {
      const adapter = adapterByChain[intent.destChain];
      if (!adapter || typeof adapter.verifyDirectDelivery !== 'function') continue;
      pollTasks.push(
        adapter
          .verifyDirectDelivery(intent, config)
          .then((res) => {
            if (res && res.verified === true) {
              rpcDiag.directVerify.verifiedCount += 1;
              localObs.push({
                type: 'rfq_delivery_verified',
                intentId: intent.id,
                destChain: intent.destChain,
                asset: intent.outputAsset,
                txid: normalizeChainTxid(intent.destChain, res.txid),
                vout: Number(res.vout ?? 0),
                destAddr: intent.destAddr,
                amountAtomic: String(res.amountAtomic),
              });
            } else if (res && res.pendingSeen === true && res.txid) {
              localObs.push({
                type: 'rfq_delivery_seen',
                intentId: intent.id,
                destChain: intent.destChain,
                txid: normalizeChainTxid(intent.destChain, res.txid),
                confirmations: Number(res.confirmations ?? 0),
              });
            }
          })
          .catch((err) => {
            rpcDiag.directVerify.lastError = safeDiagErr(err);
          })
      );
    }
    await Promise.all(pollTasks);

    try {
      fs.mkdirSync(this.cacheDir, { recursive: true });
      const diagFile = path.join(this.cacheDir, 'rpc-diag.json');
      const tmpDiag = `${diagFile}.${process.pid}.tmp`;
      fs.writeFileSync(tmpDiag, JSON.stringify(rpcDiag));
      fs.renameSync(tmpDiag, diagFile);
    } catch {
      // non-fatal diagnostic write
    }

    const localBlame = this._consumeLocalPendingBlame();

    const threshold = Number(config.quorumThreshold ?? Math.max(2, Math.ceil((2 * broker.members.length) / 3)));

    // Exchange local observations + blame over private NPL so all nodes tally identically
    const votes = await broker.vote(
      `obs-${ctx.lclSeqNo}`,
      { observations: localObs, blamed: localBlame },
      { expected: broker.members.length, quorum: threshold, timeoutMs: this.timeoutMs }
    );
    const nplObservationMessages = votes.map((v) => ({
      senderPubKeyHex: v.sender,
      observations: Array.isArray(v.data?.observations) ? v.data.observations : [],
    }));

    // BFT-agree on FROST blame strikes before feeding them into deterministic state!
    const blameVotes = votes.map((v) => ({ sender: v.sender, data: v.data?.blamed || [] }));
    const agreedBlame = bftAgree(blameVotes, threshold);

    return {
      vaultInit,
      nplObservationMessages,
      frostBlamedNodes: agreedBlame.agreed ? agreedBlame.value : [],
    };
  }

  async submitIntents(ctx, broker, intents, state, config) {
    if (!intents || intents.length === 0 || !this.keys?.ready) return [];
    const threshold = Number(config.quorumThreshold ?? Math.max(2, Math.ceil((2 * broker.members.length) / 3)));
    const localResults = [];
    const broadcastJournal = this._readBroadcastJournal();

    for (const intent of intents) {
      try {
      // Idempotent anti-repeat-payout guard: if this exact intent.id was already signed & persisted
      // before a crash/watchdog kill, NEVER re-fetch a new sequence/blockhash or re-sign a second tx!
      const priorJournal = broadcastJournal[intent.id];
      if (priorJournal && priorJournal.txid) {
        try {
          if (priorJournal.signedRaw) {
            if ((intent.type === 'btc_taproot_payout' || intent.type === 'btc_taproot_sweep') && this.adapters.btc) {
              await this.adapters.btc.broadcastTx(priorJournal.signedRaw).catch(() => {});
            } else if ((intent.type === 'ltc_taproot_payout' || intent.type === 'ltc_taproot_sweep') && this.adapters.ltc) {
              await this.adapters.ltc.broadcastTx(priorJournal.signedRaw).catch(() => {});
            } else if (
              (intent.type === 'xrpl_payment' || intent.type === 'xahau_payment' || intent.type === 'xahau_remit' ||
                intent.type === 'xahau_lease_extend' || intent.type === 'xahau_paychannel_claim' || intent.type === 'xrpl_paychannel_claim')
            ) {
              const ad = intent.chain === 'XAH' ? this.adapters.xah : this.adapters.xrp;
              if (ad) await ad.submitMultiSigned(priorJournal.signedRaw, priorJournal.txid).catch(() => {});
            } else if (intent.type === 'stellar_payment' && this.adapters.xlm) {
              await this.adapters.xlm.submitEnvelope(Buffer.from(priorJournal.signedRaw, 'base64'), priorJournal.txid).catch(() => {});
            } else if ((intent.type === 'ada_frost_payout' || intent.type === 'ada_frost_sweep') && this.adapters.ada) {
              await this.adapters.ada.broadcastTx(Buffer.from(priorJournal.signedRaw, 'hex'), priorJournal.txid).catch(() => {});
            } else if (intent.type === 'solana_payment' && this.adapters.sol) {
              await this.adapters.sol.broadcastTx(priorJournal.signedRaw, priorJournal.txid).catch(() => {});
            } else if (intent.type === 'algorand_payment' && this.adapters.algo) {
              await this.adapters.algo.broadcastTx(Buffer.from(priorJournal.signedRaw, 'base64'), priorJournal.txid).catch(() => {});
            } else if (intent.type === 'near_payment' && this.adapters.near) {
              await this.adapters.near.broadcastTx(priorJournal.signedRaw, priorJournal.txid).catch(() => {});
            } else if ((intent.type === 'xmr_frost_payout' || intent.type === 'xmr_frost_sweep') && this.adapters.xmr) {
              await this.adapters.xmr.broadcastTx(priorJournal.signedRaw, priorJournal.txid).catch(() => {});
            } else if ((intent.type === 'kas_frost_payout' || intent.type === 'kas_frost_sweep') && this.adapters.kas) {
              await this.adapters.kas.broadcastTx(priorJournal.signedRaw, priorJournal.txid).catch(() => {});
            } else if (intent.type === 'sui_payment' && this.adapters.sui) {
              await this.adapters.sui.broadcastTx(JSON.parse(priorJournal.signedRaw), priorJournal.txid).catch(() => {});
            } else if (intent.type === 'iota_payment' && this.adapters.iota) {
              await this.adapters.iota.broadcastTx(JSON.parse(priorJournal.signedRaw), priorJournal.txid).catch(() => {});
            } else if (intent.type === 'dot_payment' && this.adapters.dot) {
              await this.adapters.dot.broadcastTx(priorJournal.signedRaw, priorJournal.txid).catch(() => {});
            }
          }
        } catch {
          // Best-effort idempotent re-submission of identical already-signed bytes
        }
        localResults.push({
          intentId: intent.id,
          type: intent.type,
          status: 'submitted',
          txid: priorJournal.txid,
          error: null,
          ...(intent.inputs ? { inputs: intent.inputs } : {}),
          ...(intent.outputs ? { outputs: intent.outputs } : {}),
          ...(priorJournal.outputMeta ? { outputMeta: priorJournal.outputMeta } : {}),
        });
        continue;
      }

      if (
        intent.type === 'btc_taproot_payout' ||
        intent.type === 'btc_taproot_sweep' ||
        intent.type === 'ltc_taproot_payout' ||
        intent.type === 'ltc_taproot_sweep'
      ) {
        const isLtc = intent.type.startsWith('ltc_');
        const taprootAdapter = isLtc ? this.adapters.ltc : this.adapters.btc;
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        const inputs = intent.inputs.map((inp) => ({
          txid: inp.txid,
          vout: inp.vout,
          valueSats: BigInt(inp.valueSats),
          scriptPubKey: Buffer.from(inp.scriptPubKeyHex, 'hex'),
          sequence: 0xfffffffd,
          witness: [],
        }));
        const outputs = intent.outputs.map((out) => ({
          valueSats: BigInt(out.valueSats),
          scriptPubKey: Buffer.from(out.scriptPubKeyHex, 'hex'),
        }));

        let signingFailed = null;
        for (let i = 0; i < inputs.length; i++) {
          const sighash = computeTapSighash({ version: 2, locktime: 0, inputs, outputs, inputIndex: i, hashType: 0x00 });
          const res = await signFrostOverNpl({
            ctx,
            broker,
            curve: 'schnorr',
            keyPkg: this.keys.btcPkg,
            message: sighash,
            lclSeqNo: ctx.lclSeqNo + i,
            quarantinedIds,
            tag: `${ctx.lclSeqNo}-${intent.id}-in${i}`,
            timeoutMs: this.timeoutMs,
            faultMode: this.frostFaultMode,
          });
          if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
          if (!res.ok) {
            signingFailed = res.error;
            break;
          }
          inputs[i].witness = [res.signature];
        }

        if (signingFailed) {
          localResults.push({
            intentId: intent.id,
            type: intent.type,
            status: 'rejected_pre_broadcast',
            error: signingFailed,
            inputs: intent.inputs,
          });
          continue;
        }

        const serialized = serializeSegWitTx({ version: 2, locktime: 0, inputs, outputs });
        this._recordBroadcastJournal(intent.id, { type: intent.type, txid: serialized.txid, signedRaw: serialized.rawHex });
        let status = 'submitted';
        let errMsg = null;
        if (taprootAdapter) {
          const bc = await taprootAdapter.broadcastTx(serialized.rawHex);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({
          intentId: intent.id,
          type: intent.type,
          status,
          txid: serialized.txid,
          error: errMsg,
          inputs: intent.inputs,
          outputs: intent.outputs,
        });
      } else if (
        intent.type === 'xrpl_payment' ||
        intent.type === 'xahau_payment' ||
        intent.type === 'xahau_remit' ||
        intent.type === 'xahau_lease_extend' ||
        intent.type === 'xahau_paychannel_claim' ||
        intent.type === 'xrpl_paychannel_claim'
      ) {
        const isXah = intent.chain === 'XAH';
        const adapter = isXah ? this.adapters.xah : this.adapters.xrp;
        const vaultAccount = isXah ? this.keys.vaultAddresses.XAH : this.keys.vaultAddresses.XRP;
        const masterlessXrplAddr = this.keys.edPkg?.groupPubKey
          ? deriveClassicAddressFromEd25519Pub(this.keys.edPkg.groupPubKey)
          : null;
        const useFrostSingleSig = Boolean(
          config?.masterlessFrostVaults === true &&
          !config?.vaultAccounts?.[intent.chain] &&
          masterlessXrplAddr &&
          vaultAccount === masterlessXrplAddr
        );

        let localSeq = 1;
        if (adapter) {
          try {
            localSeq = (await adapter.getValidatedAccountSeq()).sequence;
          } catch {
            localSeq = 1;
          }
        }
        const seqVotes = await broker.vote(`seq-${ctx.lclSeqNo}-${intent.id}`, localSeq, {
          expected: broker.members.length,
          quorum: threshold,
          timeoutMs: this.timeoutMs,
        });
        const agreedSeq = bftAgree(seqVotes, threshold);
        if (broker.members.length > 1 && !agreedSeq.agreed) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'deferred_metadata_disagreement', error: 'xrpl_sequence_disagreement' });
          continue;
        }
        const seq = agreedSeq.agreed ? agreedSeq.value : localSeq;
        const chainCfg = isXah ? (this.rpcConfig.xah || {}) : (this.rpcConfig.xrp || {});
        const networkId = chainCfg.networkId !== undefined
          ? (chainCfg.networkId || undefined)
          : (isXah ? 21337 : undefined);
        const feeDrops = intent.feeDrops
          ? String(intent.feeDrops)
          : useFrostSingleSig
            ? String(Math.max(12, Number(chainCfg.baseFeeDrops ?? 50)))
            : String(Math.max(12, (1 + threshold) * Number(chainCfg.baseFeeDrops ?? 50)));

        let txFields;
        if (intent.type.endsWith('paychannel_claim')) {
          txFields = buildXrplPayChannelClaim({
            account: vaultAccount,
            channelIdHex: intent.channelIdHex,
            balanceDrops: intent.balanceDrops,
            amountDrops: intent.amountDrops,
            signatureHex: intent.signatureHex,
            publicKeyHex: intent.publicKeyHex,
            feeDrops,
            sequence: seq,
            networkId,
          });
        } else if (intent.type === 'xahau_remit') {
          const remitAmounts = [];
          if (intent.starterXahDrops && BigInt(intent.starterXahDrops) > 0n) {
            remitAmounts.push(String(intent.starterXahDrops));
          }
          remitAmounts.push(
            intent.issuer
              ? {
                  value: formatAtomicToDecimal(
                    BigInt(intent.amount),
                    Number(config?.assets?.[intent.asset]?.decimals ?? 6)
                  ),
                  currency: intent.onChainCode || config?.assets?.[intent.asset]?.onChainCode || intent.asset,
                  issuer: intent.issuer,
                }
              : intent.amount
          );
          txFields = buildXahauRemit({
            account: vaultAccount,
            destination: intent.destAddr || intent.hostAccount,
            amounts: remitAmounts,
            feeDrops,
            sequence: seq,
            networkId,
            memoText: intent.reason || intent.type,
          });
        } else {
          txFields = buildXrplPayment({
            account: vaultAccount,
            destination: intent.destAddr || intent.hostAccount,
            amount: intent.issuer
              ? {
                  value: formatAtomicToDecimal(
                    BigInt(intent.amount),
                    Number(config?.assets?.[intent.asset]?.decimals ?? 6)
                  ),
                  currency: intent.onChainCode || config?.assets?.[intent.asset]?.onChainCode || intent.asset,
                  issuer: intent.issuer,
                }
              : intent.amount,
            feeDrops,
            sequence: seq,
            networkId,
            memoText: intent.reason || intent.type,
          });
        }

        let signedBlobHex = null;
        let signedTxHash = null;
        if (useFrostSingleSig) {
          const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
          const prep = prepareXrplEd25519SingleSign(txFields, this.keys.edPkg.groupPubKey);
          const frostRes = await signFrostOverNpl({
            ctx,
            broker,
            curve: 'ed25519',
            keyPkg: this.keys.edPkg,
            message: prep.payload,
            lclSeqNo: ctx.lclSeqNo,
            quarantinedIds,
            tag: `${ctx.lclSeqNo}-${intent.id}`,
            timeoutMs: this.timeoutMs,
            faultMode: this.frostFaultMode,
          });
          if (frostRes.blamedSigners.length > 0) this._saveLocalPendingBlame(frostRes.blamedSigners);
          if (!frostRes.ok) {
            localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: frostRes.error });
            continue;
          }
          const assembled = assembleXrplEd25519SingleSignedTx(txFields, this.keys.edPkg.groupPubKey, frostRes.signature);
          signedBlobHex = assembled.txBlobHex;
          signedTxHash = assembled.txHash;
        } else {
          const msig = await collectMultiSignOverNpl({
            broker,
            chain: intent.chain,
            txFields,
            l1Signer: this.keys.l1Signer,
            peerL1Signers: this.keys.peerL1Signers,
            threshold,
            tag: `${ctx.lclSeqNo}-${intent.id}`,
            timeoutMs: this.timeoutMs,
          });
          if (!msig.ok) {
            localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: msig.error });
            continue;
          }
          signedBlobHex = msig.txBlobHex;
          signedTxHash = msig.txHash;
        }
        this._recordBroadcastJournal(intent.id, { type: intent.type, txid: signedTxHash, signedRaw: signedBlobHex });
        let status = 'submitted';
        let errMsg = null;
        if (adapter) {
          const sub = await adapter.submitMultiSigned(signedBlobHex, signedTxHash);
          if (!sub.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = sub.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: signedTxHash, error: errMsg });
      } else if (intent.type === 'stellar_payment') {
        const adapter = this.adapters.xlm;
        const passphrase = this.rpcConfig.xlm?.networkPassphrase || 'Public Global Stellar Network ; September 2015';
        const masterlessXlmAddr = this.keys.edPkg?.groupPubKey
          ? encodeStellarPublicKey(this.keys.edPkg.groupPubKey)
          : null;
        const useFrostSingleSig = Boolean(
          config?.masterlessFrostVaults === true &&
          !config?.vaultAccounts?.XLM &&
          masterlessXlmAddr &&
          this.keys.vaultAddresses.XLM === masterlessXlmAddr
        );
        let localSeq = '1';
        if (adapter) {
          try {
            localSeq = (await adapter.getNextSequence()).toString();
          } catch {
            localSeq = '1';
          }
        }
        const seqVotes = await broker.vote(`seq-${ctx.lclSeqNo}-${intent.id}`, localSeq, {
          expected: broker.members.length,
          quorum: threshold,
          timeoutMs: this.timeoutMs,
        });
        const agreedSeq = bftAgree(seqVotes, threshold);
        if (broker.members.length > 1 && !agreedSeq.agreed) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'deferred_metadata_disagreement', error: 'stellar_sequence_disagreement' });
          continue;
        }
        const seq = BigInt(agreedSeq.agreed ? agreedSeq.value : localSeq);

        const txXdr = buildStellarPaymentTx({
          source: this.keys.vaultAddresses.XLM,
          destination: intent.destAddr,
          amountStroops: BigInt(intent.amount),
          asset: intent.issuer
            ? {
                code: intent.onChainCode || config?.assets?.[intent.asset]?.onChainCode || intent.asset,
                issuer: intent.issuer,
              }
            : null,
          feeStroops: useFrostSingleSig ? 200 : Math.max(100, (1 + threshold) * 200),
          sequence: seq,
          memoText: 'SDEX1',
        });

        let envelope = null;
        let txHash = null;
        if (useFrostSingleSig) {
          const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
          const txHashBuf = computeStellarTxHash(txXdr, passphrase);
          const frostRes = await signFrostOverNpl({
            ctx,
            broker,
            curve: 'ed25519',
            keyPkg: this.keys.edPkg,
            message: txHashBuf,
            lclSeqNo: ctx.lclSeqNo,
            quarantinedIds,
            tag: `${ctx.lclSeqNo}-${intent.id}`,
            timeoutMs: this.timeoutMs,
            faultMode: this.frostFaultMode,
          });
          if (frostRes.blamedSigners.length > 0) this._saveLocalPendingBlame(frostRes.blamedSigners);
          if (!frostRes.ok) {
            localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: frostRes.error });
            continue;
          }
          const pub32 = Buffer.from(this.keys.edPkg.groupPubKey);
          envelope = attachStellarSignatures(txXdr, [
            { hint: Buffer.from(pub32.subarray(28, 32)), signature: frostRes.signature },
          ]);
          txHash = txHashBuf.toString('hex');
        } else {
          const msig = await collectMultiSignOverNpl({
            broker,
            chain: 'XLM',
            txXdrBytes: txXdr,
            l1Signer: this.keys.l1Signer,
            peerL1Signers: this.keys.peerL1Signers,
            threshold,
            tag: `${ctx.lclSeqNo}-${intent.id}`,
            networkPassphrase: passphrase,
            timeoutMs: this.timeoutMs,
          });
          if (!msig.ok) {
            localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: msig.error });
            continue;
          }
          envelope = msig.envelope;
          txHash = msig.txHash;
        }
        this._recordBroadcastJournal(intent.id, {
          type: intent.type,
          txid: txHash,
          signedRaw: Buffer.isBuffer(envelope) ? envelope.toString('base64') : null,
        });
        let status = 'submitted';
        let errMsg = null;
        if (adapter) {
          const sub = await adapter.submitEnvelope(envelope, txHash);
          if (!sub.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = sub.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: txHash, error: errMsg });
      } else if (intent.type === 'ada_frost_payout' || intent.type === 'ada_frost_sweep') {
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        const built = buildCardanoTxBodyCbor({
          inputs: intent.inputs,
          outputs: intent.outputs,
          feeLovelace: BigInt(intent.feeLovelace),
        });
        const res = await signFrostOverNpl({
          ctx,
          broker,
          curve: 'ed25519',
          keyPkg: this.keys.edPkg,
          message: built.txBodyHash,
          lclSeqNo: ctx.lclSeqNo,
          quarantinedIds,
          tag: `${ctx.lclSeqNo}-${intent.id}`,
          timeoutMs: this.timeoutMs,
          faultMode: this.frostFaultMode,
        });
        if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
        if (!res.ok) {
          localResults.push({
            intentId: intent.id,
            type: intent.type,
            status: 'rejected_pre_broadcast',
            error: res.error,
            inputs: intent.inputs,
          });
          continue;
        }
        const assembled = assembleSignedCardanoTx({
          txBodyCbor: built.txBodyCbor,
          witnesses: [{ pubKey: this.keys.edPkg.groupPubKey, signature: res.signature }],
        });
        this._recordBroadcastJournal(intent.id, {
          type: intent.type,
          txid: assembled.txid,
          signedRaw: Buffer.from(assembled.rawCbor).toString('hex'),
        });
        let status = 'submitted';
        let errMsg = null;
        if (this.adapters.ada) {
          const bc = await this.adapters.ada.broadcastTx(assembled.rawCbor, assembled.txid);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({
          intentId: intent.id,
          type: intent.type,
          status,
          txid: assembled.txid,
          error: errMsg,
          inputs: intent.inputs,
          outputs: intent.outputs,
        });
      } else if (intent.type === 'solana_payment') {
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        let localBh = '11111111111111111111111111111111';
        if (this.adapters.sol) {
          try {
            localBh = await this.adapters.sol.getLatestFinalizedBlockhash();
          } catch {
            // fallback handled by BFT quorum vote across peers
          }
        }
        const bhVotes = await broker.vote(`sol-bh-${ctx.lclSeqNo}-${intent.id}`, localBh, {
          expected: broker.members.length,
          quorum: threshold,
          timeoutMs: this.timeoutMs,
        });
        const agreedBh = bftAgree(bhVotes, threshold);
        if (broker.members.length > 1 && !agreedBh.agreed) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'deferred_metadata_disagreement', error: 'solana_blockhash_disagreement' });
          continue;
        }
        const recentBlockhash = agreedBh.agreed ? agreedBh.value : localBh;

        const compiled = intent.mint
          ? buildSolanaSplTransferMessage({
              fromPub32: this.keys.edPkg.groupPubKey,
              toOwnerAddress: intent.destAddr,
              mintAddress: intent.mint,
              amountAtomic: BigInt(intent.amount),
              decimals: Number(intent.decimals ?? config?.assets?.[intent.asset]?.decimals ?? 6),
              recentBlockhash,
              tokenProgramId: intent.tokenProgram || SPL_TOKEN_PROGRAM_ID,
              createAtaIdempotent: true,
              memoText: 'SDEX1',
            })
          : buildSolanaSolTransferMessage({
              fromPub32: this.keys.edPkg.groupPubKey,
              toAddress: intent.destAddr,
              lamports: BigInt(intent.amount),
              recentBlockhash,
              memoText: 'SDEX1',
            });

        const res = await signFrostOverNpl({
          ctx,
          broker,
          curve: 'ed25519',
          keyPkg: this.keys.edPkg,
          message: compiled.messageBytes,
          lclSeqNo: ctx.lclSeqNo,
          quarantinedIds,
          tag: `${ctx.lclSeqNo}-${intent.id}`,
          timeoutMs: this.timeoutMs,
          faultMode: this.frostFaultMode,
        });
        if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
        if (!res.ok) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: res.error });
          continue;
        }
        const assembled = assembleSignedSolanaTx({
          messageBytes: compiled.messageBytes,
          signature64: res.signature,
          expectedSignerPub32: this.keys.edPkg.groupPubKey,
        });
        this._recordBroadcastJournal(intent.id, {
          type: intent.type,
          txid: assembled.txid,
          signedRaw: assembled.wireBase64,
        });
        let status = 'submitted';
        let errMsg = null;
        if (this.adapters.sol) {
          const bc = await this.adapters.sol.broadcastTx(assembled.wireBase64, assembled.txid);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: assembled.txid, error: errMsg });
      } else if (intent.type === 'algorand_payment') {
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        let localParams = {
          firstValid: 1,
          lastValid: 1001,
          genesisId: 'mainnet-v1.0',
          genesisHashBase64: Buffer.alloc(32, 1).toString('base64'),
          minFee: 1000,
        };
        if (this.adapters.algo) {
          try {
            localParams = await this.adapters.algo.getSuggestedParams();
          } catch {
            // fallback handled by BFT quorum vote across peers
          }
        }
        const paramVotes = await broker.vote(`algo-p-${ctx.lclSeqNo}-${intent.id}`, localParams, {
          expected: broker.members.length,
          quorum: threshold,
          timeoutMs: this.timeoutMs,
        });
        const agreedParams = bftAgree(paramVotes, threshold);
        if (broker.members.length > 1 && !agreedParams.agreed) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'deferred_metadata_disagreement', error: 'algorand_params_disagreement' });
          continue;
        }
        const params = agreedParams.agreed ? agreedParams.value : localParams;

        const built = intent.asaId !== undefined && intent.asaId !== null
          ? buildAlgorandAssetTransferTx({
              fromAddress: this.keys.vaultAddresses.ALGO,
              toAddress: intent.destAddr,
              assetId: Number(intent.asaId),
              amountAtomic: BigInt(intent.amount),
              feeMicroAlgos: BigInt(Math.max(1000, Number(params.minFee || 1000))),
              firstValid: params.firstValid,
              lastValid: params.lastValid,
              genesisId: params.genesisId,
              genesisHashBase64: params.genesisHashBase64,
              noteText: 'SDEX1',
            })
          : buildAlgorandPayTx({
              fromAddress: this.keys.vaultAddresses.ALGO,
              toAddress: intent.destAddr,
              amountMicroAlgos: BigInt(intent.amount),
              feeMicroAlgos: BigInt(Math.max(1000, Number(params.minFee || 1000))),
              firstValid: params.firstValid,
              lastValid: params.lastValid,
              genesisId: params.genesisId,
              genesisHashBase64: params.genesisHashBase64,
              noteText: 'SDEX1',
            });

        const res = await signFrostOverNpl({
          ctx,
          broker,
          curve: 'ed25519',
          keyPkg: this.keys.edPkg,
          message: built.signingBytes,
          lclSeqNo: ctx.lclSeqNo,
          quarantinedIds,
          tag: `${ctx.lclSeqNo}-${intent.id}`,
          timeoutMs: this.timeoutMs,
          faultMode: this.frostFaultMode,
        });
        if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
        if (!res.ok) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: res.error });
          continue;
        }
        const assembled = assembleSignedAlgorandFrostTx({
          txnMsgpack: built.txnMsgpack,
          signature64: res.signature,
          signerPub32: this.keys.edPkg.groupPubKey,
        });
        this._recordBroadcastJournal(intent.id, {
          type: intent.type,
          txid: assembled.txid,
          signedRaw: Buffer.from(assembled.signedBytes).toString('base64'),
        });
        let status = 'submitted';
        let errMsg = null;
        if (this.adapters.algo) {
          const bc = await this.adapters.algo.broadcastTx(assembled.signedBytes, assembled.txid);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: assembled.txid, error: errMsg });
      } else if (intent.type === 'near_payment') {
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        let localMeta = { nonce: '1', blockHash: '11111111111111111111111111111111' };
        if (this.adapters.near) {
          try {
            localMeta = await this.adapters.near.getAccessKeyNonceAndBlockHash();
          } catch {
            // fallback handled by BFT quorum vote across peers
          }
        }
        const metaVotes = await broker.vote(`near-m-${ctx.lclSeqNo}-${intent.id}`, localMeta, {
          expected: broker.members.length,
          quorum: threshold,
          timeoutMs: this.timeoutMs,
        });
        const agreedMeta = bftAgree(metaVotes, threshold);
        if (broker.members.length > 1 && !agreedMeta.agreed) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'deferred_metadata_disagreement', error: 'near_meta_disagreement' });
          continue;
        }
        const meta = agreedMeta.agreed ? agreedMeta.value : localMeta;

        const built = intent.tokenContract
          ? buildNearFtTransferTx({
              signerPub32: this.keys.edPkg.groupPubKey,
              signerId: this.keys.vaultAddresses.NEAR,
              tokenContractId: intent.tokenContract,
              receiverId: intent.destAddr,
              amountAtomic: BigInt(intent.amount),
              memo: 'SDEX1',
              nonce: BigInt(meta.nonce),
              blockHash: meta.blockHash,
            })
          : buildNearTransferTx({
              signerPub32: this.keys.edPkg.groupPubKey,
              signerId: this.keys.vaultAddresses.NEAR,
              receiverId: intent.destAddr,
              amountYocto: BigInt(intent.amount) * (
                Number(config?.assets?.NEAR?.decimals ?? 8) < 24
                  ? 10n ** BigInt(24 - Number(config?.assets?.NEAR?.decimals ?? 8))
                  : 1n
              ),
              nonce: BigInt(meta.nonce),
              blockHash: meta.blockHash,
            });

        const res = await signFrostOverNpl({
          ctx,
          broker,
          curve: 'ed25519',
          keyPkg: this.keys.edPkg,
          message: built.txHash,
          lclSeqNo: ctx.lclSeqNo,
          quarantinedIds,
          tag: `${ctx.lclSeqNo}-${intent.id}`,
          timeoutMs: this.timeoutMs,
          faultMode: this.frostFaultMode,
        });
        if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
        if (!res.ok) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: res.error });
          continue;
        }
        const assembled = assembleSignedNearTx({
          borshTx: built.borshTx,
          signature64: res.signature,
          signerPub32: this.keys.edPkg.groupPubKey,
        });
        this._recordBroadcastJournal(intent.id, {
          type: intent.type,
          txid: assembled.txid,
          signedRaw: assembled.signedBase64,
        });
        let status = 'submitted';
        let errMsg = null;
        if (this.adapters.near) {
          const bc = await this.adapters.near.broadcastTx(assembled.signedBase64, assembled.txid);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: assembled.txid, error: errMsg });
      } else if (intent.type === 'xmr_frost_payout' || intent.type === 'xmr_frost_sweep') {
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        const xmrNetwork = config.xmrNetwork || (config.btcNetwork && config.btcNetwork !== 'mainnet' ? 'stagenet' : 'mainnet');
        const prfSeed = crypto
          .createHmac('sha256', Buffer.from(this.keys.xmrViewPrivHex, 'hex'))
          .update(`ring-seed:${state.clusterId || 'superdex'}:${ctx.lclSeqNo}:${intent.id}`)
          .digest();

        let localRings = {};
        if (this.adapters.xmr) {
          try {
            localRings = await this.adapters.xmr.buildDecoyRings(intent.inputs, prfSeed, XMR_DEFAULT_RING_SIZE);
          } catch {
            for (const inp of intent.inputs) {
              localRings[inp.key] = buildDeterministicFallbackRing(inp, prfSeed, XMR_DEFAULT_RING_SIZE);
            }
          }
        } else {
          for (const inp of intent.inputs) {
            localRings[inp.key] = buildDeterministicFallbackRing(inp, prfSeed, XMR_DEFAULT_RING_SIZE);
          }
        }

        const ringVotes = await broker.vote(`xmr-rings-${ctx.lclSeqNo}-${intent.id}`, localRings, {
          expected: broker.members.length,
          quorum: threshold,
          timeoutMs: this.timeoutMs,
        });
        const agreedRings = bftAgree(ringVotes, threshold);
        if (broker.members.length > 1 && !agreedRings.agreed) {
          localResults.push({
            intentId: intent.id,
            type: intent.type,
            status: 'deferred_metadata_disagreement',
            error: 'monero_rings_disagreement',
            inputs: intent.inputs,
          });
          continue;
        }
        const ringsByInputKey = agreedRings.agreed ? agreedRings.value : localRings;

        const res = await signMoneroFrostClsagOverNpl({
          ctx,
          broker,
          keyPkg: this.keys.edPkg,
          xmrViewPrivHex: this.keys.xmrViewPrivHex,
          intent,
          ringsByInputKey,
          network: xmrNetwork,
          clusterId: state.clusterId || config.clusterId || 'superdex-v1',
          lclSeqNo: ctx.lclSeqNo,
          quarantinedIds,
          tag: `${ctx.lclSeqNo}-${intent.id}`,
          timeoutMs: this.timeoutMs,
          faultMode: this.frostFaultMode,
        });
        if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
        if (!res.ok) {
          localResults.push({
            intentId: intent.id,
            type: intent.type,
            status: 'rejected_pre_broadcast',
            error: res.error,
            inputs: intent.inputs,
          });
          continue;
        }
        this._recordBroadcastJournal(intent.id, {
          type: intent.type,
          txid: res.txid,
          signedRaw: res.rawHex,
          outputMeta: res.outputMeta || null,
        });
        let status = 'submitted';
        let errMsg = null;
        if (this.adapters.xmr) {
          const bc = await this.adapters.xmr.broadcastTx(res.rawHex, res.txid);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({
          intentId: intent.id,
          type: intent.type,
          status,
          txid: res.txid,
          error: errMsg,
          inputs: intent.inputs,
          outputs: intent.outputs,
          outputMeta: res.outputMeta,
        });
      } else if (intent.type === 'kas_frost_payout' || intent.type === 'kas_frost_sweep') {
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        const unsignedTx = buildUnsignedKaspaTransfer({
          utxos: intent.inputs.map((inp) => ({
            txid: inp.txid,
            index: inp.vout,
            amountSompi: BigInt(inp.valueSompi),
            scriptPubKeyHex: inp.scriptPubKeyHex,
          })),
          toAddress: intent.destAddr,
          amountSompi: BigInt(intent.amount),
          changeAddress: this.keys.vaultAddresses.KAS,
          feeSompi: BigInt(intent.feeSompi ?? 10000),
          payloadText: 'SDEX1',
        });
        const sigs = [];
        let signingFailed = null;
        for (let i = 0; i < unsignedTx.sighashes.length; i++) {
          const res = await signFrostOverNpl({
            ctx,
            broker,
            curve: 'schnorr',
            keyPkg: this.keys.btcPkg,
            message: unsignedTx.sighashes[i],
            lclSeqNo: ctx.lclSeqNo + i,
            quarantinedIds,
            tag: `${ctx.lclSeqNo}-${intent.id}-in${i}`,
            timeoutMs: this.timeoutMs,
            faultMode: this.frostFaultMode,
          });
          if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
          if (!res.ok) {
            signingFailed = res.error;
            break;
          }
          sigs.push(res.signature);
        }
        if (signingFailed) {
          localResults.push({
            intentId: intent.id,
            type: intent.type,
            status: 'rejected_pre_broadcast',
            error: signingFailed,
            inputs: intent.inputs,
          });
          continue;
        }
        const assembled = assembleSignedKaspaFrostTx({
          unsignedTx,
          signatures64: sigs,
          expectedPub32: this.keys.btcPkg.taproot.outputPubX,
        });
        this._recordBroadcastJournal(intent.id, { type: intent.type, txid: assembled.txid, signedRaw: assembled.rawJson });
        let status = 'submitted';
        let errMsg = null;
        if (this.adapters.kas) {
          const bc = await this.adapters.kas.broadcastTx(assembled.rpcBody, assembled.txid);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({
          intentId: intent.id,
          type: intent.type,
          status,
          txid: assembled.txid,
          error: errMsg,
          inputs: intent.inputs,
          outputs: intent.outputs,
        });
      } else if (intent.type === 'sui_payment' || intent.type === 'iota_payment') {
        const isIota = intent.type === 'iota_payment';
        const adapter = isIota ? this.adapters.iota : this.adapters.sui;
        const vaultAddr = isIota ? this.keys.vaultAddresses.IOTA : this.keys.vaultAddresses.SUI;
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        let localGas = { gasCoins: [], gasPrice: '1000' };
        if (adapter) {
          try {
            localGas = await adapter.getCoinsAndGasPrice(vaultAddr);
          } catch {
            // fallback handled by quorum vote
          }
        }
        const gasVotes = await broker.vote(`move-gas-${ctx.lclSeqNo}-${intent.id}`, localGas, {
          expected: broker.members.length,
          quorum: threshold,
          timeoutMs: this.timeoutMs,
        });
        const agreedGas = bftAgree(gasVotes, threshold);
        if (broker.members.length > 1 && !agreedGas.agreed) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'deferred_metadata_disagreement', error: 'move_gas_disagreement' });
          continue;
        }
        const gasInfo = agreedGas.agreed ? agreedGas.value : localGas;
        if (!Array.isArray(gasInfo.gasCoins) || gasInfo.gasCoins.length === 0) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: 'no_move_gas_coins' });
          continue;
        }
        const built = buildMoveNativeTransferTxBytes({
          senderAddress: vaultAddr,
          recipientAddress: intent.destAddr,
          amountAtomic: BigInt(intent.amount),
          gasCoins: gasInfo.gasCoins,
          gasPrice: BigInt(gasInfo.gasPrice || 1000),
          gasBudget: 10000000n,
          memoText: 'SDEX1',
        });
        const res = await signFrostOverNpl({
          ctx,
          broker,
          curve: 'ed25519',
          keyPkg: this.keys.edPkg,
          message: built.signingDigest,
          lclSeqNo: ctx.lclSeqNo,
          quarantinedIds,
          tag: `${ctx.lclSeqNo}-${intent.id}`,
          timeoutMs: this.timeoutMs,
          faultMode: this.frostFaultMode,
        });
        if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
        if (!res.ok) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: res.error });
          continue;
        }
        const assembled = assembleSignedMoveFrostTx({
          txBytesBase64OrBuf: built.txBytes,
          signature64: res.signature,
          pubKey32: this.keys.edPkg.groupPubKey,
        });
        const payload = { txBytesBase64: assembled.txBytesBase64, serializedSignatureBase64: assembled.serializedSignatureBase64 };
        this._recordBroadcastJournal(intent.id, { type: intent.type, txid: assembled.txDigest, signedRaw: JSON.stringify(payload) });
        let status = 'submitted';
        let errMsg = null;
        if (adapter) {
          const bc = await adapter.broadcastTx(payload, assembled.txDigest);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: assembled.txDigest, error: errMsg });
      } else if (intent.type === 'dot_payment') {
        const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
        let localDot = {
          nonce: 0,
          specVersion: 2007002,
          txVersion: 26,
          genesisHashHex: '91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3',
          hasCheckMetadataHash: true,
        };
        if (this.adapters.dot) {
          try {
            localDot = await this.adapters.dot.getAccountNextIndexAndMeta(this.keys.vaultAddresses.DOT);
          } catch {
            // fallback handled by quorum vote
          }
        }
        const dotVotes = await broker.vote(`dot-m-${ctx.lclSeqNo}-${intent.id}`, localDot, {
          expected: broker.members.length,
          quorum: threshold,
          timeoutMs: this.timeoutMs,
        });
        const agreedDot = bftAgree(dotVotes, threshold);
        if (broker.members.length > 1 && !agreedDot.agreed) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'deferred_metadata_disagreement', error: 'polkadot_meta_disagreement' });
          continue;
        }
        const dotMeta = agreedDot.agreed ? agreedDot.value : localDot;
        const built = buildPolkadotTransferExtrinsic({
          signerPub32: this.keys.edPkg.groupPubKey,
          toAddress: intent.destAddr,
          amountPlanck: BigInt(intent.amount),
          nonce: dotMeta.nonce,
          specVersion: dotMeta.specVersion,
          txVersion: dotMeta.txVersion,
          genesisHashHex: dotMeta.genesisHashHex,
          hasCheckMetadataHash: dotMeta.hasCheckMetadataHash,
          memoText: 'SDEX1',
        });
        const res = await signFrostOverNpl({
          ctx,
          broker,
          curve: 'ed25519',
          keyPkg: this.keys.edPkg,
          message: built.messageToSign,
          lclSeqNo: ctx.lclSeqNo,
          quarantinedIds,
          tag: `${ctx.lclSeqNo}-${intent.id}`,
          timeoutMs: this.timeoutMs,
          faultMode: this.frostFaultMode,
        });
        if (res.blamedSigners.length > 0) this._saveLocalPendingBlame(res.blamedSigners);
        if (!res.ok) {
          localResults.push({ intentId: intent.id, type: intent.type, status: 'rejected_pre_broadcast', error: res.error });
          continue;
        }
        const assembled = assembleSignedPolkadotExtrinsic({ built, signature64: res.signature, verify: true });
        this._recordBroadcastJournal(intent.id, { type: intent.type, txid: assembled.txid, signedRaw: assembled.extrinsicHex });
        let status = 'submitted';
        let errMsg = null;
        if (this.adapters.dot) {
          const bc = await this.adapters.dot.broadcastTx(assembled.extrinsicHex, assembled.txid);
          if (!bc.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = bc.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: assembled.txid, error: errMsg });
      }
      } catch (intentErr) {
        localResults.push({
          intentId: intent.id,
          type: intent.type,
          status: 'rejected_pre_broadcast',
          error: intentErr?.message || String(intentErr),
          ...(intent.inputs ? { inputs: intent.inputs } : {}),
        });
      }
    }

    // Critical HotPocket stateHash guarantee: BFT-agree on the exact intentResults array
    // and NEVER fall back to node-local `localResults` when NPL votes are present!
    const resVotes = await broker.vote(`intent-res-${ctx.lclSeqNo}`, localResults, {
      expected: broker.members.length,
      quorum: threshold,
      timeoutMs: this.timeoutMs,
    });
    const agreed = bftAgree(resVotes, threshold);
    return agreed.agreed ? agreed.value : resolveCanonicalIntentResults(intents, resVotes, localResults, threshold);
  }
}

function resolveCanonicalIntentResults(intents, resVotes, localResults = [], threshold = null) {
  if (!Array.isArray(resVotes) || resVotes.length === 0) return localResults;
  const pickByCountAndHash = (candidates) => {
    const tally = new Map();
    for (const c of candidates) {
      const canon = canonicalStringify(c);
      const digest = crypto.createHash('sha256').update(canon, 'utf8').digest('hex');
      const rec = tally.get(digest) || { count: 0, value: c };
      rec.count += 1;
      tally.set(digest, rec);
    }
    const ranked = [...tally.entries()].sort((a, b) => b[1].count - a[1].count || (a[0] < b[0] ? -1 : 1));
    return ranked[0][1].value;
  };

  const n = resVotes.length;
  const f = n >= 4 ? Math.floor((n - 1) / 3) : 0;
  const effThreshold = threshold !== null && threshold !== undefined
    ? Math.min(n, Math.max(1, Number(threshold)))
    : Math.max(1, n - f);
  const minHonestSubmitted = f + 1;

  const sanitizeForIntent = (intent, entry) => {
    const clean = {
      intentId: intent.id,
      type: intent.type,
      status: entry.status,
      txid: entry.txid || null,
      error: entry.status === 'submitted' ? null : (entry.error || null),
    };
    // Bind inputs/outputs strictly from the consensus intent so no single voter can spoof fake change UTXOs!
    if (intent.inputs !== undefined) clean.inputs = intent.inputs;
    if (intent.outputs !== undefined) clean.outputs = intent.outputs;
    if (entry.outputMeta !== undefined) clean.outputMeta = entry.outputMeta;
    return clean;
  };

  const resolved = [];
  for (let idx = 0; idx < intents.length; idx++) {
    const intent = intents[idx];
    const allForIntent = [];
    const submittedByTxid = new Map();

    for (const v of resVotes) {
      const entry = Array.isArray(v?.data) ? v.data[idx] : null;
      if (!entry || entry.intentId !== intent.id) continue;
      const clean = sanitizeForIntent(intent, entry);
      allForIntent.push(clean);
      const txKey = clean.txid ? String(clean.txid) : '';
      if (clean.status === 'submitted' && txKey) {
        if (!submittedByTxid.has(txKey)) submittedByTxid.set(txKey, []);
        submittedByTxid.get(txKey).push(clean);
      }
    }

    // Byzantine-safe broadcast monotonicity: accept `submitted` ONLY when >= (f+1) distinct voters
    // confirm `submitted` for that txid. Prevents 1 bad host + (threshold-1) rejections from forging `submitted`!
    const validSubmitted = [];
    for (const [, entries] of submittedByTxid.entries()) {
      if (entries.length >= minHonestSubmitted) {
        validSubmitted.push(...entries);
      }
    }

    if (validSubmitted.length > 0) {
      const picked = pickByCountAndHash(validSubmitted);
      if (intent.type === 'xmr_frost_payout' || intent.type === 'xmr_frost_sweep') {
        if (Array.isArray(picked.outputMeta)) {
          picked.outputMeta = picked.outputMeta.map((m) => (m && m.isChange ? { ...m, globalIndex: null } : m));
        }
      }
      resolved.push(picked);
    } else if (allForIntent.length > 0) {
      const nonForged = allForIntent.filter((e) => e.status !== 'submitted');
      resolved.push(pickByCountAndHash(nonForged.length > 0 ? nonForged : allForIntent));
    } else if (localResults[idx]) {
      resolved.push(sanitizeForIntent(intent, localResults[idx]));
    }
  }
  return resolved;
}

/**
 * Zcash (ZEC) & Dash (DASH) Direct-Delivery & Broadcast Adapter
 * Supports both JSON-RPC (`getrawtransaction`, `sendrawtransaction`) and Esplora-style REST endpoints.
 */
class ZcashDashRpcAdapter {
  constructor({
    chain = 'ZEC',
    rpcUrl,
    rpcUser = '',
    rpcPassword = '',
    blockchairUrls = null,
    blockcypherUrls = null,
    insightUrls = null,
    timeoutMs = 8000,
  } = {}) {
    this.chain = String(chain || 'ZEC').toUpperCase();
    this.rpcUrl = String(rpcUrl || '').replace(/\/+$/, '');
    this.rpcUser = rpcUser;
    this.rpcPassword = rpcPassword;
    this.blockchairUrls = normalizeEndpointList(blockchairUrls, null);
    this.blockcypherUrls = normalizeEndpointList(blockcypherUrls, null);
    this.insightUrls = normalizeEndpointList(insightUrls, null);
    this.timeoutMs = timeoutMs;
  }

  _authHeader() {
    if (this.rpcUser || this.rpcPassword) {
      return `Basic ${Buffer.from(`${this.rpcUser}:${this.rpcPassword}`, 'utf8').toString('base64')}`;
    }
    return null;
  }

  async broadcastTx(rawHex) {
    if (!this.rpcUrl) return { ok: false, error: `Missing ${this.chain} rpcUrl` };
    try {
      const result = await jsonRpcCall(this.rpcUrl, 'sendrawtransaction', [rawHex], {
        authHeader: this._authHeader(),
        timeoutMs: this.timeoutMs,
      });
      if (typeof result === 'string' && /^[0-9a-f]{64}$/i.test(result.trim())) {
        return { ok: true, txid: normalizeChainTxid(this.chain, result.trim()) };
      }
    } catch {
      // fallback to Esplora-style POST /tx
    }
    try {
      const res = await httpRequest(`${this.rpcUrl}/tx`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: rawHex,
        timeoutMs: this.timeoutMs,
      });
      if (res.statusCode >= 200 && res.statusCode < 300) {
        return { ok: true, txid: normalizeChainTxid(this.chain, res.text.trim()) };
      }
      return { ok: false, error: `HTTP ${res.statusCode}: ${res.text.slice(0, 120)}` };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async verifyDirectDelivery(intent, config) {
    const txid = normalizeChainTxid(this.chain, intent?.deliveryClaim?.txid || '');
    if (!/^[0-9a-f]{64}$/.test(txid)) return null;
    const minAmount = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (minAmount <= 0n) return null;

    let expectedSpkHex;
    try {
      expectedSpkHex = (
        this.chain === 'ZEC'
          ? zcashScriptPubKeyFromAddress(intent.destAddr)
          : dashScriptPubKeyFromAddress(intent.destAddr)
      ).toString('hex');
    } catch {
      return null;
    }

    let rawHex = null;
    let confirmations = 0;

    try {
      const result = await jsonRpcCall(this.rpcUrl, 'getrawtransaction', [txid, 1], {
        authHeader: this._authHeader(),
        timeoutMs: this.timeoutMs,
      });
      if (result && result.hex) {
        rawHex = String(result.hex).trim();
        confirmations = Number(result.confirmations || 0);
      }
    } catch {
      // fallback to Esplora-style REST endpoints
    }

    if (!rawHex && this.rpcUrl) {
      try {
        const [tipRes, txMetaRes, hexRes] = await Promise.all([
          httpRequest(`${this.rpcUrl}/blocks/tip/height`, { timeoutMs: this.timeoutMs }),
          httpRequest(`${this.rpcUrl}/tx/${txid}`, { timeoutMs: this.timeoutMs }),
          httpRequest(`${this.rpcUrl}/tx/${txid}/hex`, { timeoutMs: this.timeoutMs }),
        ]);
        if (tipRes.statusCode === 200 && txMetaRes.statusCode === 200 && hexRes.statusCode === 200) {
          const tip = Number(tipRes.text.trim());
          const meta = JSON.parse(txMetaRes.text || '{}');
          if (meta?.status?.confirmed && Number.isFinite(tip) && Number(meta.status.block_height) > 0) {
            confirmations = Math.max(0, tip - Number(meta.status.block_height) + 1);
            rawHex = hexRes.text.trim();
          }
        }
      } catch {
        // continue to public REST fallbacks
      }
    }
    if (!rawHex && this.blockcypherUrls.length > 0) {
      for (const base of this.blockcypherUrls) {
        try {
          const r = await httpRequest(`${base}/txs/${txid}?includeHex=true`, { timeoutMs: this.timeoutMs });
          if (r.statusCode === 200) {
            const d = JSON.parse(r.text || '{}');
            if (d?.hex) {
              rawHex = String(d.hex).trim();
              confirmations = Number(d.confirmations || 0);
              break;
            }
          }
        } catch {
          // try next blockcypher URL
        }
      }
    }
    if (!rawHex && this.blockchairUrls.length > 0) {
      for (const base of this.blockchairUrls) {
        try {
          const r = await httpRequest(`${base}/raw/transaction/${txid}`, { timeoutMs: this.timeoutMs });
          if (r.statusCode === 200) {
            const d = JSON.parse(r.text || '{}');
            const entry = d?.data?.[txid];
            if (entry?.raw_transaction) {
              rawHex = String(entry.raw_transaction).trim();
              const decConfs = Number(entry?.decoded_raw_transaction?.confirmations || 0);
              const tipBlocks = Number(d?.context?.state || 0);
              const blkH = Number(entry?.decoded_raw_transaction?.block_height || 0);
              confirmations = decConfs > 0 ? decConfs : (tipBlocks > 0 && blkH > 0 ? Math.max(1, tipBlocks - blkH + 1) : 0);
              break;
            }
          }
        } catch {
          // try next blockchair URL
        }
      }
    }

    if (!rawHex) return null;
    const reqConfs = getRequiredConfirmations(config, this.chain, minAmount);
    if (confirmations < reqConfs) return null;

    let parsed;
    try {
      parsed = this.chain === 'ZEC'
        ? parseRawZcashTransparentTx(rawHex)
        : parseRawBitcoinTx(rawHex);
    } catch {
      return null;
    }
    if (normalizeChainTxid(this.chain, parsed.txid) !== txid) return null;

    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);
    const hasMemo = (parsed.opReturns || []).some((buf) => buf.toString('utf8').trim() === expectedMemo);
    if (!hasMemo) return null;

    let matchedVout = -1;
    let totalToDest = 0n;
    for (const out of parsed.outputs || []) {
      if (out.scriptPubKeyHex === expectedSpkHex) {
        if (matchedVout < 0) matchedVout = out.vout;
        totalToDest += BigInt(out.valueSats);
      }
    }
    if (totalToDest < minAmount) return null;

    return {
      verified: true,
      txid,
      vout: matchedVout >= 0 ? matchedVout : 0,
      amountAtomic: totalToDest.toString(),
      confirmations,
    };
  }
}

const ERC20_TRANSFER_TOPIC0 = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

const DEFAULT_MAINNET_RPC_CONFIG = Object.freeze({
  btc: { esploraUrls: ['https://mempool.space/api', 'https://blockstream.info/api'] },
  ltc: { esploraUrls: ['https://litecoinspace.org/api'] },
  zec: { blockchairUrls: ['https://api.blockchair.com/zcash'] },
  dash: { blockcypherUrls: ['https://api.blockcypher.com/v1/dash/main'], insightUrls: ['https://insight.dash.org/insight-api'] },
  doge: { blockcypherUrls: ['https://api.blockcypher.com/v1/doge/main'] },
  sol: { rpcUrls: ['https://api.mainnet-beta.solana.com', 'https://solana-rpc.publicnode.com'] },
  algo: { algodUrls: ['https://mainnet-api.algonode.cloud'], indexerUrls: ['https://mainnet-idx.algonode.cloud'] },
  near: { rpcUrls: ['https://rpc.mainnet.near.org', 'https://near-rpc.publicnode.com'] },
  ada: { koiosUrls: ['https://api.koios.rest/api/v1'] },
  xrp: { rpcUrl: 'https://xrplcluster.com', baseFeeDrops: 50 },
  xah: { rpcUrl: 'https://xahau.network', networkId: 21337, baseFeeDrops: 50 },
  xlm: { horizonUrl: 'https://horizon.stellar.org', networkPassphrase: 'Public Global Stellar Network ; September 2015' },
  eth: { rpcUrls: ['https://ethereum-rpc.publicnode.com', 'https://eth.llamarpc.com'] },
  avax: { rpcUrls: ['https://avalanche-c-chain-rpc.publicnode.com', 'https://api.avax.network/ext/bc/C/rpc'] },
  flr: { rpcUrls: ['https://flare-api.flare.network/ext/C/rpc'] },
  xdc: { rpcUrls: ['https://erpc.xinfin.network', 'https://rpc.ankr.com/xdc'] },
  hbar: { rpcUrls: ['https://mainnet.hashio.io/api'], mirrorUrls: ['https://mainnet-public.mirrornode.hedera.com'] },
  vet: { thorUrls: ['https://mainnet.vechain.org'] },
  sui: { rpcUrls: ['https://fullnode.mainnet.sui.io:443', 'https://sui-rpc.publicnode.com'] },
  iota: { rpcUrls: ['https://api.mainnet.iota.cafe'] },
  atom: { lcdUrls: ['https://cosmos-rest.publicnode.com', 'https://rest.cosmos.directory/cosmoshub'] },
  dot: { rpcUrls: ['https://polkadot-rpc.publicnode.com', 'https://rpc.ibp.network/polkadot'], subscanUrls: ['https://polkadot.api.subscan.io'] },
  kas: { apiUrls: ['https://api.kaspa.org'] },
  xpr: { rpcUrls: ['https://proton.greymass.com', 'https://proton.eosusa.io', 'https://proton.cryptolions.io'] },
});

class EvmRpcAdapter {
  constructor({ chain = 'ETH', rpcUrl = null, rpcUrls = null, mirrorUrls = null, config = null, timeoutMs = 6000 } = {}) {
    this.chain = String(chain || 'ETH').toUpperCase();
    this.urls = normalizeEndpointList(rpcUrls, rpcUrl);
    this.mirrorUrls = normalizeEndpointList(mirrorUrls, null);
    this.config = config;
    this.timeoutMs = timeoutMs;
  }

  async _rpc(method, params = []) {
    return crossVerifyEndpoints(
      this.urls,
      (url) => jsonRpcCall(url, method, params, { timeoutMs: this.timeoutMs }),
      1
    );
  }

  async _resolveTargetEvmHex(destAddr) {
    const raw = String(destAddr || '').trim();
    if (this.chain === 'HBAR' && /^0\.0\.[1-9]\d*$/.test(raw)) {
      for (const base of this.mirrorUrls.length > 0 ? this.mirrorUrls : ['https://mainnet-public.mirrornode.hedera.com']) {
        try {
          const r = await httpRequest(`${base}/api/v1/accounts/${encodeURIComponent(raw)}`, { timeoutMs: this.timeoutMs });
          if (r.statusCode === 200) {
            const d = JSON.parse(r.text || '{}');
            if (d?.evm_address) return normalizeEvmAddressHex(d.evm_address);
          }
        } catch {
          // try next mirror
        }
      }
      const num = BigInt(raw.split('.')[2]);
      return `0x${num.toString(16).padStart(40, '0')}`;
    }
    return normalizeEvmAddressHex(raw);
  }

  async broadcastTx(rawHex) {
    const hex = String(rawHex || '').startsWith('0x') ? String(rawHex) : `0x${String(rawHex || '')}`;
    let lastErr = `${this.chain}_broadcast_failed`;
    for (const url of this.urls) {
      try {
        const txHash = await jsonRpcCall(url, 'eth_sendRawTransaction', [hex], { timeoutMs: Math.max(this.timeoutMs, 10000) });
        return { ok: true, txid: normalizeChainTxid(this.chain, txHash) };
      } catch (err) {
        const m = String(err.message || '').toLowerCase();
        if (m.includes('already known') || m.includes('already imported')) return { ok: true, txid: null, duplicate: true };
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== this.chain) return null;
    const rawTxid = String(claim.txid).trim().toLowerCase();
    const txHash = rawTxid.startsWith('0x') ? rawTxid : `0x${rawTxid}`;
    if (!/^0x[0-9a-f]{64}$/.test(txHash)) return null;

    const effConfig = config || this.config;
    const assetCfg = effConfig?.assets?.[intent.outputAsset] || null;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (requiredAmt <= 0n) return null;
    const requiredConfs = getRequiredConfirmations(effConfig, this.chain, requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    let targetHex;
    try {
      targetHex = await this._resolveTargetEvmHex(intent.destAddr);
    } catch {
      return null;
    }

    const [receipt, tx, tipHex] = await Promise.all([
      this._rpc('eth_getTransactionReceipt', [txHash]),
      this._rpc('eth_getTransactionByHash', [txHash]),
      this._rpc('eth_blockNumber', []),
    ]);
    if (!receipt || !tx || receipt.status !== '0x1') return null;
    const blkNum = receipt.blockNumber ? BigInt(receipt.blockNumber) : -1n;
    const tipNum = tipHex ? BigInt(tipHex) : -1n;
    if (blkNum < 0n || tipNum < blkNum) return null;
    const confs = Number(tipNum - blkNum + 1n);
    if (confs < requiredConfs) {
      return { verified: false, pendingSeen: true, txid: txHash, confirmations: confs };
    }

    const inputHex = String(tx.input || '0x').replace(/^0x/i, '');
    const inputUtf8 = inputHex.length > 0 && inputHex.length % 2 === 0
      ? Buffer.from(inputHex, 'hex').toString('utf8')
      : '';
    const memoMatches = hasExactSuperDexMemo(inputUtf8, expectedMemo);

    const checkSenderFreshness = async () => false;

    if (assetCfg?.tokenContract) {
      const contractHex = normalizeEvmAddressHex(assetCfg.tokenContract);
      const paddedTarget = `0x${targetHex.slice(2).padStart(64, '0')}`;
      let totalDelivered = 0n;
      let matchedLogIdx = 0;
      for (let i = 0; i < (receipt.logs || []).length; i++) {
        const log = receipt.logs[i];
        if (!log || !Array.isArray(log.topics) || log.topics.length < 3) continue;
        if (normalizeEvmAddressHex(log.address || '') !== contractHex) continue;
        if (String(log.topics[0] || '').toLowerCase() !== ERC20_TRANSFER_TOPIC0) continue;
        if (String(log.topics[2] || '').toLowerCase() !== paddedTarget) continue;
        const amt = BigInt(log.data || '0x0');
        if (amt > 0n) {
          if (totalDelivered === 0n) matchedLogIdx = i;
          totalDelivered += amt;
        }
      }
      if (totalDelivered < requiredAmt) return null;
      if (!memoMatches && !(await checkSenderFreshness())) return null;
      return { verified: true, txid: txHash, vout: matchedLogIdx, amountAtomic: totalDelivered.toString(), confirmations: confs };
    }

    if (!tx.to || normalizeEvmAddressHex(tx.to) !== targetHex) return null;
    const rawVal = BigInt(tx.value || '0x0');
    const delivered = this.chain === 'HBAR' ? rawVal / (10n ** 10n) : rawVal;
    if (delivered < requiredAmt) return null;
    if (!memoMatches && !(await checkSenderFreshness())) return null;
    return { verified: true, txid: txHash, vout: 0, amountAtomic: delivered.toString(), confirmations: confs };
  }
}

class VechainThorAdapter {
  constructor({ thorUrl = null, thorUrls = null, rpcUrl = null, timeoutMs = 6000 } = {}) {
    this.urls = normalizeEndpointList(thorUrls, thorUrl || rpcUrl);
    this.timeoutMs = timeoutMs;
  }

  async _getJson(subpath) {
    let lastErr = null;
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}${subpath}`, { timeoutMs: this.timeoutMs });
        if (res.statusCode === 200) return JSON.parse(res.text || 'null');
        lastErr = new Error(`VeChain GET ${subpath} HTTP ${res.statusCode}`);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`VeChain GET ${subpath} failed`);
  }

  async broadcastTx(rawHex) {
    const raw = String(rawHex || '').startsWith('0x') ? String(rawHex) : `0x${String(rawHex || '')}`;
    let lastErr = 'vechain_broadcast_failed';
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}/transactions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ raw }),
          timeoutMs: Math.max(this.timeoutMs, 10000),
        });
        if (res.statusCode >= 200 && res.statusCode < 300) {
          const d = JSON.parse(res.text || '{}');
          return { ok: true, txid: normalizeChainTxid('VET', d.id || '') };
        }
        lastErr = `HTTP ${res.statusCode}: ${res.text.slice(0, 140)}`;
      } catch (err) {
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'VET') return null;
    const rawTxid = String(claim.txid).trim().toLowerCase();
    const txid = rawTxid.startsWith('0x') ? rawTxid : `0x${rawTxid}`;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (requiredAmt <= 0n) return null;
    const requiredConfs = getRequiredConfirmations(config, 'VET', requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);
    const targetHex = normalizeEvmAddressHex(intent.destAddr);

    const [tx, receipt, best] = await Promise.all([
      this._getJson(`/transactions/${txid}`),
      this._getJson(`/transactions/${txid}/receipt`),
      this._getJson('/blocks/best'),
    ]);
    if (!tx || !receipt || receipt.reverted === true) return null;
    const blkNum = Number(receipt?.meta?.blockNumber ?? -1);
    const bestNum = Number(best?.number ?? -1);
    if (blkNum < 0 || bestNum < blkNum) return null;
    const confs = bestNum - blkNum + 1;
    if (confs < requiredConfs) return { verified: false, pendingSeen: true, txid, confirmations: confs };

    let matchedVout = -1;
    let totalVal = 0n;
    let memoMatched = false;
    const clauses = Array.isArray(tx.clauses) ? tx.clauses : [];
    for (let i = 0; i < clauses.length; i++) {
      const c = clauses[i];
      const dataHex = String(c?.data || '0x').replace(/^0x/i, '');
      const dataUtf8 = dataHex.length > 0 && dataHex.length % 2 === 0 ? Buffer.from(dataHex, 'hex').toString('utf8').trim() : '';
      if (hasExactSuperDexMemo(dataUtf8, expectedMemo)) memoMatched = true;
      if (c?.to && normalizeEvmAddressHex(c.to) === targetHex) {
        const v = BigInt(c.value || '0x0');
        if (v > 0n) {
          if (matchedVout < 0) matchedVout = i;
          totalVal += v;
        }
      }
    }
    if (!memoMatched || totalVal < requiredAmt) return null;
    return { verified: true, txid, vout: matchedVout >= 0 ? matchedVout : 0, amountAtomic: totalVal.toString(), confirmations: confs };
  }
}

class DogecoinRpcAdapter {
  constructor({ rpcUrl = null, rpcUser = '', rpcPassword = '', blockcypherUrls = null, timeoutMs = 8000 } = {}) {
    this.rpcUrl = rpcUrl ? String(rpcUrl).replace(/\/+$/, '') : null;
    this.rpcUser = rpcUser;
    this.rpcPassword = rpcPassword;
    this.blockcypherUrls = normalizeEndpointList(blockcypherUrls, null);
    this.timeoutMs = timeoutMs;
  }

  _authHeader() {
    if (this.rpcUser || this.rpcPassword) {
      return `Basic ${Buffer.from(`${this.rpcUser}:${this.rpcPassword}`, 'utf8').toString('base64')}`;
    }
    return null;
  }

  async verifyDirectDelivery(intent, config = null) {
    const txid = normalizeChainTxid('DOGE', intent?.deliveryClaim?.txid || '');
    if (!/^[0-9a-f]{64}$/.test(txid) || intent.destChain !== 'DOGE') return null;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (requiredAmt <= 0n) return null;
    const expectedSpkHex = dogecoinScriptPubKeyFromAddress(intent.destAddr).toString('hex');
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    let rawHex = null;
    let confirmations = 0;
    if (this.rpcUrl) {
      try {
        const res = await jsonRpcCall(this.rpcUrl, 'getrawtransaction', [txid, 1], {
          authHeader: this._authHeader(),
          timeoutMs: this.timeoutMs,
        });
        if (res?.hex) {
          rawHex = String(res.hex).trim();
          confirmations = Number(res.confirmations || 0);
        }
      } catch {
        // fallback to BlockCypher REST
      }
    }
    if (!rawHex) {
      for (const base of this.blockcypherUrls) {
        try {
          const r = await httpRequest(`${base}/txs/${txid}?includeHex=true`, { timeoutMs: this.timeoutMs });
          if (r.statusCode === 200) {
            const d = JSON.parse(r.text || '{}');
            if (d?.hex) {
              rawHex = String(d.hex).trim();
              confirmations = Number(d.confirmations || 0);
              break;
            }
          }
        } catch {
          // try next endpoint
        }
      }
    }
    if (!rawHex) return null;
    const reqConfs = getRequiredConfirmations(config, 'DOGE', requiredAmt);
    if (confirmations < reqConfs) {
      return confirmations > 0 ? { verified: false, pendingSeen: true, txid, confirmations } : null;
    }
    let parsed;
    try {
      parsed = parseRawBitcoinTx(rawHex);
    } catch {
      return null;
    }
    if (normalizeChainTxid('DOGE', parsed.txid) !== txid) return null;
    const hasMemo = (parsed.opReturns || []).some((b) => b.toString('utf8').trim() === expectedMemo);
    if (!hasMemo) return null;
    let matchedVout = -1;
    let total = 0n;
    for (const out of parsed.outputs || []) {
      if (out.scriptPubKeyHex === expectedSpkHex) {
        if (matchedVout < 0) matchedVout = out.vout;
        total += BigInt(out.valueSats);
      }
    }
    if (total < requiredAmt) return null;
    return { verified: true, txid, vout: matchedVout >= 0 ? matchedVout : 0, amountAtomic: total.toString(), confirmations };
  }
}

class CosmosLcdAdapter {
  constructor({ lcdUrl = null, lcdUrls = null, rpcUrl = null, denom = 'uatom', timeoutMs = 6000 } = {}) {
    this.urls = normalizeEndpointList(lcdUrls, lcdUrl || rpcUrl);
    this.denom = denom;
    this.timeoutMs = timeoutMs;
  }

  async _getJson(subpath) {
    let lastErr = null;
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}${subpath}`, { timeoutMs: this.timeoutMs });
        if (res.statusCode === 200) return JSON.parse(res.text || '{}');
        lastErr = new Error(`Cosmos GET ${subpath} HTTP ${res.statusCode}`);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Cosmos GET ${subpath} failed`);
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'ATOM') return null;
    const txid = normalizeChainTxid('ATOM', claim.txid);
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (requiredAmt <= 0n) return null;
    const requiredConfs = getRequiredConfirmations(config, 'ATOM', requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    const [txData, latest] = await Promise.all([
      this._getJson(`/cosmos/tx/v1beta1/txs/${encodeURIComponent(txid.toUpperCase())}`),
      this._getJson('/cosmos/base/tendermint/v1beta1/blocks/latest'),
    ]);
    const resp = txData?.tx_response;
    const body = txData?.tx?.body;
    if (!resp || !body || Number(resp.code ?? 1) !== 0) return null;
    const txHeight = Number(resp.height || 0);
    const tipHeight = Number(latest?.block?.header?.height || 0);
    if (txHeight <= 0 || tipHeight < txHeight) return null;
    const confs = tipHeight - txHeight + 1;
    if (confs < requiredConfs) return { verified: false, pendingSeen: true, txid, confirmations: confs };
    if (String(body.memo || '').trim() !== expectedMemo) return null;

    let total = 0n;
    let matchedVout = -1;
    const msgs = Array.isArray(body.messages) ? body.messages : [];
    for (let i = 0; i < msgs.length; i++) {
      const m = msgs[i];
      const t = String(m?.['@type'] || '');
      if (!t.endsWith('MsgSend') || m.to_address !== intent.destAddr) continue;
      for (const coin of m.amount || []) {
        if (coin?.denom === this.denom && BigInt(coin.amount || 0) > 0n) {
          if (matchedVout < 0) matchedVout = i;
          total += BigInt(coin.amount);
        }
      }
    }
    if (total < requiredAmt) return null;
    return { verified: true, txid, vout: matchedVout >= 0 ? matchedVout : 0, amountAtomic: total.toString(), confirmations: confs };
  }
}

class MoveRpcAdapter {
  constructor({ chain = 'SUI', rpcUrl = null, rpcUrls = null, vaultAddress = null, indexFilePath = null, timeoutMs = 6000 } = {}) {
    this.chain = String(chain || 'SUI').toUpperCase();
    this.prefix = this.chain === 'IOTA' ? 'iota' : 'sui';
    this.xPrefix = this.chain === 'IOTA' ? 'iotax' : 'suix';
    this.nativeCoinType = this.chain === 'IOTA' ? '0x2::iota::IOTA' : '0x2::sui::SUI';
    this.urls = normalizeEndpointList(rpcUrls, rpcUrl);
    this.vaultAddress = vaultAddress ? normalizeMoveAddress(vaultAddress) : null;
    this.cacheFile = indexFilePath;
    this.timeoutMs = timeoutMs;
    this.seenDigests = {};
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try {
        this.seenDigests = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8')).seenDigests || {};
      } catch {
        this.seenDigests = {};
      }
    }
  }

  _saveCache() {
    if (!this.cacheFile) return;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ seenDigests: this.seenDigests }, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.cacheFile);
  }

  async _rpc(method, params = []) {
    return crossVerifyEndpoints(this.urls, (url) => jsonRpcCall(url, method, params, { timeoutMs: this.timeoutMs }), 1);
  }

  async getCoinsAndGasPrice(ownerAddress) {
    const owner = normalizeMoveAddress(ownerAddress || this.vaultAddress);
    const [coinsRes, gasPrice] = await Promise.all([
      this._rpc(`${this.xPrefix}_getCoins`, [owner, this.nativeCoinType, null, 20]),
      this._rpc(`${this.xPrefix}_getReferenceGasPrice`, []),
    ]);
    const gasCoins = (coinsRes?.data || []).map((c) => ({
      objectId: c.coinObjectId,
      version: c.version,
      digest: c.digest,
      balance: c.balance,
    }));
    return { gasCoins, gasPrice: String(gasPrice || '1000') };
  }

  async observeDeposits() {
    if (!this.vaultAddress) return [];
    let res;
    try {
      res = await this._rpc(`${this.xPrefix}_queryTransactionBlocks`, [
        {
          filter: { ToAddress: this.vaultAddress },
          options: { showInput: true, showEffects: true, showBalanceChanges: true },
        },
        null,
        25,
        true,
      ]);
    } catch {
      return [];
    }
    const observations = [];
    let dirty = false;
    for (const blk of res?.data || []) {
      const digest = blk?.digest;
      if (!digest || this.seenDigests[digest]) continue;
      if (blk?.effects?.status?.status !== 'success') continue;
      const sender = blk?.transaction?.data?.sender ? normalizeMoveAddress(blk.transaction.data.sender) : null;
      if (sender === this.vaultAddress) {
        this.seenDigests[digest] = 1;
        dirty = true;
        continue;
      }
      const memo = extractMemoFromMoveTxJson(blk);
      let delta = 0n;
      for (const bc of blk?.balanceChanges || []) {
        const ownerAddr = bc?.owner?.AddressOwner ? normalizeMoveAddress(bc.owner.AddressOwner) : null;
        if (ownerAddr === this.vaultAddress && String(bc.coinType || '').endsWith(this.chain === 'IOTA' ? '::iota::IOTA' : '::sui::SUI')) {
          const amt = BigInt(bc.amount || 0);
          if (amt > 0n) delta += amt;
        }
      }
      if (delta > 0n) {
        observations.push({
          type: 'l1_deposit',
          chain: this.chain,
          asset: this.chain,
          txid: digest,
          vout: 0,
          amountAtomic: delta.toString(),
          confirmations: 1,
          blockHeight: Number(blk.checkpoint || 0),
          senderAddr: sender,
          memo,
        });
      }
      this.seenDigests[digest] = 1;
      dirty = true;
    }
    if (dirty) this._saveCache();
    return observations;
  }

  async broadcastTx({ txBytesBase64, serializedSignatureBase64 }, expectedTxId = null) {
    let lastErr = `${this.chain}_broadcast_failed`;
    for (const url of this.urls) {
      try {
        const res = await jsonRpcCall(
          url,
          `${this.prefix}_executeTransactionBlock`,
          [txBytesBase64, [serializedSignatureBase64], { showEffects: true }, 'WaitForLocalExecution'],
          { timeoutMs: Math.max(this.timeoutMs, 10000) }
        );
        return { ok: true, txid: res?.digest || expectedTxId };
      } catch (err) {
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== this.chain) return null;
    const txid = normalizeChainTxid(this.chain, claim.txid);
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (requiredAmt <= 0n) return null;
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);
    const targetAddr = normalizeMoveAddress(intent.destAddr);

    const txBlock = await this._rpc(`${this.prefix}_getTransactionBlock`, [
      txid,
      { showInput: true, showEffects: true, showBalanceChanges: true },
    ]);
    if (!txBlock || txBlock?.effects?.status?.status !== 'success') return null;

    const memo = extractMemoFromMoveTxJson(txBlock);
    const memoMatches = String(memo || '').trim() === expectedMemo;
    if (!memoMatches) return null;

    const coinSuffix = this.chain === 'IOTA' ? '::iota::IOTA' : '::sui::SUI';
    let total = 0n;
    for (const bc of txBlock?.balanceChanges || []) {
      const ownerAddr = bc?.owner?.AddressOwner ? normalizeMoveAddress(bc.owner.AddressOwner) : null;
      if (ownerAddr === targetAddr && String(bc.coinType || '').endsWith(coinSuffix)) {
        const amt = BigInt(bc.amount || 0);
        if (amt > 0n) total += amt;
      }
    }
    if (total < requiredAmt) return null;
    return { verified: true, txid, vout: 0, amountAtomic: total.toString() };
  }
}

class KaspaRestAdapter {
  constructor({ apiUrl = null, apiUrls = null, rpcUrl = null, vaultAddress = null, indexFilePath = null, config = null, timeoutMs = 6000 } = {}) {
    this.urls = normalizeEndpointList(apiUrls, apiUrl || rpcUrl);
    this.vaultAddress = vaultAddress || null;
    this.cacheFile = indexFilePath;
    this.config = config;
    this.timeoutMs = timeoutMs;
    this.seenTxs = {};
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try {
        this.seenTxs = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8')).seenTxs || {};
      } catch {
        this.seenTxs = {};
      }
    }
  }

  _saveCache() {
    if (!this.cacheFile) return;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ seenTxs: this.seenTxs }, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.cacheFile);
  }

  async _getJson(subpath) {
    let lastErr = null;
    for (const base of this.urls) {
      try {
        const r = await httpRequest(`${base}${subpath}`, { timeoutMs: this.timeoutMs });
        if (r.statusCode === 200) return JSON.parse(r.text || '{}');
        lastErr = new Error(`Kaspa GET ${subpath} HTTP ${r.statusCode}`);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`Kaspa GET ${subpath} failed`);
  }

  async observeDeposits() {
    if (!this.vaultAddress) return [];
    let txs;
    let tipBlue = 0;
    try {
      const [blueObj, rows] = await Promise.all([
        this._getJson('/info/virtual-chain-blue-score'),
        this._getJson(`/addresses/${encodeURIComponent(this.vaultAddress)}/full-transactions?limit=25`),
      ]);
      tipBlue = Number(blueObj?.blueScore || 0);
      txs = Array.isArray(rows) ? rows : [];
    } catch {
      return [];
    }
    const vaultSpkHex = kaspaScriptPubKeyFromAddress(this.vaultAddress).toString('hex');
    const observations = [];
    let dirty = false;
    for (const tx of txs) {
      const txid = String(tx?.transaction_id || '').toLowerCase();
      if (!txid || tx.is_accepted !== true || this.seenTxs[txid]) continue;
      const rawConfs = tipBlue > 0 && Number(tx.accepting_block_blue_score || 0) > 0
        ? Math.max(1, tipBlue - Number(tx.accepting_block_blue_score) + 1)
        : 1;
      const memo = tx.payload ? Buffer.from(String(tx.payload), 'hex').toString('utf8').trim() : null;
      const senderAddr = tx.inputs?.[0]?.previous_outpoint_address || null;
      let maxAmt = 0n;
      for (const out of tx.outputs || []) {
        if (out?.script_public_key_address !== this.vaultAddress) continue;
        const amt = BigInt(out.amount || 0);
        if (amt <= 0n) continue;
        if (amt > maxAmt) maxAmt = amt;
        const outReq = getRequiredConfirmations(this.config, 'KAS', amt);
        const outConfs = rawConfs >= outReq ? outReq : 1;
        observations.push({
          type: 'l1_deposit',
          chain: 'KAS',
          asset: 'KAS',
          txid,
          vout: Number(out.index ?? 0),
          amountAtomic: amt.toString(),
          confirmations: outConfs,
          blockHeight: Number(tx.accepting_block_blue_score || 0),
          scriptPubKeyHex: String(out.script_public_key || vaultSpkHex).toLowerCase(),
          senderAddr,
          memo,
        });
      }
      const stdReq = getRequiredConfirmations(this.config, 'KAS', maxAmt);
      if (rawConfs >= stdReq) {
        this.seenTxs[txid] = 1;
        dirty = true;
      }
    }
    if (dirty) this._saveCache();
    return observations;
  }

  async broadcastTx(rpcBodyOrJson, expectedTxId = null) {
    const bodyStr = typeof rpcBodyOrJson === 'string' ? rpcBodyOrJson : JSON.stringify(rpcBodyOrJson);
    let lastErr = 'kaspa_broadcast_failed';
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}/transactions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: bodyStr,
          timeoutMs: Math.max(this.timeoutMs, 10000),
        });
        if (res.statusCode >= 200 && res.statusCode < 300) {
          const d = JSON.parse(res.text || '{}');
          return { ok: true, txid: normalizeChainTxid('KAS', d.transactionId || expectedTxId || '') };
        }
        lastErr = `HTTP ${res.statusCode}: ${res.text.slice(0, 140)}`;
      } catch (err) {
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'KAS') return null;
    const txid = normalizeChainTxid('KAS', claim.txid);
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (requiredAmt <= 0n) return null;
    const requiredConfs = getRequiredConfirmations(config, 'KAS', requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    const [tx, blueObj] = await Promise.all([
      this._getJson(`/transactions/${encodeURIComponent(txid)}`),
      this._getJson('/info/virtual-chain-blue-score'),
    ]);
    if (!tx || tx.is_accepted !== true) return null;
    const tipBlue = Number(blueObj?.blueScore || 0);
    const txBlue = Number(tx.accepting_block_blue_score || 0);
    if (tipBlue <= 0 || txBlue <= 0 || tipBlue < txBlue) return null;
    const confs = tipBlue - txBlue + 1;
    if (confs < requiredConfs) return { verified: false, pendingSeen: true, txid, confirmations: confs };

    const payloadMemo = tx.payload ? Buffer.from(String(tx.payload), 'hex').toString('utf8').trim() : '';
    if (payloadMemo !== expectedMemo) return null;

    let total = 0n;
    let matchedVout = -1;
    for (const out of tx.outputs || []) {
      if (out?.script_public_key_address === intent.destAddr) {
        const amt = BigInt(out.amount || 0);
        if (amt > 0n) {
          if (matchedVout < 0) matchedVout = Number(out.index ?? 0);
          total += amt;
        }
      }
    }
    if (total < requiredAmt) return null;
    return { verified: true, txid, vout: matchedVout >= 0 ? matchedVout : 0, amountAtomic: total.toString(), confirmations: confs };
  }
}

class PolkadotRpcAdapter {
  constructor({ rpcUrl = null, rpcUrls = null, subscanUrls = null, vaultAddress = null, timeoutMs = 6000 } = {}) {
    this.urls = normalizeEndpointList(rpcUrls, rpcUrl);
    this.subscanUrls = normalizeEndpointList(subscanUrls, null);
    this.vaultAddress = vaultAddress || null;
    this.timeoutMs = timeoutMs;
    this._metaCache = {};
  }

  async _rpc(method, params = []) {
    return crossVerifyEndpoints(this.urls, (url) => jsonRpcCall(url, method, params, { timeoutMs: this.timeoutMs }), 1);
  }

  async getAccountNextIndexAndMeta(address) {
    const addr = address || this.vaultAddress;
    const [nonce, rt, genesisHashHex] = await Promise.all([
      this._rpc('system_accountNextIndex', [addr]),
      this._rpc('state_getRuntimeVersion', []),
      this._rpc('chain_getBlockHash', [0]),
    ]);
    const specVersion = Number(rt?.specVersion || 2007002);
    let hasCheckMetadataHash = true;
    if (this._metaCache[specVersion] !== undefined) {
      hasCheckMetadataHash = this._metaCache[specVersion];
    } else {
      try {
        const metaHex = await this._rpc('state_getMetadata', []);
        const resolved = resolvePolkadotMetadataV14(metaHex);
        hasCheckMetadataHash = resolved.hasCheckMetadataHash;
        this._metaCache[specVersion] = hasCheckMetadataHash;
      } catch {
        hasCheckMetadataHash = true;
      }
    }
    return {
      nonce: Number(nonce || 0),
      specVersion,
      txVersion: Number(rt?.transactionVersion || 26),
      genesisHashHex: String(genesisHashHex || '').replace(/^0x/i, ''),
      hasCheckMetadataHash,
    };
  }

  async broadcastTx(extrinsicHex, expectedTxId = null) {
    const hex = String(extrinsicHex || '').startsWith('0x') ? String(extrinsicHex) : `0x${String(extrinsicHex || '')}`;
    let lastErr = 'polkadot_broadcast_failed';
    for (const url of this.urls) {
      try {
        const hash = await jsonRpcCall(url, 'author_submitExtrinsic', [hex], { timeoutMs: Math.max(this.timeoutMs, 10000) });
        return { ok: true, txid: normalizeChainTxid('DOT', hash || expectedTxId || '') };
      } catch (err) {
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'DOT') return null;
    const rawTxid = String(claim.txid).trim().toLowerCase();
    const txid = rawTxid.startsWith('0x') ? rawTxid : `0x${rawTxid}`;
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (requiredAmt <= 0n) return null;
    const requiredConfs = getRequiredConfirmations(config, 'DOT', requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);
    const destPubHex = decodePolkadotSs58(intent.destAddr).pubKeyHex;

    if (claim.blockHash && this.urls.length > 0) {
      const blkHash = String(claim.blockHash).startsWith('0x') ? String(claim.blockHash) : `0x${String(claim.blockHash)}`;
      const [blkRes, finHash] = await Promise.all([
        this._rpc('chain_getBlock', [blkHash]),
        this._rpc('chain_getFinalizedHead', []),
      ]);
      const finHdr = finHash ? await this._rpc('chain_getHeader', [finHash]) : null;
      const blkNum = Number(BigInt(blkRes?.block?.header?.number || '0x0'));
      const finNum = Number(BigInt(finHdr?.number || '0x0'));
      if (blkNum <= 0 || finNum < blkNum) return null;
      const canonicalHash = await this._rpc('chain_getBlockHash', [blkNum]);
      if (!canonicalHash || String(canonicalHash).toLowerCase() !== blkHash.toLowerCase()) return null;
      const confs = finNum - blkNum + 1;
      if (confs < requiredConfs) return { verified: false, pendingSeen: true, txid, confirmations: confs };

      const SYSTEM_EVENTS_KEY = '0x26aa394eea5630e07c48ae0c9558cef780d41e5e16056765bc8461851072c9d7';
      const eventsHex = await this._rpc('state_getStorage', [SYSTEM_EVENTS_KEY, blkHash]);
      const extrinsics = Array.isArray(blkRes?.block?.extrinsics) ? blkRes.block.extrinsics : [];
      for (let i = 0; i < extrinsics.length; i++) {
        try {
          const dec = decodePolkadotTransferExtrinsic(extrinsics[i]);
          if (dec.extrinsicHashHex.toLowerCase() !== txid) continue;
          if (!verifyPolkadotExtrinsicSuccessInEvents(eventsHex, i)) return null;
          if (dec.destPubHex !== destPubHex) return null;
          if (dec.amountPlanck < requiredAmt) return null;
          if (String(dec.memo || '').trim() !== expectedMemo) return null;
          return { verified: true, txid, vout: i, amountAtomic: dec.amountPlanck.toString(), confirmations: confs };
        } catch {
          // skip non-transfer extrinsics in block
        }
      }
      return null;
    }

    for (const base of this.subscanUrls) {
      try {
        const res = await httpRequest(`${base}/api/scan/extrinsic`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ hash: txid }),
          timeoutMs: this.timeoutMs,
        });
        if (res.statusCode !== 200) continue;
        const parsed = JSON.parse(res.text || '{}');
        const d = parsed?.data;
        if (!d || d.success !== true || d.finalized !== true) continue;
        const rawBlockHash = d.block_hash;
        if (rawBlockHash && this.urls.length > 0) {
          return this.verifyDirectDelivery({
            ...intent,
            deliveryClaim: { ...claim, blockHash: rawBlockHash },
          }, config);
        }
      } catch {
        // try next subscan endpoint
      }
    }
    return null;
  }

  async observeDeposits() {
    if (!this.vaultAddress || this.subscanUrls.length === 0) return [];
    const obs = [];
    for (const base of this.subscanUrls) {
      try {
        const res = await httpRequest(`${base}/api/v2/scan/transfers`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ address: this.vaultAddress, row: 25, page: 0, direction: 'received' }),
          timeoutMs: this.timeoutMs,
        });
        if (res.statusCode !== 200) continue;
        const parsed = JSON.parse(res.text || '{}');
        for (const t of parsed?.data?.transfers || []) {
          if (!t || t.success !== true || t.finalized !== true) continue;
          if (String(t.to || '').trim() !== this.vaultAddress) continue;
          const amtStr = t.amount_v2 || '0';
          if (BigInt(amtStr) <= 0n) continue;
          obs.push({
            type: 'l1_deposit',
            chain: 'DOT',
            asset: 'DOT',
            txid: normalizeChainTxid('DOT', t.hash || ''),
            vout: 0,
            amountAtomic: String(amtStr),
            confirmations: 2,
            blockHeight: Number(t.block_num || 0),
            senderAddr: t.from || null,
            memo: null,
          });
        }
        break;
      } catch {
        // try next subscan URL
      }
    }
    return obs;
  }
}

class ProtonAntelopeAdapter {
  constructor({ rpcUrl = null, rpcUrls = null, timeoutMs = 6000 } = {}) {
    this.urls = normalizeEndpointList(rpcUrls, rpcUrl);
    this.timeoutMs = timeoutMs;
  }

  async broadcastTx(pushBody) {
    let lastErr = 'proton_broadcast_failed';
    for (const base of this.urls) {
      try {
        const res = await httpRequest(`${base}/v1/chain/push_transaction`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(pushBody),
          timeoutMs: Math.max(this.timeoutMs, 10000),
        });
        if (res.statusCode >= 200 && res.statusCode < 300) {
          const d = JSON.parse(res.text || '{}');
          return { ok: true, txid: normalizeChainTxid('XPR', d.transaction_id || '') };
        }
        lastErr = `HTTP ${res.statusCode}: ${res.text.slice(0, 140)}`;
      } catch (err) {
        lastErr = err.message;
      }
    }
    return { ok: false, error: lastErr };
  }

  async verifyDirectDelivery(intent, config = null) {
    const claim = intent?.deliveryClaim;
    if (!claim?.txid || intent.destChain !== 'XPR') return null;
    const txid = normalizeChainTxid('XPR', claim.txid);
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    if (requiredAmt <= 0n) return null;
    const requiredConfs = getRequiredConfirmations(config, 'XPR', requiredAmt);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);

    let data = null;
    for (const base of this.urls) {
      try {
        const r = await httpRequest(`${base}/v2/history/get_transaction?id=${encodeURIComponent(txid)}`, { timeoutMs: this.timeoutMs });
        if (r.statusCode === 200) {
          const parsed = JSON.parse(r.text || '{}');
          if (parsed?.executed === true || Array.isArray(parsed?.actions)) {
            data = parsed;
            break;
          }
        }
      } catch {
        // try v1 history fallback
      }
      try {
        const r2 = await httpRequest(`${base}/v1/history/get_transaction`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: txid }),
          timeoutMs: this.timeoutMs,
        });
        if (r2.statusCode === 200) {
          const parsed = JSON.parse(r2.text || '{}');
          if (parsed?.trx?.trx?.actions || parsed?.traces) {
            data = parsed;
            break;
          }
        }
      } catch {
        // try next endpoint
      }
    }
    if (!data) return null;
    if (data.executed === false) return null;
    if (data.trx?.receipt?.status && data.trx.receipt.status !== 'executed') return null;
    const lib = Number(data.last_irreversible_block ?? data.lib ?? 0);
    const blkNum = Number(data.block_num ?? data.actions?.[0]?.block_num ?? 0);
    if (blkNum <= 0 || lib <= 0) return null;
    if (lib < blkNum) {
      return { verified: false, pendingSeen: true, txid, confirmations: 1 };
    }

    const rawActions = Array.isArray(data.actions)
      ? data.actions
      : Array.isArray(data.trx?.trx?.actions)
        ? data.trx.trx.actions
        : [];
    const seenSeq = new Set();
    let total = 0n;
    let matchedIdx = -1;
    for (let i = 0; i < rawActions.length; i++) {
      const wrap = rawActions[i];
      if (!wrap) continue;
      if (wrap.receipt?.receiver && wrap.receipt.receiver !== 'eosio.token') continue;
      const gSeq = wrap.global_sequence ?? wrap.receipt?.global_sequence;
      const aOrd = wrap.action_ordinal;
      const dedupKey = gSeq !== undefined ? `g:${gSeq}` : (aOrd !== undefined ? `a:${aOrd}` : null);
      if (dedupKey) {
        if (seenSeq.has(dedupKey)) continue;
        seenSeq.add(dedupKey);
      }
      const act = wrap.act || wrap;
      if (!act || act.account !== 'eosio.token' || act.name !== 'transfer') continue;
      const d = act.data || {};
      if (String(d.to || '').trim() !== intent.destAddr) continue;
      if (String(d.memo || '').trim() !== expectedMemo) continue;
      const parsedQty = parseProtonQuantityAtomic(d.quantity, 'XPR', 4);
      if (!parsedQty) continue;
      if (matchedIdx < 0) matchedIdx = i;
      total += parsedQty.amountAtomic;
    }
    if (total < requiredAmt) return null;
    return { verified: true, txid, vout: matchedIdx >= 0 ? matchedIdx : 0, amountAtomic: total.toString() };
  }
}

class CantonLedgerAdapter {
  constructor({ ledgerApiUrl = null, authToken = null, timeoutMs = 6000 } = {}) {
    this.ledgerApiUrl = ledgerApiUrl ? String(ledgerApiUrl).replace(/\/+$/, '') : null;
    this.authToken = authToken || null;
    this.timeoutMs = timeoutMs;
  }

  async verifyDirectDelivery(intent, config = null) {
    if (!this.ledgerApiUrl || !intent?.deliveryClaim?.txid || intent.destChain !== 'CC') return null;
    const txid = normalizeChainTxid('CC', intent.deliveryClaim.txid);
    const requiredAmt = BigInt(intent.promisedAmountOut || intent.minAmountOut || '0');
    const decimals = Number(config?.assets?.CC?.decimals ?? 10);
    const expectedMemo = intent.expectedMemoOverride || buildRfqFillMemo(intent.id);
    const headers = this.authToken ? { Authorization: `Bearer ${this.authToken}` } : {};
    const res = await httpRequest(`${this.ledgerApiUrl}/v2/updates/transaction-by-id/${encodeURIComponent(txid)}`, {
      headers,
      timeoutMs: this.timeoutMs,
    });
    if (res.statusCode !== 200) return null;
    const tree = JSON.parse(res.text || '{}');
    return verifyCantonTransactionTree({
      tree: tree.transaction || tree,
      expectedReceiverParty: intent.destAddr,
      minAmountAtomic: requiredAmt,
      decimals,
      expectedMemo,
      expectedSenderParty: intent.solverSourceAddr || null,
    });
  }
}

module.exports = {
  DEFAULT_MAINNET_RPC_CONFIG,
  httpRequest,
  jsonRpcCall,
  isLocalDaemonUrl,
  mergeRpcConfigSecrets,
  normalizeEndpointList,
  crossVerifyEndpoints,
  resolveCanonicalIntentResults,
  BitcoindRpcAdapter,
  BitcoinEsploraBinaryAdapter,
  ZcashDashRpcAdapter,
  DogecoinRpcAdapter,
  EvmRpcAdapter,
  VechainThorAdapter,
  CosmosLcdAdapter,
  MoveRpcAdapter,
  KaspaRestAdapter,
  PolkadotRpcAdapter,
  ProtonAntelopeAdapter,
  CantonLedgerAdapter,
  XrplRpcAdapter,
  StellarHorizonAdapter,
  CardanoKoiosBinaryAdapter,
  SolanaRpcAdapter,
  AlgorandRpcAdapter,
  NearRpcAdapter,
  MoneroDaemonRpcAdapter,
  SuperDexLiveBridge,
};
