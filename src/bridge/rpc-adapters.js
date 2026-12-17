'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');

const { canonicalStringify } = require('../core/superdex');
const { parseDecimalToAtomic, formatAtomicToDecimal } = require('../core/amounts');
const {
  parseRawBitcoinTx,
  parseRawBitcoinBlock,
  computeTapSighash,
  serializeSegWitTx,
} = require('../chains/bitcoin-taproot');
const {
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
  parseRawCardanoTx,
} = require('../chains/cardano');
const {
  buildXrplPayment,
  buildXrplPayChannelClaim,
  buildStellarPaymentTx,
} = require('../chains/tx-codecs');
const {
  BitcoinVaultIndexer,
  parseXrplDepositObservation,
  parseStellarDepositObservation,
} = require('./mesh-bridge');
const {
  bftAgree,
  ensureClusterFrostKeys,
  signFrostOverNpl,
  collectMultiSignOverNpl,
} = require('./npl-bus');

// ---------------------------------------------------------------------------
// Minimal Outbound HTTP/HTTPS Client Helper (Zero Servers, Zero Dependencies)
// ---------------------------------------------------------------------------
function httpRequest(urlStr, { method = 'GET', headers = {}, body = null, timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const transport = u.protocol === 'https:' ? https : http;
    const reqHeaders = { ...headers };
    const payload = body !== null && body !== undefined
      ? (Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'))
      : null;
    if (payload) reqHeaders['Content-Length'] = payload.length;

    const req = transport.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: `${u.pathname}${u.search}`,
        method,
        headers: reqHeaders,
        timeout: timeoutMs,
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

// ---------------------------------------------------------------------------
// 1. Local bitcoind JSON-RPC Adapter (Raw Binary Block Scanning + -prune=550 Safe)
// ---------------------------------------------------------------------------
class BitcoindRpcAdapter {
  constructor({
    rpcUrl,
    rpcUser = null,
    rpcPassword = null,
    vaultScriptPubKeyHex,
    indexFilePath = null,
    startHeight = null,
    maxBlocksPerRound = 25,
    timeoutMs = 5000,
  }) {
    this.rpcUrl = rpcUrl;
    this.authHeader = rpcUser !== null && rpcPassword !== null
      ? `Basic ${Buffer.from(`${rpcUser}:${rpcPassword}`).toString('base64')}`
      : null;
    this.startHeight = startHeight;
    this.maxBlocksPerRound = maxBlocksPerRound;
    this.timeoutMs = timeoutMs;
    this.indexer = new BitcoinVaultIndexer({ vaultScriptPubKeyHex, indexFilePath });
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

    return this.indexer.getDepositObservations(tipHeight);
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
    indexFilePath = null,
    startHeight = null,
    timeoutMs = 6000,
  }) {
    const rawList = Array.isArray(esploraUrls) && esploraUrls.length > 0
      ? esploraUrls
      : (esploraUrl ? [esploraUrl] : []);
    this.urls = rawList.map((u) => String(u).replace(/\/+$/, '')).filter(Boolean);
    if (this.urls.length === 0) {
      throw new Error('BitcoinEsploraBinaryAdapter requires esploraUrls or esploraUrl');
    }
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
          chain: 'BTC',
          asset: 'BTC',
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
}

// ---------------------------------------------------------------------------
// 2. Local xahaud / rippled JSON-RPC Adapter (Strict DeliveredAmount Guard)
// ---------------------------------------------------------------------------
class XrplRpcAdapter {
  constructor({ chain = 'XAH', rpcUrl, vaultAccount, cacheDir = null, startLedger = null, iouDecimals = 6, timeoutMs = 5000 }) {
    this.chain = chain;
    this.rpcUrl = rpcUrl;
    this.vaultAccount = vaultAccount;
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
    const res = await httpRequest(this.rpcUrl, { method: 'POST', headers, body, timeoutMs: this.timeoutMs });
    const parsed = JSON.parse(res.text);
    const result = parsed.result || parsed;
    if (result.status === 'error') {
      throw new Error(`XRPL/Xahau ${method} error: ${result.error_message || result.error}`);
    }
    return result;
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
      });
      if (obs) observations.push(obs);
      const li = Number(tx?.ledger_index ?? entry.ledger_index ?? -1);
      if (li > maxLedger) maxLedger = li;
    }
    if (maxLedger > this.lastLedger) {
      this.lastLedger = maxLedger;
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
    const engine = res.engine_result || '';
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
    // closed in a ledger (e.g. tefPAST_SEQ), verify the exact txHash directly via `tx` lookup!
    const lookupHash = expectedTxHash || res.tx_json?.hash || null;
    if (lookupHash) {
      try {
        const txRes = await this.rpc('tx', { transaction: lookupHash });
        const confirmedOk = txRes?.validated === true
          ? txRes?.meta?.TransactionResult === 'tesSUCCESS'
          : Boolean(txRes?.Account || txRes?.tx_json?.Account);
        if (confirmedOk) {
          return {
            ok: true,
            engineResult: engine || 'tefALREADY_CONFIRMED',
            txHash: lookupHash,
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
      error: engine || 'submit_failed',
    };
  }
}

// ---------------------------------------------------------------------------
// 3. Local Stellar Horizon Adapter (Pure BigInt Stroops + XDR Envelope Broadcast)
// ---------------------------------------------------------------------------
class StellarHorizonAdapter {
  constructor({
    horizonUrl,
    vaultAccount,
    networkPassphrase = 'Public Global Stellar Network ; September 2015',
    cacheDir = null,
    startCursor = null,
    timeoutMs = 5000,
  }) {
    this.horizonUrl = horizonUrl.replace(/\/+$/, '');
    this.vaultAccount = vaultAccount;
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

  async observeDeposits() {
    const cursorPart = this.lastPagingToken ? `&cursor=${encodeURIComponent(this.lastPagingToken)}` : '';
    const url = `${this.horizonUrl}/accounts/${this.vaultAccount}/payments?order=asc&limit=50&join=transactions${cursorPart}`;
    const res = await httpRequest(url, { method: 'GET', timeoutMs: this.timeoutMs });
    if (res.statusCode !== 200) return [];
    const body = JSON.parse(res.text);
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
      if (p.asset_type !== 'native') continue;
      const stroops = parseDecimalToAtomic(String(p.amount), 7);
      const memo = p.memo !== undefined && p.memo !== null ? p.memo : (p.transaction?.memo ?? null);
      const obs = parseStellarDepositObservation({
        vaultAccount: this.vaultAccount,
        txHash: p.transaction_hash,
        sourceAccount: p.from,
        destination: p.to,
        asset: 'XLM',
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
    const res = await httpRequest(`${this.horizonUrl}/accounts/${this.vaultAccount}`, {
      method: 'GET',
      timeoutMs: this.timeoutMs,
    });
    if (res.statusCode !== 200) throw new Error(`Stellar account fetch failed (${res.statusCode})`);
    const acct = JSON.parse(res.text);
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
  }

  _initAdapters(vaultAddresses, btcScriptPubKeyHex, adaAddressHex = null) {
    if (this.rpcConfig.btc?.rpcUrl && btcScriptPubKeyHex && !this.adapters.btc) {
      this.adapters.btc = new BitcoindRpcAdapter({
        ...this.rpcConfig.btc,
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
        vaultAddress: vaultAddresses.BTC,
        vaultScriptPubKeyHex: btcScriptPubKeyHex,
        indexFilePath: path.join(this.cacheDir, 'btc-esplora-cache.json'),
        timeoutMs: Math.max(this.timeoutMs, 6000),
      });
    }
    if (this.rpcConfig.xah?.rpcUrl && vaultAddresses.XAH && !this.adapters.xah) {
      this.adapters.xah = new XrplRpcAdapter({
        chain: 'XAH',
        rpcUrl: this.rpcConfig.xah.rpcUrl,
        vaultAccount: vaultAddresses.XAH,
        cacheDir: this.cacheDir,
        startLedger: this.rpcConfig.xah.startLedger ?? null,
        timeoutMs: this.timeoutMs,
      });
    }
    if (this.rpcConfig.xrp?.rpcUrl && vaultAddresses.XRP && !this.adapters.xrp) {
      this.adapters.xrp = new XrplRpcAdapter({
        chain: 'XRP',
        rpcUrl: this.rpcConfig.xrp.rpcUrl,
        vaultAccount: vaultAddresses.XRP,
        cacheDir: this.cacheDir,
        startLedger: this.rpcConfig.xrp.startLedger ?? null,
        timeoutMs: this.timeoutMs,
      });
    }
    if (this.rpcConfig.xlm?.horizonUrl && vaultAddresses.XLM && !this.adapters.xlm) {
      this.adapters.xlm = new StellarHorizonAdapter({
        horizonUrl: this.rpcConfig.xlm.horizonUrl,
        vaultAccount: vaultAddresses.XLM,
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

    const keys = await ensureClusterFrostKeys({
      ctx,
      broker,
      keyDir: this.keyDir,
      config,
      timeoutMs: this.timeoutMs,
    });
    this.keys = keys;

    let vaultInit = null;
    if (keys.ready) {
      this._initAdapters(keys.vaultAddresses, keys.btcScriptPubKeyHex, keys.adaAddressHex);
      if (
        !state.vaultAddresses?.BTC ||
        state.vaultAddresses.BTC !== keys.vaultAddresses.BTC ||
        !state.vaultAddresses?.ADA ||
        state.vaultAddresses.ADA !== keys.vaultAddresses.ADA ||
        !state.vaultAdaAddressHex ||
        !state.signerList
      ) {
        vaultInit = {
          vaultAddresses: keys.vaultAddresses,
          vaultScriptPubKeyHex: keys.btcScriptPubKeyHex,
          vaultAdaAddressHex: keys.adaAddressHex || null,
          signerList: keys.signerList || null,
        };
      }
    }

    // Poll enabled local L1 daemons (never let one unreachable daemon hang the round)
    const localObs = [];
    const pollTasks = [];
    const pollEvery = Math.max(1, Number(this.rpcConfig.pollEveryRounds ?? 1));
    const shouldPoll = Number(ctx.lclSeqNo) % pollEvery === 0;
    if (shouldPoll && this.adapters.btc) {
      pollTasks.push(this.adapters.btc.syncAndObserve().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.xah) {
      pollTasks.push(this.adapters.xah.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.xrp) {
      pollTasks.push(this.adapters.xrp.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.xlm) {
      pollTasks.push(this.adapters.xlm.observeDeposits().then((o) => localObs.push(...o)).catch(() => {}));
    }
    if (shouldPoll && this.adapters.ada) {
      pollTasks.push(this.adapters.ada.syncAndObserve().then((o) => localObs.push(...o)).catch(() => {}));
    }
    await Promise.all(pollTasks);

    const localBlame = this._consumeLocalPendingBlame();

    // Exchange local observations + blame over private NPL so all nodes tally identically
    const votes = await broker.vote(
      `obs-${ctx.lclSeqNo}`,
      { observations: localObs, blamed: localBlame },
      { expected: broker.members.length, timeoutMs: this.timeoutMs }
    );

    const threshold = Number(config.quorumThreshold ?? Math.max(2, Math.ceil((2 * broker.members.length) / 3)));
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

    for (const intent of intents) {
      if (intent.type === 'btc_taproot_payout' || intent.type === 'btc_taproot_sweep') {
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
        let status = 'submitted';
        let errMsg = null;
        if (this.adapters.btc) {
          const bc = await this.adapters.btc.broadcastTx(serialized.rawHex);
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
        intent.type === 'xahau_lease_extend' ||
        intent.type === 'xahau_paychannel_claim' ||
        intent.type === 'xrpl_paychannel_claim'
      ) {
        const isXah = intent.chain === 'XAH';
        const adapter = isXah ? this.adapters.xah : this.adapters.xrp;
        const vaultAccount = isXah ? this.keys.vaultAddresses.XAH : this.keys.vaultAddresses.XRP;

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
          timeoutMs: this.timeoutMs,
        });
        const agreedSeq = bftAgree(seqVotes, threshold);
        const seq = agreedSeq.agreed ? agreedSeq.value : localSeq;
        const chainCfg = isXah ? (this.rpcConfig.xah || {}) : (this.rpcConfig.xrp || {});
        const networkId = chainCfg.networkId !== undefined
          ? (chainCfg.networkId || undefined)
          : (isXah ? 21337 : undefined);
        const feeDrops = String(Math.max(12, (1 + threshold) * Number(chainCfg.baseFeeDrops ?? 50)));

        const txFields = intent.type.endsWith('paychannel_claim')
          ? buildXrplPayChannelClaim({
              account: vaultAccount,
              channelIdHex: intent.channelIdHex,
              balanceDrops: intent.balanceDrops,
              amountDrops: intent.amountDrops,
              signatureHex: intent.signatureHex,
              publicKeyHex: intent.publicKeyHex,
              feeDrops,
              sequence: seq,
              networkId,
            })
          : buildXrplPayment({
              account: vaultAccount,
              destination: intent.destAddr || intent.hostAccount,
              amount: intent.issuer
                ? {
                    value: formatAtomicToDecimal(
                      BigInt(intent.amount),
                      Number(config?.assets?.[intent.asset]?.decimals ?? 6)
                    ),
                    currency: intent.asset,
                    issuer: intent.issuer,
                  }
                : intent.amount,
              feeDrops,
              sequence: seq,
              networkId,
              memoText: intent.reason || intent.type,
            });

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
        let status = 'submitted';
        let errMsg = null;
        if (adapter) {
          const sub = await adapter.submitMultiSigned(msig.txBlobHex, msig.txHash);
          if (!sub.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = sub.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: msig.txHash, error: errMsg });
      } else if (intent.type === 'stellar_payment') {
        const adapter = this.adapters.xlm;
        const passphrase = this.rpcConfig.xlm?.networkPassphrase || 'Public Global Stellar Network ; September 2015';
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
          timeoutMs: this.timeoutMs,
        });
        const agreedSeq = bftAgree(seqVotes, threshold);
        const seq = BigInt(agreedSeq.agreed ? agreedSeq.value : localSeq);

        const txXdr = buildStellarPaymentTx({
          source: this.keys.vaultAddresses.XLM,
          destination: intent.destAddr,
          amountStroops: BigInt(intent.amount),
          feeStroops: Math.max(100, (1 + threshold) * 200),
          sequence: seq,
          memoText: 'SDEX1',
        });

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
        let status = 'submitted';
        let errMsg = null;
        if (adapter) {
          const sub = await adapter.submitEnvelope(msig.envelope, msig.txHash);
          if (!sub.ok) {
            status = 'rejected_pre_broadcast';
            errMsg = sub.error;
          }
        }
        localResults.push({ intentId: intent.id, type: intent.type, status, txid: msig.txHash, error: errMsg });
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
      }
    }

    // Critical HotPocket stateHash guarantee: BFT-agree on the exact intentResults array
    // and NEVER fall back to node-local `localResults` when NPL votes are present!
    const resVotes = await broker.vote(`intent-res-${ctx.lclSeqNo}`, localResults, {
      expected: broker.members.length,
      timeoutMs: this.timeoutMs,
    });
    const agreed = bftAgree(resVotes, threshold);
    return agreed.agreed ? agreed.value : resolveCanonicalIntentResults(intents, resVotes, localResults);
  }
}

function resolveCanonicalIntentResults(intents, resVotes, localResults = []) {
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

  const resolved = [];
  for (let idx = 0; idx < intents.length; idx++) {
    const intent = intents[idx];
    const allForIntent = [];
    const submittedForIntent = [];
    for (const v of resVotes) {
      const entry = Array.isArray(v?.data) ? v.data[idx] : null;
      if (!entry || entry.intentId !== intent.id) continue;
      allForIntent.push(entry);
      if (entry.status === 'submitted') {
        submittedForIntent.push({ ...entry, error: null });
      }
    }
    if (submittedForIntent.length > 0) {
      // Broadcast monotonicity: once >= 1 UNL node confirmed broadcast of a threshold-signed L1 tx,
      // every honest node MUST record `submitted` identically (prevents 2-vs-3 geo-anycast splits).
      resolved.push(pickByCountAndHash(submittedForIntent));
    } else if (allForIntent.length > 0) {
      resolved.push(pickByCountAndHash(allForIntent));
    } else if (localResults[idx]) {
      resolved.push(localResults[idx]);
    }
  }
  return resolved;
}

module.exports = {
  httpRequest,
  jsonRpcCall,
  resolveCanonicalIntentResults,
  BitcoindRpcAdapter,
  BitcoinEsploraBinaryAdapter,
  XrplRpcAdapter,
  StellarHorizonAdapter,
  CardanoKoiosBinaryAdapter,
  SuperDexLiveBridge,
};
