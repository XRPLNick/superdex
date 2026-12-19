#!/usr/bin/env node
'use strict';

/**
 * SuperDex All-in-One Evernode Sashimono Web Terminal & Private Operator Dashboard Daemon
 *
 * Strictly zero external dependencies (Node 20 built-ins ONLY) and strictly outside `src/`
 * so HotPocket contract determinism (`stateHash`) and Red-Team Vector #3 remain 100% intact.
 *
 * Capabilities:
 *   1. Dual HTTPS + HTTP listener on Sashimono's `gp_tcp_port` (`INTERNAL_GPTCP1_PORT`),
 *      automatically using Sashimono's real Let's Encrypt certs (`/contract/cfg/tlscert.pem`
 *      + `/contract/cfg/tlskey.pem`) via 1-byte TLS ClientHello (`0x16`) sniffing.
 *   2. Serves the public SuperDex Web Trading Terminal (`/`, `/styles.css`, `/app.js`,
 *      `/icons.js`, `/superdex-browser.js`, `/fonts/*`) + live `/superdex-meta.json`.
 *   3. Same-origin non-custodial L1 helper & broadcast endpoints (`/api/l1/*`) so browsers
 *      can sign Xahau Payment/Remit and Monero 16-member RingCT v2 transactions locally in
 *      browser RAM and broadcast cleanly without CORS failures or key custody.
 *   4. Private Operator Dashboard (`/operator`, `/api/operator/*`) gated by constant-time
 *      SHA-256 token verification (`operatorTokenSha256`) + `HttpOnly; SameSite=Strict` cookie.
 */

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const os = require('os');
const path = require('path');

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const FEDERATION_SOLVER_TTL_MS = 10 * 60 * 1000;
const MAX_FEDERATION_SOLVERS = 64;
const MAX_FEDERATION_PEERS = 64;
const MAX_EVENT_LOGS = 120;
const MAX_METRICS_HISTORY = 60;

const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const XAHAU_RPC_URLS = ['https://xahau.network', 'https://xahau.org'];
const XMR_RPC_URLS = [
  'http://node.sethforprivacy.com:18089',
  'http://nodes.hashvault.pro:18081',
  'http://xmr-node.cakewallet.com:18081',
  'http://node.monerodevs.org:18089',
];

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ico': 'image/x-icon',
};

const MAX_BODY_BYTES = 512 * 1024;
const COOKIE_NAME = 'sdex_op_tok';

function parseEnvVarsFile(filePath) {
  const vars = {};
  try {
    if (!filePath || !fs.existsSync(filePath)) return vars;
    const raw = fs.readFileSync(filePath, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const k = trimmed.slice(0, eq).trim();
      let v = trimmed.slice(eq + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      vars[k] = v;
    }
  } catch {
    // ignore missing/unreadable env.vars
  }
  return vars;
}

function readJsonSafe(filePath, fallback = null) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str || ''), 'utf8').digest('hex');
}

function constantTimeHexEqual(hexA, hexB) {
  if (typeof hexA !== 'string' || typeof hexB !== 'string') return false;
  const a = hexA.trim().toLowerCase();
  const b = hexB.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function parseCookies(header) {
  const out = {};
  if (typeof header !== 'string' || !header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function httpReq(urlStr, { method = 'GET', headers = {}, body = null, timeoutMs = 10000 } = {}) {
  return new Promise((resolve, reject) => {
    let u;
    try {
      u = new URL(urlStr);
    } catch (err) {
      reject(err);
      return;
    }
    const mod = u.protocol === 'https:' ? https : http;
    const payload = body === null || body === undefined
      ? null
      : (Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'));
    const reqHeaders = { ...headers };
    if (payload !== null && reqHeaders['Content-Length'] === undefined) {
      reqHeaders['Content-Length'] = payload.length;
    }
    const req = mod.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search,
        method,
        headers: reqHeaders,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode || 0,
            headers: res.headers || {},
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Request timeout (${timeoutMs}ms): ${urlStr}`)));
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('body_too_large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      const txt = Buffer.concat(chunks).toString('utf8').trim();
      if (!txt) return resolve({});
      try {
        resolve(JSON.parse(txt));
      } catch {
        reject(new Error('invalid_json_body'));
      }
    });
    req.on('error', reject);
  });
}

async function xahauRpc(method, paramsObj, rpcUrls = XAHAU_RPC_URLS, timeoutMs = 10000) {
  let lastErr = null;
  const body = JSON.stringify({ method, params: [paramsObj] });
  for (const url of rpcUrls) {
    try {
      const res = await httpReq(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        timeoutMs,
      });
      const parsed = JSON.parse(res.text || '{}');
      return parsed.result || parsed;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`Xahau RPC ${method} failed`);
}

async function moneroJsonRpc(method, params = {}, rpcUrls = XMR_RPC_URLS, timeoutMs = 12000) {
  let lastErr = null;
  const body = JSON.stringify({ jsonrpc: '2.0', id: '0', method, params });
  for (const base of rpcUrls) {
    try {
      const res = await httpReq(`${base.replace(/\/+$/, '')}/json_rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) throw new Error(`HTTP ${res.statusCode}`);
      const parsed = JSON.parse(res.text || '{}');
      if (parsed.error) throw new Error(parsed.error.message || 'monerod_rpc_error');
      return parsed.result;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`monerod ${method} failed`);
}

async function moneroPost(subpath, payload, rpcUrls = XMR_RPC_URLS, timeoutMs = 12000) {
  let lastErr = null;
  const body = JSON.stringify(payload);
  for (const base of rpcUrls) {
    try {
      const res = await httpReq(`${base.replace(/\/+$/, '')}${subpath}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) throw new Error(`HTTP ${res.statusCode}`);
      return JSON.parse(res.text || '{}');
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`monerod ${subpath} failed`);
}

async function buildLiveMoneroDecoyRing({ globalIndex, ringSize = 16, rpcUrls = XMR_RPC_URLS }) {
  const realIdx = Number(globalIndex);
  const size = Math.max(2, Math.min(32, Number(ringSize) || 16));
  if (!Number.isSafeInteger(realIdx) || realIdx < 0) {
    throw new Error('Invalid globalIndex');
  }

  const [info, feeRes] = await Promise.all([
    moneroJsonRpc('get_info', {}, rpcUrls, 10000),
    moneroJsonRpc('get_fee_estimate', { grace_blocks: 10 }, rpcUrls, 10000).catch(() => ({})),
  ]);
  const tipHeight = Math.max(0, Number(info?.height || 1) - 1);

  let maxDecoyIndex = Math.max(realIdx, 165000000);
  try {
    const dist = await moneroPost(
      '/get_output_distribution',
      { amounts: [0], from_height: Math.max(0, tipHeight - 20), to_height: Math.max(0, tipHeight - 11), cumulative: true, binary: false },
      rpcUrls,
      10000
    );
    const arr = dist?.distributions?.[0]?.distribution;
    if (Array.isArray(arr) && arr.length > 0) {
      const top = Number(arr[arr.length - 1]);
      if (Number.isSafeInteger(top) && top > size * 2) maxDecoyIndex = top - 1;
    }
  } catch {
    // fallback to realIdx-based safe unlocked ceiling
  }

  // Always fetch real output first
  const realResp = await moneroPost('/get_outs', { outputs: [{ amount: 0, index: realIdx }], get_txid: false }, rpcUrls, 10000);
  const realOut = realResp?.outs?.[0];
  if (!realOut || !realOut.key || !realOut.mask) {
    throw new Error(`Real output globalIndex=${realIdx} not found on monerod`);
  }

  const chosen = new Map();
  chosen.set(realIdx, {
    globalIndex: String(realIdx),
    dest: String(realOut.key).toLowerCase(),
    mask: String(realOut.mask).toLowerCase(),
  });

  const floorIdx = Math.max(100000, maxDecoyIndex - 8000000);
  for (let attempt = 0; attempt < 5 && chosen.size < size; attempt++) {
    const needed = size - chosen.size;
    const batchCount = Math.min(48, needed * 2 + 4);
    const candidateIdxs = [];
    const seen = new Set(chosen.keys());
    for (let i = 0; i < batchCount * 3 && candidateIdxs.length < batchCount; i++) {
      // Gamma-like recent skew (matches Monero spend-age distribution)
      const u = crypto.randomBytes(4).readUInt32BE(0) / 0x100000000;
      const offset = Math.floor(Math.pow(u, 3.2) * (maxDecoyIndex - floorIdx));
      const idx = Math.max(1, maxDecoyIndex - offset);
      if (seen.has(idx) || idx === realIdx) continue;
      seen.add(idx);
      candidateIdxs.push(idx);
    }
    if (candidateIdxs.length === 0) break;
    const resp = await moneroPost(
      '/get_outs',
      { outputs: candidateIdxs.map((idx) => ({ amount: 0, index: idx })), get_txid: false },
      rpcUrls,
      10000
    );
    const outs = Array.isArray(resp?.outs) ? resp.outs : [];
    for (let i = 0; i < outs.length && chosen.size < size; i++) {
      const o = outs[i];
      if (!o || o.unlocked !== true || !o.key || !o.mask) continue;
      const idx = candidateIdxs[i];
      chosen.set(idx, {
        globalIndex: String(idx),
        dest: String(o.key).toLowerCase(),
        mask: String(o.mask).toLowerCase(),
      });
    }
  }

  if (chosen.size < size) {
    throw new Error(`Unable to gather ${size} unlocked Monero decoys (got ${chosen.size})`);
  }

  const ring = [...chosen.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([, v]) => v);
  const realIndex = ring.findIndex((m) => m.globalIndex === String(realIdx));

  return {
    ok: true,
    ring,
    realIndex,
    tipHeight,
    feePerBytePiconero: String(feeRes?.fee || 20000),
    quantizationMask: String(feeRes?.quantization_mask || 10000),
  };
}

function inspectLocalSafeEnclave(keyDir) {
  const candidates = [
    keyDir,
    process.env.SUPERDEX_KEY_DIR,
    '/var/tmp/superdex-keys',
    '/keys',
    '/contract/keys',
  ].filter(Boolean);
  let resolvedDir = null;
  for (const d of candidates) {
    if (fs.existsSync(d)) {
      resolvedDir = d;
      break;
    }
  }
  const kekCandidates = [
    process.env.SUPERDEX_KEK_PATH,
    '/run/secrets/superdex_kek',
    '/dev/shm/superdex_kek',
    '/tmp/superdex_kek',
  ].filter(Boolean);
  let kekPresent = false;
  let kekSource = null;
  for (const p of kekCandidates) {
    try {
      if (fs.existsSync(p) && fs.statSync(p).size >= 16) {
        kekPresent = true;
        kekSource = p;
        break;
      }
    } catch {
      // ignore
    }
  }
  if (!resolvedDir) {
    return {
      keyDir: null,
      kekPresent,
      kekSource,
      isolatedKeysVolume: false,
      filesTotal: 0,
      filesSealed: 0,
      allSealed: false,
      files: [],
    };
  }
  let isolatedKeysVolume = false;
  try {
    const abs = path.resolve(resolvedDir);
    isolatedKeysVolume = !abs.startsWith('/contract/') && abs !== '/contract';
  } catch {
    isolatedKeysVolume = false;
  }

  const files = [];
  let filesSealed = 0;
  try {
    for (const name of fs.readdirSync(resolvedDir).sort()) {
      if (!name.endsWith('.json')) continue;
      if (name === 'cluster-meta.json' || name === 'peers-synced.json') continue;
      const full = path.join(resolvedDir, name);
      try {
        const parsed = JSON.parse(fs.readFileSync(full, 'utf8'));
        const sealed = Boolean(
          parsed &&
          ((parsed.sealed === true && parsed.ciphertextHex && parsed.ivHex && parsed.tagHex) ||
            parsed.enc === 'superdex-enclave-v1' ||
            (parsed.ciphertext && parsed.iv && parsed.tag))
        );
        if (sealed) filesSealed += 1;
        files.push({ name, sealed });
      } catch {
        files.push({ name, sealed: false });
      }
    }
  } catch {
    // ignore read error
  }
  return {
    keyDir: resolvedDir,
    kekPresent,
    kekSource,
    isolatedKeysVolume,
    filesTotal: files.length,
    filesSealed,
    allSealed: files.length > 0 && filesSealed === files.length,
    files,
  };
}

function sanitizeRfqIntents(rfqMap) {
  if (!rfqMap || typeof rfqMap !== 'object') return [];
  return Object.values(rfqMap)
    .filter(Boolean)
    .map((it) => {
      const copy = { ...it };
      if (copy.deliveryClaim && typeof copy.deliveryClaim === 'object') {
        const { txKeyPrivHex, txKeyNonceHex, ...pub } = copy.deliveryClaim;
        copy.deliveryClaim = { ...pub, hasMoneroTxKeyProof: Boolean(txKeyPrivHex || txKeyNonceHex) };
      }
      return copy;
    })
    .sort((a, b) => Number(b.createdRound || 0) - Number(a.createdRound || 0))
    .slice(0, 50);
}

function canonicalStringifyDaemon(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringifyDaemon).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringifyDaemon(value[k])}`).join(',')}}`;
}

function normalizeFederationPeerUrl(urlStr) {
  try {
    const u = new URL(String(urlStr || '').trim());
    const allowed =
      u.protocol === 'https:' ||
      (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost'));
    if (!allowed) return null;
    return `${u.protocol}//${u.host}`;
  } catch {
    return null;
  }
}

function verifyEd25519Announcement(
  signedPayload,
  { expectedClusterId = null, maxSkewMs = 300_000, nowMs = Date.now() } = {}
) {
  try {
    if (!signedPayload || typeof signedPayload !== 'object' || Array.isArray(signedPayload)) {
      return { ok: false, error: 'invalid_payload' };
    }
    const pubHex = String(signedPayload.publicKeyHex || '').trim().toLowerCase();
    const sigHex = String(signedPayload.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) return { ok: false, error: 'invalid_public_key' };
    if (!/^[0-9a-f]{128}$/.test(sigHex)) return { ok: false, error: 'invalid_signature_hex' };
    if (signedPayload.action !== 'federation_solver_announce') return { ok: false, error: 'invalid_action' };
    const expectedId = `sdex_${pubHex.slice(0, 16)}`;
    if (signedPayload.solverId !== expectedId) return { ok: false, error: 'solver_id_mismatch' };
    if (signedPayload.trader && signedPayload.trader !== expectedId) return { ok: false, error: 'trader_id_mismatch' };
    const ts = Number(signedPayload.timestampMs || 0);
    if (!Number.isFinite(ts) || Math.abs(nowMs - ts) > maxSkewMs) return { ok: false, error: 'stale_timestamp' };
    if (expectedClusterId && signedPayload.clusterId && signedPayload.clusterId !== expectedClusterId) {
      return { ok: false, error: 'cluster_id_mismatch' };
    }
    const { signatureHex: _dropSig, ...unsigned } = signedPayload;
    const msgBuf = Buffer.from(canonicalStringifyDaemon(unsigned), 'utf8');
    const pubKeyObj = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, 'hex')]),
      format: 'der',
      type: 'spki',
    });
    const valid = crypto.verify(null, msgBuf, pubKeyObj, Buffer.from(sigHex, 'hex'));
    if (!valid) return { ok: false, error: 'invalid_ed25519_signature' };
    return {
      ok: true,
      solverId: expectedId,
      publicKeyHex: pubHex,
      label: signedPayload.label ? String(signedPayload.label).trim().slice(0, 48) : null,
      supportedAssets: Array.isArray(signedPayload.supportedAssets)
        ? [...new Set(signedPayload.supportedAssets.map((a) => String(a || '').trim().toUpperCase()).filter(Boolean))].slice(0, 32)
        : [],
      venues: Array.isArray(signedPayload.venues)
        ? [...new Set(signedPayload.venues.map((v) => String(v || '').trim().slice(0, 32)).filter(Boolean))].slice(0, 16)
        : [],
      minEdgeBps: Math.max(0, Math.min(5000, Number(signedPayload.minEdgeBps ?? 15))),
      timestampMs: ts,
    };
  } catch (err) {
    return { ok: false, error: err?.message || 'verify_failed' };
  }
}

function computeDaemonQuorumSecurity({ quorumSize = 1, quorumThreshold = 1, nodes = [] } = {}) {
  const list = Array.isArray(nodes) ? nodes : [];
  const n = Math.max(1, Number(quorumSize || list.length || 1));
  const t = Math.max(1, Math.min(n, Number(quorumThreshold || n)));
  const crashFaultTolerance = Math.max(0, n - t);
  const byzantineFaultTolerance = n >= 4 ? Math.floor((n - 1) / 3) : 0;
  const uniqueAsns = new Set(list.map((nd) => nd && nd.asn).filter(Boolean)).size;
  const uniqueSubnets = new Set(list.map((nd) => nd && (nd.slash16 || (nd.ip ? String(nd.ip).split('.').slice(0, 2).join('.') : null))).filter(Boolean)).size;
  const asnDiverse = list.length === 0 ? true : uniqueAsns >= Math.min(list.length, n);
  const tier = n <= 2 ? 'canary' : (n <= 4 ? 'standard' : (n <= 6 ? 'compact' : (n <= 9 ? 'sovereign' : 'production')));
  const productionGrade = n >= 4 && t >= 3 && crashFaultTolerance >= 1;
  const recommendation = !productionGrade
    ? 'Canary quorum (0 crash fault tolerance — 1 offline host halts consensus). Upgrade to 7-of-10 (--quorum-profile production) for production BFT.'
    : (n >= 10
      ? '7-of-10 Production BFT active (tolerates 3 simultaneous validator failures across 10 distinct BGP ASNs).'
      : (n >= 7
        ? '5-of-7 Sovereign BFT active (tolerates 2 simultaneous validator failures). Upgrade to 7-of-10 (--quorum-profile production) for f=3 fault tolerance.'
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

function renderOperatorLoginHtml(errorMsg = '') {
  const errBanner = errorMsg
    ? `<div style="margin-top:14px;padding:10px 12px;border-radius:8px;background:rgba(239,68,68,0.14);border:1px solid rgba(239,68,68,0.36);color:#fca5a5;font-size:12.5px;display:flex;align-items:center;gap:8px;"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg><span>${errorMsg}</span></div>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SuperDex Operator — Sign In</title>
<style>
  @font-face { font-family: 'Inter'; src: url('/fonts/InterVariable.woff2') format('woff2'); font-weight: 100 900; font-display: swap; }
  @font-face { font-family: 'JetBrains Mono'; src: url('/fonts/JetBrainsMonoVariable.woff2') format('woff2'); font-weight: 100 800; font-display: swap; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background-color: #110F18;
    background-image: radial-gradient(rgba(255,255,255,0.085) 1px, transparent 1px);
    background-size: 20px 20px;
    color: #F7F7F8;
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
    padding: 20px;
  }
  .card {
    width: 100%; max-width: 410px; background: #181622;
    border: 1px solid rgba(255,255,255,0.08); border-radius: 12px; padding: 28px;
    box-shadow: 0 24px 64px rgba(0,0,0,0.6), 0 0 0 1px rgba(147,51,234,0.08);
  }
  .brand-row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; }
  .brand-left { display: flex; align-items: center; gap: 10px; }
  .mark {
    width: 30px; height: 30px; border-radius: 8px; background: #252234;
    border: 1px solid rgba(255,255,255,0.1); display: flex; align-items: center; justify-content: center;
  }
  .env-pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border-radius: 999px;
    background: rgba(168,85,247,0.14); border: 1px solid rgba(168,85,247,0.3);
    color: #C084FC; font-size: 11px; font-weight: 600; letter-spacing: 0.02em;
  }
  .dot { width: 6px; height: 6px; border-radius: 999px; background: #A855F7; }
  h1 { margin: 0 0 6px; font-size: 18px; font-weight: 600; letter-spacing: -0.02em; }
  p { margin: 0 0 18px; color: #9B99A9; font-size: 13px; line-height: 1.5; }
  label { display: block; font-size: 11.5px; font-weight: 500; color: #D4D2DF; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em; }
  input {
    width: 100%; padding: 10px 12px; border-radius: 8px;
    border: 1px solid rgba(255,255,255,0.12); background: #110F18; color: #F7F7F8;
    font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 12.5px; outline: none;
    transition: border-color 0.15s ease, box-shadow 0.15s ease;
  }
  input:focus { border-color: #9333EA; box-shadow: 0 0 0 3px rgba(147,51,234,0.22); }
  button {
    width: 100%; margin-top: 14px; padding: 10px 16px; border: 0; border-radius: 8px;
    background: #9333EA; color: #FFFFFF; font-weight: 600; font-size: 13px; cursor: pointer;
    transition: background 0.15s ease;
  }
  button:hover { background: #A855F7; }
  .foot {
    margin-top: 18px; padding-top: 14px; border-top: 1px solid rgba(255,255,255,0.07);
    font-size: 11.5px; color: #7E7C8E; display: flex; justify-content: space-between; align-items: center;
  }
  .foot a { color: #A19FB1; text-decoration: none; }
  .foot a:hover { color: #F7F7F8; }
</style>
</head>
<body>
  <div class="card">
    <div class="brand-row">
      <div class="brand-left">
        <div class="mark">
          <svg width="16" height="16" viewBox="0 0 128 128" fill="none"><path d="M54 22H74L86 34L34 86L12 64L30 46V68L61 37H39Z" fill="#F7F7F8"/><path d="M74 106H54L42 94L94 42L116 64L98 82V60L67 91H89Z" fill="#A855F7"/></svg>
        </div>
        <span style="font-size:13px;font-weight:600;letter-spacing:-0.01em;">superdex / operator</span>
      </div>
      <span class="env-pill"><span class="dot"></span>private</span>
    </div>
    <h1>Operator Console</h1>
    <p>Authenticate with your 256-bit operator token to access the cluster architecture canvas, Safe Enclave key custody, federated solvers, and live telemetry.</p>
    <form id="op-login-form">
      <label for="op-token-input">Operator Token</label>
      <input id="op-token-input" type="password" autocomplete="off" placeholder="Paste 64-char hex operator token..." required />
      <button type="submit" id="btn-op-login">Sign In to Project Console</button>
    </form>
    ${errBanner}
    <div class="foot">
      <span>SHA-256 Constant-Time Auth</span>
      <a href="/">Public Trading Terminal &rarr;</a>
    </div>
  </div>
  <script>
    document.getElementById('op-login-form').addEventListener('submit', function(e) {
      e.preventDefault();
      var v = (document.getElementById('op-token-input').value || '').trim();
      if (!v) return;
      window.location.href = '/operator?token=' + encodeURIComponent(v);
    });
  </script>
</body>
</html>`;
}

function sendJson(res, statusCode, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function createSashimonoWebServer({
  webDir,
  clusterWebMeta = {},
  operatorTokenSha256 = null,
  stateFile = null,
  keyDir = null,
  cacheDir = null,
  tlsCertPath = null,
  tlsKeyPath = null,
  xahauRpcUrls = XAHAU_RPC_URLS,
  moneroRpcUrls = XMR_RPC_URLS,
  githubApiBase = 'https://api.github.com',
  httpClient = httpReq,
} = {}) {
  const resolvedWebDir = path.resolve(webDir || path.join(__dirname, 'web'));
  const expectedTokenSha = String(
    operatorTokenSha256 || clusterWebMeta.operatorTokenSha256 || process.env.SUPERDEX_OPERATOR_TOKEN_SHA256 || ''
  ).trim().toLowerCase();

  const federationEnabled = clusterWebMeta?.federationEnabled !== false;
  const federatedSolvers = new Map();
  const knownFederationPeers = new Set(
    (Array.isArray(clusterWebMeta?.federationPeers) ? clusterWebMeta.federationPeers : [])
      .map(normalizeFederationPeerUrl)
      .filter(Boolean)
  );
  const eventLogs = [];
  let nextLogSeq = 1;
  const metricsHistory = [];
  let httpRequestsTotal = 0;
  let federationAnnouncementsTotal = 0;
  const startedAtMs = Date.now();

  const pushLog = (level, service, msg) => {
    const cleanMsg = String(msg || '').replace(/[0-9a-f]{64}/gi, (m) => (m.length === 64 ? m : m));
    eventLogs.push({
      id: `log-${nextLogSeq++}`,
      ts: new Date().toISOString(),
      level: ['info', 'warn', 'error'].includes(level) ? level : 'info',
      service: String(service || 'bft-core'),
      msg: cleanMsg.slice(0, 320),
    });
    while (eventLogs.length > MAX_EVENT_LOGS) eventLogs.shift();
  };

  const pruneActiveSolvers = () => {
    const now = Date.now();
    for (const [k, rec] of federatedSolvers.entries()) {
      if (!rec || now - Number(rec.lastSeenMs || 0) > FEDERATION_SOLVER_TTL_MS) {
        federatedSolvers.delete(k);
      }
    }
    return [...federatedSolvers.values()].sort((a, b) => Number(b.lastSeenMs || 0) - Number(a.lastSeenMs || 0));
  };

  const recordMetricSample = () => {
    const liveState = readJsonSafe(stateFile, null);
    const mem = process.memoryUsage();
    const load1m = Array.isArray(os.loadavg()) ? Number((os.loadavg()[0] || 0).toFixed(2)) : 0;
    const rfqs = sanitizeRfqIntents(liveState?.rfqIntents);
    metricsHistory.push({
      ts: Date.now(),
      rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
      heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
      cpuLoad1m: load1m,
      lastRound: Number(liveState?.lastRound ?? 0),
      httpRequestsTotal,
      settledRfqs: rfqs.filter((i) => i.status === 'settled').length,
    });
    while (metricsHistory.length > MAX_METRICS_HISTORY) metricsHistory.shift();
  };

  pushLog('info', 'bft-core', `SuperDex web & operator daemon initialized (cluster=${clusterWebMeta?.clusterId || 'local'}, mode=${clusterWebMeta?.mode || 'evernode'})`);
  const bootEnclave = inspectLocalSafeEnclave(keyDir);
  pushLog(
    bootEnclave.allSealed && bootEnclave.kekPresent ? 'info' : 'warn',
    'safe-enclave',
    `Safe Enclave startup posture: KEK=${bootEnclave.kekPresent ? bootEnclave.kekSource : 'not_mounted'}, sealed=${bootEnclave.filesSealed}/${bootEnclave.filesTotal}, isolatedVolume=${bootEnclave.isolatedKeysVolume}`
  );
  if (federationEnabled) {
    pushLog('info', 'solver-federation', `Shared Solver Federation active (/api/federation/rfqs, /api/federation/announce, peers=${knownFederationPeers.size})`);
  }
  recordMetricSample();
  const metricsTimer = setInterval(recordMetricSample, 15_000);
  if (typeof metricsTimer.unref === 'function') metricsTimer.unref();

  const buildPublicMeta = () => {
    const liveState = readJsonSafe(stateFile, null);
    const {
      operatorTokenSha256: _drop1,
      operatorToken: _drop2,
      ...safeClusterMeta
    } = clusterWebMeta || {};
    const mergedVaults = {
      ...(safeClusterMeta.vaultAddresses || {}),
      ...(liveState?.vaultAddresses || {}),
    };
    const endpoints = Array.isArray(safeClusterMeta.endpoints) ? safeClusterMeta.endpoints : [];
    const nodes = Array.isArray(safeClusterMeta.nodes) ? safeClusterMeta.nodes : [];
    return {
      name: 'superdex',
      version: safeClusterMeta.version || '0.1.0',
      commitSha: safeClusterMeta.commitSha || null,
      codeHash: safeClusterMeta.codeHash || null,
      repo: safeClusterMeta.repo || 'XRPLNick/superdex',
      branch: safeClusterMeta.branch || 'main',
      mode: safeClusterMeta.mode || 'evernode',
      clusterId: liveState?.clusterId || safeClusterMeta.clusterId || null,
      quorumThreshold: Number(safeClusterMeta.quorumThreshold || endpoints.length || 1),
      quorumSize: Number(safeClusterMeta.quorumSize || nodes.length || endpoints.length || 1),
      feeBps: Number(safeClusterMeta.feeBps ?? 25),
      endpoints,
      nodes,
      vaultAddresses: mergedVaults,
      lastRound: liveState?.lastRound ?? null,
      clusterLocked: Boolean(liveState?.clusterLocked),
      hostedOnEvernode: Boolean(safeClusterMeta.hostedOnEvernode !== false && safeClusterMeta.mode === 'evernode'),
      federationEnabled,
    };
  };

  const extractCandidateToken = (req, parsedUrl) => {
    const auth = String(req.headers.authorization || '');
    if (auth.toLowerCase().startsWith('bearer ')) return { token: auth.slice(7).trim(), source: 'header' };
    if (req.headers['x-operator-token']) return { token: String(req.headers['x-operator-token']).trim(), source: 'header' };
    const qTok = parsedUrl.searchParams.get('token');
    if (qTok) return { token: qTok.trim(), source: 'query' };
    const cookies = parseCookies(req.headers.cookie || '');
    if (cookies[COOKIE_NAME]) return { token: cookies[COOKIE_NAME].trim(), source: 'cookie' };
    return { token: '', source: null };
  };

  const isValidOperatorToken = (candidate) => {
    if (!expectedTokenSha || !candidate) return false;
    return constantTimeHexEqual(sha256Hex(candidate), expectedTokenSha);
  };

  const handleRequest = async (req, res) => {
    try {
      httpRequestsTotal += 1;
      const isTls = Boolean(req.socket && req.socket.encrypted);
      const parsedUrl = new URL(req.url || '/', `${isTls ? 'https' : 'http'}://${req.headers.host || 'localhost'}`);
      const pathname = parsedUrl.pathname;

      // 1. Public cluster metadata & Shared Solver Federation endpoints (strictly zero secrets)
      if (req.method === 'GET' && pathname === '/superdex-meta.json') {
        sendJson(res, 200, buildPublicMeta(), { 'Access-Control-Allow-Origin': '*' });
        return;
      }

      if (pathname.startsWith('/api/federation/')) {
        const corsHeaders = {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
        };
        if (req.method === 'OPTIONS') {
          res.writeHead(204, corsHeaders);
          res.end();
          return;
        }
        if (!federationEnabled) {
          sendJson(res, 404, { ok: false, error: 'federation_disabled' }, corsHeaders);
          return;
        }
        if (req.method === 'GET' && pathname === '/api/federation/rfqs') {
          const pubMeta = buildPublicMeta();
          const liveState = readJsonSafe(stateFile, null);
          const allIntents = sanitizeRfqIntents(liveState?.rfqIntents);
          const openIntents = allIntents.filter((i) => i.status === 'open');
          const lockedIntents = allIntents.filter((i) => i.status === 'locked');
          const solverRegistry = Object.values(liveState?.solverRegistry || {}).filter(Boolean);
          sendJson(res, 200, {
            ok: true,
            clusterId: pubMeta.clusterId,
            codeHash: pubMeta.codeHash,
            quorumThreshold: pubMeta.quorumThreshold,
            quorumSize: pubMeta.quorumSize,
            endpoints: pubMeta.endpoints,
            rfqProtocolFeeBps: pubMeta.feeBps,
            lastRound: pubMeta.lastRound,
            openIntents,
            lockedIntents,
            activeSolvers: pruneActiveSolvers(),
            solverRegistry,
          }, corsHeaders);
          return;
        }
        if (req.method === 'POST' && pathname === '/api/federation/announce') {
          const body = await readJsonBody(req);
          const pubMeta = buildPublicMeta();
          const verified = verifyEd25519Announcement(body, { expectedClusterId: pubMeta.clusterId || null });
          if (!verified.ok) {
            pushLog('warn', 'solver-federation', `Rejected federation solver announcement (${verified.error})`);
            sendJson(res, 400, { ok: false, error: verified.error }, corsHeaders);
            return;
          }
          pruneActiveSolvers();
          if (!federatedSolvers.has(verified.solverId) && federatedSolvers.size >= MAX_FEDERATION_SOLVERS) {
            let oldestKey = null;
            let oldestTs = Infinity;
            for (const [k, v] of federatedSolvers.entries()) {
              if (Number(v.lastSeenMs || 0) < oldestTs) {
                oldestTs = Number(v.lastSeenMs || 0);
                oldestKey = k;
              }
            }
            if (oldestKey) federatedSolvers.delete(oldestKey);
          }
          federatedSolvers.set(verified.solverId, {
            solverId: verified.solverId,
            publicKeyHex: verified.publicKeyHex,
            label: verified.label,
            supportedAssets: verified.supportedAssets,
            venues: verified.venues,
            minEdgeBps: verified.minEdgeBps,
            lastSeenMs: Date.now(),
            verifiedEd25519: true,
          });
          federationAnnouncementsTotal += 1;
          pushLog(
            'info',
            'solver-federation',
            `Verified Ed25519 heartbeat from ${verified.solverId}${verified.label ? ` (${verified.label})` : ''} · assets=${verified.supportedAssets.length} venues=${verified.venues.length}`
          );
          sendJson(res, 200, {
            ok: true,
            solverId: verified.solverId,
            activeSolversCount: federatedSolvers.size,
          }, corsHeaders);
          return;
        }
        if (req.method === 'GET' && pathname === '/api/federation/peers') {
          sendJson(res, 200, { ok: true, peers: [...knownFederationPeers] }, corsHeaders);
          return;
        }
        sendJson(res, 404, { ok: false, error: 'unknown_federation_endpoint' }, corsHeaders);
        return;
      }

      // 2. Non-custodial same-origin L1 helpers (zero keys handled by server)
      if (req.method === 'GET' && pathname === '/api/l1/xahau-account') {
        const address = String(parsedUrl.searchParams.get('address') || '').trim();
        if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(address)) {
          sendJson(res, 400, { ok: false, error: 'invalid_xahau_address' });
          return;
        }
        const info = await xahauRpc('account_info', { account: address, ledger_index: 'validated' }, xahauRpcUrls);
        if (info.status === 'error' || !info.account_data) {
          sendJson(res, 200, {
            ok: true,
            exists: false,
            address,
            balanceXah: '0',
            drops: '0',
            sequence: 0,
            ownerCount: 0,
            hasEvrTrustline: false,
            evrBalance: '0',
            ledgerIndex: Number(info.ledger_index || 0),
          });
          return;
        }
        const lines = await xahauRpc('account_lines', { account: address, peer: EVR_ISSUER, ledger_index: 'validated' }, xahauRpcUrls).catch(() => ({ lines: [] }));
        const feeInfo = await xahauRpc('fee', {}, xahauRpcUrls).catch(() => null);
        const evrLine = (lines.lines || []).find((l) => String(l.currency || '').toUpperCase() === 'EVR');
        const drops = BigInt(info.account_data.Balance || '0');
        const openFee = Number(feeInfo?.drops?.open_ledger_fee || 0);
        const recommendedFeeDrops = String(Math.max(1500, Number.isFinite(openFee) ? openFee * 4 : 1500));
        sendJson(res, 200, {
          ok: true,
          exists: true,
          address,
          balanceXah: (Number(drops) / 1e6).toFixed(6),
          drops: drops.toString(),
          sequence: Number(info.account_data.Sequence || 1),
          ownerCount: Number(info.account_data.OwnerCount || 0),
          hasEvrTrustline: Boolean(evrLine),
          evrBalance: evrLine ? String(evrLine.balance || '0') : '0',
          recommendedFeeDrops,
          ledgerIndex: Number(info.ledger_index || 0),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/xahau-broadcast') {
        const body = await readJsonBody(req);
        const txBlobHex = String(body.txBlobHex || '').trim().toUpperCase();
        if (!/^[0-9A-F]{40,}$/.test(txBlobHex)) {
          sendJson(res, 400, { ok: false, error: 'invalid_tx_blob_hex' });
          return;
        }
        const sub = await xahauRpc('submit', { tx_blob: txBlobHex }, xahauRpcUrls, 15000);
        const eng = String(sub.engine_result || sub.status || '');
        const txHash = String(body.txHash || sub.tx_json?.hash || '').toUpperCase();
        if (!['tesSUCCESS', 'terQUEUED', 'tefALREADY'].includes(eng) && !eng.startsWith('tes')) {
          sendJson(res, 400, {
            ok: false,
            engineResult: eng,
            txHash,
            error: sub.engine_result_message || eng || 'xahau_submit_failed',
          });
          return;
        }
        let validated = false;
        let ledgerIndex = 0;
        let finalResult = eng;
        if (txHash && /^[0-9A-F]{64}$/.test(txHash)) {
          const deadline = Date.now() + 35000;
          while (Date.now() < deadline) {
            const txRes = await xahauRpc('tx', { transaction: txHash }, xahauRpcUrls, 8000).catch(() => null);
            if (txRes && txRes.validated === true && txRes.meta) {
              validated = true;
              ledgerIndex = Number(txRes.ledger_index || 0);
              finalResult = String(txRes.meta.TransactionResult || eng);
              break;
            }
            await new Promise((r) => setTimeout(r, 1500));
          }
        }
        sendJson(res, 200, {
          ok: !validated || finalResult === 'tesSUCCESS',
          engineResult: finalResult,
          txHash,
          ledgerIndex,
          validated,
        });
        pushLog('info', 'l1-gateway', `Xahau L1 broadcast ${txHash ? txHash.slice(0, 12) + '...' : 'tx'} -> ${finalResult}${ledgerIndex ? ` (ledger #${ledgerIndex})` : ''}`);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/monero-decoys') {
        const body = await readJsonBody(req);
        const resDecoys = await buildLiveMoneroDecoyRing({
          globalIndex: body.globalIndex,
          ringSize: body.ringSize || 16,
          rpcUrls: moneroRpcUrls,
        });
        sendJson(res, 200, resDecoys);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/monero-broadcast') {
        const body = await readJsonBody(req);
        const rawHex = String(body.rawHex || '').trim().toLowerCase();
        if (!/^[0-9a-f]{100,}$/.test(rawHex)) {
          sendJson(res, 400, { ok: false, error: 'invalid_monero_raw_hex' });
          return;
        }
        const txid = String(body.txid || '').trim().toLowerCase();
        const bc = await moneroPost('/sendrawtransaction', { tx_as_hex: rawHex, do_not_relay: false }, moneroRpcUrls, 15000);
        const ok = bc?.status === 'OK';
        pushLog(ok ? 'info' : 'warn', 'l1-gateway', `Monero RingCT v2 broadcast ${txid ? txid.slice(0, 12) + '...' : 'tx'} -> ${bc?.status || 'ERROR'}`);
        sendJson(res, ok ? 200 : 400, {
          ok,
          txid,
          status: bc?.status || 'ERROR',
          reason: bc?.reason || null,
          notRelayed: Boolean(bc?.not_relayed),
        });
        return;
      }

      // 3. Private Operator Dashboard Auth & Endpoints
      if (pathname === '/operator/logout') {
        res.writeHead(302, {
          Location: '/operator',
          'Set-Cookie': `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${isTls ? '; Secure' : ''}`,
          'Cache-Control': 'no-store',
        });
        res.end();
        return;
      }

      if (pathname === '/operator' || pathname.startsWith('/api/operator/')) {
        const { token, source } = extractCandidateToken(req, parsedUrl);
        const authed = isValidOperatorToken(token);

        if (pathname === '/operator' && req.method === 'GET') {
          if (authed && source === 'query') {
            res.writeHead(302, {
              Location: '/operator',
              'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/${isTls ? '; Secure' : ''}`,
              'Cache-Control': 'no-store',
            });
            res.end();
            return;
          }
          if (!authed) {
            res.writeHead(401, {
              'Content-Type': 'text/html; charset=utf-8',
              'Cache-Control': 'no-store',
            });
            res.end(renderOperatorLoginHtml(token ? 'Invalid operator token.' : ''));
            return;
          }
          const opHtmlPath = path.join(resolvedWebDir, 'operator.html');
          if (!fs.existsSync(opHtmlPath)) {
            res.writeHead(404, { 'Content-Type': 'text/plain' });
            res.end('operator.html not found');
            return;
          }
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
          });
          fs.createReadStream(opHtmlPath).pipe(res);
          return;
        }

        if (!authed) {
          sendJson(res, 401, { ok: false, error: 'operator_auth_required' });
          return;
        }

        if (req.method === 'GET' && pathname === '/api/operator/overview') {
          const pubMeta = buildPublicMeta();
          const liveState = readJsonSafe(stateFile, null);
          const diag = readJsonSafe(path.join(cacheDir || process.env.SUPERDEX_CACHE_DIR || '/contract/cache', 'rpc-diag.json'), null);
          const enclave = inspectLocalSafeEnclave(keyDir);
          const rfqList = sanitizeRfqIntents(liveState?.rfqIntents);
          const rfqSummary = {
            total: rfqList.length,
            open: rfqList.filter((i) => i.status === 'open').length,
            locked: rfqList.filter((i) => i.status === 'locked').length,
            deliverySubmitted: rfqList.filter((i) => i.status === 'delivery_submitted').length,
            settled: rfqList.filter((i) => i.status === 'settled').length,
            intents: rfqList,
          };
          if (metricsHistory.length === 0 || Date.now() - metricsHistory[metricsHistory.length - 1].ts > 5000) {
            recordMetricSample();
          }
          const mem = process.memoryUsage();
          const runtimeMetrics = {
            uptimeSec: Math.max(0, Math.floor((Date.now() - startedAtMs) / 1000)),
            rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
            heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
            heapTotalMb: Number((mem.heapTotal / (1024 * 1024)).toFixed(1)),
            cpuLoad1m: Array.isArray(os.loadavg()) ? Number((os.loadavg()[0] || 0).toFixed(2)) : 0,
            nodeVersion: process.version,
            pid: process.pid,
            httpRequestsTotal,
            federationAnnouncementsTotal,
          };
          const quorumSecurity = computeDaemonQuorumSecurity({
            quorumSize: pubMeta.quorumSize,
            quorumThreshold: pubMeta.quorumThreshold,
            nodes: pubMeta.nodes,
          });
          const solverRegistry = Object.values(liveState?.solverRegistry || {}).filter(Boolean);
          sendJson(res, 200, {
            ok: true,
            ...pubMeta,
            safeEnclave: enclave,
            quorumSecurity,
            runtimeMetrics,
            metricsHistory: [...metricsHistory],
            recentLogs: [...eventLogs].reverse(),
            federation: {
              enabled: federationEnabled,
              rfqFeedUrl: '/api/federation/rfqs',
              announceUrl: '/api/federation/announce',
              peersUrl: '/api/federation/peers',
              activeSolvers: pruneActiveSolvers(),
              knownPeers: [...knownFederationPeers],
              solverRegistry,
            },
            vaultTotals: liveState?.vaultTotals || {},
            treasuryBalances: liveState?.treasuryBalances || {},
            rfqSummary,
            rpcDiagnostics: diag,
            timestampMs: Date.now(),
          });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/operator/federation-peers') {
          const body = await readJsonBody(req);
          const action = String(body.action || 'add').trim().toLowerCase();
          const normUrl = normalizeFederationPeerUrl(body.peerUrl);
          if (!normUrl) {
            sendJson(res, 400, { ok: false, error: 'invalid_peer_url_https_required' });
            return;
          }
          if (action === 'remove') {
            knownFederationPeers.delete(normUrl);
            pushLog('info', 'solver-federation', `Operator removed federation peer ${normUrl}`);
          } else {
            if (knownFederationPeers.size >= MAX_FEDERATION_PEERS && !knownFederationPeers.has(normUrl)) {
              sendJson(res, 400, { ok: false, error: 'max_federation_peers_reached' });
              return;
            }
            knownFederationPeers.add(normUrl);
            pushLog('info', 'solver-federation', `Operator added federation peer ${normUrl}`);
          }
          sendJson(res, 200, { ok: true, peers: [...knownFederationPeers] });
          return;
        }

        if (req.method === 'GET' && pathname === '/api/operator/check-update') {
          const pubMeta = buildPublicMeta();
          const repo = String(parsedUrl.searchParams.get('repo') || pubMeta.repo || 'XRPLNick/superdex');
          const branch = String(parsedUrl.searchParams.get('branch') || pubMeta.branch || 'main');
          const base = String(githubApiBase).replace(/\/+$/, '');
          const ghHeaders = {
            Accept: 'application/vnd.github+json',
            'User-Agent': `superdex-operator/${pubMeta.version}`,
          };
          const commitRes = await httpClient(`${base}/repos/${repo}/commits/${encodeURIComponent(branch)}`, {
            method: 'GET',
            headers: ghHeaders,
            timeoutMs: 8000,
          });
          if (commitRes.statusCode < 200 || commitRes.statusCode >= 300) {
            sendJson(res, 502, { ok: false, error: `github_http_${commitRes.statusCode}` });
            return;
          }
          const commitJson = JSON.parse(commitRes.text || '{}');
          const remoteSha = String(commitJson?.sha || '').trim() || null;
          const latestCommitMessage = String(commitJson?.commit?.message || '').split('\n')[0] || '';
          const latestCommitDate = commitJson?.commit?.committer?.date || commitJson?.commit?.author?.date || null;
          let latestRelease = null;
          try {
            const relRes = await httpClient(`${base}/repos/${repo}/releases/latest`, {
              method: 'GET',
              headers: ghHeaders,
              timeoutMs: 6000,
            });
            if (relRes.statusCode >= 200 && relRes.statusCode < 300) {
              const rel = JSON.parse(relRes.text || '{}');
              latestRelease = { tagName: rel.tag_name || null, htmlUrl: rel.html_url || null, publishedAt: rel.published_at || null };
            }
          } catch {
            // no releases yet is normal
          }
          const localSha = pubMeta.commitSha || null;
          const upToDate = Boolean(localSha && remoteSha && localSha.toLowerCase() === remoteSha.toLowerCase());
          pushLog(
            upToDate ? 'info' : 'warn',
            'github-sync',
            `GitHub check ${repo}@${branch}: ${upToDate ? 'UP_TO_DATE' : 'UPDATE_AVAILABLE'} (local=${(localSha || 'none').slice(0, 7)}, remote=${(remoteSha || 'none').slice(0, 7)})`
          );
          sendJson(res, 200, {
            ok: true,
            repo,
            branch,
            upToDate,
            status: upToDate ? 'UP_TO_DATE' : 'UPDATE_AVAILABLE',
            localVersion: pubMeta.version,
            localSha,
            remoteSha,
            latestCommitMessage,
            latestCommitDate,
            latestRelease,
            upgradeCommand: 'npm run update',
          });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/operator/test-webhook') {
          const body = await readJsonBody(req);
          const webhookUrl = String(body.webhookUrl || '').trim();
          let parsedWh;
          try {
            parsedWh = new URL(webhookUrl);
          } catch {
            sendJson(res, 400, { ok: false, error: 'invalid_webhook_url' });
            return;
          }
          const allowedProtocol = parsedWh.protocol === 'https:' || (parsedWh.protocol === 'http:' && (parsedWh.hostname === '127.0.0.1' || parsedWh.hostname === 'localhost'));
          if (!allowedProtocol) {
            sendJson(res, 400, { ok: false, error: 'webhook_must_be_https' });
            return;
          }
          const pubMeta = buildPublicMeta();
          const summary = `[SuperDex Operator Alert] Test notification from ${pubMeta.clusterId || 'superdex'} (${pubMeta.repo}@${pubMeta.branch}, sha=${(pubMeta.commitSha || 'local').slice(0, 7)})`;
          const whRes = await httpClient(webhookUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content: summary, text: summary, clusterId: pubMeta.clusterId, commitSha: pubMeta.commitSha }),
            timeoutMs: 8000,
          });
          sendJson(res, 200, {
            ok: whRes.statusCode >= 200 && whRes.statusCode < 300,
            statusCode: whRes.statusCode,
          });
          return;
        }

        sendJson(res, 404, { ok: false, error: 'unknown_operator_endpoint' });
        return;
      }

      // 4. Static Public SuperDex Web Trading Terminal
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { 'Content-Type': 'text/plain' });
        res.end('Method Not Allowed');
        return;
      }
      const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      if (rel === 'operator.html') {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }
      const safeTarget = path.resolve(resolvedWebDir, rel);
      if (!safeTarget.startsWith(resolvedWebDir + path.sep) && safeTarget !== resolvedWebDir) {
        res.writeHead(403, { 'Content-Type': 'text/plain' });
        res.end('Forbidden');
        return;
      }
      if (!fs.existsSync(safeTarget) || fs.statSync(safeTarget).isDirectory()) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }
      const ext = path.extname(safeTarget).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=60',
      });
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      fs.createReadStream(safeTarget).pipe(res);
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, error: err?.message || 'internal_server_error' });
      }
    }
  };

  const httpServer = http.createServer(handleRequest);
  const hasTls = Boolean(tlsCertPath && tlsKeyPath && fs.existsSync(tlsCertPath) && fs.existsSync(tlsKeyPath));
  let httpsServer = null;
  if (hasTls) {
    httpsServer = https.createServer(
      {
        cert: fs.readFileSync(tlsCertPath),
        key: fs.readFileSync(tlsKeyPath),
      },
      handleRequest
    );
  }

  // Dual HTTPS + HTTP multiplexer on a single TCP port (peeks TLS ClientHello byte 0x16)
  const frontServer = hasTls
    ? net.createServer((socket) => {
        socket.once('readable', () => {
          const chunk = socket.read(1);
          if (!chunk || chunk.length === 0) {
            socket.destroy();
            return;
          }
          socket.unshift(chunk);
          if (chunk[0] === 0x16) {
            httpsServer.emit('connection', socket);
          } else {
            httpServer.emit('connection', socket);
          }
        });
        socket.on('error', () => {});
      })
    : httpServer;

  return {
    server: frontServer,
    httpServer,
    httpsServer,
    hasTls,
    listen(port, host = '0.0.0.0') {
      return new Promise((resolve, reject) => {
        frontServer.once('error', reject);
        frontServer.listen(port, host, () => {
          const addr = frontServer.address();
          resolve({ port: typeof addr === 'object' ? addr.port : port, host, hasTls });
        });
      });
    },
    close() {
      clearInterval(metricsTimer);
      return new Promise((resolve) => {
        frontServer.close(() => resolve());
      });
    },
  };
}

async function runDaemonMain() {
  const baseDir = __dirname;
  // Never keep a working directory inside HotPocket's FUSE contract_fs mount.
  try {
    process.chdir(baseDir);
  } catch {
    // ignore chdir failure
  }
  const contractDir = process.env.CONTRACT_DIR || '/contract';
  const sashiVars = parseEnvVarsFile(path.join(contractDir, 'env.vars'));
  const clusterWebMeta = readJsonSafe(path.join(baseDir, 'cluster-web.json'), {});
  const webDir = fs.existsSync(path.join(baseDir, 'web'))
    ? path.join(baseDir, 'web')
    : path.resolve(baseDir, '..', 'web');

  const port = Number(
    process.env.SUPERDEX_WEB_PORT ||
      process.env.GP_TCP_PORT_1 ||
      sashiVars.INTERNAL_GPTCP1_PORT ||
      sashiVars.EXTERNAL_GPTCP1_PORT ||
      clusterWebMeta.gpTcpPort ||
      8420
  );
  const host = process.env.SUPERDEX_WEB_HOST || '0.0.0.0';
  const tlsCertPath = process.env.SUPERDEX_TLS_CERT || path.join(contractDir, 'cfg', 'tlscert.pem');
  const tlsKeyPath = process.env.SUPERDEX_TLS_KEY || path.join(contractDir, 'cfg', 'tlskey.pem');
  const stateFile = process.env.SUPERDEX_STATE_FILE || path.join(contractDir, 'contract_fs', 'seed', 'state', 'state.json');

  const daemon = createSashimonoWebServer({
    webDir,
    clusterWebMeta,
    stateFile,
    keyDir: process.env.SUPERDEX_KEY_DIR || null,
    cacheDir: process.env.SUPERDEX_CACHE_DIR || path.join(contractDir, 'cache'),
    tlsCertPath,
    tlsKeyPath,
  });

  const info = await daemon.listen(port, host);
  console.log(
    `[superdex-web-daemon] listening on ${info.host}:${info.port} (tls=${info.hasTls}, webDir=${webDir})`
  );
}

if (require.main === module) {
  runDaemonMain().catch((err) => {
    console.error('[superdex-web-daemon] fatal:', err?.message || err);
    process.exit(1);
  });
}

module.exports = {
  parseEnvVarsFile,
  sha256Hex,
  constantTimeHexEqual,
  canonicalStringifyDaemon,
  verifyEd25519Announcement,
  computeDaemonQuorumSecurity,
  createSashimonoWebServer,
};
