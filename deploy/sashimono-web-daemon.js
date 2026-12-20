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
const tls = require('tls');

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const VALID_EXECUTION_MODES = new Set(['rfq_vault', 'native_l1_dex', 'passthrough_upstream']);
const FEDERATION_SOLVER_TTL_MS = 10 * 60 * 1000;
const MAX_FEDERATION_SOLVERS = 64;
const MAX_FEDERATION_PEERS = 64;
const MAX_PENDING_QUOTE_REQUESTS = 64;
const QUOTE_REQ_TTL_MS = 6000;
const LIVE_PRICES_CACHE_TTL_MS = 10_000;
const MAX_EVENT_LOGS = 120;
const MAX_METRICS_HISTORY = 60;
const EVERNODE_MOMENT_BASE_IDX = 1702531862;
const EVERNODE_MOMENT_SIZE_SEC = 3600;
const EVN_EXTEND_SUCCESS_HEX = Buffer.from('evnExtendSuccess', 'utf8').toString('hex').toUpperCase();
const LEASE_TELEMETRY_CACHE_TTL_MS = 30_000;
const LEASE_WATCHDOG_INTERVAL_MS = 5 * 60 * 1000;
const DEFAULT_LEASE_WARN_HOURS = [72, 24, 6, 2];

const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const RLUSD_ISSUER = 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De';
const USDC_XRP_ISSUER = 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE';
const XLM_USDC_ISSUER = 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN';
const XLM_SHX_ISSUER = 'GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH';
const XAHAU_RPC_URLS = ['https://xahau.network', 'https://xahau.org'];
const XRPL_RPC_URLS = ['https://xrplcluster.com', 'https://s1.ripple.com:51234'];
const SOLANA_RPC_URLS = ['https://api.mainnet-beta.solana.com'];
const STELLAR_HORIZON_URLS = ['https://horizon.stellar.org'];
const NEAR_1CLICK_BASE_URL = 'https://1click.chaindefuser.com';
const THORNODE_BASE_URL = 'https://gateway.liquify.com/chain/thorchain_api';
const JUPITER_BASE_URL = 'https://lite-api.jup.ag/swap/v1';
const XMR_RPC_URLS = [
  'http://node.sethforprivacy.com:18089',
  'http://nodes.hashvault.pro:18081',
  'http://xmr-node.cakewallet.com:18081',
  'http://node.monerodevs.org:18089',
];

const ASSET_DECIMALS = {
  BTC: 8,
  LTC: 8,
  XMR: 12,
  ZEC: 8,
  DASH: 8,
  SOL: 9,
  ALGO: 6,
  NEAR: 8,
  ADA: 6,
  XRP: 6,
  XAH: 6,
  XLM: 7,
  EVR: 6,
  RLUSD: 6,
  USDC_XRP: 6,
  USDC_SOL: 6,
  EURC_SOL: 6,
  USDC_XLM: 7,
  USDC_ALGO: 6,
  ETH: 18,
  QNT: 18,
  LINK: 18,
  ONDO: 18,
  WLFI: 18,
  HBAR: 8,
  XDC: 18,
  SHX: 7,
  ZBCN: 6,
  XPR: 4,
  DOGE: 8,
  AVAX: 18,
  CC: 10,
  SUI: 9,
  ATOM: 6,
  DOT: 10,
  FLR: 18,
  NIGHT: 6,
  VET: 18,
  KAS: 8,
  IOTA: 9,
};

const ASSET_CHAIN_MAP = {
  BTC: 'BTC',
  LTC: 'LTC',
  XMR: 'XMR',
  ZEC: 'ZEC',
  DASH: 'DASH',
  SOL: 'SOL',
  ALGO: 'ALGO',
  NEAR: 'NEAR',
  ADA: 'ADA',
  XRP: 'XRP',
  XAH: 'XAH',
  XLM: 'XLM',
  EVR: 'XAH',
  RLUSD: 'XRP',
  USDC_XRP: 'XRP',
  USDC_SOL: 'SOL',
  EURC_SOL: 'SOL',
  USDC_XLM: 'XLM',
  USDC_ALGO: 'ALGO',
  ETH: 'ETH',
  QNT: 'ETH',
  LINK: 'ETH',
  ONDO: 'ETH',
  WLFI: 'ETH',
  HBAR: 'HBAR',
  XDC: 'XDC',
  SHX: 'XLM',
  ZBCN: 'SOL',
  XPR: 'XPR',
  DOGE: 'DOGE',
  AVAX: 'AVAX',
  CC: 'CC',
  SUI: 'SUI',
  ATOM: 'ATOM',
  DOT: 'DOT',
  FLR: 'FLR',
  NIGHT: 'NIGHT',
  VET: 'VET',
  KAS: 'KAS',
  IOTA: 'IOTA',
};

const DAEMON_STELLAR_ASSETS = {
  XLM: { type: 'native' },
  USDC_XLM: { type: 'credit_alphanum4', code: 'USDC', issuer: XLM_USDC_ISSUER },
  SHX: { type: 'credit_alphanum4', code: 'SHX', issuer: XLM_SHX_ISSUER },
};

const DAEMON_NEAR_1CLICK_ASSETS = {
  BTC: 'nep141:btc.omft.near',
  LTC: 'nep141:ltc.omft.near',
  ZEC: 'nep141:zec.omft.near',
  DASH: 'nep141:dash.omft.near',
  SOL: 'nep141:sol.omft.near',
  USDC_SOL: 'nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near',
  NEAR: 'nep141:wrap.near',
  ADA: 'nep141:cardano.omft.near',
  XRP: 'nep141:xrp.omft.near',
  XLM: 'nep245:v2_1.omni.hot.tg:1100_111bzQBB5v7AhLyPMDwS8uJgQV24KaAPXtwyVWu2KXbbfQU6NXRCz',
  USDC_XLM: 'nep245:v2_1.omni.hot.tg:1100_111bzQBB65GxAPAVoxqmMcgYo5oS3txhqs1Uh1cgahKQUeTUq1TJu',
  ETH: 'nep141:eth.omft.near',
  LINK: 'nep141:eth-0x514910771af9ca656af840dff83e8264ecf986ca.omft.near',
  DOGE: 'nep141:doge.omft.near',
  AVAX: 'nep141:avax.omdep.near',
  SUI: 'nep141:sui.omft.near',
};

const DAEMON_THOR_ASSETS = {
  BTC: 'BTC.BTC',
  LTC: 'LTC.LTC',
  XRP: 'XRP.XRP',
  SOL: 'SOL.SOL',
  ZEC: 'ZEC.ZEC',
  ETH: 'ETH.ETH',
  DOGE: 'DOGE.DOGE',
  AVAX: 'AVAX.AVAX',
  ATOM: 'GAIA.ATOM',
};

const DAEMON_JUPITER_MINTS = {
  SOL: 'So11111111111111111111111111111111111111112',
  USDC_SOL: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  EURC_SOL: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr',
  ZBCN: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU',
};

const DAEMON_PROBE_ADDRESSES = {
  BTC: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh',
  LTC: 'ltc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjh0a2z9',
  ZEC: 't1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU',
  DASH: 'XekiLaxnqpFb2m4NQAEcsKutZcZgcyfo6W',
  SOL: 'So11111111111111111111111111111111111111112',
  NEAR: 'superdex-solver.near',
  ADA: 'addr1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh2kgdygjrsqtzq2n0yrf2493p83ks2x6f',
  XRP: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
  XAH: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
  XLM: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
  ALGO: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ',
  ETH: '0x000000000000000000000000000000000000dEaD',
  AVAX: '0x000000000000000000000000000000000000dEaD',
  FLR: '0x000000000000000000000000000000000000dEaD',
  VET: '0x000000000000000000000000000000000000dEaD',
  XDC: 'xdc000000000000000000000000000000000000dEaD',
  HBAR: '0.0.1001',
  XPR: 'superdex',
  DOGE: 'D8vFz4p1L37jdg47HXKtSujChhP9f3doTK',
  CC: 'superdex::12200000000000000000000000000000000000000000000000000000000000000001',
  SUI: '0x0000000000000000000000000000000000000000000000000000000000000002',
  ATOM: 'cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a',
  DOT: '15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5',
  NIGHT: 'addr1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh2kgdygjrsqtzq2n0yrf2493p83ks2x6f',
  KAS: 'kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e',
  IOTA: '0x0000000000000000000000000000000000000000000000000000000000000002',
};

const STABLE_ASSETS = new Set(['RLUSD', 'USDC_XRP', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO']);

const KRAKEN_USD_PAIRS = {
  BTC: { pair: 'XXBTZUSD', keys: ['XXBTZUSD', 'XBTUSD'] },
  LTC: { pair: 'XLTCZUSD', keys: ['XLTCZUSD', 'LTCUSD'] },
  XMR: { pair: 'XXMRZUSD', keys: ['XXMRZUSD', 'XMRUSD'] },
  ZEC: { pair: 'XZECZUSD', keys: ['XZECZUSD', 'ZECUSD'] },
  DASH: { pair: 'DASHUSD', keys: ['DASHUSD'] },
  SOL: { pair: 'SOLUSD', keys: ['SOLUSD'] },
  ALGO: { pair: 'ALGOUSD', keys: ['ALGOUSD'] },
  NEAR: { pair: 'NEARUSD', keys: ['NEARUSD'] },
  ADA: { pair: 'ADAUSD', keys: ['ADAUSD'] },
  XRP: { pair: 'XXRPZUSD', keys: ['XXRPZUSD', 'XRPUSD'] },
  XLM: { pair: 'XXLMZUSD', keys: ['XXLMZUSD', 'XLMUSD'] },
  EURC_SOL: { pair: 'EURCUSD', keys: ['EURCUSD'] },
  ETH: { pair: 'XETHZUSD', keys: ['XETHZUSD', 'ETHUSD'] },
  QNT: { pair: 'QNTUSD', keys: ['QNTUSD'] },
  LINK: { pair: 'LINKUSD', keys: ['LINKUSD'] },
  HBAR: { pair: 'HBARUSD', keys: ['HBARUSD'] },
  XDC: { pair: 'XDCUSD', keys: ['XDCUSD'] },
  SHX: { pair: 'SHXUSD', keys: ['SHXUSD'] },
  ZBCN: { pair: 'ZBCNUSD', keys: ['ZBCNUSD'] },
  DOGE: { pair: 'XDGUSD', keys: ['XDGUSD', 'XXDGZUSD', 'DOGEUSD'] },
  AVAX: { pair: 'AVAXUSD', keys: ['AVAXUSD'] },
  CC: { pair: 'CCUSD', keys: ['CCUSD'] },
  SUI: { pair: 'SUIUSD', keys: ['SUIUSD'] },
  ONDO: { pair: 'ONDOUSD', keys: ['ONDOUSD'] },
  ATOM: { pair: 'ATOMUSD', keys: ['ATOMUSD'] },
  DOT: { pair: 'DOTUSD', keys: ['DOTUSD'] },
  FLR: { pair: 'FLRUSD', keys: ['FLRUSD'] },
  NIGHT: { pair: 'NIGHTUSD', keys: ['NIGHTUSD'] },
  VET: { pair: 'VETUSD', keys: ['VETUSD'] },
  KAS: { pair: 'KASUSD', keys: ['KASUSD'] },
  WLFI: { pair: 'WLFIUSD', keys: ['WLFIUSD'] },
};

const BITRUE_USDT_SYMBOLS = {
  EVR: 'EVRUSDT',
  XAH: 'XAHUSDT',
  XRP: 'XRPUSDT',
  XLM: 'XLMUSDT',
  BTC: 'BTCUSDT',
  SOL: 'SOLUSDT',
  ADA: 'ADAUSDT',
  XMR: 'XMRUSDT',
  LTC: 'LTCUSDT',
  ALGO: 'ALGOUSDT',
  NEAR: 'NEARUSDT',
  ZEC: 'ZECUSDT',
  DASH: 'DASHUSDT',
  IOTA: 'IOTAUSDT',
  ETH: 'ETHUSDT',
  QNT: 'QNTUSDT',
  LINK: 'LINKUSDT',
  HBAR: 'HBARUSDT',
  XDC: 'XDCUSDT',
  SHX: 'SHXUSDT',
  ZBCN: 'ZBCNUSDT',
  DOGE: 'DOGEUSDT',
  AVAX: 'AVAXUSDT',
  CC: 'CCUSDT',
  SUI: 'SUIUSDT',
  ONDO: 'ONDOUSDT',
  ATOM: 'ATOMUSDT',
  DOT: 'DOTUSDT',
  FLR: 'FLRUSDT',
  NIGHT: 'NIGHTUSDT',
  VET: 'VETUSDT',
  KAS: 'KASUSDT',
  WLFI: 'WLFIUSDT',
};

const GATE_USDT_SYMBOLS = {
  XPR: 'XPR_USDT',
  IOTA: 'IOTA_USDT',
};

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
        ? [...new Set(signedPayload.supportedAssets.map((a) => String(a || '').trim().toUpperCase()).filter(Boolean))].slice(0, 128)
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

function isValidChainAddressDaemon(chain, address) {
  const c = String(chain || '').trim().toUpperCase();
  const s = String(address || '').trim();
  if (!c || !s || s.length < 2 || s.length > 160) return false;
  if (c === 'XRP' || c === 'XAH') return /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(s);
  if (c === 'BTC') {
    return /^(bc1|tb1|bcrt1)[02-9ac-hj-np-z]{25,87}$/i.test(s) || /^[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s);
  }
  if (c === 'LTC') {
    return /^(ltc1|tltc1|rltc1)[02-9ac-hj-np-z]{25,87}$/i.test(s) || /^[LM3][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s);
  }
  if (c === 'ZEC') {
    return /^(t1|t3)[1-9A-HJ-NP-Za-km-z]{33}$/.test(s) || /^(u1|zs1)[02-9ac-hj-np-z]{40,130}$/i.test(s);
  }
  if (c === 'DASH') return /^[X7y][1-9A-HJ-NP-Za-km-z]{33}$/.test(s);
  if (c === 'SOL') return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s);
  if (c === 'ADA') return /^(addr1|addr_test1)[02-9ac-hj-np-z]{40,120}$/i.test(s);
  if (c === 'XLM') return /^G[A-Z2-7]{55}$/.test(s);
  if (c === 'ALGO') return /^[A-Z2-7]{58}$/.test(s);
  if (c === 'NEAR') {
    return /^[0-9a-f]{64}$/.test(s) || /^(?=.{2,64}$)[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/.test(s);
  }
  if (c === 'XMR') return /^[48579B][1-9A-HJ-NP-Za-km-z]{94,105}$/.test(s);
  if (c === 'ETH' || c === 'AVAX' || c === 'FLR' || c === 'VET') return /^0x[0-9a-fA-F]{40}$/.test(s);
  if (c === 'XDC') return /^(?:xdc|0x)[0-9a-fA-F]{40}$/.test(s);
  if (c === 'HBAR') return /^0\.0\.[1-9]\d{0,11}$/.test(s) || /^0x[0-9a-fA-F]{40}$/.test(s);
  if (c === 'XPR') return /^[a-z1-5](?:[a-z1-5.]{0,10}[a-z1-5])?$/.test(s) && !s.includes('..');
  if (c === 'DOGE') return /^[DA9][1-9A-HJ-NP-Za-km-z]{32,33}$/.test(s);
  if (c === 'CC') return /^[a-zA-Z0-9._-]{1,64}::[0-9a-fA-F]{64,72}$/.test(s);
  if (c === 'SUI') return /^0x[0-9a-fA-F]{64}$/.test(s);
  if (c === 'ATOM') return /^cosmos1[ac-hj-np-z02-9]{38,58}$/.test(s);
  if (c === 'DOT') return /^[15][1-9A-HJ-NP-Za-km-z]{45,47}$/.test(s);
  if (c === 'NIGHT') {
    return /^mn_[a-z0-9_-]{1,32}1[ac-hj-np-z02-9]{32,120}$/.test(s) || /^(addr1|addr_test1)[02-9ac-hj-np-z]{40,120}$/i.test(s);
  }
  if (c === 'KAS') return /^kaspa:[qp][ac-hj-np-z02-9]{58,64}$/.test(s);
  if (c === 'IOTA') return /^0x[0-9a-fA-F]{64}$/.test(s) || /^iota1[ac-hj-np-z02-9]{58,64}$/.test(s);
  return false;
}

function scaleDecimalsBigIntDaemon(amountBig, fromDec, toDec) {
  const amt = BigInt(amountBig);
  if (fromDec === toDec) return amt;
  if (toDec > fromDec) return amt * (10n ** BigInt(toDec - fromDec));
  return amt / (10n ** BigInt(fromDec - toDec));
}

function verifyEd25519ExecutableQuote(
  signedPayload,
  {
    expectedClusterId = null,
    expectedInputAsset = null,
    expectedOutputAsset = null,
    expectedAmountInAtomic = null,
    expectedActivateXahAccount = null,
    expectedDestAddr = null,
    requireDepositAddress = false,
    minRemainingTtlMs = 0,
    maxQuoteTtlMs = 300_000,
    maxFutureSkewMs = 30_000,
    nowMs = Date.now(),
  } = {}
) {
  try {
    if (!signedPayload || typeof signedPayload !== 'object' || Array.isArray(signedPayload)) {
      return { ok: false, error: 'invalid_quote_payload' };
    }
    if (signedPayload.action !== 'executable_solver_quote') {
      return { ok: false, error: 'invalid_quote_action' };
    }
    const quoteId = String(signedPayload.quoteId || '').trim();
    if (!quoteId || quoteId.length > 96) return { ok: false, error: 'invalid_quote_id' };

    const pubHex = String(signedPayload.publicKeyHex || '').trim().toLowerCase();
    const sigHex = String(signedPayload.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) return { ok: false, error: 'invalid_public_key' };
    if (!/^[0-9a-f]{128}$/.test(sigHex)) return { ok: false, error: 'invalid_signature_hex' };

    const expectedId = `sdex_${pubHex.slice(0, 16)}`;
    if (signedPayload.solverId !== expectedId || signedPayload.trader !== expectedId) {
      return { ok: false, error: 'solver_id_mismatch' };
    }

    let amountInBig;
    let guaranteedOutBig;
    try {
      amountInBig = BigInt(signedPayload.amountInAtomic);
      guaranteedOutBig = BigInt(signedPayload.guaranteedOutAtomic);
    } catch {
      return { ok: false, error: 'invalid_quote_amounts' };
    }
    if (amountInBig <= 0n || guaranteedOutBig <= 0n) {
      return { ok: false, error: 'non_positive_quote_amounts' };
    }

    const issuedAtMs = Number(signedPayload.issuedAtMs);
    const expiresAtMs = Number(signedPayload.expiresAtMs);
    if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
      return { ok: false, error: 'invalid_quote_timestamps' };
    }
    if (expiresAtMs - issuedAtMs > Number(maxQuoteTtlMs)) {
      return { ok: false, error: 'quote_ttl_exceeds_max' };
    }
    if (issuedAtMs > Number(nowMs) + Number(maxFutureSkewMs)) {
      return { ok: false, error: 'quote_issued_in_future' };
    }
    if (expiresAtMs <= Number(nowMs) + Number(minRemainingTtlMs)) {
      return { ok: false, error: 'solver_quote_expired' };
    }

    if (expectedClusterId && signedPayload.clusterId && signedPayload.clusterId !== expectedClusterId) {
      return { ok: false, error: 'cluster_id_mismatch' };
    }
    if (expectedInputAsset && String(signedPayload.inputAsset || '').toUpperCase() !== String(expectedInputAsset).toUpperCase()) {
      return { ok: false, error: 'input_asset_mismatch' };
    }
    if (expectedOutputAsset && String(signedPayload.outputAsset || '').toUpperCase() !== String(expectedOutputAsset).toUpperCase()) {
      return { ok: false, error: 'output_asset_mismatch' };
    }
    if (expectedAmountInAtomic !== null && expectedAmountInAtomic !== undefined) {
      if (amountInBig !== BigInt(expectedAmountInAtomic)) {
        return { ok: false, error: 'amount_in_mismatch' };
      }
    }
    if (expectedActivateXahAccount !== null && expectedActivateXahAccount !== undefined) {
      if (Boolean(signedPayload.activateXahAccount) !== Boolean(expectedActivateXahAccount)) {
        return { ok: false, error: 'activate_xah_mismatch' };
      }
    }

    const executionMode = signedPayload.executionMode ? String(signedPayload.executionMode).trim() : 'rfq_vault';
    if (!VALID_EXECUTION_MODES.has(executionMode)) {
      return { ok: false, error: 'invalid_execution_mode' };
    }
    if (expectedDestAddr && signedPayload.boundDestAddr) {
      if (String(signedPayload.boundDestAddr).trim() !== String(expectedDestAddr).trim()) {
        return { ok: false, error: 'dest_addr_mismatch' };
      }
    }
    if (requireDepositAddress && executionMode === 'passthrough_upstream') {
      const inChain = ASSET_CHAIN_MAP[String(signedPayload.inputAsset || '').toUpperCase()] || '';
      if (!signedPayload.depositAddress || !isValidChainAddressDaemon(inChain, signedPayload.depositAddress)) {
        return { ok: false, error: 'invalid_passthrough_deposit_address' };
      }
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
      quoteId,
      solverId: expectedId,
      publicKeyHex: pubHex,
      executionMode,
      guaranteedOutAtomic: guaranteedOutBig.toString(),
      venue: String(signedPayload.venue || 'direct_l1_solver').slice(0, 64),
      route: Array.isArray(signedPayload.route)
        ? signedPayload.route.map((s) => String(s || '').trim().toUpperCase()).filter(Boolean)
        : [String(signedPayload.inputAsset || '').toUpperCase(), String(signedPayload.outputAsset || '').toUpperCase()],
      depositAddress: signedPayload.depositAddress || null,
      depositMemo: signedPayload.depositMemo ?? null,
      boundDestAddr: signedPayload.boundDestAddr || null,
      boundRefundAddr: signedPayload.boundRefundAddr || null,
      expiresAtMs,
    };
  } catch (err) {
    return { ok: false, error: err?.message || 'verify_quote_failed' };
  }
}

function daemonDecOf(asset) {
  return ASSET_DECIMALS[String(asset || '').toUpperCase()] ?? 6;
}

function daemonAtomicToFloat(atomicBig, asset) {
  return Number(atomicBig) / 10 ** daemonDecOf(asset);
}

function daemonFloatToAtomic(val, asset) {
  if (!Number.isFinite(val) || val <= 0) return 0n;
  const dec = daemonDecOf(asset);
  if (dec <= 8 && val * (10 ** dec) <= Number.MAX_SAFE_INTEGER) {
    const scaled = Math.floor(val * (10 ** dec));
    return scaled > 0 ? BigInt(scaled) : 0n;
  }
  const fixed = val.toFixed(Math.min(dec + 2, 20));
  const [intPart, fracPart = ''] = fixed.split('.');
  if (!/^\d+$/.test(intPart)) return 0n;
  const frac = fracPart.slice(0, dec).padEnd(dec, '0');
  const raw = `${intPart}${frac}`.replace(/^0+/, '') || '0';
  return BigInt(raw);
}

function encodeXrplHexCurrency(code) {
  const s = String(code || '').toUpperCase();
  if (s.length <= 3) return s;
  const hex = Buffer.from(s, 'ascii').toString('hex').toUpperCase();
  return hex.padEnd(40, '0');
}

function formatXrplBookSpec(asset) {
  const up = String(asset || '').toUpperCase();
  if (up === 'XAH' || up === 'XRP') return { currency: up };
  if (up === 'EVR') return { currency: 'EVR', issuer: EVR_ISSUER };
  if (up === 'RLUSD') return { currency: encodeXrplHexCurrency('RLUSD'), issuer: RLUSD_ISSUER };
  if (up === 'USDC_XRP') return { currency: encodeXrplHexCurrency('USDC'), issuer: USDC_XRP_ISSUER };
  return null;
}

function parseXrplAmountNumber(amt) {
  if (typeof amt === 'string') return Number(amt) / 1e6;
  if (amt && typeof amt === 'object' && amt.value !== undefined) return Number(amt.value);
  return 0;
}

async function rpcJsonWithClient(urls, method, paramsObj, httpClient = httpReq, timeoutMs = 4500) {
  let lastErr = null;
  const body = JSON.stringify({ method, params: [paramsObj] });
  for (const url of urls) {
    try {
      const res = await httpClient(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) throw new Error(`HTTP ${res.statusCode}`);
      const parsed = JSON.parse(res.text || '{}');
      return parsed.result || parsed;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`RPC ${method} failed`);
}

function walkXrplBookOffers(offers, inputAmountFloat) {
  if (!Array.isArray(offers) || offers.length === 0 || !Number.isFinite(inputAmountFloat) || inputAmountFloat <= 0) {
    return { outFloat: 0, filledRatio: 0, levelsUsed: 0 };
  }
  let remIn = inputAmountFloat;
  let totalOut = 0;
  let levelsUsed = 0;
  for (const o of offers) {
    if (remIn <= 1e-12) break;
    const availPays = parseXrplAmountNumber(o.taker_pays_funded ?? o.TakerPays);
    const availGets = parseXrplAmountNumber(o.taker_gets_funded ?? o.TakerGets);
    if (!(availPays > 0) || !(availGets > 0)) continue;
    const takeIn = Math.min(remIn, availPays);
    totalOut += (takeIn / availPays) * availGets;
    remIn -= takeIn;
    levelsUsed += 1;
  }
  return {
    outFloat: totalOut,
    filledRatio: inputAmountFloat > 0 ? Math.max(0, Math.min(1, (inputAmountFloat - remIn) / inputAmountFloat)) : 0,
    levelsUsed,
  };
}

function walkCexDepthLevels(levels, inputFloat, side) {
  if (!Array.isArray(levels) || levels.length === 0 || !Number.isFinite(inputFloat) || inputFloat <= 0) {
    return { outFloat: 0, filledRatio: 0, levelsUsed: 0 };
  }
  let remIn = inputFloat;
  let totalOut = 0;
  let levelsUsed = 0;
  for (const lvl of levels) {
    if (remIn <= 1e-12) break;
    const px = Number(lvl[0]);
    const qtyBase = Number(lvl[1]);
    if (!(px > 0) || !(qtyBase > 0)) continue;
    if (side === 'sell_base') {
      const takeBase = Math.min(remIn, qtyBase);
      totalOut += takeBase * px;
      remIn -= takeBase;
      levelsUsed += 1;
    } else {
      const levelQuote = px * qtyBase;
      const takeQuote = Math.min(remIn, levelQuote);
      totalOut += takeQuote / px;
      remIn -= takeQuote;
      levelsUsed += 1;
    }
  }
  return {
    outFloat: totalOut,
    filledRatio: inputFloat > 0 ? Math.max(0, Math.min(1, (inputFloat - remIn) / inputFloat)) : 0,
    levelsUsed,
  };
}

async function fetchLiveUsdPricesDaemon({
  httpClient = httpReq,
  xahauRpcUrls = XAHAU_RPC_URLS,
  xrplRpcUrls = XRPL_RPC_URLS,
  timeoutMs = 4500,
} = {}) {
  const prices = {};
  const sources = {};
  const changes24h = {};
  const volumes24h = {};
  const krakenPairList = Object.values(KRAKEN_USD_PAIRS).map((x) => x.pair).join(',');

  const [krakenRes, bitrueEvrRes, bitrueXahRes, bitrueIotaRes, gateXprRes, coingeckoRes, xahBookRes, rlusdBookRes] = await Promise.allSettled([
    httpClient(`https://api.kraken.com/0/public/Ticker?pair=${encodeURIComponent(krakenPairList)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://openapi.bitrue.com/api/v1/ticker/24hr?symbol=EVRUSDT', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://openapi.bitrue.com/api/v1/ticker/24hr?symbol=XAHUSDT', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://openapi.bitrue.com/api/v1/ticker/24hr?symbol=IOTAUSDT', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://api.gateio.ws/api/v4/spot/tickers?currency_pair=XPR_USDT', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://api.coingecko.com/api/v3/simple/price?ids=evernode,xahau,euro-coin,iota,proton&vs_currencies=usd&include_24hr_vol=true&include_24hr_change=true', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    rpcJsonWithClient(
      xahauRpcUrls,
      'book_offers',
      { taker_gets: { currency: 'XAH' }, taker_pays: { currency: 'EVR', issuer: EVR_ISSUER }, limit: 5 },
      httpClient,
      timeoutMs
    ),
    rpcJsonWithClient(
      xrplRpcUrls,
      'book_offers',
      { taker_gets: { currency: 'XRP' }, taker_pays: { currency: encodeXrplHexCurrency('RLUSD'), issuer: RLUSD_ISSUER }, limit: 5 },
      httpClient,
      timeoutMs
    ),
  ]);

  if (krakenRes.status === 'fulfilled' && krakenRes.value.statusCode >= 200 && krakenRes.value.statusCode < 300) {
    try {
      const parsed = JSON.parse(krakenRes.value.text || '{}');
      const result = parsed?.result || {};
      for (const [sym, cfg] of Object.entries(KRAKEN_USD_PAIRS)) {
        for (const k of cfg.keys) {
          const entry = result[k];
          const px = Number(entry?.c?.[0] || entry?.a?.[0] || 0);
          if (Number.isFinite(px) && px > 0) {
            prices[sym] = px;
            sources[sym] = 'kraken';
            const openPx = Number(entry?.o || 0);
            if (Number.isFinite(openPx) && openPx > 0) {
              changes24h[sym] = ((px - openPx) / openPx) * 100;
            }
            const volBase = Number(entry?.v?.[1] || entry?.v?.[0] || 0);
            const vwap = Number(entry?.p?.[1] || entry?.p?.[0] || px);
            if (Number.isFinite(volBase) && volBase > 0 && Number.isFinite(vwap) && vwap > 0) {
              volumes24h[sym] = volBase * vwap;
            }
            break;
          }
        }
      }
    } catch {
      // ignore malformed ticker payload
    }
  }

  const parseBitrueTicker24h = (settled, assetSym) => {
    if (settled.status !== 'fulfilled' || settled.value.statusCode < 200 || settled.value.statusCode >= 300) return;
    try {
      const raw = JSON.parse(settled.value.text || 'null');
      const item = Array.isArray(raw) ? raw[0] : raw;
      if (!item || typeof item !== 'object') return;
      const px = Number(item.lastPrice ?? item.price ?? 0);
      if (Number.isFinite(px) && px > 0) {
        prices[assetSym] = px;
        sources[assetSym] = 'bitrue';
        const pct = Number(item.priceChangePercent);
        if (Number.isFinite(pct)) changes24h[assetSym] = pct;
        const qVol = Number(item.quoteVolume);
        if (Number.isFinite(qVol) && qVol > 0) volumes24h[assetSym] = qVol;
      }
    } catch {
      // ignore malformed Bitrue response
    }
  };
  parseBitrueTicker24h(bitrueEvrRes, 'EVR');
  parseBitrueTicker24h(bitrueXahRes, 'XAH');
  parseBitrueTicker24h(bitrueIotaRes, 'IOTA');

  if (gateXprRes.status === 'fulfilled' && gateXprRes.value.statusCode >= 200 && gateXprRes.value.statusCode < 300) {
    try {
      const raw = JSON.parse(gateXprRes.value.text || '[]');
      const item = Array.isArray(raw) ? raw[0] : raw;
      const px = Number(item?.last || 0);
      if (Number.isFinite(px) && px > 0) {
        prices.XPR = px;
        sources.XPR = 'gateio';
        const pct = Number(item?.change_percentage);
        if (Number.isFinite(pct)) changes24h.XPR = pct;
        const qVol = Number(item?.quote_volume);
        if (Number.isFinite(qVol) && qVol > 0) volumes24h.XPR = qVol;
      }
    } catch {
      // ignore malformed Gate.io ticker
    }
  }

  // Independent CoinGecko live market backup for EVR, XAH, EURC_SOL, IOTA, and XPR
  if (coingeckoRes.status === 'fulfilled' && coingeckoRes.value.statusCode >= 200 && coingeckoRes.value.statusCode < 300) {
    try {
      const cg = JSON.parse(coingeckoRes.value.text || '{}');
      const cgMap = [
        ['EVR', cg?.evernode],
        ['XAH', cg?.xahau],
        ['EURC_SOL', cg?.['euro-coin']],
        ['IOTA', cg?.iota],
        ['XPR', cg?.proton],
      ];
      for (const [sym, rec] of cgMap) {
        if (!rec || typeof rec !== 'object') continue;
        const px = Number(rec.usd || 0);
        if (!prices[sym] && Number.isFinite(px) && px > 0) {
          prices[sym] = px;
          sources[sym] = 'coingecko';
        }
        const pct = Number(rec.usd_24h_change);
        if (changes24h[sym] === undefined && Number.isFinite(pct)) {
          changes24h[sym] = pct;
        }
        const vol = Number(rec.usd_24h_vol);
        if (volumes24h[sym] === undefined && Number.isFinite(vol) && vol > 0) {
          volumes24h[sym] = vol;
        }
      }
    } catch {
      // ignore malformed CoinGecko response
    }
  }

  // Xahau L1 EVR/XAH cross-rate fallback if only one of EVR or XAH resolved
  if (xahBookRes.status === 'fulfilled' && Array.isArray(xahBookRes.value?.offers) && xahBookRes.value.offers.length > 0) {
    const top = xahBookRes.value.offers[0];
    const paysEvr = parseXrplAmountNumber(top.taker_pays_funded ?? top.TakerPays);
    const getsXah = parseXrplAmountNumber(top.taker_gets_funded ?? top.TakerGets);
    if (paysEvr > 0 && getsXah > 0) {
      const xahPerEvr = getsXah / paysEvr;
      if (!prices.EVR && prices.XAH > 0) {
        prices.EVR = xahPerEvr * prices.XAH;
        sources.EVR = 'xahau_dex';
      } else if (!prices.XAH && prices.EVR > 0) {
        prices.XAH = prices.EVR / xahPerEvr;
        sources.XAH = 'xahau_dex';
      }
    }
  }

  // Stablecoins anchored at 1.0 USD (or live XRPL RLUSD/XRP cross within [0.98, 1.02])
  let rlusdPx = 1.0;
  let rlusdSrc = 'peg_usd';
  if (
    rlusdBookRes.status === 'fulfilled' &&
    Array.isArray(rlusdBookRes.value?.offers) &&
    rlusdBookRes.value.offers.length > 0 &&
    prices.XRP > 0
  ) {
    const top = rlusdBookRes.value.offers[0];
    const paysRlusd = parseXrplAmountNumber(top.taker_pays_funded ?? top.TakerPays);
    const getsXrp = parseXrplAmountNumber(top.taker_gets_funded ?? top.TakerGets);
    if (paysRlusd > 0 && getsXrp > 0) {
      const implied = (getsXrp / paysRlusd) * prices.XRP;
      if (implied >= 0.98 && implied <= 1.02) {
        rlusdPx = implied;
        rlusdSrc = 'xrpl_dex';
      }
    }
  }
  const hasAnyLiveFeed = Object.keys(prices).length > 0;
  if (hasAnyLiveFeed) {
    prices.RLUSD = rlusdPx;
    sources.RLUSD = rlusdSrc;
    for (const s of ['USDC_XRP', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO']) {
      prices[s] = 1.0;
      sources[s] = 'peg_usd';
    }
  }

  return {
    ok: hasAnyLiveFeed,
    updatedAtMs: Date.now(),
    sourceCount: new Set(Object.values(sources)).size,
    prices,
    sources,
    changes24h,
    volumes24h,
  };
}

async function fetchCexUsdLegDepth(asset, inputFloat, side, httpClient, timeoutMs = 4500) {
  const up = String(asset || '').toUpperCase();
  if (STABLE_ASSETS.has(up)) {
    return { ok: true, outFloat: inputFloat, venue: 'usd_peg', feeBps: 0 };
  }
  if (KRAKEN_USD_PAIRS[up]) {
    const cfg = KRAKEN_USD_PAIRS[up];
    try {
      const res = await httpClient(`https://api.kraken.com/0/public/Depth?pair=${encodeURIComponent(cfg.pair)}&count=25`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        timeoutMs,
      });
      if (res.statusCode >= 200 && res.statusCode < 300) {
        const parsed = JSON.parse(res.text || '{}');
        const result = parsed?.result || {};
        const book = cfg.keys.map((k) => result[k]).find(Boolean) || Object.values(result)[0];
        const levels = side === 'sell_base' ? book?.bids : book?.asks;
        const walked = walkCexDepthLevels(levels, inputFloat, side);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          return { ok: true, outFloat: walked.outFloat, venue: 'kraken_l2', feeBps: 26 };
        }
      }
    } catch {
      // fall through to Bitrue
    }
  }
  if (BITRUE_USDT_SYMBOLS[up]) {
    const sym = BITRUE_USDT_SYMBOLS[up];
    try {
      const res = await httpClient(`https://openapi.bitrue.com/api/v1/depth?symbol=${encodeURIComponent(sym)}&limit=20`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        timeoutMs,
      });
      if (res.statusCode >= 200 && res.statusCode < 300) {
        const book = JSON.parse(res.text || '{}');
        const levels = side === 'sell_base' ? book?.bids : book?.asks;
        const walked = walkCexDepthLevels(levels, inputFloat, side);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          return { ok: true, outFloat: walked.outFloat, venue: 'bitrue_l2', feeBps: 20 };
        }
      }
    } catch {
      // ignore
    }
  }
  if (GATE_USDT_SYMBOLS[up]) {
    const pair = GATE_USDT_SYMBOLS[up];
    try {
      const res = await httpClient(`https://api.gateio.ws/api/v4/spot/order_book?currency_pair=${encodeURIComponent(pair)}&limit=20`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        timeoutMs,
      });
      if (res.statusCode >= 200 && res.statusCode < 300) {
        const book = JSON.parse(res.text || '{}');
        const levels = side === 'sell_base' ? book?.bids : book?.asks;
        const walked = walkCexDepthLevels(levels, inputFloat, side);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          return { ok: true, outFloat: walked.outFloat, venue: 'gate_l2', feeBps: 20 };
        }
      }
    } catch {
      // ignore
    }
  }
  return { ok: false, error: `no_l2_depth:${up}` };
}

async function quoteLiveOrderbooksFromDaemon({
  inputAsset,
  outputAsset,
  amountInAtomic,
  feeBps = 25,
  activateXahAccount = false,
  httpClient = httpReq,
  xahauRpcUrls = XAHAU_RPC_URLS,
  xrplRpcUrls = XRPL_RPC_URLS,
  timeoutMs = 4500,
} = {}) {
  const inUp = String(inputAsset || '').trim().toUpperCase();
  const outUp = String(outputAsset || '').trim().toUpperCase();
  if (!ASSET_DECIMALS[inUp] || !ASSET_DECIMALS[outUp] || inUp === outUp) {
    return { ok: false, error: 'unsupported_pair' };
  }
  let amtInBig;
  try {
    amtInBig = BigInt(amountInAtomic);
  } catch {
    return { ok: false, error: 'invalid_amount_in' };
  }
  if (amtInBig <= 0n) return { ok: false, error: 'non_positive_amount_in' };

  const inFloat = daemonAtomicToFloat(amtInBig, inUp);
  const protoFeeBps = Math.max(0, Math.min(500, Number(feeBps ?? 25)));
  const candidates = [];

  // Direct 1-leg Xahau L1 DEX book (EVR <-> XAH)
  if ((inUp === 'EVR' && outUp === 'XAH') || (inUp === 'XAH' && outUp === 'EVR')) {
    try {
      const book = await rpcJsonWithClient(
        xahauRpcUrls,
        'book_offers',
        { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec(inUp), limit: 20 },
        httpClient,
        timeoutMs
      );
      const walked = walkXrplBookOffers(book?.offers || [], inFloat);
      if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
        const grossAtomic = daemonFloatToAtomic(walked.outFloat, outUp);
        const netAtomic = (grossAtomic * BigInt(10000 - protoFeeBps - 20)) / 10000n;
        if (netAtomic > 0n) {
          candidates.push({
            venue: 'xahau_dex',
            venueLabel: 'Xahau Native L1 Orderbook',
            route: [inUp, outUp],
            grossOutAtomic: grossAtomic,
            netOutAtomic: netAtomic,
          });
        }
      }
    } catch {
      // ignore direct failure
    }
  }

  // Direct 1-leg XRPL L1 DEX book (RLUSD/USDC_XRP <-> XRP)
  if (
    (inUp === 'XRP' && (outUp === 'RLUSD' || outUp === 'USDC_XRP')) ||
    (outUp === 'XRP' && (inUp === 'RLUSD' || inUp === 'USDC_XRP'))
  ) {
    try {
      const book = await rpcJsonWithClient(
        xrplRpcUrls,
        'book_offers',
        { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec(inUp), limit: 20 },
        httpClient,
        timeoutMs
      );
      const walked = walkXrplBookOffers(book?.offers || [], inFloat);
      if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
        const grossAtomic = daemonFloatToAtomic(walked.outFloat, outUp);
        const netAtomic = (grossAtomic * BigInt(10000 - protoFeeBps - 20)) / 10000n;
        if (netAtomic > 0n) {
          candidates.push({
            venue: 'xrpl_dex',
            venueLabel: 'XRPL Native L1 Orderbook',
            route: [inUp, outUp],
            grossOutAtomic: grossAtomic,
            netOutAtomic: netAtomic,
          });
        }
      }
    } catch {
      // ignore direct failure
    }
  }

  // 2-leg real L2 orderbook USD pivot (works across all 18 assets)
  try {
    const leg1 = await fetchCexUsdLegDepth(inUp, inFloat, 'sell_base', httpClient, timeoutMs);
    if (leg1.ok && leg1.outFloat > 0) {
      const leg1NetUsd = leg1.outFloat * (1 - leg1.feeBps / 10000);
      const leg2 = await fetchCexUsdLegDepth(outUp, leg1NetUsd, 'buy_base', httpClient, timeoutMs);
      if (leg2.ok && leg2.outFloat > 0) {
        const grossAtomic = daemonFloatToAtomic(leg2.outFloat, outUp);
        const netAtomic = (grossAtomic * BigInt(10000 - protoFeeBps - leg2.feeBps)) / 10000n;
        if (netAtomic > 0n) {
          const venuesUsed = [...new Set([leg1.venue, leg2.venue].filter((v) => v && v !== 'usd_peg'))];
          const route = STABLE_ASSETS.has(inUp) || STABLE_ASSETS.has(outUp) ? [inUp, outUp] : [inUp, 'USD', outUp];
          candidates.push({
            venue: venuesUsed.join('+') || 'l2_orderbook',
            venueLabel: `Live L2 Orderbook (${venuesUsed.join(' -> ') || 'USD'})`,
            route,
            grossOutAtomic: grossAtomic,
            netOutAtomic: netAtomic,
          });
        }
      }
    }
  } catch {
    // ignore pivot failure
  }

  if (candidates.length === 0) {
    return { ok: false, error: 'no_live_orderbook_depth' };
  }
  candidates.sort((a, b) => (b.netOutAtomic > a.netOutAtomic ? 1 : b.netOutAtomic < a.netOutAtomic ? -1 : 0));
  const best = candidates[0];
  let finalNetOut = best.netOutAtomic;
  let xahActivationBundle = null;

  if (activateXahAccount && outUp === 'EVR') {
    const reserveXah = 1.2;
    const starterGasXah = 0.5;
    const totalXah = reserveXah + starterGasXah;
    let evrNeededFloat = 0;
    try {
      const xahBook = await rpcJsonWithClient(
        xahauRpcUrls,
        'book_offers',
        { taker_gets: { currency: 'EVR', issuer: EVR_ISSUER }, taker_pays: { currency: 'XAH' }, limit: 10 },
        httpClient,
        timeoutMs
      );
      const walked = walkXrplBookOffers(xahBook?.offers || [], totalXah);
      if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
        evrNeededFloat = walked.outFloat;
      }
    } catch {
      // fallback via USD depth
    }
    if (!(evrNeededFloat > 0)) {
      const xahUsd = await fetchCexUsdLegDepth('XAH', totalXah, 'sell_base', httpClient, timeoutMs).catch(() => null);
      const evrFromUsd = xahUsd?.ok ? await fetchCexUsdLegDepth('EVR', xahUsd.outFloat, 'buy_base', httpClient, timeoutMs).catch(() => null) : null;
      if (evrFromUsd?.ok && evrFromUsd.outFloat > 0) evrNeededFloat = evrFromUsd.outFloat;
    }
    if (evrNeededFloat > 0) {
      const evrNeededAtomic = daemonFloatToAtomic(evrNeededFloat, 'EVR');
      const coversActivation = finalNetOut > evrNeededAtomic;
      const netAfter = coversActivation ? finalNetOut - evrNeededAtomic : 0n;
      xahActivationBundle = {
        reserveXah,
        starterGasXah,
        totalXah,
        evrDeductionAtomic: evrNeededAtomic.toString(),
        coversActivation,
        netEvrAfterActivationAtomic: netAfter.toString(),
      };
      if (coversActivation) finalNetOut = netAfter;
    }
  }

  return {
    ok: true,
    venue: best.venue,
    venueLabel: best.venueLabel,
    route: best.route,
    amountInAtomic: amtInBig.toString(),
    grossOutAtomic: best.grossOutAtomic.toString(),
    netOutAtomic: finalNetOut.toString(),
    xahActivationBundle,
    quotedAtMs: Date.now(),
  };
}

/**
 * Pure-Node (zero external dependencies) Direct $0-Float Pass-Through Quote Engine.
 * Queries ONLY decentralized self-settling rails that require $0 operator/solver float:
 *   - Atomic Same-Ledger Native L1 DEXs (`executionMode: 'native_l1_dex'`):
 *       * Xahau Native DEX (`EVR <-> XAH`)
 *       * XRPL Native DEX (`XRP <-> RLUSD`, `XRP <-> USDC_XRP`)
 *       * Solana Jupiter v1 (`SOL <-> USDC_SOL <-> EURC_SOL`)
 *       * Stellar Native SDEX (`XLM <-> USDC_XLM`)
 *   - Decentralized Cross-Chain Intent/AMM Networks (`executionMode: 'passthrough_upstream'`):
 *       * NEAR Intents 1Click (`BTC, LTC, ZEC, DASH, SOL, USDC_SOL, NEAR, ADA, XRP, XLM, USDC_XLM`)
 *       * THORChain v3 (`BTC, LTC, SOL, XRP, ZEC`)
 * Strictly NEVER fabricates executable quotes from CEX orderbooks (`kraken_l2` / `bitrue_l2`).
 */
async function quoteDirectPassthroughFromDaemon({
  inputAsset,
  outputAsset,
  amountInAtomic,
  slippageBps = 100,
  activateXahAccount = false,
  dry = true,
  destAddr = null,
  refundAddr = null,
  httpClient = httpReq,
  xahauRpcUrls = XAHAU_RPC_URLS,
  xrplRpcUrls = XRPL_RPC_URLS,
  stellarHorizonUrls = STELLAR_HORIZON_URLS,
  near1ClickBaseUrl = NEAR_1CLICK_BASE_URL,
  thornodeBaseUrl = THORNODE_BASE_URL,
  jupiterBaseUrl = JUPITER_BASE_URL,
  timeoutMs = 4500,
} = {}) {
  const inUp = String(inputAsset || '').trim().toUpperCase();
  const outUp = String(outputAsset || '').trim().toUpperCase();
  if (!ASSET_DECIMALS[inUp] || !ASSET_DECIMALS[outUp] || inUp === outUp) {
    return { ok: false, error: 'unsupported_pair' };
  }
  if (activateXahAccount && outUp === 'EVR') {
    return { ok: false, error: 'xah_activation_requires_rfq_solver' };
  }
  let amtInBig;
  try {
    amtInBig = BigInt(amountInAtomic);
  } catch {
    return { ok: false, error: 'invalid_amount_in' };
  }
  if (amtInBig <= 0n) return { ok: false, error: 'non_positive_amount_in' };

  const inChain = ASSET_CHAIN_MAP[inUp] || inUp;
  const outChain = ASSET_CHAIN_MAP[outUp] || outUp;
  const inFloat = daemonAtomicToFloat(amtInBig, inUp);
  const slip = Math.max(10, Math.min(2000, Number(slippageBps || 100)));
  const isDry = Boolean(dry);
  const cleanDest = destAddr ? String(destAddr).trim() : null;
  const cleanRefund = refundAddr ? String(refundAddr).trim() : null;

  const jobs = [];
  let missingRefundError = false;

  // 1. Xahau Native DEX (EVR <-> XAH) — atomic OfferCreate
  if ((inUp === 'EVR' && outUp === 'XAH') || (inUp === 'XAH' && outUp === 'EVR')) {
    jobs.push(
      (async () => {
        const book = await rpcJsonWithClient(
          xahauRpcUrls,
          'book_offers',
          { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec(inUp), limit: 20 },
          httpClient,
          timeoutMs
        );
        const walked = walkXrplBookOffers(book?.offers || [], inFloat);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          const outAtomic = daemonFloatToAtomic(walked.outFloat, outUp);
          if (outAtomic > 0n) {
            return {
              executionMode: 'native_l1_dex',
              venue: 'xahau_dex',
              venueLabel: 'Xahau Native L1 DEX (Atomic)',
              route: [inUp, outUp],
              guaranteedOutAtomic: outAtomic,
            };
          }
        }
        return null;
      })()
    );
  }

  // 2. XRPL Native DEX (XRP <-> RLUSD / USDC_XRP) — atomic OfferCreate
  if (
    (inUp === 'XRP' && (outUp === 'RLUSD' || outUp === 'USDC_XRP')) ||
    (outUp === 'XRP' && (inUp === 'RLUSD' || inUp === 'USDC_XRP'))
  ) {
    jobs.push(
      (async () => {
        const book = await rpcJsonWithClient(
          xrplRpcUrls,
          'book_offers',
          { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec(inUp), limit: 20 },
          httpClient,
          timeoutMs
        );
        const walked = walkXrplBookOffers(book?.offers || [], inFloat);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          const outAtomic = daemonFloatToAtomic(walked.outFloat, outUp);
          if (outAtomic > 0n) {
            return {
              executionMode: 'native_l1_dex',
              venue: 'xrpl_dex',
              venueLabel: 'XRPL Native L1 DEX (Atomic)',
              route: [inUp, outUp],
              guaranteedOutAtomic: outAtomic,
            };
          }
        }
        return null;
      })()
    );
  }

  // 3. Solana Jupiter v1 (SOL <-> USDC_SOL <-> EURC_SOL) — atomic Solana swap tx
  if (DAEMON_JUPITER_MINTS[inUp] && DAEMON_JUPITER_MINTS[outUp]) {
    jobs.push(
      (async () => {
        const base = String(jupiterBaseUrl || JUPITER_BASE_URL).replace(/\/+$/, '');
        const qs = new URLSearchParams({
          inputMint: DAEMON_JUPITER_MINTS[inUp],
          outputMint: DAEMON_JUPITER_MINTS[outUp],
          amount: amtInBig.toString(),
          slippageBps: String(slip),
        });
        const res = await httpClient(`${base}/quote?${qs.toString()}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          timeoutMs,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) return null;
        const parsed = JSON.parse(res.text || '{}');
        const rawOut = parsed?.outAmount;
        if (!rawOut || !/^\d+$/.test(String(rawOut))) return null;
        const outAtomic = BigInt(rawOut);
        if (outAtomic <= 0n) return null;
        return {
          executionMode: 'native_l1_dex',
          venue: 'solana_jupiter',
          venueLabel: 'Solana Jupiter Aggregator (Atomic)',
          route: [inUp, outUp],
          guaranteedOutAtomic: outAtomic,
          jupiterQuote: parsed,
        };
      })()
    );
  }

  // 4. Stellar Native SDEX (XLM <-> USDC_XLM <-> SHX) — atomic path payment
  if (DAEMON_STELLAR_ASSETS[inUp] && DAEMON_STELLAR_ASSETS[outUp] && inUp !== outUp) {
    jobs.push(
      (async () => {
        const base = String((Array.isArray(stellarHorizonUrls) ? stellarHorizonUrls[0] : stellarHorizonUrls) || STELLAR_HORIZON_URLS[0]).replace(/\/+$/, '');
        const srcSpec = DAEMON_STELLAR_ASSETS[inUp];
        const dstSpec = DAEMON_STELLAR_ASSETS[outUp];
        const qs = new URLSearchParams({
          source_amount: inFloat.toFixed(7),
          source_asset_type: srcSpec.type,
        });
        if (srcSpec.type !== 'native') {
          qs.set('source_asset_code', srcSpec.code);
          qs.set('source_asset_issuer', srcSpec.issuer);
        }
        qs.set(
          'destination_assets',
          dstSpec.type === 'native' ? 'native' : `${dstSpec.code}:${dstSpec.issuer}`
        );
        const res = await httpClient(`${base}/paths/strict-send?${qs.toString()}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          timeoutMs,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) return null;
        const parsed = JSON.parse(res.text || '{}');
        const recs = parsed?._embedded?.records || [];
        let bestFloat = 0;
        for (const r of recs) {
          const val = Number(r?.destination_amount || 0);
          if (Number.isFinite(val) && val > bestFloat) bestFloat = val;
        }
        if (!(bestFloat > 0)) return null;
        const outAtomic = daemonFloatToAtomic(bestFloat, outUp);
        if (outAtomic <= 0n) return null;
        return {
          executionMode: 'native_l1_dex',
          venue: 'stellar_sdex',
          venueLabel: 'Stellar Native SDEX (Atomic)',
          route: [inUp, outUp],
          guaranteedOutAtomic: outAtomic,
        };
      })()
    );
  }

  // 5. NEAR Intents 1Click ($0-float decentralized cross-chain intent network)
  if (DAEMON_NEAR_1CLICK_ASSETS[inUp] && DAEMON_NEAR_1CLICK_ASSETS[outUp] && inChain !== outChain) {
    const canCall1Click = isDry
      ? true
      : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest) && cleanRefund && isValidChainAddressDaemon(inChain, cleanRefund));
    if (!isDry && (!cleanRefund || !isValidChainAddressDaemon(inChain, cleanRefund))) {
      missingRefundError = true;
    }
    if (canCall1Click) {
      jobs.push(
        (async () => {
          const base = String(near1ClickBaseUrl || NEAR_1CLICK_BASE_URL).replace(/\/+$/, '');
          const wireIn = inUp === 'NEAR' ? scaleDecimalsBigIntDaemon(amtInBig, daemonDecOf('NEAR'), 24) : amtInBig;
          const payload = {
            dry: isDry,
            swapType: 'EXACT_INPUT',
            slippageTolerance: slip,
            originAsset: DAEMON_NEAR_1CLICK_ASSETS[inUp],
            depositType: 'ORIGIN_CHAIN',
            destinationAsset: DAEMON_NEAR_1CLICK_ASSETS[outUp],
            amount: wireIn.toString(),
            refundTo: isDry ? (cleanRefund || DAEMON_PROBE_ADDRESSES[inChain]) : cleanRefund,
            refundType: 'ORIGIN_CHAIN',
            recipient: isDry ? (cleanDest || DAEMON_PROBE_ADDRESSES[outChain]) : cleanDest,
            recipientType: 'DESTINATION_CHAIN',
            deadline: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
          };
          const res = await httpClient(`${base}/v0/quote`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify(payload),
            timeoutMs,
          });
          if (res.statusCode < 200 || res.statusCode >= 300) return null;
          const parsed = JSON.parse(res.text || '{}');
          const q = parsed?.quote || parsed;
          const rawOut = q?.minAmountOut ?? q?.amountOut;
          if (!rawOut || !/^\d+$/.test(String(rawOut))) return null;
          let outAtomic = BigInt(rawOut);
          if (outUp === 'NEAR') {
            outAtomic = scaleDecimalsBigIntDaemon(outAtomic, 24, daemonDecOf('NEAR'));
          }
          if (outAtomic <= 0n) return null;
          const depAddr = q?.depositAddress ? String(q.depositAddress).trim() : null;
          const depMemo = q?.depositMemo ? String(q.depositMemo).trim() : null;
          if (!isDry) {
            if (!depAddr || !isValidChainAddressDaemon(inChain, depAddr)) return null;
          }
          return {
            executionMode: 'passthrough_upstream',
            venue: 'near_intents_1click',
            venueLabel: 'NEAR Intents 1Click (0-Float Direct)',
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(depMemo ? { depositMemo: depMemo } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest, boundRefundAddr: cleanRefund } : {}),
          };
        })()
      );
    }
  }

  // 6. THORChain v3 ($0-float decentralized cross-chain AMM)
  if (DAEMON_THOR_ASSETS[inUp] && DAEMON_THOR_ASSETS[outUp] && inChain !== outChain) {
    const canCallThor = isDry ? true : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest));
    if (canCallThor) {
      jobs.push(
        (async () => {
          const base = String(thornodeBaseUrl || THORNODE_BASE_URL).replace(/\/+$/, '');
          const amount1e8 = scaleDecimalsBigIntDaemon(amtInBig, daemonDecOf(inUp), 8);
          if (amount1e8 <= 0n) return null;
          const qs = new URLSearchParams({
            from_asset: DAEMON_THOR_ASSETS[inUp],
            to_asset: DAEMON_THOR_ASSETS[outUp],
            amount: amount1e8.toString(),
          });
          if (!isDry && cleanDest) qs.set('destination', cleanDest);
          const res = await httpClient(`${base}/thorchain/quote/swap?${qs.toString()}`, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            timeoutMs,
          });
          if (res.statusCode < 200 || res.statusCode >= 300) return null;
          const parsed = JSON.parse(res.text || '{}');
          if (parsed?.error || !parsed?.expected_amount_out || !/^\d+$/.test(String(parsed.expected_amount_out))) {
            return null;
          }
          if (parsed.dust_threshold !== undefined && parsed.dust_threshold !== null) {
            if (amount1e8 <= BigInt(parsed.dust_threshold)) return null;
          }
          if (parsed.expiry !== undefined && parsed.expiry !== null) {
            const expMs = Number(parsed.expiry) * 1000;
            if (!Number.isFinite(expMs) || expMs <= Date.now() + 15_000) return null;
          }
          const outAtomic = scaleDecimalsBigIntDaemon(BigInt(parsed.expected_amount_out), 8, daemonDecOf(outUp));
          if (outAtomic <= 0n) return null;
          const depAddr = parsed.inbound_address ? String(parsed.inbound_address).trim() : null;
          const depMemo = parsed.memo ? String(parsed.memo).trim() : null;
          if (!isDry) {
            if (!depAddr || !isValidChainAddressDaemon(inChain, depAddr) || !depMemo) return null;
          }
          return {
            executionMode: 'passthrough_upstream',
            venue: 'thorchain_maya',
            venueLabel: 'THORChain Decentralized AMM (0-Float Direct)',
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(depMemo ? { depositMemo: depMemo } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest } : {}),
          };
        })()
      );
    }
  }

  if (jobs.length === 0) {
    return {
      ok: false,
      error: missingRefundError ? 'refund_address_required' : 'no_direct_passthrough_venue',
    };
  }

  const settled = await Promise.allSettled(jobs);
  const candidates = settled
    .filter((r) => r.status === 'fulfilled' && r.value && BigInt(r.value.guaranteedOutAtomic || 0n) > 0n)
    .map((r) => r.value)
    .sort((a, b) => {
      const ba = BigInt(a.guaranteedOutAtomic);
      const bb = BigInt(b.guaranteedOutAtomic);
      return bb > ba ? 1 : bb < ba ? -1 : 0;
    });

  if (candidates.length === 0) {
    return {
      ok: false,
      error: missingRefundError ? 'refund_address_required' : 'passthrough_venues_unavailable',
    };
  }
  return { ok: true, best: candidates[0], candidates };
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

function momentToUnixTimestampMsDaemon(momentIdx) {
  const m = Number(momentIdx);
  if (!Number.isFinite(m) || m <= 0) return null;
  return (EVERNODE_MOMENT_BASE_IDX + Math.floor(m) * EVERNODE_MOMENT_SIZE_SEC) * 1000;
}

function currentEvernodeMomentDaemon(nowMs = Date.now()) {
  const nowSec = Math.floor(Number(nowMs || Date.now()) / 1000);
  return Math.floor((nowSec - EVERNODE_MOMENT_BASE_IDX) / EVERNODE_MOMENT_SIZE_SEC);
}

function parseXahauExtendSuccessMemos(transactions = [], operatorAddress = null) {
  const extendedByHost = {};
  if (!Array.isArray(transactions)) return extendedByHost;
  for (const item of transactions) {
    const txObj = item?.tx || item?.tx_json || item;
    const metaObj = item?.meta || item?.metaData || null;
    if (!txObj || typeof txObj !== 'object') continue;
    if (metaObj && metaObj.TransactionResult && metaObj.TransactionResult !== 'tesSUCCESS') continue;
    const hostAddr = typeof txObj.Account === 'string' ? txObj.Account.trim() : '';
    if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(hostAddr)) continue;
    if (operatorAddress && txObj.Destination && String(txObj.Destination).trim() !== operatorAddress) continue;
    const memos = Array.isArray(txObj.Memos) ? txObj.Memos : [];
    for (const mw of memos) {
      const memo = mw?.Memo || mw;
      if (!memo || typeof memo !== 'object') continue;
      const mType = String(memo.MemoType || '').trim().toUpperCase();
      const mData = String(memo.MemoData || '').trim().toUpperCase();
      if (mType !== EVN_EXTEND_SUCCESS_HEX || !/^[0-9A-F]{8}$/.test(mData)) continue;
      const newExpiryMoment = Buffer.from(mData, 'hex').readUInt32BE(0);
      if (newExpiryMoment > 0) {
        extendedByHost[hostAddr] = Math.max(Number(extendedByHost[hostAddr] || 0), newExpiryMoment);
      }
    }
  }
  return extendedByHost;
}

function computeClusterLeaseTelemetry({
  clusterWebMeta = {},
  liveOperator = null,
  liveExtendedMomentsByHost = {},
  evrXahRate = null,
  nowMs = Date.now(),
} = {}) {
  const now = Number(nowMs || Date.now());
  const curMoment = currentEvernodeMomentDaemon(now);
  const rawNodes = Array.isArray(clusterWebMeta.nodes) ? clusterWebMeta.nodes : [];
  const quorumSize = Math.max(1, Number(clusterWebMeta.quorumSize || rawNodes.length || 1));
  const quorumThreshold = Math.max(1, Math.min(quorumSize, Number(clusterWebMeta.quorumThreshold || quorumSize)));
  const targetLeaseMoments = Number(clusterWebMeta.targetLeaseMoments || 336);
  const operatorAddress =
    typeof clusterWebMeta.operatorAddress === 'string' && /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(clusterWebMeta.operatorAddress.trim())
      ? clusterWebMeta.operatorAddress.trim()
      : null;

  let exactBurnCount = 0;
  let sumBurnEvr = 0;
  const nodeLeases = rawNodes.map((nd, idx) => {
    const hostAddress = typeof nd?.hostAddress === 'string' ? nd.hostAddress.trim() : null;
    const staticExp = Number(nd?.expiryMoment || 0);
    const liveExt = hostAddress ? Number(liveExtendedMomentsByHost?.[hostAddress] || 0) : 0;
    const effectiveExpiryMoment = Math.max(staticExp || 0, liveExt || 0) || null;
    const expiryTimestampMs = effectiveExpiryMoment
      ? momentToUnixTimestampMsDaemon(effectiveExpiryMoment)
      : (Number(nd?.expiryTimestampMs || 0) > 0 ? Number(nd.expiryTimestampMs) : null);
    const remainingMs = expiryTimestampMs !== null ? Math.max(0, expiryTimestampMs - now) : null;
    const remainingHours = remainingMs !== null ? Number((remainingMs / 3_600_000).toFixed(2)) : null;
    const leaseAmountEvr = Number(nd?.leaseAmountEvr || 0) > 0 ? Number(nd.leaseAmountEvr) : null;
    if (leaseAmountEvr !== null) {
      exactBurnCount += 1;
      sumBurnEvr += leaseAmountEvr;
    } else if (expiryTimestampMs !== null) {
      sumBurnEvr += 0.001;
    }
    return {
      index: idx,
      domain: nd?.domain || nd?.host || `validator-${idx + 1}`,
      hostAddress,
      uriTokenId: nd?.uriTokenId || null,
      leaseAmountEvr,
      expiryMoment: effectiveExpiryMoment,
      extendedLive: Boolean(liveExt > 0 && liveExt > (staticExp || 0)),
      expiryTimestampMs,
      expiryIso: expiryTimestampMs ? new Date(expiryTimestampMs).toISOString() : null,
      remainingMs,
      remainingHours,
    };
  });

  const trackedNodes = nodeLeases.filter((n) => n.expiryTimestampMs !== null);
  if (trackedNodes.length === 0) {
    return {
      tracked: false,
      status: 'local',
      currentMoment: curMoment,
      targetLeaseMoments,
      operatorAddress,
      nodes: nodeLeases,
      extendCommand14d: 'npm run lease:extend',
      extendCommand30d: 'npm run lease:extend -- --days 30',
    };
  }

  const sortedExpiryMs = trackedNodes.map((n) => n.expiryTimestampMs).sort((a, b) => a - b);
  const validMoments = trackedNodes.map((n) => n.expiryMoment).filter((m) => Number.isFinite(m) && m > 0);
  const minExpiryMoment = validMoments.length > 0 ? Math.min(...validMoments) : null;
  const maxExpiryMoment = validMoments.length > 0 ? Math.max(...validMoments) : null;
  const shutoffTimestampMs = sortedExpiryMs[0];
  const quorumLossIdx = Math.min(sortedExpiryMs.length - 1, Math.max(0, quorumSize - quorumThreshold));
  const quorumLossTimestampMs = sortedExpiryMs[quorumLossIdx];
  const remainingMs = Math.max(0, shutoffTimestampMs - now);
  const remainingHours = Number((remainingMs / 3_600_000).toFixed(2));
  const remainingDays = Number((remainingMs / 86_400_000).toFixed(2));
  const quorumRemainingMs = Math.max(0, quorumLossTimestampMs - now);
  const quorumRemainingHours = Number((quorumRemainingMs / 3_600_000).toFixed(2));

  let status = 'healthy';
  if (remainingMs <= 0) status = 'expired';
  else if (remainingHours <= 12) status = 'critical';
  else if (remainingHours <= 72) status = 'warning';

  const evrBurnPerHour = Number(sumBurnEvr.toFixed(6));
  const evrBurnPerDay = Number((evrBurnPerHour * 24).toFixed(6));
  const evrNeeded7d = Number((evrBurnPerHour * 168).toFixed(6));
  const evrNeeded14d = Number((evrBurnPerHour * 336).toFixed(6));
  const evrNeeded30d = Number((evrBurnPerHour * 720).toFixed(6));

  const liveQueried = Boolean(liveOperator && liveOperator.ok);
  const operatorEvrBalance = liveQueried ? Number(Number(liveOperator.evrBalance || 0).toFixed(6)) : null;
  const operatorXahBalance = liveQueried ? Number(Number(liveOperator.xahBalance || 0).toFixed(6)) : null;
  const operatorOwnerCount = liveQueried ? Number(liveOperator.ownerCount || 0) : null;
  const reserveXah = operatorOwnerCount !== null ? 1.0 + 0.2 * operatorOwnerCount + 0.25 : null;
  const operatorFreeXah = liveQueried
    ? Number(Math.max(0, operatorXahBalance - reserveXah).toFixed(6))
    : null;
  const effectiveEvrXahRate =
    Number.isFinite(Number(evrXahRate)) && Number(evrXahRate) > 0 ? Number(evrXahRate) : 5.0;
  const purchasableEvrFromFreeXah = operatorFreeXah !== null
    ? Number((operatorFreeXah / effectiveEvrXahRate).toFixed(6))
    : null;
  const totalEvrFuelAvailable = operatorEvrBalance !== null
    ? Number((operatorEvrBalance + (purchasableEvrFromFreeXah || 0)).toFixed(6))
    : null;
  const walletExtraHours =
    totalEvrFuelAvailable !== null && evrBurnPerHour > 0
      ? Math.floor(totalEvrFuelAvailable / evrBurnPerHour)
      : null;
  const walletExtraDays = walletExtraHours !== null ? Number((walletExtraHours / 24).toFixed(2)) : null;
  const evrShortfallFor14d = totalEvrFuelAvailable !== null
    ? Number(Math.max(0, evrNeeded14d - totalEvrFuelAvailable).toFixed(6))
    : null;
  const xahEquivalentFor14dShortfall = evrShortfallFor14d !== null
    ? Number((evrShortfallFor14d * effectiveEvrXahRate * 1.1).toFixed(4))
    : null;
  const needsMoreEvr = Boolean(totalEvrFuelAvailable !== null && totalEvrFuelAvailable < evrNeeded14d);
  const nextExtendRecommendedByMs = Math.max(now, shutoffTimestampMs - 24 * 3_600_000);
  const topUpRecommendedByMs = needsMoreEvr
    ? nextExtendRecommendedByMs
    : (walletExtraHours !== null
        ? Math.max(now, shutoffTimestampMs + walletExtraHours * 3_600_000 - 24 * 3_600_000)
        : nextExtendRecommendedByMs);

  return {
    tracked: true,
    status,
    currentMoment: curMoment,
    targetLeaseMoments,
    minExpiryMoment,
    maxExpiryMoment,
    shutoffTimestampMs,
    shutoffIso: new Date(shutoffTimestampMs).toISOString(),
    quorumLossTimestampMs,
    quorumLossIso: new Date(quorumLossTimestampMs).toISOString(),
    remainingMs,
    remainingHours,
    remainingDays,
    quorumRemainingMs,
    quorumRemainingHours,
    evrBurnPerHour,
    evrBurnPerDay,
    burnRateEstimated: exactBurnCount < trackedNodes.length,
    evrNeeded7d,
    evrNeeded14d,
    evrNeeded30d,
    operatorAddress,
    liveWalletQueried: liveQueried,
    operatorEvrBalance,
    operatorXahBalance,
    operatorOwnerCount,
    operatorFreeXah,
    evrXahRate: Number(effectiveEvrXahRate.toFixed(4)),
    purchasableEvrFromFreeXah,
    totalEvrFuelAvailable,
    walletExtraHours,
    walletExtraDays,
    evrShortfallFor14d,
    xahEquivalentFor14dShortfall,
    needsMoreEvr,
    nextExtendRecommendedByMs,
    nextExtendRecommendedByIso: new Date(nextExtendRecommendedByMs).toISOString(),
    topUpRecommendedByMs,
    topUpRecommendedByIso: new Date(topUpRecommendedByMs).toISOString(),
    extendedLiveCount: trackedNodes.filter((n) => n.extendedLive).length,
    nodes: nodeLeases,
    extendCommand14d: 'npm run lease:extend',
    extendCommand30d: 'npm run lease:extend -- --days 30',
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
  sashiVars = {},
  internalUserPort = null,
  xahauRpcUrls = XAHAU_RPC_URLS,
  xrplRpcUrls = XRPL_RPC_URLS,
  solanaRpcUrls = SOLANA_RPC_URLS,
  stellarHorizonUrls = STELLAR_HORIZON_URLS,
  moneroRpcUrls = XMR_RPC_URLS,
  near1ClickBaseUrl = NEAR_1CLICK_BASE_URL,
  thornodeBaseUrl = THORNODE_BASE_URL,
  jupiterBaseUrl = JUPITER_BASE_URL,
  enableDirectPassthrough = true,
  githubApiBase = 'https://api.github.com',
  httpClient = httpReq,
} = {}) {
  const resolvedWebDir = path.resolve(webDir || path.join(__dirname, 'web'));
  const resolvedInternalUserPort = Number(
    internalUserPort || sashiVars?.INTERNAL_USER_PORT || process.env.INTERNAL_USER_PORT || 0
  );
  const servedByHost =
    (sashiVars?.HOST_DOMAIN_ADDRESS && String(sashiVars.HOST_DOMAIN_ADDRESS).trim()) ||
    null;
  const validatorHeaderVal = servedByHost || clusterWebMeta?.clusterId || 'local';
  const expectedTokenSha = String(
    operatorTokenSha256 || clusterWebMeta.operatorTokenSha256 || process.env.SUPERDEX_OPERATOR_TOKEN_SHA256 || ''
  ).trim().toLowerCase();

  // Ephemeral RAM-only Ed25519 keypair for signing verified direct $0-float pass-through quotes
  const passthroughKeyPair = crypto.generateKeyPairSync('ed25519');
  const passthroughPubDer = passthroughKeyPair.publicKey.export({ type: 'spki', format: 'der' });
  const passthroughPublicKeyHex = passthroughPubDer.subarray(passthroughPubDer.length - 32).toString('hex');
  const passthroughAttesterId = `sdex_${passthroughPublicKeyHex.slice(0, 16)}`;

  const signDaemonExecutableQuote = (fields = {}) => {
    const nowMs = Math.floor(Number(fields.issuedAtMs || Date.now()));
    const ttlMs = Math.max(5_000, Math.min(300_000, Number(fields.ttlMs || 45_000)));
    const expiresAtMs = Math.floor(Number(fields.expiresAtMs || (nowMs + ttlMs)));
    const inputAsset = String(fields.inputAsset || '').trim().toUpperCase();
    const outputAsset = String(fields.outputAsset || '').trim().toUpperCase();
    const route = Array.isArray(fields.route) && fields.route.length >= 2
      ? fields.route.map((s) => String(s || '').trim().toUpperCase()).filter(Boolean)
      : [inputAsset, outputAsset];
    const unsigned = {
      action: 'executable_solver_quote',
      quoteId: String(fields.quoteId || `sq_${nowMs.toString(36)}_${crypto.randomBytes(8).toString('hex')}`).slice(0, 96),
      clusterId: fields.clusterId ? String(fields.clusterId).trim().slice(0, 96) : null,
      solverId: passthroughAttesterId,
      trader: passthroughAttesterId,
      publicKeyHex: passthroughPublicKeyHex,
      inputAsset,
      outputAsset,
      amountInAtomic: BigInt(fields.amountInAtomic).toString(),
      guaranteedOutAtomic: BigInt(fields.guaranteedOutAtomic).toString(),
      activateXahAccount: Boolean(fields.activateXahAccount),
      venue: String(fields.venue || 'direct_passthrough').trim().slice(0, 64),
      route,
      issuedAtMs: nowMs,
      expiresAtMs,
    };
    if (fields.executionMode && VALID_EXECUTION_MODES.has(String(fields.executionMode))) {
      unsigned.executionMode = String(fields.executionMode);
    }
    if (fields.depositAddress) unsigned.depositAddress = String(fields.depositAddress).trim().slice(0, 160);
    if (fields.depositMemo) unsigned.depositMemo = String(fields.depositMemo).trim().slice(0, 256);
    if (fields.boundDestAddr) unsigned.boundDestAddr = String(fields.boundDestAddr).trim().slice(0, 160);
    if (fields.boundRefundAddr) unsigned.boundRefundAddr = String(fields.boundRefundAddr).trim().slice(0, 160);
    if (fields.jupiterQuote && typeof fields.jupiterQuote === 'object' && !Array.isArray(fields.jupiterQuote)) {
      unsigned.jupiterQuote = fields.jupiterQuote;
    }
    const msgBuf = Buffer.from(canonicalStringifyDaemon(unsigned), 'utf8');
    const sigHex = crypto.sign(null, msgBuf, passthroughKeyPair.privateKey).toString('hex');
    return { ...unsigned, signatureHex: sigHex };
  };

  const federationEnabled = clusterWebMeta?.federationEnabled !== false;
  const federatedSolvers = new Map();
  const knownFederationPeers = new Set(
    (Array.isArray(clusterWebMeta?.federationPeers) ? clusterWebMeta.federationPeers : [])
      .map(normalizeFederationPeerUrl)
      .filter(Boolean)
  );
  const pendingQuoteRequests = new Map();
  const quotePollWaiters = new Set();
  let livePricesCache = { fetchedAtMs: 0, payload: null };
  let liveLeaseStateCache = {
    fetchedAtMs: 0,
    liveOperator: null,
    liveExtendedMomentsByHost: {},
    evrXahRate: null,
  };
  const leaseAlertFilePath = cacheDir ? path.join(cacheDir, 'lease-alerts.json') : null;
  const savedLeaseAlertCfg = readJsonSafe(leaseAlertFilePath, null);
  const leaseAlertConfig = {
    webhookUrl:
      typeof savedLeaseAlertCfg?.webhookUrl === 'string' && savedLeaseAlertCfg.webhookUrl.trim()
        ? savedLeaseAlertCfg.webhookUrl.trim()
        : null,
    warnHours:
      Array.isArray(savedLeaseAlertCfg?.warnHours) && savedLeaseAlertCfg.warnHours.length > 0
        ? savedLeaseAlertCfg.warnHours
            .map((h) => Number(h))
            .filter((h) => Number.isFinite(h) && h > 0 && h <= 720)
            .sort((a, b) => b - a)
        : [...DEFAULT_LEASE_WARN_HOURS],
    updatedAtMs: savedLeaseAlertCfg?.updatedAtMs || null,
  };
  if (leaseAlertConfig.warnHours.length === 0) {
    leaseAlertConfig.warnHours = [...DEFAULT_LEASE_WARN_HOURS];
  }
  const dispatchedLeaseAlerts = new Set();
  let lastAlertDispatchedAtMs = null;
  let lastAlertSummary = null;
  const eventLogs = [];
  let nextLogSeq = 1;
  const metricsHistory = [];
  let httpRequestsTotal = 0;
  let federationAnnouncementsTotal = 0;
  const startedAtMs = Date.now();

  const prunePendingQuoteRequests = () => {
    const now = Date.now();
    for (const [id, rec] of pendingQuoteRequests.entries()) {
      if (!rec || rec.closed || now > rec.expiresAtMs) {
        pendingQuoteRequests.delete(id);
      }
    }
  };

  const notifyQuotePollWaiters = () => {
    for (const waiter of [...quotePollWaiters]) {
      waiter.wake();
    }
  };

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

  const fetchLiveOperatorLeaseState = async (forceRefresh = false) => {
    const now = Date.now();
    const opAddr =
      typeof clusterWebMeta?.operatorAddress === 'string' &&
      /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(clusterWebMeta.operatorAddress.trim())
        ? clusterWebMeta.operatorAddress.trim()
        : null;
    if (!opAddr) {
      return { liveOperator: null, liveExtendedMomentsByHost: {}, evrXahRate: null };
    }
    if (!forceRefresh && liveLeaseStateCache.fetchedAtMs > 0 && now - liveLeaseStateCache.fetchedAtMs < LEASE_TELEMETRY_CACHE_TTL_MS) {
      return liveLeaseStateCache;
    }

    const [infoRes, linesRes, txRes] = await Promise.allSettled([
      rpcJsonWithClient(xahauRpcUrls, 'account_info', { account: opAddr, ledger_index: 'validated' }, httpClient, 6000),
      rpcJsonWithClient(xahauRpcUrls, 'account_lines', { account: opAddr, peer: EVR_ISSUER, ledger_index: 'validated' }, httpClient, 6000),
      rpcJsonWithClient(xahauRpcUrls, 'account_tx', { account: opAddr, limit: 40, forward: false }, httpClient, 6000),
    ]);

    let liveOperator = null;
    if (infoRes.status === 'fulfilled' && infoRes.value?.account_data) {
      const acct = infoRes.value.account_data;
      const lines = linesRes.status === 'fulfilled' ? (linesRes.value?.lines || []) : [];
      const evrLine = lines.find((l) => String(l?.currency || '').toUpperCase() === 'EVR');
      liveOperator = {
        ok: true,
        address: opAddr,
        xahBalance: Number(acct.Balance || 0) / 1e6,
        ownerCount: Number(acct.OwnerCount || 0),
        evrBalance: evrLine ? Number(evrLine.balance || 0) : 0,
      };
    }

    const liveExtendedMomentsByHost =
      txRes.status === 'fulfilled' && Array.isArray(txRes.value?.transactions)
        ? parseXahauExtendSuccessMemos(txRes.value.transactions, opAddr)
        : (liveLeaseStateCache.liveExtendedMomentsByHost || {});

    let evrXahRate = null;
    const cachedPx = livePricesCache.payload?.prices;
    if (cachedPx && Number(cachedPx.EVR) > 0 && Number(cachedPx.XAH) > 0) {
      evrXahRate = Number(cachedPx.EVR) / Number(cachedPx.XAH);
    }

    liveLeaseStateCache = {
      fetchedAtMs: now,
      liveOperator: liveOperator || liveLeaseStateCache.liveOperator,
      liveExtendedMomentsByHost,
      evrXahRate,
    };
    return liveLeaseStateCache;
  };

  const getLeaseTelemetry = async (forceRefresh = false) => {
    const liveState = await fetchLiveOperatorLeaseState(forceRefresh).catch(() => ({
      liveOperator: null,
      liveExtendedMomentsByHost: {},
      evrXahRate: null,
    }));
    return computeClusterLeaseTelemetry({
      clusterWebMeta,
      liveOperator: liveState.liveOperator,
      liveExtendedMomentsByHost: liveState.liveExtendedMomentsByHost,
      evrXahRate: liveState.evrXahRate,
      nowMs: Date.now(),
    });
  };

  const checkAndDispatchLeaseAlerts = async (telemetryOverride = null) => {
    const telemetry = telemetryOverride || (await getLeaseTelemetry(false));
    if (!telemetry || !telemetry.tracked) {
      return { checked: true, alertsFired: 0 };
    }
    const sortedAsc = [...leaseAlertConfig.warnHours].sort((a, b) => a - b);
    let urgentThreshold = null;
    if (telemetry.status === 'expired' || telemetry.remainingMs <= 0) {
      urgentThreshold = 0;
    } else {
      for (const h of sortedAsc) {
        if (telemetry.remainingHours <= h) {
          urgentThreshold = h;
          break;
        }
      }
    }
    if (urgentThreshold === null) {
      return { checked: true, alertsFired: 0 };
    }
    const epochKey = `${telemetry.minExpiryMoment || 'ts'}:${urgentThreshold}`;
    if (dispatchedLeaseAlerts.has(epochKey)) {
      return { checked: true, alertsFired: 0, alreadyDispatched: true };
    }
    dispatchedLeaseAlerts.add(epochKey);
    // Also mark less-urgent thresholds for this same lease expiry epoch so we never double-alert
    for (const h of sortedAsc) {
      if (h > urgentThreshold) {
        dispatchedLeaseAlerts.add(`${telemetry.minExpiryMoment || 'ts'}:${h}`);
      }
    }

    const clusterId = clusterWebMeta?.clusterId || 'superdex';
    const sevLabel = urgentThreshold === 0 ? 'EXPIRED' : (urgentThreshold <= 12 ? 'CRITICAL' : 'WARNING');
    const evrNote = telemetry.needsMoreEvr && telemetry.evrShortfallFor14d > 0
      ? ` Fund operator wallet ${telemetry.operatorAddress || '(check CLI)'} with +${telemetry.evrShortfallFor14d} EVR (~${telemetry.xahEquivalentFor14dShortfall} XAH) for 14 more days.`
      : '';
    const summary = `[SuperDex Lease ${sevLabel}] Cluster ${clusterId} shuts off in ${telemetry.remainingHours}h (${telemetry.shutoffIso}).${evrNote} Run: npm run lease:extend`;
    pushLog(urgentThreshold <= 12 ? 'error' : 'warn', 'lease-watchdog', summary);
    lastAlertSummary = summary;

    let webhookSent = false;
    let webhookStatusCode = null;
    if (leaseAlertConfig.webhookUrl) {
      try {
        const whRes = await httpClient(leaseAlertConfig.webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            content: summary,
            text: summary,
            event: 'superdex_lease_alert',
            severity: sevLabel.toLowerCase(),
            thresholdHours: urgentThreshold,
            clusterId,
            status: telemetry.status,
            remainingHours: telemetry.remainingHours,
            shutoffIso: telemetry.shutoffIso,
            minExpiryMoment: telemetry.minExpiryMoment,
            operatorAddress: telemetry.operatorAddress,
            needsMoreEvr: telemetry.needsMoreEvr,
            evrShortfallFor14d: telemetry.evrShortfallFor14d,
            xahEquivalentFor14dShortfall: telemetry.xahEquivalentFor14dShortfall,
            extendCommand: telemetry.extendCommand14d,
          }),
          timeoutMs: 8000,
        });
        webhookStatusCode = whRes.statusCode;
        webhookSent = whRes.statusCode >= 200 && whRes.statusCode < 300;
        if (webhookSent) {
          lastAlertDispatchedAtMs = Date.now();
        }
      } catch (err) {
        pushLog('warn', 'lease-watchdog', `Webhook delivery failed: ${err?.message || err}`);
      }
    }
    return {
      checked: true,
      alertsFired: 1,
      thresholdHours: urgentThreshold,
      webhookSent,
      webhookStatusCode,
      summary,
    };
  };

  const leaseWatchdogTimer = setInterval(() => {
    checkAndDispatchLeaseAlerts().catch(() => {});
  }, LEASE_WATCHDOG_INTERVAL_MS);
  if (typeof leaseWatchdogTimer.unref === 'function') leaseWatchdogTimer.unref();

  const buildPublicMeta = () => {
    const liveState = readJsonSafe(stateFile, null);
    const {
      operatorTokenSha256: _drop1,
      operatorToken: _drop2,
      operatorAddress: _drop3,
      ...safeClusterMeta
    } = clusterWebMeta || {};
    const mergedVaults = {
      ...(safeClusterMeta.vaultAddresses || {}),
      ...(liveState?.vaultAddresses || {}),
    };
    const endpoints = Array.isArray(safeClusterMeta.endpoints) ? safeClusterMeta.endpoints : [];
    const nodes = Array.isArray(safeClusterMeta.nodes) ? safeClusterMeta.nodes : [];
    const rawSashiCustomDom =
      sashiVars?.CUSTOM_DOMAIN_ADDRESS && sashiVars.CUSTOM_DOMAIN_ADDRESS !== 'not.available.on.this.node'
        ? String(sashiVars.CUSTOM_DOMAIN_ADDRESS).trim()
        : null;
    const customDomain = safeClusterMeta.customDomain || rawSashiCustomDom || null;
    const publicUrl = safeClusterMeta.publicUrl || (customDomain ? `https://${customDomain}/` : null);
    return {
      name: 'superdex',
      version: safeClusterMeta.version || '0.1.0',
      commitSha: safeClusterMeta.commitSha || null,
      codeHash: safeClusterMeta.codeHash || null,
      repo: safeClusterMeta.repo || 'XRPLNick/superdex',
      branch: safeClusterMeta.branch || 'main',
      mode: safeClusterMeta.mode || 'evernode',
      clusterId: liveState?.clusterId || safeClusterMeta.clusterId || null,
      customDomain,
      publicUrl,
      servedByHost,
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
      directPassthroughEnabled: Boolean(enableDirectPassthrough),
      passthroughAttesterId,
      passthroughAttesterPublicKeyHex: passthroughPublicKeyHex,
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
        sendJson(res, 200, buildPublicMeta(), {
          'Access-Control-Allow-Origin': '*',
          'X-SuperDex-Validator': validatorHeaderVal,
        });
        return;
      }

      if (pathname.startsWith('/api/federation/')) {
        const corsHeaders = {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'X-SuperDex-Validator': validatorHeaderVal,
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
        if (req.method === 'GET' && pathname === '/api/federation/quote-requests') {
          prunePendingQuoteRequests();
          const solverId = String(parsedUrl.searchParams.get('solverId') || '').trim();
          const waitMs = Math.min(5000, Math.max(0, Number(parsedUrl.searchParams.get('waitMs') || 3500)));
          const assetFilterRaw = String(parsedUrl.searchParams.get('assets') || '').trim();
          const assetFilter = assetFilterRaw
            ? new Set(assetFilterRaw.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean))
            : null;

          const collectUnanswered = () => {
            prunePendingQuoteRequests();
            const out = [];
            for (const rec of pendingQuoteRequests.values()) {
              if (rec.closed) continue;
              if (solverId && rec.responses.has(solverId)) continue;
              if (assetFilter && (!assetFilter.has(rec.inputAsset) || !assetFilter.has(rec.outputAsset))) continue;
              out.push({
                requestId: rec.requestId,
                clusterId: rec.clusterId,
                inputAsset: rec.inputAsset,
                outputAsset: rec.outputAsset,
                amountInAtomic: rec.amountInAtomic,
                activateXahAccount: rec.activateXahAccount,
                createdAtMs: rec.createdAtMs,
                expiresAtMs: rec.expiresAtMs,
              });
            }
            return out;
          };

          const immediate = collectUnanswered();
          if (immediate.length > 0 || waitMs <= 0) {
            sendJson(res, 200, { ok: true, requests: immediate }, corsHeaders);
            return;
          }

          await new Promise((resolve) => {
            let done = false;
            const finish = () => {
              if (done) return;
              done = true;
              clearTimeout(timer);
              quotePollWaiters.delete(waiter);
              req.off('close', finish);
              resolve();
            };
            const waiter = {
              solverId,
              wake() {
                if (collectUnanswered().length > 0) finish();
              },
              abort: finish,
            };
            const timer = setTimeout(finish, waitMs);
            if (typeof timer.unref === 'function') timer.unref();
            quotePollWaiters.add(waiter);
            req.on('close', finish);
          });

          if (!res.writableEnded) {
            sendJson(res, 200, { ok: true, requests: collectUnanswered() }, corsHeaders);
          }
          return;
        }
        if (req.method === 'POST' && pathname === '/api/federation/quote-response') {
          prunePendingQuoteRequests();
          const body = await readJsonBody(req);
          const requestId = String(body?.requestId || '').trim();
          const quote = body?.quote || null;
          const rec = pendingQuoteRequests.get(requestId);
          if (!rec || rec.closed || Date.now() > rec.expiresAtMs) {
            sendJson(res, 404, { ok: false, error: 'unknown_or_expired_request' }, corsHeaders);
            return;
          }
          const pubMeta = buildPublicMeta();
          const verified = verifyEd25519ExecutableQuote(quote, {
            expectedClusterId: pubMeta.clusterId || null,
            expectedInputAsset: rec.inputAsset,
            expectedOutputAsset: rec.outputAsset,
            expectedAmountInAtomic: rec.amountInAtomic,
            expectedActivateXahAccount: rec.activateXahAccount,
            minRemainingTtlMs: 3000,
          });
          if (!verified.ok) {
            pushLog('warn', 'solver-federation', `Rejected executable solver quote (${verified.error})`);
            sendJson(res, 400, { ok: false, error: verified.error }, corsHeaders);
            return;
          }
          rec.responses.set(verified.solverId, quote);
          if (federatedSolvers.has(verified.solverId)) {
            federatedSolvers.get(verified.solverId).lastSeenMs = Date.now();
          }
          if (rec.expectedSolvers > 0 && rec.responses.size >= rec.expectedSolvers && typeof rec.earlyResolve === 'function') {
            rec.earlyResolve();
          }
          sendJson(res, 200, {
            ok: true,
            requestId,
            quoteId: verified.quoteId,
            solverId: verified.solverId,
          }, corsHeaders);
          return;
        }
        if (req.method === 'POST' && pathname === '/api/federation/quote') {
          prunePendingQuoteRequests();
          const body = await readJsonBody(req);
          const inputAsset = String(body?.inputAsset || '').trim().toUpperCase();
          const outputAsset = String(body?.outputAsset || '').trim().toUpperCase();
          if (!ASSET_DECIMALS[inputAsset] || !ASSET_DECIMALS[outputAsset] || inputAsset === outputAsset) {
            sendJson(res, 400, { ok: false, error: 'unsupported_asset_pair' }, corsHeaders);
            return;
          }
          let amtInBig;
          try {
            amtInBig = BigInt(body?.amountInAtomic ?? body?.amountIn ?? '0');
          } catch {
            sendJson(res, 400, { ok: false, error: 'invalid_amount_in' }, corsHeaders);
            return;
          }
          if (amtInBig <= 0n) {
            sendJson(res, 400, { ok: false, error: 'non_positive_amount_in' }, corsHeaders);
            return;
          }
          const activateXahAccount = Boolean(body?.activateXahAccount && outputAsset === 'EVR');
          const isDry = body?.dry !== false;
          const destAddr = body?.destAddr ? String(body.destAddr).trim() : null;
          const refundAddr = body?.refundAddr ? String(body.refundAddr).trim() : null;
          const slippageBps = Math.max(10, Math.min(2000, Number(body?.slippageBps || 100)));
          const preferredExecutionMode = body?.preferredExecutionMode ? String(body.preferredExecutionMode).trim() : null;
          const pubMeta = buildPublicMeta();
          const requestId = `qreq_${Date.now().toString(36)}_${crypto.randomBytes(6).toString('hex')}`;

          // Fast path: Live dry=false pass-through deposit allocation (skips RFQ poll)
          if (!isDry && preferredExecutionMode === 'passthrough_upstream') {
            if (!enableDirectPassthrough) {
              sendJson(res, 200, {
                ok: true,
                requestId,
                executable: false,
                bestSolverQuote: null,
                allSolverQuotes: [],
                solverQuotesCount: 0,
                activeSolversCount: 0,
                liveMarketQuote: null,
                reason: 'direct_passthrough_disabled',
              }, corsHeaders);
              return;
            }
            const ptLive = await quoteDirectPassthroughFromDaemon({
              inputAsset,
              outputAsset,
              amountInAtomic: amtInBig.toString(),
              slippageBps,
              activateXahAccount,
              dry: false,
              destAddr,
              refundAddr,
              httpClient,
              xahauRpcUrls,
              xrplRpcUrls,
              stellarHorizonUrls,
              near1ClickBaseUrl,
              thornodeBaseUrl,
              jupiterBaseUrl,
              timeoutMs: Math.min(8000, Math.max(2500, Number(body?.timeoutMs || 6000))),
            }).catch((err) => ({ ok: false, error: err?.message || 'passthrough_live_failed' }));

            if (!ptLive?.ok || !ptLive.best) {
              sendJson(res, 200, {
                ok: true,
                requestId,
                executable: false,
                bestSolverQuote: null,
                allSolverQuotes: [],
                solverQuotesCount: 0,
                activeSolversCount: 0,
                liveMarketQuote: null,
                reason: ptLive?.error || 'passthrough_quote_unavailable',
              }, corsHeaders);
              return;
            }
            const signedPt = signDaemonExecutableQuote({
              clusterId: pubMeta.clusterId || null,
              inputAsset,
              outputAsset,
              amountInAtomic: amtInBig.toString(),
              guaranteedOutAtomic: ptLive.best.guaranteedOutAtomic.toString(),
              activateXahAccount,
              venue: ptLive.best.venue,
              route: ptLive.best.route,
              executionMode: ptLive.best.executionMode,
              depositAddress: ptLive.best.depositAddress || null,
              depositMemo: ptLive.best.depositMemo || null,
              boundDestAddr: ptLive.best.boundDestAddr || null,
              boundRefundAddr: ptLive.best.boundRefundAddr || null,
              jupiterQuote: ptLive.best.jupiterQuote || null,
              ttlMs: 90_000,
            });
            sendJson(res, 200, {
              ok: true,
              requestId,
              executable: true,
              executionMode: signedPt.executionMode,
              bestSolverQuote: signedPt,
              allSolverQuotes: [signedPt],
              solverQuotesCount: 1,
              activeSolversCount: 0,
              liveMarketQuote: null,
              reason: null,
            }, corsHeaders);
            return;
          }

          const activeSolvers = pruneActiveSolvers().filter((s) => {
            if (!Array.isArray(s.supportedAssets) || s.supportedAssets.length === 0) return true;
            return s.supportedAssets.includes(inputAsset) && s.supportedAssets.includes(outputAsset);
          });
          const pollingSolverIds = new Set(
            [...quotePollWaiters].map((w) => w.solverId).filter(Boolean)
          );
          const expectedSolvers = Math.max(activeSolvers.length, pollingSolverIds.size);
          const waitBudgetMs = expectedSolvers > 0
            ? Math.min(2500, Math.max(150, Number(body?.timeoutMs || 1400)))
            : 120;

          while (pendingQuoteRequests.size >= MAX_PENDING_QUOTE_REQUESTS) {
            const oldestId = pendingQuoteRequests.keys().next().value;
            if (oldestId) pendingQuoteRequests.delete(oldestId);
            else break;
          }

          let earlyResolveFn = null;
          const waitPromise = new Promise((resolve) => {
            let resolved = false;
            const finish = () => {
              if (resolved) return;
              resolved = true;
              clearTimeout(timer);
              resolve();
            };
            earlyResolveFn = finish;
            const timer = setTimeout(finish, waitBudgetMs);
            if (typeof timer.unref === 'function') timer.unref();
          });

          const rec = {
            requestId,
            clusterId: pubMeta.clusterId || null,
            inputAsset,
            outputAsset,
            amountInAtomic: amtInBig.toString(),
            activateXahAccount,
            createdAtMs: Date.now(),
            expiresAtMs: Date.now() + QUOTE_REQ_TTL_MS,
            expectedSolvers: expectedSolvers > 0 ? expectedSolvers : 1,
            responses: new Map(),
            closed: false,
            earlyResolve: earlyResolveFn,
          };
          pendingQuoteRequests.set(requestId, rec);
          notifyQuotePollWaiters();

          const liveMarketPromise = quoteLiveOrderbooksFromDaemon({
            inputAsset,
            outputAsset,
            amountInAtomic: amtInBig.toString(),
            feeBps: pubMeta.feeBps ?? 25,
            activateXahAccount,
            httpClient,
            xahauRpcUrls,
            xrplRpcUrls,
          }).catch(() => null);

          const passthroughPromise = enableDirectPassthrough
            ? quoteDirectPassthroughFromDaemon({
                inputAsset,
                outputAsset,
                amountInAtomic: amtInBig.toString(),
                slippageBps,
                activateXahAccount,
                dry: isDry,
                destAddr,
                refundAddr,
                httpClient,
                xahauRpcUrls,
                xrplRpcUrls,
                stellarHorizonUrls,
                near1ClickBaseUrl,
                thornodeBaseUrl,
                jupiterBaseUrl,
                timeoutMs: Math.min(4500, Math.max(1200, Number(body?.timeoutMs || 3000))),
              }).catch(() => null)
            : Promise.resolve(null);

          await waitPromise;
          rec.closed = true;
          pendingQuoteRequests.delete(requestId);

          const rfqQuotes = [...rec.responses.values()];
          const ptWaitMs = rfqQuotes.length > 0 ? 250 : Math.min(2200, Math.max(400, Number(body?.timeoutMs || 1800)));
          const [liveMarketQuote, passthroughRes] = await Promise.all([
            Promise.race([
              liveMarketPromise,
              new Promise((r) => {
                const t = setTimeout(() => r(null), 900);
                if (typeof t.unref === 'function') t.unref();
              }),
            ]),
            Promise.race([
              passthroughPromise,
              new Promise((r) => {
                const t = setTimeout(() => r(null), ptWaitMs);
                if (typeof t.unref === 'function') t.unref();
              }),
            ]),
          ]);

          const combinedQuotes = [...rfqQuotes];
          if (passthroughRes?.ok && passthroughRes.best && BigInt(passthroughRes.best.guaranteedOutAtomic || 0n) > 0n) {
            const signedPt = signDaemonExecutableQuote({
              clusterId: pubMeta.clusterId || null,
              inputAsset,
              outputAsset,
              amountInAtomic: amtInBig.toString(),
              guaranteedOutAtomic: passthroughRes.best.guaranteedOutAtomic.toString(),
              activateXahAccount,
              venue: passthroughRes.best.venue,
              route: passthroughRes.best.route,
              executionMode: passthroughRes.best.executionMode,
              depositAddress: passthroughRes.best.depositAddress || null,
              depositMemo: passthroughRes.best.depositMemo || null,
              boundDestAddr: passthroughRes.best.boundDestAddr || null,
              boundRefundAddr: passthroughRes.best.boundRefundAddr || null,
              jupiterQuote: passthroughRes.best.jupiterQuote || null,
              ttlMs: 45_000,
            });
            combinedQuotes.push(signedPt);
          }

          combinedQuotes.sort((a, b) => {
            const ba = BigInt(a.guaranteedOutAtomic);
            const bb = BigInt(b.guaranteedOutAtomic);
            if (bb !== ba) return bb > ba ? 1 : -1;
            const aRfq = !a.executionMode || a.executionMode === 'rfq_vault' ? 1 : 0;
            const bRfq = !b.executionMode || b.executionMode === 'rfq_vault' ? 1 : 0;
            return bRfq - aRfq;
          });
          const bestSolverQuote = combinedQuotes[0] || null;

          sendJson(res, 200, {
            ok: true,
            requestId,
            executable: Boolean(bestSolverQuote),
            executionMode: bestSolverQuote ? (bestSolverQuote.executionMode || 'rfq_vault') : null,
            bestSolverQuote,
            allSolverQuotes: combinedQuotes,
            solverQuotesCount: combinedQuotes.length,
            activeSolversCount: Math.max(activeSolvers.length, pollingSolverIds.size),
            liveMarketQuote: liveMarketQuote && liveMarketQuote.ok ? liveMarketQuote : null,
            reason: bestSolverQuote ? null : 'no_active_solver_quote',
          }, corsHeaders);
          return;
        }
        if (req.method === 'GET' && pathname === '/api/federation/passthrough-status') {
          const venue = String(parsedUrl.searchParams.get('venue') || '').trim().toLowerCase();
          const depositAddress = String(parsedUrl.searchParams.get('depositAddress') || '').trim();
          const txid = String(parsedUrl.searchParams.get('txid') || '').trim();
          if (venue === 'near_intents_1click') {
            if (!depositAddress) {
              sendJson(res, 400, { ok: false, error: 'missing_deposit_address' }, corsHeaders);
              return;
            }
            const base = String(near1ClickBaseUrl || NEAR_1CLICK_BASE_URL).replace(/\/+$/, '');
            const stRes = await httpClient(
              `${base}/v0/status?depositAddress=${encodeURIComponent(depositAddress)}`,
              { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 8000 }
            );
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 502, { ok: false, error: `1click_status_http_${stRes.statusCode}` }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            sendJson(res, 200, {
              ok: true,
              venue,
              status: String(parsed?.status || 'PENDING_DEPOSIT').toUpperCase(),
              destinationTxHashes: Array.isArray(parsed?.swapDetails?.destinationChainTxHashes)
                ? parsed.swapDetails.destinationChainTxHashes
                : [],
              raw: parsed,
            }, corsHeaders);
            return;
          }
          if (venue === 'thorchain_maya') {
            if (!txid) {
              sendJson(res, 400, { ok: false, error: 'missing_txid' }, corsHeaders);
              return;
            }
            const base = String(thornodeBaseUrl || THORNODE_BASE_URL).replace(/\/+$/, '');
            const stRes = await httpClient(
              `${base}/thorchain/tx/status/${encodeURIComponent(txid)}`,
              { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 8000 }
            );
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            const outDone = parsed?.stages?.outbound_signed?.completed === true;
            const outTx = parsed?.out_txs?.[0]?.id || parsed?.planned_out_txs?.[0]?.tx_id || null;
            sendJson(res, 200, {
              ok: true,
              venue,
              status: outDone ? 'SUCCESS' : (parsed?.stages?.inbound_observed?.completed ? 'PROCESSING' : 'PENDING_DEPOSIT'),
              destinationTxHashes: outTx ? [outTx] : [],
              raw: parsed,
            }, corsHeaders);
            return;
          }
          sendJson(res, 400, { ok: false, error: 'unsupported_passthrough_venue' }, corsHeaders);
          return;
        }
        if (req.method === 'POST' && pathname === '/api/federation/passthrough-notify') {
          const body = await readJsonBody(req);
          const venue = String(body?.venue || 'near_intents_1click').trim().toLowerCase();
          const txHash = String(body?.txHash || '').trim();
          const depositAddress = String(body?.depositAddress || '').trim();
          if (venue === 'near_intents_1click' && txHash && depositAddress) {
            const base = String(near1ClickBaseUrl || NEAR_1CLICK_BASE_URL).replace(/\/+$/, '');
            const subRes = await httpClient(`${base}/v0/deposit/submit`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
              body: JSON.stringify({ txHash, depositAddress }),
              timeoutMs: 8000,
            }).catch(() => ({ statusCode: 0 }));
            sendJson(res, 200, { ok: subRes.statusCode >= 200 && subRes.statusCode < 300, statusCode: subRes.statusCode }, corsHeaders);
            return;
          }
          sendJson(res, 200, { ok: true, skipped: true }, corsHeaders);
          return;
        }
        sendJson(res, 404, { ok: false, error: 'unknown_federation_endpoint' }, corsHeaders);
        return;
      }

      // 2. Non-custodial same-origin L1 helpers (zero keys handled by server)
      if (req.method === 'GET' && pathname === '/api/l1/live-prices') {
        const corsHeaders = { 'Access-Control-Allow-Origin': '*' };
        const now = Date.now();
        if (livePricesCache.payload && now - livePricesCache.fetchedAtMs < LIVE_PRICES_CACHE_TTL_MS) {
          sendJson(res, 200, livePricesCache.payload, corsHeaders);
          return;
        }
        const livePx = await fetchLiveUsdPricesDaemon({ httpClient, xahauRpcUrls }).catch(() => ({
          ok: false,
          updatedAtMs: Date.now(),
          sourceCount: 0,
          prices: {},
          sources: {},
        }));
        if (livePx.ok) {
          livePricesCache = { fetchedAtMs: now, payload: livePx };
        }
        sendJson(res, 200, livePx, corsHeaders);
        return;
      }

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

      if (req.method === 'GET' && pathname === '/api/l1/xrpl-account') {
        const address = String(parsedUrl.searchParams.get('address') || '').trim();
        if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(address)) {
          sendJson(res, 400, { ok: false, error: 'invalid_xrpl_address' });
          return;
        }
        const info = await rpcJsonWithClient(xrplRpcUrls, 'account_info', { account: address, ledger_index: 'validated' }, httpClient, 10000);
        if (info.status === 'error' || !info.account_data) {
          sendJson(res, 200, {
            ok: true,
            exists: false,
            address,
            balanceXrp: '0',
            drops: '0',
            sequence: 0,
            ownerCount: 0,
            hasRlusdTrustline: false,
            rlusdBalance: '0',
            ledgerIndex: Number(info.ledger_index || 0),
          });
          return;
        }
        const rlusdHex = encodeXrplHexCurrency('RLUSD');
        const lines = await rpcJsonWithClient(
          xrplRpcUrls,
          'account_lines',
          { account: address, peer: RLUSD_ISSUER, ledger_index: 'validated' },
          httpClient,
          10000
        ).catch(() => ({ lines: [] }));
        const feeInfo = await rpcJsonWithClient(xrplRpcUrls, 'fee', {}, httpClient, 8000).catch(() => null);
        const rlusdLine = (lines.lines || []).find((l) => {
          const cur = String(l.currency || '').toUpperCase();
          return cur === 'RLUSD' || cur === rlusdHex;
        });
        const drops = BigInt(info.account_data.Balance || '0');
        const openFee = Number(feeInfo?.drops?.open_ledger_fee || 0);
        const recommendedFeeDrops = String(Math.max(15, Number.isFinite(openFee) ? Math.min(2000, openFee * 2) : 20));
        sendJson(res, 200, {
          ok: true,
          exists: true,
          address,
          balanceXrp: (Number(drops) / 1e6).toFixed(6),
          drops: drops.toString(),
          sequence: Number(info.account_data.Sequence || 1),
          ownerCount: Number(info.account_data.OwnerCount || 0),
          hasRlusdTrustline: Boolean(rlusdLine),
          rlusdBalance: rlusdLine ? String(rlusdLine.balance || '0') : '0',
          recommendedFeeDrops,
          ledgerIndex: Number(info.ledger_index || 0),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/xrpl-broadcast') {
        const body = await readJsonBody(req);
        const txBlobHex = String(body.txBlobHex || '').trim().toUpperCase();
        if (!/^[0-9A-F]{40,}$/.test(txBlobHex)) {
          sendJson(res, 400, { ok: false, error: 'invalid_tx_blob_hex' });
          return;
        }
        const sub = await rpcJsonWithClient(xrplRpcUrls, 'submit', { tx_blob: txBlobHex }, httpClient, 15000);
        const eng = String(sub.engine_result || sub.status || '');
        const txHash = String(body.txHash || sub.tx_json?.hash || '').toUpperCase();
        if (!['tesSUCCESS', 'terQUEUED', 'tefALREADY'].includes(eng) && !eng.startsWith('tes')) {
          sendJson(res, 400, {
            ok: false,
            engineResult: eng,
            txHash,
            error: sub.engine_result_message || eng || 'xrpl_submit_failed',
          });
          return;
        }
        let validated = false;
        let ledgerIndex = 0;
        let finalResult = eng;
        if (txHash && /^[0-9A-F]{64}$/.test(txHash)) {
          const deadline = Date.now() + 30000;
          while (Date.now() < deadline) {
            const txRes = await rpcJsonWithClient(xrplRpcUrls, 'tx', { transaction: txHash }, httpClient, 8000).catch(() => null);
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
        pushLog('info', 'l1-gateway', `XRPL L1 broadcast ${txHash ? txHash.slice(0, 12) + '...' : 'tx'} -> ${finalResult}${ledgerIndex ? ` (ledger #${ledgerIndex})` : ''}`);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/jupiter-swap-tx') {
        const body = await readJsonBody(req);
        const quoteResponse = body?.quoteResponse;
        const userPublicKey = String(body?.userPublicKey || '').trim();
        if (!quoteResponse || typeof quoteResponse !== 'object' || !isValidChainAddressDaemon('SOL', userPublicKey)) {
          sendJson(res, 400, { ok: false, error: 'invalid_jupiter_swap_params' });
          return;
        }
        const base = String(jupiterBaseUrl || JUPITER_BASE_URL).replace(/\/+$/, '');
        const jRes = await httpClient(`${base}/swap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            quoteResponse,
            userPublicKey,
            wrapAndUnwrapSol: true,
            dynamicComputeUnitLimit: true,
          }),
          timeoutMs: 12000,
        });
        if (jRes.statusCode < 200 || jRes.statusCode >= 300) {
          sendJson(res, 502, { ok: false, error: `jupiter_swap_http_${jRes.statusCode}` });
          return;
        }
        const parsed = JSON.parse(jRes.text || '{}');
        if (!parsed?.swapTransaction) {
          sendJson(res, 502, { ok: false, error: 'missing_jupiter_swap_transaction' });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          swapTransaction: parsed.swapTransaction,
          lastValidBlockHeight: parsed.lastValidBlockHeight || null,
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/solana-broadcast') {
        const body = await readJsonBody(req);
        const signedTxBase64 = String(body?.signedTxBase64 || '').trim();
        if (!signedTxBase64 || signedTxBase64.length < 40) {
          sendJson(res, 400, { ok: false, error: 'invalid_solana_tx_base64' });
          return;
        }
        let sig = null;
        let lastErr = null;
        for (const rpcUrl of solanaRpcUrls) {
          try {
            const rpcRes = await httpClient(rpcUrl, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                jsonrpc: '2.0',
                id: 1,
                method: 'sendTransaction',
                params: [signedTxBase64, { encoding: 'base64', skipPreflight: false, preflightCommitment: 'confirmed' }],
              }),
              timeoutMs: 15000,
            });
            const parsed = JSON.parse(rpcRes.text || '{}');
            if (parsed?.result && typeof parsed.result === 'string') {
              sig = parsed.result;
              break;
            }
            lastErr = parsed?.error?.message || `HTTP ${rpcRes.statusCode}`;
          } catch (err) {
            lastErr = err?.message || String(err);
          }
        }
        if (!sig) {
          sendJson(res, 400, { ok: false, error: lastErr || 'solana_broadcast_failed' });
          return;
        }
        pushLog('info', 'l1-gateway', `Solana L1 broadcast ${sig.slice(0, 14)}...`);
        sendJson(res, 200, { ok: true, txHash: sig, signature: sig });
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
          const leaseTelemetry = await getLeaseTelemetry(parsedUrl.searchParams.get('refresh') === '1');
          const solverRegistry = Object.values(liveState?.solverRegistry || {}).filter(Boolean);
          sendJson(res, 200, {
            ok: true,
            ...pubMeta,
            operatorAddress: leaseTelemetry.operatorAddress || null,
            leaseTelemetry,
            leaseAlertConfig: {
              webhookUrl: leaseAlertConfig.webhookUrl,
              warnHours: [...leaseAlertConfig.warnHours],
              updatedAtMs: leaseAlertConfig.updatedAtMs,
              lastAlertDispatchedAtMs,
              lastAlertSummary,
            },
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

        if (req.method === 'POST' && pathname === '/api/operator/lease-alerts') {
          const body = await readJsonBody(req);
          const rawWebhook = body?.webhookUrl !== undefined && body?.webhookUrl !== null
            ? String(body.webhookUrl).trim()
            : '';
          if (rawWebhook) {
            let parsedWh;
            try {
              parsedWh = new URL(rawWebhook);
            } catch {
              sendJson(res, 400, { ok: false, error: 'invalid_webhook_url' });
              return;
            }
            const allowedProtocol =
              parsedWh.protocol === 'https:' ||
              (parsedWh.protocol === 'http:' && (parsedWh.hostname === '127.0.0.1' || parsedWh.hostname === 'localhost'));
            if (!allowedProtocol) {
              sendJson(res, 400, { ok: false, error: 'webhook_must_be_https' });
              return;
            }
            leaseAlertConfig.webhookUrl = rawWebhook;
          } else {
            leaseAlertConfig.webhookUrl = null;
          }
          if (Array.isArray(body?.warnHours)) {
            const cleanHours = [...new Set(
              body.warnHours
                .map((h) => Number(h))
                .filter((h) => Number.isFinite(h) && h > 0 && h <= 720)
            )].sort((a, b) => b - a);
            if (cleanHours.length > 0) {
              leaseAlertConfig.warnHours = cleanHours;
            }
          }
          leaseAlertConfig.updatedAtMs = Date.now();
          dispatchedLeaseAlerts.clear();

          if (leaseAlertFilePath) {
            try {
              fs.mkdirSync(path.dirname(leaseAlertFilePath), { recursive: true });
              fs.writeFileSync(
                leaseAlertFilePath,
                JSON.stringify(leaseAlertConfig, null, 2),
                { mode: 0o600 }
              );
            } catch {
              // RAM-only persistence when container cache dir is read-only
            }
          }

          pushLog(
            'info',
            'lease-watchdog',
            `Updated shutoff & EVR alerts (webhook=${leaseAlertConfig.webhookUrl ? 'configured' : 'cleared'}, warnHours=[${leaseAlertConfig.warnHours.join(', ')}])`
          );
          const checkResult = await checkAndDispatchLeaseAlerts().catch((err) => ({
            checked: false,
            error: err?.message || String(err),
          }));
          sendJson(res, 200, {
            ok: true,
            leaseAlertConfig: {
              webhookUrl: leaseAlertConfig.webhookUrl,
              warnHours: [...leaseAlertConfig.warnHours],
              updatedAtMs: leaseAlertConfig.updatedAtMs,
              lastAlertDispatchedAtMs,
              lastAlertSummary,
            },
            checkResult,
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

  const handleUpgrade = (req, clientSocket, head) => {
    try {
      const parsed = new URL(req.url || '/', 'http://localhost');
      const isWsTunnel = parsed.pathname === '/ws' || parsed.pathname === '/hpws';
      if (!isWsTunnel || !(resolvedInternalUserPort > 0 && resolvedInternalUserPort <= 65535)) {
        clientSocket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
        clientSocket.destroy();
        return;
      }
      const upstream = tls.connect({
        host: '127.0.0.1',
        port: resolvedInternalUserPort,
        rejectUnauthorized: false,
      });
      const cleanup = () => {
        if (!clientSocket.destroyed) clientSocket.destroy();
        if (!upstream.destroyed) upstream.destroy();
      };
      upstream.once('secureConnect', () => {
        const hdrLines = [`GET / HTTP/1.1`];
        for (let i = 0; i < (req.rawHeaders || []).length; i += 2) {
          const hk = req.rawHeaders[i];
          const hv = req.rawHeaders[i + 1];
          if (!hk || hk.toLowerCase() === 'host') continue;
          hdrLines.push(`${hk}: ${hv}`);
        }
        hdrLines.push(`Host: 127.0.0.1:${resolvedInternalUserPort}`, '', '');
        upstream.write(hdrLines.join('\r\n'));
        if (head && head.length > 0) upstream.write(head);
        clientSocket.pipe(upstream);
        upstream.pipe(clientSocket);
      });
      upstream.on('error', cleanup);
      upstream.on('close', cleanup);
      clientSocket.on('error', cleanup);
      clientSocket.on('close', cleanup);
    } catch {
      if (!clientSocket.destroyed) clientSocket.destroy();
    }
  };

  const httpServer = http.createServer(handleRequest);
  httpServer.on('upgrade', handleUpgrade);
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
    httpsServer.on('upgrade', handleUpgrade);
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
      clearInterval(leaseWatchdogTimer);
      for (const w of [...quotePollWaiters]) {
        if (typeof w.abort === 'function') w.abort();
        else if (typeof w.wake === 'function') w.wake();
      }
      quotePollWaiters.clear();
      for (const rec of pendingQuoteRequests.values()) {
        rec.closed = true;
        if (typeof rec.earlyResolve === 'function') rec.earlyResolve();
      }
      pendingQuoteRequests.clear();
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
    sashiVars,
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
  isValidChainAddressDaemon,
  verifyEd25519Announcement,
  verifyEd25519ExecutableQuote,
  fetchLiveUsdPricesDaemon,
  quoteLiveOrderbooksFromDaemon,
  quoteDirectPassthroughFromDaemon,
  computeDaemonQuorumSecurity,
  EVERNODE_MOMENT_BASE_IDX,
  EVERNODE_MOMENT_SIZE_SEC,
  EVN_EXTEND_SUCCESS_HEX,
  momentToUnixTimestampMsDaemon,
  parseXahauExtendSuccessMemos,
  computeClusterLeaseTelemetry,
  createSashimonoWebServer,
};
