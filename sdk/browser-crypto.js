'use strict';

/**
 * Browser-native `crypto` shim backed by already-installed `@noble/hashes`
 * (`sha256`, `sha512`, `ripemd160`, `hmac`) + WebCrypto `crypto.getRandomValues`.
 * Aliased to `crypto` by `scripts/build-web.js` so `src/chains/tx-codecs.js` and
 * `src/chains/monero.js` sign Xahau Payment/Remit and Monero 16-member RingCT v2
 * transactions natively in browser RAM with zero Node built-ins.
 */

const { sha256, sha512, sha512_256 } = require('@noble/hashes/sha2.js');
const { ripemd160 } = require('@noble/hashes/legacy.js');
const { hmac } = require('@noble/hashes/hmac.js');
const { Buffer: BrowserBuf } = require('./browser-buffer');

function resolveHashFn(algo) {
  const name = String(algo || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  if (name === 'sha256') return sha256;
  if (name === 'sha512') return sha512;
  if (name === 'sha512256') return sha512_256;
  if (name === 'ripemd160' || name === 'rmd160') return ripemd160;
  throw new Error(`Unsupported browser crypto hash algorithm: ${algo}`);
}

function normalizeChunk(data, encoding) {
  if (data instanceof Uint8Array) return data;
  return BrowserBuf.from(String(data), encoding || 'utf8');
}

function createHash(algo) {
  const fn = resolveHashFn(algo);
  const h = fn.create();
  return {
    update(data, encoding) {
      h.update(normalizeChunk(data, encoding));
      return this;
    },
    digest(encoding) {
      const out = BrowserBuf.from(h.digest());
      return encoding ? out.toString(encoding) : out;
    },
  };
}

function createHmac(algo, key) {
  const fn = resolveHashFn(algo);
  const keyBytes = key instanceof Uint8Array ? key : BrowserBuf.from(String(key), 'utf8');
  const mac = hmac.create(fn, keyBytes);
  return {
    update(data, encoding) {
      mac.update(normalizeChunk(data, encoding));
      return this;
    },
    digest(encoding) {
      const out = BrowserBuf.from(mac.digest());
      return encoding ? out.toString(encoding) : out;
    },
  };
}

function randomBytes(size) {
  const n = Number(size) || 0;
  const out = BrowserBuf.alloc(n);
  if (n > 0 && typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(out);
    return out;
  }
  throw new Error('WebCrypto getRandomValues unavailable in browser crypto shim');
}

module.exports = {
  createHash,
  createHmac,
  randomBytes,
};
