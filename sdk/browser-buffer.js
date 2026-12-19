'use strict';

/**
 * Minimal, zero-dependency browser Buffer polyfill (`Uint8Array` subclass) supporting
 * every static and instance operation used by `src/chains/tx-codecs.js` and `src/chains/monero.js`.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toBytes(data, encoding) {
  if (typeof data === 'string') {
    const enc = String(encoding || 'utf8').toLowerCase();
    if (enc === 'hex') {
      const clean = data.trim().replace(/^0x/i, '');
      const len = Math.floor(clean.length / 2);
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
      }
      return out;
    }
    if (enc === 'base64') {
      const b64 = data.replace(/\s+/g, '');
      if (typeof atob === 'function') {
        const bin = atob(b64);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
      }
      const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      const cleaned = b64.replace(/=+$/, '');
      const out = [];
      let bits = 0;
      let val = 0;
      for (let i = 0; i < cleaned.length; i++) {
        const idx = chars.indexOf(cleaned[i]);
        if (idx < 0) continue;
        val = (val << 6) | idx;
        bits += 6;
        if (bits >= 8) {
          bits -= 8;
          out.push((val >>> bits) & 0xff);
        }
      }
      return new Uint8Array(out);
    }
    if (enc === 'ascii' || enc === 'latin1' || enc === 'binary') {
      const out = new Uint8Array(data.length);
      for (let i = 0; i < data.length; i++) out[i] = data.charCodeAt(i) & 0xff;
      return out;
    }
    return textEncoder.encode(data);
  }
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (Array.isArray(data)) return new Uint8Array(data);
  return new Uint8Array(0);
}

class BrowserBuffer extends Uint8Array {
  static isBuffer(obj) {
    return Boolean(obj && (obj instanceof BrowserBuffer || obj._isBuffer === true));
  }

  static from(input, encodingOrOffset, length) {
    if (input instanceof ArrayBuffer) {
      const view = length !== undefined
        ? new Uint8Array(input, encodingOrOffset || 0, length)
        : new Uint8Array(input, encodingOrOffset || 0);
      const b = new BrowserBuffer(view.length);
      b.set(view);
      return b;
    }
    const bytes = toBytes(input, typeof encodingOrOffset === 'string' ? encodingOrOffset : 'utf8');
    const b = new BrowserBuffer(bytes.length);
    b.set(bytes);
    return b;
  }

  static alloc(size, fillVal = 0, encoding = 'utf8') {
    const b = new BrowserBuffer(Number(size) || 0);
    if (fillVal !== 0 && fillVal !== undefined) {
      b.fill(fillVal, 0, b.length, encoding);
    }
    return b;
  }

  static allocUnsafe(size) {
    return new BrowserBuffer(Number(size) || 0);
  }

  static byteLength(str, encoding = 'utf8') {
    if (str instanceof Uint8Array) return str.length;
    return toBytes(String(str), encoding).length;
  }

  static concat(list, totalLength) {
    const arrs = (list || []).map((x) => (x instanceof Uint8Array ? x : BrowserBuffer.from(x)));
    const len = totalLength !== undefined
      ? Number(totalLength)
      : arrs.reduce((s, a) => s + a.length, 0);
    const out = new BrowserBuffer(len);
    let offset = 0;
    for (const a of arrs) {
      if (offset >= len) break;
      const slice = offset + a.length > len ? a.subarray(0, len - offset) : a;
      out.set(slice, offset);
      offset += slice.length;
    }
    return out;
  }

  static compare(a, b) {
    const ba = a instanceof Uint8Array ? a : BrowserBuffer.from(a);
    const bb = b instanceof Uint8Array ? b : BrowserBuffer.from(b);
    const min = Math.min(ba.length, bb.length);
    for (let i = 0; i < min; i++) {
      if (ba[i] !== bb[i]) return ba[i] < bb[i] ? -1 : 1;
    }
    if (ba.length !== bb.length) return ba.length < bb.length ? -1 : 1;
    return 0;
  }

  subarray(start, end) {
    const view = super.subarray(start, end);
    return new BrowserBuffer(view.buffer, view.byteOffset, view.byteLength);
  }

  slice(start, end) {
    const copy = super.slice(start, end);
    const out = new BrowserBuffer(copy.length);
    out.set(copy);
    return out;
  }

  equals(other) {
    if (!other || !(other instanceof Uint8Array)) return false;
    if (this.length !== other.length) return false;
    for (let i = 0; i < this.length; i++) {
      if (this[i] !== other[i]) return false;
    }
    return true;
  }

  copy(target, targetStart = 0, sourceStart = 0, sourceEnd = this.length) {
    const sStart = Math.max(0, Number(sourceStart) || 0);
    const sEnd = Math.min(this.length, sourceEnd === undefined ? this.length : Number(sourceEnd));
    const tStart = Math.max(0, Number(targetStart) || 0);
    const avail = Math.min(sEnd - sStart, target.length - tStart);
    if (avail <= 0) return 0;
    target.set(this.subarray(sStart, sStart + avail), tStart);
    return avail;
  }

  fill(val, start = 0, end = this.length, encoding = 'utf8') {
    const s = Math.max(0, Number(start) || 0);
    const e = Math.min(this.length, end === undefined ? this.length : Number(end));
    if (typeof val === 'number') {
      super.fill(val & 0xff, s, e);
      return this;
    }
    const bytes = toBytes(val, encoding);
    if (bytes.length === 0) {
      super.fill(0, s, e);
      return this;
    }
    for (let i = s; i < e; i++) {
      this[i] = bytes[(i - s) % bytes.length];
    }
    return this;
  }

  write(str, offset = 0, lengthOrEnc, maybeEnc) {
    let off = Number(offset) || 0;
    let enc = 'utf8';
    let maxLen = this.length - off;
    if (typeof offset === 'string') {
      enc = offset;
      off = 0;
      maxLen = this.length;
    } else if (typeof lengthOrEnc === 'string') {
      enc = lengthOrEnc;
    } else if (typeof lengthOrEnc === 'number') {
      maxLen = Math.min(lengthOrEnc, this.length - off);
      if (typeof maybeEnc === 'string') enc = maybeEnc;
    }
    const bytes = toBytes(String(str), enc);
    const n = Math.min(bytes.length, Math.max(0, maxLen));
    if (n > 0) this.set(bytes.subarray(0, n), off);
    return n;
  }

  indexOf(val, byteOffset = 0) {
    const start = Math.max(0, Number(byteOffset) || 0);
    if (typeof val === 'number') {
      const target = val & 0xff;
      for (let i = start; i < this.length; i++) {
        if (this[i] === target) return i;
      }
      return -1;
    }
    const needle = val instanceof Uint8Array ? val : toBytes(String(val), 'utf8');
    if (needle.length === 0) return start <= this.length ? start : -1;
    for (let i = start; i <= this.length - needle.length; i++) {
      let ok = true;
      for (let j = 0; j < needle.length; j++) {
        if (this[i + j] !== needle[j]) { ok = false; break; }
      }
      if (ok) return i;
    }
    return -1;
  }

  toString(encoding = 'utf8', start = 0, end = this.length) {
    const slice = (start === 0 && end === this.length) ? this : this.subarray(start, end);
    const enc = String(encoding || 'utf8').toLowerCase();
    if (enc === 'hex') {
      let out = '';
      for (let i = 0; i < slice.length; i++) out += slice[i].toString(16).padStart(2, '0');
      return out;
    }
    if (enc === 'base64') {
      if (typeof btoa === 'function') {
        let bin = '';
        for (let i = 0; i < slice.length; i++) bin += String.fromCharCode(slice[i]);
        return btoa(bin);
      }
      const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      let out = '';
      for (let i = 0; i < slice.length; i += 3) {
        const b0 = slice[i];
        const b1 = i + 1 < slice.length ? slice[i + 1] : 0;
        const b2 = i + 2 < slice.length ? slice[i + 2] : 0;
        const triple = (b0 << 16) | (b1 << 8) | b2;
        out += chars[(triple >>> 18) & 63];
        out += chars[(triple >>> 12) & 63];
        out += i + 1 < slice.length ? chars[(triple >>> 6) & 63] : '=';
        out += i + 2 < slice.length ? chars[triple & 63] : '=';
      }
      return out;
    }
    if (enc === 'ascii' || enc === 'latin1' || enc === 'binary') {
      let out = '';
      for (let i = 0; i < slice.length; i++) out += String.fromCharCode(slice[i]);
      return out;
    }
    return textDecoder.decode(slice);
  }

  writeUInt16BE(v, offset = 0) {
    const n = Number(v) >>> 0;
    this[offset] = (n >>> 8) & 0xff;
    this[offset + 1] = n & 0xff;
    return offset + 2;
  }

  writeUInt16LE(v, offset = 0) {
    const n = Number(v) >>> 0;
    this[offset] = n & 0xff;
    this[offset + 1] = (n >>> 8) & 0xff;
    return offset + 2;
  }

  readUInt16BE(offset = 0) {
    return ((this[offset] << 8) | this[offset + 1]) >>> 0;
  }

  readUInt16LE(offset = 0) {
    return (this[offset] | (this[offset + 1] << 8)) >>> 0;
  }

  writeUInt32BE(v, offset = 0) {
    const n = Number(v) >>> 0;
    this[offset] = (n >>> 24) & 0xff;
    this[offset + 1] = (n >>> 16) & 0xff;
    this[offset + 2] = (n >>> 8) & 0xff;
    this[offset + 3] = n & 0xff;
    return offset + 4;
  }

  writeUInt32LE(v, offset = 0) {
    const n = Number(v) >>> 0;
    this[offset] = n & 0xff;
    this[offset + 1] = (n >>> 8) & 0xff;
    this[offset + 2] = (n >>> 16) & 0xff;
    this[offset + 3] = (n >>> 24) & 0xff;
    return offset + 4;
  }

  readUInt32BE(offset = 0) {
    return (((this[offset] << 24) >>> 0) + (this[offset + 1] << 16) + (this[offset + 2] << 8) + this[offset + 3]) >>> 0;
  }

  readUInt32LE(offset = 0) {
    return (this[offset] + (this[offset + 1] << 8) + (this[offset + 2] << 16) + ((this[offset + 3] << 24) >>> 0)) >>> 0;
  }

  writeBigUInt64BE(v, offset = 0) {
    let n = BigInt.asUintN(64, BigInt(v));
    for (let i = 7; i >= 0; i--) {
      this[offset + i] = Number(n & 0xffn);
      n >>= 8n;
    }
    return offset + 8;
  }

  writeBigUInt64LE(v, offset = 0) {
    let n = BigInt.asUintN(64, BigInt(v));
    for (let i = 0; i < 8; i++) {
      this[offset + i] = Number(n & 0xffn);
      n >>= 8n;
    }
    return offset + 8;
  }

  writeBigInt64BE(v, offset = 0) {
    return this.writeBigUInt64BE(BigInt.asUintN(64, BigInt(v)), offset);
  }

  readBigUInt64BE(offset = 0) {
    let out = 0n;
    for (let i = 0; i < 8; i++) out = (out << 8n) | BigInt(this[offset + i]);
    return out;
  }

  readBigUInt64LE(offset = 0) {
    let out = 0n;
    for (let i = 7; i >= 0; i--) out = (out << 8n) | BigInt(this[offset + i]);
    return out;
  }
}

BrowserBuffer.prototype._isBuffer = true;

const BufferPolyfill = typeof globalThis !== 'undefined' && typeof globalThis.Buffer === 'function'
  ? globalThis.Buffer
  : BrowserBuffer;

export { BufferPolyfill as Buffer, BrowserBuffer };
