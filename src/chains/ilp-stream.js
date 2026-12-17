'use strict';

/**
 * Zero-Dependency Interledger ILPv4 (RFC-27 OER), ILDCP (RFC-31), STREAM Fulfillment (RFC-29),
 * and STREAM Receipt (RFC-39) Codec for `Everlink <-> SuperDex` Trilogy Interoperability.
 *
 * Bit-for-bit compatible with `ilp-packet`, `ilp-protocol-ildcp`, and `everlink/plugin/src/receipts.js`
 * with strictly zero external npm dependencies.
 */

const crypto = require('crypto');

const TYPE_ILP_PREPARE = 12;
const TYPE_ILP_FULFILL = 13;
const TYPE_ILP_REJECT = 14;

const MAX_OER_PACKET_BYTES = 65536;
const ILP_ADDRESS_RE = /^(g|private|example|peer|self|test[1-3]?|local)([.][a-zA-Z0-9_~-]+)+$/;

const PEER_PROTOCOL_FULFILLMENT = Buffer.alloc(32, 0);
const PEER_PROTOCOL_CONDITION = crypto.createHash('sha256').update(PEER_PROTOCOL_FULFILLMENT).digest();

const STREAM_RECEIPT_VERSION = 1;
const STREAM_RECEIPT_LENGTH = 58;

// ---------------------------------------------------------------------------
// 1. ASN.1 OER Length Prefix & VarOctetString Primitives (RFC-27)
// ---------------------------------------------------------------------------
function encodeOerLength(len) {
  const n = Number(len);
  if (!Number.isInteger(n) || n < 0 || n > MAX_OER_PACKET_BYTES) {
    throw new RangeError(`Invalid OER length: ${len}`);
  }
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function readOerLength(buf, offset) {
  if (offset >= buf.length) throw new Error('Unexpected EOF reading OER length');
  const first = buf[offset];
  if ((first & 0x80) === 0) {
    return { length: first, nextOffset: offset + 1 };
  }
  const numBytes = first & 0x7f;
  if (numBytes === 0 || numBytes > 4 || offset + 1 + numBytes > buf.length) {
    throw new Error(`Invalid OER length-of-length: ${numBytes}`);
  }
  if (buf[offset + 1] === 0) {
    throw new Error('Non-canonical OER length with leading zero');
  }
  let val = 0;
  for (let i = 0; i < numBytes; i++) {
    val = val * 256 + buf[offset + 1 + i];
  }
  if (val < 128 || val > MAX_OER_PACKET_BYTES) {
    throw new Error(`OER length out of canonical bounds: ${val}`);
  }
  return { length: val, nextOffset: offset + 1 + numBytes };
}

function encodeVarOctetString(dataBuf) {
  const b = Buffer.isBuffer(dataBuf) ? dataBuf : Buffer.from(dataBuf || []);
  return Buffer.concat([encodeOerLength(b.length), b]);
}

function readVarOctetString(buf, offset) {
  const { length, nextOffset } = readOerLength(buf, offset);
  const end = nextOffset + length;
  if (end > buf.length) throw new Error('Unexpected EOF reading OER VarOctetString');
  return { value: Buffer.from(buf.subarray(nextOffset, end)), nextOffset: end };
}

// ---------------------------------------------------------------------------
// 2. RFC-27 17-Byte UTC GeneralizedTime (`YYYYMMDDHHmmssSSS`)
// ---------------------------------------------------------------------------
function pad2(n) {
  return String(n).padStart(2, '0');
}

function formatIlpGeneralizedTime(dateOrMs) {
  if (typeof dateOrMs === 'string' && /^\d{17}$/.test(dateOrMs)) {
    return dateOrMs;
  }
  const d = dateOrMs instanceof Date ? dateOrMs : new Date(Number(dateOrMs));
  if (!Number.isFinite(d.getTime())) throw new Error(`Invalid ILP expiresAt timestamp: ${dateOrMs}`);
  return (
    String(d.getUTCFullYear()).padStart(4, '0') +
    pad2(d.getUTCMonth() + 1) +
    pad2(d.getUTCDate()) +
    pad2(d.getUTCHours()) +
    pad2(d.getUTCMinutes()) +
    pad2(d.getUTCSeconds()) +
    String(d.getUTCMilliseconds()).padStart(3, '0')
  );
}

function parseIlpGeneralizedTime(ascii17) {
  const s = Buffer.isBuffer(ascii17) ? ascii17.toString('ascii') : String(ascii17 || '');
  if (!/^\d{17}$/.test(s)) throw new Error(`Invalid 17-byte ILP GeneralizedTime: ${s}`);
  const year = Number(s.slice(0, 4));
  const month = Number(s.slice(4, 6)) - 1;
  const day = Number(s.slice(6, 8));
  const hour = Number(s.slice(8, 10));
  const min = Number(s.slice(10, 12));
  const sec = Number(s.slice(12, 14));
  const ms = Number(s.slice(14, 17));
  return Date.UTC(year, month, day, hour, min, sec, ms);
}

// ---------------------------------------------------------------------------
// 3. RFC-27 ILPv4 Packet Serialization & Deserialization
// ---------------------------------------------------------------------------
function isValidIlpAddress(addr) {
  return typeof addr === 'string' && addr.length <= 1023 && ILP_ADDRESS_RE.test(addr);
}

function encodeUint64BE(val) {
  const b = typeof val === 'bigint' ? val : BigInt(String(val));
  if (b < 0n || b > 0xffffffffffffffffn) throw new RangeError(`ILP uint64 out of range: ${val}`);
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(b, 0);
  return out;
}

function serializeIlpPrepare({ amount, expiresAt, executionCondition, destination, data = Buffer.alloc(0) }) {
  const cond = Buffer.isBuffer(executionCondition)
    ? executionCondition
    : Buffer.from(executionCondition, typeof executionCondition === 'string' ? 'hex' : undefined);
  if (cond.length !== 32) throw new Error(`ILP executionCondition must be 32 bytes (got ${cond.length})`);
  const destStr = String(destination || '');
  if (destStr !== 'peer.config' && !isValidIlpAddress(destStr)) {
    throw new Error(`Invalid ILP destination address: ${destStr}`);
  }
  const time17 = Buffer.from(formatIlpGeneralizedTime(expiresAt), 'ascii');
  const body = Buffer.concat([
    encodeUint64BE(amount),
    time17,
    cond,
    encodeVarOctetString(Buffer.from(destStr, 'ascii')),
    encodeVarOctetString(Buffer.isBuffer(data) ? data : Buffer.from(data)),
  ]);
  return Buffer.concat([Buffer.from([TYPE_ILP_PREPARE]), encodeOerLength(body.length), body]);
}

function serializeIlpFulfill({ fulfillment, data = Buffer.alloc(0) }) {
  const ful = Buffer.isBuffer(fulfillment)
    ? fulfillment
    : Buffer.from(fulfillment, typeof fulfillment === 'string' ? 'hex' : undefined);
  if (ful.length !== 32) throw new Error(`ILP fulfillment must be 32 bytes (got ${ful.length})`);
  const body = Buffer.concat([
    ful,
    encodeVarOctetString(Buffer.isBuffer(data) ? data : Buffer.from(data)),
  ]);
  return Buffer.concat([Buffer.from([TYPE_ILP_FULFILL]), encodeOerLength(body.length), body]);
}

function serializeIlpReject({ code, triggeredBy = 'g.superdex', message = '', data = Buffer.alloc(0) }) {
  const codeStr = String(code || '');
  if (!/^[A-Z][0-9]{2}$/.test(codeStr)) throw new Error(`Invalid ILP reject code: ${code}`);
  const body = Buffer.concat([
    Buffer.from(codeStr, 'ascii'),
    encodeVarOctetString(Buffer.from(String(triggeredBy || ''), 'ascii')),
    encodeVarOctetString(Buffer.from(String(message || ''), 'utf8')),
    encodeVarOctetString(Buffer.isBuffer(data) ? data : Buffer.from(data)),
  ]);
  return Buffer.concat([Buffer.from([TYPE_ILP_REJECT]), encodeOerLength(body.length), body]);
}

function encodeF08AmountTooLargeData(receivedAmount, maxPacketAmount) {
  return Buffer.concat([encodeUint64BE(receivedAmount), encodeUint64BE(maxPacketAmount)]);
}

function deserializeIlpPacket(input) {
  const buf = Buffer.isBuffer(input)
    ? input
    : typeof input === 'string'
      ? Buffer.from(input, 'base64')
      : Buffer.from(input);
  if (buf.length < 2 || buf.length > MAX_OER_PACKET_BYTES) {
    throw new Error(`Invalid ILP packet length: ${buf.length}`);
  }
  const typeCode = buf[0];
  const { length: bodyLen, nextOffset: bodyStart } = readOerLength(buf, 1);
  if (bodyStart + bodyLen !== buf.length) {
    throw new Error(`ILP packet OER length mismatch (expected ${bodyLen}, got ${buf.length - bodyStart})`);
  }
  const body = buf.subarray(bodyStart);

  if (typeCode === TYPE_ILP_PREPARE) {
    if (body.length < 8 + 17 + 32 + 2) throw new Error('Truncated IlpPrepare packet');
    const amount = body.readBigUInt64BE(0).toString(10);
    const expiresAtStr = body.subarray(8, 25).toString('ascii');
    const expiresAtMs = parseIlpGeneralizedTime(expiresAtStr);
    const executionCondition = Buffer.from(body.subarray(25, 57));
    const destRead = readVarOctetString(body, 57);
    const dataRead = readVarOctetString(body, destRead.nextOffset);
    if (dataRead.nextOffset !== body.length) throw new Error('Trailing bytes in IlpPrepare');
    return {
      type: 'prepare',
      typeCode,
      data: {
        amount,
        expiresAt: expiresAtStr,
        expiresAtMs,
        executionCondition,
        destination: destRead.value.toString('ascii'),
        data: dataRead.value,
      },
    };
  }

  if (typeCode === TYPE_ILP_FULFILL) {
    if (body.length < 33) throw new Error('Truncated IlpFulfill packet');
    const fulfillment = Buffer.from(body.subarray(0, 32));
    const dataRead = readVarOctetString(body, 32);
    if (dataRead.nextOffset !== body.length) throw new Error('Trailing bytes in IlpFulfill');
    return {
      type: 'fulfill',
      typeCode,
      data: { fulfillment, data: dataRead.value },
    };
  }

  if (typeCode === TYPE_ILP_REJECT) {
    if (body.length < 6) throw new Error('Truncated IlpReject packet');
    const code = body.subarray(0, 3).toString('ascii');
    const trigRead = readVarOctetString(body, 3);
    const msgRead = readVarOctetString(body, trigRead.nextOffset);
    const dataRead = readVarOctetString(body, msgRead.nextOffset);
    if (dataRead.nextOffset !== body.length) throw new Error('Trailing bytes in IlpReject');
    return {
      type: 'reject',
      typeCode,
      data: {
        code,
        triggeredBy: trigRead.value.toString('ascii'),
        message: msgRead.value.toString('utf8'),
        data: dataRead.value,
      },
    };
  }

  throw new Error(`Unsupported ILP packet type: ${typeCode}`);
}

function verifyIlpCondition(fulfillment, executionCondition) {
  try {
    const ful = Buffer.isBuffer(fulfillment) ? fulfillment : Buffer.from(fulfillment, 'hex');
    const cond = Buffer.isBuffer(executionCondition) ? executionCondition : Buffer.from(executionCondition, 'hex');
    if (ful.length !== 32 || cond.length !== 32) return false;
    const h = crypto.createHash('sha256').update(ful).digest();
    return crypto.timingSafeEqual(h, cond);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// 4. RFC-31 ILDCP (`peer.config`)
// ---------------------------------------------------------------------------
function isIldcpRequest(prepare) {
  return (
    prepare &&
    prepare.destination === 'peer.config' &&
    Buffer.isBuffer(prepare.executionCondition) &&
    prepare.executionCondition.length === 32 &&
    crypto.timingSafeEqual(prepare.executionCondition, PEER_PROTOCOL_CONDITION)
  );
}

function serializeIldcpResponse({ clientAddress, assetScale, assetCode }) {
  const payload = Buffer.concat([
    encodeVarOctetString(Buffer.from(String(clientAddress), 'ascii')),
    Buffer.from([Number(assetScale) & 0xff]),
    encodeVarOctetString(Buffer.from(String(assetCode), 'ascii')),
  ]);
  return serializeIlpFulfill({
    fulfillment: PEER_PROTOCOL_FULFILLMENT,
    data: payload,
  });
}

function deserializeIldcpResponse(fulfillPacketBuf) {
  const pkt = deserializeIlpPacket(fulfillPacketBuf);
  if (pkt.type !== 'fulfill') throw new Error(`Expected ILDCP fulfill packet (got ${pkt.type})`);
  const d = pkt.data.data;
  const addrRead = readVarOctetString(d, 0);
  if (addrRead.nextOffset >= d.length) throw new Error('Truncated ILDCP response');
  const assetScale = d[addrRead.nextOffset];
  const codeRead = readVarOctetString(d, addrRead.nextOffset + 1);
  if (codeRead.nextOffset !== d.length) throw new Error('Trailing bytes in ILDCP response');
  return {
    clientAddress: addrRead.value.toString('ascii'),
    assetScale,
    assetCode: codeRead.value.toString('ascii'),
  };
}

// ---------------------------------------------------------------------------
// 5. RFC-29 STREAM Fulfillment & RFC-39 58-Byte STREAM Receipts
//    (Byte-for-byte compatible with everlink/plugin/src/receipts.js)
// ---------------------------------------------------------------------------
function deriveStreamFulfillment(sharedSecret, packetData = Buffer.alloc(0)) {
  const sec = Buffer.isBuffer(sharedSecret) ? sharedSecret : Buffer.from(String(sharedSecret), 'hex');
  if (sec.length < 16) throw new Error('STREAM sharedSecret must be >= 16 bytes');
  const dataBuf = Buffer.isBuffer(packetData) ? packetData : Buffer.from(packetData || []);
  const fulfillmentKey = crypto.createHmac('sha256', sec).update('ilp_stream_fulfillment', 'utf8').digest();
  const fulfillment = crypto.createHmac('sha256', fulfillmentKey).update(dataBuf).digest();
  const executionCondition = crypto.createHash('sha256').update(fulfillment).digest();
  return { fulfillment, executionCondition };
}

function resolveReceiptKeyBuf({ secret = null, seed = null, nonce }) {
  if (secret !== null && secret !== undefined) {
    return Buffer.isBuffer(secret)
      ? secret
      : secret instanceof Uint8Array
        ? Buffer.from(secret)
        : Buffer.from(String(secret), /^[0-9a-fA-F]{64}$/.test(String(secret)) ? 'hex' : 'base64');
  }
  if (seed !== null && seed !== undefined) {
    const seedBuf = Buffer.isBuffer(seed)
      ? seed
      : seed instanceof Uint8Array
        ? Buffer.from(seed)
        : Buffer.from(String(seed), /^[0-9a-fA-F]{64}$/.test(String(seed)) ? 'hex' : 'base64');
    return crypto.createHmac('sha256', seedBuf).update(nonce).digest();
  }
  return null;
}

function encodeStreamReceipt({ nonce, streamId = 1, totalReceived, seed = null, secret = null }) {
  const nonceBuf = Buffer.isBuffer(nonce) ? nonce : Buffer.from(String(nonce), 'hex');
  if (nonceBuf.length !== 16) throw new Error(`RFC-39 receipt nonce must be 16 bytes (got ${nonceBuf.length})`);
  const sid = Number(streamId);
  if (!Number.isInteger(sid) || sid < 0 || sid > 255) throw new RangeError(`Invalid streamId: ${streamId}`);
  const header26 = Buffer.concat([
    Buffer.from([STREAM_RECEIPT_VERSION]),
    nonceBuf,
    Buffer.from([sid]),
    encodeUint64BE(totalReceived),
  ]);
  const keyBuf = resolveReceiptKeyBuf({ secret, seed, nonce: nonceBuf });
  if (!keyBuf || keyBuf.length === 0) throw new Error('STREAM receipt secret or seed required');
  const hmac = crypto.createHmac('sha256', keyBuf).update(header26).digest();
  return Buffer.concat([header26, hmac]);
}

function decodeStreamReceipt(receipt) {
  const buf = Buffer.isBuffer(receipt)
    ? receipt
    : receipt instanceof Uint8Array
      ? Buffer.from(receipt)
      : Buffer.from(String(receipt || ''), 'base64');
  if (buf.length !== STREAM_RECEIPT_LENGTH) {
    throw new Error(`receipt malformed: expected 58 bytes (got ${buf.length})`);
  }
  return {
    version: buf.readUInt8(0),
    nonce: Buffer.from(buf.subarray(1, 17)),
    streamId: buf.readUInt8(17),
    totalReceived: buf.readBigUInt64BE(18).toString(10),
    hmac: Buffer.from(buf.subarray(26, 58)),
  };
}

function verifyStreamReceipt({ receipt, secret = null, seed = null }) {
  try {
    const buf = Buffer.isBuffer(receipt)
      ? receipt
      : receipt instanceof Uint8Array
        ? Buffer.from(receipt)
        : Buffer.from(String(receipt || ''), 'base64');
    if (buf.length !== STREAM_RECEIPT_LENGTH) {
      return { valid: false, reason: 'receipt malformed: expected 58 bytes' };
    }
    const decoded = decodeStreamReceipt(buf);
    if (decoded.version !== STREAM_RECEIPT_VERSION) {
      return { valid: false, reason: `unsupported receipt version: ${decoded.version}` };
    }
    const keyBuf = resolveReceiptKeyBuf({ secret, seed, nonce: decoded.nonce });
    if (!keyBuf || keyBuf.length === 0) return { valid: false, reason: 'receipt secret or seed required' };
    const expected = crypto.createHmac('sha256', keyBuf).update(buf.subarray(0, 26)).digest();
    if (decoded.hmac.length !== expected.length || !crypto.timingSafeEqual(decoded.hmac, expected)) {
      return { valid: false, reason: 'invalid hmac' };
    }
    return { valid: true, ...decoded };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

// ---------------------------------------------------------------------------
// 6. SuperDex Cross-Chain ILP Destination Address Grammar
// ---------------------------------------------------------------------------
function buildSuperDexIlpDestination({ mode = 'stream', sessionId, inputAsset, outputAsset, destChain, destAddr }) {
  if (mode === 'stream') {
    const cleanId = String(sessionId || '').trim();
    if (!/^[A-Za-z0-9_-]{3,64}$/.test(cleanId)) throw new Error(`Invalid ILP stream sessionId: ${sessionId}`);
    return `g.superdex.stream.${cleanId}`;
  }
  const inA = String(inputAsset || '').trim().toUpperCase();
  const outA = String(outputAsset || '').trim().toUpperCase();
  const ch = String(destChain || '').trim().toUpperCase();
  // RFC-15 ILP segments disallow '.' inside a segment; map '.' in NEAR named accounts to '~'
  const safeAddr = String(destAddr || '').trim().replace(/\./g, '~');
  const dest = `g.superdex.swap.${inA}.${outA}.${ch}.${safeAddr}`;
  if (!isValidIlpAddress(dest)) throw new Error(`Invalid SuperDex ILP swap destination: ${dest}`);
  return dest;
}

function parseSuperDexIlpDestination(destination) {
  if (typeof destination !== 'string' || !isValidIlpAddress(destination)) return null;
  const parts = destination.split('.');
  // Match `<prefix>.superdex.stream.<sessionId>[.<seq>]` or `<prefix>.superdex.swap.<IN>.<OUT>.<CHAIN>.<ADDR>`
  const sdxIdx = parts.indexOf('superdex');
  if (sdxIdx < 1 || sdxIdx + 2 >= parts.length) return null;
  const mode = parts[sdxIdx + 1];

  if (mode === 'stream') {
    const sessionId = parts[sdxIdx + 2];
    if (!/^[A-Za-z0-9_-]{3,64}$/.test(sessionId)) return null;
    return { kind: 'stream', sessionId };
  }

  if (mode === 'swap' && parts.length >= sdxIdx + 6) {
    const inputAsset = parts[sdxIdx + 2].toUpperCase();
    const outputAsset = parts[sdxIdx + 3].toUpperCase();
    const destChain = parts[sdxIdx + 4].toUpperCase();
    const rawAddr = parts.slice(sdxIdx + 5).join('.');
    const destAddr = destChain === 'NEAR' ? rawAddr.replace(/~/g, '.') : rawAddr;
    if (!/^[A-Z0-9_]{2,16}$/.test(inputAsset) || !/^[A-Z0-9_]{2,16}$/.test(outputAsset)) return null;
    if (!destAddr || destAddr.length < 2 || destAddr.length > 130) return null;
    return { kind: 'swap', inputAsset, outputAsset, destChain, destAddr };
  }

  return null;
}

module.exports = {
  TYPE_ILP_PREPARE,
  TYPE_ILP_FULFILL,
  TYPE_ILP_REJECT,
  PEER_PROTOCOL_FULFILLMENT,
  PEER_PROTOCOL_CONDITION,
  STREAM_RECEIPT_VERSION,
  STREAM_RECEIPT_LENGTH,
  encodeOerLength,
  readOerLength,
  encodeVarOctetString,
  readVarOctetString,
  formatIlpGeneralizedTime,
  parseIlpGeneralizedTime,
  isValidIlpAddress,
  serializeIlpPrepare,
  serializeIlpFulfill,
  serializeIlpReject,
  encodeF08AmountTooLargeData,
  deserializeIlpPacket,
  verifyIlpCondition,
  isIldcpRequest,
  serializeIldcpResponse,
  deserializeIldcpResponse,
  deriveStreamFulfillment,
  encodeStreamReceipt,
  decodeStreamReceipt,
  verifyStreamReceipt,
  buildSuperDexIlpDestination,
  parseSuperDexIlpDestination,
};
