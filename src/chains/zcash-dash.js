'use strict';

/**
 * Pure-JS Zcash (ZEC) & Dash (DASH) Address, ScriptPubKey & Transaction Codec
 *
 * Strictly zero external HTTP/network code and zero new npm dependencies:
 * - Dash (DASH): Base58Check P2PKH (`X...`, 0x4c) & P2SH (`7...`, 0x10), plus legacy
 *   secp256k1 low-S DER SIGHASH_ALL signing compatible with `parseRawBitcoinTx`.
 * - Zcash (ZEC): 2-byte Base58Check transparent P2PKH (`t1...`, 0x1cb8) & P2SH
 *   (`t3...`, 0x1cbd), ZIP-320 transparent Bech32 (`tex1...`), ZIP-316 Bech32m Unified
 *   Addresses (`u1...`), and Overwintered Sapling v4 (ZIP-243) BLAKE2b-256 transparent
 *   transaction signing & raw binary parser.
 */

const crypto = require('crypto');
const { secp256k1 } = require('@noble/curves/secp256k1.js');
const { blake2b } = require('@noble/hashes/blake2.js');

const {
  sha256,
  sha256d,
  encodeVarInt,
  readVarInt,
  buildOpReturnScript,
  extractOpReturnPayload,
  parseRawBitcoinTx,
} = require('./bitcoin-taproot');

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58_MAP = (() => {
  const m = new Int16Array(128).fill(-1);
  for (let i = 0; i < B58_ALPHABET.length; i++) {
    m[B58_ALPHABET.charCodeAt(i)] = i;
  }
  return m;
})();

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

const ZCASH_V4_HEADER = 0x80000004;
const ZCASH_SAPLING_VERSION_GROUP_ID = 0x892f2085;
const ZCASH_DEFAULT_CONSENSUS_BRANCH_ID = 0xc2d6d0b4; // NU5 / NU6 transparent branch ID default

function u32LE(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(Number(n) >>> 0, 0);
  return b;
}

function u64LE(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n), 0);
  return b;
}

function hash160(buf) {
  return crypto.createHash('ripemd160').update(sha256(buf)).digest();
}

function txidToInternalBytes(txidHex) {
  const clean = String(txidHex || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error(`Invalid txid hex: ${txidHex}`);
  return Buffer.from(clean, 'hex').reverse();
}

// ---------------------------------------------------------------------------
// Base58Check (1-byte & 2-byte prefixes)
// ---------------------------------------------------------------------------

function encodeBase58(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let num = 0n;
  for (let i = zeros; i < bytes.length; i++) {
    num = (num << 8n) + BigInt(bytes[i]);
  }
  let out = '';
  while (num > 0n) {
    out = B58_ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  return '1'.repeat(zeros) + out;
}

function decodeBase58(str) {
  const s = String(str || '').trim();
  if (!s) throw new Error('Empty Base58 string');
  let zeros = 0;
  while (zeros < s.length && s[zeros] === '1') zeros++;
  let num = 0n;
  for (let i = zeros; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 128 || B58_MAP[c] < 0) throw new Error('Invalid Base58 character');
    num = num * 58n + BigInt(B58_MAP[c]);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  return Buffer.concat([Buffer.alloc(zeros, 0), Buffer.from(bytes)]);
}

function encodeBase58Check(versionBuf, payloadBuf) {
  const v = Buffer.isBuffer(versionBuf) ? versionBuf : Buffer.from(versionBuf);
  const p = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const body = Buffer.concat([v, p]);
  const chk = sha256d(body).subarray(0, 4);
  return encodeBase58(Buffer.concat([body, chk]));
}

function decodeBase58Check(address) {
  const raw = decodeBase58(address);
  if (raw.length < 5) throw new Error('Base58Check payload too short');
  const body = raw.subarray(0, raw.length - 4);
  const chk = raw.subarray(raw.length - 4);
  const expected = sha256d(body).subarray(0, 4);
  if (!chk.equals(expected)) throw new Error('Invalid Base58Check checksum');
  return body;
}

// ---------------------------------------------------------------------------
// Generic Bech32 / Bech32m Helpers (for Zcash ZIP-320 `tex1...` & ZIP-316 `u1...`)
// ---------------------------------------------------------------------------

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((b >>> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const v of data) {
    if (v < 0 || (v >>> fromBits) !== 0) return null;
    acc = (acc << fromBits) | v;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
    return null;
  }
  return Buffer.from(ret);
}

function decodeBech32Generic(addr) {
  const s = String(addr || '').trim();
  if (s.length < 8 || s.length > 350) return null;
  const hasLower = /[a-z]/.test(s);
  const hasUpper = /[A-Z]/.test(s);
  if (hasLower && hasUpper) return null;
  const lower = s.toLowerCase();
  const sep = lower.lastIndexOf('1');
  if (sep < 1 || sep + 7 > lower.length) return null;
  const hrp = lower.slice(0, sep);
  const dataPart = lower.slice(sep + 1);
  const words = [];
  for (let i = 0; i < dataPart.length; i++) {
    const idx = BECH32_CHARSET.indexOf(dataPart[i]);
    if (idx < 0) return null;
    words.push(idx);
  }
  const polymod = bech32Polymod([...bech32HrpExpand(hrp), ...words]);
  if (polymod !== BECH32_CONST && polymod !== BECH32M_CONST) return null;
  return {
    hrp,
    encoding: polymod === BECH32M_CONST ? 'bech32m' : 'bech32',
    words: words.slice(0, -6),
  };
}

function encodeBech32Generic(hrp, bytes, encoding = 'bech32m') {
  const words5 = [...convertBits(bytes, 8, 5, true)];
  const c = encoding === 'bech32m' ? BECH32M_CONST : BECH32_CONST;
  const pm = bech32Polymod([...bech32HrpExpand(hrp), ...words5, 0, 0, 0, 0, 0, 0]) ^ c;
  const chk = [];
  for (let i = 0; i < 6; i++) chk.push((pm >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...words5, ...chk].map((w) => BECH32_CHARSET[w]).join('')}`;
}

// ---------------------------------------------------------------------------
// Canonical Low-S ASN.1 DER ECDSA Encoding (BIP-66)
// ---------------------------------------------------------------------------

function encodeDerInt(bytes32) {
  let start = 0;
  while (start < bytes32.length - 1 && bytes32[start] === 0x00) start++;
  const trimmed = bytes32.subarray(start);
  if (trimmed[0] & 0x80) {
    return Buffer.concat([Buffer.from([0x00]), trimmed]);
  }
  return Buffer.from(trimmed);
}

function encodeDerSignatureFromCompact64(sig64) {
  const buf = Buffer.isBuffer(sig64) ? sig64 : Buffer.from(sig64);
  if (buf.length !== 64) throw new Error(`Expected 64-byte compact ECDSA signature (got ${buf.length})`);
  const r = encodeDerInt(buf.subarray(0, 32));
  const s = encodeDerInt(buf.subarray(32, 64));
  const totalLen = 2 + r.length + 2 + s.length;
  return Buffer.concat([
    Buffer.from([0x30, totalLen, 0x02, r.length]),
    r,
    Buffer.from([0x02, s.length]),
    s,
  ]);
}

function buildP2pkhScriptPubKey(hash20) {
  return Buffer.concat([Buffer.from([0x76, 0xa9, 0x14]), hash20, Buffer.from([0x88, 0xac])]);
}

function buildP2shScriptPubKey(hash20) {
  return Buffer.concat([Buffer.from([0xa9, 0x14]), hash20, Buffer.from([0x87])]);
}

// ---------------------------------------------------------------------------
// Dash (DASH) Codec & Legacy P2PKH Signer
// ---------------------------------------------------------------------------

const DASH_P2PKH_PREFIXES = new Set([0x4c, 0x8c]); // mainnet 'X...', testnet 'y...'
const DASH_P2SH_PREFIXES = new Set([0x10, 0x13]);  // mainnet '7...', testnet '8...'/'9...'

function isValidDashAddress(address) {
  try {
    const body = decodeBase58Check(address);
    if (body.length !== 21) return false;
    return DASH_P2PKH_PREFIXES.has(body[0]) || DASH_P2SH_PREFIXES.has(body[0]);
  } catch {
    return false;
  }
}

function dashScriptPubKeyFromAddress(address) {
  const body = decodeBase58Check(address);
  if (body.length !== 21) throw new Error(`Invalid Dash address length: ${address}`);
  const ver = body[0];
  const h20 = body.subarray(1, 21);
  if (DASH_P2PKH_PREFIXES.has(ver)) return buildP2pkhScriptPubKey(h20);
  if (DASH_P2SH_PREFIXES.has(ver)) return buildP2shScriptPubKey(h20);
  throw new Error(`Unsupported Dash address version 0x${ver.toString(16)}`);
}

function deriveDashSingleKeyWallet(privKey32, { network = 'mainnet' } = {}) {
  const priv = Buffer.isBuffer(privKey32) ? privKey32 : Buffer.from(privKey32, 'hex');
  if (priv.length !== 32) throw new Error('Dash private key must be 32 bytes');
  const pub33 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), true));
  const h20 = hash160(pub33);
  const ver = network === 'testnet' ? Buffer.from([0x8c]) : Buffer.from([0x4c]);
  const address = encodeBase58Check(ver, h20);
  const spk = buildP2pkhScriptPubKey(h20);
  return {
    chain: 'DASH',
    network,
    privKey32: priv,
    pubKeyHex: pub33.toString('hex'),
    hash160Hex: h20.toString('hex'),
    address,
    scriptPubKeyHex: spk.toString('hex'),
  };
}

function serializeOutputEntry(out) {
  const spk = Buffer.isBuffer(out.scriptPubKey) ? out.scriptPubKey : Buffer.from(out.scriptPubKey, 'hex');
  return Buffer.concat([u64LE(BigInt(out.valueSats)), encodeVarInt(spk.length), spk]);
}

function signSingleKeyDashTx({
  utxos,
  outputs,
  privKey32,
  version = 2,
  locktime = 0,
}) {
  if (!Array.isArray(utxos) || utxos.length === 0) throw new Error('Dash tx requires at least 1 UTXO');
  if (!Array.isArray(outputs) || outputs.length === 0) throw new Error('Dash tx requires at least 1 output');
  const priv = Buffer.isBuffer(privKey32) ? privKey32 : Buffer.from(privKey32, 'hex');
  const pub33 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), true));
  const defaultSpk = buildP2pkhScriptPubKey(hash160(pub33));

  const outBufs = outputs.map(serializeOutputEntry);
  const normInputs = utxos.map((u) => ({
    txidInternal: txidToInternalBytes(u.txid),
    vout: Number(u.vout),
    sequence: u.sequence !== undefined ? Number(u.sequence) : 0xffffffff,
    prevSpk: u.scriptPubKey
      ? (Buffer.isBuffer(u.scriptPubKey) ? u.scriptPubKey : Buffer.from(u.scriptPubKey, 'hex'))
      : defaultSpk,
  }));

  const scriptSigs = normInputs.map((inp, idx) => {
    const preInParts = [encodeVarInt(normInputs.length)];
    for (let j = 0; j < normInputs.length; j++) {
      const cur = normInputs[j];
      const sc = j === idx ? cur.prevSpk : Buffer.alloc(0);
      preInParts.push(cur.txidInternal, u32LE(cur.vout), encodeVarInt(sc.length), sc, u32LE(cur.sequence));
    }
    const preimage = Buffer.concat([
      u32LE(version),
      ...preInParts,
      encodeVarInt(outBufs.length),
      ...outBufs,
      u32LE(locktime),
      u32LE(0x00000001), // SIGHASH_ALL
    ]);
    const sighash = sha256d(preimage);
    const sig64 = secp256k1.sign(Uint8Array.from(sighash), Uint8Array.from(priv), { prehash: false, lowS: true });
    const derPlusType = Buffer.concat([encodeDerSignatureFromCompact64(sig64), Buffer.from([0x01])]);
    return Buffer.concat([
      Buffer.from([derPlusType.length]),
      derPlusType,
      Buffer.from([pub33.length]),
      pub33,
    ]);
  });

  const finalInParts = [encodeVarInt(normInputs.length)];
  for (let i = 0; i < normInputs.length; i++) {
    const cur = normInputs[i];
    const sigBuf = scriptSigs[i];
    finalInParts.push(cur.txidInternal, u32LE(cur.vout), encodeVarInt(sigBuf.length), sigBuf, u32LE(cur.sequence));
  }
  const raw = Buffer.concat([
    u32LE(version),
    ...finalInParts,
    encodeVarInt(outBufs.length),
    ...outBufs,
    u32LE(locktime),
  ]);
  const txid = Buffer.from(sha256d(raw)).reverse().toString('hex');
  return { raw, rawHex: raw.toString('hex'), txid };
}

// ---------------------------------------------------------------------------
// Dogecoin (DOGE) Codec & Legacy P2PKH Signer
// ---------------------------------------------------------------------------

const DOGE_P2PKH_PREFIXES = new Set([0x1e, 0x71]); // mainnet 'D...', testnet 'n...'
const DOGE_P2SH_PREFIXES = new Set([0x16, 0xc4]);  // mainnet '9...'/'A...', testnet '2...'

function isValidDogecoinAddress(address) {
  try {
    const body = decodeBase58Check(address);
    if (body.length !== 21) return false;
    return DOGE_P2PKH_PREFIXES.has(body[0]) || DOGE_P2SH_PREFIXES.has(body[0]);
  } catch {
    return false;
  }
}

function dogecoinScriptPubKeyFromAddress(address) {
  const body = decodeBase58Check(address);
  if (body.length !== 21) throw new Error(`Invalid Dogecoin address length: ${address}`);
  const ver = body[0];
  const h20 = body.subarray(1, 21);
  if (DOGE_P2PKH_PREFIXES.has(ver)) return buildP2pkhScriptPubKey(h20);
  if (DOGE_P2SH_PREFIXES.has(ver)) return buildP2shScriptPubKey(h20);
  throw new Error(`Unsupported Dogecoin address version 0x${ver.toString(16)}`);
}

function deriveDogecoinSingleKeyWallet(privKey32, { network = 'mainnet' } = {}) {
  const priv = Buffer.isBuffer(privKey32) ? privKey32 : Buffer.from(privKey32, 'hex');
  if (priv.length !== 32) throw new Error('Dogecoin private key must be 32 bytes');
  const pub33 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), true));
  const h20 = hash160(pub33);
  const ver = network === 'testnet' ? Buffer.from([0x71]) : Buffer.from([0x1e]);
  const address = encodeBase58Check(ver, h20);
  const spk = buildP2pkhScriptPubKey(h20);
  return {
    chain: 'DOGE',
    network,
    privKey32: priv,
    pubKeyHex: pub33.toString('hex'),
    hash160Hex: h20.toString('hex'),
    address,
    scriptPubKeyHex: spk.toString('hex'),
  };
}

function signSingleKeyDogecoinTx({
  utxos,
  outputs,
  privKey32,
  version = 1,
  locktime = 0,
}) {
  return signSingleKeyDashTx({ utxos, outputs, privKey32, version, locktime });
}

// ---------------------------------------------------------------------------
// Zcash (ZEC) Transparent & Unified Address Codec + ZIP-243 v4 Sapling Signer
// ---------------------------------------------------------------------------

const ZCASH_P2PKH_PREFIXES = new Set([0x1cb8, 0x1d25]); // mainnet t1..., testnet tm...
const ZCASH_P2SH_PREFIXES = new Set([0x1cbd, 0x1cba]);  // mainnet t3..., testnet t2...

function isValidZcashAddress(address) {
  const s = String(address || '').trim();
  if (!s || s.length < 26 || s.length > 350) return false;

  // 1. Base58Check transparent t1/t3/tm/t2
  try {
    const body = decodeBase58Check(s);
    if (body.length === 22) {
      const prefix = body.readUInt16BE(0);
      if (ZCASH_P2PKH_PREFIXES.has(prefix) || ZCASH_P2SH_PREFIXES.has(prefix)) return true;
    }
  } catch {
    // try Bech32/Bech32m below
  }

  // 2. ZIP-320 transparent-source-only Bech32 (tex1... / testtex1...)
  const dec = decodeBech32Generic(s);
  if (!dec) return false;
  if ((dec.hrp === 'tex' || dec.hrp === 'testtex') && dec.encoding === 'bech32') {
    const bytes = convertBits(dec.words, 5, 8, false);
    return Boolean(bytes && bytes.length === 20);
  }
  // 3. ZIP-316 Bech32m Unified Address (u1... / utest1...) rejected until full TLV receiver decoder is wired
  if (dec.hrp === 'u' || dec.hrp === 'utest') {
    return false;
  }
  return false;
}

function zcashScriptPubKeyFromAddress(address) {
  const s = String(address || '').trim();
  const decBech = decodeBech32Generic(s);
  if (decBech && (decBech.hrp === 'tex' || decBech.hrp === 'testtex') && decBech.encoding === 'bech32') {
    const hash20 = convertBits(decBech.words, 5, 8, false);
    if (!hash20 || hash20.length !== 20) throw new Error(`Invalid Zcash tex1 address: ${s}`);
    return buildP2pkhScriptPubKey(hash20);
  }
  const body = decodeBase58Check(s);
  if (body.length !== 22) throw new Error(`Invalid Zcash transparent address: ${s}`);
  const prefix = body.readUInt16BE(0);
  const h20 = body.subarray(2, 22);
  if (ZCASH_P2PKH_PREFIXES.has(prefix)) return buildP2pkhScriptPubKey(h20);
  if (ZCASH_P2SH_PREFIXES.has(prefix)) return buildP2shScriptPubKey(h20);
  throw new Error(`Unsupported Zcash transparent prefix 0x${prefix.toString(16)}`);
}

function deriveZcashTransparentWallet(privKey32, { network = 'mainnet' } = {}) {
  const priv = Buffer.isBuffer(privKey32) ? privKey32 : Buffer.from(privKey32, 'hex');
  if (priv.length !== 32) throw new Error('Zcash private key must be 32 bytes');
  const pub33 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), true));
  const h20 = hash160(pub33);
  const ver = network === 'testnet' ? Buffer.from([0x1d, 0x25]) : Buffer.from([0x1c, 0xb8]);
  const address = encodeBase58Check(ver, h20);
  const spk = buildP2pkhScriptPubKey(h20);
  return {
    chain: 'ZEC',
    network,
    privKey32: priv,
    pubKeyHex: pub33.toString('hex'),
    hash160Hex: h20.toString('hex'),
    address,
    scriptPubKeyHex: spk.toString('hex'),
  };
}

function zcashBlake2b256(persBuf16, dataBuf) {
  return Buffer.from(blake2b(Uint8Array.from(dataBuf), {
    dkLen: 32,
    personalization: Uint8Array.from(persBuf16),
  }));
}

function signSingleKeyZcashTransparentTx({
  utxos,
  outputs,
  privKey32,
  locktime = 0,
  expiryHeight = 0,
  consensusBranchId = ZCASH_DEFAULT_CONSENSUS_BRANCH_ID,
}) {
  if (!Array.isArray(utxos) || utxos.length === 0) throw new Error('Zcash tx requires at least 1 UTXO');
  if (!Array.isArray(outputs) || outputs.length === 0) throw new Error('Zcash tx requires at least 1 output');
  const priv = Buffer.isBuffer(privKey32) ? privKey32 : Buffer.from(privKey32, 'hex');
  const pub33 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), true));
  const defaultSpk = buildP2pkhScriptPubKey(hash160(pub33));

  const outBufs = outputs.map(serializeOutputEntry);
  const normInputs = utxos.map((u) => ({
    txidInternal: txidToInternalBytes(u.txid),
    vout: Number(u.vout),
    valueSats: BigInt(u.valueSats),
    sequence: u.sequence !== undefined ? Number(u.sequence) : 0xffffffff,
    prevSpk: u.scriptPubKey
      ? (Buffer.isBuffer(u.scriptPubKey) ? u.scriptPubKey : Buffer.from(u.scriptPubKey, 'hex'))
      : defaultSpk,
  }));

  // ZIP-243 precomputed digest components
  const prevoutsData = Buffer.concat(normInputs.map((i) => Buffer.concat([i.txidInternal, u32LE(i.vout)])));
  const sequenceData = Buffer.concat(normInputs.map((i) => u32LE(i.sequence)));
  const outputsData = Buffer.concat(outBufs);

  const hashPrevouts = zcashBlake2b256(Buffer.from('ZcashPrevoutsHash'.slice(0, 16), 'ascii'), prevoutsData);
  const hashSequence = zcashBlake2b256(Buffer.from('ZcashSequencHash', 'ascii'), sequenceData);
  const hashOutputs = zcashBlake2b256(Buffer.from('ZcashOutputsHash', 'ascii'), outputsData);
  const zero32 = Buffer.alloc(32, 0);

  const sigHashPers = Buffer.alloc(16);
  Buffer.from('ZcashSigHash', 'ascii').copy(sigHashPers, 0);
  sigHashPers.writeUInt32LE(Number(consensusBranchId) >>> 0, 12);

  const scriptSigs = normInputs.map((inp) => {
    const preimage = Buffer.concat([
      u32LE(ZCASH_V4_HEADER),
      u32LE(ZCASH_SAPLING_VERSION_GROUP_ID),
      hashPrevouts,
      hashSequence,
      hashOutputs,
      zero32, // hashJoinSplits
      zero32, // hashShieldedSpends
      zero32, // hashShieldedOutputs
      u32LE(locktime),
      u32LE(expiryHeight),
      u64LE(0n), // valueBalance
      u32LE(0x00000001), // nHashType = SIGHASH_ALL
      inp.txidInternal,
      u32LE(inp.vout),
      encodeVarInt(inp.prevSpk.length),
      inp.prevSpk,
      u64LE(inp.valueSats),
      u32LE(inp.sequence),
    ]);
    const sighash = zcashBlake2b256(sigHashPers, preimage);
    const sig64 = secp256k1.sign(Uint8Array.from(sighash), Uint8Array.from(priv), { prehash: false, lowS: true });
    const derPlusType = Buffer.concat([encodeDerSignatureFromCompact64(sig64), Buffer.from([0x01])]);
    return Buffer.concat([
      Buffer.from([derPlusType.length]),
      derPlusType,
      Buffer.from([pub33.length]),
      pub33,
    ]);
  });

  const finalInParts = [encodeVarInt(normInputs.length)];
  for (let i = 0; i < normInputs.length; i++) {
    const cur = normInputs[i];
    const sigBuf = scriptSigs[i];
    finalInParts.push(cur.txidInternal, u32LE(cur.vout), encodeVarInt(sigBuf.length), sigBuf, u32LE(cur.sequence));
  }

  const raw = Buffer.concat([
    u32LE(ZCASH_V4_HEADER),
    u32LE(ZCASH_SAPLING_VERSION_GROUP_ID),
    ...finalInParts,
    encodeVarInt(outBufs.length),
    ...outBufs,
    u32LE(locktime),
    u32LE(expiryHeight),
    u64LE(0n), // valueBalance
    Buffer.from([0x00, 0x00, 0x00]), // nShieldedSpend=0, nShieldedOutput=0, nJoinSplit=0
  ]);
  const txid = Buffer.from(sha256d(raw)).reverse().toString('hex');
  return { raw, rawHex: raw.toString('hex'), txid };
}

function parseRawZcashTransparentTx(rawHexOrBuf) {
  const buf = Buffer.isBuffer(rawHexOrBuf) ? rawHexOrBuf : Buffer.from(rawHexOrBuf, 'hex');
  if (buf.length < 16) throw new Error('Raw Zcash transaction too short');
  const header = buf.readUInt32LE(0);
  const isOverwintered = (header & 0x80000000) !== 0;
  if (!isOverwintered) {
    return parseRawBitcoinTx(buf);
  }
  const version = header & 0x7fffffff;
  if (version === 5) {
    // ZIP-225 NU5 v5 transparent parsing
    let off = 4;
    const versionGroupId = buf.readUInt32LE(off);
    off += 4;
    if (versionGroupId !== 0x26a7270a) {
      throw new Error(`Unsupported Zcash v5 versionGroupId: 0x${versionGroupId.toString(16)}`);
    }
    const consensusBranchId = buf.readUInt32LE(off);
    off += 4;
    const locktime = buf.readUInt32LE(off);
    off += 4;
    const expiryHeight = buf.readUInt32LE(off);
    off += 4;
    const inCount = readVarInt(buf, off);
    off += inCount.size;
    const inputs = [];
    for (let i = 0n; i < inCount.value; i++) {
      const prevTxid = Buffer.from(buf.subarray(off, off + 32)).reverse().toString('hex');
      off += 32;
      const vout = buf.readUInt32LE(off);
      off += 4;
      const scriptLen = readVarInt(buf, off);
      off += scriptLen.size;
      const scriptSig = buf.subarray(off, off + Number(scriptLen.value));
      off += Number(scriptLen.value);
      const sequence = buf.readUInt32LE(off);
      off += 4;
      inputs.push({ txid: prevTxid, vout, scriptSigHex: scriptSig.toString('hex'), sequence });
    }
    const outCount = readVarInt(buf, off);
    off += outCount.size;
    const outputs = [];
    const opReturns = [];
    for (let i = 0n; i < outCount.value; i++) {
      const valueSats = buf.readBigUInt64LE(off);
      off += 8;
      const spkLen = readVarInt(buf, off);
      off += spkLen.size;
      const scriptPubKey = buf.subarray(off, off + Number(spkLen.value));
      off += Number(spkLen.value);
      const opRet = extractOpReturnPayload(scriptPubKey);
      if (opRet) opReturns.push(opRet);
      outputs.push({
        vout: Number(i),
        valueSats,
        scriptPubKey,
        scriptPubKeyHex: scriptPubKey.toString('hex'),
      });
    }
    const txid = Buffer.from(sha256d(buf)).reverse().toString('hex');
    return {
      version: 5,
      isOverwintered: true,
      versionGroupId,
      consensusBranchId,
      inputs,
      outputs,
      opReturns,
      locktime,
      expiryHeight,
      txid,
    };
  }
  if (version !== 4) {
    throw new Error(`Unsupported Overwintered Zcash tx version: ${version}`);
  }
  let offset = 4;
  const versionGroupId = buf.readUInt32LE(offset);
  offset += 4;
  if (versionGroupId !== ZCASH_SAPLING_VERSION_GROUP_ID) {
    throw new Error(`Unsupported Zcash versionGroupId: 0x${versionGroupId.toString(16)}`);
  }

  const inCount = readVarInt(buf, offset);
  offset += inCount.size;
  const inputs = [];
  for (let i = 0n; i < inCount.value; i++) {
    const prevTxid = Buffer.from(buf.subarray(offset, offset + 32)).reverse().toString('hex');
    offset += 32;
    const vout = buf.readUInt32LE(offset);
    offset += 4;
    const scriptLen = readVarInt(buf, offset);
    offset += scriptLen.size;
    const scriptSig = buf.subarray(offset, offset + Number(scriptLen.value));
    offset += Number(scriptLen.value);
    const sequence = buf.readUInt32LE(offset);
    offset += 4;
    inputs.push({ txid: prevTxid, vout, scriptSigHex: scriptSig.toString('hex'), sequence });
  }

  const outCount = readVarInt(buf, offset);
  offset += outCount.size;
  const outputs = [];
  const opReturns = [];
  for (let i = 0n; i < outCount.value; i++) {
    const valueSats = buf.readBigUInt64LE(offset);
    offset += 8;
    const spkLen = readVarInt(buf, offset);
    offset += spkLen.size;
    const scriptPubKey = buf.subarray(offset, offset + Number(spkLen.value));
    offset += Number(spkLen.value);
    const opRet = extractOpReturnPayload(scriptPubKey);
    if (opRet) opReturns.push(opRet);
    outputs.push({
      vout: Number(i),
      valueSats,
      scriptPubKey,
      scriptPubKeyHex: scriptPubKey.toString('hex'),
    });
  }

  const locktime = buf.readUInt32LE(offset);
  offset += 4;
  const expiryHeight = buf.readUInt32LE(offset);
  offset += 4;
  const txid = Buffer.from(sha256d(buf)).reverse().toString('hex');

  return {
    version,
    isOverwintered: true,
    versionGroupId,
    inputs,
    outputs,
    opReturns,
    locktime,
    expiryHeight,
    txid,
  };
}

module.exports = {
  ZCASH_V4_HEADER,
  ZCASH_SAPLING_VERSION_GROUP_ID,
  ZCASH_DEFAULT_CONSENSUS_BRANCH_ID,
  encodeBase58,
  decodeBase58,
  encodeBase58Check,
  decodeBase58Check,
  encodeBech32Generic,
  decodeBech32Generic,
  encodeDerSignatureFromCompact64,
  isValidDashAddress,
  dashScriptPubKeyFromAddress,
  deriveDashSingleKeyWallet,
  signSingleKeyDashTx,
  isValidDogecoinAddress,
  dogecoinScriptPubKeyFromAddress,
  deriveDogecoinSingleKeyWallet,
  signSingleKeyDogecoinTx,
  isValidZcashAddress,
  zcashScriptPubKeyFromAddress,
  deriveZcashTransparentWallet,
  signSingleKeyZcashTransparentTx,
  parseRawZcashTransparentTx,
  buildOpReturnScript,
};
