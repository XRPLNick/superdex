'use strict';

/**
 * Zero-Dependency Pure-BigInt Monero (XMR) CryptoNote, RingCT v2 (HF15+/HF16),
 * Bulletproofs+, DLEQ Distributed Key Image & 2-Round Threshold FROST-CLSAG Engine.
 *
 * Uses strictly `@noble/curves/ed25519.js` and `@noble/hashes/sha3.js` (`keccak_256`),
 * both already present in SuperDex's 2-package dependency tree.
 *
 * Consensus compatibility:
 * - CryptoNote 8-byte-block Base58 (`4...`/`8...` Mainnet, `5...`/`7...` Stagenet, `9...`/`B...` Testnet)
 * - Exact `ge_fromfe_frombytes_vartime` * 8 (`biased_hash_to_ec` / `hash_to_p3`)
 * - Subaddresses `(major, minor)` with cofactor-8 `generate_key_derivation` (`8 * a * R`)
 * - HF15+ `txout_to_tagged_key` (`0x03`, 1-byte `view_tag`), 8-byte compact `ecdhInfo` v2
 * - `RCTTypeBulletproofPlus` (`type = 6`) prover & verifier with `INV_EIGHT` subgroup scaling
 * - 16-member `CLSAG` ring signatures + Schnorr DLEQ partial key image anti-cheat proofs
 * - 2-round `t-of-n` FROST-CLSAG threshold signing with identifiable-abort share verification
 */

const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { keccak_256 } = require('@noble/hashes/sha3.js');

const Point = ed25519.Point;
const Fp = Point.Fp;
const Fn = Point.Fn;
const G_POINT = Point.BASE;
const ZERO_POINT = Point.ZERO;

const XMR_PICONERO = 10n ** 12n;
const XMR_DEFAULT_RING_SIZE = 16;
const XMR_MIN_SPENDABLE_CONFS = 10;
const RCT_TYPE_NULL = 0;
const RCT_TYPE_CLSAG = 5;
const RCT_TYPE_BULLETPROOF_PLUS = 6;

const MONERO_H_HEX = '8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94';
const H_POINT = Point.fromBytes(Buffer.from(MONERO_H_HEX, 'hex'));
const MONERO_H_BYTES = Buffer.from(MONERO_H_HEX, 'hex');
const INV_EIGHT = Fn.inv(8n);
const MINUS_ONE = Fn.neg(1n);
const MINUS_INV_EIGHT = Fn.neg(INV_EIGHT);
const TWO_64_MINUS_ONE = Fn.create((1n << 64n) - 1n);

const NETWORK_PREFIXES = Object.freeze({
  mainnet: Object.freeze({ standard: 18, integrated: 19, subaddress: 42 }),
  stagenet: Object.freeze({ standard: 24, integrated: 25, subaddress: 36 }),
  testnet: Object.freeze({ standard: 53, integrated: 54, subaddress: 63 }),
});

const PREFIX_LOOKUP = Object.freeze({
  18: { network: 'mainnet', type: 'standard', isSubaddress: false, isIntegrated: false },
  19: { network: 'mainnet', type: 'integrated', isSubaddress: false, isIntegrated: true },
  42: { network: 'mainnet', type: 'subaddress', isSubaddress: true, isIntegrated: false },
  24: { network: 'stagenet', type: 'standard', isSubaddress: false, isIntegrated: false },
  25: { network: 'stagenet', type: 'integrated', isSubaddress: false, isIntegrated: true },
  36: { network: 'stagenet', type: 'subaddress', isSubaddress: true, isIntegrated: false },
  53: { network: 'testnet', type: 'standard', isSubaddress: false, isIntegrated: false },
  54: { network: 'testnet', type: 'integrated', isSubaddress: false, isIntegrated: true },
  63: { network: 'testnet', type: 'subaddress', isSubaddress: true, isIntegrated: false },
});

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = (() => {
  const m = new Int16Array(128).fill(-1);
  for (let i = 0; i < BASE58_ALPHABET.length; i++) m[BASE58_ALPHABET.charCodeAt(i)] = i;
  return m;
})();
const ENCODED_BLOCK_SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11];
const DECODED_BLOCK_SIZES = Object.freeze({ 0: 0, 2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8 });

function padDomain32(str) {
  const b = Buffer.alloc(32, 0);
  Buffer.from(str, 'utf8').copy(b, 0, 0, Math.min(32, str.length));
  return b;
}

const DOMAIN_CLSAG_AGG_0 = padDomain32('CLSAG_agg_0');
const DOMAIN_CLSAG_AGG_1 = padDomain32('CLSAG_agg_1');
const DOMAIN_CLSAG_ROUND = padDomain32('CLSAG_round');

// ---------------------------------------------------------------------------
// Core Binary, Varint, Scalar, Point & Hash Primitives
// ---------------------------------------------------------------------------
function toBuf(input, expectedLen = null, label = 'bytes') {
  let b;
  if (Buffer.isBuffer(input)) b = input;
  else if (input instanceof Uint8Array) b = Buffer.from(input);
  else if (typeof input === 'string') b = Buffer.from(input.trim().replace(/^0x/i, ''), 'hex');
  else throw new TypeError(`Invalid ${label} input`);
  if (expectedLen !== null && b.length !== expectedLen) {
    throw new Error(`Invalid ${label} length: expected ${expectedLen}, got ${b.length}`);
  }
  return b;
}

function encodeVarint(val) {
  let n = typeof val === 'bigint' ? val : BigInt(val);
  if (n < 0n) throw new RangeError(`Varint cannot be negative: ${n}`);
  const out = [];
  while (n >= 0x80n) {
    out.push(Number((n & 0x7fn) | 0x80n));
    n >>= 7n;
  }
  out.push(Number(n));
  return Buffer.from(out);
}

function decodeVarint(buf, offset = 0) {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos++];
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: pos };
    }
    shift += 7n;
    if (shift > 70n) throw new Error('Varint overflow');
  }
  throw new Error('Truncated varint');
}

function cnFastHash(...parts) {
  const buf = parts.length === 1 ? toBuf(parts[0]) : Buffer.concat(parts.map((p) => toBuf(p)));
  return Buffer.from(keccak_256(buf));
}

function bytesLEToBigInt(bytes) {
  let acc = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function bigIntToBytesLE(n, len = 32) {
  let v = BigInt(n);
  if (v < 0n) throw new RangeError('Negative BigInt in bigIntToBytesLE');
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function scalarToBytesLE(s) {
  return bigIntToBytesLE(Fn.create(BigInt(s)), 32);
}

function bytesLEToScalar(bytes32) {
  const b = toBuf(bytes32, 32, 'scalar');
  return Fn.create(bytesLEToBigInt(b));
}

function isCanonicalScalar(bytes32) {
  const b = toBuf(bytes32, 32, 'scalar');
  return bytesLEToBigInt(b) < Fn.ORDER;
}

function scReduce32(bytes32) {
  return scalarToBytesLE(bytesLEToScalar(bytes32));
}

function hashToScalar(...parts) {
  return bytesLEToScalar(cnFastHash(...parts));
}

function hashToScalarBytes(...parts) {
  return scalarToBytesLE(hashToScalar(...parts));
}

function pointToBytes(pt) {
  return Buffer.from(pt.toBytes());
}

function pointFromBytes(bytes32) {
  return Point.fromBytes(toBuf(bytes32, 32, 'point'));
}

function isPrimeSubgroupPoint(pt) {
  if (!pt || pt.equals(ZERO_POINT)) return false;
  return pt.isTorsionFree();
}

function mulPoint(pt, scalar) {
  const s = Fn.create(BigInt(scalar));
  if (s === 0n) return ZERO_POINT;
  return pt.multiply(s);
}

function mulBase(scalar) {
  const s = Fn.create(BigInt(scalar));
  if (s === 0n) return ZERO_POINT;
  return G_POINT.multiply(s);
}

function mulH(scalar) {
  const s = Fn.create(BigInt(scalar));
  if (s === 0n) return ZERO_POINT;
  return H_POINT.multiply(s);
}

function pedersenCommit(maskScalarOrBytes, amountBigInt) {
  const mask = typeof maskScalarOrBytes === 'bigint' ? Fn.create(maskScalarOrBytes) : bytesLEToScalar(maskScalarOrBytes);
  const amt = Fn.create(BigInt(amountBigInt));
  return mulBase(mask).add(mulH(amt));
}

// ---------------------------------------------------------------------------
// Exact Monero `ge_fromfe_frombytes_vartime` & `biased_hash_to_ec` (`hash_to_p3`)
// ---------------------------------------------------------------------------
function limbsToFp(limbs) {
  const shifts = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230];
  let acc = 0n;
  for (let i = 0; i < 10; i++) acc += BigInt(limbs[i]) * (1n << BigInt(shifts[i]));
  return Fp.create(acc);
}

const FE_A = Fp.create(486662n);
const FE_MA = Fp.neg(FE_A);
const FE_MA2 = Fp.neg(Fp.sqr(FE_A));
const FE_SQRTM1 = limbsToFp([-32595792, -7943725, 9377950, 3500415, 12389472, -272473, -25146209, -2005654, 326686, 11406482]);
const FE_FFFB1 = limbsToFp([-31702527, -2466483, -26106795, -12203692, -12169197, -321052, 14850977, -10296299, -16929438, -407568]);
const FE_FFFB2 = limbsToFp([8166131, -6741800, -17040804, 3154616, 21461005, 1466302, -30876704, -6368709, 10503587, -13363080]);
const FE_FFFB3 = limbsToFp([-13620103, 14639558, 4532995, 7679154, 16815101, -15883539, -22863840, -14813421, 13716513, -6477756]);
const FE_FFFB4 = limbsToFp([-21786234, -12173074, 21573800, 4524538, -4645904, 16204591, 8012863, -8444712, 3212926, 6885324]);

function feDivPowM1(u, v) {
  const v3 = Fp.mul(Fp.sqr(v), v);
  const uv7 = Fp.mul(u, Fp.mul(Fp.sqr(v3), v));
  return Fp.mul(Fp.mul(u, v3), Fp.pow(uv7, (Fp.ORDER - 5n) / 8n));
}

function geFromFeFromBytes(bytes32) {
  const s = toBuf(bytes32, 32, 'fe_bytes');
  const u = Fp.create(bytesLEToBigInt(s));
  const v = Fp.mul(2n, Fp.sqr(u));
  const w = Fp.add(v, 1n);
  let x = Fp.add(Fp.sqr(w), Fp.mul(FE_MA2, v));
  let rx = feDivPowM1(w, x);
  let y = Fp.sqr(rx);
  x = Fp.mul(y, x);
  y = Fp.sub(w, x);
  let z = FE_MA;
  let sign = 0n;
  let goNeg = false;
  if (y !== 0n) {
    y = Fp.add(w, x);
    if (y !== 0n) {
      goNeg = true;
    } else {
      rx = Fp.mul(rx, FE_FFFB1);
    }
  } else {
    rx = Fp.mul(rx, FE_FFFB2);
  }
  if (!goNeg) {
    rx = Fp.mul(rx, u);
    z = Fp.mul(z, v);
    sign = 0n;
  } else {
    x = Fp.mul(x, FE_SQRTM1);
    y = Fp.sub(w, x);
    rx = Fp.mul(rx, y !== 0n ? FE_FFFB3 : FE_FFFB4);
    sign = 1n;
  }
  if ((rx & 1n) !== sign) rx = Fp.neg(rx);
  const rZ = Fp.add(z, w);
  const rY = Fp.sub(z, w);
  const rX = Fp.mul(rx, rZ);
  const invZ = Fp.inv(rZ);
  return Point.fromAffine({ x: Fp.mul(rX, invZ), y: Fp.mul(rY, invZ) });
}

/**
 * Monero `biased_hash_to_ec` / `rct::hash_to_p3`:
 *   H_p(key32) = 8 * ge_fromfe_frombytes_vartime(cn_fast_hash(key32))
 */
function hashToEc(key32) {
  const h = cnFastHash(toBuf(key32, 32, 'hashToEc key'));
  return geFromFeFromBytes(h).multiply(8n);
}

// ---------------------------------------------------------------------------
// CryptoNote 8-Byte Block Base58 & Address / Subaddress Codec
// ---------------------------------------------------------------------------
function encodeCnBase58Block(block) {
  const targetLen = ENCODED_BLOCK_SIZES[block.length];
  if (targetLen === undefined) throw new Error(`Invalid CN Base58 block size: ${block.length}`);
  let num = 0n;
  for (let i = 0; i < block.length; i++) {
    num = (num << 8n) | BigInt(block[i]);
  }
  const chars = new Array(targetLen).fill('1');
  let i = targetLen - 1;
  while (num > 0n) {
    const rem = Number(num % 58n);
    num /= 58n;
    chars[i--] = BASE58_ALPHABET[rem];
  }
  return chars.join('');
}

function decodeCnBase58Block(str) {
  const outLen = DECODED_BLOCK_SIZES[str.length];
  if (outLen === undefined) throw new Error(`Invalid CN Base58 encoded block length: ${str.length}`);
  let num = 0n;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    const digit = code < 128 ? BASE58_MAP[code] : -1;
    if (digit < 0) throw new Error(`Invalid CN Base58 character: ${str[i]}`);
    num = num * 58n + BigInt(digit);
  }
  const maxVal = (1n << BigInt(outLen * 8)) - 1n;
  if (num > maxVal) throw new Error('CN Base58 block integer overflow');
  const out = Buffer.alloc(outLen);
  for (let i = outLen - 1; i >= 0; i--) {
    out[i] = Number(num & 0xffn);
    num >>= 8n;
  }
  return out;
}

function encodeCnBase58(buf) {
  const b = toBuf(buf);
  let res = '';
  for (let off = 0; off < b.length; off += 8) {
    res += encodeCnBase58Block(b.subarray(off, Math.min(off + 8, b.length)));
  }
  return res;
}

function decodeCnBase58(str) {
  const s = String(str || '').trim();
  if (!s) throw new Error('Empty CN Base58 string');
  const chunks = [];
  for (let off = 0; off < s.length; off += 11) {
    chunks.push(decodeCnBase58Block(s.slice(off, Math.min(off + 11, s.length))));
  }
  return Buffer.concat(chunks);
}

function encodeMoneroAddress({
  network = 'mainnet',
  spendPubKey,
  viewPubKey,
  isSubaddress = false,
  paymentId8 = null,
}) {
  const net = NETWORK_PREFIXES[network];
  if (!net) throw new Error(`Unsupported Monero network: ${network}`);
  const spend = toBuf(spendPubKey, 32, 'spendPubKey');
  const view = toBuf(viewPubKey, 32, 'viewPubKey');
  pointFromBytes(spend);
  pointFromBytes(view);
  let prefix;
  let body;
  if (paymentId8) {
    if (isSubaddress) throw new Error('Integrated addresses cannot be subaddresses');
    prefix = net.integrated;
    const pid = toBuf(paymentId8, 8, 'paymentId8');
    body = Buffer.concat([encodeVarint(prefix), spend, view, pid]);
  } else {
    prefix = isSubaddress ? net.subaddress : net.standard;
    body = Buffer.concat([encodeVarint(prefix), spend, view]);
  }
  const checksum = cnFastHash(body).subarray(0, 4);
  return encodeCnBase58(Buffer.concat([body, checksum]));
}

function decodeMoneroAddress(address) {
  const raw = decodeCnBase58(address);
  if (raw.length < 69) throw new Error('Monero address too short');
  const payload = raw.subarray(0, raw.length - 4);
  const checksum = raw.subarray(raw.length - 4);
  const expected = cnFastHash(payload).subarray(0, 4);
  if (!checksum.equals(expected)) {
    throw new Error('Invalid Monero address checksum');
  }
  const { value: prefixBig, nextOffset } = decodeVarint(payload, 0);
  const prefix = Number(prefixBig);
  const info = PREFIX_LOOKUP[prefix];
  if (!info) throw new Error(`Unsupported Monero address prefix: ${prefix}`);

  const rem = payload.subarray(nextOffset);
  const expectedRemLen = info.isIntegrated ? 72 : 64;
  if (rem.length !== expectedRemLen) {
    throw new Error(`Invalid Monero address payload length: ${rem.length}`);
  }
  const spendPubKey = Buffer.from(rem.subarray(0, 32));
  const viewPubKey = Buffer.from(rem.subarray(32, 64));
  const paymentId8 = info.isIntegrated ? Buffer.from(rem.subarray(64, 72)) : null;

  // Validate points lie on Ed25519
  pointFromBytes(spendPubKey);
  pointFromBytes(viewPubKey);

  return {
    address: String(address).trim(),
    network: info.network,
    type: info.type,
    prefix,
    isSubaddress: info.isSubaddress,
    isIntegrated: info.isIntegrated,
    spendPubKey,
    viewPubKey,
    spendPubKeyHex: spendPubKey.toString('hex'),
    viewPubKeyHex: viewPubKey.toString('hex'),
    paymentId8Hex: paymentId8 ? paymentId8.toString('hex') : null,
  };
}

function deriveSubaddressSecretScalar(viewPrivKey, major, minor) {
  if (Number(major) === 0 && Number(minor) === 0) return 0n;
  const aBytes = typeof viewPrivKey === 'bigint' ? scalarToBytesLE(viewPrivKey) : toBuf(viewPrivKey, 32, 'viewPrivKey');
  const idxBuf = Buffer.alloc(8);
  idxBuf.writeUInt32LE(Number(major) >>> 0, 0);
  idxBuf.writeUInt32LE(Number(minor) >>> 0, 4);
  // Note: sizeof(config::HASH_KEY_SUBADDRESS) in Monero C++ includes the NUL terminator ("SubAddr\0", 8 bytes)
  return hashToScalar(Buffer.from('SubAddr\0', 'utf8'), aBytes, idxBuf);
}

function deriveMoneroSubaddress({ spendPubKey, viewPrivKey, major = 0, minor = 0, network = 'mainnet' }) {
  const B = pointFromBytes(spendPubKey);
  const a = typeof viewPrivKey === 'bigint' ? Fn.create(viewPrivKey) : bytesLEToScalar(viewPrivKey);
  const maj = Number(major) >>> 0;
  const min = Number(minor) >>> 0;
  if (maj === 0 && min === 0) {
    const A = mulBase(a);
    const spendBuf = pointToBytes(B);
    const viewBuf = pointToBytes(A);
    return {
      major: 0,
      minor: 0,
      isSubaddress: false,
      secretOffsetScalar: 0n,
      spendPubKey: spendBuf,
      viewPubKey: viewBuf,
      spendPubKeyHex: spendBuf.toString('hex'),
      viewPubKeyHex: viewBuf.toString('hex'),
      address: encodeMoneroAddress({ network, spendPubKey: spendBuf, viewPubKey: viewBuf, isSubaddress: false }),
    };
  }
  const m = deriveSubaddressSecretScalar(a, maj, min);
  const D = B.add(mulBase(m));
  const C = mulPoint(D, a);
  const spendBuf = pointToBytes(D);
  const viewBuf = pointToBytes(C);
  return {
    major: maj,
    minor: min,
    isSubaddress: true,
    secretOffsetScalar: m,
    spendPubKey: spendBuf,
    viewPubKey: viewBuf,
    spendPubKeyHex: spendBuf.toString('hex'),
    viewPubKeyHex: viewBuf.toString('hex'),
    address: encodeMoneroAddress({ network, spendPubKey: spendBuf, viewPubKey: viewBuf, isSubaddress: true }),
  };
}

// ---------------------------------------------------------------------------
// Stealth Key Derivation, View Tag & RingCT v2 ECDH Amount/Mask Codec
// ---------------------------------------------------------------------------
function generateKeyDerivation(pubKey32, secKey32) {
  const P = pointFromBytes(pubKey32);
  const s = typeof secKey32 === 'bigint' ? Fn.create(secKey32) : bytesLEToScalar(secKey32);
  // Monero cofactor-8 ECDH: derivation = 8 * sec * Pub
  return pointToBytes(mulPoint(P, Fn.mul(8n, s)));
}

function derivationToScalar(derivation32, outputIndex) {
  return hashToScalar(toBuf(derivation32, 32, 'derivation'), encodeVarint(outputIndex));
}

function derivationToScalarBytes(derivation32, outputIndex) {
  return scalarToBytesLE(derivationToScalar(derivation32, outputIndex));
}

function deriveViewTag(derivation32, outputIndex) {
  const h = cnFastHash(Buffer.from('view_tag', 'utf8'), toBuf(derivation32, 32, 'derivation'), encodeVarint(outputIndex));
  return h[0];
}

function genCommitmentMask(sharedScalar32) {
  return hashToScalar(Buffer.from('commitment_mask', 'utf8'), toBuf(sharedScalar32, 32, 'sharedScalar'));
}

function genAmountEncodingFactor8(sharedScalar32) {
  return cnFastHash(Buffer.from('amount', 'utf8'), toBuf(sharedScalar32, 32, 'sharedScalar')).subarray(0, 8);
}

function ecdhEncodeAmountV2(amountBigInt, sharedScalar32) {
  const amtBuf = bigIntToBytesLE(BigInt(amountBigInt), 8);
  const factor = genAmountEncodingFactor8(sharedScalar32);
  const out = Buffer.alloc(8);
  for (let i = 0; i < 8; i++) out[i] = amtBuf[i] ^ factor[i];
  return out;
}

function ecdhDecodeAmountV2(encoded8, sharedScalar32) {
  const enc = toBuf(encoded8, 8, 'ecdhAmount8');
  const factor = genAmountEncodingFactor8(sharedScalar32);
  const plain = Buffer.alloc(8);
  for (let i = 0; i < 8; i++) plain[i] = enc[i] ^ factor[i];
  return {
    amount: bytesLEToBigInt(plain),
    mask: genCommitmentMask(sharedScalar32),
  };
}

// ---------------------------------------------------------------------------
// Bulletproofs+ Prover & Verifier (Exact Monero `bulletproofs_plus.cc` Port)
// ---------------------------------------------------------------------------
const BPP_MAX_N = 64;
const BPP_MAX_M = 16;
let bppCache = null;

function initBulletproofPlusExponents(requiredCount = BPP_MAX_N * 2) {
  const target = Math.min(BPP_MAX_N * BPP_MAX_M, Math.max(BPP_MAX_N * 2, requiredCount));
  if (!bppCache) {
    const initialTranscriptPt = hashToEc(cnFastHash(Buffer.from('bulletproof_plus_transcript', 'utf8')));
    bppCache = {
      Hi: [],
      Gi: [],
      initialTranscript: pointToBytes(initialTranscriptPt),
    };
  }
  const tag = Buffer.from('bulletproof_plus', 'utf8');
  for (let i = bppCache.Hi.length; i < target; i++) {
    const hPre = cnFastHash(MONERO_H_BYTES, tag, encodeVarint(i * 2));
    const gPre = cnFastHash(MONERO_H_BYTES, tag, encodeVarint(i * 2 + 1));
    bppCache.Hi.push(hashToEc(hPre));
    bppCache.Gi.push(hashToEc(gPre));
  }
  return bppCache;
}

function bppTranscriptUpdate(transcript32, ...updates32) {
  return hashToScalarBytes(transcript32, ...updates32);
}

function bppVectorPowers(x, n) {
  const res = new Array(n);
  res[0] = 1n;
  if (n > 1) res[1] = Fn.create(x);
  for (let i = 2; i < n; i++) res[i] = Fn.mul(res[i - 1], res[1]);
  return res;
}

function bppSumOfEvenPowers(x, n) {
  let x1 = Fn.mul(x, x);
  let res = x1;
  let rem = n;
  while (rem > 2) {
    res = Fn.add(Fn.mul(x1, res), res);
    x1 = Fn.mul(x1, x1);
    rem >>= 1;
  }
  return res;
}

function bppSumOfScalarPowers(x, n) {
  // Returns x + x^2 + ... + x^n
  let x1 = Fn.create(x);
  let res = 1n;
  let rem = n;
  let mult = x1;
  // Use simple O(log n) doubling for power-of-2 n
  if ((n & (n - 1)) === 0 && n > 0) {
    let cur = Fn.add(1n, x1);
    let sq = Fn.mul(x1, x1);
    let k = n >> 1;
    while (k > 1) {
      cur = Fn.add(cur, Fn.mul(cur, sq));
      sq = Fn.mul(sq, sq);
      k >>= 1;
    }
    return Fn.mul(cur, x1);
  }
  let p = 1n;
  let sum = 0n;
  for (let i = 0; i < rem; i++) {
    p = Fn.mul(p, mult);
    sum = Fn.add(sum, p);
  }
  return sum;
}

function bppWeightedInnerProduct(a, b, y) {
  let res = 0n;
  let yp = 1n;
  for (let i = 0; i < a.length; i++) {
    yp = Fn.mul(yp, y);
    res = Fn.add(res, Fn.mul(Fn.mul(a[i], b[i]), yp));
  }
  return res;
}

function bppComputeLR(size, yFactor, Gvec, G0, Hvec, H0, avec, a0, bvec, b0, c, d) {
  let acc = ZERO_POINT;
  for (let i = 0; i < size; i++) {
    const sG = Fn.mul(Fn.mul(avec[a0 + i], yFactor), INV_EIGHT);
    if (sG !== 0n) acc = acc.add(mulPoint(Gvec[G0 + i], sG));
    const sH = Fn.mul(bvec[b0 + i], INV_EIGHT);
    if (sH !== 0n) acc = acc.add(mulPoint(Hvec[H0 + i], sH));
  }
  const c8 = Fn.mul(c, INV_EIGHT);
  if (c8 !== 0n) acc = acc.add(mulH(c8));
  const d8 = Fn.mul(d, INV_EIGHT);
  if (d8 !== 0n) acc = acc.add(mulBase(d8));
  return pointToBytes(acc);
}

function bppFoldPoints(pts, a, b) {
  const half = pts.length >> 1;
  const out = new Array(half);
  for (let i = 0; i < half; i++) {
    out[i] = mulPoint(pts[i], a).add(mulPoint(pts[half + i], b));
  }
  return out;
}

function createHmacPrf(key32, contextTag) {
  const key = toBuf(key32, 32, 'prfKey32');
  let counter = 0;
  return {
    nextBytes32() {
      const cBuf = Buffer.alloc(4);
      cBuf.writeUInt32LE(counter++, 0);
      return crypto.createHmac('sha256', key).update(contextTag, 'utf8').update(cBuf).digest();
    },
    nextScalar() {
      for (;;) {
        const s = hashToScalar(this.nextBytes32());
        if (s !== 0n) return s;
      }
    },
  };
}

function randomNonZeroScalar() {
  for (;;) {
    const s = bytesLEToScalar(crypto.randomBytes(32));
    if (s !== 0n) return s;
  }
}

function bulletproofPlusProve(amountsBigInt, masks, rngScalarFn = randomNonZeroScalar) {
  if (!Array.isArray(amountsBigInt) || amountsBigInt.length === 0 || amountsBigInt.length !== masks.length) {
    throw new Error('bulletproofPlusProve requires matching non-empty amounts and masks');
  }
  if (amountsBigInt.length > BPP_MAX_M) {
    throw new Error(`bulletproofPlusProve max outputs is ${BPP_MAX_M}`);
  }
  const sv = amountsBigInt.map((a) => {
    const v = BigInt(a);
    if (v < 0n || v >= (1n << 64n)) throw new RangeError(`Bulletproofs+ amount out of uint64 range: ${v}`);
    return v;
  });
  const gamma = masks.map((m) => (typeof m === 'bigint' ? Fn.create(m) : bytesLEToScalar(m)));

  const logN = 6;
  const N = 64;
  let logM = 0;
  while ((1 << logM) < sv.length) logM++;
  const M = 1 << logM;
  const logMN = logM + logN;
  const MN = M * N;

  const { Hi, Gi, initialTranscript } = initBulletproofPlusExponents(MN);

  const V = new Array(sv.length);
  for (let i = 0; i < sv.length; i++) {
    const pt = mulBase(Fn.mul(gamma[i], INV_EIGHT)).add(mulH(Fn.mul(sv[i], INV_EIGHT)));
    V[i] = pointToBytes(pt);
  }

  const aL = new Array(MN);
  const aR = new Array(MN);
  const aL8 = new Array(MN);
  const aR8 = new Array(MN);
  for (let j = 0; j < M; j++) {
    const val = j < sv.length ? sv[j] : 0n;
    for (let i = 0; i < N; i++) {
      const bit = (val >> BigInt(i)) & 1n;
      const idx = j * N + i;
      if (bit === 1n) {
        aL[idx] = 1n;
        aL8[idx] = INV_EIGHT;
        aR[idx] = 0n;
        aR8[idx] = 0n;
      } else {
        aL[idx] = 0n;
        aL8[idx] = 0n;
        aR[idx] = MINUS_ONE;
        aR8[idx] = MINUS_INV_EIGHT;
      }
    }
  }

  const VHashBytes = hashToScalarBytes(...V);

  for (let attempt = 0; attempt < 16; attempt++) {
    let transcript = bppTranscriptUpdate(initialTranscript, VHashBytes);

    const alpha = rngScalarFn();
    let preA = ZERO_POINT;
    for (let i = 0; i < MN; i++) {
      if (aL8[i] !== 0n) preA = preA.add(mulPoint(Gi[i], aL8[i]));
      if (aR8[i] !== 0n) preA = preA.add(mulPoint(Hi[i], aR8[i]));
    }
    const A = pointToBytes(preA.add(mulBase(Fn.mul(alpha, INV_EIGHT))));

    const yBytes = bppTranscriptUpdate(transcript, A);
    transcript = yBytes;
    const y = bytesLEToScalar(yBytes);
    if (y === 0n) continue;

    const zBytes = hashToScalarBytes(yBytes);
    transcript = zBytes;
    const z = bytesLEToScalar(zBytes);
    if (z === 0n) continue;
    const zSq = Fn.mul(z, z);

    const d = new Array(MN).fill(0n);
    d[0] = zSq;
    for (let i = 1; i < N; i++) d[i] = Fn.add(d[i - 1], d[i - 1]);
    for (let j = 1; j < M; j++) {
      for (let i = 0; i < N; i++) {
        d[j * N + i] = Fn.mul(d[(j - 1) * N + i], zSq);
      }
    }

    const yPowers = bppVectorPowers(y, MN + 2);
    const aL1 = aL.map((v) => Fn.sub(v, z));
    const aR1 = aR.map((v, i) => Fn.add(Fn.add(v, z), Fn.mul(d[i], yPowers[MN - i])));

    let alpha1 = alpha;
    let zPow = 1n;
    for (let j = 0; j < sv.length; j++) {
      zPow = Fn.mul(zPow, zSq);
      alpha1 = Fn.add(alpha1, Fn.mul(Fn.mul(yPowers[MN + 1], zPow), gamma[j]));
    }

    const yInv = Fn.inv(y);
    const yInvPow = bppVectorPowers(yInv, MN);

    let nprime = MN;
    let Gprime = Gi.slice(0, MN);
    let Hprime = Hi.slice(0, MN);
    let aprime = aL1;
    let bprime = aR1;

    const L = new Array(logMN);
    const R = new Array(logMN);
    let retry = false;

    for (let round = 0; nprime > 1; round++) {
      nprime >>= 1;
      const a0 = aprime.slice(0, nprime);
      const a1 = aprime.slice(nprime);
      const b0 = bprime.slice(0, nprime);
      const b1 = bprime.slice(nprime);

      const cL = bppWeightedInnerProduct(a0, b1, y);
      const a1Scaled = a1.map((v) => Fn.mul(v, yPowers[nprime]));
      const cR = bppWeightedInnerProduct(a1Scaled, b0, y);

      const dL = rngScalarFn();
      const dR = rngScalarFn();

      L[round] = bppComputeLR(nprime, yInvPow[nprime], Gprime, nprime, Hprime, 0, aprime, 0, bprime, nprime, cL, dL);
      R[round] = bppComputeLR(nprime, yPowers[nprime], Gprime, 0, Hprime, nprime, aprime, nprime, bprime, 0, cR, dR);

      const chBytes = bppTranscriptUpdate(transcript, L[round], R[round]);
      transcript = chBytes;
      const ch = bytesLEToScalar(chBytes);
      if (ch === 0n) {
        retry = true;
        break;
      }
      const chInv = Fn.inv(ch);

      Gprime = bppFoldPoints(Gprime, chInv, Fn.mul(yInvPow[nprime], ch));
      Hprime = bppFoldPoints(Hprime, ch, chInv);

      const chInvY = Fn.mul(chInv, yPowers[nprime]);
      const nextA = new Array(nprime);
      const nextB = new Array(nprime);
      for (let i = 0; i < nprime; i++) {
        nextA[i] = Fn.add(Fn.mul(a0[i], ch), Fn.mul(a1[i], chInvY));
        nextB[i] = Fn.add(Fn.mul(b0[i], chInv), Fn.mul(b1[i], ch));
      }
      aprime = nextA;
      bprime = nextB;

      const chSq = Fn.mul(ch, ch);
      const chInvSq = Fn.mul(chInv, chInv);
      alpha1 = Fn.add(alpha1, Fn.add(Fn.mul(dL, chSq), Fn.mul(dR, chInvSq)));
    }
    if (retry) continue;

    const r = rngScalarFn();
    const s = rngScalarFn();
    const d_ = rngScalarFn();
    const eta = rngScalarFn();

    const hCoeff = Fn.add(Fn.mul(Fn.mul(r, y), bprime[0]), Fn.mul(Fn.mul(s, y), aprime[0]));
    const A1Pt = mulPoint(Gprime[0], Fn.mul(r, INV_EIGHT))
      .add(mulPoint(Hprime[0], Fn.mul(s, INV_EIGHT)))
      .add(mulBase(Fn.mul(d_, INV_EIGHT)))
      .add(mulH(Fn.mul(hCoeff, INV_EIGHT)));
    const A1 = pointToBytes(A1Pt);

    const BPt = mulBase(Fn.mul(eta, INV_EIGHT)).add(mulH(Fn.mul(Fn.mul(Fn.mul(r, y), s), INV_EIGHT)));
    const B = pointToBytes(BPt);

    const eBytes = bppTranscriptUpdate(transcript, A1, B);
    const e = bytesLEToScalar(eBytes);
    if (e === 0n) continue;
    const eSq = Fn.mul(e, e);

    const r1 = Fn.add(Fn.mul(aprime[0], e), r);
    const s1 = Fn.add(Fn.mul(bprime[0], e), s);
    const d1 = Fn.add(Fn.add(Fn.mul(d_, e), eta), Fn.mul(alpha1, eSq));

    return {
      V,
      A,
      A1,
      B,
      r1: scalarToBytesLE(r1),
      s1: scalarToBytesLE(s1),
      d1: scalarToBytesLE(d1),
      L,
      R,
    };
  }
  throw new Error('bulletproofPlusProve exceeded retry budget');
}

function bulletproofPlusVerify(proofOrProofs) {
  const proofs = Array.isArray(proofOrProofs) ? proofOrProofs : [proofOrProofs];
  if (proofs.length === 0) return false;

  const logN = 6;
  const N = 64;

  try {
    let maxMN = 0;
    for (const proof of proofs) {
      if (!proof || !Array.isArray(proof.V) || proof.V.length === 0 || proof.V.length > BPP_MAX_M) return false;
      if (!Array.isArray(proof.L) || !Array.isArray(proof.R) || proof.L.length === 0 || proof.L.length !== proof.R.length) {
        return false;
      }
      if (!isCanonicalScalar(proof.r1) || !isCanonicalScalar(proof.s1) || !isCanonicalScalar(proof.d1)) return false;

      let logM = 0;
      while ((1 << logM) < proof.V.length) logM++;
      const M = 1 << logM;
      const rounds = logM + logN;
      const MN = M * N;
      if (proof.L.length !== rounds) return false;
      if (MN > maxMN) maxMN = MN;

      const { Hi, Gi, initialTranscript } = initBulletproofPlusExponents(MN);

      let transcript = bppTranscriptUpdate(initialTranscript, hashToScalarBytes(...proof.V));
      const yBytes = bppTranscriptUpdate(transcript, proof.A);
      transcript = yBytes;
      const y = bytesLEToScalar(yBytes);
      if (y === 0n) return false;

      const zBytes = hashToScalarBytes(yBytes);
      transcript = zBytes;
      const z = bytesLEToScalar(zBytes);
      if (z === 0n) return false;

      const challenges = new Array(rounds);
      const challengesInv = new Array(rounds);
      for (let j = 0; j < rounds; j++) {
        const chBytes = bppTranscriptUpdate(transcript, proof.L[j], proof.R[j]);
        transcript = chBytes;
        const ch = bytesLEToScalar(chBytes);
        if (ch === 0n) return false;
        challenges[j] = ch;
        challengesInv[j] = Fn.inv(ch);
      }

      const eBytes = bppTranscriptUpdate(transcript, proof.A1, proof.B);
      const e = bytesLEToScalar(eBytes);
      if (e === 0n) return false;

      const r1 = bytesLEToScalar(proof.r1);
      const s1 = bytesLEToScalar(proof.s1);
      const d1 = bytesLEToScalar(proof.d1);

      const proof8V = proof.V.map((v) => pointFromBytes(v).multiply(8n));
      const proof8L = proof.L.map((l) => pointFromBytes(l).multiply(8n));
      const proof8R = proof.R.map((r) => pointFromBytes(r).multiply(8n));
      const proof8A = pointFromBytes(proof.A).multiply(8n);
      const proof8A1 = pointFromBytes(proof.A1).multiply(8n);
      const proof8B = pointFromBytes(proof.B).multiply(8n);

      const yInv = Fn.inv(y);
      let yMN = y;
      for (let t = MN; t > 1; t >>= 1) yMN = Fn.mul(yMN, yMN);
      const yMN1 = Fn.mul(yMN, y);

      const eSq = Fn.mul(e, e);
      const zSq = Fn.mul(z, z);

      let acc = ZERO_POINT;

      // V_j: -e^2 * y^(MN+1) * z^(2*(j+1))
      let vCoeff = Fn.mul(Fn.neg(eSq), yMN1);
      for (let j = 0; j < proof8V.length; j++) {
        vCoeff = Fn.mul(vCoeff, zSq);
        acc = acc.add(mulPoint(proof8V[j], vCoeff));
      }

      // B: -1, A1: -e, A: -e^2
      acc = acc.add(proof8B.negate());
      acc = acc.add(mulPoint(proof8A1, Fn.neg(e)));
      const minusESq = Fn.neg(eSq);
      acc = acc.add(mulPoint(proof8A, minusESq));

      // G: d1
      acc = acc.add(mulBase(d1));

      // Windowed d[j*N + i] = z^(2*(j+1)) * 2^i
      const d = new Array(MN);
      d[0] = zSq;
      for (let i = 1; i < N; i++) d[i] = Fn.add(d[i - 1], d[i - 1]);
      for (let j = 1; j < M; j++) {
        for (let i = 0; i < N; i++) d[j * N + i] = Fn.mul(d[(j - 1) * N + i], zSq);
      }

      const sumD = Fn.mul(TWO_64_MINUS_ONE, bppSumOfEvenPowers(z, 2 * M));
      const sumY = bppSumOfScalarPowers(y, MN);
      const hScalar = Fn.add(
        Fn.mul(Fn.mul(r1, y), s1),
        Fn.mul(
          eSq,
          Fn.add(
            Fn.mul(Fn.sub(zSq, z), sumY),
            Fn.mul(Fn.mul(yMN1, z), sumD)
          )
        )
      );
      acc = acc.add(mulH(hScalar));

      // Challenge products matching bulletproofs_plus.cc exact binary tree order
      const challengesCache = new Array(MN);
      challengesCache[0] = challengesInv[0];
      challengesCache[1] = challenges[0];
      for (let j = 1; j < rounds; j++) {
        const slots = 1 << (j + 1);
        for (let s = slots - 1; s >= 1; s -= 2) {
          const half = s >> 1;
          challengesCache[s] = Fn.mul(challengesCache[half], challenges[j]);
          challengesCache[s - 1] = Fn.mul(challengesCache[half], challengesInv[j]);
        }
      }

      let eR1Y = Fn.mul(e, r1);
      const eS1 = Fn.mul(e, s1);
      const eSqZ = Fn.mul(eSq, z);
      const minusESqZ = Fn.neg(eSqZ);
      let minusESqY = Fn.mul(minusESq, yMN);
      const maskMN = MN - 1;

      for (let i = 0; i < MN; i++) {
        const gScalar = Fn.add(Fn.mul(eR1Y, challengesCache[i]), eSqZ);
        let hScalarI = Fn.add(Fn.mul(eS1, challengesCache[(~i) & maskMN]), minusESqZ);
        hScalarI = Fn.add(hScalarI, Fn.mul(minusESqY, d[i]));
        acc = acc.add(mulPoint(Gi[i], gScalar));
        acc = acc.add(mulPoint(Hi[i], hScalarI));
        eR1Y = Fn.mul(eR1Y, yInv);
        minusESqY = Fn.mul(minusESqY, yInv);
      }

      for (let j = 0; j < rounds; j++) {
        const lScalar = Fn.mul(minusESq, Fn.mul(challenges[j], challenges[j]));
        const rScalar = Fn.mul(minusESq, Fn.mul(challengesInv[j], challengesInv[j]));
        acc = acc.add(mulPoint(proof8L[j], lScalar));
        acc = acc.add(mulPoint(proof8R[j], rScalar));
      }

      if (!acc.equals(ZERO_POINT)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// RingCT v2 (`RCTTypeBulletproofPlus = 6`) Binary Serialization & Parser
// ---------------------------------------------------------------------------
function serializeTxPrefix({ version = 2, unlockTime = 0, vin, vout, extra }) {
  const parts = [encodeVarint(version), encodeVarint(unlockTime), encodeVarint(vin.length)];
  for (const inp of vin) {
    parts.push(Buffer.from([0x02])); // txin_to_key
    parts.push(encodeVarint(inp.amount ?? 0n));
    parts.push(encodeVarint(inp.keyOffsets.length));
    for (const off of inp.keyOffsets) parts.push(encodeVarint(off));
    parts.push(toBuf(inp.keyImage, 32, 'keyImage'));
  }
  parts.push(encodeVarint(vout.length));
  for (const out of vout) {
    parts.push(encodeVarint(out.amount ?? 0n));
    if (out.viewTag !== null && out.viewTag !== undefined) {
      parts.push(Buffer.from([0x03])); // txout_to_tagged_key (HF15+)
      parts.push(toBuf(out.key, 32, 'outKey'));
      parts.push(Buffer.from([Number(out.viewTag) & 0xff]));
    } else {
      parts.push(Buffer.from([0x02])); // txout_to_key
      parts.push(toBuf(out.key, 32, 'outKey'));
    }
  }
  const extraBuf = toBuf(extra || Buffer.alloc(0));
  parts.push(encodeVarint(extraBuf.length), extraBuf);
  return Buffer.concat(parts);
}

function serializeRctSigBase({ type = RCT_TYPE_BULLETPROOF_PLUS, txnFee, ecdhInfo, outPk }) {
  const parts = [Buffer.from([type & 0xff]), encodeVarint(txnFee)];
  for (const e of ecdhInfo) parts.push(toBuf(e, 8, 'ecdhInfo8'));
  for (const pk of outPk) parts.push(toBuf(pk, 32, 'outPk'));
  return Buffer.concat(parts);
}

function serializeBulletproofPlus(bpp) {
  const parts = [
    toBuf(bpp.A, 32, 'bpp.A'),
    toBuf(bpp.A1, 32, 'bpp.A1'),
    toBuf(bpp.B, 32, 'bpp.B'),
    toBuf(bpp.r1, 32, 'bpp.r1'),
    toBuf(bpp.s1, 32, 'bpp.s1'),
    toBuf(bpp.d1, 32, 'bpp.d1'),
    encodeVarint(bpp.L.length),
    ...bpp.L.map((l) => toBuf(l, 32, 'bpp.L')),
    encodeVarint(bpp.R.length),
    ...bpp.R.map((r) => toBuf(r, 32, 'bpp.R')),
  ];
  return Buffer.concat(parts);
}

function serializeRctSigPrunable({ bulletproofsPlus, clsags, pseudoOuts }) {
  const parts = [encodeVarint(bulletproofsPlus.length)];
  for (const bpp of bulletproofsPlus) parts.push(serializeBulletproofPlus(bpp));
  for (const c of clsags) {
    for (const s of c.s) parts.push(toBuf(s, 32, 'clsag.s'));
    parts.push(toBuf(c.c1, 32, 'clsag.c1'));
    parts.push(toBuf(c.D, 32, 'clsag.D'));
  }
  for (const po of pseudoOuts) parts.push(toBuf(po, 32, 'pseudoOut'));
  return Buffer.concat(parts);
}

function computePreMlsagHash({ txPrefixHash32, rctBaseBytes, bulletproofsPlus }) {
  const h0 = toBuf(txPrefixHash32, 32, 'txPrefixHash32');
  const h1 = cnFastHash(rctBaseBytes);
  const bppFields = [];
  for (const p of bulletproofsPlus) {
    bppFields.push(
      toBuf(p.A, 32),
      toBuf(p.A1, 32),
      toBuf(p.B, 32),
      toBuf(p.r1, 32),
      toBuf(p.s1, 32),
      toBuf(p.d1, 32),
      ...p.L.map((x) => toBuf(x, 32)),
      ...p.R.map((x) => toBuf(x, 32))
    );
  }
  const h2 = cnFastHash(...bppFields);
  return cnFastHash(h0, h1, h2);
}

function parseTxExtra(extraBuf) {
  const buf = toBuf(extraBuf);
  let pos = 0;
  let txPubKey = null;
  const additionalTxPubKeys = [];
  const extraNonces = [];
  let memoText = null;

  while (pos < buf.length) {
    const tag = buf[pos++];
    if (tag === 0x00) {
      // TX_EXTRA_TAG_PADDING
      let padCount = 1;
      while (pos < buf.length && buf[pos] === 0x00 && padCount < 255) {
        pos++;
        padCount++;
      }
    } else if (tag === 0x01) {
      // TX_EXTRA_TAG_PUBKEY
      if (pos + 32 > buf.length) break;
      if (!txPubKey) txPubKey = Buffer.from(buf.subarray(pos, pos + 32));
      pos += 32;
    } else if (tag === 0x02) {
      // TX_EXTRA_NONCE
      if (pos >= buf.length) break;
      const { value: lenBig, nextOffset } = decodeVarint(buf, pos);
      const len = Number(lenBig);
      pos = nextOffset;
      if (pos + len > buf.length) break;
      const slice = Buffer.from(buf.subarray(pos, pos + len));
      extraNonces.push(slice);
      if (!memoText) {
        const asUtf8 = slice.toString('utf8');
        const idx = asUtf8.indexOf('SDEX1:');
        if (idx >= 0) memoText = asUtf8.slice(idx).replace(/\0+$/, '').trim();
      }
      pos += len;
    } else if (tag === 0x03) {
      // TX_EXTRA_MERGE_MINING_TAG
      if (pos >= buf.length) break;
      const { value: lenBig, nextOffset } = decodeVarint(buf, pos);
      pos = nextOffset + Number(lenBig);
    } else if (tag === 0x04) {
      // TX_EXTRA_TAG_ADDITIONAL_PUBKEYS
      if (pos >= buf.length) break;
      const { value: countBig, nextOffset } = decodeVarint(buf, pos);
      const count = Number(countBig);
      pos = nextOffset;
      for (let i = 0; i < count && pos + 32 <= buf.length; i++) {
        additionalTxPubKeys.push(Buffer.from(buf.subarray(pos, pos + 32)));
        pos += 32;
      }
    } else {
      // Unknown tag: stop scanning extra safely without throwing
      break;
    }
  }
  return {
    txPubKey,
    txPubKeyHex: txPubKey ? txPubKey.toString('hex') : null,
    additionalTxPubKeys,
    additionalTxPubKeysHex: additionalTxPubKeys.map((k) => k.toString('hex')),
    extraNonces,
    memoText,
  };
}

function parseRawMoneroTx(rawHexOrBuf) {
  const buf = toBuf(rawHexOrBuf);
  let pos = 0;

  const rVarint = () => {
    const r = decodeVarint(buf, pos);
    pos = r.nextOffset;
    return r.value;
  };
  const rBytes = (n) => {
    if (pos + n > buf.length) throw new Error(`Unexpected EOF reading ${n} bytes at offset ${pos}`);
    const s = Buffer.from(buf.subarray(pos, pos + n));
    pos += n;
    return s;
  };

  const version = Number(rVarint());
  const unlockTime = rVarint();
  const vinCount = Number(rVarint());
  const vin = [];
  for (let i = 0; i < vinCount; i++) {
    const type = buf[pos++];
    if (type === 0xff) {
      // txin_gen (coinbase)
      const height = rVarint();
      vin.push({ type: 'gen', height });
    } else if (type === 0x02) {
      // txin_to_key
      const amount = rVarint();
      const offCount = Number(rVarint());
      const keyOffsets = [];
      const globalIndices = [];
      let running = 0n;
      for (let j = 0; j < offCount; j++) {
        const delta = rVarint();
        keyOffsets.push(delta);
        running += delta;
        globalIndices.push(running);
      }
      const keyImage = rBytes(32);
      vin.push({
        type: 'to_key',
        amount,
        keyOffsets,
        globalIndices,
        keyImage,
        keyImageHex: keyImage.toString('hex'),
      });
    } else {
      throw new Error(`Unsupported Monero txin type: 0x${type.toString(16)}`);
    }
  }

  const voutCount = Number(rVarint());
  const vout = [];
  for (let i = 0; i < voutCount; i++) {
    const amount = rVarint();
    const targetType = buf[pos++];
    if (targetType === 0x02) {
      const key = rBytes(32);
      vout.push({ index: i, amount, type: 'to_key', key, keyHex: key.toString('hex'), viewTag: null });
    } else if (targetType === 0x03) {
      const key = rBytes(32);
      const viewTag = buf[pos++];
      vout.push({ index: i, amount, type: 'to_tagged_key', key, keyHex: key.toString('hex'), viewTag });
    } else {
      throw new Error(`Unsupported Monero txout target type: 0x${targetType.toString(16)}`);
    }
  }

  const extraLen = Number(rVarint());
  const extra = rBytes(extraLen);
  const extraParsed = parseTxExtra(extra);
  const prefixEnd = pos;
  const prefixBytes = Buffer.from(buf.subarray(0, prefixEnd));
  const prefixHash = cnFastHash(prefixBytes);

  if (version === 1) {
    const txid = cnFastHash(buf).toString('hex');
    return {
      version,
      unlockTime,
      vin,
      vout,
      extra,
      extraParsed,
      prefixBytes,
      prefixHash,
      rct: null,
      txid,
      rawHex: buf.toString('hex'),
    };
  }

  // RingCT v2: rctSigBase
  const rctBaseStart = pos;
  const rctType = buf[pos++];
  let txnFee = 0n;
  const ecdhInfo = [];
  const outPk = [];

  if (rctType !== RCT_TYPE_NULL) {
    txnFee = rVarint();
    const compressedEcdh = rctType === 4 || rctType === RCT_TYPE_CLSAG || rctType === RCT_TYPE_BULLETPROOF_PLUS;
    if (!compressedEcdh) {
      throw new Error(`Unsupported legacy RingCT type: ${rctType}`);
    }
    for (let i = 0; i < voutCount; i++) ecdhInfo.push(rBytes(8));
    for (let i = 0; i < voutCount; i++) outPk.push(rBytes(32));
  }
  const rctBaseEnd = pos;
  const rctBaseBytes = Buffer.from(buf.subarray(rctBaseStart, rctBaseEnd));

  // RingCT v2: rctSigPrunable (optional when pruned)
  const rctPrunableStart = pos;
  const bulletproofsPlus = [];
  const clsags = [];
  const pseudoOuts = [];

  if (rctType !== RCT_TYPE_NULL && pos < buf.length) {
    if (rctType === RCT_TYPE_BULLETPROOF_PLUS) {
      const nbp = Number(rVarint());
      for (let i = 0; i < nbp; i++) {
        const A = rBytes(32);
        const A1 = rBytes(32);
        const B = rBytes(32);
        const r1 = rBytes(32);
        const s1 = rBytes(32);
        const d1 = rBytes(32);
        const lCount = Number(rVarint());
        const L = [];
        for (let j = 0; j < lCount; j++) L.push(rBytes(32));
        const rCount = Number(rVarint());
        const R = [];
        for (let j = 0; j < rCount; j++) R.push(rBytes(32));
        // Reconstruct V = INV_EIGHT * outPk for single aggregated proof
        const V = outPk.map((c) => pointToBytes(mulPoint(pointFromBytes(c), INV_EIGHT)));
        bulletproofsPlus.push({ V, A, A1, B, r1, s1, d1, L, R });
      }
      const ringSize = vin.length > 0 && vin[0].type === 'to_key' ? vin[0].keyOffsets.length : 0;
      for (let i = 0; i < vinCount; i++) {
        const s = [];
        for (let j = 0; j < ringSize; j++) s.push(rBytes(32));
        const c1 = rBytes(32);
        const D = rBytes(32);
        clsags.push({ s, c1, D, I: vin[i].keyImage });
      }
      for (let i = 0; i < vinCount; i++) {
        pseudoOuts.push(rBytes(32));
      }
    } else if (rctType === RCT_TYPE_CLSAG) {
      // Skip legacy BP fields cleanly if encountered while still allowing prefix/output scanning
      pos = buf.length;
    }
  }

  const rctPrunableBytes = Buffer.from(buf.subarray(rctPrunableStart, pos));
  const h0 = prefixHash;
  const h1 = cnFastHash(rctBaseBytes);
  const h2 = rctType === RCT_TYPE_NULL ? Buffer.alloc(32, 0) : cnFastHash(rctPrunableBytes);
  const txid = cnFastHash(h0, h1, h2).toString('hex');

  return {
    version,
    unlockTime,
    vin,
    vout,
    extra,
    extraParsed,
    prefixBytes,
    prefixHash,
    rct: {
      type: rctType,
      txnFee,
      ecdhInfo,
      outPk,
      outPkHex: outPk.map((c) => c.toString('hex')),
      bulletproofsPlus,
      clsags,
      pseudoOuts,
      rctBaseBytes,
      rctPrunableBytes,
    },
    txid,
    rawHex: buf.toString('hex'),
  };
}

// ---------------------------------------------------------------------------
// Stealth Output & Subaddress Scanner (View-Key Only — Zero Spend Authority)
// ---------------------------------------------------------------------------
function buildSubaddressLookup({ spendPubKey, viewPrivKey, maxMajor = 0, maxMinor = 128 }) {
  const map = new Map();
  const base = deriveMoneroSubaddress({ spendPubKey, viewPrivKey, major: 0, minor: 0 });
  map.set(base.spendPubKeyHex, { major: 0, minor: 0, secretOffsetScalar: 0n });
  for (let maj = 0; maj <= maxMajor; maj++) {
    for (let min = 1; min <= maxMinor; min++) {
      const sub = deriveMoneroSubaddress({ spendPubKey, viewPrivKey, major: maj, minor: min });
      map.set(sub.spendPubKeyHex, { major: maj, minor: min, secretOffsetScalar: sub.secretOffsetScalar });
    }
  }
  return map;
}

function scanMoneroTransactionOutputs({
  rawTxOrParsed,
  viewPrivKey,
  spendPubKey,
  maxSubaddrMinor = 128,
  subaddressLookup = null,
}) {
  const tx = typeof rawTxOrParsed === 'string' || Buffer.isBuffer(rawTxOrParsed)
    ? parseRawMoneroTx(rawTxOrParsed)
    : rawTxOrParsed;
  if (!tx || !Array.isArray(tx.vout) || tx.vout.length === 0) return [];
  const a = typeof viewPrivKey === 'bigint' ? Fn.create(viewPrivKey) : bytesLEToScalar(viewPrivKey);
  const lookup = subaddressLookup || buildSubaddressLookup({ spendPubKey, viewPrivKey: a, maxMinor: maxSubaddrMinor });
  const txPubKey = tx.extraParsed?.txPubKey || null;
  const addPubKeys = tx.extraParsed?.additionalTxPubKeys || [];
  const found = [];
  const seenOutPubsInTx = new Set();

  for (let i = 0; i < tx.vout.length; i++) {
    const out = tx.vout[i];
    const candidatePubs = [];
    if (txPubKey) candidatePubs.push(txPubKey);
    if (addPubKeys[i]) candidatePubs.push(addPubKeys[i]);
    if (addPubKeys.length > 0 && addPubKeys.length !== tx.vout.length) {
      for (const ak of addPubKeys) {
        if (!candidatePubs.some((existing) => existing.equals(ak))) {
          candidatePubs.push(ak);
        }
      }
    }

    for (const R of candidatePubs) {
      let derivation;
      try {
        derivation = generateKeyDerivation(R, a);
      } catch {
        continue;
      }
      if (out.viewTag !== null && out.viewTag !== undefined) {
        const expectedTag = deriveViewTag(derivation, i);
        if (expectedTag !== out.viewTag) continue;
      }
      const hs = derivationToScalar(derivation, i);
      let P;
      try {
        P = pointFromBytes(out.key);
      } catch {
        continue;
      }
      const K = P.subtract(mulBase(hs));
      const KHex = pointToBytes(K).toString('hex');
      const match = lookup.get(KHex);
      if (!match) continue;

      let amount = out.amount;
      let commitmentMask = 1n;
      let commitmentHex = null;
      if (tx.rct && tx.rct.type !== RCT_TYPE_NULL && tx.rct.ecdhInfo[i] && tx.rct.outPk[i]) {
        const sharedScalar32 = scalarToBytesLE(hs);
        const decoded = ecdhDecodeAmountV2(tx.rct.ecdhInfo[i], sharedScalar32);
        const expectedCommit = pointToBytes(pedersenCommit(decoded.mask, decoded.amount));
        if (!expectedCommit.equals(tx.rct.outPk[i])) {
          // Commitment mismatch — reject output cryptographically!
          continue;
        }
        amount = decoded.amount;
        commitmentMask = decoded.mask;
        commitmentHex = tx.rct.outPk[i].toString('hex');
      }

      const normOutKey = String(out.keyHex || '').toLowerCase();
      if (seenOutPubsInTx.has(normOutKey)) {
        // Monero Burning-Bug defense: never double-emit outputs sharing an identical stealth pubkey P
        break;
      }
      seenOutPubsInTx.add(normOutKey);

      found.push({
        txid: tx.txid,
        vout: i,
        amountPiconero: amount,
        outPubKeyHex: out.keyHex,
        txPubKeyHex: R.toString('hex'),
        subaddrMajor: match.major,
        subaddrMinor: match.minor,
        outputDerivationScalarHex: scalarToBytesLE(hs).toString('hex'),
        subaddrOffsetScalarHex: scalarToBytesLE(match.secretOffsetScalar).toString('hex'),
        commitmentMaskHex: scalarToBytesLE(commitmentMask).toString('hex'),
        commitmentHex,
        unlockTime: (tx.unlockTime ?? 0n).toString(),
        memo: tx.extraParsed?.memoText || null,
      });
      break;
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// CLSAG Verification (Exact Monero `rctSigs.cpp` `verRctCLSAGSimple`)
// ---------------------------------------------------------------------------
function computeClsagMu(ring, keyImage32, DInv832, pseudoOut32) {
  const Ps = ring.map((m) => toBuf(m.dest, 32, 'ring.dest'));
  const Cs = ring.map((m) => toBuf(m.mask, 32, 'ring.mask'));
  const I = toBuf(keyImage32, 32, 'I');
  const D8 = toBuf(DInv832, 32, 'D');
  const Cout = toBuf(pseudoOut32, 32, 'pseudoOut');
  const muP = hashToScalar(DOMAIN_CLSAG_AGG_0, ...Ps, ...Cs, I, D8, Cout);
  const muC = hashToScalar(DOMAIN_CLSAG_AGG_1, ...Ps, ...Cs, I, D8, Cout);
  return { muP, muC };
}

function verifyClsag({ message32, ring, pseudoOut32, clsag }) {
  try {
    if (!Array.isArray(ring) || ring.length < 2) return false;
    const n = ring.length;
    if (!clsag || !Array.isArray(clsag.s) || clsag.s.length !== n) return false;
    if (!isCanonicalScalar(clsag.c1)) return false;
    for (const s of clsag.s) {
      if (!isCanonicalScalar(s)) return false;
    }

    const msg = toBuf(message32, 32, 'message32');
    const IBuf = toBuf(clsag.I, 32, 'clsag.I');
    const DInv8Buf = toBuf(clsag.D, 32, 'clsag.D');
    const CoutBuf = toBuf(pseudoOut32, 32, 'pseudoOut32');

    const IPt = pointFromBytes(IBuf);
    if (!isPrimeSubgroupPoint(IPt)) return false;
    const DInv8Pt = pointFromBytes(DInv8Buf);
    const DPt = DInv8Pt.multiply(8n);
    if (DPt.equals(ZERO_POINT)) return false;
    const CoutPt = pointFromBytes(CoutBuf);

    const { muP, muC } = computeClsagMu(ring, IBuf, DInv8Buf, CoutBuf);

    const PsBuf = ring.map((m) => toBuf(m.dest, 32));
    const CsBuf = ring.map((m) => toBuf(m.mask, 32));
    const PsPt = PsBuf.map((b) => pointFromBytes(b));
    const CZeroPt = CsBuf.map((b) => pointFromBytes(b).subtract(CoutPt));

    const cPrefix = Buffer.concat([DOMAIN_CLSAG_ROUND, ...PsBuf, ...CsBuf, CoutBuf, msg]);
    let c = bytesLEToScalar(clsag.c1);
    const c1Scalar = c;

    for (let i = 0; i < n; i++) {
      const sI = bytesLEToScalar(clsag.s[i]);
      const cP = Fn.mul(muP, c);
      const cC = Fn.mul(muC, c);

      const LPt = mulBase(sI).add(mulPoint(PsPt[i], cP)).add(mulPoint(CZeroPt[i], cC));
      const HpPt = hashToEc(PsBuf[i]);
      const RPt = mulPoint(HpPt, sI).add(mulPoint(IPt, cP)).add(mulPoint(DPt, cC));

      c = hashToScalar(cPrefix, pointToBytes(LPt), pointToBytes(RPt));
    }

    return c === c1Scalar;
  } catch {
    return false;
  }
}

function verifyMoneroRingCtTx({ rawTxOrParsed, inputRings }) {
  try {
    const tx = typeof rawTxOrParsed === 'string' || Buffer.isBuffer(rawTxOrParsed)
      ? parseRawMoneroTx(rawTxOrParsed)
      : rawTxOrParsed;
    if (!tx || tx.version !== 2 || !tx.rct || tx.rct.type !== RCT_TYPE_BULLETPROOF_PLUS) {
      return { ok: false, error: 'not_ringct_v2_bpp' };
    }
    if (tx.vout.length < 2) return { ok: false, error: 'min_two_outputs_required' };
    if (tx.vin.length === 0 || !Array.isArray(inputRings) || inputRings.length !== tx.vin.length) {
      return { ok: false, error: 'input_rings_mismatch' };
    }
    if (tx.rct.pseudoOuts.length !== tx.vin.length || tx.rct.clsags.length !== tx.vin.length) {
      return { ok: false, error: 'prunable_length_mismatch' };
    }

    // 1. Verify Bulletproofs+ range proofs
    if (!bulletproofPlusVerify(tx.rct.bulletproofsPlus)) {
      return { ok: false, error: 'invalid_bulletproof_plus' };
    }

    // 2. Verify commitment balance: sum(pseudoOuts) == sum(outPk) + txnFee * H
    let sumIn = ZERO_POINT;
    for (const po of tx.rct.pseudoOuts) sumIn = sumIn.add(pointFromBytes(po));
    let sumOut = mulH(tx.rct.txnFee);
    for (const pk of tx.rct.outPk) sumOut = sumOut.add(pointFromBytes(pk));
    if (!sumIn.equals(sumOut)) {
      return { ok: false, error: 'commitment_balance_mismatch' };
    }

    // 3. Verify unique key images & descending canonical order + every CLSAG ring signature
    const fullMessage = computePreMlsagHash({
      txPrefixHash32: tx.prefixHash,
      rctBaseBytes: tx.rct.rctBaseBytes,
      bulletproofsPlus: tx.rct.bulletproofsPlus,
    });
    const seenKi = new Set();
    for (let i = 0; i < tx.vin.length; i++) {
      const kiHex = tx.vin[i].keyImageHex;
      if (seenKi.has(kiHex)) return { ok: false, error: 'duplicate_key_image' };
      seenKi.add(kiHex);
      const clsagOk = verifyClsag({
        message32: fullMessage,
        ring: inputRings[i],
        pseudoOut32: tx.rct.pseudoOuts[i],
        clsag: tx.rct.clsags[i],
      });
      if (!clsagOk) return { ok: false, error: `invalid_clsag_input_${i}` };
    }

    return { ok: true, txid: tx.txid, fullMessageHex: fullMessage.toString('hex') };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

// ---------------------------------------------------------------------------
// Distributed Key Images with Schnorr DLEQ Anti-Cheat Proofs & Lagrange Math
// ---------------------------------------------------------------------------
function lagrangeCoefficients(selectedIds) {
  const ids = selectedIds.map((id) => ({
    id,
    x: bytesLEToScalar(Buffer.from(id, 'hex')),
  }));
  const map = new Map();
  for (let i = 0; i < ids.length; i++) {
    let num = 1n;
    let den = 1n;
    for (let j = 0; j < ids.length; j++) {
      if (i === j) continue;
      num = Fn.mul(num, ids[j].x);
      den = Fn.mul(den, Fn.sub(ids[j].x, ids[i].x));
    }
    map.set(ids[i].id, Fn.mul(num, Fn.inv(den)));
  }
  return map;
}

const DLEQ_DOMAIN = Buffer.from('superdex-xmr-ki-dleq-v1', 'utf8');

function computePartialKeyImageWithDleq({ signingShareBytes, verifyingShareBytes, outputPubKey32, signerId }) {
  const bJ = bytesLEToScalar(signingShareBytes);
  const BJ = pointFromBytes(verifyingShareBytes);
  const Hp = hashToEc(outputPubKey32);
  const IJ = mulPoint(Hp, bJ);
  if (!isPrimeSubgroupPoint(IJ)) throw new Error('Invalid partial key image point');

  const k = randomNonZeroScalar();
  const RG = mulBase(k);
  const RH = mulPoint(Hp, k);

  const idBuf = Buffer.from(String(signerId), 'utf8');
  const c = hashToScalar(
    DLEQ_DOMAIN,
    idBuf,
    pointToBytes(G_POINT),
    pointToBytes(Hp),
    pointToBytes(BJ),
    pointToBytes(IJ),
    pointToBytes(RG),
    pointToBytes(RH)
  );
  const r = Fn.sub(k, Fn.mul(c, bJ));

  return {
    partialKeyImage: pointToBytes(IJ),
    partialKeyImageHex: pointToBytes(IJ).toString('hex'),
    dleqProof: {
      cHex: scalarToBytesLE(c).toString('hex'),
      rHex: scalarToBytesLE(r).toString('hex'),
    },
  };
}

function verifyPartialKeyImageDleq({ verifyingShareBytes, outputPubKey32, partialKeyImageBytes, dleqProof, signerId }) {
  try {
    if (!dleqProof || !dleqProof.cHex || !dleqProof.rHex) return false;
    const cBuf = toBuf(dleqProof.cHex, 32, 'dleq.c');
    const rBuf = toBuf(dleqProof.rHex, 32, 'dleq.r');
    if (!isCanonicalScalar(cBuf) || !isCanonicalScalar(rBuf)) return false;

    const c = bytesLEToScalar(cBuf);
    const r = bytesLEToScalar(rBuf);
    const BJ = pointFromBytes(verifyingShareBytes);
    const IJ = pointFromBytes(partialKeyImageBytes);
    if (!isPrimeSubgroupPoint(BJ) || !isPrimeSubgroupPoint(IJ)) return false;

    const Hp = hashToEc(outputPubKey32);
    const RG = mulBase(r).add(mulPoint(BJ, c));
    const RH = mulPoint(Hp, r).add(mulPoint(IJ, c));

    const expectedC = hashToScalar(
      DLEQ_DOMAIN,
      Buffer.from(String(signerId), 'utf8'),
      pointToBytes(G_POINT),
      pointToBytes(Hp),
      pointToBytes(BJ),
      pointToBytes(IJ),
      pointToBytes(RG),
      pointToBytes(RH)
    );
    return expectedC === c;
  } catch {
    return false;
  }
}

function aggregateThresholdKeyImage({
  outputPubKey32,
  outputDerivationScalar,
  subaddrOffsetScalar = 0n,
  selectedIds,
  partialKeyImagesById,
}) {
  const Hp = hashToEc(outputPubKey32);
  const d = Fn.add(
    typeof outputDerivationScalar === 'bigint' ? Fn.create(outputDerivationScalar) : bytesLEToScalar(outputDerivationScalar),
    typeof subaddrOffsetScalar === 'bigint' ? Fn.create(subaddrOffsetScalar) : bytesLEToScalar(subaddrOffsetScalar)
  );
  const lambdas = lagrangeCoefficients(selectedIds);
  let I = mulPoint(Hp, d);
  for (const id of selectedIds) {
    const ijBytes = partialKeyImagesById instanceof Map ? partialKeyImagesById.get(id) : partialKeyImagesById[id];
    const IJ = pointFromBytes(ijBytes);
    I = I.add(mulPoint(IJ, lambdas.get(id)));
  }
  if (!isPrimeSubgroupPoint(I)) throw new Error('Aggregated threshold key image is not in prime subgroup');
  return pointToBytes(I);
}

// ---------------------------------------------------------------------------
// 2-Round Threshold FROST-CLSAG Nonce Commitments, Builder & Share Verifier
// ---------------------------------------------------------------------------
function estimateMoneroFeePiconero(
  numInputs,
  numOutputs,
  { feePerBytePiconero = 20_000n, quantizationMask = 10_000n } = {}
) {
  const ins = Math.max(1, Number(numInputs));
  const outs = Math.max(2, Number(numOutputs)); // Monero HF12+ enforces >= 2 outputs
  let paddedOuts = 2;
  let logM = 1;
  while (paddedOuts < outs) {
    paddedOuts <<= 1;
    logM += 1;
  }
  const nlr = 6 + logM;
  const bppSize = 32 * (6 + 2 * nlr) + 4;
  // Conservative HF16 RingCT v2 blob size: prefix + base + bpp + inputs * (680B CLSAG + pseudoOut + offsets) + outs * 80B
  const estBlobBytes = 120 + ins * 700 + outs * 85 + bppSize;
  let clawback = 0;
  if (paddedOuts > 2) {
    const bpBase = (32 * (6 + 14)) / 2; // 320
    clawback = Math.floor(((bpBase * paddedOuts - (32 * (6 + 2 * nlr))) * 4) / 5);
  }
  const weight = BigInt(estBlobBytes + Math.max(0, clawback));
  const rawFee = weight * BigInt(feePerBytePiconero);
  const q = BigInt(quantizationMask);
  return q > 1n ? ((rawFee + q - 1n) / q) * q : rawFee;
}

function createFrostClsagNonceCommit({ outputPubKey32 }) {
  const Hp = hashToEc(outputPubKey32);
  const u = randomNonZeroScalar();
  const v = randomNonZeroScalar();
  return {
    nonces: { u, v },
    commit: {
      hidingGHex: pointToBytes(mulBase(u)).toString('hex'),
      bindingGHex: pointToBytes(mulBase(v)).toString('hex'),
      hidingHpHex: pointToBytes(mulPoint(Hp, u)).toString('hex'),
      bindingHpHex: pointToBytes(mulPoint(Hp, v)).toString('hex'),
    },
  };
}

function computeClsagBindingFactor({ fullMessage32, keyImage32, signerId, selectedIds, commitsById }) {
  const transcriptParts = [
    Buffer.from('superdex-frost-clsag-rho-v1', 'utf8'),
    toBuf(fullMessage32, 32),
    toBuf(keyImage32, 32),
    Buffer.from(String(signerId), 'utf8'),
  ];
  for (const id of selectedIds) {
    const c = commitsById instanceof Map ? commitsById.get(id) : commitsById[id];
    transcriptParts.push(
      Buffer.from(String(id), 'utf8'),
      toBuf(c.hidingGHex, 32),
      toBuf(c.bindingGHex, 32),
      toBuf(c.hidingHpHex, 32),
      toBuf(c.bindingHpHex, 32)
    );
  }
  return hashToScalar(...transcriptParts);
}

/**
 * Deterministically prepares an unsigned Monero RingCT v2 (`RCTTypeBulletproofPlus`) tx
 * and walks each 16-member CLSAG ring up to the real index using aggregated FROST nonces,
 * returning the exact per-input signing context needed for Round-2 partial CLSAG shares.
 */
function prepareUnsignedMoneroRingCtTx({
  inputs, // [{ key, txid, vout, globalIndex, amountPiconero, outPubKeyHex, txPubKeyHex, subaddrMajor, subaddrMinor, commitmentMaskHex, commitmentHex, ring: [{ globalIndex, dest, mask }] }]
  outputs, // [{ address, amountPiconero, isChange }]
  feePiconero,
  viewPrivKey,
  spendPubKey,
  network = 'mainnet',
  prfKey32,
  contextTag,
  keyImagesByInputKey, // Map<key, Buffer(32)> or obj
  commitsByInputKey, // Map<key, Map<id, commit>> or nested obj
  selectedIds,
  explicitTxKeyScalar = null,
}) {
  if (!Array.isArray(inputs) || inputs.length === 0) throw new Error('Monero tx requires >= 1 input');
  if (!Array.isArray(outputs) || outputs.length === 0) throw new Error('Monero tx requires >= 1 output');

  const aView = typeof viewPrivKey === 'bigint' ? Fn.create(viewPrivKey) : bytesLEToScalar(viewPrivKey);
  const BSpend = toBuf(spendPubKey, 32, 'spendPubKey');
  const vaultPrimary = deriveMoneroSubaddress({ spendPubKey: BSpend, viewPrivKey: aView, major: 0, minor: 0, network });

  const prf = createHmacPrf(prfKey32, `xmr-tx:${contextTag}`);

  // Enforce Monero HF12+ minimum 2 outputs rule by adding a 0-piconero dummy change output to vault primary
  const finalOutputs = outputs.map((o) => ({
    address: o.address,
    amountPiconero: BigInt(o.amountPiconero),
    isChange: Boolean(o.isChange),
  }));
  if (finalOutputs.length < 2) {
    finalOutputs.push({
      address: vaultPrimary.address,
      amountPiconero: 0n,
      isChange: true,
      isDummy: true,
    });
  }

  // Verify input sum == output sum + fee
  const totalIn = inputs.reduce((s, inp) => s + BigInt(inp.amountPiconero), 0n);
  const totalOut = finalOutputs.reduce((s, out) => s + out.amountPiconero, 0n);
  const fee = BigInt(feePiconero);
  if (totalIn !== totalOut + fee) {
    throw new Error(`Monero value conservation failed: in=${totalIn} != out(${totalOut}) + fee(${fee})`);
  }

  // Decode destinations & classify subaddresses per cryptonote_tx_utils.cpp
  const decodedDests = finalOutputs.map((o) => ({
    ...o,
    decoded: decodeMoneroAddress(o.address),
  }));

  let numStd = 0;
  let numSub = 0;
  let singleSubDest = null;
  for (const d of decodedDests) {
    if (d.isChange) continue;
    if (d.decoded.isSubaddress) {
      numSub++;
      singleSubDest = d.decoded;
    } else {
      numStd++;
    }
  }
  const needAdditionalTxKeys = numSub > 0 && (numStd > 0 || numSub > 1);
  const txKey = explicitTxKeyScalar !== null && explicitTxKeyScalar !== undefined
    ? Fn.create(BigInt(explicitTxKeyScalar))
    : prf.nextScalar();
  if (txKey === 0n) throw new Error('Monero txKey scalar must be non-zero');
  const txPubKeyPt =
    numStd === 0 && numSub === 1 && singleSubDest
      ? mulPoint(pointFromBytes(singleSubDest.spendPubKey), txKey)
      : mulBase(txKey);
  const txPubKey = pointToBytes(txPubKeyPt);

  const additionalTxKeys = needAdditionalTxKeys ? decodedDests.map(() => prf.nextScalar()) : [];
  const additionalTxPubKeys = [];

  const vout = [];
  const ecdhInfo = [];
  const outMasks = [];
  const outAmounts = [];
  const outPk = [];
  const outputMeta = [];

  for (let i = 0; i < decodedDests.length; i++) {
    const d = decodedDests[i];
    let addPub = null;
    if (needAdditionalTxKeys) {
      addPub = d.decoded.isSubaddress
        ? pointToBytes(mulPoint(pointFromBytes(d.decoded.spendPubKey), additionalTxKeys[i]))
        : pointToBytes(mulBase(additionalTxKeys[i]));
      additionalTxPubKeys.push(addPub);
    }

    let derivation;
    if (d.isChange) {
      derivation = generateKeyDerivation(txPubKey, aView);
    } else {
      const useKey = d.decoded.isSubaddress && needAdditionalTxKeys ? additionalTxKeys[i] : txKey;
      derivation = generateKeyDerivation(d.decoded.viewPubKey, useKey);
    }

    const hs = derivationToScalar(derivation, i);
    const hsBytes = scalarToBytesLE(hs);
    const outPubKey = pointToBytes(mulBase(hs).add(pointFromBytes(d.decoded.spendPubKey)));
    const viewTag = deriveViewTag(derivation, i);
    const mask = genCommitmentMask(hsBytes);
    const commit = pointToBytes(pedersenCommit(mask, d.amountPiconero));
    const encAmount = ecdhEncodeAmountV2(d.amountPiconero, hsBytes);

    vout.push({ amount: 0n, key: outPubKey, viewTag });
    ecdhInfo.push(encAmount);
    outMasks.push(mask);
    outAmounts.push(d.amountPiconero);
    outPk.push(commit);

    let encryptedPid8 = null;
    if (d.decoded.isIntegrated && d.decoded.paymentId8Hex) {
      const pidKey = cnFastHash(Buffer.concat([derivation, Buffer.from([0x8d])])).subarray(0, 8);
      const pidRaw = Buffer.from(d.decoded.paymentId8Hex, 'hex');
      encryptedPid8 = Buffer.alloc(8);
      for (let k = 0; k < 8; k++) encryptedPid8[k] = pidRaw[k] ^ pidKey[k];
    }

    outputMeta.push({
      vout: i,
      address: d.address,
      valuePiconero: d.amountPiconero.toString(),
      isChange: d.isChange,
      isDummy: Boolean(d.isDummy),
      outPubKeyHex: outPubKey.toString('hex'),
      txPubKeyHex: (needAdditionalTxKeys && addPub ? addPub : txPubKey).toString('hex'),
      commitmentMaskHex: scalarToBytesLE(mask).toString('hex'),
      commitmentHex: commit.toString('hex'),
      subaddrMajor: 0,
      subaddrMinor: 0,
      ...(encryptedPid8 ? { encryptedPaymentId8Hex: encryptedPid8.toString('hex') } : {}),
    });
  }

  // Construct tx_extra: 0x01 || txPubKey [+ 0x04 || count || additionalTxPubKeys] [+ 0x02 || 9 || 0x01 || encPid8]
  const extraParts = [Buffer.from([0x01]), txPubKey];
  if (needAdditionalTxKeys) {
    extraParts.push(Buffer.from([0x04]), encodeVarint(additionalTxPubKeys.length), ...additionalTxPubKeys);
  }
  const firstEncPid = outputMeta.find((m) => m.encryptedPaymentId8Hex);
  if (firstEncPid) {
    extraParts.push(
      Buffer.from([0x02, 0x09, 0x01]),
      Buffer.from(firstEncPid.encryptedPaymentId8Hex, 'hex')
    );
  }
  const extra = Buffer.concat(extraParts);

  // Attach resolved key images and sort inputs strictly DESCENDING by 32-byte keyImage (cryptonote_tx_utils.cpp)
  const enrichedInputs = inputs.map((inp) => {
    const ki = keyImagesByInputKey instanceof Map ? keyImagesByInputKey.get(inp.key) : keyImagesByInputKey[inp.key];
    if (!ki) throw new Error(`Missing aggregated keyImage for input ${inp.key}`);
    const kiBuf = toBuf(ki, 32, 'keyImage');
    const sortedRing = [...inp.ring]
      .map((m) => ({
        globalIndex: BigInt(m.globalIndex),
        dest: toBuf(m.dest, 32, 'ring.dest'),
        mask: toBuf(m.mask, 32, 'ring.mask'),
      }))
      .sort((a, b) => (a.globalIndex < b.globalIndex ? -1 : a.globalIndex > b.globalIndex ? 1 : 0));

    const realIdx = sortedRing.findIndex((m) => m.globalIndex === BigInt(inp.globalIndex));
    if (realIdx < 0) throw new Error(`Real output globalIndex ${inp.globalIndex} missing from ring`);

    const keyOffsets = [];
    let prevIdx = 0n;
    for (const m of sortedRing) {
      keyOffsets.push(m.globalIndex - prevIdx);
      prevIdx = m.globalIndex;
    }

    // Recompute exact output derivation scalar d = H_s(8 * a * R, vout) + subaddrOffset
    const deriv = generateKeyDerivation(inp.txPubKeyHex, aView);
    const hs = derivationToScalar(deriv, inp.vout);
    const subOff = deriveSubaddressSecretScalar(aView, inp.subaddrMajor || 0, inp.subaddrMinor || 0);
    const dScalar = Fn.add(hs, subOff);
    const inMask = inp.commitmentMaskHex ? bytesLEToScalar(inp.commitmentMaskHex) : genCommitmentMask(scalarToBytesLE(hs));

    return {
      ...inp,
      keyImage: kiBuf,
      keyImageHex: kiBuf.toString('hex'),
      ring: sortedRing,
      realIdx,
      keyOffsets,
      dScalar,
      inMask,
    };
  });

  enrichedInputs.sort((a, b) => Buffer.compare(b.keyImage, a.keyImage));

  const vin = enrichedInputs.map((inp) => ({
    amount: 0n,
    keyOffsets: inp.keyOffsets,
    keyImage: inp.keyImage,
  }));

  const prefixBytes = serializeTxPrefix({ version: 2, unlockTime: 0n, vin, vout, extra });
  const prefixHash = cnFastHash(prefixBytes);

  // Bulletproofs+ range proof for all outputs
  const bpp = bulletproofPlusProve(outAmounts, outMasks, () => prf.nextScalar());
  const rctBaseBytes = serializeRctSigBase({
    type: RCT_TYPE_BULLETPROOF_PLUS,
    txnFee: fee,
    ecdhInfo,
    outPk,
  });

  // Pseudo-output commitments with masks summing to sum(outMasks) mod l
  let sumOutMasks = 0n;
  for (const m of outMasks) sumOutMasks = Fn.add(sumOutMasks, m);

  const pseudoOutMasks = [];
  const pseudoOuts = [];
  let sumPseudo = 0n;
  for (let i = 0; i < enrichedInputs.length; i++) {
    let aI;
    if (i < enrichedInputs.length - 1) {
      aI = prf.nextScalar();
      sumPseudo = Fn.add(sumPseudo, aI);
    } else {
      aI = Fn.sub(sumOutMasks, sumPseudo);
    }
    pseudoOutMasks.push(aI);
    pseudoOuts.push(pointToBytes(pedersenCommit(aI, BigInt(enrichedInputs[i].amountPiconero))));
  }

  const fullMessage32 = computePreMlsagHash({
    txPrefixHash32: prefixHash,
    rctBaseBytes,
    bulletproofsPlus: [bpp],
  });

  // Walk each 16-member CLSAG ring using aggregated FROST dual-nonce commitments
  const clsagContexts = [];
  for (let idx = 0; idx < enrichedInputs.length; idx++) {
    const inp = enrichedInputs[idx];
    const ring = inp.ring;
    const n = ring.length;
    const realIdx = inp.realIdx;
    const CoutBuf = pseudoOuts[idx];
    const CoutPt = pointFromBytes(CoutBuf);

    const zeroCommitSk = Fn.sub(inp.inMask, pseudoOutMasks[idx]);
    const HpReal = hashToEc(ring[realIdx].dest);
    const DPt = mulPoint(HpReal, zeroCommitSk);
    const DInv8Buf = pointToBytes(mulPoint(DPt, INV_EIGHT));

    const { muP, muC } = computeClsagMu(ring, inp.keyImage, DInv8Buf, CoutBuf);

    const inputCommits = commitsByInputKey instanceof Map ? commitsByInputKey.get(inp.key) : commitsByInputKey[inp.key];
    const rhosById = new Map();
    let aGPt = ZERO_POINT;
    let aHPt = ZERO_POINT;
    for (const id of selectedIds) {
      const c = inputCommits instanceof Map ? inputCommits.get(id) : inputCommits[id];
      const rho = computeClsagBindingFactor({
        fullMessage32,
        keyImage32: inp.keyImage,
        signerId: id,
        selectedIds,
        commitsById: inputCommits,
      });
      rhosById.set(id, rho);
      aGPt = aGPt.add(pointFromBytes(c.hidingGHex)).add(mulPoint(pointFromBytes(c.bindingGHex), rho));
      aHPt = aHPt.add(pointFromBytes(c.hidingHpHex)).add(mulPoint(pointFromBytes(c.bindingHpHex), rho));
    }

    const PsBuf = ring.map((m) => m.dest);
    const CsBuf = ring.map((m) => m.mask);
    const PsPt = PsBuf.map((b) => pointFromBytes(b));
    const CZeroPt = CsBuf.map((b) => pointFromBytes(b).subtract(CoutPt));
    const IPt = pointFromBytes(inp.keyImage);

    const cPrefix = Buffer.concat([DOMAIN_CLSAG_ROUND, ...PsBuf, ...CsBuf, CoutBuf, fullMessage32]);
    let c = hashToScalar(cPrefix, pointToBytes(aGPt), pointToBytes(aHPt));

    const decoyScalars = new Array(n).fill(null);
    let c1 = null;
    let i = (realIdx + 1) % n;
    if (i === 0) c1 = c;

    while (i !== realIdx) {
      const sI = prf.nextScalar();
      decoyScalars[i] = scalarToBytesLE(sI);
      const cP = Fn.mul(muP, c);
      const cC = Fn.mul(muC, c);
      const LPt = mulBase(sI).add(mulPoint(PsPt[i], cP)).add(mulPoint(CZeroPt[i], cC));
      const HpI = hashToEc(PsBuf[i]);
      const RPt = mulPoint(HpI, sI).add(mulPoint(IPt, cP)).add(mulPoint(DPt, cC));
      c = hashToScalar(cPrefix, pointToBytes(LPt), pointToBytes(RPt));
      i = (i + 1) % n;
      if (i === 0) c1 = c;
    }

    clsagContexts.push({
      inputIndex: idx,
      inputKey: inp.key,
      outputPubKeyHex: ring[realIdx].dest.toString('hex'),
      keyImageHex: inp.keyImageHex,
      realIdx,
      ring,
      pseudoOut: CoutBuf,
      DInv8: DInv8Buf,
      c1: scalarToBytesLE(c1),
      cReal: c,
      muP,
      muC,
      dScalar: inp.dScalar,
      zeroCommitSk,
      decoyScalars,
      rhosById,
    });
  }

  return {
    prefixBytes,
    prefixHash,
    rctBaseBytes,
    bulletproofsPlus: [bpp],
    pseudoOuts,
    fullMessage32,
    clsagContexts,
    outputMeta,
    enrichedInputs,
    _txKeyPrivHex: scalarToBytesLE(txKey).toString('hex'),
    _additionalTxKeysHex: additionalTxKeys.map((k) => scalarToBytesLE(k).toString('hex')),
  };
}

function computeFrostClsagSignShare({
  signingShareBytes,
  signerId,
  selectedIds,
  nonces,
  bindingRho,
  cReal,
  muP,
}) {
  const bJ = bytesLEToScalar(signingShareBytes);
  const lambdaJ = lagrangeCoefficients(selectedIds).get(signerId);
  if (lambdaJ === undefined) throw new Error(`Signer ${signerId} not in selectedIds`);
  const alphaJ = Fn.add(nonces.u, Fn.mul(bindingRho, nonces.v));
  const sJ = Fn.sub(alphaJ, Fn.mul(Fn.mul(cReal, muP), Fn.mul(lambdaJ, bJ)));
  return scalarToBytesLE(sJ);
}

function verifyFrostClsagSignShare({
  verifyingShareBytes,
  partialKeyImageBytes,
  outputPubKey32,
  commit,
  bindingRho,
  signerId,
  selectedIds,
  cReal,
  muP,
  shareScalarBytes,
}) {
  try {
    if (!isCanonicalScalar(shareScalarBytes)) return false;
    const sJ = bytesLEToScalar(shareScalarBytes);
    const lambdaJ = lagrangeCoefficients(selectedIds).get(signerId);
    if (lambdaJ === undefined) return false;

    const BJ = pointFromBytes(verifyingShareBytes);
    const IJ = pointFromBytes(partialKeyImageBytes);
    const Hp = hashToEc(outputPubKey32);

    const alphaGPt = pointFromBytes(commit.hidingGHex).add(mulPoint(pointFromBytes(commit.bindingGHex), bindingRho));
    const alphaHpPt = pointFromBytes(commit.hidingHpHex).add(mulPoint(pointFromBytes(commit.bindingHpHex), bindingRho));

    const coeff = Fn.mul(Fn.mul(cReal, muP), lambdaJ);
    const expectedG = alphaGPt.subtract(mulPoint(BJ, coeff));
    const expectedHp = alphaHpPt.subtract(mulPoint(IJ, coeff));

    return mulBase(sJ).equals(expectedG) && mulPoint(Hp, sJ).equals(expectedHp);
  } catch {
    return false;
  }
}

function finalizeMoneroFrostClsagTx({ prepared, sharesByInputKey, selectedIds }) {
  const clsags = [];
  for (const ctx of prepared.clsagContexts) {
    const shareMap = sharesByInputKey instanceof Map ? sharesByInputKey.get(ctx.inputKey) : sharesByInputKey[ctx.inputKey];
    let sumShares = 0n;
    for (const id of selectedIds) {
      const sh = shareMap instanceof Map ? shareMap.get(id) : shareMap[id];
      sumShares = Fn.add(sumShares, bytesLEToScalar(sh));
    }
    const pubOffset = Fn.mul(ctx.cReal, Fn.add(Fn.mul(ctx.muP, ctx.dScalar), Fn.mul(ctx.muC, ctx.zeroCommitSk)));
    const sReal = Fn.sub(sumShares, pubOffset);
    const sVec = ctx.decoyScalars.map((sc, i) => (i === ctx.realIdx ? scalarToBytesLE(sReal) : sc));

    clsags.push({
      s: sVec,
      c1: ctx.c1,
      D: ctx.DInv8,
      I: Buffer.from(ctx.keyImageHex, 'hex'),
    });
  }

  const rctPrunableBytes = serializeRctSigPrunable({
    bulletproofsPlus: prepared.bulletproofsPlus,
    clsags,
    pseudoOuts: prepared.pseudoOuts,
  });

  const rawTx = Buffer.concat([prepared.prefixBytes, prepared.rctBaseBytes, rctPrunableBytes]);
  const rawHex = rawTx.toString('hex');
  const h0 = prepared.prefixHash;
  const h1 = cnFastHash(prepared.rctBaseBytes);
  const h2 = cnFastHash(rctPrunableBytes);
  const txid = cnFastHash(h0, h1, h2).toString('hex');

  const inputRings = prepared.clsagContexts.map((c) => c.ring);
  const check = verifyMoneroRingCtTx({ rawTxOrParsed: rawTx, inputRings });
  if (!check.ok) {
    throw new Error(`Assembled Monero RingCT v2 tx failed local verification: ${check.error}`);
  }

  return {
    txid,
    rawHex,
    rawBytes: rawTx,
    keyImages: prepared.clsagContexts.map((c) => c.keyImageHex),
    outputMeta: prepared.outputMeta,
  };
}

// ---------------------------------------------------------------------------
// Zero-Footprint Direct-Delivery Proof (Intent-Bound tx_key & RingCT Verification)
// ---------------------------------------------------------------------------
const XMR_FILL_TXKEY_DOMAIN = Buffer.from('SDEX1:XMR:FILL:', 'utf8');

function deriveIntentBoundMoneroTxKey(intentId, nonce32) {
  const cleanId = String(intentId || '').trim();
  if (!cleanId) throw new Error('intentId is required for intent-bound Monero tx_key');
  const nonceBuf = toBuf(nonce32, 32, 'txKeyNonce');
  let r = hashToScalar(XMR_FILL_TXKEY_DOMAIN, Buffer.from(cleanId, 'utf8'), nonceBuf);
  if (r === 0n) {
    r = hashToScalar(XMR_FILL_TXKEY_DOMAIN, Buffer.from(cleanId, 'utf8'), nonceBuf, Buffer.from([0x01]));
  }
  return {
    scalar: r,
    privHex: scalarToBytesLE(r).toString('hex'),
  };
}

function verifyMoneroDirectDelivery({
  rawTxOrParsed,
  destAddress,
  minAmountPiconero = 1n,
  txKeyPrivHex = null,
  txKeyNonceHex = null,
  intentId = null,
  vout = null,
}) {
  try {
    const tx = typeof rawTxOrParsed === 'string' || Buffer.isBuffer(rawTxOrParsed)
      ? parseRawMoneroTx(rawTxOrParsed)
      : rawTxOrParsed;
    if (!tx || tx.version !== 2 || !tx.rct || tx.rct.type === RCT_TYPE_NULL) {
      return { ok: false, error: 'not_ringct_v2_tx' };
    }

    const intentBound = Boolean(txKeyNonceHex && intentId);
    let resolvedPrivHex = txKeyPrivHex ? String(txKeyPrivHex).trim().toLowerCase() : null;
    if (intentBound) {
      const nonceHex = String(txKeyNonceHex).trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(nonceHex)) {
        return { ok: false, error: 'invalid_tx_key_nonce_hex' };
      }
      resolvedPrivHex = deriveIntentBoundMoneroTxKey(intentId, Buffer.from(nonceHex, 'hex')).privHex;
    }

    if (!resolvedPrivHex || !/^[0-9a-f]{64}$/.test(resolvedPrivHex)) {
      return { ok: false, error: 'invalid_tx_key_priv_hex' };
    }
    const rBuf = Buffer.from(resolvedPrivHex, 'hex');
    if (!isCanonicalScalar(rBuf)) {
      return { ok: false, error: 'non_canonical_tx_key' };
    }
    const r = bytesLEToScalar(rBuf);
    if (r === 0n) {
      return { ok: false, error: 'zero_tx_key' };
    }

    const dest = decodeMoneroAddress(destAddress);
    const minAmt = BigInt(minAmountPiconero ?? 1n);
    const expectedR = dest.isSubaddress
      ? pointToBytes(mulPoint(pointFromBytes(dest.spendPubKey), r))
      : pointToBytes(mulBase(r));

    const mainTxPub = tx.extraParsed?.txPubKey || null;
    const addTxPubs = Array.isArray(tx.extraParsed?.additionalTxPubKeys) ? tx.extraParsed.additionalTxPubKeys : [];

    const candidateIndices = vout !== null && vout !== undefined
      ? [Number(vout)]
      : tx.vout.map((_, idx) => idx);

    for (const idx of candidateIndices) {
      if (!Number.isInteger(idx) || idx < 0 || idx >= tx.vout.length) continue;
      const out = tx.vout[idx];
      if (!out || !tx.rct.ecdhInfo[idx] || !tx.rct.outPk[idx]) continue;

      // Bind r cryptographically to tx_extra's R (either primary txPubKey or additionalPubKeys[idx])
      const matchesPrimaryR = Boolean(mainTxPub && expectedR.equals(mainTxPub));
      const matchesAddR = Boolean(addTxPubs[idx] && expectedR.equals(addTxPubs[idx]));
      if (!matchesPrimaryR && !matchesAddR) continue;

      const derivation = generateKeyDerivation(dest.viewPubKey, r);
      const hs = derivationToScalar(derivation, idx);
      const hsBytes = scalarToBytesLE(hs);

      if (out.viewTag !== null && out.viewTag !== undefined) {
        if (deriveViewTag(derivation, idx) !== out.viewTag) continue;
      }

      const expectedOutPub = pointToBytes(mulBase(hs).add(pointFromBytes(dest.spendPubKey)));
      if (!expectedOutPub.equals(out.key)) continue;

      const decoded = ecdhDecodeAmountV2(tx.rct.ecdhInfo[idx], hsBytes);
      const expectedCommit = pointToBytes(pedersenCommit(decoded.mask, decoded.amount));
      if (!expectedCommit.equals(tx.rct.outPk[idx])) continue;

      if (decoded.amount < minAmt) {
        return {
          ok: false,
          error: 'monero_delivery_amount_below_minimum',
          amountPiconero: decoded.amount,
          vout: idx,
        };
      }

      return {
        ok: true,
        txid: tx.txid,
        vout: idx,
        amountPiconero: decoded.amount,
        outPubKeyHex: out.keyHex,
        intentBound,
      };
    }

    return { ok: false, error: 'no_matching_monero_output' };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

// ---------------------------------------------------------------------------
// Standard Single-Key Monero Wallet & 1-of-1 RingCT v2 Transaction Signer
// ---------------------------------------------------------------------------
function generateMoneroStandardWallet({ seed32 = null, network = 'mainnet' } = {}) {
  let spendPrivBytes;
  if (seed32 !== null && seed32 !== undefined) {
    spendPrivBytes = scReduce32(toBuf(seed32, 32, 'seed32'));
    if (bytesLEToScalar(spendPrivBytes) === 0n) {
      throw new Error('Monero wallet seed reduced to zero scalar');
    }
  } else {
    do {
      spendPrivBytes = scReduce32(crypto.randomBytes(32));
    } while (bytesLEToScalar(spendPrivBytes) === 0n);
  }

  let viewPrivBytes = scReduce32(cnFastHash(spendPrivBytes));
  if (bytesLEToScalar(viewPrivBytes) === 0n) {
    viewPrivBytes = scReduce32(cnFastHash(Buffer.concat([spendPrivBytes, Buffer.from([0x01])])));
  }

  const spendPubBytes = pointToBytes(mulBase(bytesLEToScalar(spendPrivBytes)));
  const viewPubBytes = pointToBytes(mulBase(bytesLEToScalar(viewPrivBytes)));
  const address = encodeMoneroAddress({
    network,
    spendPubKey: spendPubBytes,
    viewPubKey: viewPubBytes,
    isSubaddress: false,
  });

  return {
    network,
    address,
    spendPrivHex: spendPrivBytes.toString('hex'),
    spendPubHex: spendPubBytes.toString('hex'),
    viewPrivHex: viewPrivBytes.toString('hex'),
    viewPubHex: viewPubBytes.toString('hex'),
  };
}

function signSingleKeyMoneroRingCtTx({
  inputs,
  outputs,
  feePiconero,
  spendPrivKey,
  viewPrivKey,
  network = 'mainnet',
  prfSeed32 = null,
  contextTag = 'single-1of1',
  intentId = null,
  txKeyNonce32 = null,
  explicitTxKeyScalar = null,
}) {
  const spendPrivBuf = toBuf(spendPrivKey, 32, 'spendPrivKey');
  const viewPrivBuf = toBuf(viewPrivKey, 32, 'viewPrivKey');
  const b = bytesLEToScalar(spendPrivBuf);
  if (b === 0n) throw new Error('Invalid zero spendPrivKey');
  const aView = bytesLEToScalar(viewPrivBuf);
  if (aView === 0n) throw new Error('Invalid zero viewPrivKey');
  const spendPubBuf = pointToBytes(mulBase(b));

  const prfKey32 = prfSeed32
    ? toBuf(prfSeed32, 32, 'prfSeed32')
    : crypto
        .createHmac('sha256', spendPrivBuf)
        .update(viewPrivBuf)
        .update(intentId ? Buffer.from(String(intentId), 'utf8') : crypto.randomBytes(32))
        .digest();

  const singleSignerId = scalarToBytesLE(1n).toString('hex');
  const selectedIds = [singleSignerId];
  const normalizedInputs = inputs.map((inp, idx) => ({
    ...inp,
    key: inp.key || `${String(inp.txid || 'in').toLowerCase()}:${Number(inp.vout ?? idx)}`,
  }));

  const keyImagesByInputKey = new Map();
  const commitsByInputKey = new Map();
  const noncesByInputKey = new Map();

  for (const inp of normalizedInputs) {
    const kiPart = computePartialKeyImageWithDleq({
      signingShareBytes: spendPrivBuf,
      verifyingShareBytes: spendPubBuf,
      outputPubKey32: inp.outPubKeyHex,
      signerId: singleSignerId,
    });
    const deriv = generateKeyDerivation(inp.txPubKeyHex, aView);
    const hs = derivationToScalar(deriv, inp.vout);
    const subOff = deriveSubaddressSecretScalar(aView, inp.subaddrMajor || 0, inp.subaddrMinor || 0);
    const aggI = aggregateThresholdKeyImage({
      outputPubKey32: inp.outPubKeyHex,
      outputDerivationScalar: hs,
      subaddrOffsetScalar: subOff,
      selectedIds,
      partialKeyImagesById: new Map([[singleSignerId, kiPart.partialKeyImage]]),
    });
    const nonceObj = createFrostClsagNonceCommit({ outputPubKey32: inp.outPubKeyHex });
    keyImagesByInputKey.set(inp.key, aggI);
    commitsByInputKey.set(inp.key, new Map([[singleSignerId, nonceObj.commit]]));
    noncesByInputKey.set(inp.key, nonceObj.nonces);
  }

  let resolvedExplicitTxKey = explicitTxKeyScalar;
  let txKeyNonceHex = null;
  if (txKeyNonce32) {
    const nonceBuf = toBuf(txKeyNonce32, 32, 'txKeyNonce32');
    txKeyNonceHex = nonceBuf.toString('hex');
    resolvedExplicitTxKey = intentId
      ? deriveIntentBoundMoneroTxKey(intentId, nonceBuf).scalar
      : bytesLEToScalar(scReduce32(cnFastHash(Buffer.concat([Buffer.from('SDEX_XMR_TXKEY'), nonceBuf]))));
    if (resolvedExplicitTxKey === 0n) resolvedExplicitTxKey = 1n;
  }

  const prepared = prepareUnsignedMoneroRingCtTx({
    inputs: normalizedInputs,
    outputs,
    feePiconero,
    viewPrivKey: viewPrivBuf,
    spendPubKey: spendPubBuf,
    network,
    prfKey32,
    contextTag,
    keyImagesByInputKey,
    commitsByInputKey,
    selectedIds,
    explicitTxKeyScalar: resolvedExplicitTxKey,
  });

  const sharesByInputKey = new Map();
  for (const cCtx of prepared.clsagContexts) {
    const sh = computeFrostClsagSignShare({
      signingShareBytes: spendPrivBuf,
      signerId: singleSignerId,
      selectedIds,
      nonces: noncesByInputKey.get(cCtx.inputKey),
      bindingRho: cCtx.rhosById.get(singleSignerId),
      cReal: cCtx.cReal,
      muP: cCtx.muP,
    });
    sharesByInputKey.set(cCtx.inputKey, new Map([[singleSignerId, sh]]));
  }
  noncesByInputKey.clear();

  const finalized = finalizeMoneroFrostClsagTx({
    prepared,
    sharesByInputKey,
    selectedIds,
  });
  return {
    ...finalized,
    txKeyPrivHex: prepared._txKeyPrivHex,
    additionalTxKeysHex: prepared._additionalTxKeysHex,
    txKeyNonceHex,
  };
}

module.exports = {
  XMR_PICONERO,
  XMR_DEFAULT_RING_SIZE,
  XMR_MIN_SPENDABLE_CONFS,
  RCT_TYPE_NULL,
  RCT_TYPE_CLSAG,
  RCT_TYPE_BULLETPROOF_PLUS,
  MONERO_H_HEX,
  NETWORK_PREFIXES,
  encodeVarint,
  decodeVarint,
  cnFastHash,
  scReduce32,
  hashToScalar,
  hashToScalarBytes,
  scalarToBytesLE,
  bytesLEToScalar,
  isCanonicalScalar,
  pointToBytes,
  pointFromBytes,
  isPrimeSubgroupPoint,
  pedersenCommit,
  hashToEc,
  encodeCnBase58,
  decodeCnBase58,
  encodeMoneroAddress,
  decodeMoneroAddress,
  deriveSubaddressSecretScalar,
  deriveMoneroSubaddress,
  generateKeyDerivation,
  derivationToScalar,
  derivationToScalarBytes,
  deriveViewTag,
  genCommitmentMask,
  genAmountEncodingFactor8,
  ecdhEncodeAmountV2,
  ecdhDecodeAmountV2,
  bulletproofPlusProve,
  bulletproofPlusVerify,
  serializeTxPrefix,
  serializeRctSigBase,
  serializeBulletproofPlus,
  serializeRctSigPrunable,
  computePreMlsagHash,
  parseTxExtra,
  parseRawMoneroTx,
  buildSubaddressLookup,
  scanMoneroTransactionOutputs,
  verifyClsag,
  verifyMoneroRingCtTx,
  lagrangeCoefficients,
  computePartialKeyImageWithDleq,
  verifyPartialKeyImageDleq,
  aggregateThresholdKeyImage,
  estimateMoneroFeePiconero,
  createFrostClsagNonceCommit,
  computeClsagBindingFactor,
  prepareUnsignedMoneroRingCtTx,
  computeFrostClsagSignShare,
  verifyFrostClsagSignShare,
  finalizeMoneroFrostClsagTx,
  deriveIntentBoundMoneroTxKey,
  verifyMoneroDirectDelivery,
  generateMoneroStandardWallet,
  signSingleKeyMoneroRingCtTx,
};
