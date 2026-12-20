'use strict';

/**
 * Zero-dependency ISO 20022-aligned Algorand canonical MsgPack codec and
 * RFC 9591 ed25519_FROST single-key threshold vault builder (ALGO `pay` + ASA `axfer`).
 */

const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_MAP = new Map([...BASE32_ALPHABET].map((ch, idx) => [ch, idx]));

function sha512_256(buf) {
  return crypto.createHash('sha512-256').update(buf).digest();
}

function base32EncodeNoPad(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function base32DecodeNoPad(str) {
  const clean = String(str || '').trim().toUpperCase().replace(/=+$/, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_MAP.get(ch);
    if (idx === undefined) throw new Error(`Invalid Algorand Base32 char "${ch}"`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function encodeAlgorandAddress(pubKey32) {
  const raw = Buffer.isBuffer(pubKey32)
    ? pubKey32
    : pubKey32 instanceof Uint8Array
      ? Buffer.from(pubKey32)
      : Buffer.from(String(pubKey32).trim(), 'hex');
  if (raw.length !== 32) {
    throw new Error(`Algorand Ed25519 public key must be 32 bytes (got ${raw.length})`);
  }
  const checksum4 = sha512_256(raw).subarray(28, 32);
  return base32EncodeNoPad(Buffer.concat([raw, checksum4]));
}

function decodeAlgorandAddress(addr) {
  const decoded = base32DecodeNoPad(addr);
  if (decoded.length !== 36) {
    throw new Error(`Invalid Algorand address decoded length (${decoded.length})`);
  }
  const pub32 = decoded.subarray(0, 32);
  const chk4 = decoded.subarray(32, 36);
  const expected = sha512_256(pub32).subarray(28, 32);
  if (!chk4.equals(expected)) {
    throw new Error(`Invalid Algorand address checksum: ${addr}`);
  }
  return Buffer.from(pub32);
}

function isValidAlgorandAddress(addr) {
  try {
    return decodeAlgorandAddress(addr).length === 32;
  } catch {
    return false;
  }
}

function isAlgorandZeroValue(v) {
  if (v === null || v === undefined || v === false) return true;
  if (v === 0 || v === 0n) return true;
  if (typeof v === 'string' && v.length === 0) return true;
  if (Buffer.isBuffer(v) && v.length === 0) return true;
  if (v instanceof Uint8Array && v.length === 0) return true;
  if (Array.isArray(v) && v.length === 0) return true;
  return false;
}

function encodeMsgPackUint(n) {
  const v = typeof n === 'bigint' ? n : BigInt(n);
  if (v < 0n) throw new RangeError(`Algorand MsgPack uint cannot be negative: ${v}`);
  if (v <= 0x7fn) return Buffer.from([Number(v)]);
  if (v <= 0xffn) return Buffer.from([0xcc, Number(v)]);
  if (v <= 0xffffn) {
    const b = Buffer.alloc(3);
    b[0] = 0xcd;
    b.writeUInt16BE(Number(v), 1);
    return b;
  }
  if (v <= 0xffffffffn) {
    const b = Buffer.alloc(5);
    b[0] = 0xce;
    b.writeUInt32BE(Number(v), 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = 0xcf;
  b.writeBigUInt64BE(v, 1);
  return b;
}

function encodeMsgPackStr(str) {
  const bytes = Buffer.from(str, 'utf8');
  const len = bytes.length;
  if (len <= 31) return Buffer.concat([Buffer.from([0xa0 | len]), bytes]);
  if (len <= 0xff) return Buffer.concat([Buffer.from([0xd9, len]), bytes]);
  const hdr = Buffer.alloc(3);
  hdr[0] = 0xda;
  hdr.writeUInt16BE(len, 1);
  return Buffer.concat([hdr, bytes]);
}

function encodeMsgPackBin(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = b.length;
  if (len <= 0xff) return Buffer.concat([Buffer.from([0xc4, len]), b]);
  const hdr = Buffer.alloc(3);
  hdr[0] = 0xc5;
  hdr.writeUInt16BE(len, 1);
  return Buffer.concat([hdr, b]);
}

function encodeAlgorandCanonicalMsgPack(val) {
  if (Buffer.isBuffer(val) || val instanceof Uint8Array) return encodeMsgPackBin(val);
  if (typeof val === 'number' || typeof val === 'bigint') return encodeMsgPackUint(val);
  if (typeof val === 'string') return encodeMsgPackStr(val);
  if (typeof val === 'boolean') return Buffer.from([val ? 0xc3 : 0xc2]);
  if (Array.isArray(val)) {
    const len = val.length;
    const hdr = len <= 15 ? Buffer.from([0x90 | len]) : Buffer.from([0xdc, (len >> 8) & 0xff, len & 0xff]);
    return Buffer.concat([hdr, ...val.map((item) => encodeAlgorandCanonicalMsgPack(item))]);
  }
  if (val && typeof val === 'object') {
    const entries = Object.keys(val)
      .filter((k) => !isAlgorandZeroValue(val[k]))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const len = entries.length;
    const hdr = len <= 15 ? Buffer.from([0x80 | len]) : Buffer.from([0xde, (len >> 8) & 0xff, len & 0xff]);
    const parts = [hdr];
    for (const k of entries) {
      parts.push(encodeMsgPackStr(k));
      parts.push(encodeAlgorandCanonicalMsgPack(val[k]));
    }
    return Buffer.concat(parts);
  }
  throw new Error(`Unsupported Algorand MsgPack type: ${typeof val}`);
}

function buildAlgorandPayTx({
  fromAddress,
  toAddress,
  amountMicroAlgos,
  feeMicroAlgos = 1000n,
  firstValid,
  lastValid,
  genesisId = 'mainnet-v1.0',
  genesisHashBase64,
  noteText = '',
}) {
  const snd = decodeAlgorandAddress(fromAddress);
  const rcv = decodeAlgorandAddress(toAddress);
  const gh = Buffer.from(String(genesisHashBase64 || ''), 'base64');
  if (gh.length !== 32) {
    throw new Error(`Invalid Algorand genesisHashBase64 length (${gh.length}, expected 32)`);
  }
  const amt = BigInt(amountMicroAlgos);
  if (amt < 0n) throw new RangeError('Algorand amount cannot be negative');

  const txnObj = {
    amt,
    fee: BigInt(feeMicroAlgos),
    fv: BigInt(firstValid),
    gen: String(genesisId),
    gh,
    lv: BigInt(lastValid),
    ...(noteText ? { note: Buffer.from(String(noteText), 'utf8') } : {}),
    rcv,
    snd,
    type: 'pay',
  };

  const txnMsgpack = encodeAlgorandCanonicalMsgPack(txnObj);
  const signingBytes = Buffer.concat([Buffer.from('TX', 'ascii'), txnMsgpack]);
  const txid = base32EncodeNoPad(sha512_256(signingBytes));
  return { txnObj, txnMsgpack, signingBytes, txid };
}

function buildAlgorandAssetTransferTx({
  fromAddress,
  toAddress,
  assetId,
  amountAtomic,
  feeMicroAlgos = 1000n,
  firstValid,
  lastValid,
  genesisId = 'mainnet-v1.0',
  genesisHashBase64,
  noteText = '',
}) {
  const snd = decodeAlgorandAddress(fromAddress);
  const arcv = decodeAlgorandAddress(toAddress);
  const gh = Buffer.from(String(genesisHashBase64 || ''), 'base64');
  if (gh.length !== 32) {
    throw new Error(`Invalid Algorand genesisHashBase64 length (${gh.length}, expected 32)`);
  }
  const aamt = BigInt(amountAtomic);
  const xaid = BigInt(assetId);
  if (xaid <= 0n) throw new RangeError('Algorand ASA assetId must be > 0');
  if (aamt < 0n) throw new RangeError('Algorand ASA amount cannot be negative');

  // Note: When aamt === 0n and snd === arcv, canonical MsgPack omits `aamt`, which is Algorand's exact ASA opt-in tx.
  const txnObj = {
    ...(aamt > 0n ? { aamt } : {}),
    arcv,
    fee: BigInt(feeMicroAlgos),
    fv: BigInt(firstValid),
    gen: String(genesisId),
    gh,
    lv: BigInt(lastValid),
    ...(noteText ? { note: Buffer.from(String(noteText), 'utf8') } : {}),
    snd,
    type: 'axfer',
    xaid,
  };

  const txnMsgpack = encodeAlgorandCanonicalMsgPack(txnObj);
  const signingBytes = Buffer.concat([Buffer.from('TX', 'ascii'), txnMsgpack]);
  const txid = base32EncodeNoPad(sha512_256(signingBytes));
  return { txnObj, txnMsgpack, signingBytes, txid };
}

function assembleSignedAlgorandFrostTx({ txnMsgpack, signature64, signerPub32 = null }) {
  const txnBuf = Buffer.isBuffer(txnMsgpack) ? txnMsgpack : Buffer.from(txnMsgpack, 'hex');
  const sigBuf = Buffer.isBuffer(signature64) ? signature64 : Buffer.from(signature64);
  if (sigBuf.length !== 64) {
    throw new Error(`Invalid Algorand Ed25519 signature length: ${sigBuf.length}`);
  }
  const signingBytes = Buffer.concat([Buffer.from('TX', 'ascii'), txnBuf]);
  if (signerPub32) {
    const pub32 = Buffer.isBuffer(signerPub32)
      ? signerPub32
      : signerPub32 instanceof Uint8Array
        ? Buffer.from(signerPub32)
        : decodeAlgorandAddress(signerPub32);
    if (!ed25519.verify(Uint8Array.from(sigBuf), Uint8Array.from(signingBytes), Uint8Array.from(pub32))) {
      throw new Error('Algorand Ed25519 signature failed verification against vault public key');
    }
  }

  // Canonical Algorand SignedTxn map: { "sig": bin64, "txn": <canonical txn msgpack> }
  const signedBytes = Buffer.concat([
    Buffer.from([0x82]), // fixmap(2)
    encodeMsgPackStr('sig'),
    encodeMsgPackBin(sigBuf),
    encodeMsgPackStr('txn'),
    txnBuf,
  ]);

  const txid = base32EncodeNoPad(sha512_256(signingBytes));
  return {
    signedBytes,
    signedHex: signedBytes.toString('hex'),
    signedBase64: signedBytes.toString('base64'),
    txid,
  };
}

function deriveAlgorandWalletFromPrivKey(privKey32) {
  const priv = Buffer.isBuffer(privKey32)
    ? privKey32
    : privKey32 instanceof Uint8Array
      ? Buffer.from(privKey32)
      : Buffer.from(String(privKey32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (priv.length !== 32) {
    throw new Error(`Algorand Ed25519 private key must be 32 bytes (got ${priv.length})`);
  }
  const pub32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv)));
  return {
    privKey32: priv,
    pubKey32: pub32,
    pubKeyHex: pub32.toString('hex'),
    address: encodeAlgorandAddress(pub32),
  };
}

/**
 * Signs an Algorand ARC-1 / Vestige v4 atomic transaction group (`[{ txn: base64, signers?: [...] }]`)
 * and concatenates the canonical MsgPack `SignedTxn` payloads for direct POST to `/v2/transactions`.
 */
function signAlgorandAtomicTxGroup({ txns, privKey32, signerAddress = null }) {
  if (!Array.isArray(txns) || txns.length === 0) {
    throw new Error('signAlgorandAtomicTxGroup requires a non-empty txns array');
  }
  const wallet = deriveAlgorandWalletFromPrivKey(privKey32);
  if (signerAddress && signerAddress !== wallet.address) {
    throw new Error(`Algorand signerAddress mismatch (${signerAddress} !== ${wallet.address})`);
  }

  const signedBlobs = [];
  const txids = [];
  for (const item of txns) {
    const rawB64 = typeof item === 'string' ? item : (item?.txn || item?.signedTxn || '');
    const rawBuf = Buffer.isBuffer(item) ? item : Buffer.from(String(rawB64).trim(), 'base64');
    if (rawBuf.length === 0) {
      throw new Error('Empty transaction entry in Algorand atomic group');
    }
    const skipUserSig = Boolean(
      item && typeof item === 'object' && Array.isArray(item.signers) && item.signers.length === 0
    );
    if (skipUserSig) {
      signedBlobs.push(rawBuf);
      continue;
    }
    const signingBytes = Buffer.concat([Buffer.from('TX', 'ascii'), rawBuf]);
    const sig64 = Buffer.from(ed25519.sign(Uint8Array.from(signingBytes), Uint8Array.from(wallet.privKey32)));
    const assembled = assembleSignedAlgorandFrostTx({
      txnMsgpack: rawBuf,
      signature64: sig64,
      signerPub32: wallet.pubKey32,
    });
    signedBlobs.push(assembled.signedBytes);
    txids.push(assembled.txid);
  }

  const signedGroupBytes = Buffer.concat(signedBlobs);
  return {
    address: wallet.address,
    signedGroupBytes,
    signedGroupBase64: signedGroupBytes.toString('base64'),
    signedGroupHex: signedGroupBytes.toString('hex'),
    signedTxnsBase64: signedBlobs.map((b) => b.toString('base64')),
    txids,
    primaryTxid: txids[0] || null,
  };
}

module.exports = {
  sha512_256,
  base32EncodeNoPad,
  base32DecodeNoPad,
  encodeAlgorandAddress,
  decodeAlgorandAddress,
  isValidAlgorandAddress,
  encodeAlgorandCanonicalMsgPack,
  buildAlgorandPayTx,
  buildAlgorandAssetTransferTx,
  assembleSignedAlgorandFrostTx,
  deriveAlgorandWalletFromPrivKey,
  signAlgorandAtomicTxGroup,
};
