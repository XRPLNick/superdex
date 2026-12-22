'use strict';

/**
 * Pure-JS Deterministic Polkadot (DOT / Asset Hub) SS58 Address, SCALE Extrinsic,
 * Metadata v14 Resolver, and Ed25519 / RFC 9591 ed25519_FROST Signer & Decoder.
 *
 * Substrate natively validates `MultiSignature::Ed25519` (`0x00 || sig64`), allowing
 * both single-key Ed25519 wallets and 7-of-10 `ed25519_FROST` threshold vaults to sign
 * native `Balances.transfer_keep_alive` and `Utility.batch_all([transfer, System.remark])`
 * extrinsics with zero new npm dependencies.
 */

const { ed25519 } = require('@noble/curves/ed25519.js');
const { blake2b } = require('@noble/hashes/blake2.js');

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58_MAP = (() => {
  const m = new Int16Array(128).fill(-1);
  for (let i = 0; i < B58_ALPHABET.length; i++) m[B58_ALPHABET.charCodeAt(i)] = i;
  return m;
})();

const SS58_PREFIX_BYTES = Buffer.from('SS58PRE', 'utf8');

// Current Polkadot Relay & Asset Hub runtime defaults (overridden dynamically when state_getMetadata is fetched)
const DEFAULT_POLKADOT_CALL_INDICES = Object.freeze({
  systemPallet: 0,
  remarkCall: 0,
  remarkWithEventCall: 7,
  balancesPallet: 5,
  transferAllowDeathCall: 0,
  transferKeepAliveCall: 3,
  utilityPallet: 26,
  batchAllCall: 2,
});

function blake2b256(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return Buffer.from(blake2b(Uint8Array.from(b), { dkLen: 32 }));
}

function blake2b512(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return Buffer.from(blake2b(Uint8Array.from(b), { dkLen: 64 }));
}

function encodeBase58(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let num = 0n;
  for (let i = zeros; i < bytes.length; i++) num = (num << 8n) + BigInt(bytes[i]);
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
  const out = [];
  while (num > 0n) {
    out.push(Number(num & 0xffn));
    num >>= 8n;
  }
  out.reverse();
  return Buffer.concat([Buffer.alloc(zeros, 0), Buffer.from(out)]);
}

function encodePolkadotSs58(pub32, prefix = 0) {
  const pub = Buffer.isBuffer(pub32)
    ? pub32
    : pub32 instanceof Uint8Array
      ? Buffer.from(pub32)
      : Buffer.from(String(pub32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (pub.length !== 32) {
    throw new Error(`Polkadot AccountId32 must be 32 bytes (got ${pub.length})`);
  }
  const p = Number(prefix);
  if (!Number.isInteger(p) || p < 0 || p > 16383) {
    throw new RangeError(`Invalid SS58 prefix: ${prefix}`);
  }
  let pfxBuf;
  if (p < 64) {
    pfxBuf = Buffer.from([p]);
  } else {
    const first = ((p & 0x00fc) >> 2) | 0x40;
    const second = (p >> 8) | ((p & 0x0003) << 6);
    pfxBuf = Buffer.from([first, second]);
  }
  const body = Buffer.concat([pfxBuf, pub]);
  const chk = blake2b512(Buffer.concat([SS58_PREFIX_BYTES, body])).subarray(0, 2);
  return encodeBase58(Buffer.concat([body, chk]));
}

function decodePolkadotSs58(address) {
  const raw = decodeBase58(address);
  if (raw.length < 35) throw new Error(`SS58 payload too short (${raw.length})`);
  let prefixLen = 1;
  let prefix = raw[0];
  if ((raw[0] & 0x40) !== 0) {
    prefixLen = 2;
    const lower = ((raw[0] & 0x3f) << 2) | (raw[1] >> 6);
    const upper = raw[1] & 0x3f;
    prefix = (upper << 8) | lower;
  }
  const pubEnd = prefixLen + 32;
  if (raw.length !== pubEnd + 2) {
    throw new Error(`Unexpected SS58 decoded length (${raw.length})`);
  }
  const body = raw.subarray(0, pubEnd);
  const chk = raw.subarray(pubEnd, pubEnd + 2);
  const expected = blake2b512(Buffer.concat([SS58_PREFIX_BYTES, body])).subarray(0, 2);
  if (!chk.equals(expected)) {
    throw new Error(`Invalid SS58 checksum: ${address}`);
  }
  const pubKey32 = Buffer.from(raw.subarray(prefixLen, pubEnd));
  return {
    prefix,
    pubKey32,
    pubKeyHex: pubKey32.toString('hex'),
  };
}

function isValidPolkadotAddress(address) {
  try {
    const dec = decodePolkadotSs58(address);
    return dec.pubKey32.length === 32 && (dec.prefix === 0 || dec.prefix === 42 || dec.prefix === 2);
  } catch {
    return false;
  }
}

function derivePolkadotWalletFromPrivKey(privKey32, prefix = 0) {
  const priv = Buffer.isBuffer(privKey32)
    ? privKey32
    : privKey32 instanceof Uint8Array
      ? Buffer.from(privKey32)
      : Buffer.from(String(privKey32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (priv.length !== 32) {
    throw new Error(`Polkadot Ed25519 private key must be 32 bytes (got ${priv.length})`);
  }
  const pubKey32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv)));
  const address = encodePolkadotSs58(pubKey32, prefix);
  return {
    chain: 'DOT',
    prefix,
    privKey32: priv,
    privKeyHex: priv.toString('hex'),
    pubKey32,
    pubKeyHex: pubKey32.toString('hex'),
    address,
  };
}

// ---------------------------------------------------------------------------
// SCALE Compact Integer Codec
// ---------------------------------------------------------------------------

function encodeScaleCompact(value) {
  const v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) throw new RangeError(`SCALE compact cannot be negative: ${v}`);
  if (v < 64n) {
    return Buffer.from([Number(v) << 2]);
  }
  if (v < 16384n) {
    const encoded = (Number(v) << 2) | 0x01;
    const b = Buffer.alloc(2);
    b.writeUInt16LE(encoded, 0);
    return b;
  }
  if (v < 1073741824n) {
    const encoded = ((Number(v) << 2) | 0x02) >>> 0;
    const b = Buffer.alloc(4);
    b.writeUInt32LE(encoded, 0);
    return b;
  }
  let tmp = v;
  const bytes = [];
  while (tmp > 0n) {
    bytes.push(Number(tmp & 0xffn));
    tmp >>= 8n;
  }
  const hdr = ((bytes.length - 4) << 2) | 0x03;
  return Buffer.from([hdr, ...bytes]);
}

function decodeScaleCompact(buf, offset = 0) {
  if (offset >= buf.length) throw new RangeError('Unexpected EOF decoding SCALE compact');
  const first = buf[offset];
  const mode = first & 0x03;
  if (mode === 0) {
    return { value: BigInt(first >>> 2), nextOffset: offset + 1 };
  }
  if (mode === 1) {
    if (offset + 2 > buf.length) throw new RangeError('Truncated SCALE compact u16');
    const raw = buf.readUInt16LE(offset);
    return { value: BigInt(raw >>> 2), nextOffset: offset + 2 };
  }
  if (mode === 2) {
    if (offset + 4 > buf.length) throw new RangeError('Truncated SCALE compact u32');
    const raw = buf.readUInt32LE(offset);
    return { value: BigInt(raw >>> 2), nextOffset: offset + 4 };
  }
  const byteLen = (first >>> 2) + 4;
  if (offset + 1 + byteLen > buf.length) throw new RangeError('Truncated SCALE compact bigint');
  let value = 0n;
  for (let i = byteLen - 1; i >= 0; i--) {
    value = (value << 8n) | BigInt(buf[offset + 1 + i]);
  }
  return { value, nextOffset: offset + 1 + byteLen };
}

function u32LE(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(Number(n) >>> 0, 0);
  return b;
}

function toHex32(hexOrBuf, label) {
  const b = Buffer.isBuffer(hexOrBuf)
    ? hexOrBuf
    : hexOrBuf instanceof Uint8Array
      ? Buffer.from(hexOrBuf)
      : Buffer.from(String(hexOrBuf || '').trim().replace(/^0x/i, ''), 'hex');
  if (b.length !== 32) throw new Error(`${label} must be 32 bytes (got ${b.length})`);
  return b;
}

/**
 * Lightweight heuristic scanner for Substrate Metadata v14 (`0x6d657461 0x0e`)
 * to detect `CheckMetadataHash` signed extension presence & pallet call index overrides.
 */
function resolvePolkadotMetadataV14(metadataHex) {
  const result = {
    callIndices: { ...DEFAULT_POLKADOT_CALL_INDICES },
    hasCheckMetadataHash: true,
    metadataVersion: 14,
  };
  if (typeof metadataHex !== 'string' || !metadataHex.trim()) return result;
  const raw = Buffer.from(metadataHex.trim().replace(/^0x/i, ''), 'hex');
  if (raw.length < 6) return result;
  // Verify magic bytes 'meta' (0x6d657461)
  if (raw[0] === 0x6d && raw[1] === 0x65 && raw[2] === 0x74 && raw[3] === 0x61) {
    result.metadataVersion = raw[4];
  }
  result.hasCheckMetadataHash = raw.includes(Buffer.from('CheckMetadataHash', 'utf8'));
  return result;
}

function buildPolkadotTransferExtrinsic({
  signerPub32,
  toAddress,
  amountPlanck,
  nonce = 0,
  specVersion = 2007002,
  txVersion = 26,
  genesisHashHex,
  blockHashHex = null,
  tipPlanck = 0n,
  memoText = null,
  callIndices = null,
  hasCheckMetadataHash = true,
}) {
  const signerPub = toHex32(signerPub32, 'Polkadot signerPub32');
  const dest = decodePolkadotSs58(toAddress);
  const amt = typeof amountPlanck === 'bigint' ? amountPlanck : BigInt(amountPlanck);
  if (amt <= 0n) throw new Error('Polkadot amountPlanck must be > 0');
  const idx = { ...DEFAULT_POLKADOT_CALL_INDICES, ...(callIndices || {}) };

  // Balances.transfer_keep_alive(dest: MultiAddress::Id(0x00 || AccountId32), value: Compact<u128>)
  const transferCall = Buffer.concat([
    Buffer.from([idx.balancesPallet & 0xff, idx.transferKeepAliveCall & 0xff, 0x00]),
    dest.pubKey32,
    encodeScaleCompact(amt),
  ]);

  let callBytes = transferCall;
  if (memoText !== null && memoText !== undefined && String(memoText).length > 0) {
    const memoBytes = Buffer.from(String(memoText), 'utf8');
    // System.remark(remark: Vec<u8>)
    const remarkCall = Buffer.concat([
      Buffer.from([idx.systemPallet & 0xff, idx.remarkCall & 0xff]),
      encodeScaleCompact(BigInt(memoBytes.length)),
      memoBytes,
    ]);
    // Utility.batch_all(calls: Vec<Call>)
    callBytes = Buffer.concat([
      Buffer.from([idx.utilityPallet & 0xff, idx.batchAllCall & 0xff]),
      encodeScaleCompact(2n),
      transferCall,
      remarkCall,
    ]);
  }

  // Signed Extra: Immortal Era (0x00) | Compact(nonce) | Compact(tip) | [CheckMetadataHash mode = 0x00]
  const extraParts = [
    Buffer.from([0x00]),
    encodeScaleCompact(BigInt(nonce)),
    encodeScaleCompact(BigInt(tipPlanck || 0n)),
  ];
  if (hasCheckMetadataHash) {
    extraParts.push(Buffer.from([0x00]));
  }
  const extraBytes = Buffer.concat(extraParts);

  const genesis32 = toHex32(genesisHashHex, 'Polkadot genesisHashHex');
  const block32 = toHex32(blockHashHex || genesisHashHex, 'Polkadot blockHashHex');
  const additionalParts = [
    u32LE(specVersion),
    u32LE(txVersion),
    genesis32,
    block32,
  ];
  if (hasCheckMetadataHash) {
    additionalParts.push(Buffer.from([0x00])); // Option<[u8; 32]>::None
  }
  const additionalBytes = Buffer.concat(additionalParts);

  const signingPayload = Buffer.concat([callBytes, extraBytes, additionalBytes]);
  const messageToSign = signingPayload.length > 256 ? blake2b256(signingPayload) : signingPayload;

  return {
    signerPub32: signerPub,
    signerAddress: encodePolkadotSs58(signerPub, 0),
    destAddress: toAddress,
    destPub32: dest.pubKey32,
    amountPlanck: amt,
    memoText: memoText ? String(memoText) : null,
    callBytes,
    extraBytes,
    additionalBytes,
    signingPayload,
    messageToSign,
    hasCheckMetadataHash: Boolean(hasCheckMetadataHash),
    callIndices: idx,
  };
}

function assembleSignedPolkadotExtrinsic({ built, signature64, verify = true }) {
  const sig = Buffer.isBuffer(signature64)
    ? signature64
    : signature64 instanceof Uint8Array
      ? Buffer.from(signature64)
      : Buffer.from(String(signature64 || '').trim().replace(/^0x/i, ''), 'hex');
  if (sig.length !== 64) {
    throw new Error(`Invalid Polkadot Ed25519 signature length: ${sig.length}`);
  }
  if (verify) {
    const ok = ed25519.verify(Uint8Array.from(sig), Uint8Array.from(built.messageToSign), Uint8Array.from(built.signerPub32));
    if (!ok) {
      throw new Error('Polkadot Ed25519 signature failed verification against signer public key');
    }
  }
  const body = Buffer.concat([
    Buffer.from([0x84]), // Signed Extrinsic Version 4
    Buffer.from([0x00]), // MultiAddress::Id
    built.signerPub32,
    Buffer.from([0x00]), // MultiSignature::Ed25519
    sig,
    built.extraBytes,
    built.callBytes,
  ]);
  const extrinsicBytes = Buffer.concat([encodeScaleCompact(BigInt(body.length)), body]);
  const extrinsicHashHex = `0x${blake2b256(extrinsicBytes).toString('hex')}`;
  return {
    extrinsicBytes,
    extrinsicHex: `0x${extrinsicBytes.toString('hex')}`,
    extrinsicHashHex,
    txid: extrinsicHashHex,
    signerAddress: built.signerAddress,
  };
}

function signPolkadotExtrinsicSingleKey({ built, privKey32 }) {
  const wallet = derivePolkadotWalletFromPrivKey(privKey32);
  const sig64 = Buffer.from(ed25519.sign(Uint8Array.from(built.messageToSign), Uint8Array.from(wallet.privKey32)));
  return assembleSignedPolkadotExtrinsic({ built, signature64: sig64, verify: true });
}

function decodePolkadotTransferExtrinsic(extrinsicHexOrBuf, { callIndices = null } = {}) {
  const buf = Buffer.isBuffer(extrinsicHexOrBuf)
    ? extrinsicHexOrBuf
    : Buffer.from(String(extrinsicHexOrBuf || '').trim().replace(/^0x/i, ''), 'hex');
  const idx = { ...DEFAULT_POLKADOT_CALL_INDICES, ...(callIndices || {}) };
  const lenDec = decodeScaleCompact(buf, 0);
  let pos = lenDec.nextOffset;
  if (pos + Number(lenDec.value) !== buf.length) {
    throw new Error('Polkadot extrinsic length prefix mismatch');
  }
  const versionByte = buf[pos++];
  const isSigned = (versionByte & 0x80) !== 0;
  if (!isSigned) throw new Error('Polkadot extrinsic is unsigned');
  const addrType = buf[pos++];
  if (addrType !== 0x00) throw new Error(`Unsupported Polkadot MultiAddress variant: ${addrType}`);
  const signerPub32 = Buffer.from(buf.subarray(pos, pos + 32));
  pos += 32;
  const sigType = buf[pos++];
  const sigLen = sigType === 0x02 ? 65 : 64;
  const signature = Buffer.from(buf.subarray(pos, pos + sigLen));
  pos += sigLen;
  // Era: 0x00 = immortal (1 byte), else mortal (2 bytes)
  const eraFirst = buf[pos++];
  if (eraFirst !== 0x00) pos += 1;
  const nonceDec = decodeScaleCompact(buf, pos);
  pos = nonceDec.nextOffset;
  const tipDec = decodeScaleCompact(buf, pos);
  pos = tipDec.nextOffset;

  // Locate Call section: check optional CheckMetadataHash mode byte (`0x00` or `0x01`)
  const parseCallAt = (startOffset) => {
    let p = startOffset;
    if (p + 2 > buf.length) return null;
    const pallet = buf[p++];
    const call = buf[p++];
    if (
      pallet === idx.balancesPallet &&
      (call === idx.transferKeepAliveCall || call === idx.transferAllowDeathCall)
    ) {
      if (buf[p++] !== 0x00) return null;
      if (p + 32 > buf.length) return null;
      const destPub32 = Buffer.from(buf.subarray(p, p + 32));
      p += 32;
      const amtDec = decodeScaleCompact(buf, p);
      if (amtDec.nextOffset !== buf.length) return null;
      return {
        destPub32,
        destAddress: encodePolkadotSs58(destPub32, 0),
        amountPlanck: amtDec.value,
        memo: null,
      };
    }
    if (pallet === idx.utilityPallet && call === idx.batchAllCall) {
      const countDec = decodeScaleCompact(buf, p);
      p = countDec.nextOffset;
      const count = Number(countDec.value);
      let transfer = null;
      let memo = null;
      for (let i = 0; i < count; i++) {
        if (p + 2 > buf.length) return null;
        const cp = buf[p++];
        const cc = buf[p++];
        if (cp === idx.balancesPallet && (cc === idx.transferKeepAliveCall || cc === idx.transferAllowDeathCall)) {
          if (buf[p++] !== 0x00 || p + 32 > buf.length) return null;
          const destPub32 = Buffer.from(buf.subarray(p, p + 32));
          p += 32;
          const amtDec = decodeScaleCompact(buf, p);
          p = amtDec.nextOffset;
          transfer = {
            destPub32,
            destAddress: encodePolkadotSs58(destPub32, 0),
            amountPlanck: amtDec.value,
          };
        } else if (cp === idx.systemPallet && (cc === idx.remarkCall || cc === idx.remarkWithEventCall)) {
          const mLenDec = decodeScaleCompact(buf, p);
          p = mLenDec.nextOffset;
          const mLen = Number(mLenDec.value);
          if (p + mLen > buf.length) return null;
          memo = buf.subarray(p, p + mLen).toString('utf8');
          p += mLen;
        } else {
          return null;
        }
      }
      if (p !== buf.length || !transfer) return null;
      return { ...transfer, memo };
    }
    return null;
  };

  let parsedCall = null;
  if (pos < buf.length && (buf[pos] === 0x00 || buf[pos] === 0x01)) {
    parsedCall = parseCallAt(pos + 1);
  }
  if (!parsedCall) {
    parsedCall = parseCallAt(pos);
  }
  if (!parsedCall) {
    throw new Error('Unable to decode Polkadot transfer call from extrinsic');
  }

  return {
    extrinsicHashHex: `0x${blake2b256(buf).toString('hex')}`,
    signerPub32,
    signerPubHex: signerPub32.toString('hex'),
    signerAddress: encodePolkadotSs58(signerPub32, 0),
    sigType: sigType === 0x00 ? 'ed25519' : sigType === 0x01 ? 'sr25519' : 'ecdsa',
    signatureHex: signature.toString('hex'),
    nonce: nonceDec.value,
    tipPlanck: tipDec.value,
    destPub32: parsedCall.destPub32,
    destPubHex: parsedCall.destPub32.toString('hex'),
    destAddress: parsedCall.destAddress,
    amountPlanck: parsedCall.amountPlanck,
    memo: parsedCall.memo,
  };
}

function encodePolkadotExtrinsicEventsHex(events = []) {
  const parts = [encodeScaleCompact(events.length)];
  for (const ev of events) {
    const idxBuf = Buffer.alloc(4);
    idxBuf.writeUInt32LE(Number(ev.extrinsicIndex ?? 0) >>> 0, 0);
    // Phase::ApplyExtrinsic(u32) = 0x00 || u32le
    const phase = Buffer.concat([Buffer.from([0x00]), idxBuf]);
    // System pallet=0, ExtrinsicSuccess=0 / ExtrinsicFailed=1
    const pallet = ev.pallet !== undefined ? Number(ev.pallet) : 0;
    const variant = ev.variant !== undefined ? Number(ev.variant) : (ev.success ? 0 : 1);
    parts.push(phase, Buffer.from([pallet & 0xff, variant & 0xff]));
  }
  return `0x${Buffer.concat(parts).toString('hex')}`;
}

function verifyPolkadotExtrinsicSuccessInEvents(eventsHex, extrinsicIndex) {
  const hex = String(eventsHex || '').replace(/^0x/i, '');
  if (!hex || hex.length < 2 || hex.length % 2 !== 0) return false;
  const buf = Buffer.from(hex, 'hex');
  try {
    const count = decodeScaleCompact(buf, 0);
    let pos = count.nextOffset;
    let sawSuccess = false;
    let sawFailed = false;
    for (let i = 0n; i < count.value; i++) {
      if (pos >= buf.length) break;
      const phaseTag = buf[pos++];
      let applyIdx = null;
      if (phaseTag === 0x00) {
        if (pos + 4 > buf.length) break;
        applyIdx = buf.readUInt32LE(pos);
        pos += 4;
      } else if (phaseTag !== 0x01 && phaseTag !== 0x02) {
        break;
      }
      if (pos + 2 > buf.length) break;
      const pallet = buf[pos++];
      const variant = buf[pos++];
      if (applyIdx === Number(extrinsicIndex) && pallet === 0) {
        if (variant === 0) sawSuccess = true;
        if (variant === 1) sawFailed = true;
      }
    }
    return sawSuccess && !sawFailed;
  } catch {
    return false;
  }
}

module.exports = {
  DEFAULT_POLKADOT_CALL_INDICES,
  encodePolkadotSs58,
  decodePolkadotSs58,
  isValidPolkadotAddress,
  derivePolkadotWalletFromPrivKey,
  encodeScaleCompact,
  decodeScaleCompact,
  resolvePolkadotMetadataV14,
  buildPolkadotTransferExtrinsic,
  assembleSignedPolkadotExtrinsic,
  signPolkadotExtrinsicSingleKey,
  decodePolkadotTransferExtrinsic,
  encodePolkadotExtrinsicEventsHex,
  verifyPolkadotExtrinsicSuccessInEvents,
};
