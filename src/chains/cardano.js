'use strict';

const { blake2b } = require('@noble/hashes/blake2.js');
const { ed25519 } = require('@noble/curves/ed25519.js');

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1; // Cardano CIP-5/CIP-19 uses BIP-173 Bech32 constant 1 (NOT Bech32m)
const BECH32_GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const CONWAY_SET_TAG = 258;

// ---------------------------------------------------------------------------
// 1. Blake2b-224 / Blake2b-256 & Cardano CIP-5 / CIP-19 Bech32 Address Codec
// ---------------------------------------------------------------------------
function blake2b224(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return Buffer.from(blake2b(Uint8Array.from(b), { dkLen: 28 }));
}

function blake2b256(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return Buffer.from(blake2b(Uint8Array.from(b), { dkLen: 32 }));
}

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GENERATOR[i];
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
  const maxv = (1 << toBits) - 1;
  const out = [];
  for (const value of data) {
    if (value < 0 || (value >>> fromBits) !== 0) {
      throw new Error('Invalid value in Cardano Bech32 convertBits');
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid padding in Cardano Bech32 convertBits');
  }
  return out;
}

function encodeCardanoBech32(hrp, payloadBuf) {
  const lowerHrp = String(hrp).toLowerCase();
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const data = convertBits(payload, 8, 5, true);
  const polymod = bech32Polymod([...bech32HrpExpand(lowerHrp), ...data, 0, 0, 0, 0, 0, 0]) ^ BECH32_CONST;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >>> (5 * (5 - i))) & 31);
  return `${lowerHrp}1${[...data, ...checksum].map((d) => BECH32_CHARSET[d]).join('')}`;
}

function decodeCardanoBech32(address) {
  if (typeof address !== 'string' || address.length < 14 || address.length > 130) {
    throw new Error('Invalid Cardano Bech32 address length');
  }
  const hasLower = address !== address.toUpperCase();
  const hasUpper = address !== address.toLowerCase();
  if (hasLower && hasUpper) throw new Error('Mixed-case Cardano Bech32 address');
  const norm = address.toLowerCase();
  const pos = norm.lastIndexOf('1');
  if (pos < 1 || pos + 7 > norm.length) throw new Error('Invalid Cardano Bech32 separator');
  const hrp = norm.slice(0, pos);
  const dataPart = norm.slice(pos + 1);
  const decoded = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Cardano Bech32 character: ${ch}`);
    decoded.push(idx);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...decoded]) !== BECH32_CONST) {
    throw new Error('Invalid Cardano Bech32 checksum');
  }
  const payload = decoded.slice(0, -6);
  const bytes = Buffer.from(convertBits(payload, 5, 8, false));
  return { hrp, bytes };
}

function cardanoEnterpriseAddressFromEd25519Pub(pubKey32, network = 'mainnet') {
  const pub = Buffer.isBuffer(pubKey32)
    ? pubKey32
    : Buffer.from(pubKey32, typeof pubKey32 === 'string' ? 'hex' : undefined);
  if (pub.length !== 32) throw new Error('Cardano Ed25519 public key must be 32 bytes');
  const isMain = network === 'mainnet' || network === 'addr';
  const header = isMain ? 0x61 : 0x60; // CIP-19 Enterprise PaymentKeyHash (type 6) + networkId (1 or 0)
  const hrp = isMain ? 'addr' : 'addr_test';
  const keyHash = blake2b224(pub);
  const raw = Buffer.concat([Buffer.from([header]), keyHash]);
  return {
    address: encodeCardanoBech32(hrp, raw),
    addressHex: raw.toString('hex'),
    keyHashHex: keyHash.toString('hex'),
  };
}

function rawAddressBytesFromCardanoBech32(address) {
  const { hrp, bytes } = decodeCardanoBech32(address);
  if (hrp !== 'addr' && hrp !== 'addr_test') {
    throw new Error(`Unsupported Cardano address HRP: ${hrp}`);
  }
  if (bytes.length < 29) {
    throw new Error(`Invalid Cardano address byte length: ${bytes.length}`);
  }
  return bytes;
}

// ---------------------------------------------------------------------------
// 2. Minimal Zero-Dependency CBOR Codec (Conway #6.258 Sets + Raw Slice Support)
// ---------------------------------------------------------------------------
class CborTag {
  constructor(tag, value) {
    this.tag = BigInt(tag);
    this.value = value;
  }
}

class RawCbor {
  constructor(buf) {
    this.buf = Buffer.isBuffer(buf) ? buf : Buffer.from(buf, 'hex');
  }
}

function encodeCborHead(major, value) {
  const v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) throw new RangeError('CBOR head length cannot be negative');
  const prefix = (major & 0x07) << 5;
  if (v < 24n) return Buffer.from([prefix | Number(v)]);
  if (v <= 0xffn) return Buffer.from([prefix | 24, Number(v)]);
  if (v <= 0xffffn) {
    const b = Buffer.alloc(3);
    b[0] = prefix | 25;
    b.writeUInt16BE(Number(v), 1);
    return b;
  }
  if (v <= 0xffffffffn) {
    const b = Buffer.alloc(5);
    b[0] = prefix | 26;
    b.writeUInt32BE(Number(v), 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = prefix | 27;
  b.writeBigUInt64BE(v, 1);
  return b;
}

function encodeCbor(val) {
  if (val instanceof RawCbor) return val.buf;
  if (val instanceof CborTag) {
    return Buffer.concat([encodeCborHead(6, val.tag), encodeCbor(val.value)]);
  }
  if (val === null || val === undefined) return Buffer.from([0xf6]);
  if (typeof val === 'boolean') return Buffer.from([val ? 0xf5 : 0xf4]);
  if (typeof val === 'bigint' || typeof val === 'number') {
    const v = typeof val === 'bigint' ? val : BigInt(val);
    if (v >= 0n) return encodeCborHead(0, v);
    return encodeCborHead(1, -1n - v);
  }
  if (Buffer.isBuffer(val) || val instanceof Uint8Array) {
    const b = Buffer.from(val);
    return Buffer.concat([encodeCborHead(2, b.length), b]);
  }
  if (typeof val === 'string') {
    const b = Buffer.from(val, 'utf8');
    return Buffer.concat([encodeCborHead(3, b.length), b]);
  }
  if (Array.isArray(val)) {
    return Buffer.concat([encodeCborHead(4, val.length), ...val.map(encodeCbor)]);
  }
  if (val instanceof Map) {
    const parts = [encodeCborHead(5, val.size)];
    for (const [k, v] of val.entries()) {
      parts.push(encodeCbor(k), encodeCbor(v));
    }
    return Buffer.concat(parts);
  }
  if (typeof val === 'object') {
    const entries = Object.entries(val);
    const parts = [encodeCborHead(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(encodeCbor(k), encodeCbor(v));
    }
    return Buffer.concat(parts);
  }
  throw new TypeError(`Unsupported CBOR type: ${typeof val}`);
}

function decodeCborAt(buf, offset = 0) {
  if (offset >= buf.length) throw new RangeError('Unexpected EOF in CBOR');
  const start = offset;
  const ib = buf[offset++];
  const major = ib >>> 5;
  const info = ib & 0x1f;
  let len = 0n;
  let indef = false;

  if (info < 24) {
    len = BigInt(info);
  } else if (info === 24) {
    len = BigInt(buf[offset++]);
  } else if (info === 25) {
    len = BigInt(buf.readUInt16BE(offset));
    offset += 2;
  } else if (info === 26) {
    len = BigInt(buf.readUInt32BE(offset));
    offset += 4;
  } else if (info === 27) {
    if (offset + 8 > buf.length) throw new Error('Truncated CBOR uint64');
    len = buf.readBigUInt64BE(offset);
    offset += 8;
    if (len > BigInt(buf.length) && major !== 0 && major !== 1) {
      throw new Error('CBOR uint64 length exceeds buffer');
    }
  } else if (info === 31) {
    indef = true;
  } else {
    throw new Error(`Invalid CBOR additional info: ${info}`);
  }

  if (major === 0) return { value: len, off: offset, start };
  if (major === 1) return { value: -1n - len, off: offset, start };
  if (major === 2) {
    if (indef) {
      const parts = [];
      while (buf[offset] !== 0xff) {
        const chunk = decodeCborAt(buf, offset);
        parts.push(chunk.value);
        offset = chunk.off;
      }
      offset += 1;
      return { value: Buffer.concat(parts), off: offset, start };
    }
    const n = Number(len);
    const v = Buffer.from(buf.subarray(offset, offset + n));
    offset += n;
    return { value: v, off: offset, start };
  }
  if (major === 3) {
    if (indef) {
      const parts = [];
      while (buf[offset] !== 0xff) {
        const chunk = decodeCborAt(buf, offset);
        parts.push(chunk.value);
        offset = chunk.off;
      }
      offset += 1;
      return { value: parts.join(''), off: offset, start };
    }
    const n = Number(len);
    const v = buf.subarray(offset, offset + n).toString('utf8');
    offset += n;
    return { value: v, off: offset, start };
  }
  if (major === 4) {
    const value = [];
    const items = [];
    if (indef) {
      while (buf[offset] !== 0xff) {
        const item = decodeCborAt(buf, offset);
        value.push(item.value);
        items.push(item);
        offset = item.off;
      }
      offset += 1;
    } else {
      for (let i = 0n; i < len; i++) {
        const item = decodeCborAt(buf, offset);
        value.push(item.value);
        items.push(item);
        offset = item.off;
      }
    }
    return { value, items, off: offset, start };
  }
  if (major === 5) {
    const map = new Map();
    const entries = [];
    if (indef) {
      while (buf[offset] !== 0xff) {
        const k = decodeCborAt(buf, offset);
        const v = decodeCborAt(buf, k.off);
        map.set(k.value, v.value);
        entries.push({ key: k, val: v });
        offset = v.off;
      }
      offset += 1;
    } else {
      for (let i = 0n; i < len; i++) {
        const k = decodeCborAt(buf, offset);
        const v = decodeCborAt(buf, k.off);
        map.set(k.value, v.value);
        entries.push({ key: k, val: v });
        offset = v.off;
      }
    }
    return { value: map, entries, off: offset, start };
  }
  if (major === 6) {
    const inner = decodeCborAt(buf, offset);
    return { value: inner.value, tag: len, items: inner.items, off: inner.off, start };
  }
  if (major === 7) {
    if (info === 20) return { value: false, off: offset, start };
    if (info === 21) return { value: true, off: offset, start };
    if (info === 22 || info === 23) return { value: null, off: offset, start };
    throw new Error(`Unsupported CBOR simple/float info: ${info}`);
  }
  throw new Error(`Unknown CBOR major type: ${major}`);
}

function decodeCbor(bufOrHex) {
  const buf = Buffer.isBuffer(bufOrHex) ? bufOrHex : Buffer.from(bufOrHex, 'hex');
  return decodeCborAt(buf, 0).value;
}

// ---------------------------------------------------------------------------
// 3. CIP-20 Metadata & Conway-Era Shelley Transaction Builder / Parser
// ---------------------------------------------------------------------------
function chunkUtf8ByByteLength(str, maxBytes = 64) {
  const chunks = [];
  let current = '';
  let currentBytes = 0;
  for (const ch of String(str)) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (currentBytes + chBytes > maxBytes && current.length > 0) {
      chunks.push(current);
      current = ch;
      currentBytes = chBytes;
    } else {
      current += ch;
      currentBytes += chBytes;
    }
  }
  if (current.length > 0) chunks.push(current);
  return chunks.length > 0 ? chunks : [''];
}

function buildCardanoCip20AuxDataCbor(memoText) {
  const chunks = chunkUtf8ByByteLength(String(memoText), 64);
  const auxMap = new Map([[674n, new Map([['msg', chunks]])]]);
  const auxCbor = encodeCbor(auxMap);
  const auxHash = blake2b256(auxCbor);
  return {
    auxCbor,
    auxHex: auxCbor.toString('hex'),
    auxHash,
    auxHashHex: auxHash.toString('hex'),
  };
}

function estimateCardanoFeeLovelace(numInputs, numOutputs, { baseFeeLovelace = 160000n, feePerByteLovelace = 45n } = {}) {
  const estBytes = BigInt(140 + Number(numInputs) * 42 + Number(numOutputs) * 68);
  return BigInt(baseFeeLovelace) + BigInt(feePerByteLovelace) * estBytes;
}

function buildCardanoTxBodyCbor({ inputs, outputs, feeLovelace, ttl = null, auxiliaryDataHashHex = null }) {
  if (!Array.isArray(inputs) || inputs.length === 0) {
    throw new Error('Cardano transaction requires at least 1 input');
  }
  if (!Array.isArray(outputs) || outputs.length === 0) {
    throw new Error('Cardano transaction requires at least 1 output');
  }

  const sortedInputs = [...inputs].sort((a, b) => {
    const ta = String(a.txid).toLowerCase();
    const tb = String(b.txid).toLowerCase();
    if (ta !== tb) return ta < tb ? -1 : 1;
    return Number(a.vout) - Number(b.vout);
  });

  const cborInputs = sortedInputs.map((inp) => {
    const h = Buffer.from(inp.txid, 'hex');
    if (h.length !== 32) throw new Error(`Invalid Cardano input txid: ${inp.txid}`);
    return [h, BigInt(inp.vout)];
  });

  const cborOutputs = outputs.map((out) => {
    const addrBuf = out.addressBytes
      ? Buffer.from(out.addressBytes)
      : (out.addressHex ? Buffer.from(out.addressHex, 'hex') : rawAddressBytesFromCardanoBech32(out.address));
    const amt = typeof out.valueLovelace === 'bigint' ? out.valueLovelace : BigInt(String(out.valueLovelace));
    if (amt <= 0n) throw new RangeError('Cardano output lovelace must be positive');
    if (Array.isArray(out.multiAssets) && out.multiAssets.length > 0) {
      const policyMap = new Map();
      for (const ma of out.multiAssets) {
        const policyHex = String(ma.policyIdHex || '').trim().toLowerCase();
        const assetHex = String(ma.assetNameHex || '').trim().toLowerCase();
        const qty = typeof ma.amount === 'bigint' ? ma.amount : BigInt(String(ma.amount));
        if (!/^[0-9a-f]{56}$/.test(policyHex)) {
          throw new Error(`Invalid Cardano multi-asset policyIdHex (expected 28 bytes hex): ${policyHex}`);
        }
        if (qty <= 0n) continue;
        if (!policyMap.has(policyHex)) policyMap.set(policyHex, new Map());
        const assetsForPolicy = policyMap.get(policyHex);
        assetsForPolicy.set(assetHex, (assetsForPolicy.get(assetHex) || 0n) + qty);
      }
      if (policyMap.size > 0) {
        const cborMultiAsset = new Map();
        for (const [pHex, assetMap] of policyMap.entries()) {
          const inner = new Map();
          for (const [aHex, qty] of assetMap.entries()) {
            inner.set(Buffer.from(aHex, 'hex'), qty);
          }
          cborMultiAsset.set(Buffer.from(pHex, 'hex'), inner);
        }
        return [addrBuf, [amt, cborMultiAsset]];
      }
    }
    return [addrBuf, amt];
  });

  const bodyMap = new Map();
  bodyMap.set(0n, new CborTag(CONWAY_SET_TAG, cborInputs));
  bodyMap.set(1n, cborOutputs);
  bodyMap.set(2n, typeof feeLovelace === 'bigint' ? feeLovelace : BigInt(String(feeLovelace)));
  if (ttl !== null && ttl !== undefined) {
    bodyMap.set(3n, BigInt(ttl));
  }
  if (auxiliaryDataHashHex) {
    const ah = Buffer.from(auxiliaryDataHashHex, 'hex');
    if (ah.length !== 32) throw new Error('Cardano auxiliary_data_hash must be 32 bytes');
    bodyMap.set(7n, ah);
  }

  const txBodyCbor = encodeCbor(bodyMap);
  const txBodyHash = blake2b256(txBodyCbor);
  return {
    txBodyCbor,
    txBodyHex: txBodyCbor.toString('hex'),
    txBodyHash,
    txid: txBodyHash.toString('hex'),
    sortedInputs,
  };
}

function assembleSignedCardanoTx({ txBodyCbor, witnesses, auxCbor = null }) {
  const bodyBuf = Buffer.isBuffer(txBodyCbor) ? txBodyCbor : Buffer.from(txBodyCbor, 'hex');
  const txBodyHash = blake2b256(bodyBuf);
  if (!Array.isArray(witnesses) || witnesses.length === 0) {
    throw new Error('Cardano transaction requires at least 1 Ed25519 VKeyWitness');
  }

  const vkeyList = [];
  for (const w of witnesses) {
    const pub = Buffer.isBuffer(w.pubKey) ? w.pubKey : Buffer.from(w.pubKey, 'hex');
    const sig = Buffer.isBuffer(w.signature) ? w.signature : Buffer.from(w.signature, 'hex');
    if (pub.length !== 32 || sig.length !== 64) {
      throw new Error('Invalid Cardano Ed25519 VKeyWitness dimensions');
    }
    const ok = ed25519.verify(Uint8Array.from(sig), Uint8Array.from(txBodyHash), Uint8Array.from(pub));
    if (!ok) throw new Error('Cardano Ed25519 VKeyWitness signature verification failed');
    vkeyList.push([pub, sig]);
  }

  const witMap = new Map([[0n, new CborTag(CONWAY_SET_TAG, vkeyList)]]);
  const auxItem = auxCbor
    ? new RawCbor(Buffer.isBuffer(auxCbor) ? auxCbor : Buffer.from(auxCbor, 'hex'))
    : null;
  const rawCbor = encodeCbor([new RawCbor(bodyBuf), witMap, true, auxItem]);
  return {
    rawCbor,
    rawHex: rawCbor.toString('hex'),
    txid: txBodyHash.toString('hex'),
    byteLength: rawCbor.length,
  };
}

function deriveCardanoWalletFromPrivKey(privKey32, network = 'mainnet') {
  const priv = Buffer.isBuffer(privKey32)
    ? privKey32
    : privKey32 instanceof Uint8Array
      ? Buffer.from(privKey32)
      : Buffer.from(String(privKey32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (priv.length !== 32) {
    throw new Error(`Cardano Ed25519 private key must be 32 bytes (got ${priv.length})`);
  }
  const pub32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv)));
  const info = cardanoEnterpriseAddressFromEd25519Pub(pub32, network);
  return {
    privKey32: priv,
    pubKey32: pub32,
    pubKeyHex: pub32.toString('hex'),
    ...info,
  };
}

/**
 * Signs an externally constructed unsigned Cardano CBOR transaction (e.g. Minswap Aggregator
 * `/aggregator/build-tx`), preserving the exact raw CBOR bytes of the body, existing Plutus
 * scripts/datums/redeemers in the witness set, and auxiliary data so the txid never mutates.
 */
function signUnsignedCardanoTxCbor({ unsignedTxHexOrBuf, privKey32 }) {
  const buf = Buffer.isBuffer(unsignedTxHexOrBuf)
    ? unsignedTxHexOrBuf
    : Buffer.from(String(unsignedTxHexOrBuf || '').trim().replace(/^0x/i, ''), 'hex');
  const top = decodeCborAt(buf, 0);
  if (!Array.isArray(top.value) || top.value.length < 3 || !top.items?.[0] || !top.items?.[1]) {
    throw new Error('Invalid unsigned Cardano CBOR transaction envelope');
  }
  const wallet = deriveCardanoWalletFromPrivKey(privKey32);
  const bodySlice = buf.subarray(top.items[0].start, top.items[0].off);
  const txBodyHash = blake2b256(bodySlice);
  const sig64 = Buffer.from(ed25519.sign(Uint8Array.from(txBodyHash), Uint8Array.from(wallet.privKey32)));

  const witItem = top.items[1];
  const existingVkeys = [];
  const preservedEntries = [];
  if (Array.isArray(witItem.entries)) {
    for (const entry of witItem.entries) {
      if (entry.key.value === 0n) {
        if (Array.isArray(entry.val.value)) {
          for (const pair of entry.val.value) {
            if (Array.isArray(pair) && pair.length === 2) {
              existingVkeys.push([Buffer.from(pair[0]), Buffer.from(pair[1])]);
            }
          }
        }
      } else {
        preservedEntries.push([
          new RawCbor(buf.subarray(entry.key.start, entry.key.off)),
          new RawCbor(buf.subarray(entry.val.start, entry.val.off)),
        ]);
      }
    }
  }
  existingVkeys.push([wallet.pubKey32, sig64]);

  const newWitMap = new Map();
  newWitMap.set(0n, new CborTag(CONWAY_SET_TAG, existingVkeys));
  for (const [kRaw, vRaw] of preservedEntries) {
    newWitMap.set(kRaw, vRaw);
  }

  const isValid = top.value.length >= 4 && typeof top.value[2] === 'boolean' ? top.value[2] : true;
  const auxIdx = top.value.length >= 4 ? 3 : 2;
  const auxItem = top.items[auxIdx] && top.value[auxIdx] !== null
    ? new RawCbor(buf.subarray(top.items[auxIdx].start, top.items[auxIdx].off))
    : null;

  const rawCbor = encodeCbor([new RawCbor(bodySlice), newWitMap, isValid, auxItem]);
  return {
    rawCbor,
    rawHex: rawCbor.toString('hex'),
    txid: txBodyHash.toString('hex'),
    byteLength: rawCbor.length,
    signerAddress: wallet.address,
  };
}

function extractCip20MemoFromAux(auxVal) {
  if (!auxVal) return null;
  let metaMap = null;
  if (auxVal instanceof Map) {
    if (auxVal.has(674n)) metaMap = auxVal;
    else if (auxVal.get(0n) instanceof Map) metaMap = auxVal.get(0n);
  } else if (Array.isArray(auxVal) && auxVal[0] instanceof Map) {
    metaMap = auxVal[0];
  }
  if (!metaMap || !metaMap.has(674n)) return null;
  const entry = metaMap.get(674n);
  if (typeof entry === 'string') return entry;
  if (entry instanceof Map && entry.has('msg')) {
    const msg = entry.get('msg');
    if (Array.isArray(msg)) return msg.map((x) => String(x)).join('');
    if (typeof msg === 'string') return msg;
  }
  return null;
}

function parseRawCardanoTx(rawHexOrBuf) {
  const buf = Buffer.isBuffer(rawHexOrBuf) ? rawHexOrBuf : Buffer.from(rawHexOrBuf, 'hex');
  const top = decodeCborAt(buf, 0);
  if (!Array.isArray(top.value) || top.value.length < 3 || !top.items?.[0]) {
    throw new Error('Invalid Cardano CBOR transaction envelope');
  }
  const bodySlice = buf.subarray(top.items[0].start, top.items[0].off);
  const txid = blake2b256(bodySlice).toString('hex');
  const bodyMap = top.value[0];
  if (!(bodyMap instanceof Map)) throw new Error('Cardano transaction body must be a CBOR map');

  const rawInputs = bodyMap.get(0n) || [];
  const inputs = Array.isArray(rawInputs)
    ? rawInputs.map(([h, idx]) => ({
        txid: Buffer.from(h).toString('hex').toLowerCase(),
        vout: Number(idx),
      }))
    : [];

  const rawOutputs = bodyMap.get(1n) || [];
  const outputs = Array.isArray(rawOutputs)
    ? rawOutputs.map((item, vout) => {
        let addrBuf;
        let val;
        if (Array.isArray(item)) {
          addrBuf = item[0];
          val = item[1];
        } else if (item instanceof Map) {
          addrBuf = item.get(0n);
          val = item.get(1n);
        } else {
          throw new Error('Unsupported Cardano transaction_output CBOR representation');
        }
        const valueLovelace = Array.isArray(val) ? BigInt(val[0]) : BigInt(val);
        const multiAssets = [];
        if (Array.isArray(val) && val[1] instanceof Map) {
          for (const [policyBuf, assetMap] of val[1].entries()) {
            if (!(assetMap instanceof Map)) continue;
            const policyIdHex = Buffer.from(policyBuf).toString('hex').toLowerCase();
            for (const [assetNameBuf, qty] of assetMap.entries()) {
              multiAssets.push({
                policyIdHex,
                assetNameHex: Buffer.from(assetNameBuf).toString('hex').toLowerCase(),
                amount: BigInt(qty),
              });
            }
          }
        }
        const hasMultiAsset = Boolean(
          Array.isArray(val) && (multiAssets.length > 0 || (val[1] instanceof Map && val[1].size > 0))
        );
        return {
          vout,
          addressHex: Buffer.from(addrBuf).toString('hex').toLowerCase(),
          valueLovelace,
          hasMultiAsset,
          ...(multiAssets.length > 0 ? { multiAssets } : {}),
        };
      })
    : [];

  const feeLovelace = BigInt(bodyMap.get(2n) || 0n);
  const isValid = top.value.length >= 4 && typeof top.value[2] === 'boolean' ? top.value[2] : true;
  const auxIdx = top.value.length >= 4 ? 3 : 2;
  const auxVal = top.value[auxIdx];
  const expectedAuxHash = bodyMap.get(7n);
  if (expectedAuxHash && Buffer.isBuffer(expectedAuxHash) && expectedAuxHash.length === 32 && top.items[auxIdx]) {
    const auxSlice = buf.subarray(top.items[auxIdx].start, top.items[auxIdx].off);
    const actualAuxHash = blake2b256(auxSlice);
    if (!actualAuxHash.equals(expectedAuxHash)) {
      throw new Error('Cardano auxiliary_data_hash mismatch');
    }
  }
  const memo = extractCip20MemoFromAux(auxVal);

  const witnessSet = top.value[1];
  const rawWits = witnessSet instanceof Map ? (witnessSet.get(0n) || []) : [];
  const witnesses = Array.isArray(rawWits)
    ? rawWits.map(([vkey, sig]) => ({
        pubKey: Buffer.from(vkey),
        signature: Buffer.from(sig),
      }))
    : [];

  return { txid, inputs, outputs, feeLovelace, isValid, memo, witnesses };
}

module.exports = {
  CONWAY_SET_TAG,
  CborTag,
  RawCbor,
  blake2b224,
  blake2b256,
  encodeCardanoBech32,
  decodeCardanoBech32,
  cardanoEnterpriseAddressFromEd25519Pub,
  rawAddressBytesFromCardanoBech32,
  encodeCbor,
  decodeCborAt,
  decodeCbor,
  buildCardanoCip20AuxDataCbor,
  estimateCardanoFeeLovelace,
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
  deriveCardanoWalletFromPrivKey,
  signUnsignedCardanoTxCbor,
  parseRawCardanoTx,
};
