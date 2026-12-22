'use strict';

const crypto = require('crypto');
const { secp256k1, schnorr } = require('@noble/curves/secp256k1.js');

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;
const BECH32_GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const TAPROOT_LEAF_VERSION = 0xc0;

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function sha256d(buf) {
  return sha256(sha256(buf));
}

function taggedHash(tag, ...buffers) {
  const tagDigest = sha256(Buffer.from(tag, 'utf8'));
  const h = crypto.createHash('sha256');
  h.update(tagDigest);
  h.update(tagDigest);
  for (const b of buffers) {
    if (b && b.length > 0) h.update(b);
  }
  return h.digest();
}

function encodeVarInt(n) {
  const v = typeof n === 'bigint' ? n : BigInt(n);
  if (v < 0n) throw new RangeError('VarInt cannot be negative');
  if (v < 0xfdn) return Buffer.from([Number(v)]);
  if (v <= 0xffffn) {
    const b = Buffer.alloc(3);
    b[0] = 0xfd;
    b.writeUInt16LE(Number(v), 1);
    return b;
  }
  if (v <= 0xffffffffn) {
    const b = Buffer.alloc(5);
    b[0] = 0xfe;
    b.writeUInt32LE(Number(v), 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = 0xff;
  b.writeBigUInt64LE(v, 1);
  return b;
}

function readVarInt(buf, offset) {
  if (offset >= buf.length) throw new RangeError('Unexpected EOF reading VarInt');
  const first = buf[offset];
  if (first < 0xfd) return { value: BigInt(first), size: 1 };
  if (first === 0xfd) {
    if (offset + 3 > buf.length) throw new RangeError('Unexpected EOF reading VarInt16');
    return { value: BigInt(buf.readUInt16LE(offset + 1)), size: 3 };
  }
  if (first === 0xfe) {
    if (offset + 5 > buf.length) throw new RangeError('Unexpected EOF reading VarInt32');
    return { value: BigInt(buf.readUInt32LE(offset + 1)), size: 5 };
  }
  if (offset + 9 > buf.length) throw new RangeError('Unexpected EOF reading VarInt64');
  return { value: buf.readBigUInt64LE(offset + 1), size: 9 };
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
      throw new Error('Invalid data value in convertBits');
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
    throw new Error('Invalid padding in convertBits');
  }
  return out;
}

function encodeBech32m(hrp, witnessVersion, program) {
  if (witnessVersion < 1 || witnessVersion > 16) {
    throw new Error('Bech32m requires SegWit witness version 1..16');
  }
  const progBuf = Buffer.isBuffer(program) ? program : Buffer.from(program);
  if (progBuf.length < 2 || progBuf.length > 40) {
    throw new Error('Invalid witness program length');
  }
  if (witnessVersion === 1 && progBuf.length !== 32) {
    throw new Error('Taproot (v1) witness program must be 32 bytes');
  }
  const lowerHrp = hrp.toLowerCase();
  const data = [witnessVersion, ...convertBits(progBuf, 8, 5, true)];
  const values = [...bech32HrpExpand(lowerHrp), ...data, 0, 0, 0, 0, 0, 0];
  const polymod = bech32Polymod(values) ^ BECH32M_CONST;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >>> (5 * (5 - i))) & 31);
  return `${lowerHrp}1${[...data, ...checksum].map((d) => BECH32_CHARSET[d]).join('')}`;
}

function decodeBech32m(address) {
  if (typeof address !== 'string' || address.length < 8 || address.length > 90) {
    throw new Error('Invalid Bech32m address length');
  }
  const hasLower = address !== address.toUpperCase();
  const hasUpper = address !== address.toLowerCase();
  if (hasLower && hasUpper) throw new Error('Mixed-case Bech32m address');
  const norm = address.toLowerCase();
  const pos = norm.lastIndexOf('1');
  if (pos < 1 || pos + 7 > norm.length) throw new Error('Invalid Bech32m separator position');
  const hrp = norm.slice(0, pos);
  const dataPart = norm.slice(pos + 1);
  const decoded = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Bech32m character: ${ch}`);
    decoded.push(idx);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...decoded]) !== BECH32M_CONST) {
    throw new Error('Invalid Bech32m checksum');
  }
  const payload = decoded.slice(0, -6);
  const witnessVersion = payload[0];
  if (witnessVersion < 1 || witnessVersion > 16) {
    throw new Error('Invalid Bech32m witness version');
  }
  const program = Buffer.from(convertBits(payload.slice(1), 5, 8, false));
  if (witnessVersion === 1 && program.length !== 32) {
    throw new Error('Invalid Taproot witness program length');
  }
  return { hrp, witnessVersion, program };
}

function hrpForNetwork(network = 'mainnet') {
  if (network === 'mainnet' || network === 'bc') return 'bc';
  if (network === 'testnet' || network === 'signet' || network === 'tb') return 'tb';
  if (network === 'regtest' || network === 'bcrt') return 'bcrt';
  if (network === 'ltc' || network === 'ltc-mainnet') return 'ltc';
  if (network === 'tltc' || network === 'ltc-testnet') return 'tltc';
  if (network === 'rltc' || network === 'ltc-regtest') return 'rltc';
  throw new Error(`Unsupported Taproot network: ${network}`);
}

function taprootAddressFromOutputPubX(outputPubX, network = 'mainnet') {
  return encodeBech32m(hrpForNetwork(network), 1, outputPubX);
}

function litecoinTaprootAddressFromOutputPubX(outputPubX, network = 'ltc') {
  const norm =
    network === 'mainnet' ? 'ltc' :
    network === 'testnet' || network === 'signet' ? 'tltc' :
    network === 'regtest' ? 'rltc' :
    network;
  return encodeBech32m(hrpForNetwork(norm), 1, outputPubX);
}

function buildTaprootVaultScriptPubKey(outputPubX) {
  const pub = Buffer.isBuffer(outputPubX) ? outputPubX : Buffer.from(outputPubX);
  if (pub.length !== 32) throw new Error('Taproot output public key must be 32 bytes');
  return Buffer.concat([Buffer.from([0x51, 0x20]), pub]);
}

function scriptPubKeyFromTaprootAddress(address) {
  const { witnessVersion, program } = decodeBech32m(address);
  if (witnessVersion !== 1 || program.length !== 32) {
    throw new Error('Address is not a Taproot (P2TR) Bech32m address');
  }
  return buildTaprootVaultScriptPubKey(program);
}

const BECH32_CONST = 1;
const VALID_BTC_LTC_HRPS = new Set(['bc', 'tb', 'bcrt', 'ltc', 'tltc', 'rltc']);

function decodeSegwitBech32Address(address) {
  if (typeof address !== 'string' || address.length < 8 || address.length > 90) {
    throw new Error('Invalid SegWit Bech32/Bech32m address length');
  }
  const hasLower = address !== address.toUpperCase();
  const hasUpper = address !== address.toLowerCase();
  if (hasLower && hasUpper) throw new Error('Mixed-case Bech32 address');
  const norm = address.toLowerCase();
  const pos = norm.lastIndexOf('1');
  if (pos < 1 || pos + 7 > norm.length) throw new Error('Invalid Bech32 separator position');
  const hrp = norm.slice(0, pos);
  if (!VALID_BTC_LTC_HRPS.has(hrp)) {
    throw new Error(`Unsupported Bitcoin/Litecoin Bech32 HRP: ${hrp}`);
  }
  const dataPart = norm.slice(pos + 1);
  const decoded = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Bech32 character: ${ch}`);
    decoded.push(idx);
  }
  const polymod = bech32Polymod([...bech32HrpExpand(hrp), ...decoded]);
  const payload = decoded.slice(0, -6);
  const witnessVersion = payload[0];
  if (witnessVersion === 0) {
    if (polymod !== BECH32_CONST) throw new Error('Invalid Bech32 v0 checksum');
    const program = Buffer.from(convertBits(payload.slice(1), 5, 8, false));
    if (program.length !== 20 && program.length !== 32) {
      throw new Error('Invalid SegWit v0 witness program length');
    }
    return { hrp, witnessVersion, program };
  }
  if (witnessVersion === 1) {
    if (polymod !== BECH32M_CONST) throw new Error('Invalid Bech32m v1 checksum');
    const program = Buffer.from(convertBits(payload.slice(1), 5, 8, false));
    if (program.length !== 32) {
      throw new Error('Invalid Taproot witness program length');
    }
    return { hrp, witnessVersion, program };
  }
  throw new Error(`Unsupported SegWit witness version: ${witnessVersion}`);
}

function encodeBech32V0(hrp, program) {
  const progBuf = Buffer.isBuffer(program) ? program : Buffer.from(program);
  if (progBuf.length !== 20 && progBuf.length !== 32) {
    throw new Error('SegWit v0 witness program must be 20 or 32 bytes');
  }
  const lowerHrp = hrp.toLowerCase();
  const data = [0, ...convertBits(progBuf, 8, 5, true)];
  const values = [...bech32HrpExpand(lowerHrp), ...data, 0, 0, 0, 0, 0, 0];
  const polymod = bech32Polymod(values) ^ BECH32_CONST;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >>> (5 * (5 - i))) & 31);
  return `${lowerHrp}1${[...data, ...checksum].map((d) => BECH32_CHARSET[d]).join('')}`;
}

function scriptPubKeyFromAddress(address) {
  const { witnessVersion, program } = decodeSegwitBech32Address(address);
  if (witnessVersion === 1) {
    return buildTaprootVaultScriptPubKey(program);
  }
  return Buffer.concat([Buffer.from([0x00, program.length]), program]);
}

function encodeCScriptNumPush(num) {
  if (!Number.isInteger(num) || num < 0) {
    throw new RangeError('CScriptNum must be a non-negative integer');
  }
  if (num === 0) return Buffer.from([0x00]); // OP_0
  if (num >= 1 && num <= 16) return Buffer.from([0x50 + num]); // OP_1..OP_16
  const bytes = [];
  let v = num;
  while (v > 0) {
    bytes.push(v & 0xff);
    v = Math.floor(v / 256);
  }
  if (bytes[bytes.length - 1] & 0x80) bytes.push(0x00);
  return Buffer.concat([Buffer.from([bytes.length]), Buffer.from(bytes)]);
}

function buildCsvRecoveryScript(delayBlocks, recoveryXOnlyPub) {
  if (!Number.isInteger(delayBlocks) || delayBlocks < 1 || delayBlocks > 0xffff) {
    throw new RangeError('BIP-68 block CSV delay must be an integer between 1 and 65535');
  }
  const pub = Buffer.isBuffer(recoveryXOnlyPub)
    ? recoveryXOnlyPub
    : Buffer.from(recoveryXOnlyPub, typeof recoveryXOnlyPub === 'string' ? 'hex' : undefined);
  if (pub.length !== 32) throw new Error('Recovery x-only public key must be 32 bytes');
  const delayPush = encodeCScriptNumPush(delayBlocks);
  // <delayBlocks> OP_CHECKSEQUENCEVERIFY (0xb2) OP_DROP (0x75) <32B pub> OP_CHECKSIG (0xac)
  return Buffer.concat([
    delayPush,
    Buffer.from([0xb2, 0x75, 0x20]),
    pub,
    Buffer.from([0xac]),
  ]);
}

function computeTapLeafHash(script, leafVersion = TAPROOT_LEAF_VERSION) {
  const s = Buffer.isBuffer(script) ? script : Buffer.from(script);
  return taggedHash('TapLeaf', Buffer.from([leafVersion & 0xfe]), encodeVarInt(s.length), s);
}

function computeTapTweak(internalPubX, merkleRoot = null) {
  const pub = Buffer.isBuffer(internalPubX) ? internalPubX : Buffer.from(internalPubX);
  if (pub.length !== 32) throw new Error('Internal x-only public key must be 32 bytes');
  if (merkleRoot && merkleRoot.length > 0) {
    const mr = Buffer.isBuffer(merkleRoot) ? merkleRoot : Buffer.from(merkleRoot);
    if (mr.length !== 32) throw new Error('Taproot merkleRoot must be 32 bytes');
    return taggedHash('TapTweak', pub, mr);
  }
  return taggedHash('TapTweak', pub);
}

function tweakTaprootPublicKey(internalPubX, merkleRoot = null) {
  const pub = Buffer.isBuffer(internalPubX) ? internalPubX : Buffer.from(internalPubX);
  if (pub.length !== 32) throw new Error('Internal x-only public key must be 32 bytes');
  const Fn = secp256k1.Point.Fn;
  const tweakBytes = computeTapTweak(pub, merkleRoot);
  const tScalar = Fn.fromBytes(tweakBytes);
  const P = secp256k1.Point.fromBytes(Buffer.concat([Buffer.from([0x02]), pub]));
  const Q = P.add(secp256k1.Point.BASE.multiply(tScalar));
  const qComp = Q.toBytes(true);
  return {
    outputPubX: Buffer.from(qComp).subarray(1),
    outputParity: qComp[0] === 0x03 ? 1 : 0,
    tweakBytes,
  };
}

function deriveSingleKeyTaprootWallet(privKey32, { network = 'mainnet', merkleRoot = null } = {}) {
  const priv = Buffer.isBuffer(privKey32) ? privKey32 : Buffer.from(privKey32, 'hex');
  if (priv.length !== 32) throw new Error('Taproot private key must be 32 bytes');
  const Fn = secp256k1.Point.Fn;
  const d0 = Fn.fromBytes(priv);
  const P = secp256k1.Point.BASE.multiply(d0);
  const pComp = P.toBytes(true);
  const d = pComp[0] === 0x03 ? Fn.neg(d0) : d0;
  const internalPubX = Buffer.from(pComp).subarray(1);

  const tweak = tweakTaprootPublicKey(internalPubX, merkleRoot);
  const tScalar = Fn.fromBytes(tweak.tweakBytes);
  const dTweaked0 = Fn.add(d, tScalar);
  const Q = secp256k1.Point.BASE.multiply(dTweaked0);
  const qComp = Q.toBytes(true);
  const dTweaked = qComp[0] === 0x03 ? Fn.neg(dTweaked0) : dTweaked0;
  const qX = Buffer.from(qComp).subarray(1);
  if (!qX.equals(tweak.outputPubX)) {
    throw new Error('Taproot tweaked private key does not match tweaked output key');
  }
  const tweakedPrivBytes = Buffer.from(dTweaked.toString(16).padStart(64, '0'), 'hex');
  return {
    internalPubXHex: internalPubX.toString('hex'),
    outputPubXHex: tweak.outputPubX.toString('hex'),
    outputParity: tweak.outputParity,
    address: taprootAddressFromOutputPubX(tweak.outputPubX, network),
    scriptPubKeyHex: buildTaprootVaultScriptPubKey(tweak.outputPubX).toString('hex'),
    tweakedPrivBytes,
    privKey32: Buffer.from(priv),
  };
}

function signSingleKeyTaprootSighash(privKey32, sighash32, { merkleRoot = null } = {}) {
  const hash = Buffer.isBuffer(sighash32) ? sighash32 : Buffer.from(sighash32, 'hex');
  if (hash.length !== 32) throw new Error('Taproot sighash must be 32 bytes');
  const wallet = deriveSingleKeyTaprootWallet(privKey32, { merkleRoot });
  const sig = Buffer.from(schnorr.sign(Uint8Array.from(hash), Uint8Array.from(wallet.tweakedPrivBytes)));
  const ok = schnorr.verify(sig, Uint8Array.from(hash), Uint8Array.from(Buffer.from(wallet.outputPubXHex, 'hex')));
  if (!ok) throw new Error('Single-key BIP-340 Taproot signature verification failed');
  return sig;
}

function buildTaprootControlBlock(internalPubX, outputParity, leafVersion = TAPROOT_LEAF_VERSION, merklePath = []) {
  const pub = Buffer.isBuffer(internalPubX) ? internalPubX : Buffer.from(internalPubX);
  if (pub.length !== 32) throw new Error('Internal x-only public key must be 32 bytes');
  const header = Buffer.from([(leafVersion & 0xfe) | (outputParity & 1)]);
  const parts = [header, pub];
  for (const node of merklePath) {
    const b = Buffer.isBuffer(node) ? node : Buffer.from(node);
    if (b.length !== 32) throw new Error('Merkle path element must be 32 bytes');
    parts.push(b);
  }
  return Buffer.concat(parts);
}

function verifyTaprootScriptPath(outputPubX, script, controlBlock) {
  const outPub = Buffer.isBuffer(outputPubX) ? outputPubX : Buffer.from(outputPubX);
  const cb = Buffer.isBuffer(controlBlock) ? controlBlock : Buffer.from(controlBlock);
  if (outPub.length !== 32 || cb.length < 33 || (cb.length - 33) % 32 !== 0) return false;
  const leafVersion = cb[0] & 0xfe;
  const expectedParity = cb[0] & 1;
  const internalPubX = cb.subarray(1, 33);
  let k = computeTapLeafHash(script, leafVersion);
  for (let off = 33; off < cb.length; off += 32) {
    const sibling = cb.subarray(off, off + 32);
    k = Buffer.compare(k, sibling) < 0
      ? taggedHash('TapBranch', k, sibling)
      : taggedHash('TapBranch', sibling, k);
  }
  try {
    const derived = tweakTaprootPublicKey(internalPubX, k);
    return Buffer.compare(derived.outputPubX, outPub) === 0 && derived.outputParity === expectedParity;
  } catch {
    return false;
  }
}

function u32LE(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

function u64LE(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(typeof n === 'bigint' ? n : BigInt(n), 0);
  return b;
}

function txidToInternalBytes(txidHex) {
  const b = Buffer.from(txidHex, 'hex');
  if (b.length !== 32) throw new Error(`Invalid txid hex length: ${txidHex}`);
  return Buffer.from(b).reverse();
}

function serializeOutput(out) {
  const spk = Buffer.isBuffer(out.scriptPubKey)
    ? out.scriptPubKey
    : Buffer.from(out.scriptPubKeyHex || out.scriptPubKey, 'hex');
  return Buffer.concat([u64LE(out.valueSats), encodeVarInt(spk.length), spk]);
}

function computeTapSighash({
  version = 2,
  locktime = 0,
  inputs,
  outputs,
  inputIndex,
  hashType = 0x00,
  annex = null,
  leafHash = null,
  keyVersion = 0x00,
  codeSeparatorPos = 0xffffffff,
}) {
  const validTypes = new Set([0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83]);
  if (!validTypes.has(hashType)) throw new Error(`Invalid Taproot sighash type: 0x${hashType.toString(16)}`);
  if (!Array.isArray(inputs) || inputIndex < 0 || inputIndex >= inputs.length) {
    throw new RangeError('Invalid inputIndex for computeTapSighash');
  }
  const outType = hashType === 0x00 ? 0x01 : (hashType & 0x03);
  const anyoneCanPay = (hashType & 0x80) !== 0;

  const parts = [
    Buffer.from([0x00, hashType]), // BIP-341 epoch 0x00 + hash_type
    u32LE(version),
    u32LE(locktime),
  ];

  if (!anyoneCanPay) {
    const prevouts = Buffer.concat(inputs.map((inp) => Buffer.concat([txidToInternalBytes(inp.txid), u32LE(inp.vout)])));
    const amounts = Buffer.concat(inputs.map((inp) => u64LE(inp.valueSats)));
    const spks = Buffer.concat(inputs.map((inp) => {
      const spk = Buffer.isBuffer(inp.scriptPubKey)
        ? inp.scriptPubKey
        : Buffer.from(inp.scriptPubKeyHex || inp.scriptPubKey, 'hex');
      return Buffer.concat([encodeVarInt(spk.length), spk]);
    }));
    const seqs = Buffer.concat(inputs.map((inp) => u32LE(inp.sequence ?? 0xfffffffd)));
    parts.push(sha256(prevouts), sha256(amounts), sha256(spks), sha256(seqs));
  }

  if (outType !== 0x02 && outType !== 0x03) {
    const outsBuf = Buffer.concat(outputs.map(serializeOutput));
    parts.push(sha256(outsBuf));
  }

  const extFlag = leafHash ? 1 : 0;
  const annexFlag = annex ? 1 : 0;
  const spendType = (extFlag << 1) | annexFlag;
  parts.push(Buffer.from([spendType]));

  if (anyoneCanPay) {
    const inp = inputs[inputIndex];
    const spk = Buffer.isBuffer(inp.scriptPubKey)
      ? inp.scriptPubKey
      : Buffer.from(inp.scriptPubKeyHex || inp.scriptPubKey, 'hex');
    parts.push(
      txidToInternalBytes(inp.txid),
      u32LE(inp.vout),
      u64LE(inp.valueSats),
      encodeVarInt(spk.length),
      spk,
      u32LE(inp.sequence ?? 0xfffffffd)
    );
  } else {
    parts.push(u32LE(inputIndex));
  }

  if (annex) {
    const annexBuf = Buffer.isBuffer(annex) ? annex : Buffer.from(annex);
    parts.push(sha256(Buffer.concat([encodeVarInt(annexBuf.length), annexBuf])));
  }

  if (outType === 0x03) {
    if (inputIndex >= outputs.length) throw new Error('SIGHASH_SINGLE requires matching output index');
    parts.push(sha256(serializeOutput(outputs[inputIndex])));
  }

  if (leafHash) {
    const lh = Buffer.isBuffer(leafHash) ? leafHash : Buffer.from(leafHash);
    if (lh.length !== 32) throw new Error('leafHash must be 32 bytes');
    parts.push(lh, Buffer.from([keyVersion & 0xff]), u32LE(codeSeparatorPos));
  }

  return taggedHash('TapSighash', Buffer.concat(parts));
}

function buildOpReturnScript(data) {
  const payload = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
  if (payload.length <= 75) {
    return Buffer.concat([Buffer.from([0x6a, payload.length]), payload]);
  }
  if (payload.length <= 255) {
    return Buffer.concat([Buffer.from([0x6a, 0x4c, payload.length]), payload]);
  }
  const len = Buffer.alloc(2);
  len.writeUInt16LE(payload.length, 0);
  return Buffer.concat([Buffer.from([0x6a, 0x4d]), len, payload]);
}

function extractOpReturnPayload(scriptPubKey) {
  const spk = Buffer.isBuffer(scriptPubKey) ? scriptPubKey : Buffer.from(scriptPubKey, 'hex');
  if (spk.length < 2 || spk[0] !== 0x6a) return null;
  const op = spk[1];
  if (op <= 75) {
    if (spk.length < 2 + op) return null;
    return spk.subarray(2, 2 + op);
  }
  if (op === 0x4c && spk.length >= 3) {
    const len = spk[2];
    if (spk.length < 3 + len) return null;
    return spk.subarray(3, 3 + len);
  }
  if (op === 0x4d && spk.length >= 4) {
    const len = spk.readUInt16LE(2);
    if (spk.length < 4 + len) return null;
    return spk.subarray(4, 4 + len);
  }
  return null;
}

function serializeSegWitTx({ version = 2, locktime = 0, inputs, outputs }) {
  const hasWitness = inputs.some((inp) => Array.isArray(inp.witness) && inp.witness.length > 0);
  const inParts = [encodeVarInt(inputs.length)];
  for (const inp of inputs) {
    const scriptSig = inp.scriptSig ? Buffer.from(inp.scriptSig) : Buffer.alloc(0);
    inParts.push(
      txidToInternalBytes(inp.txid),
      u32LE(inp.vout),
      encodeVarInt(scriptSig.length),
      scriptSig,
      u32LE(inp.sequence ?? 0xfffffffd)
    );
  }
  const outParts = [encodeVarInt(outputs.length), ...outputs.map(serializeOutput)];
  const stripped = Buffer.concat([u32LE(version), ...inParts, ...outParts, u32LE(locktime)]);
  const txid = Buffer.from(sha256d(stripped)).reverse().toString('hex');

  if (!hasWitness) {
    return { raw: stripped, rawHex: stripped.toString('hex'), txid, wtxid: txid, vbytes: stripped.length };
  }

  const witParts = [];
  for (const inp of inputs) {
    const stack = Array.isArray(inp.witness) ? inp.witness : [];
    witParts.push(encodeVarInt(stack.length));
    for (const item of stack) {
      const itemBuf = Buffer.isBuffer(item) ? item : Buffer.from(item);
      witParts.push(encodeVarInt(itemBuf.length), itemBuf);
    }
  }
  const full = Buffer.concat([
    u32LE(version),
    Buffer.from([0x00, 0x01]),
    ...inParts,
    ...outParts,
    ...witParts,
    u32LE(locktime),
  ]);
  const wtxid = Buffer.from(sha256d(full)).reverse().toString('hex');
  const weight = stripped.length * 3 + full.length;
  const vbytes = Math.ceil(weight / 4);
  return { raw: full, rawHex: full.toString('hex'), txid, wtxid, vbytes };
}

function parseRawBitcoinTxAt(buf, startOffset = 0) {
  let offset = startOffset;
  if (buf.length - startOffset < 10) throw new Error('Raw Bitcoin transaction too short');

  const version = buf.readUInt32LE(offset);
  offset += 4;

  let isSegWit = false;
  if (buf[offset] === 0x00 && buf[offset + 1] === 0x01) {
    isSegWit = true;
    offset += 2;
  }

  const bodyStart = offset;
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
    inputs.push({ txid: prevTxid, vout, scriptSigHex: scriptSig.toString('hex'), sequence, witness: [] });
  }

  const outCount = readVarInt(buf, offset);
  offset += outCount.size;
  const outputs = [];
  const opReturns = [];
  for (let i = 0n; i < outCount.value; i++) {
    // Strictly BigInt satoshis — zero Number/float precision loss!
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
      opReturnData: opRet,
      opReturnUtf8: opRet ? opRet.toString('utf8') : null,
    });
  }
  const bodyEnd = offset;

  if (isSegWit) {
    for (let i = 0; i < inputs.length; i++) {
      const stackCount = readVarInt(buf, offset);
      offset += stackCount.size;
      for (let j = 0n; j < stackCount.value; j++) {
        const itemLen = readVarInt(buf, offset);
        offset += itemLen.size;
        const item = buf.subarray(offset, offset + Number(itemLen.value));
        offset += Number(itemLen.value);
        inputs[i].witness.push(Buffer.from(item));
      }
    }
  }

  if (offset + 4 > buf.length) {
    throw new Error(`Truncated locktime in raw Bitcoin tx (offset=${offset}, len=${buf.length})`);
  }
  const locktime = buf.readUInt32LE(offset);
  const endOffset = offset + 4;
  const stripped = Buffer.concat([
    buf.subarray(startOffset, startOffset + 4),
    buf.subarray(bodyStart, bodyEnd),
    buf.subarray(offset, endOffset),
  ]);
  const fullSlice = buf.subarray(startOffset, endOffset);
  const txid = Buffer.from(sha256d(stripped)).reverse().toString('hex');
  const wtxid = Buffer.from(sha256d(fullSlice)).reverse().toString('hex');

  return {
    tx: { version, isSegWit, inputs, outputs, opReturns, locktime, txid, wtxid },
    nextOffset: endOffset,
  };
}

function parseRawBitcoinTx(rawHexOrBuf) {
  const buf = Buffer.isBuffer(rawHexOrBuf) ? rawHexOrBuf : Buffer.from(rawHexOrBuf, 'hex');
  const { tx, nextOffset } = parseRawBitcoinTxAt(buf, 0);
  if (nextOffset !== buf.length) {
    throw new Error(`Trailing or truncated bytes in raw Bitcoin tx (offset=${nextOffset}, len=${buf.length})`);
  }
  return tx;
}

function computeBitcoinMerkleRoot(txidHexes) {
  if (!txidHexes || txidHexes.length === 0) return Buffer.alloc(32);
  let level = txidHexes.map((h) => txidToInternalBytes(h));
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(sha256d(Buffer.concat([level[i], level[i + 1]])));
    }
    level = next;
  }
  return level[0];
}

function serializeRawBitcoinBlock({
  version = 0x20000000,
  prevHashHex = '0'.repeat(64),
  timestamp = 1_765_000_000,
  bits = 0x1d00ffff,
  nonce = 0,
  rawTxHexes = [],
}) {
  const txBufs = rawTxHexes.map((h) => (Buffer.isBuffer(h) ? h : Buffer.from(h, 'hex')));
  const txids = txBufs.map((b) => parseRawBitcoinTx(b).txid);
  const merkleInternal = computeBitcoinMerkleRoot(txids);
  const header = Buffer.concat([
    u32LE(version),
    txidToInternalBytes(prevHashHex),
    merkleInternal,
    u32LE(timestamp),
    u32LE(bits),
    u32LE(nonce),
  ]);
  const hash = Buffer.from(sha256d(header)).reverse().toString('hex');
  const full = Buffer.concat([header, encodeVarInt(txBufs.length), ...txBufs]);
  return {
    raw: full,
    rawHex: full.toString('hex'),
    hash,
    prevHash: prevHashHex,
    merkleRoot: Buffer.from(merkleInternal).reverse().toString('hex'),
    txids,
  };
}

function parseRawBitcoinBlock(rawBlockHexOrBuf) {
  const buf = Buffer.isBuffer(rawBlockHexOrBuf) ? rawBlockHexOrBuf : Buffer.from(rawBlockHexOrBuf, 'hex');
  if (buf.length < 81) throw new Error('Raw Bitcoin block too short (< 81 bytes)');
  const header = buf.subarray(0, 80);
  const version = header.readUInt32LE(0);
  const prevHash = Buffer.from(header.subarray(4, 36)).reverse().toString('hex');
  const merkleRoot = Buffer.from(header.subarray(36, 68)).reverse().toString('hex');
  const timestamp = header.readUInt32LE(68);
  const bits = header.readUInt32LE(72);
  const nonce = header.readUInt32LE(76);
  const hash = Buffer.from(sha256d(header)).reverse().toString('hex');

  let offset = 80;
  const txCount = readVarInt(buf, offset);
  offset += txCount.size;
  const txs = [];
  const rawTxs = [];
  for (let i = 0n; i < txCount.value; i++) {
    const start = offset;
    const { tx, nextOffset } = parseRawBitcoinTxAt(buf, offset);
    txs.push(tx);
    rawTxs.push(buf.subarray(start, nextOffset).toString('hex'));
    offset = nextOffset;
  }
  if (offset !== buf.length) {
    throw new Error(`Trailing bytes in raw Bitcoin block (offset=${offset}, len=${buf.length})`);
  }
  const expectedMerkle = Buffer.from(computeBitcoinMerkleRoot(txs.map((t) => t.txid))).reverse().toString('hex');
  if (merkleRoot !== expectedMerkle) {
    throw new Error(`Invalid Bitcoin block merkleRoot: header=${merkleRoot} computed=${expectedMerkle}`);
  }
  return { hash, prevHash, merkleRoot, version, timestamp, bits, nonce, txs, rawTxs };
}

module.exports = {
  TAPROOT_LEAF_VERSION,
  sha256,
  sha256d,
  taggedHash,
  encodeVarInt,
  readVarInt,
  encodeBech32m,
  decodeBech32m,
  encodeBech32V0,
  decodeSegwitBech32Address,
  taprootAddressFromOutputPubX,
  litecoinTaprootAddressFromOutputPubX,
  buildTaprootVaultScriptPubKey,
  scriptPubKeyFromTaprootAddress,
  scriptPubKeyFromAddress,
  buildCsvRecoveryScript,
  computeTapLeafHash,
  computeTapTweak,
  tweakTaprootPublicKey,
  deriveSingleKeyTaprootWallet,
  signSingleKeyTaprootSighash,
  buildTaprootControlBlock,
  verifyTaprootScriptPath,
  computeTapSighash,
  buildOpReturnScript,
  extractOpReturnPayload,
  serializeSegWitTx,
  parseRawBitcoinTxAt,
  parseRawBitcoinTx,
  computeBitcoinMerkleRoot,
  serializeRawBitcoinBlock,
  parseRawBitcoinBlock,
};
