'use strict';

/**
 * Pure-JS Deterministic Cosmos SDK / IBC Protobuf & Bech32 Transaction Codec
 *
 * Strictly zero network/IO calls and zero new npm dependencies (uses already-installed
 * `@noble/curves/secp256k1.js`, `@noble/hashes/sha2.js`, and `@noble/hashes/legacy.js`).
 * Supports Cosmos Hub (`cosmoshub-4`), Osmosis (`osmosis-1`), Noble (`noble-1`), and
 * Skip Go IBC/CosmWasm direct-mode signing (`TxRaw` + `SignDoc`).
 */

const { secp256k1 } = require('@noble/curves/secp256k1.js');
const { sha256 } = require('@noble/hashes/sha2.js');
const { ripemd160 } = require('@noble/hashes/legacy.js');

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32_CONST = 1;

// ---------------------------------------------------------------------------
// 1. BIP-173 Bech32 Address Codec & Secp256k1 Key Derivation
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
  const maxv = (1 << toBits) - 1;
  const out = [];
  for (const v of data) {
    if (v < 0 || (v >>> fromBits) !== 0) throw new Error('Invalid Cosmos Bech32 bit group');
    acc = (acc << fromBits) | v;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid Cosmos Bech32 padding');
  }
  return out;
}

function encodeCosmosBech32(hrp, payloadBuf) {
  const lowerHrp = String(hrp || '').trim().toLowerCase();
  if (!lowerHrp) throw new Error('Cosmos Bech32 HRP required');
  const bytes = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const words = convertBits(bytes, 8, 5, true);
  const pm = bech32Polymod([...bech32HrpExpand(lowerHrp), ...words, 0, 0, 0, 0, 0, 0]) ^ BECH32_CONST;
  const chk = [];
  for (let i = 0; i < 6; i++) chk.push((pm >>> (5 * (5 - i))) & 31);
  return `${lowerHrp}1${[...words, ...chk].map((w) => BECH32_CHARSET[w]).join('')}`;
}

function decodeCosmosBech32(address) {
  const s = String(address || '').trim();
  if (s.length < 14 || s.length > 100) throw new Error(`Invalid Cosmos Bech32 length: ${s.length}`);
  if (s !== s.toLowerCase() && s !== s.toUpperCase()) throw new Error('Mixed-case Cosmos Bech32 address');
  const lower = s.toLowerCase();
  const sep = lower.lastIndexOf('1');
  if (sep < 1 || sep + 7 > lower.length) throw new Error('Invalid Cosmos Bech32 separator');
  const hrp = lower.slice(0, sep);
  const dataPart = lower.slice(sep + 1);
  const words = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid Cosmos Bech32 char: ${ch}`);
    words.push(idx);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...words]) !== BECH32_CONST) {
    throw new Error(`Invalid Cosmos Bech32 checksum: ${address}`);
  }
  const bytes = Buffer.from(convertBits(words.slice(0, -6), 5, 8, false));
  return { hrp, bytes };
}

function isValidCosmosAddress(address, expectedHrp = null) {
  try {
    const { hrp, bytes } = decodeCosmosBech32(address);
    if (bytes.length !== 20 && bytes.length !== 32) return false;
    if (expectedHrp && hrp !== String(expectedHrp).toLowerCase()) return false;
    return true;
  } catch {
    return false;
  }
}

function convertCosmosAddressPrefix(address, targetHrp) {
  const { bytes } = decodeCosmosBech32(address);
  return encodeCosmosBech32(targetHrp, bytes);
}

function deriveCosmosWalletFromPrivKey(privKey32, hrp = 'cosmos') {
  const priv = Buffer.isBuffer(privKey32)
    ? privKey32
    : privKey32 instanceof Uint8Array
      ? Buffer.from(privKey32)
      : Buffer.from(String(privKey32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (priv.length !== 32) {
    throw new Error(`Cosmos private key must be 32 bytes (got ${priv.length})`);
  }
  const pub33 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), true));
  const hash20 = Buffer.from(ripemd160(sha256(Uint8Array.from(pub33))));
  const address = encodeCosmosBech32(hrp, hash20);
  return {
    hrp,
    privKey32: priv,
    privKeyHex: priv.toString('hex'),
    pubKey33: pub33,
    pubKeyHex: pub33.toString('hex'),
    pubKeyBase64: pub33.toString('base64'),
    addressBytes: hash20,
    address,
  };
}

// ---------------------------------------------------------------------------
// 2. Deterministic Minimal Protobuf Wire Encoder
// ---------------------------------------------------------------------------

function encodeProtoVarint(value) {
  let v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) throw new RangeError(`Protobuf varint cannot be negative: ${v}`);
  const out = [];
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return Buffer.from(out);
}

function encodeProtoTag(fieldNumber, wireType) {
  return encodeProtoVarint((BigInt(fieldNumber) << 3n) | BigInt(wireType));
}

function encodeProtoFieldUint64(fieldNumber, value, { omitZero = true } = {}) {
  const v = typeof value === 'bigint' ? value : BigInt(value || 0);
  if (omitZero && v === 0n) return Buffer.alloc(0);
  return Buffer.concat([encodeProtoTag(fieldNumber, 0), encodeProtoVarint(v)]);
}

function encodeProtoFieldBytes(fieldNumber, buf, { omitEmpty = true } = {}) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf || []);
  if (omitEmpty && b.length === 0) return Buffer.alloc(0);
  return Buffer.concat([encodeProtoTag(fieldNumber, 2), encodeProtoVarint(b.length), b]);
}

function encodeProtoFieldString(fieldNumber, str, { omitEmpty = true } = {}) {
  const s = String(str ?? '');
  if (omitEmpty && s.length === 0) return Buffer.alloc(0);
  return encodeProtoFieldBytes(fieldNumber, Buffer.from(s, 'utf8'), { omitEmpty: false });
}

// ---------------------------------------------------------------------------
// 3. Cosmos SDK & IBC Message Encoders
// ---------------------------------------------------------------------------

function encodeCosmosCoin({ denom, amount }) {
  return Buffer.concat([
    encodeProtoFieldString(1, denom),
    encodeProtoFieldString(2, String(amount)),
  ]);
}

function encodeCosmosAny({ typeUrl, value }) {
  return Buffer.concat([
    encodeProtoFieldString(1, typeUrl),
    encodeProtoFieldBytes(2, value),
  ]);
}

function encodeCosmosMsgSend({ fromAddress, toAddress, amount }) {
  const coins = Array.isArray(amount) ? amount : [amount];
  const parts = [
    encodeProtoFieldString(1, fromAddress),
    encodeProtoFieldString(2, toAddress),
    ...coins.map((c) => encodeProtoFieldBytes(3, encodeCosmosCoin(c), { omitEmpty: false })),
  ];
  return {
    typeUrl: '/cosmos.bank.v1beta1.MsgSend',
    value: Buffer.concat(parts),
  };
}

function encodeIbcHeight(height) {
  if (!height || typeof height !== 'object') return Buffer.alloc(0);
  const revNum = BigInt(height.revision_number ?? height.revisionNumber ?? 0);
  const revHeight = BigInt(height.revision_height ?? height.revisionHeight ?? 0);
  return Buffer.concat([
    encodeProtoFieldUint64(1, revNum),
    encodeProtoFieldUint64(2, revHeight),
  ]);
}

function encodeIbcMsgTransfer({
  sourcePort = 'transfer',
  sourceChannel,
  token,
  sender,
  receiver,
  timeoutHeight = null,
  timeoutTimestamp = 0n,
  memo = '',
}) {
  if (!sourceChannel) throw new Error('IBC MsgTransfer requires sourceChannel');
  if (!token?.denom || token?.amount === undefined) throw new Error('IBC MsgTransfer requires token { denom, amount }');
  const heightBytes = encodeIbcHeight(timeoutHeight);
  const parts = [
    encodeProtoFieldString(1, sourcePort),
    encodeProtoFieldString(2, sourceChannel),
    encodeProtoFieldBytes(3, encodeCosmosCoin(token), { omitEmpty: false }),
    encodeProtoFieldString(4, sender),
    encodeProtoFieldString(5, receiver),
    ...(heightBytes.length > 0 ? [encodeProtoFieldBytes(6, heightBytes, { omitEmpty: false })] : []),
    encodeProtoFieldUint64(7, BigInt(timeoutTimestamp || 0)),
    encodeProtoFieldString(8, memo),
  ];
  return {
    typeUrl: '/ibc.applications.transfer.v1.MsgTransfer',
    value: Buffer.concat(parts),
  };
}

function encodeCosmWasmMsgExecuteContract({ sender, contract, msg, funds = [] }) {
  const msgBytes = Buffer.isBuffer(msg)
    ? msg
    : typeof msg === 'string'
      ? Buffer.from(msg, 'utf8')
      : Buffer.from(JSON.stringify(msg), 'utf8');
  const parts = [
    encodeProtoFieldString(1, sender),
    encodeProtoFieldString(2, contract),
    encodeProtoFieldBytes(3, msgBytes, { omitEmpty: false }),
    ...(funds || []).map((c) => encodeProtoFieldBytes(5, encodeCosmosCoin(c), { omitEmpty: false })),
  ];
  return {
    typeUrl: '/cosmwasm.wasm.v1.MsgExecuteContract',
    value: Buffer.concat(parts),
  };
}

function parseSkipGoCosmosMsg(skipMsg) {
  if (!skipMsg || typeof skipMsg !== 'object') {
    throw new Error('Invalid Skip Go Cosmos message');
  }
  const typeUrl = String(skipMsg.msg_type_url || skipMsg.typeUrl || '');
  const payload = typeof skipMsg.msg === 'string' ? JSON.parse(skipMsg.msg) : (skipMsg.msg || skipMsg);

  if (typeUrl === '/ibc.applications.transfer.v1.MsgTransfer') {
    return encodeIbcMsgTransfer({
      sourcePort: payload.source_port || payload.sourcePort || 'transfer',
      sourceChannel: payload.source_channel || payload.sourceChannel,
      token: payload.token,
      sender: payload.sender,
      receiver: payload.receiver,
      timeoutHeight: payload.timeout_height || payload.timeoutHeight || null,
      timeoutTimestamp: payload.timeout_timestamp || payload.timeoutTimestamp || 0,
      memo: payload.memo || '',
    });
  }
  if (typeUrl === '/cosmos.bank.v1beta1.MsgSend') {
    return encodeCosmosMsgSend({
      fromAddress: payload.from_address || payload.fromAddress,
      toAddress: payload.to_address || payload.toAddress,
      amount: payload.amount || [],
    });
  }
  if (typeUrl === '/cosmwasm.wasm.v1.MsgExecuteContract') {
    return encodeCosmWasmMsgExecuteContract({
      sender: payload.sender,
      contract: payload.contract,
      msg: payload.msg,
      funds: payload.funds || [],
    });
  }
  throw new Error(`Unsupported Skip Go Cosmos msg_type_url: ${typeUrl}`);
}

// ---------------------------------------------------------------------------
// 4. TxBody, AuthInfo, SignDoc & SIGN_MODE_DIRECT TxRaw Signing
// ---------------------------------------------------------------------------

function encodeCosmosTxBody({ messages, memo = '', timeoutHeight = 0n }) {
  const parts = [
    ...messages.map((m) => encodeProtoFieldBytes(1, encodeCosmosAny(m), { omitEmpty: false })),
    encodeProtoFieldString(2, memo),
    encodeProtoFieldUint64(3, BigInt(timeoutHeight || 0)),
  ];
  return Buffer.concat(parts);
}

function encodeCosmosAuthInfo({ pubKey33, sequence, feeAmount, gasLimit = 250000 }) {
  const pubKeyProto = encodeProtoFieldBytes(1, pubKey33, { omitEmpty: false });
  const pubKeyAny = encodeCosmosAny({
    typeUrl: '/cosmos.crypto.secp256k1.PubKey',
    value: pubKeyProto,
  });
  const modeSingle = encodeProtoFieldUint64(1, 1n, { omitZero: false }); // SIGN_MODE_DIRECT = 1
  const modeInfo = encodeProtoFieldBytes(1, modeSingle, { omitEmpty: false });
  const signerInfo = Buffer.concat([
    encodeProtoFieldBytes(1, pubKeyAny, { omitEmpty: false }),
    encodeProtoFieldBytes(2, modeInfo, { omitEmpty: false }),
    encodeProtoFieldUint64(3, BigInt(sequence || 0)),
  ]);
  const feeCoins = Array.isArray(feeAmount) ? feeAmount : (feeAmount ? [feeAmount] : []);
  const feeProto = Buffer.concat([
    ...feeCoins.map((c) => encodeProtoFieldBytes(1, encodeCosmosCoin(c), { omitEmpty: false })),
    encodeProtoFieldUint64(2, BigInt(gasLimit)),
  ]);
  return Buffer.concat([
    encodeProtoFieldBytes(1, signerInfo, { omitEmpty: false }),
    encodeProtoFieldBytes(2, feeProto, { omitEmpty: false }),
  ]);
}

function encodeCosmosSignDoc({ bodyBytes, authInfoBytes, chainId, accountNumber }) {
  return Buffer.concat([
    encodeProtoFieldBytes(1, bodyBytes, { omitEmpty: false }),
    encodeProtoFieldBytes(2, authInfoBytes, { omitEmpty: false }),
    encodeProtoFieldString(3, chainId),
    encodeProtoFieldUint64(4, BigInt(accountNumber || 0)),
  ]);
}

function buildAndSignCosmosTx({
  messages,
  memo = '',
  timeoutHeight = 0n,
  feeAmount = [{ denom: 'uatom', amount: '7500' }],
  gasLimit = 250000,
  chainId = 'cosmoshub-4',
  accountNumber = 0n,
  sequence = 0n,
  privKey32,
  hrp = 'cosmos',
}) {
  if (!Array.isArray(messages) || messages.length === 0) {
    throw new Error('Cosmos transaction requires at least 1 message');
  }
  const wallet = deriveCosmosWalletFromPrivKey(privKey32, hrp);
  const encodedMsgs = messages.map((m) => (m.value ? m : parseSkipGoCosmosMsg(m)));
  const bodyBytes = encodeCosmosTxBody({ messages: encodedMsgs, memo, timeoutHeight });
  const authInfoBytes = encodeCosmosAuthInfo({
    pubKey33: wallet.pubKey33,
    sequence,
    feeAmount,
    gasLimit,
  });
  const signDocBytes = encodeCosmosSignDoc({
    bodyBytes,
    authInfoBytes,
    chainId,
    accountNumber,
  });
  const signHash = Buffer.from(sha256(Uint8Array.from(signDocBytes)));
  const sig64 = Buffer.from(
    secp256k1.sign(Uint8Array.from(signHash), Uint8Array.from(wallet.privKey32), {
      prehash: false,
      lowS: true,
    })
  );
  const txRawBytes = Buffer.concat([
    encodeProtoFieldBytes(1, bodyBytes, { omitEmpty: false }),
    encodeProtoFieldBytes(2, authInfoBytes, { omitEmpty: false }),
    encodeProtoFieldBytes(3, sig64, { omitEmpty: false }),
  ]);
  const txHash = Buffer.from(sha256(Uint8Array.from(txRawBytes))).toString('hex').toUpperCase();
  return {
    address: wallet.address,
    chainId,
    txHash,
    txRawBytes,
    txBytesBase64: txRawBytes.toString('base64'),
    bodyBytes,
    authInfoBytes,
    signDocBytes,
    signature: sig64,
    signatureHex: sig64.toString('hex'),
    pubKey33: wallet.pubKey33,
    pubKeyHex: wallet.pubKeyHex,
  };
}

function verifyCosmosTxSignature({ signDocBytes, signature, pubKey33 }) {
  try {
    const doc = Buffer.isBuffer(signDocBytes) ? signDocBytes : Buffer.from(signDocBytes, 'hex');
    const sig = Buffer.isBuffer(signature) ? signature : Buffer.from(signature, 'hex');
    const pub = Buffer.isBuffer(pubKey33) ? pubKey33 : Buffer.from(pubKey33, 'hex');
    if (sig.length !== 64 || pub.length !== 33) return false;
    const digest = sha256(Uint8Array.from(doc));
    return secp256k1.verify(Uint8Array.from(sig), digest, Uint8Array.from(pub), { prehash: false });
  } catch {
    return false;
  }
}

module.exports = {
  encodeCosmosBech32,
  decodeCosmosBech32,
  isValidCosmosAddress,
  convertCosmosAddressPrefix,
  deriveCosmosWalletFromPrivKey,
  encodeProtoVarint,
  encodeProtoFieldUint64,
  encodeProtoFieldBytes,
  encodeProtoFieldString,
  encodeCosmosCoin,
  encodeCosmosAny,
  encodeCosmosMsgSend,
  encodeIbcMsgTransfer,
  encodeCosmWasmMsgExecuteContract,
  parseSkipGoCosmosMsg,
  encodeCosmosTxBody,
  encodeCosmosAuthInfo,
  encodeCosmosSignDoc,
  buildAndSignCosmosTx,
  verifyCosmosTxSignature,
};
