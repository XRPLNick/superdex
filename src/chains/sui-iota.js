'use strict';

/**
 * Pure-JS Deterministic Sui (SUI) & IOTA Rebased (IOTA) Move Ed25519 Address & Tx Signer
 *
 * Both Sui and IOTA Rebased use identical Ed25519 scheme flag `0x00`, BLAKE2b-256
 * address derivation (`blake2b256(0x00 || pub32)`), intent-prefixed BLAKE2b-256
 * transaction signing (`[scope, version, appId] || txBytes`), and Base58 transaction digests.
 */

const { ed25519 } = require('@noble/curves/ed25519.js');
const { blake2b } = require('@noble/hashes/blake2.js');

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function encodeBase58(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let num = 0n;
  for (const byte of b) num = (num << 8n) | BigInt(byte);
  let out = '';
  while (num > 0n) {
    out = BASE58_ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (const byte of b) {
    if (byte === 0) out = '1' + out;
    else break;
  }
  return out;
}

function blake2b256(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return Buffer.from(blake2b(Uint8Array.from(b), { dkLen: 32 }));
}

function normalizeMoveAddress(address) {
  const clean = String(address || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{1,64}$/.test(clean)) {
    throw new Error(`Invalid Sui/IOTA Move address: ${address}`);
  }
  return `0x${clean.padStart(64, '0')}`;
}

function isValidMoveAddress(address) {
  try {
    normalizeMoveAddress(address);
    return true;
  } catch {
    return false;
  }
}

function moveAddressFromEd25519Pub(pub32) {
  const pub = Buffer.isBuffer(pub32)
    ? pub32
    : pub32 instanceof Uint8Array
      ? Buffer.from(pub32)
      : Buffer.from(String(pub32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (pub.length !== 32) {
    throw new Error(`Sui/IOTA Ed25519 public key must be 32 bytes (got ${pub.length})`);
  }
  const digest = blake2b256(Buffer.concat([Buffer.from([0x00]), pub]));
  return `0x${digest.toString('hex')}`;
}

function deriveMoveWalletFromPrivKey(privKey32, chain = 'SUI') {
  const priv = Buffer.isBuffer(privKey32)
    ? privKey32
    : privKey32 instanceof Uint8Array
      ? Buffer.from(privKey32)
      : Buffer.from(String(privKey32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (priv.length !== 32) {
    throw new Error(`${chain} private key must be 32 bytes (got ${priv.length})`);
  }
  const pub32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv)));
  const address = moveAddressFromEd25519Pub(pub32);
  return {
    chain: String(chain || 'SUI').toUpperCase(),
    privKey32: priv,
    privKeyHex: priv.toString('hex'),
    pubKey32: pub32,
    pubKeyHex: pub32.toString('hex'),
    address,
  };
}

function computeMoveTxDigest(txBytesBase64OrBuf) {
  const txBytes = Buffer.isBuffer(txBytesBase64OrBuf)
    ? txBytesBase64OrBuf
    : txBytesBase64OrBuf instanceof Uint8Array
      ? Buffer.from(txBytesBase64OrBuf)
      : Buffer.from(String(txBytesBase64OrBuf || '').trim(), 'base64');
  const hash = blake2b256(Buffer.concat([Buffer.from('TransactionData::', 'utf8'), txBytes]));
  return encodeBase58(hash);
}

function signMoveTransactionBytes({
  txBytesBase64OrBuf,
  privKey32,
  intentScope = 0, // 0 = TransactionData, 3 = PersonalMessage
  intentVersion = 0,
  appId = 0,
}) {
  const wallet = deriveMoveWalletFromPrivKey(privKey32);
  const txBytes = Buffer.isBuffer(txBytesBase64OrBuf)
    ? txBytesBase64OrBuf
    : txBytesBase64OrBuf instanceof Uint8Array
      ? Buffer.from(txBytesBase64OrBuf)
      : Buffer.from(String(txBytesBase64OrBuf || '').trim(), 'base64');
  if (txBytes.length === 0) {
    throw new Error('Move transaction bytes cannot be empty');
  }
  const intentMsg = Buffer.concat([
    Buffer.from([intentScope & 0xff, intentVersion & 0xff, appId & 0xff]),
    txBytes,
  ]);
  const signingDigest = blake2b256(intentMsg);
  const sig64 = Buffer.from(ed25519.sign(Uint8Array.from(signingDigest), Uint8Array.from(wallet.privKey32)));
  const serializedSignature = Buffer.concat([Buffer.from([0x00]), sig64, wallet.pubKey32]);
  const txDigest = computeMoveTxDigest(txBytes);
  return {
    address: wallet.address,
    pubKeyHex: wallet.pubKeyHex,
    txBytesBase64: txBytes.toString('base64'),
    serializedSignature,
    serializedSignatureBase64: serializedSignature.toString('base64'),
    txDigest,
  };
}

function verifyMoveTransactionSignature({
  txBytesBase64OrBuf,
  serializedSignatureBase64,
  intentScope = 0,
  intentVersion = 0,
  appId = 0,
}) {
  try {
    const txBytes = Buffer.isBuffer(txBytesBase64OrBuf)
      ? txBytesBase64OrBuf
      : Buffer.from(String(txBytesBase64OrBuf || '').trim(), 'base64');
    const rawSig = Buffer.isBuffer(serializedSignatureBase64)
      ? serializedSignatureBase64
      : Buffer.from(String(serializedSignatureBase64 || '').trim(), 'base64');
    if (rawSig.length !== 97 || rawSig[0] !== 0x00) {
      return { ok: false, address: null, pubKeyHex: null };
    }
    const sig64 = rawSig.subarray(1, 65);
    const pub32 = rawSig.subarray(65, 97);
    const intentMsg = Buffer.concat([
      Buffer.from([intentScope & 0xff, intentVersion & 0xff, appId & 0xff]),
      txBytes,
    ]);
    const signingDigest = blake2b256(intentMsg);
    const ok = ed25519.verify(Uint8Array.from(sig64), Uint8Array.from(signingDigest), Uint8Array.from(pub32));
    return {
      ok,
      address: moveAddressFromEd25519Pub(pub32),
      pubKeyHex: pub32.toString('hex'),
    };
  } catch {
    return { ok: false, address: null, pubKeyHex: null };
  }
}

module.exports = {
  blake2b256,
  normalizeMoveAddress,
  isValidMoveAddress,
  moveAddressFromEd25519Pub,
  deriveMoveWalletFromPrivKey,
  computeMoveTxDigest,
  signMoveTransactionBytes,
  verifyMoveTransactionSignature,
};
