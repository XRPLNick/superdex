'use strict';

/**
 * Zero-dependency NEAR Protocol implicit Ed25519 account and Borsh wire codec
 * (`Action::Transfer` & NEP-141 `Action::FunctionCall` `ft_transfer`) for RFC 9591 ed25519_FROST custody.
 */

const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { encodeSolanaBase58, decodeSolanaBase58 } = require('./solana');

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function nearImplicitAccountFromEd25519Pub(pubKey32) {
  const buf = Buffer.isBuffer(pubKey32)
    ? pubKey32
    : pubKey32 instanceof Uint8Array
      ? Buffer.from(pubKey32)
      : Buffer.from(String(pubKey32).trim(), 'hex');
  if (buf.length !== 32) {
    throw new Error(`NEAR Ed25519 public key must be 32 bytes (got ${buf.length})`);
  }
  return buf.toString('hex').toLowerCase();
}

function isValidNearAccountId(accountId) {
  if (typeof accountId !== 'string') return false;
  if (accountId.length < 2 || accountId.length > 64) return false;
  return /^(([a-z\d]+[-_])*[a-z\d]+\.)*([a-z\d]+[-_])*[a-z\d]+$/.test(accountId);
}

function borshU32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(Number(n) >>> 0, 0);
  return b;
}

function borshU64(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(typeof n === 'bigint' ? n : BigInt(n), 0);
  return b;
}

function borshU128(n) {
  const v = typeof n === 'bigint' ? n : BigInt(n);
  if (v < 0n || v >= (1n << 128n)) {
    throw new RangeError(`Borsh u128 out of range: ${v}`);
  }
  const b = Buffer.alloc(16);
  b.writeBigUInt64LE(v & 0xffffffffffffffffn, 0);
  b.writeBigUInt64LE(v >> 64n, 8);
  return b;
}

function borshString(str) {
  const utf8 = Buffer.from(String(str), 'utf8');
  return Buffer.concat([borshU32(utf8.length), utf8]);
}

function borshBytes(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return Buffer.concat([borshU32(b.length), b]);
}

function decodeBlockHash32(blockHash) {
  if (Buffer.isBuffer(blockHash) || blockHash instanceof Uint8Array) {
    const b = Buffer.from(blockHash);
    if (b.length !== 32) throw new Error(`NEAR blockHash must be 32 bytes (got ${b.length})`);
    return b;
  }
  const s = String(blockHash).trim();
  if (/^[0-9a-fA-F]{64}$/.test(s)) return Buffer.from(s, 'hex');
  const dec = decodeSolanaBase58(s);
  if (dec.length !== 32) throw new Error(`Invalid NEAR Base58 blockHash length: ${dec.length}`);
  return dec;
}

function encodeNearTransaction({ signerPub32, signerId = null, receiverId, nonce, blockHash, actions }) {
  const pub32 = Buffer.isBuffer(signerPub32)
    ? signerPub32
    : signerPub32 instanceof Uint8Array
      ? Buffer.from(signerPub32)
      : Buffer.from(String(signerPub32).trim(), 'hex');
  if (pub32.length !== 32) throw new Error(`NEAR signerPub32 must be 32 bytes (got ${pub32.length})`);
  const resolvedSigner = signerId || nearImplicitAccountFromEd25519Pub(pub32);
  if (!isValidNearAccountId(resolvedSigner)) throw new Error(`Invalid NEAR signerId: ${resolvedSigner}`);
  if (!isValidNearAccountId(receiverId)) throw new Error(`Invalid NEAR receiverId: ${receiverId}`);
  const bh32 = decodeBlockHash32(blockHash);

  const borshTx = Buffer.concat([
    borshString(resolvedSigner),
    Buffer.from([0x00]), // PublicKey::ED25519
    pub32,
    borshU64(nonce),
    borshString(receiverId),
    bh32,
    borshU32(actions.length),
    ...actions,
  ]);

  const txHash = sha256(borshTx);
  return {
    borshTx,
    txHash,
    txid: encodeSolanaBase58(txHash),
    signerId: resolvedSigner,
    receiverId,
  };
}

function buildNearTransferTx({
  signerPub32,
  signerId = null,
  receiverId,
  amountYocto,
  nonce,
  blockHash,
}) {
  const amt = typeof amountYocto === 'bigint' ? amountYocto : BigInt(amountYocto);
  if (amt <= 0n) throw new Error('NEAR transfer amountYocto must be > 0');
  const transferAction = Buffer.concat([Buffer.from([0x03]), borshU128(amt)]); // Action::Transfer = 3
  return encodeNearTransaction({
    signerPub32,
    signerId,
    receiverId,
    nonce,
    blockHash,
    actions: [transferAction],
  });
}

function buildNearFtTransferTx({
  signerPub32,
  signerId = null,
  tokenContractId,
  receiverId,
  amountAtomic,
  memo = null,
  gas = 30000000000000n,
  depositYocto = 1n,
  nonce,
  blockHash,
}) {
  if (!isValidNearAccountId(tokenContractId)) throw new Error(`Invalid NEAR token contract: ${tokenContractId}`);
  if (!isValidNearAccountId(receiverId)) throw new Error(`Invalid NEAR receiverId: ${receiverId}`);
  const amt = typeof amountAtomic === 'bigint' ? amountAtomic : BigInt(amountAtomic);
  if (amt <= 0n) throw new Error('NEP-141 ft_transfer amount must be > 0');

  const argsJson = JSON.stringify({
    receiver_id: receiverId,
    amount: amt.toString(),
    ...(memo ? { memo: String(memo) } : {}),
  });

  // Action::FunctionCall = 2: method_name (string), args (vec<u8>), gas (u64), deposit (u128)
  const fnCallAction = Buffer.concat([
    Buffer.from([0x02]),
    borshString('ft_transfer'),
    borshBytes(Buffer.from(argsJson, 'utf8')),
    borshU64(gas),
    borshU128(depositYocto),
  ]);

  return encodeNearTransaction({
    signerPub32,
    signerId,
    receiverId: tokenContractId,
    nonce,
    blockHash,
    actions: [fnCallAction],
  });
}

function assembleSignedNearTx({ borshTx, signature64, signerPub32 = null }) {
  const txBuf = Buffer.isBuffer(borshTx) ? borshTx : Buffer.from(borshTx, 'hex');
  const sigBuf = Buffer.isBuffer(signature64) ? signature64 : Buffer.from(signature64);
  if (sigBuf.length !== 64) {
    throw new Error(`Invalid NEAR Ed25519 signature length: ${sigBuf.length}`);
  }
  const txHash = sha256(txBuf);
  if (signerPub32) {
    const pub32 = Buffer.isBuffer(signerPub32)
      ? signerPub32
      : signerPub32 instanceof Uint8Array
        ? Buffer.from(signerPub32)
        : Buffer.from(String(signerPub32).trim(), 'hex');
    if (!ed25519.verify(Uint8Array.from(sigBuf), Uint8Array.from(txHash), Uint8Array.from(pub32))) {
      throw new Error('NEAR Ed25519 signature failed verification against vault public key');
    }
  }

  // SignedTransaction = Transaction || Signature::ED25519 ([0x00] || sig64)
  const signedBytes = Buffer.concat([txBuf, Buffer.from([0x00]), sigBuf]);
  return {
    signedBytes,
    signedBase64: signedBytes.toString('base64'),
    txHash,
    txid: encodeSolanaBase58(txHash),
  };
}

function signNearTransferSingleKey({ signerPriv32, signerId = null, receiverId, amountYocto, nonce, blockHash }) {
  const priv = Buffer.isBuffer(signerPriv32)
    ? signerPriv32
    : (signerPriv32 instanceof Uint8Array ? Buffer.from(signerPriv32) : Buffer.from(String(signerPriv32).trim().replace(/^0x/i, ''), 'hex'));
  if (priv.length !== 32) throw new Error(`NEAR private key must be 32 bytes (got ${priv.length})`);
  const pub32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv)));
  const resolvedSignerId = signerId || nearImplicitAccountFromEd25519Pub(pub32);
  const built = buildNearTransferTx({
    signerPub32: pub32,
    signerId: resolvedSignerId,
    receiverId,
    amountYocto,
    nonce,
    blockHash,
  });
  const sig64 = Buffer.from(ed25519.sign(Uint8Array.from(built.txHash), Uint8Array.from(priv)));
  return assembleSignedNearTx({ borshTx: built.borshTx, signature64: sig64, signerPub32: pub32 });
}

module.exports = {
  nearImplicitAccountFromEd25519Pub,
  isValidNearAccountId,
  borshU32,
  borshU64,
  borshU128,
  borshString,
  borshBytes,
  buildNearTransferTx,
  buildNearFtTransferTx,
  assembleSignedNearTx,
  signNearTransferSingleKey,
};
