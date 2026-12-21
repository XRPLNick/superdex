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
const BASE58_MAP = (() => {
  const m = new Int16Array(128).fill(-1);
  for (let i = 0; i < BASE58_ALPHABET.length; i++) m[BASE58_ALPHABET.charCodeAt(i)] = i;
  return m;
})();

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

function decodeBase58(str) {
  const s = String(str || '').trim();
  if (!s) throw new Error('Empty Base58 string');
  let zeros = 0;
  while (zeros < s.length && s[zeros] === '1') zeros++;
  let num = 0n;
  for (let i = zeros; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 128 || BASE58_MAP[c] < 0) throw new Error(`Invalid Base58 char: ${s[i]}`);
    num = num * 58n + BigInt(BASE58_MAP[c]);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  return Buffer.concat([Buffer.alloc(zeros, 0), Buffer.from(bytes)]);
}

function encodeUleb128(n) {
  let v = typeof n === 'bigint' ? n : BigInt(n);
  if (v < 0n) throw new RangeError(`ULEB128 cannot be negative: ${v}`);
  const out = [];
  do {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) byte |= 0x80;
    out.push(byte);
  } while (v > 0n);
  return Buffer.from(out);
}

function bcsU16LE(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(Number(n) & 0xffff, 0);
  return b;
}

function bcsU64LE(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(typeof n === 'bigint' ? n : BigInt(n), 0);
  return b;
}

function bcsBytes(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return Buffer.concat([encodeUleb128(b.length), b]);
}

function addressBytes32(addr) {
  return Buffer.from(normalizeMoveAddress(addr).slice(2), 'hex');
}

/**
 * Pure-JS BCS `TransactionData::V1` builder for native SUI / IOTA coin transfer
 * (`SplitCoins(GasCoin, [amount])` + `TransferObjects([Result(0)], recipient)`).
 * Optionally embeds an unused `CallArg::Pure(bcsBytes(memoText))` input so
 * `SDEX1:FILL:<intentId>` / `SDEX1:SWAP:...` is permanently committed on-chain.
 */
function buildMoveNativeTransferTxBytes({
  senderAddress,
  recipientAddress,
  amountAtomic,
  gasCoins,
  gasBudget = 10000000n,
  gasPrice = 1000n,
  memoText = null,
}) {
  const amt = typeof amountAtomic === 'bigint' ? amountAtomic : BigInt(amountAtomic);
  if (amt <= 0n) throw new Error('Move transfer amountAtomic must be > 0');
  if (!Array.isArray(gasCoins) || gasCoins.length === 0) {
    throw new Error('Move transfer requires at least 1 gas coin objectRef');
  }
  const sender32 = addressBytes32(senderAddress);
  const recip32 = addressBytes32(recipientAddress);

  // CallArg::Pure (variant 0x00) wraps raw BCS-encoded bytes as vector<u8>
  const inputs = [
    Buffer.concat([Buffer.from([0x00]), bcsBytes(bcsU64LE(amt))]),
    Buffer.concat([Buffer.from([0x00]), bcsBytes(recip32)]),
  ];
  if (memoText !== null && memoText !== undefined && String(memoText).length > 0) {
    const memoUtf8 = Buffer.from(String(memoText), 'utf8');
    inputs.push(Buffer.concat([Buffer.from([0x00]), bcsBytes(bcsBytes(memoUtf8))]));
  }

  // Command 0: SplitCoins (variant 0x02): coin=GasCoin(0x00), amounts=[Input(0x01, u16=0)]
  const splitCmd = Buffer.concat([
    Buffer.from([0x02]),
    Buffer.from([0x00]),
    encodeUleb128(1),
    Buffer.from([0x01]),
    bcsU16LE(0),
  ]);
  // Command 1: TransferObjects (variant 0x01): objects=[Result(0x02, u16=0)], address=Input(0x01, u16=1)
  const transferCmd = Buffer.concat([
    Buffer.from([0x01]),
    encodeUleb128(1),
    Buffer.from([0x02]),
    bcsU16LE(0),
    Buffer.from([0x01]),
    bcsU16LE(1),
  ]);

  // GasData.payment: Vec<(ObjectID[32], SequenceNumber[u64], ObjectDigest[uleb(32)+32])>
  const paymentRefs = gasCoins.map((c) => {
    const objId32 = addressBytes32(c.objectId || c.coinObjectId);
    const ver = BigInt(c.version);
    const digBuf = Buffer.isBuffer(c.digest)
      ? c.digest
      : /^[0-9a-fA-F]{64}$/.test(String(c.digest || ''))
        ? Buffer.from(String(c.digest), 'hex')
        : decodeBase58(String(c.digest));
    if (digBuf.length !== 32) {
      throw new Error(`Invalid Move ObjectDigest length: ${digBuf.length}`);
    }
    return Buffer.concat([objId32, bcsU64LE(ver), bcsBytes(digBuf)]);
  });

  const txBytes = Buffer.concat([
    Buffer.from([0x00]), // TransactionData::V1
    Buffer.from([0x00]), // TransactionKind::ProgrammableTransaction
    encodeUleb128(inputs.length),
    ...inputs,
    encodeUleb128(2),
    splitCmd,
    transferCmd,
    sender32,
    encodeUleb128(paymentRefs.length),
    ...paymentRefs,
    sender32,
    bcsU64LE(gasPrice),
    bcsU64LE(gasBudget),
    Buffer.from([0x00]), // TransactionExpiration::None
  ]);

  return {
    txBytes,
    txBytesBase64: txBytes.toString('base64'),
    signingDigest: computeMoveIntentSigningDigest(txBytes),
    txDigest: computeMoveTxDigest(txBytes),
  };
}

function computeMoveIntentSigningDigest(txBytesBase64OrBuf, { intentScope = 0, intentVersion = 0, appId = 0 } = {}) {
  const txBytes = Buffer.isBuffer(txBytesBase64OrBuf)
    ? txBytesBase64OrBuf
    : txBytesBase64OrBuf instanceof Uint8Array
      ? Buffer.from(txBytesBase64OrBuf)
      : Buffer.from(String(txBytesBase64OrBuf || '').trim(), 'base64');
  if (txBytes.length === 0) throw new Error('Move transaction bytes cannot be empty');
  const intentMsg = Buffer.concat([
    Buffer.from([intentScope & 0xff, intentVersion & 0xff, appId & 0xff]),
    txBytes,
  ]);
  return blake2b256(intentMsg);
}

function assembleSignedMoveFrostTx({
  txBytesBase64OrBuf,
  signature64,
  pubKey32,
  intentScope = 0,
  intentVersion = 0,
  appId = 0,
}) {
  const txBytes = Buffer.isBuffer(txBytesBase64OrBuf)
    ? txBytesBase64OrBuf
    : txBytesBase64OrBuf instanceof Uint8Array
      ? Buffer.from(txBytesBase64OrBuf)
      : Buffer.from(String(txBytesBase64OrBuf || '').trim(), 'base64');
  const sig = Buffer.isBuffer(signature64) ? signature64 : Buffer.from(signature64);
  const pub = Buffer.isBuffer(pubKey32) ? pubKey32 : Buffer.from(pubKey32);
  if (sig.length !== 64) throw new Error(`Invalid Move Ed25519 signature length: ${sig.length}`);
  if (pub.length !== 32) throw new Error(`Invalid Move Ed25519 pubkey length: ${pub.length}`);
  const digest = computeMoveIntentSigningDigest(txBytes, { intentScope, intentVersion, appId });
  if (!ed25519.verify(Uint8Array.from(sig), Uint8Array.from(digest), Uint8Array.from(pub))) {
    throw new Error('Move Ed25519 FROST signature failed verification');
  }
  const serializedSignature = Buffer.concat([Buffer.from([0x00]), sig, pub]);
  return {
    address: moveAddressFromEd25519Pub(pub),
    pubKeyHex: pub.toString('hex'),
    txBytesBase64: txBytes.toString('base64'),
    serializedSignature,
    serializedSignatureBase64: serializedSignature.toString('base64'),
    txDigest: computeMoveTxDigest(txBytes),
  };
}

function extractMemoFromMoveTxJson(txBlock) {
  const inputs = txBlock?.transaction?.data?.transaction?.inputs || [];
  for (const inp of inputs) {
    if (!inp || inp.type !== 'pure') continue;
    const val = inp.value;
    if (typeof val === 'string') {
      if (val.startsWith('SDEX1:')) return val.trim();
      try {
        const dec = Buffer.from(val, 'base64').toString('utf8');
        if (dec.startsWith('SDEX1:')) return dec.trim();
      } catch {
        // ignore non-base64
      }
    } else if (Array.isArray(val) && val.every((x) => Number.isInteger(x) && x >= 0 && x <= 255)) {
      const raw = Buffer.from(val).toString('utf8');
      if (raw.startsWith('SDEX1:')) return raw.trim();
      // Strip leading ULEB128 length prefix if serialized as bcs vector<u8>
      const idx = raw.indexOf('SDEX1:');
      if (idx >= 0 && idx <= 4) return raw.slice(idx).trim();
    }
  }
  return null;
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
  encodeBase58,
  decodeBase58,
  encodeUleb128,
  normalizeMoveAddress,
  isValidMoveAddress,
  moveAddressFromEd25519Pub,
  deriveMoveWalletFromPrivKey,
  computeMoveTxDigest,
  computeMoveIntentSigningDigest,
  buildMoveNativeTransferTxBytes,
  assembleSignedMoveFrostTx,
  extractMemoFromMoveTxJson,
  signMoveTransactionBytes,
  verifyMoveTransactionSignature,
};
