'use strict';

/**
 * Zero-dependency native Solana binary wire codec (Legacy Message + Transaction,
 * SystemProgram Transfer, SPL Token / Token-2022 TransferChecked, deterministic
 * Associated Token Account PDA derivation, and SPL Memo) for RFC 9591 ed25519_FROST custody.
 */

const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, BigInt(idx)]));

const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111';
const SPL_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
const ASSOCIATED_TOKEN_PROGRAM_ID = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';

function encodeSolanaBase58(buf) {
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

function decodeSolanaBase58(str) {
  if (typeof str !== 'string' || str.length === 0) {
    throw new Error('Empty Base58 string');
  }
  let num = 0n;
  for (const ch of str) {
    const val = BASE58_MAP.get(ch);
    if (val === undefined) throw new Error(`Invalid Base58 character "${ch}"`);
    num = num * 58n + val;
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (const ch of str) {
    if (ch === '1') leadingZeros += 1;
    else break;
  }
  return Buffer.concat([Buffer.alloc(leadingZeros, 0), Buffer.from(bytes)]);
}

function decodeSolanaPubkey32(addrOrBuf) {
  const buf = Buffer.isBuffer(addrOrBuf)
    ? addrOrBuf
    : addrOrBuf instanceof Uint8Array
      ? Buffer.from(addrOrBuf)
      : decodeSolanaBase58(String(addrOrBuf).trim());
  if (buf.length !== 32) {
    throw new Error(`Invalid Solana 32-byte public key length: ${buf.length}`);
  }
  return Buffer.from(buf);
}

function solanaAddressFromEd25519Pub(pubKey32) {
  const buf = Buffer.isBuffer(pubKey32)
    ? pubKey32
    : pubKey32 instanceof Uint8Array
      ? Buffer.from(pubKey32)
      : Buffer.from(String(pubKey32).trim(), 'hex');
  if (buf.length !== 32) {
    throw new Error(`Solana Ed25519 public key must be 32 bytes (got ${buf.length})`);
  }
  return encodeSolanaBase58(buf);
}

function isValidSolanaAddress(addr) {
  try {
    return decodeSolanaPubkey32(addr).length === 32;
  } catch {
    return false;
  }
}

function encodeCompactU16(n) {
  const num = Number(n);
  if (!Number.isInteger(num) || num < 0 || num > 0xffff) {
    throw new RangeError(`compact-u16 out of range: ${n}`);
  }
  const out = [];
  let rem = num;
  for (;;) {
    let elem = rem & 0x7f;
    rem >>>= 7;
    if (rem === 0) {
      out.push(elem);
      break;
    }
    out.push(elem | 0x80);
  }
  return Buffer.from(out);
}

function readCompactU16(buf, offset) {
  let val = 0;
  let shift = 0;
  let size = 0;
  for (;;) {
    if (offset + size >= buf.length) throw new RangeError('Unexpected EOF reading compact-u16');
    const byte = buf[offset + size];
    size += 1;
    val |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
    if (size > 3) throw new Error('Invalid compact-u16 length');
  }
  return { value: val, size };
}

function isPointOnEd25519Curve(bytes32) {
  try {
    ed25519.Point.fromBytes(Uint8Array.from(bytes32));
    return true;
  } catch {
    return false;
  }
}

/**
 * Deterministic SPL Associated Token Account PDA derivation matching `@solana/spl-token`.
 */
function findAssociatedTokenAddress({
  ownerAddress,
  mintAddress,
  tokenProgramId = SPL_TOKEN_PROGRAM_ID,
  ataProgramId = ASSOCIATED_TOKEN_PROGRAM_ID,
}) {
  const owner32 = decodeSolanaPubkey32(ownerAddress);
  const mint32 = decodeSolanaPubkey32(mintAddress);
  const tokenProg32 = decodeSolanaPubkey32(tokenProgramId);
  const ataProg32 = decodeSolanaPubkey32(ataProgramId);
  const marker = Buffer.from('ProgramDerivedAddress', 'utf8');

  for (let bump = 255; bump >= 0; bump--) {
    const hash = crypto
      .createHash('sha256')
      .update(owner32)
      .update(tokenProg32)
      .update(mint32)
      .update(Buffer.from([bump]))
      .update(ataProg32)
      .update(marker)
      .digest();
    if (!isPointOnEd25519Curve(hash)) {
      return {
        ataAddress: encodeSolanaBase58(hash),
        ataPub32: hash,
        bump,
      };
    }
  }
  throw new Error('Unable to derive off-curve Solana Associated Token Account PDA');
}

/**
 * Compiles a deterministic single-signer (fee payer = ed25519_FROST vault) Legacy Solana Message.
 */
function compileSolanaLegacyMessage({ payerPub32, recentBlockhash, instructions }) {
  const payer32 = decodeSolanaPubkey32(payerPub32);
  const payerKey = payer32.toString('hex');
  const bh32 = decodeSolanaPubkey32(recentBlockhash);

  // Track account privileges across all instructions: hex -> { pub32, isSigner, isWritable }
  const metaMap = new Map();
  metaMap.set(payerKey, { pub32: payer32, isSigner: true, isWritable: true });

  const touchAccount = (pub32, isSigner, isWritable) => {
    const k = pub32.toString('hex');
    const prev = metaMap.get(k);
    if (!prev) {
      metaMap.set(k, { pub32, isSigner: Boolean(isSigner), isWritable: Boolean(isWritable) });
    } else {
      prev.isSigner = prev.isSigner || Boolean(isSigner);
      prev.isWritable = prev.isWritable || Boolean(isWritable);
    }
  };

  for (const ix of instructions) {
    const prog32 = decodeSolanaPubkey32(ix.programId);
    for (const acc of ix.accounts || []) {
      touchAccount(decodeSolanaPubkey32(acc.pubkey), acc.isSigner, acc.isWritable);
    }
    touchAccount(prog32, false, false);
  }

  // Canonical Solana account ordering:
  // 1. Payer (writable signer, index 0)
  // 2. Other writable signers (none in single-FROST-vault txs)
  // 3. Readonly signers (none)
  // 4. Writable non-signers (deterministic order by first appearance / hex)
  // 5. Readonly non-signers
  const writableSigners = [];
  const readonlySigners = [];
  const writableUnsigned = [];
  const readonlyUnsigned = [];

  for (const [k, entry] of metaMap.entries()) {
    if (k === payerKey) {
      writableSigners.unshift(entry);
    } else if (entry.isSigner && entry.isWritable) {
      writableSigners.push(entry);
    } else if (entry.isSigner) {
      readonlySigners.push(entry);
    } else if (entry.isWritable) {
      writableUnsigned.push(entry);
    } else {
      readonlyUnsigned.push(entry);
    }
  }

  const orderedAccounts = [
    ...writableSigners,
    ...readonlySigners,
    ...writableUnsigned,
    ...readonlyUnsigned,
  ];
  const indexByHex = new Map(orderedAccounts.map((a, idx) => [a.pub32.toString('hex'), idx]));

  const numRequiredSignatures = writableSigners.length + readonlySigners.length;
  const numReadonlySignedAccounts = readonlySigners.length;
  const numReadonlyUnsignedAccounts = readonlyUnsigned.length;

  const header = Buffer.from([
    numRequiredSignatures,
    numReadonlySignedAccounts,
    numReadonlyUnsignedAccounts,
  ]);

  const compiledIxs = instructions.map((ix) => {
    const progHex = decodeSolanaPubkey32(ix.programId).toString('hex');
    const progIdx = indexByHex.get(progHex);
    const accIndices = (ix.accounts || []).map((a) => indexByHex.get(decodeSolanaPubkey32(a.pubkey).toString('hex')));
    const dataBuf = Buffer.isBuffer(ix.data) ? ix.data : Buffer.from(ix.data || []);
    return Buffer.concat([
      Buffer.from([progIdx]),
      encodeCompactU16(accIndices.length),
      Buffer.from(accIndices),
      encodeCompactU16(dataBuf.length),
      dataBuf,
    ]);
  });

  const messageBytes = Buffer.concat([
    header,
    encodeCompactU16(orderedAccounts.length),
    ...orderedAccounts.map((a) => a.pub32),
    bh32,
    encodeCompactU16(compiledIxs.length),
    ...compiledIxs,
  ]);

  return {
    messageBytes,
    accountKeys: orderedAccounts.map((a) => encodeSolanaBase58(a.pub32)),
    header: {
      numRequiredSignatures,
      numReadonlySignedAccounts,
      numReadonlyUnsignedAccounts,
    },
  };
}

function buildSolanaSolTransferMessage({
  fromPub32,
  toAddress,
  lamports,
  recentBlockhash,
  memoText = '',
}) {
  const amt = typeof lamports === 'bigint' ? lamports : BigInt(lamports);
  if (amt <= 0n) throw new Error('Solana transfer lamports must be > 0');
  const payer32 = decodeSolanaPubkey32(fromPub32);
  const to32 = decodeSolanaPubkey32(toAddress);

  const transferData = Buffer.alloc(12);
  transferData.writeUInt32LE(2, 0); // SystemInstruction::Transfer = 2
  transferData.writeBigUInt64LE(amt, 4);

  const instructions = [
    {
      programId: SYSTEM_PROGRAM_ID,
      accounts: [
        { pubkey: payer32, isSigner: true, isWritable: true },
        { pubkey: to32, isSigner: false, isWritable: true },
      ],
      data: transferData,
    },
  ];

  if (memoText) {
    instructions.push({
      programId: MEMO_PROGRAM_ID,
      accounts: [{ pubkey: payer32, isSigner: true, isWritable: false }],
      data: Buffer.from(String(memoText), 'utf8'),
    });
  }

  return compileSolanaLegacyMessage({
    payerPub32: payer32,
    recentBlockhash,
    instructions,
  });
}

function buildSolanaSplTransferMessage({
  fromPub32,
  toOwnerAddress,
  mintAddress,
  amountAtomic,
  decimals = 6,
  recentBlockhash,
  tokenProgramId = SPL_TOKEN_PROGRAM_ID,
  createAtaIdempotent = true,
  memoText = '',
}) {
  const amt = typeof amountAtomic === 'bigint' ? amountAtomic : BigInt(amountAtomic);
  if (amt <= 0n) throw new Error('Solana SPL transfer amount must be > 0');
  const dec = Number(decimals);
  if (!Number.isInteger(dec) || dec < 0 || dec > 18) throw new RangeError(`Invalid SPL decimals: ${decimals}`);

  const payer32 = decodeSolanaPubkey32(fromPub32);
  const payerAddr = encodeSolanaBase58(payer32);
  const toOwner32 = decodeSolanaPubkey32(toOwnerAddress);
  const mint32 = decodeSolanaPubkey32(mintAddress);
  const tokenProg32 = decodeSolanaPubkey32(tokenProgramId);
  const sysProg32 = decodeSolanaPubkey32(SYSTEM_PROGRAM_ID);

  const srcAta = findAssociatedTokenAddress({
    ownerAddress: payerAddr,
    mintAddress,
    tokenProgramId,
  });
  const dstAta = findAssociatedTokenAddress({
    ownerAddress: toOwnerAddress,
    mintAddress,
    tokenProgramId,
  });

  const instructions = [];

  if (createAtaIdempotent) {
    instructions.push({
      programId: ASSOCIATED_TOKEN_PROGRAM_ID,
      accounts: [
        { pubkey: payer32, isSigner: true, isWritable: true },
        { pubkey: dstAta.ataPub32, isSigner: false, isWritable: true },
        { pubkey: toOwner32, isSigner: false, isWritable: false },
        { pubkey: mint32, isSigner: false, isWritable: false },
        { pubkey: sysProg32, isSigner: false, isWritable: false },
        { pubkey: tokenProg32, isSigner: false, isWritable: false },
      ],
      data: Buffer.from([1]), // AssociatedTokenAccountInstruction::CreateIdempotent
    });
  }

  // SPL Token Instruction 12: TransferChecked { amount: u64LE, decimals: u8 }
  const xferData = Buffer.alloc(10);
  xferData[0] = 12;
  xferData.writeBigUInt64LE(amt, 1);
  xferData[9] = dec;

  instructions.push({
    programId: tokenProgramId,
    accounts: [
      { pubkey: srcAta.ataPub32, isSigner: false, isWritable: true },
      { pubkey: mint32, isSigner: false, isWritable: false },
      { pubkey: dstAta.ataPub32, isSigner: false, isWritable: true },
      { pubkey: payer32, isSigner: true, isWritable: false },
    ],
    data: xferData,
  });

  if (memoText) {
    instructions.push({
      programId: MEMO_PROGRAM_ID,
      accounts: [{ pubkey: payer32, isSigner: true, isWritable: false }],
      data: Buffer.from(String(memoText), 'utf8'),
    });
  }

  const compiled = compileSolanaLegacyMessage({
    payerPub32: payer32,
    recentBlockhash,
    instructions,
  });

  return {
    ...compiled,
    sourceAta: srcAta.ataAddress,
    destinationAta: dstAta.ataAddress,
  };
}

function assembleSignedSolanaTx({ messageBytes, signature64, expectedSignerPub32 = null }) {
  const msg = Buffer.isBuffer(messageBytes) ? messageBytes : Buffer.from(messageBytes);
  const sig = Buffer.isBuffer(signature64) ? signature64 : Buffer.from(signature64);
  if (sig.length !== 64) {
    throw new Error(`Invalid Solana Ed25519 signature length: ${sig.length}`);
  }
  if (expectedSignerPub32) {
    const pub32 = decodeSolanaPubkey32(expectedSignerPub32);
    if (!ed25519.verify(Uint8Array.from(sig), Uint8Array.from(msg), Uint8Array.from(pub32))) {
      throw new Error('Solana Ed25519 signature failed verification against vault public key');
    }
  }
  const wireBytes = Buffer.concat([encodeCompactU16(1), sig, msg]);
  return {
    wireBytes,
    wireBase64: wireBytes.toString('base64'),
    txid: encodeSolanaBase58(sig),
  };
}

function parseSignedSolanaTx(wireBase64OrBuf) {
  const buf = Buffer.isBuffer(wireBase64OrBuf)
    ? wireBase64OrBuf
    : Buffer.from(String(wireBase64OrBuf).trim(), 'base64');
  let off = 0;
  const sigCount = readCompactU16(buf, off);
  off += sigCount.size;
  const signatures = [];
  for (let i = 0; i < sigCount.value; i++) {
    const s = Buffer.from(buf.subarray(off, off + 64));
    if (s.length !== 64) throw new Error('Truncated Solana signature');
    signatures.push(s);
    off += 64;
  }
  const messageStart = off;
  const messageBytes = Buffer.from(buf.subarray(messageStart));

  const numRequiredSignatures = buf[off++];
  const numReadonlySignedAccounts = buf[off++];
  const numReadonlyUnsignedAccounts = buf[off++];

  const keyCount = readCompactU16(buf, off);
  off += keyCount.size;
  const accountKeys = [];
  const accountPub32s = [];
  for (let i = 0; i < keyCount.value; i++) {
    const k = Buffer.from(buf.subarray(off, off + 32));
    if (k.length !== 32) throw new Error('Truncated Solana account key');
    accountPub32s.push(k);
    accountKeys.push(encodeSolanaBase58(k));
    off += 32;
  }

  const recentBlockhash = encodeSolanaBase58(buf.subarray(off, off + 32));
  off += 32;

  const ixCount = readCompactU16(buf, off);
  off += ixCount.size;
  const instructions = [];
  for (let i = 0; i < ixCount.value; i++) {
    const programIdIndex = buf[off++];
    const accLen = readCompactU16(buf, off);
    off += accLen.size;
    const accountIndices = [...buf.subarray(off, off + accLen.value)];
    off += accLen.value;
    const dataLen = readCompactU16(buf, off);
    off += dataLen.size;
    const data = Buffer.from(buf.subarray(off, off + dataLen.value));
    off += dataLen.value;
    instructions.push({
      programIdIndex,
      programId: accountKeys[programIdIndex],
      accountIndices,
      data,
    });
  }

  const signatureValid = signatures.length > 0 && accountPub32s.length > 0
    ? ed25519.verify(Uint8Array.from(signatures[0]), Uint8Array.from(messageBytes), Uint8Array.from(accountPub32s[0]))
    : false;

  return {
    txid: signatures[0] ? encodeSolanaBase58(signatures[0]) : null,
    signatures,
    signatureValid,
    header: {
      numRequiredSignatures,
      numReadonlySignedAccounts,
      numReadonlyUnsignedAccounts,
    },
    accountKeys,
    recentBlockhash,
    instructions,
    messageBytes,
  };
}

/**
 * Verifies & signs an externally constructed Solana wire transaction (Legacy OR Versioned v0
 * with Address Lookup Tables, e.g. Jupiter `/swap/v1/swap`) using pure Ed25519 without `@solana/web3.js`.
 *
 * Security invariants enforced before signing:
 *   - Envelope `numSignatures` MUST strictly equal message header `numRequiredSignatures`.
 *   - Message format MUST be Legacy or Versioned `v0` (unknown message versions rejected).
 *   - Signer's 32-byte public key MUST match a required signer slot in static account keys,
 *     and MUST be slot 0 (fee payer) when `requireFeePayer === true`.
 *   - Any pre-populated co-signatures in other slots are preserved byte-for-byte.
 */
function signSolanaWireTransaction({
  wireBase64,
  signerPriv32,
  expectedSignerPub32 = null,
  requireFeePayer = true,
}) {
  if (!wireBase64 || typeof wireBase64 !== 'string') {
    throw new Error('wireBase64 must be a non-empty base64 string');
  }
  const buf = Buffer.from(wireBase64.trim(), 'base64');
  if (buf.length < 70) {
    throw new Error(`Solana wire transaction too short: ${buf.length} bytes`);
  }

  const sigCount = readCompactU16(buf, 0);
  const numSigs = sigCount.value;
  const msgOffset = sigCount.size + numSigs * 64;
  if (numSigs < 1 || msgOffset >= buf.length) {
    throw new Error(`Invalid Solana signature envelope: numSigs=${numSigs}, len=${buf.length}`);
  }

  const messageBytes = buf.subarray(msgOffset);
  if (messageBytes.length < 40) {
    throw new Error(`Solana message too short: ${messageBytes.length} bytes`);
  }

  let version = 'legacy';
  let hdrOff = 0;
  if ((messageBytes[0] & 0x80) !== 0) {
    const versionNum = messageBytes[0] & 0x7f;
    if (versionNum !== 0) {
      throw new Error(`Unsupported Solana versioned message format: v${versionNum}`);
    }
    version = 'v0';
    hdrOff = 1;
  }

  const numRequiredSignatures = messageBytes[hdrOff];
  if (numRequiredSignatures !== numSigs) {
    throw new Error(
      `Solana signature count mismatch: envelope=${numSigs}, messageHeader=${numRequiredSignatures}`
    );
  }

  const acctCount = readCompactU16(messageBytes, hdrOff + 3);
  if (acctCount.value < numRequiredSignatures) {
    throw new Error(`Solana static account count (${acctCount.value}) < required signatures (${numRequiredSignatures})`);
  }
  const acctsStart = hdrOff + 3 + acctCount.size;
  if (acctsStart + numRequiredSignatures * 32 > messageBytes.length) {
    throw new RangeError('Solana message truncated before static signer keys');
  }

  const priv32 = Buffer.isBuffer(signerPriv32)
    ? signerPriv32
    : signerPriv32 instanceof Uint8Array
      ? Buffer.from(signerPriv32)
      : Buffer.from(String(signerPriv32 || '').trim(), 'hex');
  if (priv32.length !== 32) {
    throw new Error(`Solana signerPriv32 must be 32 bytes (got ${priv32.length})`);
  }
  const pub32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv32)));
  if (expectedSignerPub32 !== null && expectedSignerPub32 !== undefined) {
    const exp = decodeSolanaPubkey32(expectedSignerPub32);
    if (!exp.equals(pub32)) {
      throw new Error('Solana expectedSignerPub32 does not match signerPriv32');
    }
  }

  let signerIndex = -1;
  for (let i = 0; i < numRequiredSignatures; i++) {
    const keyStart = acctsStart + i * 32;
    const key32 = messageBytes.subarray(keyStart, keyStart + 32);
    if (key32.equals(pub32)) {
      signerIndex = i;
      break;
    }
  }
  if (signerIndex < 0) {
    throw new Error('Solana signer public key not found among required signers in message');
  }
  if (requireFeePayer && signerIndex !== 0) {
    throw new Error(`Solana fee payer mismatch: expected slot 0, matched slot ${signerIndex}`);
  }

  const sig64 = Buffer.from(ed25519.sign(Uint8Array.from(messageBytes), Uint8Array.from(priv32)));
  const outBuf = Buffer.from(buf);
  sig64.copy(outBuf, sigCount.size + signerIndex * 64);

  const txid = encodeSolanaBase58(outBuf.subarray(sigCount.size, sigCount.size + 64));
  return {
    txid,
    signedBase64: outBuf.toString('base64'),
    version,
    signerIndex,
    numRequiredSignatures,
  };
}

module.exports = {
  SYSTEM_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  MEMO_PROGRAM_ID,
  encodeSolanaBase58,
  decodeSolanaBase58,
  decodeSolanaPubkey32,
  solanaAddressFromEd25519Pub,
  isValidSolanaAddress,
  encodeCompactU16,
  readCompactU16,
  findAssociatedTokenAddress,
  compileSolanaLegacyMessage,
  buildSolanaSolTransferMessage,
  buildSolanaSplTransferMessage,
  assembleSignedSolanaTx,
  parseSignedSolanaTx,
  signSolanaWireTransaction,
};
