'use strict';

/**
 * Pure-JS Deterministic XPR Network / Proton (Antelope / EOSIO) Binary ABI Serializer
 * & Canonical Secp256k1 `SIG_K1_` Transaction Signer.
 *
 * Zero network/IO calls and zero new npm dependencies (uses `@noble/curves/secp256k1.js`,
 * `@noble/hashes/sha2.js`, and `@noble/hashes/legacy.js`).
 */

const { secp256k1 } = require('@noble/curves/secp256k1.js');
const { sha256 } = require('@noble/hashes/sha2.js');
const { ripemd160 } = require('@noble/hashes/legacy.js');

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const ANTELOPE_NAME_CHARSET = '.12345abcdefghijklmnopqrstuvwxyz';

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

function encodeVarUint32(n) {
  let v = Number(n) >>> 0;
  const out = [];
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return Buffer.from(out);
}

function isValidProtonAccount(name) {
  const s = String(name || '').trim();
  if (!s || s.length > 12) return false;
  return /^[a-z1-5](?:[a-z1-5.]{0,10}[a-z1-5])?$/.test(s) && !s.includes('..');
}

function encodeAntelopeNameU64(name) {
  const s = String(name || '').trim();
  if (s.length > 13) throw new Error(`Antelope name exceeds 13 chars: ${name}`);
  let val = 0n;
  for (let i = 0; i < 12; i++) {
    let chVal = 0n;
    if (i < s.length) {
      const idx = ANTELOPE_NAME_CHARSET.indexOf(s[i]);
      if (idx < 0) throw new Error(`Invalid Antelope name character '${s[i]}' in '${name}'`);
      chVal = BigInt(idx);
    }
    val |= (chVal & 0x1fn) << BigInt(64 - 5 * (i + 1));
  }
  if (s.length === 13) {
    const idx = ANTELOPE_NAME_CHARSET.indexOf(s[12]);
    if (idx < 0 || idx > 15) throw new Error(`Invalid 13th Antelope name char in '${name}'`);
    val |= BigInt(idx) & 0x0fn;
  }
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(val, 0);
  return b;
}

function decodeAntelopeNameU64(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (b.length !== 8) throw new Error(`Antelope name buffer must be 8 bytes (got ${b.length})`);
  const val = b.readBigUInt64LE(0);
  let out = '';
  for (let i = 0; i < 12; i++) {
    const idx = Number((val >> BigInt(64 - 5 * (i + 1))) & 0x1fn);
    out += ANTELOPE_NAME_CHARSET[idx];
  }
  const last = Number(val & 0x0fn);
  if (last > 0) out += ANTELOPE_NAME_CHARSET[last];
  return out.replace(/\.+$/, '');
}

function encodeAntelopeAsset({ amountAtomic, precision = 4, symbol = 'XPR' }) {
  const amt = typeof amountAtomic === 'bigint' ? amountAtomic : BigInt(amountAtomic);
  const sym = String(symbol || 'XPR').trim().toUpperCase();
  if (!/^[A-Z]{1,7}$/.test(sym)) throw new Error(`Invalid Antelope asset symbol: ${symbol}`);
  const amtBuf = Buffer.alloc(8);
  amtBuf.writeBigInt64LE(amt, 0);
  const symBuf = Buffer.alloc(8, 0);
  symBuf[0] = Number(precision) & 0xff;
  for (let i = 0; i < sym.length; i++) symBuf[1 + i] = sym.charCodeAt(i);
  return Buffer.concat([amtBuf, symBuf]);
}

function formatProtonQuantity(amountAtomic, precision = 4, symbol = 'XPR') {
  const amt = typeof amountAtomic === 'bigint' ? amountAtomic : BigInt(amountAtomic);
  const p = Number(precision);
  const scale = 10n ** BigInt(p);
  const whole = amt / scale;
  const frac = (amt % scale).toString().padStart(p, '0');
  return `${whole.toString()}.${frac} ${String(symbol || 'XPR').toUpperCase()}`;
}

function parseProtonQuantityAtomic(quantityStr, expectedSymbol = 'XPR', expectedPrecision = 4) {
  const m = String(quantityStr || '').trim().match(/^(\d+)(?:\.(\d+))?\s+([A-Z]{1,7})$/);
  if (!m) return null;
  const [, whole, frac = '', sym] = m;
  if (expectedSymbol && sym !== expectedSymbol.toUpperCase()) return null;
  const p = Number(expectedPrecision);
  if (frac.length > p) return null;
  const atomic = BigInt(whole) * (10n ** BigInt(p)) + BigInt(frac.padEnd(p, '0') || '0');
  return { amountAtomic: atomic, symbol: sym, precision: p };
}

function serializeEosioTokenTransferData({ from, to, amountAtomic, precision = 4, symbol = 'XPR', memo = '' }) {
  if (!isValidProtonAccount(from)) throw new Error(`Invalid Proton sender account: ${from}`);
  if (!isValidProtonAccount(to)) throw new Error(`Invalid Proton recipient account: ${to}`);
  const memoBuf = Buffer.from(String(memo ?? ''), 'utf8');
  return Buffer.concat([
    encodeAntelopeNameU64(from),
    encodeAntelopeNameU64(to),
    encodeAntelopeAsset({ amountAtomic, precision, symbol }),
    encodeVarUint32(memoBuf.length),
    memoBuf,
  ]);
}

function encodeK1Checked(prefix, payloadBytes) {
  const payload = Buffer.isBuffer(payloadBytes) ? payloadBytes : Buffer.from(payloadBytes);
  const chk = Buffer.from(ripemd160(Uint8Array.from(Buffer.concat([payload, Buffer.from('K1', 'utf8')])))).subarray(0, 4);
  return `${prefix}${encodeBase58(Buffer.concat([payload, chk]))}`;
}

function deriveProtonWalletFromPrivKey(privKey32, accountName = null) {
  const priv = Buffer.isBuffer(privKey32)
    ? privKey32
    : privKey32 instanceof Uint8Array
      ? Buffer.from(privKey32)
      : Buffer.from(String(privKey32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (priv.length !== 32) {
    throw new Error(`Proton secp256k1 private key must be 32 bytes (got ${priv.length})`);
  }
  const pubKey33 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), true));
  const publicKeyK1 = encodeK1Checked('PUB_K1_', pubKey33);
  return {
    chain: 'XPR',
    account: accountName || null,
    privKey32: priv,
    privKeyHex: priv.toString('hex'),
    pubKey33,
    pubKeyHex: pubKey33.toString('hex'),
    publicKeyK1,
  };
}

function taposFromHeadBlockId(headBlockIdHex) {
  const clean = String(headBlockIdHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error(`Invalid Proton head_block_id: ${headBlockIdHex}`);
  const b = Buffer.from(clean, 'hex');
  return {
    refBlockNum: b.readUInt16BE(2),
    refBlockPrefix: b.readUInt32LE(8),
  };
}

function isCanonicalEosioSignature(r32, s32) {
  return (
    !(r32[0] & 0x80) &&
    !(r32[0] === 0 && !(r32[1] & 0x80)) &&
    !(s32[0] & 0x80) &&
    !(s32[0] === 0 && !(s32[1] & 0x80))
  );
}

function serializeAntelopeTransaction({
  expirationSecEpoch,
  refBlockNum,
  refBlockPrefix,
  actions,
}) {
  const expBuf = Buffer.alloc(4);
  expBuf.writeUInt32LE(Number(expirationSecEpoch) >>> 0, 0);
  const rbnBuf = Buffer.alloc(2);
  rbnBuf.writeUInt16LE(Number(refBlockNum) & 0xffff, 0);
  const rbpBuf = Buffer.alloc(4);
  rbpBuf.writeUInt32LE(Number(refBlockPrefix) >>> 0, 0);

  const actionChunks = [];
  for (const act of actions) {
    const auths = Array.isArray(act.authorization) ? act.authorization : [];
    const dataBuf = Buffer.isBuffer(act.data) ? act.data : Buffer.from(String(act.data || ''), 'hex');
    const authParts = auths.map((a) => Buffer.concat([
      encodeAntelopeNameU64(a.actor),
      encodeAntelopeNameU64(a.permission || 'active'),
    ]));
    actionChunks.push(Buffer.concat([
      encodeAntelopeNameU64(act.account),
      encodeAntelopeNameU64(act.name),
      encodeVarUint32(auths.length),
      ...authParts,
      encodeVarUint32(dataBuf.length),
      dataBuf,
    ]));
  }

  return Buffer.concat([
    expBuf,
    rbnBuf,
    rbpBuf,
    encodeVarUint32(0), // max_net_usage_words
    Buffer.from([0]),   // max_cpu_usage_ms
    encodeVarUint32(0), // delay_sec
    encodeVarUint32(0), // context_free_actions
    encodeVarUint32(actions.length),
    ...actionChunks,
    encodeVarUint32(0), // transaction_extensions
  ]);
}

function buildAndSignProtonTransfer({
  fromAccount,
  permission = 'active',
  toAccount,
  amountAtomic,
  precision = 4,
  symbol = 'XPR',
  tokenContract = 'eosio.token',
  memo = '',
  chainIdHex,
  headBlockTimeIso = null,
  headBlockIdHex = null,
  refBlockNum = null,
  refBlockPrefix = null,
  expirationSec = 120,
  privKey32,
}) {
  const wallet = deriveProtonWalletFromPrivKey(privKey32, fromAccount);
  const chainId = Buffer.from(String(chainIdHex || '').trim().replace(/^0x/i, ''), 'hex');
  if (chainId.length !== 32) {
    throw new Error(`Proton chainIdHex must be 32 bytes (got ${chainId.length})`);
  }
  const tapos = (refBlockNum !== null && refBlockPrefix !== null)
    ? { refBlockNum: Number(refBlockNum), refBlockPrefix: Number(refBlockPrefix) }
    : taposFromHeadBlockId(headBlockIdHex);

  const baseMs = headBlockTimeIso
    ? Date.parse(String(headBlockTimeIso).endsWith('Z') ? headBlockTimeIso : `${headBlockTimeIso}Z`)
    : Date.now();
  if (!Number.isFinite(baseMs)) throw new Error(`Invalid Proton headBlockTimeIso: ${headBlockTimeIso}`);
  const expirationSecEpoch = Math.floor(baseMs / 1000) + Math.max(30, Number(expirationSec || 120));

  const transferData = serializeEosioTokenTransferData({
    from: fromAccount,
    to: toAccount,
    amountAtomic,
    precision,
    symbol,
    memo,
  });

  const packedTrx = serializeAntelopeTransaction({
    expirationSecEpoch,
    refBlockNum: tapos.refBlockNum,
    refBlockPrefix: tapos.refBlockPrefix,
    actions: [
      {
        account: tokenContract,
        name: 'transfer',
        authorization: [{ actor: fromAccount, permission }],
        data: transferData,
      },
    ],
  });

  const txid = Buffer.from(sha256(Uint8Array.from(packedTrx))).toString('hex');
  const signingDigest = Buffer.from(
    sha256(Uint8Array.from(Buffer.concat([chainId, packedTrx, Buffer.alloc(32, 0)])))
  );

  // Deterministic canonical EOSIO signature search (required by Antelope nodes)
  let compact65 = null;
  for (let nonce = 0; nonce < 256; nonce++) {
    const entropy = Buffer.from(
      sha256(Uint8Array.from(Buffer.concat([signingDigest, Buffer.from([nonce & 0xff, (nonce >> 8) & 0xff])])))
    );
    const sig65 = secp256k1.sign(Uint8Array.from(signingDigest), Uint8Array.from(wallet.privKey32), {
      prehash: false,
      lowS: true,
      format: 'recovered',
      extraEntropy: Uint8Array.from(entropy),
    });
    const recId = sig65[0];
    const r32 = Buffer.from(sig65.subarray(1, 33));
    const s32 = Buffer.from(sig65.subarray(33, 65));
    if (isCanonicalEosioSignature(r32, s32)) {
      compact65 = Buffer.concat([Buffer.from([recId + 27 + 4]), r32, s32]);
      break;
    }
  }
  if (!compact65) {
    throw new Error('Failed to derive canonical EOSIO secp256k1 signature');
  }

  const signatureK1 = encodeK1Checked('SIG_K1_', compact65);
  const packedTrxHex = packedTrx.toString('hex');
  return {
    txid,
    fromAccount,
    toAccount,
    quantity: formatProtonQuantity(amountAtomic, precision, symbol),
    memo: String(memo ?? ''),
    packedTrx,
    packedTrxHex,
    signatureK1,
    publicKeyK1: wallet.publicKeyK1,
    pushTransactionBody: {
      signatures: [signatureK1],
      compression: 'none',
      packed_context_free_data: '',
      packed_trx: packedTrxHex,
    },
  };
}

module.exports = {
  isValidProtonAccount,
  encodeAntelopeNameU64,
  decodeAntelopeNameU64,
  encodeAntelopeAsset,
  formatProtonQuantity,
  parseProtonQuantityAtomic,
  serializeEosioTokenTransferData,
  deriveProtonWalletFromPrivKey,
  taposFromHeadBlockId,
  isCanonicalEosioSignature,
  serializeAntelopeTransaction,
  buildAndSignProtonTransfer,
};
