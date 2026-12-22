'use strict';

const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { secp256k1 } = require('@noble/curves/secp256k1.js');

const SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;

// ---------------------------------------------------------------------------
// 1. Xahau / XRPL Base58Check & Account Derivation
// ---------------------------------------------------------------------------
const XRPL_ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
const XRPL_ALPHABET_MAP = new Map([...XRPL_ALPHABET].map((c, i) => [c, BigInt(i)]));
const TF_PARTIAL_PAYMENT = 0x00020000;
const TF_SET_NO_RIPPLE = 0x00020000;
const TF_CLEAR_NO_RIPPLE = 0x00040000;
const TF_PASSIVE = 0x00010000;
const TF_IMMEDIATE_OR_CANCEL = 0x00020000;
const TF_FILL_OR_KILL = 0x00040000;
const TF_SELL = 0x00080000;
const TF_PAYCHAN_RENEW = 0x00010000;
const TF_PAYCHAN_CLOSE = 0x00020000;
const ASF_DISABLE_MASTER = 4;

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function sha512Half(...bufs) {
  const h = crypto.createHash('sha512');
  for (const b of bufs) h.update(b);
  return h.digest().subarray(0, 32);
}

function ripemd160(buf) {
  return crypto.createHash('ripemd160').update(buf).digest();
}

function encodeXrplBase58(buf) {
  let num = 0n;
  for (const byte of buf) num = (num << 8n) | BigInt(byte);
  let out = '';
  while (num > 0n) {
    out = XRPL_ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (const byte of buf) {
    if (byte === 0) out = XRPL_ALPHABET[0] + out;
    else break;
  }
  return out;
}

function decodeXrplBase58(str) {
  if (typeof str !== 'string' || str.length === 0) throw new Error('Empty XRPL base58 string');
  let num = 0n;
  for (const ch of str) {
    const digit = XRPL_ALPHABET_MAP.get(ch);
    if (digit === undefined) throw new Error(`Invalid XRPL base58 character: ${ch}`);
    num = num * 58n + digit;
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (const ch of str) {
    if (ch === XRPL_ALPHABET[0]) leadingZeros++;
    else break;
  }
  return Buffer.concat([Buffer.alloc(leadingZeros), Buffer.from(bytes)]);
}

function encodeClassicAddress(accountId20) {
  const id = Buffer.isBuffer(accountId20) ? accountId20 : Buffer.from(accountId20, 'hex');
  if (id.length !== 20) throw new Error('XRPL AccountID must be 20 bytes');
  const payload = Buffer.concat([Buffer.from([0x00]), id]);
  const checksum = sha256(sha256(payload)).subarray(0, 4);
  return encodeXrplBase58(Buffer.concat([payload, checksum]));
}

function decodeClassicAddress(address) {
  const raw = decodeXrplBase58(address);
  if (raw.length !== 25 || raw[0] !== 0x00) throw new Error(`Invalid classic address: ${address}`);
  const payload = raw.subarray(0, 21);
  const checksum = raw.subarray(21, 25);
  const expected = sha256(sha256(payload)).subarray(0, 4);
  if (!checksum.equals(expected)) throw new Error(`Invalid classic address checksum: ${address}`);
  return Buffer.from(payload.subarray(1));
}

function ed25519PrefixedPubKey(pub32) {
  const b = Buffer.isBuffer(pub32) ? pub32 : Buffer.from(pub32, 'hex');
  if (b.length === 33 && b[0] === 0xed) return b;
  if (b.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  return Buffer.concat([Buffer.from([0xed]), b]);
}

function normalizeXrplPublicKeyHex(pubKeyHex) {
  const b = Buffer.isBuffer(pubKeyHex) ? pubKeyHex : Buffer.from(String(pubKeyHex || '').trim(), 'hex');
  if (b.length === 33 && (b[0] === 0x02 || b[0] === 0x03 || b[0] === 0xed)) {
    return b.toString('hex').toUpperCase();
  }
  if (b.length === 32) {
    return Buffer.concat([Buffer.from([0xed]), b]).toString('hex').toUpperCase();
  }
  throw new Error(`Invalid XRPL/Xahau public key length (${b.length} bytes)`);
}

function deriveAccountIdFromEd25519Pub(pub32) {
  return ripemd160(sha256(ed25519PrefixedPubKey(pub32)));
}

function deriveClassicAddressFromEd25519Pub(pub32) {
  return encodeClassicAddress(deriveAccountIdFromEd25519Pub(pub32));
}

function encodeXrplEd25519Seed(entropy16 = crypto.randomBytes(16)) {
  const ent = Buffer.isBuffer(entropy16) ? entropy16 : Buffer.from(entropy16, 'hex');
  if (ent.length !== 16) throw new Error('XRPL Ed25519 seed entropy must be 16 bytes');
  const payload = Buffer.concat([Buffer.from([0x01, 0xe1, 0x4b]), ent]);
  const checksum = sha256(sha256(payload)).subarray(0, 4);
  return encodeXrplBase58(Buffer.concat([payload, checksum]));
}

// ---------------------------------------------------------------------------
// 2. Canonical XRPL / Xahau Binary Serializer
// ---------------------------------------------------------------------------
const TX_TYPES = {
  Payment: 0,
  AccountSet: 3,
  OfferCreate: 7,
  OfferCancel: 8,
  SignerListSet: 12,
  PaymentChannelCreate: 13,
  PaymentChannelFund: 14,
  PaymentChannelClaim: 15,
  TrustSet: 20,
  Remit: 95,
};

// Field definitions: [typeCode, fieldCode, kind, isSigningField]
const FIELD_DEFS = {
  TransactionType: [1, 2, 'uint16', true],
  SignerWeight: [1, 3, 'uint16', true],
  NetworkID: [2, 1, 'uint32', true],
  Flags: [2, 2, 'uint32', true],
  SourceTag: [2, 3, 'uint32', true],
  Sequence: [2, 4, 'uint32', true],
  Expiration: [2, 10, 'uint32', true],
  DestinationTag: [2, 14, 'uint32', true],
  OfferSequence: [2, 25, 'uint32', true],
  LastLedgerSequence: [2, 27, 'uint32', true],
  SetFlag: [2, 33, 'uint32', true],
  ClearFlag: [2, 34, 'uint32', true],
  SignerQuorum: [2, 35, 'uint32', true],
  CancelAfter: [2, 36, 'uint32', true],
  SettleDelay: [2, 39, 'uint32', true],
  Channel: [5, 22, 'hash256', true],
  Amount: [6, 1, 'amount', true],
  Balance: [6, 2, 'amount', true],
  LimitAmount: [6, 3, 'amount', true],
  TakerPays: [6, 4, 'amount', true],
  TakerGets: [6, 5, 'amount', true],
  Fee: [6, 8, 'amount', true],
  SendMax: [6, 9, 'amount', true],
  DeliverMin: [6, 10, 'amount', true],
  PublicKey: [7, 1, 'blob', true],
  SigningPubKey: [7, 3, 'blob', true],
  TxnSignature: [7, 4, 'blob', false],
  Signature: [7, 6, 'blob', false],
  MemoType: [7, 12, 'blob', true],
  MemoData: [7, 13, 'blob', true],
  MemoFormat: [7, 14, 'blob', true],
  Account: [8, 1, 'account', true],
  Destination: [8, 3, 'account', true],
  Memo: [14, 10, 'object', true],
  SignerEntry: [14, 11, 'object', true],
  Signer: [14, 16, 'object', true],
  AmountEntry: [14, 91, 'object', true],
  Signers: [15, 3, 'array', false],
  SignerEntries: [15, 4, 'array', true],
  Memos: [15, 9, 'array', true],
  Amounts: [15, 92, 'array', true],
};

function encodeFieldHeader(typeCode, fieldCode) {
  if (typeCode < 16 && fieldCode < 16) return Buffer.from([(typeCode << 4) | fieldCode]);
  if (typeCode >= 16 && fieldCode < 16) return Buffer.from([fieldCode, typeCode]);
  if (typeCode < 16 && fieldCode >= 16) return Buffer.from([typeCode << 4, fieldCode]);
  return Buffer.from([0x00, typeCode, fieldCode]);
}

function encodeVlLength(len) {
  if (len <= 192) return Buffer.from([len]);
  if (len <= 12480) {
    const v = len - 193;
    return Buffer.from([193 + (v >>> 8), v & 0xff]);
  }
  if (len <= 918744) {
    const v = len - 12481;
    return Buffer.from([241 + (v >>> 16), (v >>> 8) & 0xff, v & 0xff]);
  }
  throw new RangeError(`VL length too large: ${len}`);
}

function encodeCurrencyCode(currency) {
  if (/^[0-9a-fA-F]{40}$/.test(currency)) return Buffer.from(currency, 'hex');
  if (currency.length === 3) {
    const out = Buffer.alloc(20);
    out.write(currency, 12, 'ascii');
    return out;
  }
  // Non-standard ASCII currency code (e.g. RLUSD) -> 20-byte right-zero-padded ASCII hex
  const ascii = Buffer.from(currency, 'ascii');
  if (ascii.length === 0 || ascii.length > 20) throw new Error(`Invalid currency code: ${currency}`);
  const out = Buffer.alloc(20);
  ascii.copy(out, 0);
  return out;
}

function encodeIssuedCurrencyValue(valueStr) {
  const s = String(valueStr).trim();
  if (!/^-?\d+(\.\d+)?$/.test(s)) throw new Error(`Invalid issued amount value: ${valueStr}`);
  const negative = s.startsWith('-');
  const unsigned = negative ? s.slice(1) : s;
  const [intPart, fracPart = ''] = unsigned.split('.');
  const digits = (intPart + fracPart).replace(/^0+/, '');
  if (digits.length === 0) {
    const z = Buffer.alloc(8);
    z[0] = 0x80;
    return z;
  }
  let mantissa = BigInt(digits);
  let exponent = -fracPart.length;
  const MIN_M = 10n ** 15n;
  const MAX_M = 10n ** 16n - 1n;
  while (mantissa < MIN_M) {
    mantissa *= 10n;
    exponent -= 1;
  }
  while (mantissa > MAX_M) {
    mantissa /= 10n;
    exponent += 1;
  }
  if (exponent < -96 || exponent > 80) throw new RangeError(`IOU exponent out of range: ${exponent}`);
  let bits = (1n << 63n);
  if (!negative) bits |= (1n << 62n);
  bits |= BigInt(exponent + 97) << 54n;
  bits |= mantissa;
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(bits, 0);
  return out;
}

function encodeXrplAmount(amount) {
  if (typeof amount === 'string' || typeof amount === 'bigint' || typeof amount === 'number') {
    const drops = typeof amount === 'bigint' ? amount : BigInt(String(amount));
    if (drops < 0n || drops >= (1n << 62n)) throw new RangeError(`Invalid drops amount: ${drops}`);
    const out = Buffer.alloc(8);
    out.writeBigUInt64BE(0x4000000000000000n | drops, 0);
    return out;
  }
  if (amount && typeof amount === 'object' && amount.currency && amount.issuer) {
    return Buffer.concat([
      encodeIssuedCurrencyValue(amount.value),
      encodeCurrencyCode(amount.currency),
      decodeClassicAddress(amount.issuer),
    ]);
  }
  throw new Error('Invalid XRPL/Xahau Amount');
}

function serializeXrplObject(obj, { signingOnly = false } = {}) {
  const entries = [];
  for (const [key, val] of Object.entries(obj)) {
    if (val === undefined || val === null) continue;
    const def = FIELD_DEFS[key];
    if (!def) throw new Error(`Unknown XRPL field: ${key}`);
    const [typeCode, fieldCode, kind, isSigning] = def;
    if (signingOnly && !isSigning) continue;
    entries.push({ key, val, typeCode, fieldCode, kind });
  }
  entries.sort((a, b) => (a.typeCode - b.typeCode) || (a.fieldCode - b.fieldCode));

  const chunks = [];
  for (const e of entries) {
    chunks.push(encodeFieldHeader(e.typeCode, e.fieldCode));
    if (e.kind === 'uint16') {
      const n = typeof e.val === 'string' && TX_TYPES[e.val] !== undefined ? TX_TYPES[e.val] : Number(e.val);
      const b = Buffer.alloc(2);
      b.writeUInt16BE(n & 0xffff, 0);
      chunks.push(b);
    } else if (e.kind === 'uint32') {
      const b = Buffer.alloc(4);
      b.writeUInt32BE(Number(e.val) >>> 0, 0);
      chunks.push(b);
    } else if (e.kind === 'hash256') {
      const b = Buffer.isBuffer(e.val) ? e.val : Buffer.from(e.val, 'hex');
      if (b.length !== 32) throw new Error(`Hash256 field ${e.key} must be 32 bytes`);
      chunks.push(b);
    } else if (e.kind === 'amount') {
      chunks.push(encodeXrplAmount(e.val));
    } else if (e.kind === 'blob') {
      const b = Buffer.isBuffer(e.val) ? e.val : Buffer.from(e.val, 'hex');
      chunks.push(encodeVlLength(b.length), b);
    } else if (e.kind === 'account') {
      const id = Buffer.isBuffer(e.val) ? e.val : decodeClassicAddress(e.val);
      chunks.push(encodeVlLength(id.length), id);
    } else if (e.kind === 'object') {
      chunks.push(serializeXrplObject(e.val, { signingOnly }), Buffer.from([0xe1]));
    } else if (e.kind === 'array') {
      for (const item of e.val) {
        chunks.push(serializeXrplObject(item, { signingOnly }));
      }
      chunks.push(Buffer.from([0xf1]));
    }
  }
  return Buffer.concat(chunks);
}

function buildXrplPayment({
  account,
  destination,
  amount,
  sendMax,
  deliverMin,
  flags,
  feeDrops = '12',
  sequence,
  lastLedgerSequence,
  networkId,
  destinationTag,
  memoText,
  signingPubKeyHex = '',
}) {
  const tx = {
    TransactionType: 'Payment',
    Account: account,
    Destination: destination,
    Amount: typeof amount === 'bigint' ? amount.toString() : amount,
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: signingPubKeyHex,
  };
  if (flags !== undefined && flags !== null) tx.Flags = Number(flags) >>> 0;
  if (sendMax !== undefined && sendMax !== null) {
    tx.SendMax = typeof sendMax === 'bigint' ? sendMax.toString() : sendMax;
  }
  if (deliverMin !== undefined && deliverMin !== null) {
    tx.DeliverMin = typeof deliverMin === 'bigint' ? deliverMin.toString() : deliverMin;
  }
  if (lastLedgerSequence !== undefined) tx.LastLedgerSequence = lastLedgerSequence;
  if (networkId !== undefined) tx.NetworkID = networkId;
  if (destinationTag !== undefined) tx.DestinationTag = destinationTag;
  if (memoText) {
    tx.Memos = [{
      Memo: {
        MemoType: Buffer.from('text/plain', 'utf8').toString('hex').toUpperCase(),
        MemoData: Buffer.from(memoText, 'utf8').toString('hex').toUpperCase(),
      },
    }];
  }
  return tx;
}

/**
 * Builds an atomic Xahau XLS-55d `Remit` transaction (TransactionType = 95).
 * Can simultaneously activate a brand-new 0 XAH recipient account, auto-create the
 * destination EVR/IOU trustline with zero prior recipient TrustSet, and deliver
 * both starter XAH + EVR in a single atomic ~4s Xahau transaction.
 */
function buildXahauRemit({
  account,
  destination,
  amounts = [],
  feeDrops = '500',
  sequence,
  lastLedgerSequence,
  networkId = 21337,
  destinationTag,
  memoText,
  signingPubKeyHex = '',
}) {
  const normalizedAmounts = (Array.isArray(amounts) ? amounts : []).map((entry) => {
    if (entry && typeof entry === 'object' && entry.AmountEntry) return entry;
    return {
      AmountEntry: {
        Amount: typeof entry === 'bigint' ? entry.toString() : entry,
      },
    };
  });
  if (normalizedAmounts.length === 0) {
    throw new Error('buildXahauRemit requires at least one AmountEntry');
  }
  const tx = {
    TransactionType: 'Remit',
    Account: account,
    Destination: destination,
    Amounts: normalizedAmounts,
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: signingPubKeyHex,
  };
  if (lastLedgerSequence !== undefined && lastLedgerSequence !== null) tx.LastLedgerSequence = lastLedgerSequence;
  if (networkId !== undefined && networkId !== null) tx.NetworkID = networkId;
  if (destinationTag !== undefined && destinationTag !== null) tx.DestinationTag = destinationTag;
  if (memoText) {
    tx.Memos = [{
      Memo: {
        MemoType: Buffer.from('text/plain', 'utf8').toString('hex').toUpperCase(),
        MemoData: Buffer.from(memoText, 'utf8').toString('hex').toUpperCase(),
      },
    }];
  }
  return tx;
}

function buildXrplPayChannelClaim({
  account,
  channelIdHex,
  balanceDrops,
  amountDrops,
  signatureHex,
  publicKeyHex,
  flags,
  feeDrops = '12',
  sequence,
  lastLedgerSequence,
  networkId,
  signingPubKeyHex = '',
}) {
  const tx = {
    TransactionType: 'PaymentChannelClaim',
    Account: account,
    Channel: channelIdHex.toUpperCase(),
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: signingPubKeyHex,
  };
  if (balanceDrops !== undefined && balanceDrops !== null) tx.Balance = String(balanceDrops);
  if (amountDrops !== undefined && amountDrops !== null) tx.Amount = String(amountDrops);
  if (signatureHex !== undefined && signatureHex !== null) tx.Signature = signatureHex.toUpperCase();
  if (publicKeyHex !== undefined && publicKeyHex !== null) tx.PublicKey = normalizeXrplPublicKeyHex(publicKeyHex);
  if (flags !== undefined && flags !== null) tx.Flags = Number(flags) >>> 0;
  if (lastLedgerSequence !== undefined) tx.LastLedgerSequence = lastLedgerSequence;
  if (networkId !== undefined) tx.NetworkID = networkId;
  return tx;
}

function buildXrplPayChannelCreate({
  account,
  destination,
  amountDrops,
  settleDelay = 3600,
  publicKeyHex,
  cancelAfter,
  destinationTag,
  memoText,
  feeDrops = '50',
  sequence,
  lastLedgerSequence,
  networkId,
  signingPubKeyHex = '',
}) {
  const tx = {
    TransactionType: 'PaymentChannelCreate',
    Account: account,
    Destination: destination,
    Amount: typeof amountDrops === 'bigint' ? amountDrops.toString() : String(amountDrops),
    SettleDelay: Number(settleDelay) >>> 0,
    PublicKey: normalizeXrplPublicKeyHex(publicKeyHex),
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: signingPubKeyHex,
  };
  if (cancelAfter !== undefined && cancelAfter !== null) tx.CancelAfter = Number(cancelAfter) >>> 0;
  if (destinationTag !== undefined && destinationTag !== null) tx.DestinationTag = Number(destinationTag) >>> 0;
  if (lastLedgerSequence !== undefined) tx.LastLedgerSequence = lastLedgerSequence;
  if (networkId !== undefined) tx.NetworkID = networkId;
  if (memoText) {
    tx.Memos = [{
      Memo: {
        MemoType: Buffer.from('text/plain', 'utf8').toString('hex').toUpperCase(),
        MemoData: Buffer.from(memoText, 'utf8').toString('hex').toUpperCase(),
      },
    }];
  }
  return tx;
}

function buildXrplOfferCreate({
  account,
  takerPays,
  takerGets,
  flags = 0,
  offerSequence,
  expiration,
  feeDrops = '50',
  sequence,
  lastLedgerSequence,
  networkId,
  memoText,
  signingPubKeyHex = '',
}) {
  const tx = {
    TransactionType: 'OfferCreate',
    Account: account,
    TakerPays: typeof takerPays === 'bigint' ? takerPays.toString() : takerPays,
    TakerGets: typeof takerGets === 'bigint' ? takerGets.toString() : takerGets,
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: signingPubKeyHex,
  };
  if (flags !== undefined && flags !== null && Number(flags) !== 0) tx.Flags = Number(flags) >>> 0;
  if (offerSequence !== undefined && offerSequence !== null) tx.OfferSequence = Number(offerSequence) >>> 0;
  if (expiration !== undefined && expiration !== null) tx.Expiration = Number(expiration) >>> 0;
  if (lastLedgerSequence !== undefined) tx.LastLedgerSequence = lastLedgerSequence;
  if (networkId !== undefined) tx.NetworkID = networkId;
  if (memoText) {
    tx.Memos = [{
      Memo: {
        MemoType: Buffer.from('text/plain', 'utf8').toString('hex').toUpperCase(),
        MemoData: Buffer.from(memoText, 'utf8').toString('hex').toUpperCase(),
      },
    }];
  }
  return tx;
}

function buildXrplOfferCancel({
  account,
  offerSequence,
  feeDrops = '50',
  sequence,
  lastLedgerSequence,
  networkId,
  signingPubKeyHex = '',
}) {
  if (offerSequence === undefined || offerSequence === null) {
    throw new Error('buildXrplOfferCancel requires offerSequence');
  }
  const tx = {
    TransactionType: 'OfferCancel',
    Account: account,
    OfferSequence: Number(offerSequence) >>> 0,
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: signingPubKeyHex,
  };
  if (lastLedgerSequence !== undefined) tx.LastLedgerSequence = lastLedgerSequence;
  if (networkId !== undefined) tx.NetworkID = networkId;
  return tx;
}

function buildXrplSignerListSet({
  account,
  signerQuorum,
  signers,
  feeDrops = '12',
  sequence,
  networkId,
}) {
  const tx = {
    TransactionType: 'SignerListSet',
    Account: account,
    SignerQuorum: signerQuorum,
    SignerEntries: signers.map((s) => ({
      SignerEntry: { Account: s.account, SignerWeight: s.weight ?? 1 },
    })),
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: '',
  };
  if (networkId !== undefined) tx.NetworkID = networkId;
  return tx;
}

function buildXrplDisableMasterAccountSet({ account, feeDrops = '12', sequence, networkId }) {
  const tx = {
    TransactionType: 'AccountSet',
    Account: account,
    SetFlag: ASF_DISABLE_MASTER,
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: '',
  };
  if (networkId !== undefined) tx.NetworkID = networkId;
  return tx;
}

function buildXrplTrustSet({
  account,
  currency,
  issuer,
  limitValue = '1000000000',
  feeDrops = '50',
  sequence,
  flags = TF_SET_NO_RIPPLE,
  networkId,
  signingPubKeyHex = '',
}) {
  const tx = {
    TransactionType: 'TrustSet',
    Account: account,
    Flags: flags,
    LimitAmount: { currency, issuer, value: String(limitValue) },
    Fee: String(feeDrops),
    Sequence: sequence,
    SigningPubKey: signingPubKeyHex,
  };
  if (networkId !== undefined) tx.NetworkID = networkId;
  return tx;
}

function computeXrplSingleSignPayload(txFields) {
  const body = serializeXrplObject(txFields, { signingOnly: true });
  return Buffer.concat([Buffer.from('STX\0', 'ascii'), body]);
}

function computeXrplSingleSignDigest(txFields) {
  return sha512Half(computeXrplSingleSignPayload(txFields));
}

function deriveXrplKeypairFromSecret(secretOrHex) {
  if (Buffer.isBuffer(secretOrHex) || secretOrHex instanceof Uint8Array) {
    const priv = Buffer.from(secretOrHex);
    if (priv.length !== 32) throw new Error('Raw Ed25519 private key must be 32 bytes');
    const pub32 = Buffer.from(ed25519.getPublicKey(priv));
    return {
      keyType: 'ed25519',
      privKey32: priv,
      pubKey: pub32,
      signingPubKeyHex: ed25519PrefixedPubKey(pub32).toString('hex').toUpperCase(),
      account: deriveClassicAddressFromEd25519Pub(pub32),
    };
  }
  const s = String(secretOrHex || '').trim();
  if (/^[0-9a-fA-F]{64}$/.test(s)) {
    return deriveXrplKeypairFromSecret(Buffer.from(s, 'hex'));
  }
  if (s.startsWith('s')) {
    const raw = decodeXrplBase58(s);
    if (raw.length < 21) throw new Error('Invalid XRPL/Xahau family seed length');
    const payload = raw.subarray(0, raw.length - 4);
    const chk = raw.subarray(raw.length - 4);
    if (!sha256(sha256(payload)).subarray(0, 4).equals(chk)) {
      throw new Error('Invalid XRPL/Xahau family seed checksum');
    }
    // sEd... (Ed25519 family seed: prefix 0x01 0xe1 0x4b + 16-byte entropy)
    if (raw.length === 23 && raw[0] === 0x01 && raw[1] === 0xe1 && raw[2] === 0x4b) {
      const entropy = raw.subarray(3, 19);
      const priv = sha512Half(entropy);
      return deriveXrplKeypairFromSecret(priv);
    }
    // s... (secp256k1 family seed: prefix 0x21 + 16-byte entropy)
    if (raw.length === 21 && raw[0] === 0x21) {
      const entropy = raw.subarray(1, 17);
      let rootScalar = null;
      for (let seq = 0; seq < 10000; seq++) {
        const sb = Buffer.alloc(4);
        sb.writeUInt32BE(seq, 0);
        const cand = BigInt(`0x${sha512Half(entropy, sb).toString('hex')}`);
        if (cand > 0n && cand < SECP256K1_N) {
          rootScalar = cand;
          break;
        }
      }
      if (rootScalar === null) throw new Error('Failed deriving secp256k1 root scalar');
      const rootPriv32 = Buffer.from(rootScalar.toString(16).padStart(64, '0'), 'hex');
      const rootPub33 = Buffer.from(secp256k1.getPublicKey(rootPriv32, true));
      let subScalar = null;
      const zero4 = Buffer.alloc(4);
      for (let sub = 0; sub < 10000; sub++) {
        const sb = Buffer.alloc(4);
        sb.writeUInt32BE(sub, 0);
        const cand = BigInt(`0x${sha512Half(rootPub33, zero4, sb).toString('hex')}`);
        if (cand > 0n && cand < SECP256K1_N) {
          subScalar = cand;
          break;
        }
      }
      if (subScalar === null) throw new Error('Failed deriving secp256k1 account scalar');
      const finalScalar = (rootScalar + subScalar) % SECP256K1_N;
      const privKey32 = Buffer.from(finalScalar.toString(16).padStart(64, '0'), 'hex');
      const pub33 = Buffer.from(secp256k1.getPublicKey(privKey32, true));
      return {
        keyType: 'secp256k1',
        privKey32,
        pubKey: pub33,
        signingPubKeyHex: pub33.toString('hex').toUpperCase(),
        account: encodeClassicAddress(ripemd160(sha256(pub33))),
      };
    }
  }
  throw new Error('Unsupported XRPL/Xahau secret format (expected 64-hex Ed25519 key, sEd... seed, or s... seed)');
}

function signXrplSingleSigAny(txFields, secretOrHex) {
  const kp = deriveXrplKeypairFromSecret(secretOrHex);
  const forSign = { ...txFields, SigningPubKey: kp.signingPubKeyHex };
  // XRPL/Xahau canonical rule: secp256k1 signs SHA512Half('STX\0'||body); Ed25519 signs raw 'STX\0'||body
  const payload = computeXrplSingleSignPayload(forSign);
  const sigBytes = kp.keyType === 'secp256k1'
    ? Buffer.from(secp256k1.sign(sha512Half(payload), kp.privKey32, { prehash: false, lowS: true, format: 'der' }))
    : Buffer.from(ed25519.sign(payload, kp.privKey32));
  const sigHex = sigBytes.toString('hex').toUpperCase();
  const fullTx = { ...forSign, TxnSignature: sigHex };
  const txBlob = serializeXrplObject(fullTx, { signingOnly: false });
  const txHash = sha512Half(Buffer.from('TXN\0', 'ascii'), txBlob).toString('hex').toUpperCase();
  return {
    tx: fullTx,
    account: kp.account,
    keyType: kp.keyType,
    txBlob,
    txBlobHex: txBlob.toString('hex').toUpperCase(),
    txHash,
  };
}

function signXrplSingleSig(txFields, masterPrivKey32) {
  if (typeof masterPrivKey32 === 'string' && masterPrivKey32.trim().startsWith('s')) {
    return signXrplSingleSigAny(txFields, masterPrivKey32);
  }
  return signXrplSingleSigAny(txFields, masterPrivKey32);
}

function verifyXrplSingleSig(txFields) {
  try {
    if (!txFields?.SigningPubKey || !txFields?.TxnSignature) return false;
    const prefPub = Buffer.from(txFields.SigningPubKey, 'hex');
    if (prefPub.length !== 33) return false;
    const payload = computeXrplSingleSignPayload(txFields);
    const sig = Buffer.from(txFields.TxnSignature, 'hex');
    if (prefPub[0] === 0xed) {
      return ed25519.verify(sig, payload, prefPub.subarray(1));
    }
    if (prefPub[0] === 0x02 || prefPub[0] === 0x03) {
      return secp256k1.verify(sig, sha512Half(payload), prefPub, { prehash: false, format: 'der' });
    }
    return false;
  } catch {
    return false;
  }
}

function prepareXrplEd25519SingleSign(txFields, ed25519PubKey32) {
  const pub32 = Buffer.isBuffer(ed25519PubKey32)
    ? ed25519PubKey32
    : Buffer.from(String(ed25519PubKey32 || ''), 'hex');
  if (pub32.length !== 32) {
    throw new Error('prepareXrplEd25519SingleSign requires 32-byte Ed25519 public key');
  }
  const signingPubKeyHex = ed25519PrefixedPubKey(pub32).toString('hex').toUpperCase();
  const forSign = { ...txFields, SigningPubKey: signingPubKeyHex };
  const payload = computeXrplSingleSignPayload(forSign);
  return { forSign, signingPubKeyHex, payload };
}

function assembleXrplEd25519SingleSignedTx(txFields, ed25519PubKey32, signature64) {
  const { forSign, signingPubKeyHex } = prepareXrplEd25519SingleSign(txFields, ed25519PubKey32);
  const sigBuf = Buffer.isBuffer(signature64)
    ? signature64
    : Buffer.from(String(signature64 || ''), 'hex');
  if (sigBuf.length !== 64) {
    throw new Error('assembleXrplEd25519SingleSignedTx requires 64-byte Ed25519 signature');
  }
  const fullTx = { ...forSign, TxnSignature: sigBuf.toString('hex').toUpperCase() };
  if (!verifyXrplSingleSig(fullTx)) {
    throw new Error('Invalid assembled XRPL/Xahau Ed25519 FROST signature');
  }
  const txBlob = serializeXrplObject(fullTx, { signingOnly: false });
  const txHash = sha512Half(Buffer.from('TXN\0', 'ascii'), txBlob).toString('hex').toUpperCase();
  return {
    tx: fullTx,
    signingPubKeyHex,
    txBlob,
    txBlobHex: txBlob.toString('hex').toUpperCase(),
    txHash,
  };
}

function computeXrplMultiSignPayload(txFields, signerAccountOrId20) {
  const signerId = Buffer.isBuffer(signerAccountOrId20)
    ? signerAccountOrId20
    : decodeClassicAddress(signerAccountOrId20);
  const forSigning = { ...txFields, SigningPubKey: '' };
  const body = serializeXrplObject(forSigning, { signingOnly: true });
  return Buffer.concat([Buffer.from('SMT\0', 'ascii'), body, signerId]);
}

function computeXrplMultiSignDigest(txFields, signerAccountOrId20) {
  return sha512Half(computeXrplMultiSignPayload(txFields, signerAccountOrId20));
}

function signXrplMultiSign(txFields, signerPrivKey32) {
  const pub32 = Buffer.from(ed25519.getPublicKey(signerPrivKey32));
  const accountId20 = deriveAccountIdFromEd25519Pub(pub32);
  const account = encodeClassicAddress(accountId20);
  // Ed25519 MultiSign signs raw 'SMT\0' || body || signerAccountId20
  const payload = computeXrplMultiSignPayload(txFields, accountId20);
  const sig = Buffer.from(ed25519.sign(payload, signerPrivKey32));
  return {
    account,
    accountId20,
    signingPubKeyHex: ed25519PrefixedPubKey(pub32).toString('hex').toUpperCase(),
    txnSignatureHex: sig.toString('hex').toUpperCase(),
  };
}

function assembleXrplMultiSignedTx(txFields, signerSignatures) {
  const sorted = [...signerSignatures].sort((a, b) => {
    const idA = a.accountId20 || decodeClassicAddress(a.account);
    const idB = b.accountId20 || decodeClassicAddress(b.account);
    return Buffer.compare(idA, idB);
  });
  const fullTx = {
    ...txFields,
    SigningPubKey: '',
    Signers: sorted.map((s) => ({
      Signer: {
        Account: s.account,
        SigningPubKey: s.signingPubKeyHex,
        TxnSignature: s.txnSignatureHex,
      },
    })),
  };
  const txBlob = serializeXrplObject(fullTx, { signingOnly: false });
  const txHash = sha512Half(Buffer.from('TXN\0', 'ascii'), txBlob).toString('hex').toUpperCase();
  return { tx: fullTx, txBlob, txBlobHex: txBlob.toString('hex').toUpperCase(), txHash };
}

function verifyXrplMultiSignedTx(txFields, signerSignatures, authorizedAccountsSet, quorum) {
  const seen = new Set();
  let validCount = 0;
  for (const s of signerSignatures) {
    if (seen.has(s.account) || !authorizedAccountsSet.has(s.account)) continue;
    const prefPub = Buffer.from(s.signingPubKeyHex, 'hex');
    if (prefPub.length !== 33 || prefPub[0] !== 0xed) continue;
    const rawPub32 = prefPub.subarray(1);
    if (deriveClassicAddressFromEd25519Pub(rawPub32) !== s.account) continue;
    const payload = computeXrplMultiSignPayload(txFields, s.account);
    const sig = Buffer.from(s.txnSignatureHex, 'hex');
    if (ed25519.verify(sig, payload, rawPub32)) {
      seen.add(s.account);
      validCount++;
    }
  }
  return { ok: validCount >= quorum, validCount };
}

// ---------------------------------------------------------------------------
// 3. PayChannel Off-Ledger Claim Verification ('CLM\0' || channelId || u64BE)
// ---------------------------------------------------------------------------
function computePayChannelClaimMessage(channelIdHex32, amountDrops) {
  const ch = Buffer.from(channelIdHex32, 'hex');
  if (ch.length !== 32) throw new Error('PayChannel ID must be 32 bytes hex');
  const amt = typeof amountDrops === 'bigint' ? amountDrops : BigInt(String(amountDrops));
  if (amt < 0n) throw new RangeError('PayChannel claim amount cannot be negative');
  const amtBuf = Buffer.alloc(8);
  amtBuf.writeBigUInt64BE(amt, 0);
  return Buffer.concat([Buffer.from('CLM\0', 'ascii'), ch, amtBuf]);
}

function signPayChannelClaim(channelIdHex32, amountDrops, ed25519PrivKey32) {
  const msg = computePayChannelClaimMessage(channelIdHex32, amountDrops);
  return Buffer.from(ed25519.sign(msg, ed25519PrivKey32)).toString('hex').toUpperCase();
}

function signPayChannelClaimAny(channelIdHex32, amountDrops, secretOrHex) {
  const kp = deriveXrplKeypairFromSecret(secretOrHex);
  const msg = computePayChannelClaimMessage(channelIdHex32, amountDrops);
  const sig = kp.keyType === 'secp256k1'
    ? Buffer.from(secp256k1.sign(sha512Half(msg), kp.privKey32, { prehash: false, lowS: true, format: 'der' }))
    : Buffer.from(ed25519.sign(msg, kp.privKey32));
  return sig.toString('hex').toUpperCase();
}

function verifyPayChannelClaim({ channelIdHex, amountDrops, signatureHex, publicKeyHex }) {
  try {
    const pubRaw = Buffer.from(publicKeyHex, 'hex');
    const sig = Buffer.from(signatureHex, 'hex');
    const msg = computePayChannelClaimMessage(channelIdHex, amountDrops);
    if (pubRaw.length === 33 && (pubRaw[0] === 0x02 || pubRaw[0] === 0x03)) {
      return secp256k1.verify(sig, sha512Half(msg), pubRaw, { prehash: false, format: 'der' });
    }
    const pub32 = pubRaw.length === 33 && pubRaw[0] === 0xed ? pubRaw.subarray(1) : pubRaw;
    if (pub32.length !== 32 || sig.length !== 64) return false;
    return ed25519.verify(sig, msg, pub32);
  } catch {
    return false;
  }
}

/**
 * Everlink anti-front-running channel-to-peer binding (`EVLB` protocol):
 *   "EVLB" (4B ASCII) || channelId (32B) || peerHotPocketPubKey (32B)
 * Proves the presenter owns the PayChannel signing key on first claim so no rogue
 * host operator can hijack an in-flight claim under their own HotPocket peer key.
 */
function computeEverlinkChannelBindMessage(channelIdHex32, peerHotPocketPubKey) {
  const ch = Buffer.from(String(channelIdHex32 || '').trim(), 'hex');
  if (ch.length !== 32) throw new Error('PayChannel ID must be 32 bytes hex');
  let pkHex = String(peerHotPocketPubKey || '').trim().toLowerCase();
  if (pkHex.length === 66 && pkHex.startsWith('ed')) pkHex = pkHex.slice(2);
  if (!/^[0-9a-f]{64}$/.test(pkHex)) {
    throw new Error('peerHotPocketPubKey must be 32 bytes hex (with or without "ed" prefix)');
  }
  return Buffer.concat([Buffer.from('EVLB', 'ascii'), ch, Buffer.from(pkHex, 'hex')]);
}

function signEverlinkChannelBind(channelIdHex32, peerHotPocketPubKey, secretOrHex) {
  const kp = deriveXrplKeypairFromSecret(secretOrHex);
  const msg = computeEverlinkChannelBindMessage(channelIdHex32, peerHotPocketPubKey);
  const sig = kp.keyType === 'secp256k1'
    ? Buffer.from(secp256k1.sign(sha512Half(msg), kp.privKey32, { prehash: false, lowS: true, format: 'der' }))
    : Buffer.from(ed25519.sign(msg, kp.privKey32));
  return sig.toString('hex').toUpperCase();
}

function verifyEverlinkChannelBind({ channelIdHex, peerHotPocketPubKey, signatureHex, publicKeyHex }) {
  try {
    const pubRaw = Buffer.from(publicKeyHex, 'hex');
    const sig = Buffer.from(signatureHex, 'hex');
    const msg = computeEverlinkChannelBindMessage(channelIdHex, peerHotPocketPubKey);
    if (pubRaw.length === 33 && (pubRaw[0] === 0x02 || pubRaw[0] === 0x03)) {
      return secp256k1.verify(sig, sha512Half(msg), pubRaw, { prehash: false, format: 'der' });
    }
    const pub32 = pubRaw.length === 33 && pubRaw[0] === 0xed ? pubRaw.subarray(1) : pubRaw;
    if (pub32.length !== 32 || sig.length !== 64) return false;
    return ed25519.verify(sig, msg, pub32);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// 4. Strict DeliveredAmount + tfPartialPayment Guard (Fixes Everlink Bug #6)
// ---------------------------------------------------------------------------
function parseDecimalStrictToBigInt(valueStr, decimals) {
  const s = String(valueStr).trim();
  if (!/^\d+(\.\d+)?$/.test(s)) return null;
  const [intPart, fracPart = ''] = s.split('.');
  if (fracPart.length > decimals) {
    const extra = fracPart.slice(decimals);
    if (!/^0*$/.test(extra)) return null;
  }
  const padded = fracPart.slice(0, decimals).padEnd(decimals, '0');
  return BigInt(intPart + padded);
}

function decodeXrplCurrencyCode(code) {
  if (typeof code !== 'string') return code;
  if (/^[0-9a-fA-F]{40}$/.test(code) && !code.startsWith('00')) {
    const raw = Buffer.from(code, 'hex');
    const zeroIdx = raw.indexOf(0);
    const trimmed = zeroIdx >= 0 ? raw.subarray(0, zeroIdx) : raw;
    const padOk = raw.subarray(trimmed.length).every((b) => b === 0);
    const str = trimmed.toString('ascii');
    if (padOk && /^[A-Za-z0-9_-]{2,20}$/.test(str)) {
      return str;
    }
  }
  return code;
}

function parseSingleXrplAmount(effective, { nativeAsset = 'XAH', iouDecimals = 6, isPartialPayment = false, isRemit = false } = {}) {
  if (effective === undefined || effective === null) return null;

  if (typeof effective === 'string') {
    if (!/^\d+$/.test(effective)) return null;
    const atomic = BigInt(effective);
    if (atomic <= 0n) return null;
    return { asset: nativeAsset, currency: nativeAsset, issuer: null, atomic, isPartialPayment, ...(isRemit ? { isRemit: true } : {}) };
  }

  if (typeof effective === 'object' && effective.currency && effective.issuer && effective.value !== undefined) {
    const atomic = parseDecimalStrictToBigInt(effective.value, iouDecimals);
    if (atomic === null || atomic <= 0n) return null;
    const normCurrency = decodeXrplCurrencyCode(effective.currency);
    return {
      asset: normCurrency,
      currency: normCurrency,
      issuer: effective.issuer,
      atomic,
      isPartialPayment,
      ...(isRemit ? { isRemit: true } : {}),
    };
  }
  return null;
}

function extractRemitDeliveredAmounts(tx, meta, { nativeAsset = 'XAH', iouDecimals = 6 } = {}) {
  if (!tx || tx.TransactionType !== 'Remit') return [];
  if (!meta || meta.TransactionResult !== 'tesSUCCESS') return [];
  if (!Array.isArray(tx.Amounts) || tx.Amounts.length === 0) return [];
  const list = [];
  for (const entry of tx.Amounts) {
    const rawAmt = entry && typeof entry === 'object' && entry.AmountEntry
      ? entry.AmountEntry.Amount
      : entry?.Amount;
    const parsed = parseSingleXrplAmount(rawAmt, { nativeAsset, iouDecimals, isPartialPayment: false, isRemit: true });
    if (parsed) list.push(parsed);
  }
  return list;
}

function extractDeliveredAmount(
  tx,
  meta,
  { nativeAsset = 'XAH', iouDecimals = 6, desiredCurrency = null, desiredIssuer = undefined } = {}
) {
  if (!tx || !meta || meta.TransactionResult !== 'tesSUCCESS') return null;

  if (tx.TransactionType === 'Remit') {
    const all = extractRemitDeliveredAmounts(tx, meta, { nativeAsset, iouDecimals });
    if (all.length === 0) return null;
    if (desiredCurrency !== null && desiredCurrency !== undefined) {
      const targetCur = decodeXrplCurrencyCode(String(desiredCurrency));
      const targetIssuer = desiredIssuer === undefined ? null : desiredIssuer;
      const matched = all.find(
        (d) => d.currency === targetCur && (d.issuer || null) === (targetIssuer || null)
      );
      return matched || null;
    }
    if (desiredIssuer !== undefined && desiredIssuer !== null) {
      return all.find((d) => d.issuer === desiredIssuer) || null;
    }
    return all.find((d) => d.issuer !== null) || all[0];
  }

  if (tx.TransactionType !== 'Payment') return null;

  const delivered = meta.delivered_amount !== undefined
    ? meta.delivered_amount
    : meta.DeliveredAmount;

  if (delivered === 'unavailable') return null;

  const flags = (Number(tx.Flags || 0) >>> 0);
  const isPartialPayment = (flags & TF_PARTIAL_PAYMENT) !== 0;

  // NEVER fall back to tx.Amount if tfPartialPayment is set!
  if (isPartialPayment && (delivered === undefined || delivered === null)) {
    return null;
  }

  const effective = delivered !== undefined && delivered !== null ? delivered : tx.Amount;
  return parseSingleXrplAmount(effective, { nativeAsset, iouDecimals, isPartialPayment });
}

// ---------------------------------------------------------------------------
// 5. Zero-Dependency Stellar StrKey & XDR Codec
// ---------------------------------------------------------------------------
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_MAP = new Map([...BASE32_ALPHABET].map((c, i) => [c, i]));

function crc16Xmodem(buf) {
  let crc = 0x0000;
  for (const byte of buf) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      if (crc & 0x8000) crc = ((crc << 1) ^ 0x1021) & 0xffff;
      else crc = (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function base32Encode(buf) {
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
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of str.replace(/=+$/, '')) {
    const idx = BASE32_MAP.get(ch);
    if (idx === undefined) throw new Error(`Invalid Base32 char: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function encodeStellarPublicKey(pub32) {
  const key = Buffer.isBuffer(pub32) ? pub32 : Buffer.from(pub32, 'hex');
  if (key.length !== 32) throw new Error('Stellar Ed25519 public key must be 32 bytes');
  const payload = Buffer.concat([Buffer.from([6 << 3]), key]); // 'G' version byte = 48
  const crc = crc16Xmodem(payload);
  const crcBuf = Buffer.alloc(2);
  crcBuf.writeUInt16LE(crc, 0);
  return base32Encode(Buffer.concat([payload, crcBuf]));
}

function decodeStellarPublicKey(strKey) {
  const raw = base32Decode(strKey);
  if (raw.length !== 35 || raw[0] !== (6 << 3)) throw new Error(`Invalid Stellar G-address: ${strKey}`);
  const payload = raw.subarray(0, 33);
  const crcExpected = raw.readUInt16LE(33);
  if (crc16Xmodem(payload) !== crcExpected) throw new Error(`Invalid Stellar checksum: ${strKey}`);
  return Buffer.from(payload.subarray(1));
}

function xdrU32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function xdrI64(n) {
  const b = Buffer.alloc(8);
  b.writeBigInt64BE(typeof n === 'bigint' ? n : BigInt(n), 0);
  return b;
}

function xdrOpaque(buf) {
  const padLen = (4 - (buf.length % 4)) % 4;
  return Buffer.concat([xdrU32(buf.length), buf, Buffer.alloc(padLen)]);
}

function xdrMuxedEd25519(pub32OrAddress) {
  const pub32 = typeof pub32OrAddress === 'string' && pub32OrAddress.startsWith('G')
    ? decodeStellarPublicKey(pub32OrAddress)
    : (Buffer.isBuffer(pub32OrAddress) ? pub32OrAddress : Buffer.from(pub32OrAddress, 'hex'));
  if (pub32.length !== 32) throw new Error('Stellar public key must be 32 bytes');
  return Buffer.concat([xdrU32(0), pub32]); // KEY_TYPE_ED25519 = 0
}

function xdrAsset(asset) {
  if (!asset || asset === 'XLM' || asset.type === 'native') {
    return xdrU32(0); // ASSET_TYPE_NATIVE
  }
  const code = Buffer.from(asset.code, 'ascii');
  if (code.length === 0 || code.length > 12) {
    throw new Error(`Invalid Stellar asset code length (must be 1..12): ${asset.code}`);
  }
  const issuer = xdrMuxedEd25519(asset.issuer);
  if (code.length <= 4) {
    const code4 = Buffer.alloc(4);
    code.copy(code4);
    return Buffer.concat([xdrU32(1), code4, issuer]);
  }
  const code12 = Buffer.alloc(12);
  code.copy(code12);
  return Buffer.concat([xdrU32(2), code12, issuer]);
}

function xdrMemo(memoText) {
  if (!memoText) return xdrU32(0); // MEMO_NONE
  const b = Buffer.from(memoText, 'utf8');
  if (b.length > 28) throw new Error('Stellar MemoText max length is 28 bytes');
  return Buffer.concat([xdrU32(1), xdrOpaque(b)]);
}

function buildStellarTransactionXdr({ source, feeStroops = 100, sequence, memoText = '', operations }) {
  return Buffer.concat([
    xdrMuxedEd25519(source),
    xdrU32(feeStroops),
    xdrI64(sequence),
    xdrU32(0), // PRECOND_NONE
    xdrMemo(memoText),
    xdrU32(operations.length),
    ...operations,
    xdrU32(0), // ext v0
  ]);
}

function buildStellarCreateAccountTx({
  source,
  destination,
  startingBalanceStroops,
  feeStroops = 100,
  sequence,
  memoText = '',
}) {
  const op = Buffer.concat([
    xdrU32(0), // no op source override
    xdrU32(0), // OPERATION_TYPE_CREATE_ACCOUNT = 0
    xdrMuxedEd25519(destination), // AccountID (PUBLIC_KEY_TYPE_ED25519 = 0 + 32B pubkey)
    xdrI64(startingBalanceStroops),
  ]);
  return buildStellarTransactionXdr({ source, feeStroops, sequence, memoText, operations: [op] });
}

function buildStellarPaymentTx({
  source,
  destination,
  amountStroops,
  asset = null,
  feeStroops = 100,
  sequence,
  memoText = '',
}) {
  const op = Buffer.concat([
    xdrU32(0), // no op source override
    xdrU32(1), // OPERATION_TYPE_PAYMENT = 1
    xdrMuxedEd25519(destination),
    xdrAsset(asset),
    xdrI64(amountStroops),
  ]);
  return buildStellarTransactionXdr({ source, feeStroops, sequence, memoText, operations: [op] });
}

function buildStellarPathPaymentStrictSendTx({
  source,
  destination,
  sendAsset = null,
  sendAmountStroops,
  destAsset = null,
  destMinStroops = 1n,
  path = [],
  feeStroops = 100,
  sequence,
  memoText = '',
}) {
  const hops = Array.isArray(path) ? path : [];
  if (hops.length > 5) {
    throw new Error(`Stellar PathPaymentStrictSend supports at most 5 intermediate path assets (got ${hops.length})`);
  }
  const op = Buffer.concat([
    xdrU32(0), // no op source override
    xdrU32(13), // OPERATION_TYPE_PATH_PAYMENT_STRICT_SEND = 13
    xdrAsset(sendAsset),
    xdrI64(sendAmountStroops),
    xdrMuxedEd25519(destination),
    xdrAsset(destAsset),
    xdrI64(destMinStroops),
    xdrU32(hops.length),
    ...hops.map((a) => xdrAsset(a)),
  ]);
  return buildStellarTransactionXdr({ source, feeStroops, sequence, memoText, operations: [op] });
}

function buildStellarChangeTrustTx({
  source,
  asset,
  limitStroops = 0x7fffffffffffffffn,
  feeStroops = 100,
  sequence,
  memoText = '',
}) {
  if (!asset || !asset.code || !asset.issuer) {
    throw new Error('buildStellarChangeTrustTx requires asset { code, issuer }');
  }
  const op = Buffer.concat([
    xdrU32(0), // no op source override
    xdrU32(6), // OPERATION_TYPE_CHANGE_TRUST = 6
    xdrAsset(asset),
    xdrI64(limitStroops),
  ]);
  return buildStellarTransactionXdr({ source, feeStroops, sequence, memoText, operations: [op] });
}

function buildStellarSetOptionsOp({
  masterWeight = null,
  lowThreshold = null,
  medThreshold = null,
  highThreshold = null,
  signerPubKey32 = null,
  signerWeight = 1,
}) {
  const optU32 = (v) => (v === null ? xdrU32(0) : Buffer.concat([xdrU32(1), xdrU32(v)]));
  const signerField = signerPubKey32
    ? Buffer.concat([xdrU32(1), xdrU32(0), Buffer.from(signerPubKey32), xdrU32(signerWeight)])
    : xdrU32(0);
  return Buffer.concat([
    xdrU32(0), // no op source override
    xdrU32(5), // OPERATION_TYPE_SET_OPTIONS = 5
    xdrU32(0), // inflationDest none
    xdrU32(0), // clearFlags none
    xdrU32(0), // setFlags none
    optU32(masterWeight),
    optU32(lowThreshold),
    optU32(medThreshold),
    optU32(highThreshold),
    xdrU32(0), // homeDomain none
    signerField,
  ]);
}

function buildStellarSetOptionsTx({
  source,
  feeStroops = 100,
  sequence,
  masterWeight = null,
  lowThreshold = null,
  medThreshold = null,
  highThreshold = null,
  signerPubKey32 = null,
  signerWeight = 1,
}) {
  const op = buildStellarSetOptionsOp({
    masterWeight,
    lowThreshold,
    medThreshold,
    highThreshold,
    signerPubKey32,
    signerWeight,
  });
  return buildStellarTransactionXdr({ source, feeStroops, sequence, operations: [op] });
}

function buildStellarLockVaultTx({
  source,
  sequence,
  signers,
  quorum,
  feeStroops = null,
}) {
  if (!Array.isArray(signers) || signers.length < 3) {
    throw new Error('buildStellarLockVaultTx requires at least 3 cluster signers');
  }
  const q = Number(quorum);
  if (!Number.isInteger(q) || q < 2 || q > signers.length) {
    throw new Error(`Invalid Stellar quorum ${quorum} for ${signers.length} signers`);
  }
  const sorted = [...signers].sort();
  const ops = sorted.map((gAddr) =>
    buildStellarSetOptionsOp({
      signerPubKey32: decodeStellarPublicKey(gAddr),
      signerWeight: 1,
    })
  );
  ops.push(
    buildStellarSetOptionsOp({
      masterWeight: 0,
      lowThreshold: q,
      medThreshold: q,
      highThreshold: q,
    })
  );
  const fee = feeStroops ?? Math.max(200, ops.length * 200);
  return buildStellarTransactionXdr({ source, feeStroops: fee, sequence, operations: ops });
}

function computeStellarTxHash(txXdrBytes, networkPassphrase = 'Public Global Stellar Network ; September 2015') {
  const netId = sha256(Buffer.from(networkPassphrase, 'utf8'));
  return sha256(Buffer.concat([netId, xdrU32(2), txXdrBytes])); // ENVELOPE_TYPE_TX = 2
}

function signStellarTx(txXdrBytes, ed25519PrivKey32, networkPassphrase) {
  const pub32 = Buffer.from(ed25519.getPublicKey(ed25519PrivKey32));
  const hash = computeStellarTxHash(txXdrBytes, networkPassphrase);
  const signature = Buffer.from(ed25519.sign(hash, ed25519PrivKey32));
  return {
    publicKeyHex: pub32.toString('hex'),
    hint: Buffer.from(pub32.subarray(28, 32)),
    signature,
  };
}

function attachStellarSignatures(txXdrBytes, decoratedSigs) {
  const sigParts = [xdrU32(decoratedSigs.length)];
  for (const s of decoratedSigs) {
    const hint = Buffer.isBuffer(s.hint) ? s.hint : Buffer.from(s.hint, 'hex');
    const sig = Buffer.isBuffer(s.signature) ? s.signature : Buffer.from(s.signature, 'hex');
    if (hint.length !== 4 || sig.length !== 64) throw new Error('Invalid Stellar decorated signature');
    sigParts.push(hint, xdrOpaque(sig));
  }
  return Buffer.concat([xdrU32(2), txXdrBytes, ...sigParts]);
}

function verifyStellarEnvelopeSignatures(txXdrBytes, decoratedSigs, networkPassphrase, authorizedPubKeysHex, quorum) {
  const hash = computeStellarTxHash(txXdrBytes, networkPassphrase);
  const seen = new Set();
  let validCount = 0;
  for (const s of decoratedSigs) {
    const pubHex = s.publicKeyHex;
    if (!pubHex || seen.has(pubHex) || !authorizedPubKeysHex.has(pubHex)) continue;
    const pub32 = Buffer.from(pubHex, 'hex');
    const hint = Buffer.isBuffer(s.hint) ? s.hint : Buffer.from(s.hint, 'hex');
    if (!hint.equals(pub32.subarray(28, 32))) continue;
    const sig = Buffer.isBuffer(s.signature) ? s.signature : Buffer.from(s.signature, 'hex');
    if (ed25519.verify(sig, hash, pub32)) {
      seen.add(pubHex);
      validCount++;
    }
  }
  return { ok: validCount >= quorum, validCount, txHashHex: hash.toString('hex') };
}

module.exports = {
  TF_PARTIAL_PAYMENT,
  TF_SET_NO_RIPPLE,
  TF_CLEAR_NO_RIPPLE,
  TF_PASSIVE,
  TF_IMMEDIATE_OR_CANCEL,
  TF_FILL_OR_KILL,
  TF_SELL,
  TF_PAYCHAN_RENEW,
  TF_PAYCHAN_CLOSE,
  ASF_DISABLE_MASTER,
  decodeXrplBase58,
  encodeClassicAddress,
  decodeClassicAddress,
  ed25519PrefixedPubKey,
  normalizeXrplPublicKeyHex,
  deriveAccountIdFromEd25519Pub,
  deriveClassicAddressFromEd25519Pub,
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  serializeXrplObject,
  buildXrplPayment,
  buildXahauRemit,
  buildXrplPayChannelCreate,
  buildXrplPayChannelClaim,
  buildXrplOfferCreate,
  buildXrplOfferCancel,
  buildXrplSignerListSet,
  buildXrplDisableMasterAccountSet,
  buildXrplTrustSet,
  computeXrplSingleSignDigest,
  signXrplSingleSigAny,
  signXrplSingleSig,
  verifyXrplSingleSig,
  prepareXrplEd25519SingleSign,
  assembleXrplEd25519SingleSignedTx,
  computeXrplMultiSignDigest,
  signXrplMultiSign,
  assembleXrplMultiSignedTx,
  verifyXrplMultiSignedTx,
  computePayChannelClaimMessage,
  signPayChannelClaim,
  signPayChannelClaimAny,
  verifyPayChannelClaim,
  computeEverlinkChannelBindMessage,
  signEverlinkChannelBind,
  verifyEverlinkChannelBind,
  extractRemitDeliveredAmounts,
  extractDeliveredAmount,
  encodeStellarPublicKey,
  decodeStellarPublicKey,
  buildStellarCreateAccountTx,
  buildStellarPaymentTx,
  buildStellarPathPaymentStrictSendTx,
  buildStellarChangeTrustTx,
  buildStellarSetOptionsTx,
  buildStellarLockVaultTx,
  computeStellarTxHash,
  signStellarTx,
  attachStellarSignatures,
  verifyStellarEnvelopeSignatures,
};
