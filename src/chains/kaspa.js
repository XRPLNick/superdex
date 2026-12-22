'use strict';

/**
 * Pure-JS Deterministic Kaspa (KAS) Bech32 CashAddr, Keyed BLAKE2b-256 Sighash,
 * and BIP-340 Schnorr / RFC 9591 schnorr_FROST Transaction Codec.
 *
 * Strictly zero network/IO calls and zero new npm dependencies (uses `@noble/curves/secp256k1.js`
 * and `@noble/hashes/blake2.js` directly for Node.js + browser bundle compatibility).
 */

const { schnorr } = require('@noble/curves/secp256k1.js');
const { blake2b } = require('@noble/hashes/blake2.js');

const KASPA_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const KASPA_CHARSET_MAP = (() => {
  const m = new Int16Array(128).fill(-1);
  for (let i = 0; i < KASPA_CHARSET.length; i++) {
    m[KASPA_CHARSET.charCodeAt(i)] = i;
  }
  return m;
})();

const KASPA_VERSION_PUBKEY_SCHNORR = 0x00;
const KASPA_VERSION_PUBKEY_ECDSA = 0x01;
const KASPA_VERSION_SCRIPT_HASH = 0x08;
const KASPA_SIGHASH_ALL = 0x01;
const KASPA_SUBNETWORK_NATIVE = Buffer.alloc(20, 0);

const KEY_TX_SIGNING_HASH = Uint8Array.from(Buffer.from('TransactionSigningHash', 'utf8'));
const KEY_TX_ID = Uint8Array.from(Buffer.from('TransactionID', 'utf8'));

function u16LE(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(Number(n) & 0xffff, 0);
  return b;
}

function u32LE(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(Number(n) >>> 0, 0);
  return b;
}

function u64LE(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(typeof n === 'bigint' ? n : BigInt(n), 0);
  return b;
}

function blake2b256Keyed(keyBytes, dataBuf) {
  const d = Buffer.isBuffer(dataBuf) ? dataBuf : Buffer.from(dataBuf);
  return Buffer.from(blake2b(Uint8Array.from(d), { dkLen: 32, key: keyBytes }));
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << toBits) - 1;
  const ret = [];
  for (const v of data) {
    if (v < 0 || (v >>> fromBits) !== 0) throw new Error('Invalid bit group in Kaspa CashAddr');
    acc = (acc << fromBits) | v;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid padding in Kaspa CashAddr');
  }
  return ret;
}

function kaspaPolymod(values) {
  let c = 1n;
  for (const d of values) {
    const c0 = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d);
    if (c0 & 1n) c ^= 0x98f2bc8e61n;
    if (c0 & 2n) c ^= 0x79b76d99e2n;
    if (c0 & 4n) c ^= 0xf33e5fb3c4n;
    if (c0 & 8n) c ^= 0xae2eabe2a8n;
    if (c0 & 16n) c ^= 0x1e4f43e470n;
  }
  return c ^ 1n;
}

function expandKaspaPrefix(prefix) {
  const out = [];
  for (let i = 0; i < prefix.length; i++) {
    out.push(prefix.charCodeAt(i) & 0x1f);
  }
  out.push(0);
  return out;
}

function encodeKaspaAddress(version, payloadBuf, prefix = 'kaspa') {
  const pfx = String(prefix || 'kaspa').trim().toLowerCase();
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  if (version === KASPA_VERSION_PUBKEY_SCHNORR && payload.length !== 32) {
    throw new Error(`Kaspa Schnorr pubkey must be 32 bytes (got ${payload.length})`);
  }
  if (version === KASPA_VERSION_PUBKEY_ECDSA && payload.length !== 33) {
    throw new Error(`Kaspa ECDSA pubkey must be 33 bytes (got ${payload.length})`);
  }
  if (version === KASPA_VERSION_SCRIPT_HASH && payload.length !== 32) {
    throw new Error(`Kaspa P2SH script hash must be 32 bytes (got ${payload.length})`);
  }
  const words = convertBits([version & 0xff, ...payload], 8, 5, true);
  const checksumInt = kaspaPolymod([...expandKaspaPrefix(pfx), ...words, 0, 0, 0, 0, 0, 0, 0, 0]);
  const chkWords = [];
  for (let i = 7; i >= 0; i--) {
    chkWords.push(Number((checksumInt >> BigInt(i * 5)) & 31n));
  }
  return `${pfx}:${[...words, ...chkWords].map((w) => KASPA_CHARSET[w]).join('')}`;
}

function decodeKaspaAddress(address) {
  const raw = String(address || '').trim();
  const colonIdx = raw.indexOf(':');
  if (colonIdx <= 0) throw new Error(`Invalid Kaspa address (missing prefix): ${address}`);
  const prefix = raw.slice(0, colonIdx).toLowerCase();
  const body = raw.slice(colonIdx + 1);
  if (body !== body.toLowerCase() && body !== body.toUpperCase()) {
    throw new Error('Mixed-case Kaspa address');
  }
  const lowerBody = body.toLowerCase();
  if (lowerBody.length < 10) throw new Error('Kaspa address payload too short');
  const words = [];
  for (let i = 0; i < lowerBody.length; i++) {
    const c = lowerBody.charCodeAt(i);
    if (c >= 128 || KASPA_CHARSET_MAP[c] < 0) {
      throw new Error(`Invalid Kaspa CashAddr character: ${lowerBody[i]}`);
    }
    words.push(KASPA_CHARSET_MAP[c]);
  }
  if (kaspaPolymod([...expandKaspaPrefix(prefix), ...words]) !== 0n) {
    throw new Error(`Invalid Kaspa address checksum: ${address}`);
  }
  const dataBytes = Buffer.from(convertBits(words.slice(0, -8), 5, 8, false));
  if (dataBytes.length < 2) throw new Error('Empty Kaspa decoded payload');
  const version = dataBytes[0];
  const payload = Buffer.from(dataBytes.subarray(1));
  if (version === KASPA_VERSION_PUBKEY_SCHNORR && payload.length !== 32) {
    throw new Error(`Invalid Kaspa Schnorr pubkey length: ${payload.length}`);
  }
  if (version === KASPA_VERSION_PUBKEY_ECDSA && payload.length !== 33) {
    throw new Error(`Invalid Kaspa ECDSA pubkey length: ${payload.length}`);
  }
  if (version === KASPA_VERSION_SCRIPT_HASH && payload.length !== 32) {
    throw new Error(`Invalid Kaspa script hash length: ${payload.length}`);
  }
  return { prefix, version, payload };
}

function isValidKaspaAddress(address, expectedPrefix = null) {
  try {
    const dec = decodeKaspaAddress(address);
    if (expectedPrefix && dec.prefix !== String(expectedPrefix).toLowerCase()) return false;
    return (
      dec.version === KASPA_VERSION_PUBKEY_SCHNORR ||
      dec.version === KASPA_VERSION_PUBKEY_ECDSA ||
      dec.version === KASPA_VERSION_SCRIPT_HASH
    );
  } catch {
    return false;
  }
}

function kaspaAddressFromSchnorrPub32(pub32, prefix = 'kaspa') {
  const pub = Buffer.isBuffer(pub32)
    ? pub32
    : pub32 instanceof Uint8Array
      ? Buffer.from(pub32)
      : Buffer.from(String(pub32 || '').trim().replace(/^0x/i, ''), 'hex');
  const xOnly = pub.length === 33 ? pub.subarray(1, 33) : pub;
  if (xOnly.length !== 32) {
    throw new Error(`Kaspa x-only Schnorr public key must be 32 bytes (got ${xOnly.length})`);
  }
  return encodeKaspaAddress(KASPA_VERSION_PUBKEY_SCHNORR, xOnly, prefix);
}

function kaspaScriptPubKeyFromAddress(address) {
  const { version, payload } = decodeKaspaAddress(address);
  if (version === KASPA_VERSION_PUBKEY_SCHNORR) {
    // OP_DATA_32 (0x20) <32-byte x-only pubkey> OP_CHECKSIG (0xac)
    return Buffer.concat([Buffer.from([0x20]), payload, Buffer.from([0xac])]);
  }
  if (version === KASPA_VERSION_PUBKEY_ECDSA) {
    // OP_DATA_33 (0x21) <33-byte pubkey> OP_CHECKSIGECDSA (0xab)
    return Buffer.concat([Buffer.from([0x21]), payload, Buffer.from([0xab])]);
  }
  if (version === KASPA_VERSION_SCRIPT_HASH) {
    // OP_BLAKE2B (0xaa) OP_DATA_32 (0x20) <32-byte script hash> OP_EQUAL (0x87)
    return Buffer.concat([Buffer.from([0xaa, 0x20]), payload, Buffer.from([0x87])]);
  }
  throw new Error(`Unsupported Kaspa address version: ${version}`);
}

function kaspaAddressFromScriptPubKey(spkHexOrBuf, prefix = 'kaspa') {
  const spk = Buffer.isBuffer(spkHexOrBuf)
    ? spkHexOrBuf
    : Buffer.from(String(spkHexOrBuf || '').trim().replace(/^0x/i, ''), 'hex');
  if (spk.length === 34 && spk[0] === 0x20 && spk[33] === 0xac) {
    return encodeKaspaAddress(KASPA_VERSION_PUBKEY_SCHNORR, spk.subarray(1, 33), prefix);
  }
  if (spk.length === 35 && spk[0] === 0x21 && spk[34] === 0xab) {
    return encodeKaspaAddress(KASPA_VERSION_PUBKEY_ECDSA, spk.subarray(1, 34), prefix);
  }
  if (spk.length === 35 && spk[0] === 0xaa && spk[1] === 0x20 && spk[34] === 0x87) {
    return encodeKaspaAddress(KASPA_VERSION_SCRIPT_HASH, spk.subarray(2, 34), prefix);
  }
  return null;
}

function deriveKaspaWalletFromPrivKey(privKey32, prefix = 'kaspa') {
  const priv = Buffer.isBuffer(privKey32)
    ? privKey32
    : privKey32 instanceof Uint8Array
      ? Buffer.from(privKey32)
      : Buffer.from(String(privKey32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (priv.length !== 32) {
    throw new Error(`Kaspa private key must be 32 bytes (got ${priv.length})`);
  }
  const pubKey32 = Buffer.from(schnorr.getPublicKey(Uint8Array.from(priv)));
  const address = kaspaAddressFromSchnorrPub32(pubKey32, prefix);
  const scriptPubKey = kaspaScriptPubKeyFromAddress(address);
  return {
    chain: 'KAS',
    privKey32: priv,
    privKeyHex: priv.toString('hex'),
    pubKey32,
    pubKeyHex: pubKey32.toString('hex'),
    address,
    scriptPubKey,
    scriptPubKeyHex: scriptPubKey.toString('hex'),
  };
}

function normalizeKaspaTxidBytes(txidHex) {
  const clean = String(txidHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error(`Invalid Kaspa txid: ${txidHex}`);
  return Buffer.from(clean, 'hex');
}

function computeKaspaTransactionId(tx) {
  const version = Number(tx.version ?? 0);
  const inputs = Array.isArray(tx.inputs) ? tx.inputs : [];
  const outputs = Array.isArray(tx.outputs) ? tx.outputs : [];
  const lockTime = BigInt(tx.lockTime ?? 0n);
  const subnetworkId = tx.subnetworkId ? Buffer.from(tx.subnetworkId) : KASPA_SUBNETWORK_NATIVE;
  const gas = BigInt(tx.gas ?? 0n);
  const payload = tx.payload ? Buffer.from(tx.payload) : Buffer.alloc(0);

  const chunks = [
    u16LE(version),
    u64LE(inputs.length),
  ];
  for (const inp of inputs) {
    chunks.push(
      normalizeKaspaTxidBytes(inp.txid),
      u32LE(Number(inp.index ?? inp.vout ?? 0)),
      u64LE(0n), // TransactionID always omits signatureScript
      u64LE(BigInt(inp.sequence ?? 0n))
    );
  }
  chunks.push(u64LE(outputs.length));
  for (const out of outputs) {
    const spk = Buffer.isBuffer(out.scriptPubKey) ? out.scriptPubKey : Buffer.from(out.scriptPubKey, 'hex');
    chunks.push(
      u64LE(BigInt(out.amountSompi ?? out.amount)),
      u16LE(Number(out.scriptPubKeyVersion ?? 0)),
      u64LE(spk.length),
      spk
    );
  }
  chunks.push(
    u64LE(lockTime),
    subnetworkId,
    u64LE(gas),
    u64LE(payload.length),
    payload
  );

  return blake2b256Keyed(KEY_TX_ID, Buffer.concat(chunks)).toString('hex');
}

function computeKaspaSchnorrSighash(tx, inputIndex, utxoEntry, hashType = KASPA_SIGHASH_ALL) {
  const version = Number(tx.version ?? 0);
  const inputs = Array.isArray(tx.inputs) ? tx.inputs : [];
  const outputs = Array.isArray(tx.outputs) ? tx.outputs : [];
  const inp = inputs[inputIndex];
  if (!inp) throw new Error(`Kaspa sighash input index out of bounds: ${inputIndex}`);
  const lockTime = BigInt(tx.lockTime ?? 0n);
  const subnetworkId = tx.subnetworkId ? Buffer.from(tx.subnetworkId) : KASPA_SUBNETWORK_NATIVE;
  const gas = BigInt(tx.gas ?? 0n);
  const payload = tx.payload ? Buffer.from(tx.payload) : Buffer.alloc(0);

  const prevoutsHash = blake2b256Keyed(
    KEY_TX_SIGNING_HASH,
    Buffer.concat(inputs.map((i) => Buffer.concat([normalizeKaspaTxidBytes(i.txid), u32LE(Number(i.index ?? i.vout ?? 0))])))
  );
  const sequencesHash = blake2b256Keyed(
    KEY_TX_SIGNING_HASH,
    Buffer.concat(inputs.map((i) => u64LE(BigInt(i.sequence ?? 0n))))
  );
  const sigOpCountsHash = blake2b256Keyed(
    KEY_TX_SIGNING_HASH,
    Buffer.from(inputs.map((i) => Number(i.sigOpCount ?? 1) & 0xff))
  );
  const outputsHash = blake2b256Keyed(
    KEY_TX_SIGNING_HASH,
    Buffer.concat(outputs.map((o) => {
      const spk = Buffer.isBuffer(o.scriptPubKey) ? o.scriptPubKey : Buffer.from(o.scriptPubKey, 'hex');
      return Buffer.concat([
        u64LE(BigInt(o.amountSompi ?? o.amount)),
        u16LE(Number(o.scriptPubKeyVersion ?? 0)),
        u64LE(spk.length),
        spk,
      ]);
    }))
  );
  const isNativeSubnetwork = subnetworkId.equals(KASPA_SUBNETWORK_NATIVE);
  const payloadHash = isNativeSubnetwork && payload.length === 0
    ? Buffer.alloc(32, 0)
    : blake2b256Keyed(KEY_TX_SIGNING_HASH, Buffer.concat([u64LE(payload.length), payload]));

  const utxoSpk = Buffer.isBuffer(utxoEntry.scriptPubKey)
    ? utxoEntry.scriptPubKey
    : Buffer.from(String(utxoEntry.scriptPubKeyHex || utxoEntry.scriptPubKey || ''), 'hex');
  const utxoSpkVer = Number(utxoEntry.scriptPubKeyVersion ?? 0);
  const utxoAmt = BigInt(utxoEntry.amountSompi ?? utxoEntry.amount ?? 0n);

  const preimage = Buffer.concat([
    u16LE(version),
    prevoutsHash,
    sequencesHash,
    sigOpCountsHash,
    normalizeKaspaTxidBytes(inp.txid),
    u32LE(Number(inp.index ?? inp.vout ?? 0)),
    u16LE(utxoSpkVer),
    u64LE(utxoSpk.length),
    utxoSpk,
    u64LE(utxoAmt),
    u64LE(BigInt(inp.sequence ?? 0n)),
    Buffer.from([Number(inp.sigOpCount ?? 1) & 0xff]),
    outputsHash,
    u64LE(lockTime),
    subnetworkId,
    u64LE(gas),
    payloadHash,
    Buffer.from([hashType & 0xff]),
  ]);

  return blake2b256Keyed(KEY_TX_SIGNING_HASH, preimage);
}

function buildUnsignedKaspaTransfer({
  utxos,
  toAddress,
  amountSompi,
  changeAddress = null,
  feeSompi = 10000n,
  payloadText = null,
  dustLimitSompi = 10000n,
}) {
  if (!Array.isArray(utxos) || utxos.length === 0) {
    throw new Error('Kaspa transfer requires at least 1 UTXO');
  }
  const amt = typeof amountSompi === 'bigint' ? amountSompi : BigInt(amountSompi);
  const fee = typeof feeSompi === 'bigint' ? feeSompi : BigInt(feeSompi);
  const dust = typeof dustLimitSompi === 'bigint' ? dustLimitSompi : BigInt(dustLimitSompi);
  if (amt <= 0n) throw new Error('Kaspa amountSompi must be > 0');

  const toSpk = kaspaScriptPubKeyFromAddress(toAddress);
  const selected = [];
  let totalIn = 0n;
  const sorted = [...utxos].sort((a, b) => {
    const ba = BigInt(a.amountSompi ?? a.amount ?? 0);
    const bb = BigInt(b.amountSompi ?? b.amount ?? 0);
    return ba > bb ? -1 : ba < bb ? 1 : 0;
  });
  for (const u of sorted) {
    const uAmt = BigInt(u.amountSompi ?? u.amount ?? 0);
    if (uAmt <= 0n) continue;
    const spk = u.scriptPubKey
      ? (Buffer.isBuffer(u.scriptPubKey) ? u.scriptPubKey : Buffer.from(u.scriptPubKey, 'hex'))
      : u.scriptPubKeyHex
        ? Buffer.from(u.scriptPubKeyHex, 'hex')
        : kaspaScriptPubKeyFromAddress(u.address || changeAddress);
    selected.push({
      txid: String(u.txid || u.transactionId).toLowerCase(),
      index: Number(u.index ?? u.vout ?? 0),
      amountSompi: uAmt,
      scriptPubKey: spk,
      scriptPubKeyVersion: Number(u.scriptPubKeyVersion ?? 0),
      sequence: 0n,
      sigOpCount: 1,
      signatureScript: Buffer.alloc(0),
    });
    totalIn += uAmt;
    if (totalIn >= amt + fee) break;
  }
  if (totalIn < amt + fee) {
    throw new Error(`Insufficient Kaspa UTXOs: have ${totalIn} sompi, need ${amt + fee}`);
  }

  const outputs = [
    {
      amountSompi: amt,
      scriptPubKeyVersion: 0,
      scriptPubKey: toSpk,
      address: toAddress,
    },
  ];
  const change = totalIn - amt - fee;
  if (change >= dust && changeAddress) {
    outputs.push({
      amountSompi: change,
      scriptPubKeyVersion: 0,
      scriptPubKey: kaspaScriptPubKeyFromAddress(changeAddress),
      address: changeAddress,
    });
  }

  const payload = payloadText ? Buffer.from(String(payloadText), 'utf8') : Buffer.alloc(0);
  const tx = {
    version: 0,
    inputs: selected,
    outputs,
    lockTime: 0n,
    subnetworkId: KASPA_SUBNETWORK_NATIVE,
    gas: 0n,
    payload,
  };
  const sighashes = selected.map((inp, idx) => computeKaspaSchnorrSighash(tx, idx, inp, KASPA_SIGHASH_ALL));
  const txid = computeKaspaTransactionId(tx);
  return {
    tx,
    txid,
    sighashes,
    feeSompi: (totalIn - outputs.reduce((a, o) => a + o.amountSompi, 0n)).toString(),
  };
}

function toKaspaRpcTransactionJson(signedTx) {
  return {
    transaction: {
      version: Number(signedTx.version ?? 0),
      inputs: (signedTx.inputs || []).map((inp) => ({
        previousOutpoint: {
          transactionId: String(inp.txid).toLowerCase(),
          index: Number(inp.index ?? 0),
        },
        signatureScript: Buffer.isBuffer(inp.signatureScript)
          ? inp.signatureScript.toString('hex')
          : String(inp.signatureScript || ''),
        sequence: Number(inp.sequence ?? 0),
        sigOpCount: Number(inp.sigOpCount ?? 1),
      })),
      outputs: (signedTx.outputs || []).map((out) => {
        const amtBi = BigInt(out.amountSompi ?? out.amount);
        if (amtBi < 0n || amtBi > BigInt(Number.MAX_SAFE_INTEGER)) {
          throw new Error(`Kaspa output amount exceeds safe JSON integer range: ${amtBi}`);
        }
        return {
          amount: Number(amtBi),
          scriptPublicKey: {
            version: Number(out.scriptPubKeyVersion ?? 0),
            scriptPublicKey: Buffer.isBuffer(out.scriptPubKey)
              ? out.scriptPubKey.toString('hex')
              : String(out.scriptPubKey),
          },
        };
      }),
      lockTime: Number(signedTx.lockTime ?? 0),
      subnetworkId: (signedTx.subnetworkId || KASPA_SUBNETWORK_NATIVE).toString('hex'),
      gas: Number(signedTx.gas ?? 0),
      payload: Buffer.isBuffer(signedTx.payload) ? signedTx.payload.toString('hex') : String(signedTx.payload || ''),
    },
    allowOrphan: false,
  };
}

function assembleSignedKaspaFrostTx({ unsignedTx, signatures64, expectedPub32 = null }) {
  const tx = unsignedTx.tx || unsignedTx;
  const sighashes = unsignedTx.sighashes || tx.inputs.map((inp, idx) => computeKaspaSchnorrSighash(tx, idx, inp, KASPA_SIGHASH_ALL));
  if (!Array.isArray(signatures64) || signatures64.length !== tx.inputs.length) {
    throw new Error(`Expected ${tx.inputs.length} Kaspa Schnorr signatures (got ${signatures64?.length})`);
  }
  const signedInputs = tx.inputs.map((inp, idx) => {
    const sig = Buffer.isBuffer(signatures64[idx])
      ? signatures64[idx]
      : signatures64[idx] instanceof Uint8Array
        ? Buffer.from(signatures64[idx])
        : Buffer.from(String(signatures64[idx]), 'hex');
    if (sig.length !== 64) {
      throw new Error(`Invalid Kaspa Schnorr signature length at input ${idx}: ${sig.length}`);
    }
    if (expectedPub32) {
      const pub = Buffer.isBuffer(expectedPub32) ? expectedPub32 : Buffer.from(expectedPub32);
      const xOnly = pub.length === 33 ? pub.subarray(1, 33) : pub;
      if (!schnorr.verify(Uint8Array.from(sig), Uint8Array.from(sighashes[idx]), Uint8Array.from(xOnly))) {
        throw new Error(`Kaspa Schnorr signature failed verification at input ${idx}`);
      }
    }
    return {
      ...inp,
      signatureScript: Buffer.concat([Buffer.from([0x41]), sig, Buffer.from([KASPA_SIGHASH_ALL])]),
    };
  });
  const signedTx = { ...tx, inputs: signedInputs };
  const txid = computeKaspaTransactionId(signedTx);
  const rpcBody = toKaspaRpcTransactionJson(signedTx);
  return {
    tx: signedTx,
    txid,
    rpcBody,
    rawJson: JSON.stringify(rpcBody),
  };
}

function signKaspaTransferSingleKey({ unsignedTx, privKey32 }) {
  const wallet = deriveKaspaWalletFromPrivKey(privKey32);
  const tx = unsignedTx.tx || unsignedTx;
  const sighashes = unsignedTx.sighashes || tx.inputs.map((inp, idx) => computeKaspaSchnorrSighash(tx, idx, inp, KASPA_SIGHASH_ALL));
  const sigs = sighashes.map((sh) => Buffer.from(schnorr.sign(Uint8Array.from(sh), Uint8Array.from(wallet.privKey32))));
  return {
    ...assembleSignedKaspaFrostTx({ unsignedTx: { tx, sighashes }, signatures64: sigs, expectedPub32: wallet.pubKey32 }),
    fromAddress: wallet.address,
  };
}

module.exports = {
  KASPA_VERSION_PUBKEY_SCHNORR,
  KASPA_VERSION_PUBKEY_ECDSA,
  KASPA_VERSION_SCRIPT_HASH,
  KASPA_SIGHASH_ALL,
  encodeKaspaAddress,
  decodeKaspaAddress,
  isValidKaspaAddress,
  kaspaAddressFromSchnorrPub32,
  kaspaScriptPubKeyFromAddress,
  kaspaAddressFromScriptPubKey,
  deriveKaspaWalletFromPrivKey,
  computeKaspaTransactionId,
  computeKaspaSchnorrSighash,
  buildUnsignedKaspaTransfer,
  assembleSignedKaspaFrostTx,
  signKaspaTransferSingleKey,
  toKaspaRpcTransactionJson,
};
