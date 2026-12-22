'use strict';

/**
 * Pure-JS Deterministic EVM & VeChain Thor Transaction / ABI Codec
 *
 * Strictly zero network/IO calls and zero new npm dependencies (uses already-installed
 * `@noble/curves/secp256k1.js`, `@noble/hashes/sha3.js`, and `@noble/hashes/blake2.js`).
 * Supports Ethereum (chainId 1), Avalanche C-Chain (43114), Flare (14), XDC Network (50),
 * Hedera JSON-RPC (295), and VeChain Thor Mainnet (chainTag 0x4a).
 */

const { secp256k1 } = require('@noble/curves/secp256k1.js');
const { keccak_256 } = require('@noble/hashes/sha3.js');
const { blake2b } = require('@noble/hashes/blake2.js');

const EVM_CHAIN_IDS = {
  ETH: 1,
  QNT: 1,
  LINK: 1,
  ONDO: 1,
  WLFI: 1,
  FLR: 14,
  XDC: 50,
  HBAR: 295,
  AVAX: 43114,
};

function toBytes(input) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input);
  if (typeof input === 'string') {
    const s = input.trim();
    if (/^0x[0-9a-fA-F]*$/.test(s)) {
      const clean = s.slice(2);
      if (clean.length === 0) return Buffer.alloc(0);
      return Buffer.from(clean.length % 2 === 1 ? `0${clean}` : clean, 'hex');
    }
    return Buffer.from(s, 'utf8');
  }
  return Buffer.alloc(0);
}

function keccak256(input) {
  return Buffer.from(keccak_256(Uint8Array.from(toBytes(input))));
}

function blake2b256(input) {
  return Buffer.from(blake2b(Uint8Array.from(toBytes(input)), { dkLen: 32 }));
}

function functionSelector(signature) {
  return `0x${keccak256(Buffer.from(signature, 'utf8')).subarray(0, 4).toString('hex')}`;
}

const SELECTOR_ERC20_BALANCE_OF = functionSelector('balanceOf(address)');
const SELECTOR_ERC20_ALLOWANCE = functionSelector('allowance(address,address)');
const SELECTOR_ERC20_APPROVE = functionSelector('approve(address,uint256)');
const SELECTOR_ERC20_TRANSFER = functionSelector('transfer(address,uint256)');
const SELECTOR_WETH_DEPOSIT = functionSelector('deposit()');
const SELECTOR_WETH_WITHDRAW = functionSelector('withdraw(uint256)');
const SELECTOR_UNIV3_QUOTE_SINGLE = functionSelector('quoteExactInputSingle((address,address,uint256,uint24,uint160))');
const SELECTOR_UNIV3_EXACT_INPUT_SINGLE = functionSelector('exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))');
const SELECTOR_UNIV2_GET_AMOUNTS_OUT = functionSelector('getAmountsOut(uint256,address[])');
const SELECTOR_UNIV2_SWAP_EXACT_TOKENS_FOR_TOKENS = functionSelector('swapExactTokensForTokens(uint256,uint256,address[],address,uint256)');
const SELECTOR_UNIV2_SWAP_EXACT_ETH_FOR_TOKENS = functionSelector('swapExactETHForTokens(uint256,address[],address,uint256)');
const SELECTOR_UNIV2_SWAP_EXACT_TOKENS_FOR_ETH = functionSelector('swapExactTokensForETH(uint256,uint256,address[],address,uint256)');

// ---------------------------------------------------------------------------
// 1. EVM / XDC Address Normalization, EIP-55 Checksum & Key Derivation
// ---------------------------------------------------------------------------

function normalizeEvmAddressHex(address) {
  const raw = String(address || '').trim();
  const stripped = raw.replace(/^(0x|xdc)/i, '');
  if (!/^[0-9a-fA-F]{40}$/.test(stripped)) {
    throw new Error(`Invalid EVM/XDC address: ${address}`);
  }
  return `0x${stripped.toLowerCase()}`;
}

function isValidEvmAddress(address) {
  try {
    normalizeEvmAddressHex(address);
    return true;
  } catch {
    return false;
  }
}

function toChecksumEvmAddress(address) {
  const lower = normalizeEvmAddressHex(address).slice(2);
  const hashHex = keccak256(Buffer.from(lower, 'ascii')).toString('hex');
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    const ch = lower[i];
    if (ch >= 'a' && ch <= 'f' && parseInt(hashHex[i], 16) >= 8) {
      out += ch.toUpperCase();
    } else {
      out += ch;
    }
  }
  return out;
}

function formatXdcAddress(address) {
  return `xdc${normalizeEvmAddressHex(address).slice(2)}`;
}

function addressFromUncompressedPub65(pub65) {
  const b = Buffer.isBuffer(pub65) ? pub65 : Buffer.from(pub65);
  if (b.length !== 65 || b[0] !== 0x04) {
    throw new Error(`Expected 65-byte uncompressed secp256k1 public key (got ${b.length})`);
  }
  const addr20 = keccak256(b.subarray(1)).subarray(12, 32);
  return toChecksumEvmAddress(`0x${addr20.toString('hex')}`);
}

function deriveEvmWalletFromPrivKey(privKey32) {
  const priv = Buffer.isBuffer(privKey32)
    ? privKey32
    : privKey32 instanceof Uint8Array
      ? Buffer.from(privKey32)
      : Buffer.from(String(privKey32 || '').trim().replace(/^0x/i, ''), 'hex');
  if (priv.length !== 32) {
    throw new Error(`EVM private key must be 32 bytes (got ${priv.length})`);
  }
  const pub65 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), false));
  const pub33 = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(priv), true));
  const address = addressFromUncompressedPub65(pub65);
  return {
    privKey32: priv,
    privKeyHex: priv.toString('hex'),
    pubKeyCompressedHex: pub33.toString('hex'),
    pubKeyUncompressedHex: pub65.toString('hex'),
    address,
    addressLower: address.toLowerCase(),
    xdcAddress: formatXdcAddress(address),
  };
}

// ---------------------------------------------------------------------------
// 2. Canonical RLP Encoder & Decoder
// ---------------------------------------------------------------------------

function intToMinimalBytes(val) {
  if (val === null || val === undefined || val === '' || val === '0x') return Buffer.alloc(0);
  const bi = typeof val === 'bigint'
    ? val
    : typeof val === 'number'
      ? BigInt(val)
      : BigInt(String(val).trim());
  if (bi < 0n) throw new RangeError(`RLP integer cannot be negative: ${bi}`);
  if (bi === 0n) return Buffer.alloc(0);
  let hex = bi.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  return Buffer.from(hex, 'hex');
}

function bytesToBigInt(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf || []);
  if (b.length === 0) return 0n;
  return BigInt(`0x${b.toString('hex')}`);
}

function encodeRlpLength(len, offset) {
  if (len <= 55) return Buffer.from([offset + len]);
  const lenBytes = intToMinimalBytes(BigInt(len));
  return Buffer.concat([Buffer.from([offset + 55 + lenBytes.length]), lenBytes]);
}

function rlpEncode(item) {
  if (Array.isArray(item)) {
    const payload = Buffer.concat(item.map(rlpEncode));
    return Buffer.concat([encodeRlpLength(payload.length, 0xc0), payload]);
  }
  let bytes;
  if (item === null || item === undefined) {
    bytes = Buffer.alloc(0);
  } else if (typeof item === 'bigint' || typeof item === 'number') {
    bytes = intToMinimalBytes(item);
  } else if (Buffer.isBuffer(item) || item instanceof Uint8Array) {
    bytes = Buffer.from(item);
  } else if (typeof item === 'string') {
    bytes = toBytes(item);
  } else {
    throw new TypeError(`Unsupported RLP item type: ${typeof item}`);
  }
  if (bytes.length === 1 && bytes[0] < 0x80) {
    return bytes;
  }
  return Buffer.concat([encodeRlpLength(bytes.length, 0x80), bytes]);
}

function rlpDecodeAt(buf, offset = 0) {
  if (offset >= buf.length) throw new RangeError('Unexpected EOF in RLP');
  const prefix = buf[offset];
  if (prefix < 0x80) {
    return { value: Buffer.from([prefix]), nextOffset: offset + 1 };
  }
  if (prefix <= 0xb7) {
    const len = prefix - 0x80;
    const start = offset + 1;
    const end = start + len;
    if (end > buf.length) throw new RangeError('Truncated RLP short string');
    if (len === 1 && buf[start] < 0x80) throw new Error('Non-canonical RLP single byte');
    return { value: Buffer.from(buf.subarray(start, end)), nextOffset: end };
  }
  if (prefix <= 0xbf) {
    const lenOfLen = prefix - 0xb7;
    const lenBytes = buf.subarray(offset + 1, offset + 1 + lenOfLen);
    if (lenBytes.length === 0 || lenBytes[0] === 0) throw new Error('Non-canonical RLP string length');
    const len = Number(bytesToBigInt(lenBytes));
    if (len < 56) throw new Error('Non-canonical RLP long string length < 56');
    const start = offset + 1 + lenOfLen;
    const end = start + len;
    if (end > buf.length) throw new RangeError('Truncated RLP long string');
    return { value: Buffer.from(buf.subarray(start, end)), nextOffset: end };
  }
  if (prefix <= 0xf7) {
    const len = prefix - 0xc0;
    const end = offset + 1 + len;
    if (end > buf.length) throw new RangeError('Truncated RLP short list');
    const items = [];
    let cur = offset + 1;
    while (cur < end) {
      const dec = rlpDecodeAt(buf, cur);
      items.push(dec.value);
      cur = dec.nextOffset;
    }
    return { value: items, nextOffset: end };
  }
  const lenOfLen = prefix - 0xf7;
  const lenBytes = buf.subarray(offset + 1, offset + 1 + lenOfLen);
  if (lenBytes.length === 0 || lenBytes[0] === 0) throw new Error('Non-canonical RLP list length');
  const len = Number(bytesToBigInt(lenBytes));
  if (len < 56) throw new Error('Non-canonical RLP long list length < 56');
  const start = offset + 1 + lenOfLen;
  const end = start + len;
  if (end > buf.length) throw new RangeError('Truncated RLP long list');
  const items = [];
  let cur = start;
  while (cur < end) {
    const dec = rlpDecodeAt(buf, cur);
    items.push(dec.value);
    cur = dec.nextOffset;
  }
  return { value: items, nextOffset: end };
}

function rlpDecode(bufOrHex) {
  const buf = Buffer.isBuffer(bufOrHex) ? bufOrHex : toBytes(bufOrHex);
  const { value, nextOffset } = rlpDecodeAt(buf, 0);
  if (nextOffset !== buf.length) {
    throw new Error(`Trailing bytes in RLP payload (${buf.length - nextOffset} extra bytes)`);
  }
  return value;
}

// ---------------------------------------------------------------------------
// 3. EVM Transaction Signing (EIP-1559 Type 2 & EIP-155 Legacy Type 0)
// ---------------------------------------------------------------------------

function parseQuantityBigInt(val, defaultVal = 0n) {
  if (val === undefined || val === null || val === '') return defaultVal;
  if (typeof val === 'bigint') return val;
  if (typeof val === 'number') return BigInt(val);
  const s = String(val).trim();
  if (s === '0x' || s === '0X') return 0n;
  return BigInt(s);
}

function encodeAccessList(accessList = []) {
  if (!Array.isArray(accessList) || accessList.length === 0) return [];
  return accessList.map((entry) => {
    const addr = toBytes(normalizeEvmAddressHex(entry.address));
    const keys = (entry.storageKeys || []).map((k) => {
      const kb = toBytes(k);
      if (kb.length !== 32) throw new Error(`Invalid EIP-2930 storageKey length: ${kb.length}`);
      return kb;
    });
    return [addr, keys];
  });
}

function signEvmTransaction({
  chainId,
  nonce = 0n,
  to = null,
  value = 0n,
  data = '0x',
  gasLimit = 21000n,
  maxFeePerGas,
  maxPriorityFeePerGas,
  gasPrice,
  accessList = [],
  type,
  privKey32,
}) {
  const cid = parseQuantityBigInt(chainId);
  if (cid <= 0n) throw new Error(`Invalid EVM chainId: ${chainId}`);
  const wallet = deriveEvmWalletFromPrivKey(privKey32);
  const nVal = parseQuantityBigInt(nonce);
  const valBi = parseQuantityBigInt(value);
  const gasBi = parseQuantityBigInt(gasLimit);
  const toBytesBuf = to ? toBytes(normalizeEvmAddressHex(to)) : Buffer.alloc(0);
  const dataBuf = data ? toBytes(String(data).startsWith('0x') ? data : `0x${data}`) : Buffer.alloc(0);

  const txType = type !== undefined
    ? Number(type)
    : (maxFeePerGas !== undefined || maxPriorityFeePerGas !== undefined ? 2 : (gasPrice !== undefined ? 0 : 2));

  if (txType === 2) {
    const maxFee = parseQuantityBigInt(maxFeePerGas ?? gasPrice ?? 0n);
    const maxPrio = parseQuantityBigInt(maxPriorityFeePerGas ?? 0n);
    const encodedAL = encodeAccessList(accessList);
    const unsignedFields = [
      intToMinimalBytes(cid),
      intToMinimalBytes(nVal),
      intToMinimalBytes(maxPrio),
      intToMinimalBytes(maxFee),
      intToMinimalBytes(gasBi),
      toBytesBuf,
      intToMinimalBytes(valBi),
      dataBuf,
      encodedAL,
    ];
    const unsignedPayload = Buffer.concat([Buffer.from([0x02]), rlpEncode(unsignedFields)]);
    const signingHash = keccak256(unsignedPayload);
    const sig65 = secp256k1.sign(Uint8Array.from(signingHash), Uint8Array.from(wallet.privKey32), {
      prehash: false,
      lowS: true,
      format: 'recovered',
    });
    const yParity = sig65[0];
    const r = intToMinimalBytes(bytesToBigInt(sig65.subarray(1, 33)));
    const s = intToMinimalBytes(bytesToBigInt(sig65.subarray(33, 65)));
    const signedRaw = Buffer.concat([
      Buffer.from([0x02]),
      rlpEncode([...unsignedFields, intToMinimalBytes(BigInt(yParity)), r, s]),
    ]);
    const txHash = `0x${keccak256(signedRaw).toString('hex')}`;
    return {
      type: 2,
      chainId: Number(cid),
      from: wallet.address,
      to: to ? toChecksumEvmAddress(to) : null,
      nonce: nVal,
      value: valBi,
      gasLimit: gasBi,
      maxFeePerGas: maxFee,
      maxPriorityFeePerGas: maxPrio,
      yParity,
      rHex: `0x${Buffer.from(sig65.subarray(1, 33)).toString('hex')}`,
      sHex: `0x${Buffer.from(sig65.subarray(33, 65)).toString('hex')}`,
      raw: signedRaw,
      rawHex: `0x${signedRaw.toString('hex')}`,
      txHash,
    };
  }

  if (txType === 0) {
    const gp = parseQuantityBigInt(gasPrice ?? maxFeePerGas ?? 0n);
    const unsignedFields = [
      intToMinimalBytes(nVal),
      intToMinimalBytes(gp),
      intToMinimalBytes(gasBi),
      toBytesBuf,
      intToMinimalBytes(valBi),
      dataBuf,
      intToMinimalBytes(cid),
      Buffer.alloc(0),
      Buffer.alloc(0),
    ];
    const signingHash = keccak256(rlpEncode(unsignedFields));
    const sig65 = secp256k1.sign(Uint8Array.from(signingHash), Uint8Array.from(wallet.privKey32), {
      prehash: false,
      lowS: true,
      format: 'recovered',
    });
    const yParity = sig65[0];
    const v = cid * 2n + 35n + BigInt(yParity);
    const r = intToMinimalBytes(bytesToBigInt(sig65.subarray(1, 33)));
    const s = intToMinimalBytes(bytesToBigInt(sig65.subarray(33, 65)));
    const signedRaw = rlpEncode([
      intToMinimalBytes(nVal),
      intToMinimalBytes(gp),
      intToMinimalBytes(gasBi),
      toBytesBuf,
      intToMinimalBytes(valBi),
      dataBuf,
      intToMinimalBytes(v),
      r,
      s,
    ]);
    const txHash = `0x${keccak256(signedRaw).toString('hex')}`;
    return {
      type: 0,
      chainId: Number(cid),
      from: wallet.address,
      to: to ? toChecksumEvmAddress(to) : null,
      nonce: nVal,
      value: valBi,
      gasLimit: gasBi,
      gasPrice: gp,
      v,
      yParity,
      rHex: `0x${Buffer.from(sig65.subarray(1, 33)).toString('hex')}`,
      sHex: `0x${Buffer.from(sig65.subarray(33, 65)).toString('hex')}`,
      raw: signedRaw,
      rawHex: `0x${signedRaw.toString('hex')}`,
      txHash,
    };
  }

  throw new Error(`Unsupported EVM transaction type: ${txType}`);
}

function pad32(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (b.length > 32) throw new Error(`Scalar exceeds 32 bytes (${b.length})`);
  if (b.length === 32) return b;
  return Buffer.concat([Buffer.alloc(32 - b.length, 0), b]);
}

function recoverEvmSenderFromSig(signingHash, yParity, rBuf, sBuf) {
  if (yParity !== 0 && yParity !== 1) throw new Error(`Invalid EVM yParity: ${yParity}`);
  if (rBuf.length > 0 && rBuf[0] === 0) throw new Error('Non-canonical EVM signature r');
  if (sBuf.length > 0 && sBuf[0] === 0) throw new Error('Non-canonical EVM signature s');
  const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const SECP256K1_HALF_N = SECP256K1_N >> 1n;
  const rVal = bytesToBigInt(rBuf);
  const sVal = bytesToBigInt(sBuf);
  if (rVal <= 0n || rVal >= SECP256K1_N) throw new Error('EVM signature r out of range');
  if (sVal <= 0n || sVal > SECP256K1_HALF_N) throw new Error('EVM signature violates EIP-2 low-S');
  const recSig = new Uint8Array(65);
  recSig[0] = Number(yParity);
  recSig.set(pad32(rBuf), 1);
  recSig.set(pad32(sBuf), 33);
  const pubCompressed = secp256k1.recoverPublicKey(recSig, Uint8Array.from(signingHash), { prehash: false });
  const pubUncompressed = secp256k1.Point.fromBytes(pubCompressed).toBytes(false);
  return addressFromUncompressedPub65(pubUncompressed);
}

function verifySignedEvmTransaction(rawHexOrBuf) {
  const raw = Buffer.isBuffer(rawHexOrBuf) ? rawHexOrBuf : toBytes(rawHexOrBuf);
  if (raw.length < 10) throw new Error('EVM raw transaction too short');
  const txHash = `0x${keccak256(raw).toString('hex')}`;

  if (raw[0] === 0x02) {
    const items = rlpDecode(raw.subarray(1));
    if (!Array.isArray(items) || items.length !== 12) {
      throw new Error(`Invalid EIP-1559 Type 2 RLP field count: ${items?.length}`);
    }
    const [cidB, nonceB, maxPrioB, maxFeeB, gasB, toB, valB, dataB, accessList, yParityB, rB, sB] = items;
    const unsignedPayload = Buffer.concat([
      Buffer.from([0x02]),
      rlpEncode([cidB, nonceB, maxPrioB, maxFeeB, gasB, toB, valB, dataB, accessList]),
    ]);
    const signingHash = keccak256(unsignedPayload);
    const yParity = Number(bytesToBigInt(yParityB));
    const from = recoverEvmSenderFromSig(signingHash, yParity, rB, sB);
    return {
      ok: true,
      type: 2,
      chainId: Number(bytesToBigInt(cidB)),
      nonce: bytesToBigInt(nonceB),
      maxPriorityFeePerGas: bytesToBigInt(maxPrioB),
      maxFeePerGas: bytesToBigInt(maxFeeB),
      gasLimit: bytesToBigInt(gasB),
      to: toB.length === 20 ? toChecksumEvmAddress(`0x${toB.toString('hex')}`) : null,
      value: bytesToBigInt(valB),
      dataHex: `0x${dataB.toString('hex')}`,
      yParity,
      from,
      txHash,
    };
  }

  const items = rlpDecode(raw);
  if (!Array.isArray(items) || items.length !== 9) {
    throw new Error(`Invalid Legacy Type 0 RLP field count: ${items?.length}`);
  }
  const [nonceB, gasPriceB, gasB, toB, valB, dataB, vB, rB, sB] = items;
  const v = bytesToBigInt(vB);
  let chainId = 0n;
  let yParity = 0;
  let unsignedFields;
  if (v === 27n || v === 28n) {
    yParity = Number(v - 27n);
    unsignedFields = [nonceB, gasPriceB, gasB, toB, valB, dataB];
  } else if (v >= 35n) {
    chainId = (v - 35n) / 2n;
    yParity = Number((v - 35n) % 2n);
    unsignedFields = [nonceB, gasPriceB, gasB, toB, valB, dataB, intToMinimalBytes(chainId), Buffer.alloc(0), Buffer.alloc(0)];
  } else {
    throw new Error(`Unsupported legacy EVM v value: ${v}`);
  }
  const signingHash = keccak256(rlpEncode(unsignedFields));
  const from = recoverEvmSenderFromSig(signingHash, yParity, rB, sB);
  return {
    ok: true,
    type: 0,
    chainId: Number(chainId),
    nonce: bytesToBigInt(nonceB),
    gasPrice: bytesToBigInt(gasPriceB),
    gasLimit: bytesToBigInt(gasB),
    to: toB.length === 20 ? toChecksumEvmAddress(`0x${toB.toString('hex')}`) : null,
    value: bytesToBigInt(valB),
    dataHex: `0x${dataB.toString('hex')}`,
    v,
    yParity,
    from,
    txHash,
  };
}

// ---------------------------------------------------------------------------
// 4. VeChain Thor Clause Transaction Signer & Verifier (BLAKE2b-256 + secp256k1)
// ---------------------------------------------------------------------------

function signVechainThorTransaction({
  chainTag = 0x4a,
  blockRef = '0x0000000000000000',
  expiration = 32,
  clauses = [],
  gasPriceCoef = 0,
  gas = 21000,
  dependsOn = null,
  nonce = 1n,
  reserved = [],
  privKey32,
}) {
  if (!Array.isArray(clauses) || clauses.length === 0) {
    throw new Error('VeChain Thor transaction requires at least 1 clause');
  }
  const wallet = deriveEvmWalletFromPrivKey(privKey32);
  const blockRefBuf = toBytes(blockRef);
  if (blockRefBuf.length !== 8) {
    throw new Error(`VeChain blockRef must be 8 bytes (got ${blockRefBuf.length})`);
  }
  const encodedClauses = clauses.map((c) => [
    c.to ? toBytes(normalizeEvmAddressHex(c.to)) : Buffer.alloc(0),
    intToMinimalBytes(parseQuantityBigInt(c.value ?? 0n)),
    c.data ? toBytes(String(c.data).startsWith('0x') ? c.data : `0x${c.data}`) : Buffer.alloc(0),
  ]);
  const dependsBuf = dependsOn ? toBytes(dependsOn) : Buffer.alloc(0);

  const unsignedFields = [
    intToMinimalBytes(BigInt(Number(chainTag) & 0xff)),
    blockRefBuf,
    intToMinimalBytes(BigInt(expiration)),
    encodedClauses,
    intToMinimalBytes(BigInt(gasPriceCoef)),
    intToMinimalBytes(BigInt(gas)),
    dependsBuf,
    intToMinimalBytes(parseQuantityBigInt(nonce)),
    reserved,
  ];
  const signingHash = blake2b256(rlpEncode(unsignedFields));
  const sig65Rec = secp256k1.sign(Uint8Array.from(signingHash), Uint8Array.from(wallet.privKey32), {
    prehash: false,
    lowS: true,
    format: 'recovered',
  });
  // VeChain signature wire layout is r(32) || s(32) || v(1)
  const sig65Rsv = Buffer.concat([
    Buffer.from(sig65Rec.subarray(1, 33)),
    Buffer.from(sig65Rec.subarray(33, 65)),
    Buffer.from([sig65Rec[0]]),
  ]);
  const signedRaw = rlpEncode([...unsignedFields, sig65Rsv]);
  const originBytes20 = toBytes(wallet.addressLower);
  const txHash = `0x${blake2b256(Buffer.concat([signingHash, originBytes20])).toString('hex')}`;
  return {
    chainTag: Number(chainTag) & 0xff,
    from: wallet.address,
    signingHashHex: `0x${signingHash.toString('hex')}`,
    signatureHex: `0x${sig65Rsv.toString('hex')}`,
    raw: signedRaw,
    rawHex: `0x${signedRaw.toString('hex')}`,
    txHash,
  };
}

function verifyVechainThorTransaction(rawHexOrBuf) {
  const raw = Buffer.isBuffer(rawHexOrBuf) ? rawHexOrBuf : toBytes(rawHexOrBuf);
  const items = rlpDecode(raw);
  if (!Array.isArray(items) || items.length !== 10) {
    throw new Error(`Invalid VeChain Thor RLP field count: ${items?.length}`);
  }
  const unsignedFields = items.slice(0, 9);
  const sig65Rsv = items[9];
  if (!Buffer.isBuffer(sig65Rsv) || sig65Rsv.length !== 65) {
    throw new Error(`Invalid VeChain Thor signature length: ${sig65Rsv?.length}`);
  }
  const signingHash = blake2b256(rlpEncode(unsignedFields));
  const r = intToMinimalBytes(bytesToBigInt(sig65Rsv.subarray(0, 32)));
  const s = intToMinimalBytes(bytesToBigInt(sig65Rsv.subarray(32, 64)));
  const yParity = sig65Rsv[64];
  const from = recoverEvmSenderFromSig(signingHash, yParity, r, s);
  const txHash = `0x${blake2b256(Buffer.concat([signingHash, toBytes(from.toLowerCase())])).toString('hex')}`;
  return {
    ok: true,
    chainTag: Number(bytesToBigInt(unsignedFields[0])),
    blockRef: `0x${unsignedFields[1].toString('hex')}`,
    expiration: Number(bytesToBigInt(unsignedFields[2])),
    gas: bytesToBigInt(unsignedFields[5]),
    nonce: bytesToBigInt(unsignedFields[7]),
    from,
    txHash,
  };
}

// ---------------------------------------------------------------------------
// 5. ERC-20 & Uniswap V2 / V3 ABI Encoders & Decoders
// ---------------------------------------------------------------------------

function abiWordAddress(addr) {
  return normalizeEvmAddressHex(addr).slice(2).padStart(64, '0');
}

function abiWordUint256(val) {
  const bi = parseQuantityBigInt(val);
  if (bi < 0n || bi >= (1n << 256n)) throw new RangeError(`uint256 out of range: ${bi}`);
  return bi.toString(16).padStart(64, '0');
}

function decodeUint256Hex(hexStr, wordIndex = 0) {
  const clean = String(hexStr || '').trim().replace(/^0x/i, '');
  if (clean.length < (wordIndex + 1) * 64) return 0n;
  return BigInt(`0x${clean.slice(wordIndex * 64, (wordIndex + 1) * 64)}`);
}

function encodeErc20BalanceOf(ownerAddr) {
  return `${SELECTOR_ERC20_BALANCE_OF}${abiWordAddress(ownerAddr)}`;
}

function encodeErc20Allowance(ownerAddr, spenderAddr) {
  return `${SELECTOR_ERC20_ALLOWANCE}${abiWordAddress(ownerAddr)}${abiWordAddress(spenderAddr)}`;
}

function encodeErc20Approve(spenderAddr, amountAtomic) {
  return `${SELECTOR_ERC20_APPROVE}${abiWordAddress(spenderAddr)}${abiWordUint256(amountAtomic)}`;
}

function encodeErc20Transfer(toAddr, amountAtomic) {
  return `${SELECTOR_ERC20_TRANSFER}${abiWordAddress(toAddr)}${abiWordUint256(amountAtomic)}`;
}

function encodeWethDeposit() {
  return SELECTOR_WETH_DEPOSIT;
}

function encodeWethWithdraw(amountAtomic) {
  return `${SELECTOR_WETH_WITHDRAW}${abiWordUint256(amountAtomic)}`;
}

function encodeUniswapV3QuoteExactInputSingle({
  tokenIn,
  tokenOut,
  amountIn,
  fee = 3000,
  sqrtPriceLimitX96 = 0n,
}) {
  return (
    SELECTOR_UNIV3_QUOTE_SINGLE +
    abiWordAddress(tokenIn) +
    abiWordAddress(tokenOut) +
    abiWordUint256(amountIn) +
    abiWordUint256(fee) +
    abiWordUint256(sqrtPriceLimitX96)
  );
}

function encodeUniswapV3ExactInputSingle({
  tokenIn,
  tokenOut,
  fee = 3000,
  recipient,
  amountIn,
  amountOutMinimum = 0n,
  sqrtPriceLimitX96 = 0n,
}) {
  return (
    SELECTOR_UNIV3_EXACT_INPUT_SINGLE +
    abiWordAddress(tokenIn) +
    abiWordAddress(tokenOut) +
    abiWordUint256(fee) +
    abiWordAddress(recipient) +
    abiWordUint256(amountIn) +
    abiWordUint256(amountOutMinimum) +
    abiWordUint256(sqrtPriceLimitX96)
  );
}

function encodeAddressArrayTail(path) {
  return abiWordUint256(path.length) + path.map(abiWordAddress).join('');
}

function encodeUniswapV2GetAmountsOut({ amountIn, path }) {
  if (!Array.isArray(path) || path.length < 2) throw new Error('Uniswap V2 path requires >= 2 addresses');
  return (
    SELECTOR_UNIV2_GET_AMOUNTS_OUT +
    abiWordUint256(amountIn) +
    abiWordUint256(64) + // offset to dynamic address[]
    encodeAddressArrayTail(path)
  );
}

function decodeUniswapV2AmountsOut(hexStr) {
  const clean = String(hexStr || '').trim().replace(/^0x/i, '');
  if (clean.length < 128) return [];
  const offsetBytes = Number(BigInt(`0x${clean.slice(0, 64)}`));
  const lenPos = offsetBytes * 2;
  if (clean.length < lenPos + 64) return [];
  const count = Number(BigInt(`0x${clean.slice(lenPos, lenPos + 64)}`));
  const out = [];
  for (let i = 0; i < count; i++) {
    const start = lenPos + 64 + i * 64;
    if (clean.length < start + 64) break;
    out.push(BigInt(`0x${clean.slice(start, start + 64)}`));
  }
  return out;
}

function encodeUniswapV2SwapExactTokensForTokens({ amountIn, amountOutMin, path, to, deadline }) {
  return (
    SELECTOR_UNIV2_SWAP_EXACT_TOKENS_FOR_TOKENS +
    abiWordUint256(amountIn) +
    abiWordUint256(amountOutMin) +
    abiWordUint256(160) + // 5 * 32
    abiWordAddress(to) +
    abiWordUint256(deadline) +
    encodeAddressArrayTail(path)
  );
}

function encodeUniswapV2SwapExactETHForTokens({ amountOutMin, path, to, deadline }) {
  return (
    SELECTOR_UNIV2_SWAP_EXACT_ETH_FOR_TOKENS +
    abiWordUint256(amountOutMin) +
    abiWordUint256(128) + // 4 * 32
    abiWordAddress(to) +
    abiWordUint256(deadline) +
    encodeAddressArrayTail(path)
  );
}

function encodeUniswapV2SwapExactTokensForETH({ amountIn, amountOutMin, path, to, deadline }) {
  return (
    SELECTOR_UNIV2_SWAP_EXACT_TOKENS_FOR_ETH +
    abiWordUint256(amountIn) +
    abiWordUint256(amountOutMin) +
    abiWordUint256(160) + // 5 * 32
    abiWordAddress(to) +
    abiWordUint256(deadline) +
    encodeAddressArrayTail(path)
  );
}

module.exports = {
  EVM_CHAIN_IDS,
  keccak256,
  blake2b256,
  functionSelector,
  normalizeEvmAddressHex,
  isValidEvmAddress,
  toChecksumEvmAddress,
  formatXdcAddress,
  deriveEvmWalletFromPrivKey,
  intToMinimalBytes,
  bytesToBigInt,
  rlpEncode,
  rlpDecode,
  signEvmTransaction,
  verifySignedEvmTransaction,
  signVechainThorTransaction,
  verifyVechainThorTransaction,
  abiWordAddress,
  abiWordUint256,
  decodeUint256Hex,
  encodeErc20BalanceOf,
  encodeErc20Allowance,
  encodeErc20Approve,
  encodeErc20Transfer,
  encodeWethDeposit,
  encodeWethWithdraw,
  encodeUniswapV3QuoteExactInputSingle,
  encodeUniswapV3ExactInputSingle,
  encodeUniswapV2GetAmountsOut,
  decodeUniswapV2AmountsOut,
  encodeUniswapV2SwapExactTokensForTokens,
  encodeUniswapV2SwapExactETHForTokens,
  encodeUniswapV2SwapExactTokensForETH,
};
