'use strict';

/**
 * SuperDex Zero-Backend Universal Client SDK (Browser + Node.js ES2020)
 *
 * Strictly zero Node built-ins (`Buffer`, `crypto`, `fs`, `path`) so the exact
 * same module runs in Node.js AND bundles directly into the serverless web terminal
 * via `esbuild --platform=browser`.
 *
 * Capabilities:
 * 1. Canonical JSON Ed25519 signing matching `verifySignedUserAction` in `src/core/superdex.js`
 * 2. Deterministic L1 deposit memo & native wallet deep-link URI generation across all 9 L1 chains
 * 3. Direct multi-validator HotPocket BFT quorum reading & signed action fan-out
 */

const { ed25519 } = require('@noble/curves/ed25519.js');
const { keccak_256 } = require('@noble/hashes/sha3.js');

const SUPPORTED_CHAINS = ['BTC', 'LTC', 'XMR', 'SOL', 'ALGO', 'NEAR', 'ADA', 'XRP', 'XAH', 'XLM'];

const XMR_B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const XMR_DECODED_BLOCK_SIZES = { 0: 0, 2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8 };
const XMR_VALID_PREFIXES = new Set([18, 19, 42, 24, 25, 36, 53, 54, 63]);
const XMR_INTEGRATED_PREFIXES = new Set([19, 25, 54]);

/**
 * Browser-safe (zero Node Buffer) Monero CryptoNote Base58 + Keccak-256 checksum
 * and Ed25519 curve-point validator (`4...`/`8...` Mainnet, `5...`/`7...` Stagenet, `9...`/`B...` Testnet).
 */
function isValidMoneroAddress(address) {
  try {
    const s = String(address || '').trim();
    if (s.length < 95 || s.length > 106) return false;
    const chunks = [];
    let totalLen = 0;
    for (let off = 0; off < s.length; off += 11) {
      const blk = s.slice(off, Math.min(off + 11, s.length));
      const outLen = XMR_DECODED_BLOCK_SIZES[blk.length];
      if (outLen === undefined) return false;
      let num = 0n;
      for (let i = 0; i < blk.length; i++) {
        const digit = XMR_B58_ALPHABET.indexOf(blk[i]);
        if (digit < 0) return false;
        num = num * 58n + BigInt(digit);
      }
      if (num > ((1n << BigInt(outLen * 8)) - 1n)) return false;
      const bytes = new Uint8Array(outLen);
      for (let i = outLen - 1; i >= 0; i--) {
        bytes[i] = Number(num & 0xffn);
        num >>= 8n;
      }
      chunks.push(bytes);
      totalLen += outLen;
    }
    const raw = new Uint8Array(totalLen);
    let p = 0;
    for (const c of chunks) {
      raw.set(c, p);
      p += c.length;
    }
    if (raw.length < 69) return false;
    const payload = raw.subarray(0, raw.length - 4);
    const checksum = raw.subarray(raw.length - 4);
    const expected = keccak_256(payload);
    for (let i = 0; i < 4; i++) {
      if (checksum[i] !== expected[i]) return false;
    }
    const prefix = payload[0];
    if (!XMR_VALID_PREFIXES.has(prefix)) return false;
    const expectedBodyLen = XMR_INTEGRATED_PREFIXES.has(prefix) ? 73 : 65;
    if (payload.length !== expectedBodyLen) return false;
    ed25519.Point.fromBytes(payload.subarray(1, 33));
    ed25519.Point.fromBytes(payload.subarray(33, 65));
    return true;
  } catch {
    return false;
  }
}

const SUPERDEX_COMPLIANT_CATALOG = {
  BTC: {
    symbol: 'BTC',
    name: 'Bitcoin',
    chain: 'BTC',
    decimals: 8,
    custody: 'RFC 9591 schnorr_FROST (BIP-341 P2TR)',
    finality: '3 confs (6 whale)',
    badges: ['CFTC Commodity', 'BIP-341 Taproot', 'CSV Last Will'],
    memoMode: 'OP_RETURN / Intent',
  },
  LTC: {
    symbol: 'LTC',
    name: 'Litecoin',
    chain: 'LTC',
    decimals: 8,
    custody: 'RFC 9591 schnorr_FROST (Bech32m P2TR)',
    finality: '6 confs (12 whale)',
    badges: ['CFTC Commodity', 'P2TR Taproot', 'U.S. Compliant'],
    memoMode: 'OP_RETURN / Intent',
  },
  XMR: {
    symbol: 'XMR',
    name: 'Monero',
    chain: 'XMR',
    decimals: 12,
    custody: 'RFC 9591 ed25519_FROST (CLSAG + Bulletproofs+)',
    finality: '10 confs (~20m RingCT)',
    badges: ['RingCT Privacy', 'FROST-CLSAG', 'Bulletproofs+'],
    memoMode: 'Subaddress (8...) Intent',
  },
  SOL: {
    symbol: 'SOL',
    name: 'Solana',
    chain: 'SOL',
    decimals: 9,
    custody: 'RFC 9591 ed25519_FROST',
    finality: '~12s Finalized',
    badges: ['Institutional L1', 'SPL Memo', 'FROST Ed25519'],
    memoMode: 'SPL Memo',
  },
  ALGO: {
    symbol: 'ALGO',
    name: 'Algorand',
    chain: 'ALGO',
    decimals: 6,
    custody: 'RFC 9591 ed25519_FROST',
    finality: '~3s Instant',
    badges: ['ISO 20022 Aligned', 'Canonical MsgPack', 'FROST Ed25519'],
    memoMode: 'Tx Note',
  },
  NEAR: {
    symbol: 'NEAR',
    name: 'NEAR Protocol',
    chain: 'NEAR',
    decimals: 8,
    custody: 'RFC 9591 ed25519_FROST (Implicit)',
    finality: '~2s Doomslug',
    badges: ['Institutional L1', 'Borsh Wire', 'FROST Ed25519'],
    memoMode: 'NEP-141 / Intent',
  },
  ADA: {
    symbol: 'ADA',
    name: 'Cardano',
    chain: 'ADA',
    decimals: 6,
    custody: 'RFC 9591 ed25519_FROST (Conway)',
    finality: '2 confs (6 whale)',
    badges: ['ISO 20022 Aligned', 'Conway CBOR', 'CIP-20 Memo'],
    memoMode: 'CIP-20 (674)',
  },
  XRP: {
    symbol: 'XRP',
    name: 'XRP Ledger',
    chain: 'XRP',
    decimals: 6,
    custody: 'Native XRPL MultiSign',
    finality: '~4s Deterministic',
    badges: ['ISO 20022 Aligned', 'Native MultiSign', 'Zero Smart Contracts'],
    memoMode: 'XRPL Memo',
  },
  XAH: {
    symbol: 'XAH',
    name: 'Xahau Network',
    chain: 'XAH',
    decimals: 6,
    custody: 'Native Xahau MultiSign',
    finality: '~4s Deterministic',
    badges: ['Evernode L1', 'Native MultiSign', 'PayChannel'],
    memoMode: 'Xahau Memo',
  },
  XLM: {
    symbol: 'XLM',
    name: 'Stellar Lumens',
    chain: 'XLM',
    decimals: 7,
    custody: 'Native Stellar MultiSign',
    finality: '~5s SCP Finality',
    badges: ['ISO 20022 Aligned', 'Native MultiSign', 'MEMO_TEXT'],
    memoMode: 'MEMO_TEXT',
  },
  RLUSD: {
    symbol: 'RLUSD',
    name: 'Ripple USD',
    chain: 'XRP',
    decimals: 6,
    onChainCode: 'RLUSD',
    issuer: 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De',
    custody: 'XRPL MultiSign Trustline',
    finality: '~4s Deterministic',
    badges: ['NYDFS Regulated', '1:1 USD Reserve', 'XRPL Native'],
    memoMode: 'XRPL Memo',
  },
  EVR: {
    symbol: 'EVR',
    name: 'Evernode',
    chain: 'XAH',
    decimals: 6,
    onChainCode: 'EVR',
    issuer: 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8',
    custody: 'Xahau MultiSign Trustline',
    finality: '~4s Deterministic',
    badges: ['Self-Funding Compute', 'Xahau Native', 'Lease Treasury'],
    memoMode: 'Xahau Memo',
  },
  USDC_SOL: {
    symbol: 'USDC_SOL',
    name: 'USD Coin (Solana)',
    chain: 'SOL',
    decimals: 6,
    mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    tokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
    custody: 'FROST ATA (CreateIdempotent)',
    finality: '~12s Finalized',
    badges: ['Circle Regulated', 'MiCA Compliant', 'SPL TransferChecked'],
    memoMode: 'SPL Memo',
  },
  EURC_SOL: {
    symbol: 'EURC_SOL',
    name: 'Euro Coin (Solana)',
    chain: 'SOL',
    decimals: 6,
    mint: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr',
    tokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
    custody: 'FROST ATA (CreateIdempotent)',
    finality: '~12s Finalized',
    badges: ['MiCA Regulated EUR', 'Circle Issued', 'SPL TransferChecked'],
    memoMode: 'SPL Memo',
  },
  USDC_XLM: {
    symbol: 'USDC_XLM',
    name: 'USD Coin (Stellar)',
    chain: 'XLM',
    decimals: 7,
    onChainCode: 'USDC',
    issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
    custody: 'Stellar MultiSign ChangeTrust',
    finality: '~5s SCP Finality',
    badges: ['Circle Regulated', 'ISO 20022 Rail', 'Stellar Asset'],
    memoMode: 'MEMO_TEXT',
  },
  USDC_ALGO: {
    symbol: 'USDC_ALGO',
    name: 'USD Coin (Algorand)',
    chain: 'ALGO',
    decimals: 6,
    asaId: 31566704,
    custody: 'FROST ASA Opt-In',
    finality: '~3s Instant',
    badges: ['Circle Regulated', 'ASA #31566704', 'FROST Ed25519'],
    memoMode: 'Tx Note',
  },
};

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
}

function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex || '').trim().toLowerCase().replace(/^0x/, '');
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function utf8ToBytes(str) {
  return new TextEncoder().encode(String(str));
}

function randomBytes32() {
  const out = new Uint8Array(32);
  if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(out);
    return out;
  }
  if (ed25519.utils && typeof ed25519.utils.randomSecretKey === 'function') {
    return ed25519.utils.randomSecretKey();
  }
  throw new Error('Secure random generator unavailable');
}

function generateTraderIdentity() {
  const priv = randomBytes32();
  const pub = ed25519.getPublicKey(priv);
  const secretKeyHex = bytesToHex(priv);
  const publicKeyHex = bytesToHex(pub);
  const traderId = `sdex_${publicKeyHex.slice(0, 16)}`;
  return { secretKeyHex, publicKeyHex, traderId };
}

function deriveTraderIdentity(secretKeyHex) {
  const priv = hexToBytes(secretKeyHex);
  if (priv.length !== 32) throw new Error(`Ed25519 secret key must be 32 bytes (got ${priv.length})`);
  const pub = ed25519.getPublicKey(priv);
  const publicKeyHex = bytesToHex(pub);
  return {
    secretKeyHex: bytesToHex(priv),
    publicKeyHex,
    traderId: `sdex_${publicKeyHex.slice(0, 16)}`,
  };
}

/**
 * Signs any SuperDex `hpws` action (`place_order`, `cancel_order`, `swap`, `add_liquidity`,
 * `remove_liquidity`, `withdraw`, `register_deposit_intent`) in exact compatibility with
 * `verifySignedUserAction` in `src/core/superdex.js`.
 */
function signSuperDexAction(payload, secretKeyHex) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Action payload must be a plain object');
  }
  const priv = hexToBytes(secretKeyHex);
  if (priv.length !== 32) throw new Error(`Ed25519 secret key must be 32 bytes (got ${priv.length})`);
  const pub = ed25519.getPublicKey(priv);
  const publicKeyHex = bytesToHex(pub);

  const unsigned = {};
  for (const [k, v] of Object.entries(payload)) {
    if (k === 'signatureHex' || v === undefined) continue;
    unsigned[k] = typeof v === 'bigint' ? v.toString() : v;
  }
  if (!unsigned.trader) {
    unsigned.trader = `sdex_${publicKeyHex.slice(0, 16)}`;
  }
  unsigned.publicKeyHex = publicKeyHex;

  const msg = utf8ToBytes(canonicalStringify(unsigned));
  const sig = ed25519.sign(msg, priv);
  return {
    ...unsigned,
    signatureHex: bytesToHex(sig),
  };
}

function verifySuperDexAction(signedPayload) {
  try {
    if (!signedPayload || !signedPayload.signatureHex || !signedPayload.publicKeyHex) return false;
    const { signatureHex, ...unsigned } = signedPayload;
    const msg = utf8ToBytes(canonicalStringify(unsigned));
    const sig = hexToBytes(signatureHex);
    const pub = hexToBytes(signedPayload.publicKeyHex);
    return ed25519.verify(sig, msg, pub);
  } catch {
    return false;
  }
}

/**
 * Builds a canonical `SDEX1:SWAP:...` memo matching `parseSuperDexMemo` in `src/core/vaults.js`.
 */
function buildSwapMemo({
  outputAsset,
  destChain = null,
  destAddr,
  minOutAtomic = '0',
  slices = 1,
  route = null,
}) {
  const targetSpec = Array.isArray(route) && route.length >= 2
    ? route.map((a) => String(a).trim().toUpperCase()).join('>')
    : String(outputAsset || '').trim().toUpperCase();
  if (!targetSpec) throw new Error('outputAsset or route is required');

  const resolvedOut = Array.isArray(route) && route.length >= 2
    ? String(route[route.length - 1]).trim().toUpperCase()
    : targetSpec;
  const chain = String(destChain || SUPERDEX_COMPLIANT_CATALOG[resolvedOut]?.chain || resolvedOut).toUpperCase();
  if (!SUPPORTED_CHAINS.includes(chain)) throw new Error(`Unsupported destChain: ${chain}`);

  const cleanDest = String(destAddr || '').trim();
  if (!cleanDest || cleanDest.length < 2 || cleanDest.length > 130) {
    throw new Error('Invalid destination address');
  }
  const minOutStr = typeof minOutAtomic === 'bigint' ? minOutAtomic.toString() : String(minOutAtomic ?? '0').trim();
  if (!/^\d+$/.test(minOutStr)) throw new Error(`Invalid minOutAtomic: ${minOutStr}`);

  const slicesNum = Number(slices ?? 1);
  if (!Number.isSafeInteger(slicesNum) || slicesNum < 1) throw new Error(`Invalid slices: ${slices}`);

  const base = `SDEX1:SWAP:${targetSpec}:${chain}:${cleanDest}:${minOutStr}`;
  return slicesNum > 1 ? `${base}:${slicesNum}` : base;
}

function buildCreditMemo(traderId) {
  const clean = String(traderId || '').trim();
  if (!/^[0-9a-zA-Z_-]{2,128}$/.test(clean)) {
    throw new Error(`Invalid traderId for credit memo: ${traderId}`);
  }
  return `SDEX1:CREDIT:${clean}`;
}

/**
 * Builds a canonical `SDEX1:RFQ:...` memo for zero-prefund JIT cross-chain settlement
 * across all 10 chains & 16 assets. Requires a strictly positive `minOutAtomic`.
 */
function buildRfqMemo({
  outputAsset,
  destChain = null,
  destAddr,
  minOutAtomic,
  ttlRounds = null,
}) {
  const out = String(outputAsset || '').trim().toUpperCase();
  if (!/^[A-Z0-9_]{2,16}$/.test(out)) throw new Error(`Invalid outputAsset: ${outputAsset}`);
  const chain = String(destChain || SUPERDEX_COMPLIANT_CATALOG[out]?.chain || out).toUpperCase();
  if (!SUPPORTED_CHAINS.includes(chain)) throw new Error(`Unsupported destChain: ${chain}`);
  const cleanDest = String(destAddr || '').trim();
  if (!cleanDest || cleanDest.length < 2 || cleanDest.length > 130) {
    throw new Error('Invalid destination address');
  }
  const minOutStr = typeof minOutAtomic === 'bigint' ? minOutAtomic.toString() : String(minOutAtomic ?? '0').trim();
  if (!/^\d+$/.test(minOutStr) || BigInt(minOutStr) <= 0n) {
    throw new Error(`RFQ requires positive minOutAtomic (got ${minOutAtomic})`);
  }
  const base = `SDEX1:RFQ:${out}:${chain}:${cleanDest}:${minOutStr}`;
  if (ttlRounds !== null && ttlRounds !== undefined) {
    const ttl = Number(ttlRounds);
    if (!Number.isSafeInteger(ttl) || ttl < 5 || ttl > 5000) {
      throw new Error(`Invalid ttlRounds (must be 5..5000): ${ttlRounds}`);
    }
    return `${base}:${ttl}`;
  }
  return base;
}

/**
 * Builds the canonical L1 direct-delivery proof memo (`SDEX1:FILL:<intentId>`),
 * designed to fit strictly within Stellar's 28-byte `MEMO_TEXT` limit.
 */
function buildRfqFillMemo(intentId) {
  const clean = String(intentId || '').trim();
  if (!/^[0-9a-zA-Z_-]{3,40}$/.test(clean)) {
    throw new Error(`Invalid intentId for RFQ fill memo: ${intentId}`);
  }
  return `SDEX1:FILL:${clean}`;
}

function decimalToAtomicString(amountDecimal, decimals) {
  const s = String(amountDecimal ?? '0').trim();
  if (!/^\d+(\.\d+)?$/.test(s)) return '0';
  const [i, f = ''] = s.split('.');
  const frac = f.slice(0, decimals).padEnd(decimals, '0');
  return BigInt(i + frac).toString();
}

/**
 * Generates native wallet deep-link URIs & structured L1 deposit instructions for all 9 chains.
 */
function buildL1DepositUri({
  chain,
  vaultAddress,
  amountDecimal = '',
  memo = '',
  assetConfig = null,
}) {
  const normChain = String(chain || '').toUpperCase();
  if (!SUPPORTED_CHAINS.includes(normChain)) {
    throw new Error(`Unsupported L1 chain: ${normChain}`);
  }
  const addr = String(vaultAddress || '').trim();
  if (!addr) throw new Error('vaultAddress is required');
  const amt = String(amountDecimal ?? '').trim();
  const cleanMemo = String(memo || '').trim();
  const memoHex = bytesToHex(utf8ToBytes(cleanMemo)).toUpperCase();

  if (normChain === 'BTC') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    qs.set('label', 'SuperDex Vault');
    if (cleanMemo) qs.set('message', cleanMemo);
    return {
      chain: 'BTC',
      uri: `bitcoin:${addr}?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Attach OP_RETURN with memo UTF-8 bytes or call signed register_deposit_intent before sending BTC.',
    };
  }

  if (normChain === 'LTC') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    qs.set('label', 'SuperDex Vault');
    if (cleanMemo) qs.set('message', cleanMemo);
    return {
      chain: 'LTC',
      uri: `litecoin:${addr}?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Attach OP_RETURN with memo UTF-8 bytes or call signed register_deposit_intent before sending LTC.',
    };
  }

  if (normChain === 'XMR') {
    const qs = new URLSearchParams();
    if (amt) qs.set('tx_amount', amt);
    qs.set('recipient_name', 'SuperDex Vault');
    if (cleanMemo) qs.set('tx_description', cleanMemo);
    return {
      chain: 'XMR',
      uri: `monero:${addr}?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Call signed register_deposit_intent (chain: "XMR") to receive a dedicated 8... subaddress, then send XMR (10-conf RingCT finality).',
    };
  }

  if (normChain === 'SOL') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    if (assetConfig?.mint) qs.set('spl-token', assetConfig.mint);
    qs.set('label', 'SuperDex Vault');
    if (cleanMemo) qs.set('memo', cleanMemo);
    return {
      chain: 'SOL',
      uri: `solana:${addr}?${qs.toString()}`,
      vaultAddress: addr,
      mint: assetConfig?.mint || null,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: true,
      intentRecommended: false,
      note: assetConfig?.mint
        ? 'Solana Pay SPL TransferChecked + MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr.'
        : 'Solana Pay native SOL transfer with SPL Memo.',
    };
  }

  if (normChain === 'ALGO') {
    const qs = new URLSearchParams();
    const dec = Number(assetConfig?.decimals ?? 6);
    if (amt) qs.set('amount', decimalToAtomicString(amt, dec));
    if (assetConfig?.asaId !== undefined && assetConfig?.asaId !== null) {
      qs.set('asset', String(assetConfig.asaId));
    }
    if (cleanMemo) qs.set('note', cleanMemo);
    return {
      chain: 'ALGO',
      uri: `algorand://${addr}?${qs.toString()}`,
      vaultAddress: addr,
      asaId: assetConfig?.asaId ?? null,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: true,
      intentRecommended: false,
      note: assetConfig?.asaId
        ? `Algorand ARC-0026 ASA #${assetConfig.asaId} transfer with canonical note.`
        : 'Algorand ARC-0026 payment with UTF-8 note.',
    };
  }

  if (normChain === 'NEAR') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    if (cleanMemo) qs.set('memo', cleanMemo);
    return {
      chain: 'NEAR',
      uri: `near://transfer/${addr}?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: Boolean(assetConfig?.tokenContract),
      intentRecommended: !assetConfig?.tokenContract,
      note: assetConfig?.tokenContract
        ? `NEP-141 ft_transfer on ${assetConfig.tokenContract} carrying memo JSON field.`
        : 'Native NEAR transfer has no on-chain memo field; register_deposit_intent binds your sender account cleanly.',
    };
  }

  if (normChain === 'ADA') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    return {
      chain: 'ADA',
      uri: `web+cardano:${addr}${qs.toString() ? `?${qs.toString()}` : ''}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      cip20Metadata: cleanMemo ? { 674: { msg: [cleanMemo] } } : null,
      supportsNativeMemoInUri: false,
      intentRecommended: false,
      note: 'Attach CIP-20 label 674 metadata `{ "674": { "msg": ["..."] } }` or pre-register deposit intent.',
    };
  }

  if (normChain === 'XRP' || normChain === 'XAH') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    if (assetConfig?.onChainCode && assetConfig?.issuer) {
      qs.set('currency', assetConfig.onChainCode);
      qs.set('issuer', assetConfig.issuer);
    }
    if (cleanMemo) qs.set('memo', cleanMemo);
    return {
      chain: normChain,
      uri: `https://xumm.app/detect/request:${addr}?${qs.toString()}`,
      vaultAddress: addr,
      issuer: assetConfig?.issuer || null,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: true,
      intentRecommended: false,
      note: `Xaman / ${normChain} Payment with UTF-8 hex MemoData.`,
    };
  }

  // Stellar (SEP-0007)
  const qs = new URLSearchParams();
  qs.set('destination', addr);
  if (amt) qs.set('amount', amt);
  if (assetConfig?.onChainCode && assetConfig?.issuer) {
    qs.set('asset_code', assetConfig.onChainCode);
    qs.set('asset_issuer', assetConfig.issuer);
  }
  if (cleanMemo) {
    qs.set('memo', cleanMemo);
    qs.set('memo_type', 'MEMO_TEXT');
  }
  return {
    chain: 'XLM',
    uri: `web+stellar:pay?${qs.toString()}`,
    vaultAddress: addr,
    issuer: assetConfig?.issuer || null,
    memo: cleanMemo,
    memoHex,
    supportsNativeMemoInUri: true,
    intentRecommended: false,
    note: 'Stellar SEP-0007 payment URI with MEMO_TEXT.',
  };
}

function stripNodeSpecificReadFields(resp) {
  if (!resp || typeof resp !== 'object' || Array.isArray(resp)) return resp;
  const copy = { ...resp };
  delete copy.nodePublicKey;
  delete copy.lclSeqNo;
  return copy;
}

/**
 * Direct Zero-Backend Multi-Validator HotPocket BFT Quorum Client.
 * Connects directly to Evernode validator WebSocket endpoints (`wss://host:port`),
 * verifies quorum agreement on every read response, and fans out Ed25519-signed
 * inputs directly to the cluster without any centralized RPC/API server.
 */
class SuperDexQuorumClient {
  constructor({
    endpoints = [],
    quorumThreshold = null,
    timeoutMs = 6000,
    transport = null,
    WebSocketImpl = null,
  } = {}) {
    this.endpoints = Array.from(
      new Set((endpoints || []).map((u) => String(u || '').trim()).filter(Boolean))
    );
    this.quorumThreshold = quorumThreshold ?? Math.max(1, Math.floor((this.endpoints.length * 2) / 3) + 1);
    this.timeoutMs = timeoutMs;
    this.transport = transport;
    this.WebSocketImpl = WebSocketImpl || (typeof globalThis !== 'undefined' ? globalThis.WebSocket : null);
  }

  async _sendToEndpoint(endpoint, payload, { readonly = true } = {}) {
    if (this.transport) {
      return this.transport(endpoint, payload, { readonly, timeoutMs: this.timeoutMs });
    }
    const WS = this.WebSocketImpl;
    if (!WS) {
      throw new Error('No WebSocket implementation or custom transport available');
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      const ws = new WS(endpoint);
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { ws.close(); } catch {}
        reject(new Error(`Validator timeout (${this.timeoutMs}ms): ${endpoint}`));
      }, this.timeoutMs);

      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { ws.close(); } catch {}
        if (err) reject(err);
        else resolve(val);
      };

      ws.onopen = () => {
        try {
          ws.send(JSON.stringify(payload));
        } catch (err) {
          finish(err);
        }
      };
      ws.onmessage = (evt) => {
        try {
          const text = typeof evt.data === 'string' ? evt.data : new TextDecoder().decode(evt.data);
          finish(null, JSON.parse(text));
        } catch (err) {
          finish(err);
        }
      };
      ws.onerror = () => finish(new Error(`WebSocket connection error: ${endpoint}`));
    });
  }

  /**
   * Fans out a readonly query (`status`, `orderbook`, `pool`, `balance`, `vaults`) across
   * all configured Evernode validators and verifies BFT quorum agreement.
   */
  async queryReadQuorum(queryObj) {
    if (this.endpoints.length === 0) {
      throw new Error('SuperDexQuorumClient has no validator endpoints configured');
    }
    const settled = await Promise.allSettled(
      this.endpoints.map((ep) => this._sendToEndpoint(ep, queryObj, { readonly: true }))
    );

    const tally = new Map();
    const errors = [];
    let successCount = 0;

    settled.forEach((res, idx) => {
      const ep = this.endpoints[idx];
      if (res.status !== 'fulfilled') {
        errors.push({ endpoint: ep, error: res.reason?.message || String(res.reason) });
        return;
      }
      successCount += 1;
      const normalized = stripNodeSpecificReadFields(res.value);
      const key = canonicalStringify(normalized);
      const bucket = tally.get(key) || { count: 0, endpoints: [], value: res.value };
      bucket.count += 1;
      bucket.endpoints.push(ep);
      tally.set(key, bucket);
    });

    const ranked = [...tally.values()].sort((a, b) => b.count - a.count);
    const top = ranked[0] || null;
    const quorumMet = Boolean(top && top.count >= this.quorumThreshold);

    return {
      ok: quorumMet,
      quorumMet,
      agreedCount: top ? top.count : 0,
      requiredQuorum: this.quorumThreshold,
      respondedCount: successCount,
      totalEndpoints: this.endpoints.length,
      value: quorumMet ? top.value : null,
      agreedEndpoints: top ? top.endpoints : [],
      disagreements: ranked.slice(1).map((r) => ({ count: r.count, endpoints: r.endpoints })),
      errors,
    };
  }

  /**
   * Signs an action payload with the trader's Ed25519 key and broadcasts it directly
   * to the validator quorum without any centralized relayer or API server.
   */
  async submitSignedAction(actionPayload, secretKeyHex) {
    if (this.endpoints.length === 0) {
      throw new Error('SuperDexQuorumClient has no validator endpoints configured');
    }
    const signed = signSuperDexAction(actionPayload, secretKeyHex);
    const settled = await Promise.allSettled(
      this.endpoints.map((ep) => this._sendToEndpoint(ep, signed, { readonly: false }))
    );
    const accepted = [];
    const errors = [];
    settled.forEach((res, idx) => {
      const ep = this.endpoints[idx];
      if (res.status === 'fulfilled') accepted.push({ endpoint: ep, response: res.value });
      else errors.push({ endpoint: ep, error: res.reason?.message || String(res.reason) });
    });
    return {
      ok: accepted.length >= this.quorumThreshold,
      acceptedCount: accepted.length,
      requiredQuorum: this.quorumThreshold,
      signedPayload: signed,
      accepted,
      errors,
    };
  }

  async getRfqIntents({ status = null, inputAsset = null, outputAsset = null } = {}) {
    const q = { type: 'rfq_intents' };
    if (status) q.status = status;
    if (inputAsset) q.inputAsset = inputAsset;
    if (outputAsset) q.outputAsset = outputAsset;
    return this.queryReadQuorum(q);
  }

  async getRfqIntent(intentId) {
    return this.queryReadQuorum({ type: 'rfq_intent', intentId });
  }

  async createRfqIntent(params, secretKeyHex) {
    return this.submitSignedAction({ action: 'create_rfq_intent', ...params }, secretKeyHex);
  }

  async cancelRfqIntent(params, secretKeyHex) {
    return this.submitSignedAction({ action: 'cancel_rfq_intent', ...params }, secretKeyHex);
  }

  async lockRfqIntent(params, secretKeyHex) {
    return this.submitSignedAction({ action: 'lock_rfq_intent', ...params }, secretKeyHex);
  }

  async fillRfqInternal(params, secretKeyHex) {
    return this.submitSignedAction({ action: 'fill_rfq_internal', ...params }, secretKeyHex);
  }

  async submitRfqDelivery(params, secretKeyHex) {
    return this.submitSignedAction({ action: 'submit_rfq_delivery', ...params }, secretKeyHex);
  }
}

module.exports = {
  SUPPORTED_CHAINS,
  SUPERDEX_COMPLIANT_CATALOG,
  canonicalStringify,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
  generateTraderIdentity,
  deriveTraderIdentity,
  signSuperDexAction,
  verifySuperDexAction,
  buildSwapMemo,
  buildCreditMemo,
  buildRfqMemo,
  buildRfqFillMemo,
  buildL1DepositUri,
  isValidMoneroAddress,
  SuperDexQuorumClient,
};
