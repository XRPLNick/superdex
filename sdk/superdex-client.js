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
const { sha256 } = require('@noble/hashes/sha2.js');

const ALLOWED_EVM_ROUTERS = new Set([
  '0x6131b5fae19ea4f9d964eac0408e4408b66337b5',
  '0xdef171fe48cf0115b1d80b88dc8eab59176fee57',
  '0x6a000f20005980200259b80c5102003040001068',
  '0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae',
  '0x111111125421ca6dc452d289314280a0f8842a65',
  '0x6352a56caadc4f1e25cd6c75970fa768a3304e64',
]);

function decodeBase58CheckBytes(str) {
  const s = String(str || '').trim();
  if (!s) return null;
  let num = 0n;
  for (let i = 0; i < s.length; i++) {
    const idx = XMR_B58_ALPHABET.indexOf(s[i]);
    if (idx < 0) return null;
    num = num * 58n + BigInt(idx);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  while (leadingZeros < s.length && s[leadingZeros] === '1') leadingZeros++;
  const raw = new Uint8Array(leadingZeros + bytes.length);
  raw.set(bytes, leadingZeros);
  if (raw.length < 5) return null;
  const payload = raw.subarray(0, raw.length - 4);
  const checksum = raw.subarray(raw.length - 4);
  const h = sha256(sha256(payload));
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== h[i]) return null;
  }
  return payload;
}

const SUPPORTED_CHAINS = [
  'BTC', 'LTC', 'XMR', 'ZEC', 'DASH', 'SOL', 'ALGO', 'NEAR', 'ADA', 'XRP', 'XAH', 'XLM',
  'ETH', 'HBAR', 'XDC', 'XPR', 'DOGE', 'AVAX', 'CC', 'SUI', 'ATOM', 'DOT', 'FLR', 'NIGHT', 'VET', 'KAS', 'IOTA',
];
const VALID_EXECUTION_MODES = new Set(['rfq_vault', 'rfq_bonded_inbound', 'native_l1_dex', 'passthrough_upstream', 'multihop_auto_relay']);

/**
 * Derives a deterministic 32-byte hex private key for non-custodial in-RAM multi-hop
 * intermediate relay/refund wallets across any supported chain (zero Node built-ins).
 */
function deriveDeterministicRelayKeyHex(masterSecretHex, chain) {
  const secret = String(masterSecretHex || '').trim().toLowerCase();
  const c = String(chain || '').trim().toUpperCase();
  if (!secret || !c) throw new Error('masterSecretHex and chain are required');
  return bytesToHex(keccak_256(utf8ToBytes(`superdex-multihop-relay-v1:${c}:${secret}`)));
}

/**
 * Browser-safe (zero Node built-ins) L1 address syntax validator across all 27 chains.
 * Used for both destination & refund address validation and pass-through deposit verification.
 */
function isValidChainAddress(chain, address) {
  const c = String(chain || '').trim().toUpperCase();
  const s = String(address || '').trim();
  if (!c || !s || s.length < 2 || s.length > 160) return false;
  if (c === 'XMR') return isValidMoneroAddress(s);
  if (c === 'XRP' || c === 'XAH') return /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(s);
  if (c === 'BTC') {
    return /^(bc1|tb1|bcrt1)[02-9ac-hj-np-z]{25,87}$/i.test(s) || /^[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s);
  }
  if (c === 'LTC') {
    return /^(ltc1|tltc1|rltc1)[02-9ac-hj-np-z]{25,87}$/i.test(s) || /^[LM3][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s);
  }
  if (c === 'ZEC') {
    return /^(t1|t3)[1-9A-HJ-NP-Za-km-z]{33}$/.test(s) || /^(u1|zs1)[02-9ac-hj-np-z]{40,130}$/i.test(s);
  }
  if (c === 'DASH') {
    return /^[X7y][1-9A-HJ-NP-Za-km-z]{33}$/.test(s);
  }
  if (c === 'SOL') {
    return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s);
  }
  if (c === 'ADA') {
    return /^(addr1|addr_test1)[02-9ac-hj-np-z]{40,120}$/i.test(s);
  }
  if (c === 'XLM') {
    return /^G[A-Z2-7]{55}$/.test(s);
  }
  if (c === 'ALGO') {
    return /^[A-Z2-7]{58}$/.test(s);
  }
  if (c === 'NEAR') {
    return /^[0-9a-f]{64}$/.test(s) || /^(?=.{2,64}$)[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/.test(s);
  }
  if (c === 'ETH' || c === 'AVAX' || c === 'FLR' || c === 'VET') {
    return /^0x[0-9a-fA-F]{40}$/.test(s);
  }
  if (c === 'XDC') {
    return /^(?:xdc|0x)[0-9a-fA-F]{40}$/.test(s);
  }
  if (c === 'HBAR') {
    return /^0\.0\.[1-9]\d{0,11}$/.test(s) || /^0x[0-9a-fA-F]{40}$/.test(s);
  }
  if (c === 'XPR') {
    return /^[a-z1-5](?:[a-z1-5.]{0,10}[a-z1-5])?$/.test(s) && !s.includes('..');
  }
  if (c === 'DOGE') {
    const payload = decodeBase58CheckBytes(s);
    return Boolean(payload && payload.length === 21 && (payload[0] === 0x1e || payload[0] === 0x16));
  }
  if (c === 'CC') {
    return /^[a-zA-Z0-9._-]{1,64}::[0-9a-fA-F]{64,72}$/.test(s);
  }
  if (c === 'SUI') {
    return /^0x[0-9a-fA-F]{64}$/.test(s);
  }
  if (c === 'ATOM') {
    return /^cosmos1[ac-hj-np-z02-9]{38,58}$/.test(s);
  }
  if (c === 'DOT') {
    return /^[15][1-9A-HJ-NP-Za-km-z]{45,47}$/.test(s);
  }
  if (c === 'NIGHT') {
    return /^(addr1|addr_test1)[02-9ac-hj-np-z]{40,120}$/i.test(s);
  }
  if (c === 'KAS') {
    return /^kaspa:[qp][ac-hj-np-z02-9]{58,64}$/.test(s);
  }
  if (c === 'IOTA') {
    return /^0x[0-9a-fA-F]{64}$/.test(s);
  }
  return false;
}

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
  ZEC: {
    symbol: 'ZEC',
    name: 'Zcash',
    chain: 'ZEC',
    decimals: 8,
    custody: 'ZIP-243 Overwintered / Direct L1',
    finality: '6 confs (~7.5m Equihash)',
    badges: ['zk-SNARK Privacy', '21M Fixed Cap', 'Direct L1'],
    memoMode: 'OP_RETURN / Shielded Memo',
  },
  DASH: {
    symbol: 'DASH',
    name: 'Dash',
    chain: 'DASH',
    decimals: 8,
    custody: 'InstantSend Lock / Direct L1',
    finality: 'InstantSend (~2s ChainLock)',
    badges: ['InstantSend', 'ChainLocks', 'Digital Cash'],
    memoMode: 'OP_RETURN / Intent',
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
    name: 'Xahau',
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
  ETH: {
    symbol: 'ETH',
    name: 'Ethereum',
    chain: 'ETH',
    decimals: 18,
    aliases: ['ethereum', 'ether'],
    custody: 'Direct L1 Pass-Through / Solver',
    finality: '~12m Finalized (12 confs)',
    badges: ['Smart Contract L1', 'NEAR 1Click', 'THORChain'],
    memoMode: 'EIP-681 / Intent',
  },
  QNT: {
    symbol: 'QNT',
    name: 'Quant',
    chain: 'ETH',
    decimals: 18,
    tokenContract: '0x4a220e6096b25eadb88358cb44068a3248254675',
    aliases: ['quant', 'overledger'],
    custody: 'ERC-20 Direct L1 / Solver',
    finality: '~12m Finalized (12 confs)',
    badges: ['Overledger', 'ISO 20022 Aligned', 'ERC-20'],
    memoMode: 'EIP-681 ERC-20',
  },
  LINK: {
    symbol: 'LINK',
    name: 'Chainlink',
    chain: 'ETH',
    decimals: 18,
    tokenContract: '0x514910771af9ca656af840dff83e8264ecf986ca',
    aliases: ['chainlink'],
    custody: 'ERC-20 Direct L1 / NEAR 1Click',
    finality: '~12m Finalized (12 confs)',
    badges: ['Oracle Network', 'CCIP', 'ERC-20'],
    memoMode: 'EIP-681 ERC-20',
  },
  ONDO: {
    symbol: 'ONDO',
    name: 'Ondo',
    chain: 'ETH',
    decimals: 18,
    tokenContract: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3',
    aliases: ['ondo finance', 'ondo'],
    custody: 'ERC-20 Direct L1 / Solver',
    finality: '~12m Finalized (12 confs)',
    badges: ['Institutional RWA', 'ERC-20', 'Direct L1'],
    memoMode: 'EIP-681 ERC-20',
  },
  WLFI: {
    symbol: 'WLFI',
    name: 'World Liberty Financial',
    chain: 'ETH',
    decimals: 18,
    tokenContract: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6',
    aliases: ['wfi', 'wlfi', 'world liberty', 'world liberty financial'],
    custody: 'ERC-20 Direct L1 / Solver',
    finality: '~12m Finalized (12 confs)',
    badges: ['DeFi Governance', 'ERC-20', 'Direct L1'],
    memoMode: 'EIP-681 ERC-20',
  },
  HBAR: {
    symbol: 'HBAR',
    name: 'Hedera',
    chain: 'HBAR',
    decimals: 8,
    aliases: ['hedera', 'hashgraph'],
    custody: 'Direct L1 Solver',
    finality: '~3s aBFT Finality',
    badges: ['ISO 20022 Aligned', 'Hashgraph aBFT', 'Direct L1'],
    memoMode: 'Hedera Tx Memo',
  },
  XDC: {
    symbol: 'XDC',
    name: 'XDC Network',
    chain: 'XDC',
    decimals: 18,
    aliases: ['xdc network', 'xinfin'],
    custody: 'Direct L1 Solver',
    finality: '~12s XDPoS 2.0',
    badges: ['ISO 20022 Aligned', 'Trade Finance', 'XDPoS 2.0'],
    memoMode: 'XDC Address / Intent',
  },
  SHX: {
    symbol: 'SHX',
    name: 'Stronghold',
    chain: 'XLM',
    decimals: 7,
    onChainCode: 'SHX',
    issuer: 'GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH',
    aliases: ['stronghold', 'shx'],
    custody: 'Stellar Native SDEX / MultiSign',
    finality: '~5s SCP Finality',
    badges: ['Stellar Native', 'Stellar SDEX', 'ISO 20022 Rail'],
    memoMode: 'MEMO_TEXT',
  },
  ZBCN: {
    symbol: 'ZBCN',
    name: 'Zebec Network',
    chain: 'SOL',
    decimals: 6,
    mint: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU',
    tokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
    aliases: ['zbec', 'zbc', 'zebec', 'zebec network'],
    custody: 'Solana Jupiter / SPL Direct L1',
    finality: '~12s Finalized',
    badges: ['Real-Time Payroll', 'Solana SPL', 'Jupiter Native'],
    memoMode: 'SPL Memo',
  },
  XPR: {
    symbol: 'XPR',
    name: 'XPR Network',
    chain: 'XPR',
    decimals: 4,
    aliases: ['proton', 'xpr network', 'metal'],
    custody: 'Direct L1 Solver',
    finality: '~1s Antelope DPoS',
    badges: ['ISO 20022 Aligned', 'Zero-Gas Names', 'Direct L1'],
    memoMode: 'XPR Transfer Memo',
  },
  DOGE: {
    symbol: 'DOGE',
    name: 'Dogecoin',
    chain: 'DOGE',
    decimals: 8,
    aliases: ['dogecoin'],
    custody: 'Direct L1 Pass-Through / Solver',
    finality: '6 confs (~6m Scrypt)',
    badges: ['Proof of Work', 'NEAR 1Click', 'THORChain'],
    memoMode: 'OP_RETURN / Intent',
  },
  AVAX: {
    symbol: 'AVAX',
    name: 'Avalanche',
    chain: 'AVAX',
    decimals: 18,
    aliases: ['avalanche'],
    custody: 'Direct L1 Pass-Through / Solver',
    finality: '~2s Snowman Sub-Second',
    badges: ['C-Chain EVM', 'NEAR 1Click', 'THORChain'],
    memoMode: 'EIP-681 / Intent',
  },
  CC: {
    symbol: 'CC',
    name: 'Canton',
    chain: 'CC',
    decimals: 10,
    aliases: ['canton', 'canton coin', 'amulet', 'canton network'],
    custody: 'CIP-0056 Amulet / Direct L1',
    finality: '~2s Synchronizer Finality',
    badges: ['Institutional Privacy', 'CIP-0056', 'PartyId Native'],
    memoMode: 'PartyId Transfer',
  },
  SUI: {
    symbol: 'SUI',
    name: 'Sui',
    chain: 'SUI',
    decimals: 9,
    aliases: ['sui network'],
    custody: 'Direct L1 Pass-Through / Solver',
    finality: '~400ms Mysticeti',
    badges: ['Move Object L1', 'NEAR 1Click', 'Direct L1'],
    memoMode: 'Sui Address / Intent',
  },
  ATOM: {
    symbol: 'ATOM',
    name: 'Cosmos',
    chain: 'ATOM',
    decimals: 6,
    aliases: ['cosmos', 'cosmos hub', 'ibc'],
    custody: 'Direct L1 Pass-Through / Solver',
    finality: '~6s CometBFT Instant',
    badges: ['IBC Interoperability', 'THORChain', 'CometBFT'],
    memoMode: 'Cosmos Tx Memo',
  },
  DOT: {
    symbol: 'DOT',
    name: 'Polkadot',
    chain: 'DOT',
    decimals: 10,
    aliases: ['polkadot'],
    custody: 'Direct L1 Solver',
    finality: '~12s GRANDPA Finality',
    badges: ['Relay Chain', 'XCM Native', 'SS58 Direct L1'],
    memoMode: 'SS58 Address / Intent',
  },
  FLR: {
    symbol: 'FLR',
    name: 'Flare',
    chain: 'FLR',
    decimals: 18,
    aliases: ['flare', 'flare network'],
    custody: 'Direct L1 Solver',
    finality: '~2s Snowman++',
    badges: ['FTSO Enshrined Data', 'FAssets', 'EVM L1'],
    memoMode: 'EIP-681 / Intent',
  },
  NIGHT: {
    symbol: 'NIGHT',
    name: 'Midnight',
    chain: 'NIGHT',
    decimals: 6,
    policyId: '0691b2fecca1ac4f53cb6dfb00b7013e561d1f34403b957cbb5af1fa',
    aliases: ['midnight', 'midnight network', 'dust'],
    custody: 'Midnight Partner / Cardano Native',
    finality: '~20s Partner Finality',
    badges: ['ZK Data Protection', 'Cardano Partner', 'Direct L1'],
    memoMode: 'CIP-20 / Shielded Addr',
  },
  VET: {
    symbol: 'VET',
    name: 'VeChain',
    chain: 'VET',
    decimals: 18,
    aliases: ['vechain', 'vechainthor'],
    custody: 'Direct L1 Solver',
    finality: '~60s PoA 2.0 (6 blocks)',
    badges: ['Enterprise Supply Chain', 'Dual-Token', 'PoA 2.0'],
    memoMode: 'EIP-681 / Intent',
  },
  KAS: {
    symbol: 'KAS',
    name: 'Kaspa',
    chain: 'KAS',
    decimals: 8,
    aliases: ['kaspa'],
    custody: 'Direct L1 Solver',
    finality: '~10s GHOSTDAG BlockDAG',
    badges: ['GHOSTDAG PoW', '10 BPS BlockDAG', 'Direct L1'],
    memoMode: 'Kaspa CashAddr / Intent',
  },
  IOTA: {
    symbol: 'IOTA',
    name: 'IOTA',
    chain: 'IOTA',
    decimals: 9,
    aliases: ['iota', 'iota rebased'],
    custody: 'Direct L1 Solver',
    finality: '~1s Mysticeti Rebased',
    badges: ['Move Object L1', 'ISO 20022 Aligned', 'Direct L1'],
    memoMode: 'IOTA Rebased / Intent',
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

function generateQuoteId(nowMs = Date.now()) {
  const ts = Number.isFinite(Number(nowMs)) ? Math.floor(Number(nowMs)) : Date.now();
  const randHex = bytesToHex(randomBytes32()).slice(0, 16);
  return `sq_${ts.toString(36)}_${randHex}`;
}

/**
 * Signs a TTL-bounded Executable Solver Quote (`action: 'executable_solver_quote'`)
 * that binds a solver's live Ed25519 identity to an exact input amount, guaranteed output,
 * route, venue, and optional XLS-55d Xahau activation before the user approves a transaction.
 */
function signExecutableSolverQuote(params, secretKeyHex) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    throw new Error('Solver quote params must be a plain object');
  }
  const derived = deriveTraderIdentity(secretKeyHex);
  const inputAsset = String(params.inputAsset || '').trim().toUpperCase();
  const outputAsset = String(params.outputAsset || '').trim().toUpperCase();
  if (!inputAsset || !outputAsset || inputAsset === outputAsset) {
    throw new Error('Solver quote requires distinct inputAsset and outputAsset');
  }
  const amountInBig = BigInt(params.amountInAtomic ?? params.amountIn ?? '0');
  const guaranteedOutBig = BigInt(params.guaranteedOutAtomic ?? '0');
  if (amountInBig <= 0n) throw new Error('Solver quote amountInAtomic must be > 0');
  if (guaranteedOutBig <= 0n) throw new Error('Solver quote guaranteedOutAtomic must be > 0');

  const issuedAtMs = Number(params.issuedAtMs || Date.now());
  if (!Number.isFinite(issuedAtMs) || issuedAtMs <= 0) {
    throw new Error('Solver quote issuedAtMs must be a positive timestamp');
  }
  const ttlMs = Math.max(5000, Math.min(300000, Number(params.ttlMs || 45000)));
  const expiresAtMs = Number(params.expiresAtMs || (issuedAtMs + ttlMs));
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
    throw new Error('Solver quote expiresAtMs must be greater than issuedAtMs');
  }

  const route = Array.isArray(params.route) && params.route.length >= 2
    ? params.route.map((s) => String(s || '').trim().toUpperCase()).filter(Boolean)
    : [inputAsset, outputAsset];

  const payload = {
    action: 'executable_solver_quote',
    quoteId: String(params.quoteId || generateQuoteId(issuedAtMs)).trim().slice(0, 96),
    clusterId: params.clusterId ? String(params.clusterId).trim().slice(0, 96) : null,
    solverId: derived.traderId,
    trader: derived.traderId,
    inputAsset,
    outputAsset,
    amountInAtomic: amountInBig.toString(),
    guaranteedOutAtomic: guaranteedOutBig.toString(),
    activateXahAccount: Boolean(params.activateXahAccount),
    venue: String(params.venue || 'direct_l1_solver').trim().slice(0, 160),
    route: route.length >= 2 ? route : [inputAsset, outputAsset],
    issuedAtMs: Math.floor(issuedAtMs),
    expiresAtMs: Math.floor(expiresAtMs),
  };
  if (params.executionMode !== undefined && params.executionMode !== null) {
    const mode = String(params.executionMode).trim();
    if (!VALID_EXECUTION_MODES.has(mode)) {
      throw new Error(`Invalid quote executionMode: ${mode}`);
    }
    payload.executionMode = mode;
  }
  if (params.depositAddress !== undefined && params.depositAddress !== null && String(params.depositAddress).trim() !== '') {
    payload.depositAddress = String(params.depositAddress).trim().slice(0, 160);
  }
  if (params.depositMemo !== undefined && params.depositMemo !== null && String(params.depositMemo).trim() !== '') {
    payload.depositMemo = String(params.depositMemo).trim().slice(0, 256);
  }
  if (params.boundDestAddr !== undefined && params.boundDestAddr !== null && String(params.boundDestAddr).trim() !== '') {
    payload.boundDestAddr = String(params.boundDestAddr).trim().slice(0, 160);
  }
  if (params.boundRefundAddr !== undefined && params.boundRefundAddr !== null && String(params.boundRefundAddr).trim() !== '') {
    payload.boundRefundAddr = String(params.boundRefundAddr).trim().slice(0, 160);
  }
  if (params.jupiterQuote && typeof params.jupiterQuote === 'object' && !Array.isArray(params.jupiterQuote)) {
    payload.jupiterQuote = params.jupiterQuote;
  }
  if (params.subVenue) payload.subVenue = String(params.subVenue).trim().slice(0, 64);
  if (params.chainId !== undefined && params.chainId !== null) payload.chainId = Number(params.chainId);
  if (params.bridgeTool) payload.bridgeTool = String(params.bridgeTool).trim().slice(0, 64);
  if (params.fromChainId) payload.fromChainId = String(params.fromChainId).trim().slice(0, 48);
  if (params.toChainId) payload.toChainId = String(params.toChainId).trim().slice(0, 48);
  if (params.approvalAddress) payload.approvalAddress = String(params.approvalAddress).trim().slice(0, 128);
  if (Array.isArray(params.stellarPath)) payload.stellarPath = params.stellarPath;
  if (params.dexQuote && typeof params.dexQuote === 'object' && !Array.isArray(params.dexQuote)) {
    payload.dexQuote = params.dexQuote;
  }
  if (params.vestigeQuote && typeof params.vestigeQuote === 'object' && !Array.isArray(params.vestigeQuote)) {
    payload.vestigeQuote = params.vestigeQuote;
  }
  if (params.minswapEstimate && typeof params.minswapEstimate === 'object' && !Array.isArray(params.minswapEstimate)) {
    payload.minswapEstimate = params.minswapEstimate;
  }
  if (params.lifiTransactionRequest && typeof params.lifiTransactionRequest === 'object' && !Array.isArray(params.lifiTransactionRequest)) {
    payload.lifiTransactionRequest = params.lifiTransactionRequest;
  }
  if (params.skipRoute && typeof params.skipRoute === 'object' && !Array.isArray(params.skipRoute)) {
    payload.skipRoute = params.skipRoute;
  }
  if (params.hopCount !== undefined && params.hopCount !== null) {
    payload.hopCount = Math.max(1, Math.min(8, Number(params.hopCount)));
  }
  if (Array.isArray(params.legs) && params.legs.length > 0) {
    payload.legs = params.legs;
  }
  if (params.chainedMultiHop) {
    payload.chainedMultiHop = true;
  }
  if (params.chainedDestAddr !== undefined && params.chainedDestAddr !== null && String(params.chainedDestAddr).trim() !== '') {
    payload.chainedDestAddr = String(params.chainedDestAddr).trim().slice(0, 160);
  }
  if (params.chainedXrplCrossCurrency && typeof params.chainedXrplCrossCurrency === 'object' && !Array.isArray(params.chainedXrplCrossCurrency)) {
    payload.chainedXrplCrossCurrency = params.chainedXrplCrossCurrency;
  }
  if (params.chainedStellarPathPayment) {
    payload.chainedStellarPathPayment = true;
  }

  return signSuperDexAction(payload, secretKeyHex);
}

/**
 * Verifies an Ed25519-signed Executable Solver Quote in browser RAM or Node.js.
 * Checks canonical signature, derived solver identity, positive atomic bounds,
 * TTL freshness, and exact parameter binding.
 */
function verifyExecutableSolverQuote(
  signedQuote,
  {
    nowMs = Date.now(),
    minRemainingTtlMs = 0,
    maxQuoteTtlMs = 300000,
    maxFutureSkewMs = 30000,
    expectedClusterId = null,
    expectedInputAsset = null,
    expectedOutputAsset = null,
    expectedAmountInAtomic = null,
    expectedActivateXahAccount = null,
    expectedDestAddr = null,
    requireBoundDestAddr = false,
    requireDepositAddress = false,
    trustedAttesterPublicKeys = null,
    allowedEvmRouters = null,
  } = {}
) {
  try {
    if (!signedQuote || typeof signedQuote !== 'object' || Array.isArray(signedQuote)) {
      return { ok: false, error: 'invalid_solver_quote_payload' };
    }
    if (signedQuote.action !== 'executable_solver_quote') {
      return { ok: false, error: 'invalid_solver_quote_action' };
    }
    const quoteId = String(signedQuote.quoteId || '').trim();
    if (!quoteId || quoteId.length > 96) {
      return { ok: false, error: 'invalid_quote_id' };
    }
    const pubHex = String(signedQuote.publicKeyHex || '').trim().toLowerCase();
    const sigHex = String(signedQuote.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) return { ok: false, error: 'invalid_public_key' };
    if (!/^[0-9a-f]{128}$/.test(sigHex)) return { ok: false, error: 'invalid_signature_hex' };

    const expectedId = `sdex_${pubHex.slice(0, 16)}`;
    if (signedQuote.solverId !== expectedId || signedQuote.trader !== expectedId) {
      return { ok: false, error: 'solver_id_mismatch' };
    }

    let amountInBig;
    let guaranteedOutBig;
    try {
      amountInBig = BigInt(signedQuote.amountInAtomic);
      guaranteedOutBig = BigInt(signedQuote.guaranteedOutAtomic);
    } catch {
      return { ok: false, error: 'invalid_quote_amounts' };
    }
    if (amountInBig <= 0n || guaranteedOutBig <= 0n) {
      return { ok: false, error: 'non_positive_quote_amounts' };
    }

    const issuedAtMs = Number(signedQuote.issuedAtMs);
    const expiresAtMs = Number(signedQuote.expiresAtMs);
    const refNow = Number(nowMs);
    if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
      return { ok: false, error: 'invalid_quote_timestamps' };
    }
    if (expiresAtMs - issuedAtMs > Number(maxQuoteTtlMs)) {
      return { ok: false, error: 'solver_quote_ttl_exceeds_max' };
    }
    if (issuedAtMs > refNow + Number(maxFutureSkewMs)) {
      return { ok: false, error: 'solver_quote_issued_in_future' };
    }
    if (expiresAtMs <= refNow + Number(minRemainingTtlMs)) {
      return { ok: false, error: 'solver_quote_expired' };
    }

    if (expectedClusterId && (!signedQuote.clusterId || signedQuote.clusterId !== expectedClusterId)) {
      return { ok: false, error: 'cluster_id_mismatch' };
    }
    if (expectedInputAsset && String(signedQuote.inputAsset || '').toUpperCase() !== String(expectedInputAsset).toUpperCase()) {
      return { ok: false, error: 'input_asset_mismatch' };
    }
    if (expectedOutputAsset && String(signedQuote.outputAsset || '').toUpperCase() !== String(expectedOutputAsset).toUpperCase()) {
      return { ok: false, error: 'output_asset_mismatch' };
    }
    if (expectedAmountInAtomic !== null && expectedAmountInAtomic !== undefined) {
      if (amountInBig !== BigInt(expectedAmountInAtomic)) {
        return { ok: false, error: 'amount_in_mismatch' };
      }
    }
    if (expectedActivateXahAccount !== null && expectedActivateXahAccount !== undefined) {
      if (Boolean(signedQuote.activateXahAccount) !== Boolean(expectedActivateXahAccount)) {
        return { ok: false, error: 'activate_xah_mismatch' };
      }
    }

    const executionMode = signedQuote.executionMode ? String(signedQuote.executionMode).trim() : 'rfq_vault';
    if (!VALID_EXECUTION_MODES.has(executionMode)) {
      return { ok: false, error: 'invalid_execution_mode' };
    }
    const venueRaw = String(signedQuote.venue || 'direct_l1_solver').trim();
    if (!/^[A-Za-z0-9_+.:/-]{1,160}$/.test(venueRaw)) {
      return { ok: false, error: 'invalid_quote_venue' };
    }
    if (signedQuote.subVenue !== undefined && signedQuote.subVenue !== null && !/^[A-Za-z0-9_+.:/-]{1,64}$/.test(String(signedQuote.subVenue).trim())) {
      return { ok: false, error: 'invalid_quote_sub_venue' };
    }
    if (signedQuote.bridgeTool !== undefined && signedQuote.bridgeTool !== null && !/^[A-Za-z0-9_+.:/-]{1,64}$/.test(String(signedQuote.bridgeTool).trim())) {
      return { ok: false, error: 'invalid_quote_bridge_tool' };
    }
    if (Array.isArray(signedQuote.route)) {
      if (signedQuote.route.length < 2 || signedQuote.route.length > 8) {
        return { ok: false, error: 'invalid_quote_route_length' };
      }
      for (const hopSym of signedQuote.route) {
        const hs = String(hopSym || '').trim().toUpperCase();
        if (!/^[A-Z0-9_]{2,16}$/.test(hs)) {
          return { ok: false, error: 'invalid_quote_route_asset' };
        }
      }
    }
    if (
      Array.isArray(trustedAttesterPublicKeys) &&
      trustedAttesterPublicKeys.length > 0 &&
      (executionMode === 'passthrough_upstream' || executionMode === 'native_l1_dex' || executionMode === 'multihop_auto_relay')
    ) {
      const trustedSet = new Set(trustedAttesterPublicKeys.map((k) => String(k || '').trim().toLowerCase()).filter(Boolean));
      if (!trustedSet.has(pubHex)) {
        return { ok: false, error: 'untrusted_passthrough_attester' };
      }
    }
    if (expectedDestAddr && signedQuote.boundDestAddr) {
      if (String(signedQuote.boundDestAddr).trim() !== String(expectedDestAddr).trim()) {
        return { ok: false, error: 'dest_addr_mismatch' };
      }
    }
    if (
      requireBoundDestAddr &&
      expectedDestAddr &&
      (executionMode === 'passthrough_upstream' || executionMode === 'multihop_auto_relay') &&
      (!signedQuote.boundDestAddr || String(signedQuote.boundDestAddr).trim() !== String(expectedDestAddr).trim())
    ) {
      return { ok: false, error: 'missing_bound_dest_addr' };
    }
    if (signedQuote.lifiTransactionRequest && signedQuote.lifiTransactionRequest.to) {
      const routerSet = new Set([
        ...ALLOWED_EVM_ROUTERS,
        ...(Array.isArray(allowedEvmRouters) ? allowedEvmRouters.map((a) => String(a || '').trim().toLowerCase()) : []),
      ]);
      const lifiTo = String(signedQuote.lifiTransactionRequest.to).trim().toLowerCase();
      if (!routerSet.has(lifiTo)) {
        return { ok: false, error: 'untrusted_lifi_router' };
      }
    }
    if (requireDepositAddress && executionMode === 'passthrough_upstream') {
      const inAssetKey = String(signedQuote.inputAsset || '').toUpperCase();
      const inChain = SUPERDEX_COMPLIANT_CATALOG[inAssetKey]?.chain || inAssetKey.replace(/^USDC_|^EURC_/, '');
      const venueStr = String(signedQuote.venue || '');
      const hasValidDepositAddr = Boolean(signedQuote.depositAddress && isValidChainAddress(inChain, signedQuote.depositAddress));
      const hasLifiExecTx = Boolean(
        (venueStr === 'lifi_crosschain' || venueStr.startsWith('lifi_crosschain+')) &&
        signedQuote.lifiTransactionRequest &&
        typeof signedQuote.lifiTransactionRequest === 'object' &&
        (signedQuote.lifiTransactionRequest.data || signedQuote.lifiTransactionRequest.to)
      );
      const hasSkipExecRoute = Boolean(
        (venueStr === 'skip_go' || venueStr.startsWith('skip_go+')) &&
        signedQuote.skipRoute &&
        typeof signedQuote.skipRoute === 'object' &&
        Array.isArray(signedQuote.skipRoute.operations)
      );
      const hasEvmChainedDex = Boolean(
        venueStr.startsWith('evm_dex_aggregator+') &&
        signedQuote.dexQuote &&
        typeof signedQuote.dexQuote === 'object' &&
        signedQuote.chainedDestAddr
      );
      if (!hasValidDepositAddr && !hasLifiExecTx && !hasSkipExecRoute && !hasEvmChainedDex) {
        return { ok: false, error: 'invalid_passthrough_deposit_address' };
      }
    }

    if (!verifySuperDexAction(signedQuote)) {
      return { ok: false, error: 'invalid_ed25519_signature' };
    }

    return {
      ok: true,
      quoteId,
      solverId: expectedId,
      publicKeyHex: pubHex,
      executionMode,
      guaranteedOutAtomic: guaranteedOutBig.toString(),
      venue: String(signedQuote.venue || 'direct_l1_solver').slice(0, 160),
      route: Array.isArray(signedQuote.route) ? signedQuote.route : [signedQuote.inputAsset, signedQuote.outputAsset],
      hopCount: Number(signedQuote.hopCount || Math.max(1, (Array.isArray(signedQuote.route) ? signedQuote.route.length : 2) - 1)),
      legs: Array.isArray(signedQuote.legs) ? signedQuote.legs : [],
      chainedMultiHop: Boolean(signedQuote.chainedMultiHop),
      chainedDestAddr: signedQuote.chainedDestAddr || null,
      depositAddress: signedQuote.depositAddress || null,
      depositMemo: signedQuote.depositMemo ?? null,
      boundDestAddr: signedQuote.boundDestAddr || null,
      boundRefundAddr: signedQuote.boundRefundAddr || null,
      expiresAtMs,
      remainingMs: Math.max(0, expiresAtMs - refNow),
    };
  } catch (err) {
    return { ok: false, error: err?.message || 'verify_solver_quote_failed' };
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
  activateXahAccount = false,
  strictAddress = false,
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
  if (activateXahAccount && chain !== 'XAH') {
    throw new Error(`activateXahAccount (XLS-55d Remit) is only supported for XAH destination chain (got ${chain})`);
  }

  const cleanDest = String(destAddr || '').trim();
  if (
    !cleanDest ||
    cleanDest.length < 2 ||
    cleanDest.length > 160 ||
    /[\r\n\0\s<>'"?#@&]/.test(cleanDest) ||
    (cleanDest.includes(':') && chain !== 'KAS' && chain !== 'CC') ||
    (strictAddress && !isValidChainAddress(chain, cleanDest))
  ) {
    throw new Error('Invalid destination address');
  }
  const minOutStr = typeof minOutAtomic === 'bigint' ? minOutAtomic.toString() : String(minOutAtomic ?? '0').trim();
  if (!/^\d+$/.test(minOutStr)) throw new Error(`Invalid minOutAtomic: ${minOutStr}`);

  const slicesNum = Number(slices ?? 1);
  if (!Number.isSafeInteger(slicesNum) || slicesNum < 1) throw new Error(`Invalid slices: ${slices}`);

  const targetWithFlag = activateXahAccount ? `${targetSpec}+ACT` : targetSpec;
  const base = `SDEX1:SWAP:${targetWithFlag}:${chain}:${cleanDest}:${minOutStr}`;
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
  activateXahAccount = false,
  strictAddress = false,
}) {
  const out = String(outputAsset || '').trim().toUpperCase();
  if (!/^[A-Z0-9_]{2,16}$/.test(out)) throw new Error(`Invalid outputAsset: ${outputAsset}`);
  const chain = String(destChain || SUPERDEX_COMPLIANT_CATALOG[out]?.chain || out).toUpperCase();
  if (!SUPPORTED_CHAINS.includes(chain)) throw new Error(`Unsupported destChain: ${chain}`);
  if (activateXahAccount && chain !== 'XAH') {
    throw new Error(`activateXahAccount (XLS-55d Remit) is only supported for XAH destination chain (got ${chain})`);
  }
  const cleanDest = String(destAddr || '').trim();
  if (
    !cleanDest ||
    cleanDest.length < 2 ||
    cleanDest.length > 160 ||
    /[\r\n\0\s<>'"?#@&]/.test(cleanDest) ||
    (cleanDest.includes(':') && chain !== 'KAS' && chain !== 'CC') ||
    (strictAddress && !isValidChainAddress(chain, cleanDest))
  ) {
    throw new Error('Invalid destination address');
  }
  const minOutStr = typeof minOutAtomic === 'bigint' ? minOutAtomic.toString() : String(minOutAtomic ?? '0').trim();
  if (!/^\d+$/.test(minOutStr) || BigInt(minOutStr) <= 0n) {
    throw new Error(`RFQ requires positive minOutAtomic (got ${minOutAtomic})`);
  }
  const outWithFlag = activateXahAccount ? `${out}+ACT` : out;
  const base = `SDEX1:RFQ:${outWithFlag}:${chain}:${cleanDest}:${minOutStr}`;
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
  strictAddress = false,
}) {
  const normChain = String(chain || '').toUpperCase();
  if (!SUPPORTED_CHAINS.includes(normChain)) {
    throw new Error(`Unsupported L1 chain: ${normChain}`);
  }
  const addr = String(vaultAddress || '').trim();
  if (
    !addr ||
    addr.length < 2 ||
    addr.length > 160 ||
    /[\r\n\0\s<>'"?#@&]/.test(addr) ||
    (strictAddress && !isValidChainAddress(normChain, addr))
  ) {
    throw new Error(`Invalid ${normChain} vaultAddress`);
  }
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

  if (normChain === 'ZEC') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    qs.set('label', 'SuperDex Vault');
    if (cleanMemo) qs.set('message', cleanMemo);
    return {
      chain: 'ZEC',
      uri: `zcash:${addr}?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Attach OP_RETURN / shielded memo UTF-8 bytes or call signed register_deposit_intent before sending ZEC.',
    };
  }

  if (normChain === 'DASH') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    qs.set('label', 'SuperDex Vault');
    if (cleanMemo) qs.set('message', cleanMemo);
    return {
      chain: 'DASH',
      uri: `dash:${addr}?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Attach OP_RETURN with memo UTF-8 bytes or call signed register_deposit_intent before sending DASH.',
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

  if (normChain === 'XLM') {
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

  if (normChain === 'ETH' || normChain === 'AVAX' || normChain === 'FLR' || normChain === 'VET') {
    const chainIds = { ETH: 1, AVAX: 43114, FLR: 14, VET: 100009 };
    const cid = chainIds[normChain];
    const dec = Number(assetConfig?.decimals ?? 18);
    let uri;
    if (assetConfig?.tokenContract) {
      const qs = new URLSearchParams();
      qs.set('address', addr);
      if (amt) qs.set('uint256', decimalToAtomicString(amt, dec));
      uri = `ethereum:${assetConfig.tokenContract}@${cid}/transfer?${qs.toString()}`;
    } else {
      const qs = new URLSearchParams();
      if (amt) qs.set('value', decimalToAtomicString(amt, dec));
      uri = `ethereum:${addr}${cid !== 1 ? `@${cid}` : ''}${qs.toString() ? `?${qs.toString()}` : ''}`;
    }
    return {
      chain: normChain,
      uri,
      vaultAddress: addr,
      tokenContract: assetConfig?.tokenContract || null,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: assetConfig?.tokenContract
        ? `EIP-681 ERC-20 transfer (${assetConfig.tokenContract}) on ${normChain}.`
        : `EIP-681 native ${normChain} transfer.`,
    };
  }

  if (normChain === 'XDC') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    return {
      chain: 'XDC',
      uri: `xdc:${addr}${qs.toString() ? `?${qs.toString()}` : ''}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Send native XDC to the destination address (xdc... or 0x... format).',
    };
  }

  if (normChain === 'HBAR') {
    const qs = new URLSearchParams();
    qs.set('to', addr);
    if (amt) qs.set('amount', amt);
    if (cleanMemo) qs.set('memo', cleanMemo);
    return {
      chain: 'HBAR',
      uri: `hedera:mainnet:pay?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: true,
      intentRecommended: false,
      note: 'Hedera HBAR transfer with optional UTF-8 transaction memo.',
    };
  }

  if (normChain === 'XPR') {
    const qs = new URLSearchParams();
    qs.set('to', addr);
    if (amt) qs.set('amount', amt);
    if (cleanMemo) qs.set('memo', cleanMemo);
    return {
      chain: 'XPR',
      uri: `web+xpr:transfer?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: true,
      intentRecommended: false,
      note: 'XPR Network native transfer with zero-gas account name and memo.',
    };
  }

  if (normChain === 'DOGE') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    qs.set('label', 'SuperDex Deposit');
    if (cleanMemo) qs.set('message', cleanMemo);
    return {
      chain: 'DOGE',
      uri: `dogecoin:${addr}?${qs.toString()}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Send native DOGE to the exact deposit address (6-conf finality).',
    };
  }

  if (normChain === 'CC') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    if (cleanMemo) qs.set('memo', cleanMemo);
    return {
      chain: 'CC',
      uri: `canton:${addr}${qs.toString() ? `?${qs.toString()}` : ''}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: true,
      intentRecommended: false,
      note: 'Canton Network CIP-0056 Amulet transfer to PartyId (<hint>::<fingerprint>).',
    };
  }

  if (normChain === 'SUI') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', decimalToAtomicString(amt, Number(assetConfig?.decimals ?? 9)));
    return {
      chain: 'SUI',
      uri: `sui:${addr}${qs.toString() ? `?${qs.toString()}` : ''}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Send native SUI (0x... 32-byte address) with sub-second Mysticeti finality.',
    };
  }

  if (normChain === 'ATOM') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    if (cleanMemo) qs.set('memo', cleanMemo);
    return {
      chain: 'ATOM',
      uri: `cosmos:${addr}${qs.toString() ? `?${qs.toString()}` : ''}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: true,
      intentRecommended: false,
      note: 'Cosmos Hub MsgSend with native UTF-8 transaction memo.',
    };
  }

  if (normChain === 'DOT') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    return {
      chain: 'DOT',
      uri: `polkadot:${addr}${qs.toString() ? `?${qs.toString()}` : ''}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Send native DOT to the Polkadot SS58 address.',
    };
  }

  if (normChain === 'NIGHT') {
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    return {
      chain: 'NIGHT',
      uri: `midnight:${addr}${qs.toString() ? `?${qs.toString()}` : ''}`,
      vaultAddress: addr,
      policyId: assetConfig?.policyId || null,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Send NIGHT via Midnight native address (mn_...) or Cardano partner address (addr1...).',
    };
  }

  if (normChain === 'KAS') {
    const kasBody = addr.replace(/^kaspa:/i, '');
    const qs = new URLSearchParams();
    if (amt) qs.set('amount', amt);
    return {
      chain: 'KAS',
      uri: `kaspa:${kasBody}${qs.toString() ? `?${qs.toString()}` : ''}`,
      vaultAddress: addr,
      memo: cleanMemo,
      memoHex,
      supportsNativeMemoInUri: false,
      intentRecommended: true,
      note: 'Send native KAS to the kaspa: CashAddr address.',
    };
  }

  // IOTA (IOTA Rebased Move / legacy Stardust)
  const qs = new URLSearchParams();
  if (amt) qs.set('amount', decimalToAtomicString(amt, Number(assetConfig?.decimals ?? 9)));
  return {
    chain: 'IOTA',
    uri: `iota:${addr}${qs.toString() ? `?${qs.toString()}` : ''}`,
    vaultAddress: addr,
    memo: cleanMemo,
    memoHex,
    supportsNativeMemoInUri: false,
    intentRecommended: true,
    note: 'Send native IOTA to the IOTA Rebased (0x...) or legacy (iota1...) address.',
  };
}

function stripNodeSpecificReadFields(resp) {
  if (!resp || typeof resp !== 'object' || Array.isArray(resp)) return resp;
  const copy = { ...resp };
  delete copy.nodePublicKey;
  delete copy.lclSeqNo;
  delete copy.rpcDiagnostics;
  delete copy.safeEnclave;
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
    writeTimeoutMs = 45000,
    transport = null,
    WebSocketImpl = null,
    rawJsonWebSocket = false,
  } = {}) {
    this.endpoints = Array.from(
      new Set((endpoints || []).map((u) => String(u || '').trim()).filter(Boolean))
    );
    this.quorumThreshold = quorumThreshold ?? Math.max(1, Math.floor((this.endpoints.length * 2) / 3) + 1);
    this.timeoutMs = timeoutMs;
    this.writeTimeoutMs = Math.max(timeoutMs, writeTimeoutMs);
    this.transport = transport;
    this.WebSocketImpl = WebSocketImpl || (typeof globalThis !== 'undefined' ? globalThis.WebSocket : null);
    this.rawJsonWebSocket = Boolean(rawJsonWebSocket);
  }

  async _sendToEndpoint(endpoint, payload, { readonly = true } = {}) {
    if (this.transport) {
      return this.transport(endpoint, payload, { readonly, timeoutMs: this.timeoutMs });
    }
    const WS = this.WebSocketImpl;
    if (!WS) {
      throw new Error('No WebSocket implementation or custom transport available');
    }
    const effectiveTimeout = readonly ? this.timeoutMs : this.writeTimeoutMs;
    return new Promise((resolve, reject) => {
      let settled = false;
      const ws = new WS(endpoint);
      try { ws.binaryType = 'arraybuffer'; } catch {}
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { ws.close(); } catch {}
        reject(new Error(`Validator timeout (${effectiveTimeout}ms): ${endpoint}`));
      }, effectiveTimeout);

      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { ws.close(); } catch {}
        if (err) reject(err);
        else resolve(val);
      };

      if (this.rawJsonWebSocket) {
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
        return;
      }

      // Authentic HotPocket 0.6.x JSON WebSocket Protocol (Ed25519 challenge-response handshake)
      const priv32 = randomBytes32();
      const pub32 = ed25519.getPublicKey(priv32);
      const hpPubHex = `ed${bytesToHex(pub32)}`;
      let stage = 0; // 0: wait user_challenge, 1: wait server_challenge_response, 2: request sent, 3: input submitted
      let serverChallenge = '';
      let contractId = '';
      let contractVersion = '';
      let readReqId = '';
      let acceptedLedgerSeq = 0;

      const sendHpJson = (obj) => {
        ws.send(utf8ToBytes(JSON.stringify(obj)));
      };

      const decodeWsFrame = async (data) => {
        if (typeof data === 'string') return data;
        if (data instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(data));
        if (ArrayBuffer.isView(data)) return new TextDecoder().decode(data);
        if (typeof Blob !== 'undefined' && data instanceof Blob) return await data.text();
        return String(data);
      };

      ws.onmessage = async (evt) => {
        if (settled) return;
        try {
          const text = await decodeWsFrame(evt.data);
          const m = JSON.parse(text);
          if (!m || typeof m !== 'object') return;

          if (stage === 0 && m.type === 'user_challenge') {
            contractId = String(m.contract_id || '');
            contractVersion = String(m.contract_version || '');
            serverChallenge = bytesToHex(randomBytes32().subarray(0, 16));
            const sig = ed25519.sign(utf8ToBytes(String(m.challenge || '')), priv32);
            sendHpJson({
              type: 'user_challenge_response',
              sig: bytesToHex(sig),
              pubkey: hpPubHex,
              server_challenge: serverChallenge,
              protocol: 'json',
            });
            stage = 1;
            return;
          }

          if (stage === 1 && m.type === 'server_challenge_response') {
            const srvPubHex = String(m.pubkey || '').replace(/^ed/i, '');
            const verifyMsg = utf8ToBytes(serverChallenge + contractId + contractVersion);
            const sigOk = srvPubHex.length === 64 && ed25519.verify(
              hexToBytes(String(m.sig || '')),
              verifyMsg,
              hexToBytes(srvPubHex)
            );
            if (!sigOk) {
              finish(new Error(`HotPocket server_challenge_response signature invalid: ${endpoint}`));
              return;
            }
            stage = 2;
            if (readonly) {
              readReqId = `r_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
              sendHpJson({
                type: 'contract_read_request',
                id: readReqId,
                content: JSON.stringify(payload),
              });
            } else {
              sendHpJson({ type: 'lcl' });
            }
            return;
          }

          if (stage === 2 && readonly && m.type === 'contract_read_response') {
            if (readReqId && m.reply_for && m.reply_for !== readReqId) return;
            const parsed = typeof m.content === 'string' ? JSON.parse(m.content) : m.content;
            finish(null, parsed);
            return;
          }

          if (stage === 2 && !readonly && m.type === 'lcl_response') {
            const maxLedgerSeqNo = Number(m.ledger_seq_no || 0) + 8;
            const containerStr = JSON.stringify({
              input: JSON.stringify(payload),
              nonce: Date.now(),
              max_ledger_seq_no: maxLedgerSeqNo,
            });
            const sig = ed25519.sign(utf8ToBytes(containerStr), priv32);
            sendHpJson({
              type: 'contract_input',
              input_container: containerStr,
              sig: bytesToHex(sig),
            });
            stage = 3;
            return;
          }

          if (stage === 3 && !readonly) {
            if (m.type === 'contract_input_status') {
              if (m.status === 'accepted') {
                acceptedLedgerSeq = Number(m.ledger_seq_no || 0);
                return;
              }
              finish(new Error(`HotPocket input rejected (${m.reason || m.status}): ${endpoint}`));
              return;
            }
            if (m.type === 'contract_output' && Array.isArray(m.outputs) && m.outputs.length > 0) {
              if (acceptedLedgerSeq > 0 && Number(m.ledger_seq_no || 0) < acceptedLedgerSeq) return;
              const parsedOutputs = m.outputs.map((o) => {
                if (typeof o !== 'string') return o;
                try { return JSON.parse(o); } catch { return o; }
              });
              finish(
                null,
                parsedOutputs.length === 1
                  ? parsedOutputs[0]
                  : { ok: true, lclSeqNo: m.ledger_seq_no, outputs: parsedOutputs }
              );
              return;
            }
          }
        } catch (err) {
          finish(err);
        }
      };

      ws.onerror = () => finish(new Error(`WebSocket connection error: ${endpoint}`));
      ws.onclose = () => {
        if (!settled) finish(new Error(`WebSocket closed before response: ${endpoint}`));
      };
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

    // On real HotPocket WebSockets, submitting to one healthy validator gossips the
    // input through BFT consensus across all UNL nodes without duplicate-nonce races.
    if (!this.transport && !this.rawJsonWebSocket) {
      const accepted = [];
      const errors = [];
      for (const ep of this.endpoints) {
        try {
          const resp = await this._sendToEndpoint(ep, signed, { readonly: false });
          accepted.push({ endpoint: ep, response: resp });
          return {
            ok: true,
            acceptedCount: accepted.length,
            requiredQuorum: this.quorumThreshold,
            signedPayload: signed,
            accepted,
            errors,
          };
        } catch (err) {
          errors.push({ endpoint: ep, error: err?.message || String(err) });
        }
      }
      return {
        ok: false,
        acceptedCount: 0,
        requiredQuorum: this.quorumThreshold,
        signedPayload: signed,
        accepted,
        errors,
      };
    }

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
  VALID_EXECUTION_MODES,
  SUPERDEX_COMPLIANT_CATALOG,
  canonicalStringify,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
  generateTraderIdentity,
  deriveTraderIdentity,
  deriveDeterministicRelayKeyHex,
  signSuperDexAction,
  verifySuperDexAction,
  generateQuoteId,
  signExecutableSolverQuote,
  verifyExecutableSolverQuote,
  buildSwapMemo,
  buildCreditMemo,
  buildRfqMemo,
  buildRfqFillMemo,
  buildL1DepositUri,
  isValidMoneroAddress,
  isValidChainAddress,
  SuperDexQuorumClient,
};
