'use strict';

const PRICE_SCALE = 10n ** 12n;

const DEFAULT_ASSETS = {
  BTC: { chain: 'BTC', decimals: 8 },
  LTC: { chain: 'LTC', decimals: 8 },
  XMR: { chain: 'XMR', decimals: 12 },
  ZEC: { chain: 'ZEC', decimals: 8 },
  DASH: { chain: 'DASH', decimals: 8 },
  SOL: { chain: 'SOL', decimals: 9 },
  ALGO: { chain: 'ALGO', decimals: 6 },
  NEAR: { chain: 'NEAR', decimals: 8 },
  ADA: { chain: 'ADA', decimals: 6 },
  XRP: { chain: 'XRP', decimals: 6 },
  XAH: { chain: 'XAH', decimals: 6 },
  XLM: { chain: 'XLM', decimals: 7 },
  RLUSD: { chain: 'XRP', decimals: 6 },
  EVR: { chain: 'XAH', decimals: 6 },
  USDC_SOL: { chain: 'SOL', decimals: 6 },
  EURC_SOL: { chain: 'SOL', decimals: 6 },
  USDC_XLM: { chain: 'XLM', decimals: 7 },
  USDC_ALGO: { chain: 'ALGO', decimals: 6 },
  ETH: { chain: 'ETH', decimals: 18 },
  QNT: { chain: 'ETH', decimals: 18 },
  LINK: { chain: 'ETH', decimals: 18 },
  ONDO: { chain: 'ETH', decimals: 18 },
  WLFI: { chain: 'ETH', decimals: 18 },
  HBAR: { chain: 'HBAR', decimals: 8 },
  XDC: { chain: 'XDC', decimals: 18 },
  SHX: { chain: 'XLM', decimals: 7 },
  ZBCN: { chain: 'SOL', decimals: 6 },
  XPR: { chain: 'XPR', decimals: 4 },
  DOGE: { chain: 'DOGE', decimals: 8 },
  AVAX: { chain: 'AVAX', decimals: 18 },
  CC: { chain: 'CC', decimals: 10 },
  SUI: { chain: 'SUI', decimals: 9 },
  ATOM: { chain: 'ATOM', decimals: 6 },
  DOT: { chain: 'DOT', decimals: 10 },
  FLR: { chain: 'FLR', decimals: 18 },
  NIGHT: { chain: 'NIGHT', decimals: 6 },
  VET: { chain: 'VET', decimals: 18 },
  KAS: { chain: 'KAS', decimals: 8 },
  IOTA: { chain: 'IOTA', decimals: 9 },
};

function toBigInt(val, label = 'amount') {
  if (typeof val === 'bigint') return val;
  if (typeof val === 'number') {
    if (!Number.isSafeInteger(val)) throw new RangeError(`Unsafe integer for ${label}: ${val}`);
    return BigInt(val);
  }
  if (typeof val === 'string') {
    const s = val.trim();
    if (!/^-?\d+$/.test(s)) throw new Error(`Invalid integer string for ${label}: ${val}`);
    return BigInt(s);
  }
  throw new TypeError(`Cannot convert ${typeof val} to BigInt for ${label}`);
}

function parseDecimalToAtomic(decimalStr, decimals, { truncate = false } = {}) {
  const s = String(decimalStr).trim();
  if (!/^\d+(\.\d+)?$/.test(s)) {
    throw new Error(`Invalid non-negative decimal string: ${decimalStr}`);
  }
  const [intPart, fracPart = ''] = s.split('.');
  if (fracPart.length > decimals && !truncate) {
    const extra = fracPart.slice(decimals);
    if (!/^0*$/.test(extra)) {
      throw new Error(`Too many decimal places (${fracPart.length} > ${decimals}): ${decimalStr}`);
    }
  }
  const frac = fracPart.slice(0, decimals).padEnd(decimals, '0');
  return BigInt(intPart + frac);
}

function formatAtomicToDecimal(atomic, decimals) {
  const v = toBigInt(atomic, 'atomic');
  const negative = v < 0n;
  const abs = negative ? -v : v;
  const s = abs.toString().padStart(decimals + 1, '0');
  const intPart = s.slice(0, s.length - decimals);
  const fracPart = decimals > 0 ? s.slice(s.length - decimals).replace(/0+$/, '') : '';
  const body = fracPart.length > 0 ? `${intPart}.${fracPart}` : intPart;
  return negative ? `-${body}` : body;
}

/**
 * Converts a human quote-per-base decimal price string (e.g. "40000" XRP per BTC)
 * into scaled atomic-to-atomic price = (quoteAtomic / baseAtomic) * PRICE_SCALE.
 */
function priceFromHumanDecimal(humanPriceStr, baseDecimals, quoteDecimals) {
  const scaled12 = parseDecimalToAtomic(humanPriceStr, 12, { truncate: false });
  const diff = quoteDecimals - baseDecimals;
  if (diff >= 0) return scaled12 * (10n ** BigInt(diff));
  return scaled12 / (10n ** BigInt(-diff));
}

function quoteForBaseFloor(baseAtomic, priceScaled) {
  const b = toBigInt(baseAtomic, 'baseAtomic');
  const p = toBigInt(priceScaled, 'priceScaled');
  return (b * p) / PRICE_SCALE;
}

function quoteForBaseCeil(baseAtomic, priceScaled) {
  const b = toBigInt(baseAtomic, 'baseAtomic');
  const p = toBigInt(priceScaled, 'priceScaled');
  if (b === 0n || p === 0n) return 0n;
  return (b * p + PRICE_SCALE - 1n) / PRICE_SCALE;
}

function baseForQuoteFloor(quoteAtomic, priceScaled) {
  const q = toBigInt(quoteAtomic, 'quoteAtomic');
  const p = toBigInt(priceScaled, 'priceScaled');
  if (p <= 0n) throw new RangeError('priceScaled must be positive');
  return (q * PRICE_SCALE) / p;
}

function isqrt(n) {
  const v = toBigInt(n, 'isqrt');
  if (v < 0n) throw new RangeError('Square root of negative BigInt');
  if (v < 2n) return v;
  let x0 = v;
  let x1 = (x0 + 1n) >> 1n;
  while (x1 < x0) {
    x0 = x1;
    x1 = (x1 + v / x1) >> 1n;
  }
  return x0;
}

function parsePair(pair) {
  if (typeof pair !== 'string' || !pair.includes('/')) {
    throw new Error(`Invalid market pair: ${pair}`);
  }
  const [baseAsset, quoteAsset] = pair.split('/');
  if (!baseAsset || !quoteAsset || baseAsset === quoteAsset) {
    throw new Error(`Invalid market pair: ${pair}`);
  }
  return { baseAsset, quoteAsset };
}

function getAssetDecimals(config, asset) {
  return config?.assets?.[asset]?.decimals ?? DEFAULT_ASSETS[asset]?.decimals ?? 6;
}

module.exports = {
  PRICE_SCALE,
  DEFAULT_ASSETS,
  toBigInt,
  parseDecimalToAtomic,
  formatAtomicToDecimal,
  priceFromHumanDecimal,
  quoteForBaseFloor,
  quoteForBaseCeil,
  baseForQuoteFloor,
  isqrt,
  parsePair,
  getAssetDecimals,
};
