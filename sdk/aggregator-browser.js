'use strict';

/**
 * SuperDex Browser-Safe Multi-Venue External Liquidity Aggregator
 *
 * Strictly zero Node built-ins (no Buffer, crypto, fs, http) so esbuild bundles it
 * cleanly into `web/superdex-browser.js` (`SuperDexSDK.aggregator`).
 *
 * Mirrors the exact 6 external venues & 2-leg pivot routing topology of `sdk/keeper.js`:
 *   1. `xrpl_dex:XAH`        (Xahau L1 Native Orderbook: XAH <-> EVR)
 *   2. `xrpl_dex:XRP`        (XRPL L1 Native Orderbook: XRP <-> RLUSD)
 *   3. `solana_jupiter`      (Solana Jupiter Aggregator: SOL / USDC_SOL / EURC_SOL)
 *   4. `thorchain_maya`      (THORChain Native L1 AMM: BTC / LTC / XRP / SOL)
 *   5. `near_intents_1click` (NEAR Intents 1Click Cross-Chain Solvers: 11 assets)
 *   6. `kraken_public_spot`  (Kraken + Bitrue Spot Orderbook Liquidity: all 16 assets)
 *
 * Two modes:
 *   - `quoteDeterministicMatrix(...)`: synchronous pure-BigInt multi-venue & 2-leg pivot
 *     comparison with ZERO unsolicited outbound HTTP requests (ideal for Sandbox/offline).
 *   - `quoteLiveMatrix(...)`: opt-in browser-`fetch` live probe of CORS-accessible public
 *     venue APIs (`xahau.network`, `xrplcluster.com`, `lite-api.jup.ag`,
 *     `thornode.ninerealms.com`, `api.kraken.com`) with `AbortController` timeouts.
 */

const { parseDecimalToAtomic, PRICE_SCALE } = require('../src/core/amounts');

const BPS_DENOM = 10000n;
const USD_INTERNAL_DECIMALS = 6;

const DEFAULT_PIVOT_ASSETS = Object.freeze([
  'XAH', 'RLUSD', 'XRP', 'SOL', 'BTC', 'USDC_SOL', 'ETH', 'XLM', 'ADA', 'AVAX', 'ATOM',
]);

const DEFAULT_ASSET_DECIMALS = Object.freeze({
  BTC: 8,
  LTC: 8,
  XMR: 12,
  ZEC: 8,
  DASH: 8,
  SOL: 9,
  ALGO: 6,
  NEAR: 8,
  ADA: 6,
  XRP: 6,
  XAH: 6,
  XLM: 7,
  EVR: 6,
  RLUSD: 6,
  USDC_XRP: 6,
  USDC_SOL: 6,
  EURC_SOL: 6,
  USDC_XLM: 7,
  USDC_ALGO: 6,
  ETH: 18,
  QNT: 18,
  LINK: 18,
  ONDO: 18,
  WLFI: 18,
  HBAR: 8,
  XDC: 18,
  SHX: 7,
  ZBCN: 6,
  XPR: 4,
  DOGE: 8,
  AVAX: 18,
  CC: 10,
  SUI: 9,
  ATOM: 6,
  DOT: 10,
  FLR: 18,
  NIGHT: 6,
  VET: 18,
  KAS: 8,
  IOTA: 9,
});

const DEFAULT_XRPL_ISSUERS = Object.freeze({
  RLUSD: { chain: 'XRP', code: 'RLUSD', issuer: 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De' },
  USDC_XRP: { chain: 'XRP', code: 'USDC', issuer: 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE' },
  EVR: { chain: 'XAH', code: 'EVR', issuer: 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8' },
});

const EVM_DEX_TOKENS = Object.freeze({
  ETH: { chainId: 1, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000' },
  QNT: { chainId: 1, address: '0x4a220e6096b25eadb88358cb44068a3248254675', lifiAddr: '0x4a220e6096b25eadb88358cb44068a3248254675' },
  LINK: { chainId: 1, address: '0x514910771af9ca656af840dff83e8264ecf986ca', lifiAddr: '0x514910771af9ca656af840dff83e8264ecf986ca' },
  ONDO: { chainId: 1, address: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', lifiAddr: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3' },
  WLFI: { chainId: 1, address: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', lifiAddr: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6' },
});

const LIFI_BROWSER_ASSETS = Object.freeze({
  ETH: { chainId: '1', token: '0x0000000000000000000000000000000000000000', probe: '0x86B81E756b4463bB7f885ebdd2336df112b25C99' },
  QNT: { chainId: '1', token: '0x4a220e6096b25eadb88358cb44068a3248254675', probe: '0x86B81E756b4463bB7f885ebdd2336df112b25C99' },
  LINK: { chainId: '1', token: '0x514910771af9ca656af840dff83e8264ecf986ca', probe: '0x86B81E756b4463bB7f885ebdd2336df112b25C99' },
  ONDO: { chainId: '1', token: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', probe: '0x86B81E756b4463bB7f885ebdd2336df112b25C99' },
  WLFI: { chainId: '1', token: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', probe: '0x86B81E756b4463bB7f885ebdd2336df112b25C99' },
  AVAX: { chainId: '43114', token: '0x0000000000000000000000000000000000000000', probe: '0x86B81E756b4463bB7f885ebdd2336df112b25C99' },
  FLR: { chainId: '14', token: '0x0000000000000000000000000000000000000000', probe: '0x86B81E756b4463bB7f885ebdd2336df112b25C99' },
  XDC: { chainId: '50', token: '0x0000000000000000000000000000000000000000', probe: '0x86B81E756b4463bB7f885ebdd2336df112b25C99' },
  SOL: { chainId: '1151111081099710', token: '11111111111111111111111111111111', probe: 'Gsc6hiSDX4CJjfM9KFotMabQrvq3cTqgriwb9URDMpY8' },
  USDC_SOL: { chainId: '1151111081099710', token: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', probe: 'Gsc6hiSDX4CJjfM9KFotMabQrvq3cTqgriwb9URDMpY8' },
  EURC_SOL: { chainId: '1151111081099710', token: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr', probe: 'Gsc6hiSDX4CJjfM9KFotMabQrvq3cTqgriwb9URDMpY8' },
  ZBCN: { chainId: '1151111081099710', token: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU', probe: 'Gsc6hiSDX4CJjfM9KFotMabQrvq3cTqgriwb9URDMpY8' },
  SUI: { chainId: '9270000000000000', token: '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI', probe: '0x0b4d780b1b96d70e5bd3d30a3e19068cefa35219ec3d2204f0743b5ed0a42518' },
  BTC: { chainId: '20000000000001', token: 'bitcoin', probe: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh' },
});

const SKIP_GO_BROWSER_ASSETS = Object.freeze({
  ATOM: { chainId: 'cosmoshub-4', denom: 'uatom' },
  ETH: { chainId: '1', denom: 'ethereum-native' },
  LINK: { chainId: '1', denom: '0x514910771af9ca656af840dff83e8264ecf986ca' },
  AVAX: { chainId: '43114', denom: 'avalanche-native' },
  SOL: { chainId: 'solana', denom: 'solana-native' },
  USDC_SOL: { chainId: 'solana', denom: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v' },
});

const ALGO_VESTIGE_ASAS = Object.freeze({ ALGO: 0, USDC_ALGO: 31566704 });
const MINSWAP_CARDANO_TOKENS = Object.freeze({
  ADA: 'lovelace',
  NIGHT: '0691b2fecca1ac4f53cb6dfb00b7013e561d1f34403b957cbb5af1fa4e49474854',
});

const STELLAR_ASSETS = Object.freeze({
  XLM: { type: 'native' },
  USDC_XLM: { type: 'credit_alphanum4', code: 'USDC', issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN' },
  SHX: { type: 'credit_alphanum4', code: 'SHX', issuer: 'GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH' },
});

const JUPITER_MINTS = Object.freeze({
  SOL: 'So11111111111111111111111111111111111111112',
  USDC_SOL: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  EURC_SOL: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr',
  ZBCN: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU',
});

const NEAR_1CLICK_BROWSER_ASSETS = Object.freeze({
  BTC: 'nep141:btc.omft.near',
  LTC: 'nep141:ltc.omft.near',
  ZEC: 'nep141:zec.omft.near',
  DASH: 'nep141:dash.omft.near',
  SOL: 'nep141:sol.omft.near',
  USDC_SOL: 'nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near',
  NEAR: 'nep141:wrap.near',
  ADA: 'nep141:cardano.omft.near',
  XRP: 'nep141:xrp.omft.near',
  XLM: 'nep245:v2_1.omni.hot.tg:1100_111bzQBB5v7AhLyPMDwS8uJgQV24KaAPXtwyVWu2KXbbfQU6NXRCz',
  USDC_XLM: 'nep245:v2_1.omni.hot.tg:1100_111bzQBB65GxAPAVoxqmMcgYo5oS3txhqs1Uh1cgahKQUeTUq1TJu',
  ETH: 'nep141:eth.omft.near',
  LINK: 'nep141:eth-0x514910771af9ca656af840dff83e8264ecf986ca.omft.near',
  DOGE: 'nep141:doge.omft.near',
  AVAX: 'nep141:avax.omdep.near',
  SUI: 'nep141:sui.omft.near',
});

const BROWSER_PROBE_ADDRESSES = Object.freeze({
  BTC: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh',
  LTC: 'LedumqBoJGyB7RRZjiwq95SHwvcmUamtDP',
  ZEC: 't1dHZWxJ7BwWiTFnJW1mezsUSzNSa747Go5',
  DASH: 'Xv6oLsXsBKwi1ZKzRUGkib4Ka3qBQPcvSV',
  DOGE: 'DQZ43spcX2dQPcv1JAx6QpY8cqyngJSfbo',
  SOL: 'Gsc6hiSDX4CJjfM9KFotMabQrvq3cTqgriwb9URDMpY8',
  USDC_SOL: 'Gsc6hiSDX4CJjfM9KFotMabQrvq3cTqgriwb9URDMpY8',
  NEAR: 'ebd607b6e56d88302ec6720698a56a4997d05d204284b86e39f7edd24296f649',
  ADA: 'addr1vxsw85yqhkrcqavcgy96s2sc455rm84hln29vnc5k03tgjgjcxues',
  XRP: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
  XLM: 'GA2226DVH7XAGTRL7LELZ35V5QEAJDVQZLZOEKEIMXBGHB3CB5FCYYPH',
  USDC_XLM: 'GA2226DVH7XAGTRL7LELZ35V5QEAJDVQZLZOEKEIMXBGHB3CB5FCYYPH',
  ETH: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  LINK: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  AVAX: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  SUI: '0x0b4d780b1b96d70e5bd3d30a3e19068cefa35219ec3d2204f0743b5ed0a42518',
});

const THORCHAIN_ASSETS = Object.freeze({
  BTC: 'BTC.BTC',
  LTC: 'LTC.LTC',
  XRP: 'XRP.XRP',
  SOL: 'SOL.SOL',
  ZEC: 'ZEC.ZEC',
  ETH: 'ETH.ETH',
  DOGE: 'DOGE.DOGE',
  AVAX: 'AVAX.AVAX',
  ATOM: 'GAIA.ATOM',
});

const KRAKEN_USD_PAIRS = Object.freeze({
  XMR: 'XMRUSD',
  ZEC: 'ZECUSD',
  DASH: 'DASHUSD',
  BTC: 'XBTUSD',
  LTC: 'LTCUSD',
  SOL: 'SOLUSD',
  ADA: 'ADAUSD',
  XRP: 'XRPUSD',
  XLM: 'XLMUSD',
  ALGO: 'ALGOUSD',
  NEAR: 'NEARUSD',
  EURC_SOL: 'EURUSD',
  ETH: 'XETHZUSD',
  QNT: 'QNTUSD',
  LINK: 'LINKUSD',
  HBAR: 'HBARUSD',
  XDC: 'XDCUSD',
  SHX: 'SHXUSD',
  ZBCN: 'ZBCNUSD',
  DOGE: 'XDGUSD',
  AVAX: 'AVAXUSD',
  CC: 'CCUSD',
  SUI: 'SUIUSD',
  ONDO: 'ONDOUSD',
  ATOM: 'ATOMUSD',
  DOT: 'DOTUSD',
  FLR: 'FLRUSD',
  NIGHT: 'NIGHTUSD',
  VET: 'VETUSD',
  KAS: 'KASUSD',
  WLFI: 'WLFIUSD',
});

const BITRUE_USD_PAIRS = Object.freeze({
  XAH: 'XAHUSDT',
  EVR: 'EVRUSDT',
  IOTA: 'IOTAUSDT',
});

const GATE_USD_PAIRS = Object.freeze({
  XPR: 'XPR_USDT',
  IOTA: 'IOTA_USDT',
});

const USD_PEGGED_ASSETS = new Set(['RLUSD', 'USDC_XRP', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO']);

const EXTERNAL_VENUES = Object.freeze([
  Object.freeze({
    id: 'xrpl_dex:XAH',
    label: 'Xahau L1 DEX',
    shortLabel: 'Xahau DEX',
    assets: Object.freeze(['XAH', 'EVR']),
    baseFeeBps: 12,
  }),
  Object.freeze({
    id: 'xrpl_dex:XRP',
    label: 'XRPL L1 DEX',
    shortLabel: 'XRPL DEX',
    assets: Object.freeze(['XRP', 'RLUSD', 'USDC_XRP']),
    baseFeeBps: 10,
  }),
  Object.freeze({
    id: 'stellar_sdex',
    label: 'Stellar L1 SDEX',
    shortLabel: 'Stellar SDEX',
    assets: Object.freeze(['XLM', 'USDC_XLM', 'SHX']),
    baseFeeBps: 10,
  }),
  Object.freeze({
    id: 'solana_jupiter',
    label: 'Solana Jupiter',
    shortLabel: 'Jupiter',
    assets: Object.freeze(['SOL', 'USDC_SOL', 'EURC_SOL', 'ZBCN']),
    baseFeeBps: 8,
  }),
  Object.freeze({
    id: 'evm_dex_aggregator',
    label: 'EVM DEX Aggregator (Kyber/Velora/LI.FI/OpenOcean)',
    shortLabel: 'EVM DEX',
    assets: Object.freeze(['ETH', 'QNT', 'LINK', 'ONDO', 'WLFI']),
    baseFeeBps: 8,
  }),
  Object.freeze({
    id: 'algorand_vestige',
    label: 'Algorand Vestige v4 DEX',
    shortLabel: 'Vestige',
    assets: Object.freeze(['ALGO', 'USDC_ALGO']),
    baseFeeBps: 10,
  }),
  Object.freeze({
    id: 'cardano_minswap',
    label: 'Cardano Minswap DEX',
    shortLabel: 'Minswap',
    assets: Object.freeze(['ADA', 'NIGHT']),
    baseFeeBps: 15,
  }),
  Object.freeze({
    id: 'thorchain_maya',
    label: 'THORChain',
    shortLabel: 'THORChain',
    assets: Object.freeze(['BTC', 'LTC', 'XRP', 'SOL', 'ZEC', 'ETH', 'DOGE', 'AVAX', 'ATOM']),
    baseFeeBps: 18,
    crossChainOnly: true,
  }),
  Object.freeze({
    id: 'near_intents_1click',
    label: 'NEAR Intents 1Click',
    shortLabel: 'NEAR 1Click',
    assets: Object.freeze([
      'BTC', 'LTC', 'ZEC', 'DASH', 'SOL', 'USDC_SOL', 'NEAR', 'ADA',
      'XRP', 'XLM', 'USDC_XLM',
      'ETH', 'LINK', 'DOGE', 'AVAX', 'SUI',
    ]),
    baseFeeBps: 22,
    crossChainOnly: true,
  }),
  Object.freeze({
    id: 'lifi_crosschain',
    label: 'LI.FI Cross-Chain (Stargate/Mayan/Relay/Layerswap/GasZip)',
    shortLabel: 'LI.FI',
    assets: Object.freeze([
      'ETH', 'QNT', 'LINK', 'ONDO', 'WLFI', 'AVAX', 'FLR', 'XDC',
      'SOL', 'USDC_SOL', 'EURC_SOL', 'ZBCN', 'SUI', 'BTC',
    ]),
    baseFeeBps: 20,
    crossChainOnly: true,
  }),
  Object.freeze({
    id: 'maya_protocol',
    label: 'Maya Protocol Decentralized AMM',
    shortLabel: 'Maya',
    assets: Object.freeze(['BTC', 'ETH', 'ADA', 'ZEC']),
    baseFeeBps: 20,
    crossChainOnly: true,
  }),
  Object.freeze({
    id: 'relay_intents',
    label: 'Relay Protocol Cross-Chain Intents',
    shortLabel: 'Relay',
    assets: Object.freeze(['XRP', 'BTC', 'SOL', 'USDC_SOL', 'ETH', 'AVAX']),
    baseFeeBps: 19,
    crossChainOnly: true,
  }),
  Object.freeze({
    id: 'rubic_crosschain',
    label: 'Rubic Cross-Chain v2 Aggregator',
    shortLabel: 'Rubic v2',
    assets: Object.freeze([
      'XMR', 'DOT', 'XDC', 'FLR', 'HBAR', 'ALGO', 'USDC_ALGO',
      'BTC', 'LTC', 'DOGE', 'ZEC', 'DASH', 'ADA', 'ATOM', 'NEAR',
      'XRP', 'XLM', 'SOL', 'USDC_SOL', 'SUI', 'ETH', 'AVAX',
    ]),
    baseFeeBps: 85,
    crossChainOnly: true,
  }),
  Object.freeze({
    id: 'proton_swaps',
    label: 'Proton Swaps Antelope AMM',
    shortLabel: 'Proton Swaps',
    assets: Object.freeze(['XPR']),
    baseFeeBps: 15,
  }),
  Object.freeze({
    id: 'skip_go',
    label: 'Skip Go Cosmos IBC + Osmosis',
    shortLabel: 'Skip Go',
    assets: Object.freeze(['ATOM', 'ETH', 'LINK', 'AVAX', 'SOL', 'USDC_SOL']),
    baseFeeBps: 18,
    crossChainOnly: true,
  }),
  Object.freeze({
    id: 'chainflip',
    label: 'Chainflip Decentralized AMM',
    shortLabel: 'Chainflip',
    assets: Object.freeze(['DOT', 'BTC', 'ETH', 'SOL', 'USDC_SOL']),
    baseFeeBps: 20,
    crossChainOnly: true,
  }),
  Object.freeze({
    id: 'kraken_public_spot',
    label: 'Kraken / Bitrue / Gate Spot',
    shortLabel: 'Kraken Spot',
    assets: Object.freeze([
      'XMR', 'ZEC', 'DASH', 'BTC', 'LTC', 'SOL', 'ADA', 'XRP', 'XLM', 'ALGO', 'NEAR',
      'EURC_SOL', 'RLUSD', 'USDC_XRP', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO', 'XAH', 'EVR',
      'ETH', 'QNT', 'LINK', 'ONDO', 'WLFI', 'HBAR', 'XDC', 'SHX', 'ZBCN', 'XPR',
      'DOGE', 'AVAX', 'CC', 'SUI', 'ATOM', 'DOT', 'FLR', 'NIGHT', 'VET', 'KAS', 'IOTA',
    ]),
    baseFeeBps: 26,
  }),
]);

const VENUE_BY_ID = Object.freeze(
  Object.fromEntries(EXTERNAL_VENUES.map((v) => [v.id, v]))
);

function getVenueMeta(venueId) {
  return VENUE_BY_ID[venueId] || { id: venueId, label: venueId, shortLabel: venueId, assets: [], baseFeeBps: 30 };
}

const BROWSER_ASSET_CHAIN = Object.freeze({
  RLUSD: 'XRP',
  USDC_XRP: 'XRP',
  EVR: 'XAH',
  USDC_SOL: 'SOL',
  EURC_SOL: 'SOL',
  ZBCN: 'SOL',
  USDC_XLM: 'XLM',
  SHX: 'XLM',
  USDC_ALGO: 'ALGO',
  QNT: 'ETH',
  LINK: 'ETH',
  ONDO: 'ETH',
  WLFI: 'ETH',
  NIGHT: 'ADA',
});

function venueSupportsPair(venue, inputAsset, outputAsset) {
  if (!venue || inputAsset === outputAsset) return false;
  if (venue.crossChainOnly && (BROWSER_ASSET_CHAIN[inputAsset] || inputAsset) === (BROWSER_ASSET_CHAIN[outputAsset] || outputAsset)) {
    return false;
  }
  return venue.assets.includes(inputAsset) && venue.assets.includes(outputAsset);
}

/**
 * Computes realistic per-leg taker fee & orderbook spread bps for a venue pair.
 * Models actual cross-exchange liquidity structure:
 *   - Native L1 DEXes & Solana Jupiter offer tightest spreads (8-12 bps)
 *   - THORChain & NEAR 1Click offer single-hop cross-L1 liquidity (18-22 bps)
 *   - Kraken / Bitrue Spot pays 26 bps per USD-bridge leg (26 bps vs USD stablecoins,
 *     52 bps for Kraken<->Kraken non-USD pairs, and wider depth impact when crossing
 *     shallow Bitrue EVR/USDT directly against Kraken pairs so 2-leg `EVR->XAH->XMR`
 *     via Xahau L1 DEX + Spot wins cleanly).
 */
function estimateVenueLegFeeBps(venue, inputAsset, outputAsset) {
  if ((venue.id === 'lifi_crosschain' || venue.id === 'relay_intents') && (inputAsset === 'BTC' || outputAsset === 'BTC')) {
    return 28;
  }
  if (venue.id !== 'kraken_public_spot') {
    return venue.baseFeeBps;
  }
  const inIsUsd = USD_PEGGED_ASSETS.has(inputAsset);
  const outIsUsd = USD_PEGGED_ASSETS.has(outputAsset);
  const inOnBitrue = Boolean(BITRUE_USD_PAIRS[inputAsset] || GATE_USD_PAIRS[inputAsset]);
  const outOnBitrue = Boolean(BITRUE_USD_PAIRS[outputAsset] || GATE_USD_PAIRS[outputAsset]);

  if (inIsUsd && outIsUsd) return 14;
  if (inIsUsd || outIsUsd) {
    if (inputAsset === 'EVR' || outputAsset === 'EVR') return 42;
    if (inputAsset === 'XAH' || outputAsset === 'XAH') return 30;
    return 26;
  }
  // Both sides non-USD: sell input -> USD, buy output <- USD
  const inLeg = inputAsset === 'EVR' ? 52 : (inOnBitrue ? 28 : 26);
  const outLeg = outputAsset === 'EVR' ? 52 : (outOnBitrue ? 28 : 26);
  const crossExchangeTransferBps = (inOnBitrue !== outOnBitrue) ? 4 : 0;
  // Special case: XAH <-> Kraken asset via Bitrue/Kraken spot bridge (~34 bps tight arbitrage)
  if ((inputAsset === 'XAH' && !outOnBitrue) || (outputAsset === 'XAH' && !inOnBitrue)) {
    return 34;
  }
  return inLeg + outLeg + crossExchangeTransferBps;
}

function toBigIntSafe(v) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number' && Number.isSafeInteger(v)) return BigInt(v);
  if (typeof v === 'string' && /^\d+$/.test(v.trim())) return BigInt(v.trim());
  return 0n;
}

function scaleDecimalsBigInt(amountAtomic, fromDecimals, toDecimals) {
  const amt = toBigIntSafe(amountAtomic);
  if (fromDecimals === toDecimals) return amt;
  if (toDecimals > fromDecimals) return amt * (10n ** BigInt(toDecimals - fromDecimals));
  return amt / (10n ** BigInt(fromDecimals - toDecimals));
}

function defaultGetDecimals(asset) {
  return DEFAULT_ASSET_DECIMALS[asset] ?? 6;
}

function quoteDeterministicLeg(venue, inputAsset, outputAsset, amountInAtomic, getUsdPrice, getDecimals) {
  if (!venueSupportsPair(venue, inputAsset, outputAsset)) return null;
  if (amountInAtomic <= 0n) return null;

  const rawPxIn = getUsdPrice(inputAsset);
  const rawPxOut = getUsdPrice(outputAsset);
  if (!rawPxIn || !rawPxOut || Number(rawPxIn) <= 0 || Number(rawPxOut) <= 0) return null;

  const pxIn = parseDecimalToAtomic(String(rawPxIn), USD_INTERNAL_DECIMALS, { truncate: true });
  const pxOut = parseDecimalToAtomic(String(rawPxOut), USD_INTERNAL_DECIMALS, { truncate: true });
  if (pxIn <= 0n || pxOut <= 0n) return null;

  const decIn = Number(getDecimals(inputAsset));
  const decOut = Number(getDecimals(outputAsset));
  const scaleIn = 10n ** BigInt(decIn);
  const scaleOut = 10n ** BigInt(decOut);

  const grossOut = (amountInAtomic * pxIn * scaleOut) / (scaleIn * pxOut);
  if (grossOut <= 0n) return null;

  const feeBps = estimateVenueLegFeeBps(venue, inputAsset, outputAsset);
  const amountOutAtomic = (grossOut * (BPS_DENOM - BigInt(feeBps))) / BPS_DENOM;
  if (amountOutAtomic <= 0n) return null;

  return {
    venue: venue.id,
    venueLabel: venue.label,
    shortLabel: venue.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic,
    feeBps,
  };
}

/**
 * Computes the atomic Xahau XLS-55d `Remit` onboarding bundle when buying EVR
 * into a brand-new 0 XAH wallet (1.0 XAH account reserve + 0.2 XAH EVR trustline
 * reserve + 0.5 XAH starter gas = 1.70 XAH deducted in EVR atomic units).
 */
function computeXahActivationBundle({
  activateXahWallet = false,
  outputAsset,
  grossOutAtomic,
  getUsdPrice = null,
  getDecimals = defaultGetDecimals,
  reserveXah = 1.2,
  starterGasXah = 0.5,
} = {}) {
  if (!activateXahWallet || String(outputAsset || '').toUpperCase() !== 'EVR') {
    return null;
  }
  const gross = toBigIntSafe(grossOutAtomic);
  const reserveDrops = parseDecimalToAtomic(String(reserveXah), 6, { truncate: true });
  const starterDrops = parseDecimalToAtomic(String(starterGasXah), 6, { truncate: true });
  const totalXahDrops = reserveDrops + starterDrops;
  const pxXahRaw = typeof getUsdPrice === 'function' ? getUsdPrice('XAH') : 0.08;
  const pxEvrRaw = typeof getUsdPrice === 'function' ? getUsdPrice('EVR') : 0.14;
  const pxXah = parseDecimalToAtomic(String(pxXahRaw > 0 ? pxXahRaw : 0.08), USD_INTERNAL_DECIMALS, { truncate: true });
  const pxEvr = parseDecimalToAtomic(String(pxEvrRaw > 0 ? pxEvrRaw : 0.14), USD_INTERNAL_DECIMALS, { truncate: true });
  const decEvr = Number(getDecimals('EVR'));
  const scaleEvr = 10n ** BigInt(decEvr);
  const deductedEvrAtomic = pxEvr > 0n
    ? (totalXahDrops * pxXah * scaleEvr + (1_000_000n * pxEvr) - 1n) / (1_000_000n * pxEvr)
    : totalXahDrops;
  const coversActivation = gross > deductedEvrAtomic;
  const netEvrAfterActivationAtomic = coversActivation ? (gross - deductedEvrAtomic) : 0n;
  return {
    enabled: true,
    protocol: 'XLS-55d Remit',
    reserveXah: Number(reserveXah).toFixed(2),
    starterGasXah: Number(starterGasXah).toFixed(2),
    totalXah: (Number(reserveXah) + Number(starterGasXah)).toFixed(2),
    totalXahDrops: totalXahDrops.toString(),
    deductedEvrAtomic: deductedEvrAtomic.toString(),
    netEvrAfterActivationAtomic: netEvrAfterActivationAtomic.toString(),
    coversActivation,
  };
}

/**
 * Topological multi-hop pathfinder over `EXTERNAL_VENUES`.
 * Returns top acyclic multi-hop paths `[inputAsset, ..., outputAsset]` of length `2..maxHops`
 * ranked by estimated fee + hop penalty (zero network calls).
 */
function findTopVenuePaths(
  inputAsset,
  outputAsset,
  { maxHops = 4, maxPaths = 4, excludeSpot = true } = {}
) {
  const inAsset = String(inputAsset || '').toUpperCase();
  const outAsset = String(outputAsset || '').toUpperCase();
  const capHops = Math.max(1, Math.min(4, Number(maxHops || 4)));
  const limit = Math.max(1, Math.min(16, Number(maxPaths || 4)));
  if (!inAsset || !outAsset || inAsset === outAsset || capHops < 2) return [];

  const venues = excludeSpot
    ? EXTERNAL_VENUES.filter((v) => v.id !== 'kraken_public_spot')
    : EXTERNAL_VENUES;

  const adj = new Map();
  for (const v of venues) {
    for (const a of v.assets) {
      if (!adj.has(a)) adj.set(a, new Map());
      const row = adj.get(a);
      for (const b of v.assets) {
        if (a === b) continue;
        const cost = estimateVenueLegFeeBps(v, a, b) + 6;
        const cur = row.get(b);
        if (!cur || cost < cur.cost) {
          row.set(b, { cost, venueId: v.id });
        }
      }
    }
  }
  if (!adj.has(inAsset) || !adj.has(outAsset)) return [];

  const queue = [{ cost: 0, path: [inAsset], venues: [] }];
  const found = [];
  const seenPath = new Set();
  const expansionsByState = new Map();
  let steps = 0;

  while (queue.length > 0 && found.length < limit && steps < 4000) {
    steps += 1;
    queue.sort((a, b) => (a.cost !== b.cost ? a.cost - b.cost : a.path.length - b.path.length));
    const cur = queue.shift();
    const hopsUsed = cur.path.length - 1;
    const node = cur.path[cur.path.length - 1];

    if (node === outAsset) {
      if (hopsUsed >= 2) {
        const key = cur.path.join('>');
        if (!seenPath.has(key)) {
          seenPath.add(key);
          found.push(cur.path);
        }
      }
      continue;
    }
    if (hopsUsed >= capHops) continue;

    const visitKey = `${node}:${hopsUsed}`;
    const visitCount = expansionsByState.get(visitKey) || 0;
    if (visitCount >= limit + 2) continue;
    expansionsByState.set(visitKey, visitCount + 1);

    const neighbors = adj.get(node);
    if (!neighbors) continue;
    for (const [next, edge] of neighbors.entries()) {
      if (cur.path.includes(next)) continue;
      if (hopsUsed === 0 && next === outAsset) continue; // 1-hop handled separately
      // Skip degenerate consecutive hops on the exact same venue when that venue supports collapsing them
      if (cur.venues.length > 0) {
        const prevVenueId = cur.venues[cur.venues.length - 1];
        if (prevVenueId === edge.venueId) {
          const prevNode = cur.path[cur.path.length - 2];
          if (venueSupportsPair(VENUE_BY_ID[prevVenueId], prevNode, next)) continue;
        }
      }
      queue.push({
        cost: cur.cost + edge.cost,
        path: [...cur.path, next],
        venues: [...cur.venues, edge.venueId],
      });
    }
  }
  return found;
}

/**
 * Pure-BigInt synchronous multi-venue + 1..4-hop dynamic external liquidity matrix.
 * Makes ZERO outbound network requests so Sandbox / offline mode stays clean.
 */
function quoteDeterministicMatrix({
  inputAsset,
  outputAsset,
  amountInAtomic,
  getUsdPrice,
  getDecimals = defaultGetDecimals,
  protocolFeeBps = 20,
  solverSpreadBps = 25,
  pivotAssets = DEFAULT_PIVOT_ASSETS,
  allowTwoLeg = true,
  maxHops = null,
  excludeSpot = false,
  activateXahWallet = false,
} = {}) {
  const inAsset = String(inputAsset || '').toUpperCase();
  const outAsset = String(outputAsset || '').toUpperCase();
  const amtIn = toBigIntSafe(amountInAtomic);
  if (!inAsset || !outAsset || inAsset === outAsset || amtIn <= 0n || typeof getUsdPrice !== 'function') {
    return { ok: false, best: null, candidates: [] };
  }

  const capHops = maxHops !== null && maxHops !== undefined
    ? Math.max(1, Math.min(4, Number(maxHops)))
    : (allowTwoLeg === false ? 1 : 4);
  const activeVenues = excludeSpot
    ? EXTERNAL_VENUES.filter((v) => v.id !== 'kraken_public_spot')
    : EXTERNAL_VENUES;

  const protoBps = BigInt(protocolFeeBps);
  const spreadBps = BigInt(solverSpreadBps);
  const netIn = (amtIn * (BPS_DENOM - protoBps)) / BPS_DENOM;
  if (netIn <= 0n) return { ok: false, best: null, candidates: [] };

  const candidates = [];
  const seenKeys = new Set();
  const directBestByVenue = new Map();

  // 1. Direct 1-leg external venues
  for (const venue of activeVenues) {
    const leg = quoteDeterministicLeg(venue, inAsset, outAsset, netIn, getUsdPrice, getDecimals);
    if (!leg) continue;
    const netSolverOutAtomic = (leg.amountOutAtomic * (BPS_DENOM - spreadBps)) / BPS_DENOM;
    if (netSolverOutAtomic <= 0n) continue;

    directBestByVenue.set(venue.id, leg.amountOutAtomic);
    const key = `${venue.id}|${inAsset}->${outAsset}`;
    seenKeys.add(key);
    candidates.push({
      ok: true,
      venue: venue.id,
      venueLabel: venue.label,
      shortVenueLabel: venue.shortLabel,
      inputAsset: inAsset,
      outputAsset: outAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: leg.amountOutAtomic,
      netSolverOutAtomic,
      route: [inAsset, outAsset],
      hopCount: 1,
      hopsCount: 1,
      effectiveFeeBps: leg.feeBps + Number(protoBps) + Number(spreadBps),
      legs: [{
        venue: leg.venue,
        venueLabel: leg.venueLabel,
        shortLabel: leg.shortLabel,
        inputAsset: leg.inputAsset,
        outputAsset: leg.outputAsset,
        amountInAtomic: leg.amountInAtomic.toString(),
        amountOutAtomic: leg.amountOutAtomic.toString(),
        feeBps: leg.feeBps,
      }],
    });
  }

  const pushComposedCandidate = (route, legList) => {
    const lastLeg = legList[legList.length - 1];
    const netSolverOutAtomic = (lastLeg.amountOutAtomic * (BPS_DENOM - spreadBps)) / BPS_DENOM;
    if (netSolverOutAtomic <= 0n) return;
    const venueCombo = legList.map((l) => l.venue).join('+');
    const key = `${venueCombo}|${route.join('->')}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);

    const uniqueLabels = [];
    const uniqueShorts = [];
    for (const l of legList) {
      if (uniqueLabels[uniqueLabels.length - 1] !== l.venueLabel) uniqueLabels.push(l.venueLabel);
      if (uniqueShorts[uniqueShorts.length - 1] !== l.shortLabel) uniqueShorts.push(l.shortLabel);
    }
    const feeSum = legList.reduce((acc, l) => acc + Number(l.feeBps || 0), 0);

    candidates.push({
      ok: true,
      venue: venueCombo,
      venueLabel: uniqueLabels.join(' + '),
      shortVenueLabel: uniqueShorts.join(' + '),
      inputAsset: inAsset,
      outputAsset: outAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: lastLeg.amountOutAtomic,
      netSolverOutAtomic,
      route,
      hopCount: legList.length,
      hopsCount: legList.length,
      effectiveFeeBps: feeSum + Number(protoBps) + Number(spreadBps),
      legs: legList.map((l) => ({
        venue: l.venue,
        venueLabel: l.venueLabel,
        shortLabel: l.shortLabel,
        inputAsset: l.inputAsset,
        outputAsset: l.outputAsset,
        amountInAtomic: l.amountInAtomic.toString(),
        amountOutAtomic: l.amountOutAtomic.toString(),
        feeBps: l.feeBps,
      })),
    });
  };

  // 2. Composed 2-leg cross-venue pivot routes
  if (capHops >= 2 && Array.isArray(pivotAssets)) {
    for (const rawPivot of pivotAssets) {
      const pivot = String(rawPivot || '').toUpperCase();
      if (!pivot || pivot === inAsset || pivot === outAsset) continue;

      const leg1Quotes = [];
      for (const v of activeVenues) {
        const l1 = quoteDeterministicLeg(v, inAsset, pivot, netIn, getUsdPrice, getDecimals);
        if (l1) leg1Quotes.push(l1);
      }
      if (leg1Quotes.length === 0) continue;
      leg1Quotes.sort((a, b) => (b.amountOutAtomic > a.amountOutAtomic ? 1 : b.amountOutAtomic < a.amountOutAtomic ? -1 : 0));
      const bestLeg1 = leg1Quotes[0];

      const leg2Quotes = [];
      for (const v of activeVenues) {
        const l2 = quoteDeterministicLeg(v, pivot, outAsset, bestLeg1.amountOutAtomic, getUsdPrice, getDecimals);
        if (l2) leg2Quotes.push(l2);
      }
      if (leg2Quotes.length === 0) continue;
      leg2Quotes.sort((a, b) => (b.amountOutAtomic > a.amountOutAtomic ? 1 : b.amountOutAtomic < a.amountOutAtomic ? -1 : 0));
      const bestLeg2 = leg2Quotes[0];

      if (bestLeg1.venue === bestLeg2.venue) {
        const directOut = directBestByVenue.get(bestLeg1.venue);
        if (directOut && directOut >= bestLeg2.amountOutAtomic) continue;
      }

      pushComposedCandidate([inAsset, pivot, outAsset], [bestLeg1, bestLeg2]);
    }
  }

  // 3. General 2..4-hop Bellman-Ford dynamic relaxation across all venues & 39 assets
  if (capHops >= 2) {
    let frontier = new Map([[inAsset, { amount: netIn, route: [inAsset], legs: [] }]]);
    const bestOverallByAsset = new Map([[inAsset, netIn]]);
    for (let hop = 1; hop <= capHops; hop++) {
      const nextFrontier = new Map();
      for (const [curAsset, st] of frontier.entries()) {
        for (const v of activeVenues) {
          if (!v.assets.includes(curAsset)) continue;
          const prevLeg = st.legs.length > 0 ? st.legs[st.legs.length - 1] : null;
          for (const nextAsset of v.assets) {
            if (nextAsset === curAsset || st.route.includes(nextAsset)) continue;
            if (hop === 1 && nextAsset === outAsset) continue;
            if (prevLeg && prevLeg.venue === v.id && venueSupportsPair(v, prevLeg.inputAsset, nextAsset)) {
              continue;
            }
            const leg = quoteDeterministicLeg(v, curAsset, nextAsset, st.amount, getUsdPrice, getDecimals);
            if (!leg || leg.amountOutAtomic <= 0n) continue;
            const nextRoute = [...st.route, nextAsset];
            const nextLegs = [...st.legs, leg];
            if (nextAsset === outAsset) {
              if (nextLegs.length >= 2) {
                pushComposedCandidate(nextRoute, nextLegs);
              }
              continue;
            }
            if (hop < capHops) {
              const prevBestOverall = bestOverallByAsset.get(nextAsset) || 0n;
              const prevNext = nextFrontier.get(nextAsset);
              if (leg.amountOutAtomic > prevBestOverall && (!prevNext || leg.amountOutAtomic > prevNext.amount)) {
                nextFrontier.set(nextAsset, { amount: leg.amountOutAtomic, route: nextRoute, legs: nextLegs });
              }
            }
          }
        }
      }
      for (const [asset, st] of nextFrontier.entries()) {
        const curBest = bestOverallByAsset.get(asset) || 0n;
        if (st.amount > curBest) bestOverallByAsset.set(asset, st.amount);
      }
      frontier = nextFrontier;
      if (frontier.size === 0) break;
    }
  }

  candidates.sort((a, b) => {
    if (b.netSolverOutAtomic !== a.netSolverOutAtomic) {
      return b.netSolverOutAtomic > a.netSolverOutAtomic ? 1 : -1;
    }
    if (a.hopsCount !== b.hopsCount) return a.hopsCount - b.hopsCount;
    return a.venue < b.venue ? -1 : 1;
  });

  const best = candidates[0] || null;
  const xahActivationBundle = best
    ? computeXahActivationBundle({
        activateXahWallet,
        outputAsset: outAsset,
        grossOutAtomic: best.netSolverOutAtomic,
        getUsdPrice,
        getDecimals,
      })
    : null;
  if (best && xahActivationBundle) {
    best.xahActivationBundle = xahActivationBundle;
  }

  return {
    ok: candidates.length > 0,
    best,
    candidates,
    ...(xahActivationBundle ? { xahActivationBundle } : {}),
  };
}

// ---------------------------------------------------------------------------
// Opt-in Browser-Safe Live Venue Probing (Pure ES2020 `fetch` + `AbortController`)
// ---------------------------------------------------------------------------

function encodeCurrencyCodeHex(code) {
  const s = String(code || '').trim();
  if (/^[A-Za-z0-9]{3}$/.test(s)) return s;
  let hex = '';
  for (let i = 0; i < Math.min(20, s.length); i++) {
    hex += s.charCodeAt(i).toString(16).padStart(2, '0').toUpperCase();
  }
  return hex.padEnd(40, '0');
}

function xrplBookCurrency(chain, asset) {
  if ((chain === 'XRP' && asset === 'XRP') || (chain === 'XAH' && asset === 'XAH')) {
    return { currency: chain };
  }
  const spec = DEFAULT_XRPL_ISSUERS[asset];
  if (!spec || spec.chain !== chain) return null;
  return { currency: encodeCurrencyCodeHex(spec.code), issuer: spec.issuer };
}

function parseXrplOfferAmt(amt, decimals) {
  if (typeof amt === 'string') return toBigIntSafe(amt);
  if (amt && typeof amt === 'object' && amt.value !== undefined) {
    return parseDecimalToAtomic(String(amt.value), decimals, { truncate: true });
  }
  return 0n;
}

async function fetchJsonWithTimeout(fetchImpl, url, opts, timeoutMs) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  let timer = null;
  try {
    if (controller && timeoutMs > 0) {
      timer = setTimeout(() => controller.abort(), timeoutMs);
    }
    const res = await fetchImpl(url, {
      ...opts,
      ...(controller ? { signal: controller.signal } : {}),
    });
    if (!res || !res.ok) {
      throw new Error(`HTTP ${res ? res.status : 'ERR'}`);
    }
    return await res.json();
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function probeXrplDexLive({
  chain,
  rpcUrl,
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals,
  fetchImpl,
  timeoutMs,
}) {
  const takerGets = xrplBookCurrency(chain, outputAsset);
  const takerPays = xrplBookCurrency(chain, inputAsset);
  if (!takerGets || !takerPays) return null;

  const data = await fetchJsonWithTimeout(fetchImpl, rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      method: 'book_offers',
      params: [{ taker_gets: takerGets, taker_pays: takerPays, limit: 25 }],
    }),
  }, timeoutMs);

  const offers = data?.result?.offers;
  if (!Array.isArray(offers) || offers.length === 0) return null;

  const inDec = Number(getDecimals(inputAsset));
  const outDec = Number(getDecimals(outputAsset));
  let remIn = amountInAtomic;
  let totalOut = 0n;

  for (const o of offers) {
    if (remIn <= 0n) break;
    const paysAtomic = parseXrplOfferAmt(o.taker_pays_funded ?? o.TakerPays, inDec);
    const getsAtomic = parseXrplOfferAmt(o.taker_gets_funded ?? o.TakerGets, outDec);
    if (paysAtomic <= 0n || getsAtomic <= 0n) continue;
    if (remIn >= paysAtomic) {
      totalOut += getsAtomic;
      remIn -= paysAtomic;
    } else {
      totalOut += (remIn * getsAtomic) / paysAtomic;
      remIn = 0n;
    }
  }
  if (remIn > 0n || totalOut <= 0n) return null;
  const meta = getVenueMeta(`xrpl_dex:${chain}`);
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: totalOut,
    feeBps: meta.baseFeeBps,
  };
}

async function probeStellarSdexLive({
  horizonBase,
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals,
  fetchImpl,
  timeoutMs,
}) {
  const srcSpec = STELLAR_ASSETS[inputAsset];
  const dstSpec = STELLAR_ASSETS[outputAsset];
  if (!srcSpec || !dstSpec || inputAsset === outputAsset) return null;
  const inDec = Number(getDecimals(inputAsset));
  const outDec = Number(getDecimals(outputAsset));
  const scaleIn = 10n ** BigInt(inDec);
  const intPart = (amountInAtomic / scaleIn).toString();
  const fracPart = (amountInAtomic % scaleIn).toString().padStart(inDec, '0').replace(/0+$/, '');
  const srcAmountStr = fracPart ? `${intPart}.${fracPart}` : intPart;

  const qs = new URLSearchParams();
  qs.set('source_asset_type', srcSpec.type);
  if (srcSpec.type !== 'native') {
    qs.set('source_asset_code', srcSpec.code);
    qs.set('source_asset_issuer', srcSpec.issuer);
  }
  qs.set('source_amount', srcAmountStr);
  qs.set(
    'destination_assets',
    dstSpec.type === 'native' ? 'native' : `${dstSpec.code}:${dstSpec.issuer}`
  );
  const data = await fetchJsonWithTimeout(
    fetchImpl,
    `${horizonBase}/paths/strict-send?${qs.toString()}`,
    { method: 'GET' },
    timeoutMs
  );
  const records = data?._embedded?.records;
  if (!Array.isArray(records) || records.length === 0) return null;
  let bestOut = 0n;
  for (const r of records) {
    if (!r?.destination_amount) continue;
    const cand = parseDecimalToAtomic(String(r.destination_amount), outDec, { truncate: true });
    if (cand > bestOut) bestOut = cand;
  }
  if (bestOut <= 0n) return null;
  const meta = getVenueMeta('stellar_sdex');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: bestOut,
    feeBps: meta.baseFeeBps,
  };
}

async function probeJupiterLive({
  baseUrl,
  inputAsset,
  outputAsset,
  amountInAtomic,
  fetchImpl,
  timeoutMs,
}) {
  const inputMint = JUPITER_MINTS[inputAsset];
  const outputMint = JUPITER_MINTS[outputAsset];
  if (!inputMint || !outputMint) return null;

  const qs = `inputMint=${encodeURIComponent(inputMint)}&outputMint=${encodeURIComponent(outputMint)}&amount=${amountInAtomic.toString()}&slippageBps=50`;
  const data = await fetchJsonWithTimeout(fetchImpl, `${baseUrl}/quote?${qs}`, { method: 'GET' }, timeoutMs);
  const outAtomic = toBigIntSafe(data?.outAmount);
  if (outAtomic <= 0n) return null;

  const meta = getVenueMeta('solana_jupiter');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: outAtomic,
    feeBps: meta.baseFeeBps,
  };
}

async function probeThorchainLive({
  baseUrl,
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals,
  fetchImpl,
  timeoutMs,
}) {
  const fromAsset = THORCHAIN_ASSETS[inputAsset];
  const toAsset = THORCHAIN_ASSETS[outputAsset];
  if (!fromAsset || !toAsset) return null;

  const inDec = Number(getDecimals(inputAsset));
  const outDec = Number(getDecimals(outputAsset));
  const amt1e8 = scaleDecimalsBigInt(amountInAtomic, inDec, 8);
  if (amt1e8 <= 0n) return null;

  const qs = `from_asset=${encodeURIComponent(fromAsset)}&to_asset=${encodeURIComponent(toAsset)}&amount=${amt1e8.toString()}`;
  const data = await fetchJsonWithTimeout(fetchImpl, `${baseUrl}/thorchain/quote/swap?${qs}`, { method: 'GET' }, timeoutMs);
  const exp1e8 = toBigIntSafe(data?.expected_amount_out);
  if (exp1e8 <= 0n) return null;
  const outAtomic = scaleDecimalsBigInt(exp1e8, 8, outDec);
  if (outAtomic <= 0n) return null;

  const meta = getVenueMeta('thorchain_maya');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: outAtomic,
    feeBps: meta.baseFeeBps,
  };
}

async function probeEvmDexLive({ kyberBase, lifiBase, inputAsset, outputAsset, amountInAtomic, fetchImpl, timeoutMs }) {
  const tIn = EVM_DEX_TOKENS[inputAsset];
  const tOut = EVM_DEX_TOKENS[outputAsset];
  if (!tIn || !tOut || tIn.chainId !== tOut.chainId) return null;
  const jobs = [
    fetchJsonWithTimeout(
      fetchImpl,
      `${kyberBase}/ethereum/api/v1/routes?tokenIn=${encodeURIComponent(tIn.address)}&tokenOut=${encodeURIComponent(tOut.address)}&amountIn=${amountInAtomic.toString()}`,
      { method: 'GET', headers: { 'x-client-id': 'superdex' } },
      timeoutMs
    ).then((d) => toBigIntSafe(d?.data?.routeSummary?.amountOut)).catch(() => 0n),
    fetchJsonWithTimeout(
      fetchImpl,
      `${lifiBase}/v1/quote?fromChain=${tIn.chainId}&toChain=${tOut.chainId}&fromToken=${encodeURIComponent(tIn.lifiAddr)}&toToken=${encodeURIComponent(tOut.lifiAddr)}&fromAmount=${amountInAtomic.toString()}&fromAddress=0x86B81E756b4463bB7f885ebdd2336df112b25C99&toAddress=0x86B81E756b4463bB7f885ebdd2336df112b25C99&slippage=0.01`,
      { method: 'GET' },
      timeoutMs
    ).then((d) => toBigIntSafe(d?.estimate?.toAmount)).catch(() => 0n),
  ];
  const outs = await Promise.all(jobs);
  const best = outs.reduce((m, v) => (v > m ? v : m), 0n);
  if (best <= 0n) return null;
  const meta = getVenueMeta('evm_dex_aggregator');
  return { venue: meta.id, venueLabel: meta.label, shortLabel: meta.shortLabel, inputAsset, outputAsset, amountInAtomic, amountOutAtomic: best, feeBps: meta.baseFeeBps };
}

async function probeLifiCrossChainLive({ lifiBase, inputAsset, outputAsset, amountInAtomic, fetchImpl, timeoutMs }) {
  const src = LIFI_BROWSER_ASSETS[inputAsset];
  const dst = LIFI_BROWSER_ASSETS[outputAsset];
  if (!src || !dst || src.chainId === dst.chainId) return null;
  const qs = new URLSearchParams({
    fromChain: src.chainId,
    toChain: dst.chainId,
    fromToken: src.token,
    toToken: dst.token,
    fromAmount: amountInAtomic.toString(),
    fromAddress: src.probe,
    toAddress: dst.probe,
    slippage: '0.01',
  });
  let outAtomic = 0n;
  try {
    const data = await fetchJsonWithTimeout(fetchImpl, `${lifiBase}/v1/quote?${qs.toString()}`, { method: 'GET' }, timeoutMs);
    outAtomic = toBigIntSafe(data?.estimate?.toAmount);
  } catch {
    outAtomic = 0n;
  }
  if (outAtomic <= 0n) {
    try {
      const adv = await fetchJsonWithTimeout(fetchImpl, `${lifiBase}/v1/advanced/routes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fromChainId: Number(src.chainId),
          toChainId: Number(dst.chainId),
          fromTokenAddress: src.token,
          toTokenAddress: dst.token,
          fromAmount: amountInAtomic.toString(),
          options: { slippage: 0.01 },
        }),
      }, timeoutMs);
      outAtomic = toBigIntSafe(adv?.routes?.[0]?.toAmount);
    } catch {
      outAtomic = 0n;
    }
  }
  if (outAtomic <= 0n) return null;
  const meta = getVenueMeta('lifi_crosschain');
  return { venue: meta.id, venueLabel: meta.label, shortLabel: meta.shortLabel, inputAsset, outputAsset, amountInAtomic, amountOutAtomic: outAtomic, feeBps: meta.baseFeeBps };
}

async function probeSkipGoLive({ skipGoBase, inputAsset, outputAsset, amountInAtomic, fetchImpl, timeoutMs }) {
  const src = SKIP_GO_BROWSER_ASSETS[inputAsset];
  const dst = SKIP_GO_BROWSER_ASSETS[outputAsset];
  if (!src || !dst || (inputAsset !== 'ATOM' && outputAsset !== 'ATOM')) return null;
  const data = await fetchJsonWithTimeout(fetchImpl, `${skipGoBase}/v2/fungible/route`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      source_asset_denom: src.denom,
      source_asset_chain_id: src.chainId,
      dest_asset_denom: dst.denom,
      dest_asset_chain_id: dst.chainId,
      amount_in: amountInAtomic.toString(),
      allow_multi_tx: false,
      smart_relay: true,
    }),
  }, timeoutMs);
  const outAtomic = toBigIntSafe(data?.amount_out);
  if (outAtomic <= 0n) return null;
  const meta = getVenueMeta('skip_go');
  return { venue: meta.id, venueLabel: meta.label, shortLabel: meta.shortLabel, inputAsset, outputAsset, amountInAtomic, amountOutAtomic: outAtomic, feeBps: meta.baseFeeBps };
}

async function probeAlgorandVestigeLive({ vestigeBase, inputAsset, outputAsset, amountInAtomic, fetchImpl, timeoutMs }) {
  if (ALGO_VESTIGE_ASAS[inputAsset] === undefined || ALGO_VESTIGE_ASAS[outputAsset] === undefined) return null;
  const qs = `network_id=0&from_asa=${ALGO_VESTIGE_ASAS[inputAsset]}&to_asa=${ALGO_VESTIGE_ASAS[outputAsset]}&amount=${amountInAtomic.toString()}&mode=sef`;
  const data = await fetchJsonWithTimeout(fetchImpl, `${vestigeBase}/swap/v4?${qs}`, { method: 'GET' }, timeoutMs);
  const outAtomic = toBigIntSafe(data?.amount_out);
  if (outAtomic <= 0n) return null;
  const meta = getVenueMeta('algorand_vestige');
  return { venue: meta.id, venueLabel: meta.label, shortLabel: meta.shortLabel, inputAsset, outputAsset, amountInAtomic, amountOutAtomic: outAtomic, feeBps: meta.baseFeeBps };
}

async function probeCardanoMinswapLive({ minswapBase, inputAsset, outputAsset, amountInAtomic, fetchImpl, timeoutMs }) {
  const tIn = MINSWAP_CARDANO_TOKENS[inputAsset];
  const tOut = MINSWAP_CARDANO_TOKENS[outputAsset];
  if (!tIn || !tOut) return null;
  const data = await fetchJsonWithTimeout(fetchImpl, `${minswapBase}/aggregator/estimate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ amount: amountInAtomic.toString(), token_in: tIn, token_out: tOut, slippage: 1, allow_multi_hops: true, amount_in_decimal: false }),
  }, timeoutMs);
  const outAtomic = toBigIntSafe(data?.amount_out);
  if (outAtomic <= 0n) return null;
  const meta = getVenueMeta('cardano_minswap');
  return { venue: meta.id, venueLabel: meta.label, shortLabel: meta.shortLabel, inputAsset, outputAsset, amountInAtomic, amountOutAtomic: outAtomic, feeBps: meta.baseFeeBps };
}

async function probeKrakenDepthLive({
  baseUrl,
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals,
  fetchImpl,
  timeoutMs,
  takerFeeBps = 26n,
}) {
  const inSupported = USD_PEGGED_ASSETS.has(inputAsset) || Boolean(KRAKEN_USD_PAIRS[inputAsset]);
  const outSupported = USD_PEGGED_ASSETS.has(outputAsset) || Boolean(KRAKEN_USD_PAIRS[outputAsset]);
  if (!inSupported || !outSupported || inputAsset === outputAsset) return null;

  const fetchBook = async (asset) => {
    const pair = KRAKEN_USD_PAIRS[asset];
    const dec = Number(getDecimals(asset));
    const data = await fetchJsonWithTimeout(
      fetchImpl,
      `${baseUrl}/0/public/Depth?pair=${encodeURIComponent(pair)}&count=25`,
      { method: 'GET' },
      timeoutMs
    );
    const keys = Object.keys(data?.result || {});
    if (keys.length === 0) return null;
    const book = data.result[keys[0]];
    const parseSide = (rows) => (Array.isArray(rows) ? rows : [])
      .map((r) => ({
        pxScaled: parseDecimalToAtomic(String(r[0]), 12, { truncate: true }),
        volBaseAtomic: parseDecimalToAtomic(String(r[1]), dec, { truncate: true }),
      }))
      .filter((l) => l.pxScaled > 0n && l.volBaseAtomic > 0n);
    return {
      decimals: dec,
      bids: parseSide(book.bids).sort((a, b) => (a.pxScaled > b.pxScaled ? -1 : a.pxScaled < b.pxScaled ? 1 : 0)),
      asks: parseSide(book.asks).sort((a, b) => (a.pxScaled < b.pxScaled ? -1 : a.pxScaled > b.pxScaled ? 1 : 0)),
    };
  };

  let usdMid;
  if (USD_PEGGED_ASSETS.has(inputAsset)) {
    usdMid = scaleDecimalsBigInt(amountInAtomic, Number(getDecimals(inputAsset)), USD_INTERNAL_DECIMALS);
  } else {
    const inBook = await fetchBook(inputAsset);
    if (!inBook) return null;
    const scaleBase = 10n ** BigInt(inBook.decimals);
    const scaleUsd = 10n ** BigInt(USD_INTERNAL_DECIMALS);
    let rem = amountInAtomic;
    let usdOut = 0n;
    for (const lvl of inBook.bids) {
      if (rem <= 0n) break;
      const take = rem < lvl.volBaseAtomic ? rem : lvl.volBaseAtomic;
      usdOut += (take * lvl.pxScaled * scaleUsd) / (scaleBase * PRICE_SCALE);
      rem -= take;
    }
    if (rem > 0n || usdOut <= 0n) return null;
    usdMid = (usdOut * (BPS_DENOM - takerFeeBps)) / BPS_DENOM;
  }
  if (usdMid <= 0n) return null;

  let outAtomic;
  if (USD_PEGGED_ASSETS.has(outputAsset)) {
    outAtomic = scaleDecimalsBigInt(usdMid, USD_INTERNAL_DECIMALS, Number(getDecimals(outputAsset)));
  } else {
    const outBook = await fetchBook(outputAsset);
    if (!outBook) return null;
    const scaleBase = 10n ** BigInt(outBook.decimals);
    const scaleUsd = 10n ** BigInt(USD_INTERNAL_DECIMALS);
    let remUsd = (usdMid * (BPS_DENOM - takerFeeBps)) / BPS_DENOM;
    let baseOut = 0n;
    for (const lvl of outBook.asks) {
      if (remUsd <= 0n) break;
      const lvlCostUsd = (lvl.volBaseAtomic * lvl.pxScaled * scaleUsd) / (scaleBase * PRICE_SCALE);
      if (lvlCostUsd <= 0n) continue;
      if (remUsd >= lvlCostUsd) {
        baseOut += lvl.volBaseAtomic;
        remUsd -= lvlCostUsd;
      } else {
        baseOut += (remUsd * scaleBase * PRICE_SCALE) / (lvl.pxScaled * scaleUsd);
        remUsd = 0n;
      }
    }
    if (remUsd > 0n || baseOut <= 0n) return null;
    outAtomic = baseOut;
  }

  const meta = getVenueMeta('kraken_public_spot');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: outAtomic,
    feeBps: Number(takerFeeBps),
  };
}

async function probeNear1ClickLive({ near1ClickBase, inputAsset, outputAsset, amountInAtomic, getDecimals, fetchImpl, timeoutMs }) {
  const originAsset = NEAR_1CLICK_BROWSER_ASSETS[inputAsset];
  const destinationAsset = NEAR_1CLICK_BROWSER_ASSETS[outputAsset];
  if (!originAsset || !destinationAsset) return null;
  const wireIn = inputAsset === 'NEAR'
    ? scaleDecimalsBigInt(amountInAtomic, Number(getDecimals('NEAR')), 24)
    : amountInAtomic;
  const isStellarIn = inputAsset === 'XLM' || inputAsset === 'USDC_XLM';
  const payload = {
    dry: true,
    swapType: 'EXACT_INPUT',
    slippageTolerance: 100,
    originAsset,
    depositType: 'ORIGIN_CHAIN',
    ...(isStellarIn ? { depositMode: 'MEMO' } : {}),
    destinationAsset,
    amount: wireIn.toString(),
    refundTo: BROWSER_PROBE_ADDRESSES[inputAsset] || BROWSER_PROBE_ADDRESSES.ETH,
    refundType: 'ORIGIN_CHAIN',
    recipient: BROWSER_PROBE_ADDRESSES[outputAsset] || BROWSER_PROBE_ADDRESSES.ETH,
    recipientType: 'DESTINATION_CHAIN',
    deadline: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
  };
  const data = await fetchJsonWithTimeout(fetchImpl, `${near1ClickBase}/v0/quote`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  }, timeoutMs);
  let outAtomic = toBigIntSafe(data?.quote?.amountOut ?? data?.amountOut);
  if (outputAsset === 'NEAR' && outAtomic > 0n) {
    outAtomic = scaleDecimalsBigInt(outAtomic, 24, Number(getDecimals('NEAR')));
  }
  if (outAtomic <= 0n) return null;
  const meta = getVenueMeta('near_intents_1click');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: outAtomic,
    feeBps: meta.baseFeeBps,
  };
}

/**
 * Opt-in browser-native live venue probing across CORS-accessible public APIs.
 * Never throws on unreachable venues; aggregates direct 1-leg & 2..4-hop multi-venue live quotes.
 */
function resolveEffectiveProtocolFeeBps(outputAsset, protocolFeeBps = 25, { zeroFeeEvrXah = true } = {}) {
  const out = String(outputAsset || '').trim().toUpperCase();
  if (zeroFeeEvrXah && (out === 'EVR' || out === 'XAH')) return 0;
  return Math.max(0, Number(protocolFeeBps ?? 25));
}

async function quoteLiveMatrix({
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals = defaultGetDecimals,
  fetchImpl = typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null,
  timeoutMs = 4500,
  protocolFeeBps = 20,
  solverSpreadBps = 25,
  zeroFeeEvrXah = true,
  pivotAssets = DEFAULT_PIVOT_ASSETS,
  allowTwoLeg = true,
  maxHops = null,
  excludeSpot = false,
  endpoints = {},
} = {}) {
  const inAsset = String(inputAsset || '').toUpperCase();
  const outAsset = String(outputAsset || '').toUpperCase();
  const amtIn = toBigIntSafe(amountInAtomic);
  if (!inAsset || !outAsset || inAsset === outAsset || amtIn <= 0n || typeof fetchImpl !== 'function') {
    return { ok: false, best: null, candidates: [], probedVenues: [] };
  }

  const capHops = maxHops !== null && maxHops !== undefined
    ? Math.max(1, Math.min(4, Number(maxHops)))
    : (allowTwoLeg === false ? 1 : 4);

  const urls = {
    xahauRpc: endpoints.xahauRpc || 'https://xahau.network',
    xrplRpc: endpoints.xrplRpc || 'https://xrplcluster.com',
    stellarHorizon: String(endpoints.stellarHorizon || 'https://horizon.stellar.org').replace(/\/+$/, ''),
    jupiterBase: String(endpoints.jupiterBase || 'https://lite-api.jup.ag/swap/v1').replace(/\/+$/, ''),
    thorchainBase: String(endpoints.thorchainBase || 'https://gateway.liquify.com/chain/thorchain_api').replace(/\/+$/, ''),
    near1ClickBase: String(endpoints.near1ClickBase || 'https://1click.chaindefuser.com').replace(/\/+$/, ''),
    kyberBase: String(endpoints.kyberBase || 'https://aggregator-api.kyberswap.com').replace(/\/+$/, ''),
    lifiBase: String(endpoints.lifiBase || 'https://li.quest').replace(/\/+$/, ''),
    skipGoBase: String(endpoints.skipGoBase || 'https://api.skip.build').replace(/\/+$/, ''),
    vestigeBase: String(endpoints.vestigeBase || 'https://api.vestigelabs.org').replace(/\/+$/, ''),
    minswapBase: String(endpoints.minswapBase || 'https://agg-api.minswap.org').replace(/\/+$/, ''),
    krakenBase: String(endpoints.krakenBase || 'https://api.kraken.com').replace(/\/+$/, ''),
  };

  const protoBps = BigInt(resolveEffectiveProtocolFeeBps(outAsset, protocolFeeBps, { zeroFeeEvrXah }));
  const spreadBps = BigInt(solverSpreadBps);
  const netIn = (amtIn * (BPS_DENOM - protoBps)) / BPS_DENOM;
  if (netIn <= 0n) return { ok: false, best: null, candidates: [], probedVenues: [] };

  const probedSet = new Set();
  const probeDirect = async (a, b, qty) => {
    const jobs = [];
    if (venueSupportsPair(VENUE_BY_ID['xrpl_dex:XAH'], a, b)) {
      probedSet.add('xrpl_dex:XAH');
      jobs.push(probeXrplDexLive({ chain: 'XAH', rpcUrl: urls.xahauRpc, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID['xrpl_dex:XRP'], a, b)) {
      probedSet.add('xrpl_dex:XRP');
      jobs.push(probeXrplDexLive({ chain: 'XRP', rpcUrl: urls.xrplRpc, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.stellar_sdex, a, b)) {
      probedSet.add('stellar_sdex');
      jobs.push(probeStellarSdexLive({ horizonBase: urls.stellarHorizon, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.solana_jupiter, a, b)) {
      probedSet.add('solana_jupiter');
      jobs.push(probeJupiterLive({ baseUrl: urls.jupiterBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.thorchain_maya, a, b)) {
      probedSet.add('thorchain_maya');
      jobs.push(probeThorchainLive({ baseUrl: urls.thorchainBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.near_intents_1click, a, b)) {
      probedSet.add('near_intents_1click');
      jobs.push(probeNear1ClickLive({ near1ClickBase: urls.near1ClickBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.evm_dex_aggregator, a, b)) {
      probedSet.add('evm_dex_aggregator');
      jobs.push(probeEvmDexLive({ kyberBase: urls.kyberBase, lifiBase: urls.lifiBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.lifi_crosschain, a, b)) {
      probedSet.add('lifi_crosschain');
      jobs.push(probeLifiCrossChainLive({ lifiBase: urls.lifiBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.skip_go, a, b)) {
      probedSet.add('skip_go');
      jobs.push(probeSkipGoLive({ skipGoBase: urls.skipGoBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.algorand_vestige, a, b)) {
      probedSet.add('algorand_vestige');
      jobs.push(probeAlgorandVestigeLive({ vestigeBase: urls.vestigeBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.cardano_minswap, a, b)) {
      probedSet.add('cardano_minswap');
      jobs.push(probeCardanoMinswapLive({ minswapBase: urls.minswapBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, fetchImpl, timeoutMs }));
    }
    if (
      !excludeSpot &&
      (USD_PEGGED_ASSETS.has(a) || KRAKEN_USD_PAIRS[a]) &&
      (USD_PEGGED_ASSETS.has(b) || KRAKEN_USD_PAIRS[b])
    ) {
      probedSet.add('kraken_public_spot');
      jobs.push(probeKrakenDepthLive({ baseUrl: urls.krakenBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    const settled = await Promise.allSettled(jobs);
    return settled
      .filter((r) => r.status === 'fulfilled' && r.value && r.value.amountOutAtomic > 0n)
      .map((r) => r.value);
  };

  const candidates = [];
  const directLegs = await probeDirect(inAsset, outAsset, netIn);
  for (const leg of directLegs) {
    const netSolverOutAtomic = (leg.amountOutAtomic * (BPS_DENOM - spreadBps)) / BPS_DENOM;
    if (netSolverOutAtomic <= 0n) continue;
    candidates.push({
      ok: true,
      live: true,
      venue: leg.venue,
      venueLabel: leg.venueLabel,
      shortVenueLabel: leg.shortLabel,
      inputAsset: inAsset,
      outputAsset: outAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: leg.amountOutAtomic,
      netSolverOutAtomic,
      route: [inAsset, outAsset],
      hopCount: 1,
      hopsCount: 1,
      legs: [{
        venue: leg.venue,
        venueLabel: leg.venueLabel,
        shortLabel: leg.shortLabel,
        inputAsset: leg.inputAsset,
        outputAsset: leg.outputAsset,
        amountInAtomic: leg.amountInAtomic.toString(),
        amountOutAtomic: leg.amountOutAtomic.toString(),
        feeBps: leg.feeBps,
      }],
    });
  }

  if (capHops >= 2) {
    const pathMap = new Map();
    if (Array.isArray(pivotAssets)) {
      for (const rawPivot of pivotAssets) {
        const pivot = String(rawPivot || '').toUpperCase();
        if (!pivot || pivot === inAsset || pivot === outAsset) continue;
        const p = [inAsset, pivot, outAsset];
        pathMap.set(p.join('>'), p);
      }
    }
    for (const p of findTopVenuePaths(inAsset, outAsset, { maxHops: capHops, maxPaths: 3, excludeSpot: true })) {
      pathMap.set(p.join('>'), p);
    }

    const pathJobs = [...pathMap.values()].map((path) => (async () => {
      let curQty = netIn;
      const chosenLegs = [];
      for (let i = 0; i < path.length - 1; i++) {
        const hopList = await probeDirect(path[i], path[i + 1], curQty);
        if (hopList.length === 0) return null;
        hopList.sort((a, b) => (b.amountOutAtomic > a.amountOutAtomic ? 1 : -1));
        const bestHop = hopList[0];
        chosenLegs.push(bestHop);
        curQty = bestHop.amountOutAtomic;
      }
      const netSolverOutAtomic = (curQty * (BPS_DENOM - spreadBps)) / BPS_DENOM;
      if (netSolverOutAtomic <= 0n) return null;
      const uniqueLabels = [];
      const uniqueShorts = [];
      for (const l of chosenLegs) {
        if (uniqueLabels[uniqueLabels.length - 1] !== l.venueLabel) uniqueLabels.push(l.venueLabel);
        if (uniqueShorts[uniqueShorts.length - 1] !== l.shortLabel) uniqueShorts.push(l.shortLabel);
      }
      return {
        ok: true,
        live: true,
        venue: chosenLegs.map((l) => l.venue).join('+'),
        venueLabel: uniqueLabels.join(' + '),
        shortVenueLabel: uniqueShorts.join(' + '),
        inputAsset: inAsset,
        outputAsset: outAsset,
        amountInAtomic: amtIn,
        amountOutAtomic: curQty,
        netSolverOutAtomic,
        route: path,
        hopCount: chosenLegs.length,
        hopsCount: chosenLegs.length,
        legs: chosenLegs.map((l) => ({
          venue: l.venue,
          venueLabel: l.venueLabel,
          shortLabel: l.shortLabel,
          inputAsset: l.inputAsset,
          outputAsset: l.outputAsset,
          amountInAtomic: l.amountInAtomic.toString(),
          amountOutAtomic: l.amountOutAtomic.toString(),
          feeBps: l.feeBps,
        })),
      };
    })());

    const composed = await Promise.allSettled(pathJobs);
    for (const c of composed) {
      if (c.status === 'fulfilled' && c.value) candidates.push(c.value);
    }
  }

  candidates.sort((a, b) => {
    if (b.netSolverOutAtomic !== a.netSolverOutAtomic) {
      return b.netSolverOutAtomic > a.netSolverOutAtomic ? 1 : -1;
    }
    if (a.hopsCount !== b.hopsCount) return a.hopsCount - b.hopsCount;
    return a.venue < b.venue ? -1 : 1;
  });

  return {
    ok: candidates.length > 0,
    best: candidates[0] || null,
    candidates,
    probedVenues: Array.from(probedSet),
  };
}

module.exports = {
  DEFAULT_PIVOT_ASSETS,
  EXTERNAL_VENUES,
  getVenueMeta,
  venueSupportsPair,
  estimateVenueLegFeeBps,
  computeXahActivationBundle,
  findTopVenuePaths,
  resolveEffectiveProtocolFeeBps,
  quoteDeterministicMatrix,
  quoteLiveMatrix,
};
