#!/usr/bin/env node
'use strict';

/**
 * SuperDex All-in-One Evernode Sashimono Web Terminal & Private Operator Dashboard Daemon
 *
 * Strictly zero external dependencies (Node 20 built-ins ONLY) and strictly outside `src/`
 * so HotPocket contract determinism (`stateHash`) and Red-Team Vector #3 remain 100% intact.
 *
 * Capabilities:
 *   1. Dual HTTPS + HTTP listener on Sashimono's `gp_tcp_port` (`INTERNAL_GPTCP1_PORT`),
 *      automatically using Sashimono's real Let's Encrypt certs (`/contract/cfg/tlscert.pem`
 *      + `/contract/cfg/tlskey.pem`) via 1-byte TLS ClientHello (`0x16`) sniffing.
 *   2. Serves the public SuperDex Web Trading Terminal (`/`, `/styles.css`, `/app.js`,
 *      `/icons.js`, `/superdex-browser.js`, `/fonts/*`) + live `/superdex-meta.json`.
 *   3. Same-origin non-custodial L1 helper & broadcast endpoints (`/api/l1/*`) so browsers
 *      can sign Xahau Payment/Remit and Monero 16-member RingCT v2 transactions locally in
 *      browser RAM and broadcast cleanly without CORS failures or key custody.
 *   4. Private Operator Dashboard (`/operator`, `/api/operator/*`) gated by constant-time
 *      SHA-256 token verification (`operatorTokenSha256`) + `HttpOnly; SameSite=Strict` cookie.
 */

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const os = require('os');
const path = require('path');
const tls = require('tls');

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const VALID_EXECUTION_MODES = new Set([
  'rfq_vault',
  'rfq_bonded_inbound',
  'native_l1_dex',
  'passthrough_upstream',
  'multihop_auto_relay',
]);
const FEDERATION_SOLVER_TTL_MS = 10 * 60 * 1000;
const MAX_FEDERATION_SOLVERS = 64;
const MAX_FEDERATION_PEERS = 64;
const MAX_PENDING_QUOTE_REQUESTS = 64;
const QUOTE_REQ_TTL_MS = 6000;
const LIVE_PRICES_CACHE_TTL_MS = 10_000;
const MAX_EVENT_LOGS = 120;
const MAX_METRICS_HISTORY = 60;
const EVERNODE_MOMENT_BASE_IDX = 1702531862;
const EVERNODE_MOMENT_SIZE_SEC = 3600;
const EVN_EXTEND_SUCCESS_HEX = Buffer.from('evnExtendSuccess', 'utf8').toString('hex').toUpperCase();
const LEASE_TELEMETRY_CACHE_TTL_MS = 30_000;
const LEASE_WATCHDOG_INTERVAL_MS = 5 * 60 * 1000;
const DEFAULT_LEASE_WARN_HOURS = [72, 24, 6, 2];

const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const RLUSD_ISSUER = 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De';
const USDC_XRP_ISSUER = 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE';
const XLM_USDC_ISSUER = 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN';
const XLM_SHX_ISSUER = 'GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH';
const XAHAU_RPC_URLS = ['https://xahau.network', 'https://xahau.org'];
const XRPL_RPC_URLS = ['https://xrplcluster.com', 'https://s1.ripple.com:51234'];
const SOLANA_RPC_URLS = ['https://api.mainnet-beta.solana.com'];
const STELLAR_HORIZON_URLS = ['https://horizon.stellar.org'];
const NEAR_1CLICK_BASE_URL = 'https://1click.chaindefuser.com';
const THORNODE_BASE_URL = 'https://gateway.liquify.com/chain/thorchain_api';
const THORNODE_FALLBACK_URL = 'https://thornode.ninerealms.com';
const MAYANODE_BASE_URL = 'https://mayanode.mayachain.info';
const RELAY_BASE_URL = 'https://api.relay.link';
const RUBIC_BASE_URL = 'https://api-v2.rubic.exchange';
const CHANGENOW_BASE_URL = 'https://api.changenow.io';
const JUPITER_BASE_URL = 'https://lite-api.jup.ag/swap/v1';
const LIFI_BASE_URL = 'https://li.quest';
const KYBERSWAP_BASE_URL = 'https://aggregator-api.kyberswap.com';
const VELORA_BASE_URL = 'https://api.paraswap.io';
const OPENOCEAN_BASE_URL = 'https://open-api.openocean.finance';
const VESTIGE_BASE_URL = 'https://api.vestigelabs.org';
const MINSWAP_BASE_URL = 'https://agg-api.minswap.org';
const SKIP_GO_BASE_URL = 'https://api.skip.build';
const CHAINFLIP_MCP_URL = 'https://chainflip-broker.io/mcp';
const ALGOD_URLS = ['https://mainnet-api.algonode.cloud'];
const KOIOS_URLS = ['https://api.koios.rest/api/v1'];
const COSMOS_LCD_URLS = ['https://cosmos-rest.publicnode.com'];
const EVM_RPC_URLS_BY_CHAIN = {
  1: ['https://ethereum-rpc.publicnode.com'],
  43114: ['https://api.avax.network/ext/bc/C/rpc'],
  14: ['https://flare-api.flare.network/ext/C/rpc'],
  50: ['https://erpc.xinfin.network'],
  295: ['https://mainnet.hashio.io/api'],
};
const XMR_RPC_URLS = [
  'http://node.sethforprivacy.com:18089',
  'http://nodes.hashvault.pro:18081',
  'http://xmr-node.cakewallet.com:18081',
  'http://node.monerodevs.org:18089',
];

const ASSET_DECIMALS = {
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
};

const ASSET_CHAIN_MAP = {
  BTC: 'BTC',
  LTC: 'LTC',
  XMR: 'XMR',
  ZEC: 'ZEC',
  DASH: 'DASH',
  SOL: 'SOL',
  ALGO: 'ALGO',
  NEAR: 'NEAR',
  ADA: 'ADA',
  XRP: 'XRP',
  XAH: 'XAH',
  XLM: 'XLM',
  EVR: 'XAH',
  RLUSD: 'XRP',
  USDC_XRP: 'XRP',
  USDC_SOL: 'SOL',
  EURC_SOL: 'SOL',
  USDC_XLM: 'XLM',
  USDC_ALGO: 'ALGO',
  ETH: 'ETH',
  QNT: 'ETH',
  LINK: 'ETH',
  ONDO: 'ETH',
  WLFI: 'ETH',
  HBAR: 'HBAR',
  XDC: 'XDC',
  SHX: 'XLM',
  ZBCN: 'SOL',
  XPR: 'XPR',
  DOGE: 'DOGE',
  AVAX: 'AVAX',
  CC: 'CC',
  SUI: 'SUI',
  ATOM: 'ATOM',
  DOT: 'DOT',
  FLR: 'FLR',
  NIGHT: 'NIGHT',
  VET: 'VET',
  KAS: 'KAS',
  IOTA: 'IOTA',
};

const DAEMON_STELLAR_ASSETS = {
  XLM: { type: 'native' },
  USDC_XLM: { type: 'credit_alphanum4', code: 'USDC', issuer: XLM_USDC_ISSUER },
  SHX: { type: 'credit_alphanum4', code: 'SHX', issuer: XLM_SHX_ISSUER },
};

const DAEMON_NEAR_1CLICK_ASSETS = {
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
};

const DAEMON_THOR_ASSETS = {
  BTC: 'BTC.BTC',
  LTC: 'LTC.LTC',
  XRP: 'XRP.XRP',
  SOL: 'SOL.SOL',
  ZEC: 'ZEC.ZEC',
  ETH: 'ETH.ETH',
  DOGE: 'DOGE.DOGE',
  AVAX: 'AVAX.AVAX',
  ATOM: 'GAIA.ATOM',
};

const DAEMON_JUPITER_MINTS = {
  SOL: 'So11111111111111111111111111111111111111112',
  USDC_SOL: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  EURC_SOL: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr',
  ZBCN: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU',
};

const DAEMON_EVM_TOKENS = {
  ETH: { chainId: 1, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', decimals: 18, isNative: true },
  QNT: { chainId: 1, address: '0x4a220e6096b25eadb88358cb44068a3248254675', lifiAddr: '0x4a220e6096b25eadb88358cb44068a3248254675', decimals: 18, isNative: false },
  LINK: { chainId: 1, address: '0x514910771af9ca656af840dff83e8264ecf986ca', lifiAddr: '0x514910771af9ca656af840dff83e8264ecf986ca', decimals: 18, isNative: false },
  ONDO: { chainId: 1, address: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', lifiAddr: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', decimals: 18, isNative: false },
  WLFI: { chainId: 1, address: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', lifiAddr: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', decimals: 18, isNative: false },
  AVAX: { chainId: 43114, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', decimals: 18, isNative: true },
  FLR: { chainId: 14, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', decimals: 18, isNative: true },
  XDC: { chainId: 50, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', decimals: 18, isNative: true },
  HBAR: { chainId: 295, address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', lifiAddr: '0x0000000000000000000000000000000000000000', decimals: 8, isNative: true },
};

const DAEMON_LIFI_ASSETS = {
  ETH: { chainId: '1', chain: 'ETH', token: '0x0000000000000000000000000000000000000000', kind: 'evm' },
  QNT: { chainId: '1', chain: 'ETH', token: '0x4a220e6096b25eadb88358cb44068a3248254675', kind: 'evm' },
  LINK: { chainId: '1', chain: 'ETH', token: '0x514910771af9ca656af840dff83e8264ecf986ca', kind: 'evm' },
  ONDO: { chainId: '1', chain: 'ETH', token: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', kind: 'evm' },
  WLFI: { chainId: '1', chain: 'ETH', token: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', kind: 'evm' },
  AVAX: { chainId: '43114', chain: 'AVAX', token: '0x0000000000000000000000000000000000000000', kind: 'evm' },
  FLR: { chainId: '14', chain: 'FLR', token: '0x0000000000000000000000000000000000000000', kind: 'evm' },
  XDC: { chainId: '50', chain: 'XDC', token: '0x0000000000000000000000000000000000000000', kind: 'evm' },
  SOL: { chainId: '1151111081099710', chain: 'SOL', token: '11111111111111111111111111111111', kind: 'svm' },
  USDC_SOL: { chainId: '1151111081099710', chain: 'SOL', token: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', kind: 'svm' },
  EURC_SOL: { chainId: '1151111081099710', chain: 'SOL', token: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr', kind: 'svm' },
  ZBCN: { chainId: '1151111081099710', chain: 'SOL', token: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU', kind: 'svm' },
  SUI: { chainId: '9270000000000000', chain: 'SUI', token: '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI', kind: 'sui' },
  BTC: { chainId: '20000000000001', chain: 'BTC', token: 'bitcoin', kind: 'utxo' },
};

const DAEMON_SKIP_GO_ASSETS = {
  ATOM: { chainId: 'cosmoshub-4', denom: 'uatom', kind: 'cosmos' },
  ETH: { chainId: '1', denom: 'ethereum-native', kind: 'evm' },
  LINK: { chainId: '1', denom: '0x514910771af9ca656af840dff83e8264ecf986ca', kind: 'evm' },
  AVAX: { chainId: '43114', denom: 'avalanche-native', kind: 'evm' },
  SOL: { chainId: 'solana', denom: 'solana-native', kind: 'svm' },
  USDC_SOL: { chainId: 'solana', denom: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', kind: 'svm' },
};

const DAEMON_ALGO_ASAS = {
  ALGO: 0,
  USDC_ALGO: 31566704,
};

const DAEMON_MINSWAP_TOKENS = {
  ADA: 'lovelace',
  NIGHT: '0691b2fecca1ac4f53cb6dfb00b7013e561d1f34403b957cbb5af1fa4e49474854',
};

const DAEMON_CHAINFLIP_ASSETS = {
  DOT: { asset: 'dot.hub', decimals: 10 },
  BTC: { asset: 'btc.btc', decimals: 8 },
  ETH: { asset: 'eth.eth', decimals: 18 },
  SOL: { asset: 'sol.sol', decimals: 9 },
  USDC_SOL: { asset: 'usdc.sol', decimals: 6 },
};

const DAEMON_MAYA_ASSETS = {
  BTC: 'BTC.BTC',
  ETH: 'ETH.ETH',
  ADA: 'ADA.ADA',
  ZEC: 'ZEC.ZEC',
};

const DAEMON_RELAY_ASSETS = {
  XRP: { chainId: 537724, currency: 'xrp', kind: 'xrpl' },
  BTC: { chainId: 8253038, currency: 'bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmql8k8', kind: 'utxo' },
  SOL: { chainId: 792703809, currency: '11111111111111111111111111111111', kind: 'svm' },
  USDC_SOL: { chainId: 792703809, currency: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', kind: 'svm' },
  ETH: { chainId: 1, currency: '0x0000000000000000000000000000000000000000', kind: 'evm' },
  QNT: { chainId: 1, currency: '0x4a220e6096b25eadb88358cb44068a3248254675', kind: 'evm' },
  LINK: { chainId: 1, currency: '0x514910771af9ca656af840dff83e8264ecf986ca', kind: 'evm' },
  ONDO: { chainId: 1, currency: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3', kind: 'evm' },
  WLFI: { chainId: 1, currency: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6', kind: 'evm' },
  AVAX: { chainId: 43114, currency: '0x0000000000000000000000000000000000000000', kind: 'evm' },
};

const DAEMON_RUBIC_ASSETS = {
  ETH: { network: 'ETH', address: '0x0000000000000000000000000000000000000000' },
  QNT: { network: 'ETH', address: '0x4a220e6096b25eadb88358cb44068a3248254675' },
  LINK: { network: 'ETH', address: '0x514910771af9ca656af840dff83e8264ecf986ca' },
  ONDO: { network: 'ETH', address: '0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3' },
  WLFI: { network: 'ETH', address: '0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6' },
  AVAX: { network: 'AVALANCHE', address: '0x0000000000000000000000000000000000000000' },
  FLR: { network: 'FLARE', address: '0x0000000000000000000000000000000000000000' },
  XDC: { network: 'XDC', address: '0x0000000000000000000000000000000000000000' },
  HBAR: { network: 'HEDERA', address: '0x0000000000000000000000000000000000000000' },
  XMR: { network: 'MONERO', address: '0x0000000000000000000000000000000000000000' },
  DOT: { network: 'POLKADOT', address: '0x0000000000000000000000000000000000000000' },
  ALGO: { network: 'ALGORAND', address: '0x0000000000000000000000000000000000000000' },
  USDC_ALGO: { network: 'ALGORAND', address: '31566704' },
  BTC: { network: 'BITCOIN', address: '0x0000000000000000000000000000000000000000' },
  LTC: { network: 'LITECOIN', address: '0x0000000000000000000000000000000000000000' },
  DOGE: { network: 'DOGECOIN', address: '0x0000000000000000000000000000000000000000' },
  ZEC: { network: 'ZCASH', address: '0x0000000000000000000000000000000000000000' },
  DASH: { network: 'DASH', address: '0x0000000000000000000000000000000000000000' },
  ADA: { network: 'CARDANO', address: '0x0000000000000000000000000000000000000000' },
  ATOM: { network: 'COSMOS', address: '0x0000000000000000000000000000000000000000' },
  NEAR: { network: 'NEAR', address: 'near' },
  XRP: { network: 'RIPPLE', address: '0x0000000000000000000000000000000000000000' },
  XLM: { network: 'STELLAR', address: '0x0000000000000000000000000000000000000000' },
  SOL: { network: 'SOLANA', address: 'So11111111111111111111111111111111111111111' },
  USDC_SOL: { network: 'SOLANA', address: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v' },
  SUI: { network: 'SUI', address: '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI' },
};

const DAEMON_CHANGENOW_MAP = {
  BTC: { currency: 'btc', network: 'btc' },
  ETH: { currency: 'eth', network: 'eth' },
  SOL: { currency: 'sol', network: 'sol' },
  USDC_SOL: { currency: 'usdc', network: 'sol' },
  XRP: { currency: 'xrp', network: 'xrp' },
  XLM: { currency: 'xlm', network: 'xlm' },
  XMR: { currency: 'xmr', network: 'xmr' },
  LTC: { currency: 'ltc', network: 'ltc' },
  DOGE: { currency: 'doge', network: 'doge' },
  ZEC: { currency: 'zec', network: 'zec' },
  DASH: { currency: 'dash', network: 'dash' },
  ADA: { currency: 'ada', network: 'ada' },
  ALGO: { currency: 'algo', network: 'algo' },
  NEAR: { currency: 'near', network: 'near' },
  ATOM: { currency: 'atom', network: 'atom' },
  DOT: { currency: 'dot', network: 'dot' },
  AVAX: { currency: 'avax', network: 'cchain' },
  FLR: { currency: 'flr', network: 'flr' },
  XDC: { currency: 'xdc', network: 'xdc' },
  HBAR: { currency: 'hbar', network: 'hbar' },
  VET: { currency: 'vet', network: 'vet' },
  KAS: { currency: 'kas', network: 'kas' },
  IOTA: { currency: 'iota', network: 'iota' },
  SUI: { currency: 'sui', network: 'sui' },
  QNT: { currency: 'qnt', network: 'eth' },
  LINK: { currency: 'link', network: 'eth' },
  ONDO: { currency: 'ondo', network: 'eth' },
};

const DAEMON_PROBE_ADDRESSES = {
  BTC: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh',
  LTC: 'LedumqBoJGyB7RRZjiwq95SHwvcmUamtDP',
  ZEC: 't1dHZWxJ7BwWiTFnJW1mezsUSzNSa747Go5',
  DASH: 'Xv6oLsXsBKwi1ZKzRUGkib4Ka3qBQPcvSV',
  SOL: 'Gsc6hiSDX4CJjfM9KFotMabQrvq3cTqgriwb9URDMpY8',
  NEAR: 'ebd607b6e56d88302ec6720698a56a4997d05d204284b86e39f7edd24296f649',
  ADA: 'addr1vxsw85yqhkrcqavcgy96s2sc455rm84hln29vnc5k03tgjgjcxues',
  XRP: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
  XAH: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
  XLM: 'GA2226DVH7XAGTRL7LELZ35V5QEAJDVQZLZOEKEIMXBGHB3CB5FCYYPH',
  ALGO: '5PLAPNXFNWEDALWGOIDJRJLKJGL5AXJAIKCLQ3RZ67W5EQUW6ZETXZ3ZV4',
  ETH: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  AVAX: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  FLR: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  VET: '0x86B81E756b4463bB7f885ebdd2336df112b25C99',
  XDC: 'xdc86b81e756b4463bb7f885ebdd2336df112b25c99',
  HBAR: '0.0.1001',
  XPR: 'superdex',
  DOGE: 'DQZ43spcX2dQPcv1JAx6QpY8cqyngJSfbo',
  CC: 'superdex::12200000000000000000000000000000000000000000000000000000000000000001',
  SUI: '0x0b4d780b1b96d70e5bd3d30a3e19068cefa35219ec3d2204f0743b5ed0a42518',
  ATOM: 'cosmos16neyhpqqv2x7r3h8j4d2x7p6j7ykzam8x777s4',
  DOT: '15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5',
  NIGHT: 'addr1vxsw85yqhkrcqavcgy96s2sc455rm84hln29vnc5k03tgjgjcxues',
  KAS: 'kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e',
  IOTA: '0x0b4d780b1b96d70e5bd3d30a3e19068cefa35219ec3d2204f0743b5ed0a42518',
};

const STABLE_ASSETS = new Set(['RLUSD', 'USDC_XRP', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO']);

const KRAKEN_USD_PAIRS = {
  BTC: { pair: 'XXBTZUSD', keys: ['XXBTZUSD', 'XBTUSD'] },
  LTC: { pair: 'XLTCZUSD', keys: ['XLTCZUSD', 'LTCUSD'] },
  XMR: { pair: 'XXMRZUSD', keys: ['XXMRZUSD', 'XMRUSD'] },
  ZEC: { pair: 'XZECZUSD', keys: ['XZECZUSD', 'ZECUSD'] },
  DASH: { pair: 'DASHUSD', keys: ['DASHUSD'] },
  SOL: { pair: 'SOLUSD', keys: ['SOLUSD'] },
  ALGO: { pair: 'ALGOUSD', keys: ['ALGOUSD'] },
  NEAR: { pair: 'NEARUSD', keys: ['NEARUSD'] },
  ADA: { pair: 'ADAUSD', keys: ['ADAUSD'] },
  XRP: { pair: 'XXRPZUSD', keys: ['XXRPZUSD', 'XRPUSD'] },
  XLM: { pair: 'XXLMZUSD', keys: ['XXLMZUSD', 'XLMUSD'] },
  EURC_SOL: { pair: 'EURCUSD', keys: ['EURCUSD'] },
  ETH: { pair: 'XETHZUSD', keys: ['XETHZUSD', 'ETHUSD'] },
  QNT: { pair: 'QNTUSD', keys: ['QNTUSD'] },
  LINK: { pair: 'LINKUSD', keys: ['LINKUSD'] },
  HBAR: { pair: 'HBARUSD', keys: ['HBARUSD'] },
  XDC: { pair: 'XDCUSD', keys: ['XDCUSD'] },
  SHX: { pair: 'SHXUSD', keys: ['SHXUSD'] },
  ZBCN: { pair: 'ZBCNUSD', keys: ['ZBCNUSD'] },
  DOGE: { pair: 'XDGUSD', keys: ['XDGUSD', 'XXDGZUSD', 'DOGEUSD'] },
  AVAX: { pair: 'AVAXUSD', keys: ['AVAXUSD'] },
  CC: { pair: 'CCUSD', keys: ['CCUSD'] },
  SUI: { pair: 'SUIUSD', keys: ['SUIUSD'] },
  ONDO: { pair: 'ONDOUSD', keys: ['ONDOUSD'] },
  ATOM: { pair: 'ATOMUSD', keys: ['ATOMUSD'] },
  DOT: { pair: 'DOTUSD', keys: ['DOTUSD'] },
  FLR: { pair: 'FLRUSD', keys: ['FLRUSD'] },
  NIGHT: { pair: 'NIGHTUSD', keys: ['NIGHTUSD'] },
  VET: { pair: 'VETUSD', keys: ['VETUSD'] },
  KAS: { pair: 'KASUSD', keys: ['KASUSD'] },
  WLFI: { pair: 'WLFIUSD', keys: ['WLFIUSD'] },
};

const BITRUE_USDT_SYMBOLS = {
  EVR: 'EVRUSDT',
  XAH: 'XAHUSDT',
  XRP: 'XRPUSDT',
  XLM: 'XLMUSDT',
  BTC: 'BTCUSDT',
  SOL: 'SOLUSDT',
  ADA: 'ADAUSDT',
  XMR: 'XMRUSDT',
  LTC: 'LTCUSDT',
  ALGO: 'ALGOUSDT',
  NEAR: 'NEARUSDT',
  ZEC: 'ZECUSDT',
  DASH: 'DASHUSDT',
  IOTA: 'IOTAUSDT',
  ETH: 'ETHUSDT',
  QNT: 'QNTUSDT',
  LINK: 'LINKUSDT',
  HBAR: 'HBARUSDT',
  XDC: 'XDCUSDT',
  SHX: 'SHXUSDT',
  ZBCN: 'ZBCNUSDT',
  DOGE: 'DOGEUSDT',
  AVAX: 'AVAXUSDT',
  CC: 'CCUSDT',
  SUI: 'SUIUSDT',
  ONDO: 'ONDOUSDT',
  ATOM: 'ATOMUSDT',
  DOT: 'DOTUSDT',
  FLR: 'FLRUSDT',
  NIGHT: 'NIGHTUSDT',
  VET: 'VETUSDT',
  KAS: 'KASUSDT',
  WLFI: 'WLFIUSDT',
};

const GATE_USDT_SYMBOLS = {
  XPR: 'XPR_USDT',
  IOTA: 'IOTA_USDT',
};

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ico': 'image/x-icon',
};

const MAX_BODY_BYTES = 512 * 1024;
const COOKIE_NAME = 'sdex_op_tok';

function parseEnvVarsFile(filePath) {
  const vars = {};
  try {
    if (!filePath || !fs.existsSync(filePath)) return vars;
    const raw = fs.readFileSync(filePath, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const k = trimmed.slice(0, eq).trim();
      let v = trimmed.slice(eq + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      vars[k] = v;
    }
  } catch {
    // ignore missing/unreadable env.vars
  }
  return vars;
}

function readJsonSafe(filePath, fallback = null) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str || ''), 'utf8').digest('hex');
}

function constantTimeHexEqual(hexA, hexB) {
  if (typeof hexA !== 'string' || typeof hexB !== 'string') return false;
  const a = hexA.trim().toLowerCase();
  const b = hexB.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function parseCookies(header) {
  const out = {};
  if (typeof header !== 'string' || !header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function httpReq(urlStr, { method = 'GET', headers = {}, body = null, timeoutMs = 10000 } = {}) {
  return new Promise((resolve, reject) => {
    let u;
    try {
      u = new URL(urlStr);
    } catch (err) {
      reject(err);
      return;
    }
    const mod = u.protocol === 'https:' ? https : http;
    const payload = body === null || body === undefined
      ? null
      : (Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'));
    const reqHeaders = { ...headers };
    if (payload !== null && reqHeaders['Content-Length'] === undefined) {
      reqHeaders['Content-Length'] = payload.length;
    }
    const req = mod.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search,
        method,
        headers: reqHeaders,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode || 0,
            headers: res.headers || {},
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Request timeout (${timeoutMs}ms): ${urlStr}`)));
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('body_too_large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      const txt = Buffer.concat(chunks).toString('utf8').trim();
      if (!txt) return resolve({});
      try {
        resolve(JSON.parse(txt));
      } catch {
        reject(new Error('invalid_json_body'));
      }
    });
    req.on('error', reject);
  });
}

async function xahauRpc(method, paramsObj, rpcUrls = XAHAU_RPC_URLS, timeoutMs = 10000) {
  let lastErr = null;
  const body = JSON.stringify({ method, params: [paramsObj] });
  for (const url of rpcUrls) {
    try {
      const res = await httpReq(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        timeoutMs,
      });
      const parsed = JSON.parse(res.text || '{}');
      return parsed.result || parsed;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`Xahau RPC ${method} failed`);
}

async function moneroJsonRpc(method, params = {}, rpcUrls = XMR_RPC_URLS, timeoutMs = 12000) {
  let lastErr = null;
  const body = JSON.stringify({ jsonrpc: '2.0', id: '0', method, params });
  for (const base of rpcUrls) {
    try {
      const res = await httpReq(`${base.replace(/\/+$/, '')}/json_rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) throw new Error(`HTTP ${res.statusCode}`);
      const parsed = JSON.parse(res.text || '{}');
      if (parsed.error) throw new Error(parsed.error.message || 'monerod_rpc_error');
      return parsed.result;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`monerod ${method} failed`);
}

async function moneroPost(subpath, payload, rpcUrls = XMR_RPC_URLS, timeoutMs = 12000) {
  let lastErr = null;
  const body = JSON.stringify(payload);
  for (const base of rpcUrls) {
    try {
      const res = await httpReq(`${base.replace(/\/+$/, '')}${subpath}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) throw new Error(`HTTP ${res.statusCode}`);
      return JSON.parse(res.text || '{}');
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`monerod ${subpath} failed`);
}

async function buildLiveMoneroDecoyRing({ globalIndex, ringSize = 16, rpcUrls = XMR_RPC_URLS }) {
  const realIdx = Number(globalIndex);
  const size = Math.max(2, Math.min(32, Number(ringSize) || 16));
  if (!Number.isSafeInteger(realIdx) || realIdx < 0) {
    throw new Error('Invalid globalIndex');
  }

  const [info, feeRes] = await Promise.all([
    moneroJsonRpc('get_info', {}, rpcUrls, 10000),
    moneroJsonRpc('get_fee_estimate', { grace_blocks: 10 }, rpcUrls, 10000).catch(() => ({})),
  ]);
  const tipHeight = Math.max(0, Number(info?.height || 1) - 1);

  let maxDecoyIndex = Math.max(realIdx, 165000000);
  try {
    const dist = await moneroPost(
      '/get_output_distribution',
      { amounts: [0], from_height: Math.max(0, tipHeight - 20), to_height: Math.max(0, tipHeight - 11), cumulative: true, binary: false },
      rpcUrls,
      10000
    );
    const arr = dist?.distributions?.[0]?.distribution;
    if (Array.isArray(arr) && arr.length > 0) {
      const top = Number(arr[arr.length - 1]);
      if (Number.isSafeInteger(top) && top > size * 2) maxDecoyIndex = top - 1;
    }
  } catch {
    // fallback to realIdx-based safe unlocked ceiling
  }

  // Always fetch real output first
  const realResp = await moneroPost('/get_outs', { outputs: [{ amount: 0, index: realIdx }], get_txid: false }, rpcUrls, 10000);
  const realOut = realResp?.outs?.[0];
  if (!realOut || !realOut.key || !realOut.mask) {
    throw new Error(`Real output globalIndex=${realIdx} not found on monerod`);
  }

  const chosen = new Map();
  chosen.set(realIdx, {
    globalIndex: String(realIdx),
    dest: String(realOut.key).toLowerCase(),
    mask: String(realOut.mask).toLowerCase(),
  });

  const floorIdx = Math.max(100000, maxDecoyIndex - 8000000);
  for (let attempt = 0; attempt < 5 && chosen.size < size; attempt++) {
    const needed = size - chosen.size;
    const batchCount = Math.min(48, needed * 2 + 4);
    const candidateIdxs = [];
    const seen = new Set(chosen.keys());
    for (let i = 0; i < batchCount * 3 && candidateIdxs.length < batchCount; i++) {
      // Gamma-like recent skew (matches Monero spend-age distribution)
      const u = crypto.randomBytes(4).readUInt32BE(0) / 0x100000000;
      const offset = Math.floor(Math.pow(u, 3.2) * (maxDecoyIndex - floorIdx));
      const idx = Math.max(1, maxDecoyIndex - offset);
      if (seen.has(idx) || idx === realIdx) continue;
      seen.add(idx);
      candidateIdxs.push(idx);
    }
    if (candidateIdxs.length === 0) break;
    const resp = await moneroPost(
      '/get_outs',
      { outputs: candidateIdxs.map((idx) => ({ amount: 0, index: idx })), get_txid: false },
      rpcUrls,
      10000
    );
    const outs = Array.isArray(resp?.outs) ? resp.outs : [];
    for (let i = 0; i < outs.length && chosen.size < size; i++) {
      const o = outs[i];
      if (!o || o.unlocked !== true || !o.key || !o.mask) continue;
      const idx = candidateIdxs[i];
      chosen.set(idx, {
        globalIndex: String(idx),
        dest: String(o.key).toLowerCase(),
        mask: String(o.mask).toLowerCase(),
      });
    }
  }

  if (chosen.size < size) {
    throw new Error(`Unable to gather ${size} unlocked Monero decoys (got ${chosen.size})`);
  }

  const ring = [...chosen.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([, v]) => v);
  const realIndex = ring.findIndex((m) => m.globalIndex === String(realIdx));

  return {
    ok: true,
    ring,
    realIndex,
    tipHeight,
    feePerBytePiconero: String(feeRes?.fee || 20000),
    quantizationMask: String(feeRes?.quantization_mask || 10000),
  };
}

function inspectLocalSafeEnclave(keyDir) {
  const candidates = [
    keyDir,
    process.env.SUPERDEX_KEY_DIR,
    '/var/tmp/superdex-keys',
    '/keys',
    '/contract/keys',
  ].filter(Boolean);
  let resolvedDir = null;
  for (const d of candidates) {
    if (fs.existsSync(d)) {
      resolvedDir = d;
      break;
    }
  }
  const kekCandidates = [
    process.env.SUPERDEX_KEK_PATH,
    '/run/secrets/superdex_kek',
    '/dev/shm/superdex_kek',
    '/tmp/superdex_kek',
  ].filter(Boolean);
  let kekPresent = false;
  let kekSource = null;
  for (const p of kekCandidates) {
    try {
      if (fs.existsSync(p) && fs.statSync(p).size >= 16) {
        kekPresent = true;
        kekSource = p;
        break;
      }
    } catch {
      // ignore
    }
  }
  if (!resolvedDir) {
    return {
      keyDir: null,
      kekPresent,
      kekSource,
      isolatedKeysVolume: false,
      filesTotal: 0,
      filesSealed: 0,
      allSealed: false,
      files: [],
    };
  }
  let isolatedKeysVolume = false;
  try {
    const abs = path.resolve(resolvedDir);
    isolatedKeysVolume = !abs.startsWith('/contract/') && abs !== '/contract';
  } catch {
    isolatedKeysVolume = false;
  }

  const files = [];
  let filesSealed = 0;
  try {
    for (const name of fs.readdirSync(resolvedDir).sort()) {
      if (!name.endsWith('.json')) continue;
      if (name === 'cluster-meta.json' || name === 'peers-synced.json') continue;
      const full = path.join(resolvedDir, name);
      try {
        const parsed = JSON.parse(fs.readFileSync(full, 'utf8'));
        const sealed = Boolean(
          parsed &&
          ((parsed.sealed === true && parsed.ciphertextHex && parsed.ivHex && parsed.tagHex) ||
            parsed.enc === 'superdex-enclave-v1' ||
            (parsed.ciphertext && parsed.iv && parsed.tag))
        );
        if (sealed) filesSealed += 1;
        files.push({ name, sealed });
      } catch {
        files.push({ name, sealed: false });
      }
    }
  } catch {
    // ignore read error
  }
  return {
    keyDir: resolvedDir,
    kekPresent,
    kekSource,
    isolatedKeysVolume,
    filesTotal: files.length,
    filesSealed,
    allSealed: files.length > 0 && filesSealed === files.length,
    files,
  };
}

function sanitizeRfqIntents(rfqMap) {
  if (!rfqMap || typeof rfqMap !== 'object') return [];
  return Object.values(rfqMap)
    .filter(Boolean)
    .map((it) => {
      const copy = { ...it };
      if (copy.deliveryClaim && typeof copy.deliveryClaim === 'object') {
        const { txKeyPrivHex, txKeyNonceHex, ...pub } = copy.deliveryClaim;
        copy.deliveryClaim = { ...pub, hasMoneroTxKeyProof: Boolean(txKeyPrivHex || txKeyNonceHex) };
      }
      return copy;
    })
    .sort((a, b) => Number(b.createdRound || 0) - Number(a.createdRound || 0))
    .slice(0, 50);
}

function canonicalStringifyDaemon(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringifyDaemon).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringifyDaemon(value[k])}`).join(',')}}`;
}

function normalizeFederationPeerUrl(urlStr) {
  try {
    const u = new URL(String(urlStr || '').trim());
    const allowed =
      u.protocol === 'https:' ||
      (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost'));
    if (!allowed) return null;
    return `${u.protocol}//${u.host}`;
  } catch {
    return null;
  }
}

function verifyEd25519Announcement(
  signedPayload,
  { expectedClusterId = null, maxSkewMs = 300_000, nowMs = Date.now() } = {}
) {
  try {
    if (!signedPayload || typeof signedPayload !== 'object' || Array.isArray(signedPayload)) {
      return { ok: false, error: 'invalid_payload' };
    }
    const pubHex = String(signedPayload.publicKeyHex || '').trim().toLowerCase();
    const sigHex = String(signedPayload.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) return { ok: false, error: 'invalid_public_key' };
    if (!/^[0-9a-f]{128}$/.test(sigHex)) return { ok: false, error: 'invalid_signature_hex' };
    if (signedPayload.action !== 'federation_solver_announce') return { ok: false, error: 'invalid_action' };
    const expectedId = `sdex_${pubHex.slice(0, 16)}`;
    if (signedPayload.solverId !== expectedId) return { ok: false, error: 'solver_id_mismatch' };
    if (signedPayload.trader && signedPayload.trader !== expectedId) return { ok: false, error: 'trader_id_mismatch' };
    const ts = Number(signedPayload.timestampMs || 0);
    if (!Number.isFinite(ts) || Math.abs(nowMs - ts) > maxSkewMs) return { ok: false, error: 'stale_timestamp' };
    if (expectedClusterId && signedPayload.clusterId && signedPayload.clusterId !== expectedClusterId) {
      return { ok: false, error: 'cluster_id_mismatch' };
    }
    const { signatureHex: _dropSig, ...unsigned } = signedPayload;
    const msgBuf = Buffer.from(canonicalStringifyDaemon(unsigned), 'utf8');
    const pubKeyObj = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, 'hex')]),
      format: 'der',
      type: 'spki',
    });
    const valid = crypto.verify(null, msgBuf, pubKeyObj, Buffer.from(sigHex, 'hex'));
    if (!valid) return { ok: false, error: 'invalid_ed25519_signature' };
    return {
      ok: true,
      solverId: expectedId,
      publicKeyHex: pubHex,
      label: signedPayload.label ? String(signedPayload.label).trim().slice(0, 48) : null,
      supportedAssets: Array.isArray(signedPayload.supportedAssets)
        ? [...new Set(signedPayload.supportedAssets.map((a) => String(a || '').trim().toUpperCase()).filter(Boolean))].slice(0, 128)
        : [],
      venues: Array.isArray(signedPayload.venues)
        ? [...new Set(signedPayload.venues.map((v) => String(v || '').trim().slice(0, 32)).filter(Boolean))].slice(0, 16)
        : [],
      minEdgeBps: Math.max(0, Math.min(5000, Number(signedPayload.minEdgeBps ?? 15))),
      timestampMs: ts,
    };
  } catch (err) {
    return { ok: false, error: err?.message || 'verify_failed' };
  }
}

function isValidChainAddressDaemon(chain, address) {
  const c = String(chain || '').trim().toUpperCase();
  const s = String(address || '').trim();
  if (!c || !s || s.length < 2 || s.length > 160) return false;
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
  if (c === 'DASH') return /^[X7y][1-9A-HJ-NP-Za-km-z]{33}$/.test(s);
  if (c === 'SOL') return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s);
  if (c === 'ADA') return /^(addr1|addr_test1)[02-9ac-hj-np-z]{40,120}$/i.test(s);
  if (c === 'XLM') return /^G[A-Z2-7]{55}$/.test(s);
  if (c === 'ALGO') return /^[A-Z2-7]{58}$/.test(s);
  if (c === 'NEAR') {
    return /^[0-9a-f]{64}$/.test(s) || /^(?=.{2,64}$)[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/.test(s);
  }
  if (c === 'XMR') return /^[48579B][1-9A-HJ-NP-Za-km-z]{94,105}$/.test(s);
  if (c === 'ETH' || c === 'AVAX' || c === 'FLR' || c === 'VET') return /^0x[0-9a-fA-F]{40}$/.test(s);
  if (c === 'XDC') return /^(?:xdc|0x)[0-9a-fA-F]{40}$/.test(s);
  if (c === 'HBAR') return /^0\.0\.[1-9]\d{0,11}$/.test(s) || /^0x[0-9a-fA-F]{40}$/.test(s);
  if (c === 'XPR') return /^[a-z1-5](?:[a-z1-5.]{0,10}[a-z1-5])?$/.test(s) && !s.includes('..');
  if (c === 'DOGE') return /^[DA9][1-9A-HJ-NP-Za-km-z]{32,33}$/.test(s);
  if (c === 'CC') return /^[a-zA-Z0-9._-]{1,64}::[0-9a-fA-F]{64,72}$/.test(s);
  if (c === 'SUI') return /^0x[0-9a-fA-F]{64}$/.test(s);
  if (c === 'ATOM') return /^cosmos1[ac-hj-np-z02-9]{38,58}$/.test(s);
  if (c === 'DOT') return /^[15][1-9A-HJ-NP-Za-km-z]{45,47}$/.test(s);
  if (c === 'NIGHT') {
    return /^mn_[a-z0-9_-]{1,32}1[ac-hj-np-z02-9]{32,120}$/.test(s) || /^(addr1|addr_test1)[02-9ac-hj-np-z]{40,120}$/i.test(s);
  }
  if (c === 'KAS') return /^kaspa:[qp][ac-hj-np-z02-9]{58,64}$/.test(s);
  if (c === 'IOTA') return /^0x[0-9a-fA-F]{64}$/.test(s) || /^iota1[ac-hj-np-z02-9]{58,64}$/.test(s);
  return false;
}

function scaleDecimalsBigIntDaemon(amountBig, fromDec, toDec) {
  const amt = BigInt(amountBig);
  if (fromDec === toDec) return amt;
  if (toDec > fromDec) return amt * (10n ** BigInt(toDec - fromDec));
  return amt / (10n ** BigInt(fromDec - toDec));
}

function verifyEd25519ExecutableQuote(
  signedPayload,
  {
    expectedClusterId = null,
    expectedInputAsset = null,
    expectedOutputAsset = null,
    expectedAmountInAtomic = null,
    expectedActivateXahAccount = null,
    expectedDestAddr = null,
    requireDepositAddress = false,
    minRemainingTtlMs = 0,
    maxQuoteTtlMs = 300_000,
    maxFutureSkewMs = 30_000,
    nowMs = Date.now(),
  } = {}
) {
  try {
    if (!signedPayload || typeof signedPayload !== 'object' || Array.isArray(signedPayload)) {
      return { ok: false, error: 'invalid_quote_payload' };
    }
    if (signedPayload.action !== 'executable_solver_quote') {
      return { ok: false, error: 'invalid_quote_action' };
    }
    const quoteId = String(signedPayload.quoteId || '').trim();
    if (!quoteId || quoteId.length > 96) return { ok: false, error: 'invalid_quote_id' };

    const pubHex = String(signedPayload.publicKeyHex || '').trim().toLowerCase();
    const sigHex = String(signedPayload.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) return { ok: false, error: 'invalid_public_key' };
    if (!/^[0-9a-f]{128}$/.test(sigHex)) return { ok: false, error: 'invalid_signature_hex' };

    const expectedId = `sdex_${pubHex.slice(0, 16)}`;
    if (signedPayload.solverId !== expectedId || signedPayload.trader !== expectedId) {
      return { ok: false, error: 'solver_id_mismatch' };
    }

    let amountInBig;
    let guaranteedOutBig;
    try {
      amountInBig = BigInt(signedPayload.amountInAtomic);
      guaranteedOutBig = BigInt(signedPayload.guaranteedOutAtomic);
    } catch {
      return { ok: false, error: 'invalid_quote_amounts' };
    }
    if (amountInBig <= 0n || guaranteedOutBig <= 0n) {
      return { ok: false, error: 'non_positive_quote_amounts' };
    }

    const issuedAtMs = Number(signedPayload.issuedAtMs);
    const expiresAtMs = Number(signedPayload.expiresAtMs);
    if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
      return { ok: false, error: 'invalid_quote_timestamps' };
    }
    if (expiresAtMs - issuedAtMs > Number(maxQuoteTtlMs)) {
      return { ok: false, error: 'quote_ttl_exceeds_max' };
    }
    if (issuedAtMs > Number(nowMs) + Number(maxFutureSkewMs)) {
      return { ok: false, error: 'quote_issued_in_future' };
    }
    if (expiresAtMs <= Number(nowMs) + Number(minRemainingTtlMs)) {
      return { ok: false, error: 'solver_quote_expired' };
    }

    if (expectedClusterId && signedPayload.clusterId && signedPayload.clusterId !== expectedClusterId) {
      return { ok: false, error: 'cluster_id_mismatch' };
    }
    if (expectedInputAsset && String(signedPayload.inputAsset || '').toUpperCase() !== String(expectedInputAsset).toUpperCase()) {
      return { ok: false, error: 'input_asset_mismatch' };
    }
    if (expectedOutputAsset && String(signedPayload.outputAsset || '').toUpperCase() !== String(expectedOutputAsset).toUpperCase()) {
      return { ok: false, error: 'output_asset_mismatch' };
    }
    if (expectedAmountInAtomic !== null && expectedAmountInAtomic !== undefined) {
      if (amountInBig !== BigInt(expectedAmountInAtomic)) {
        return { ok: false, error: 'amount_in_mismatch' };
      }
    }
    if (expectedActivateXahAccount !== null && expectedActivateXahAccount !== undefined) {
      if (Boolean(signedPayload.activateXahAccount) !== Boolean(expectedActivateXahAccount)) {
        return { ok: false, error: 'activate_xah_mismatch' };
      }
    }

    const executionMode = signedPayload.executionMode ? String(signedPayload.executionMode).trim() : 'rfq_vault';
    if (!VALID_EXECUTION_MODES.has(executionMode)) {
      return { ok: false, error: 'invalid_execution_mode' };
    }
    if (expectedDestAddr && signedPayload.boundDestAddr) {
      if (String(signedPayload.boundDestAddr).trim() !== String(expectedDestAddr).trim()) {
        return { ok: false, error: 'dest_addr_mismatch' };
      }
    }
    if (requireDepositAddress && executionMode === 'rfq_bonded_inbound') {
      const inChain = ASSET_CHAIN_MAP[String(signedPayload.inputAsset || '').toUpperCase()] || '';
      const hasValidDepositAddr = Boolean(signedPayload.depositAddress && isValidChainAddressDaemon(inChain, signedPayload.depositAddress));
      const memoStr = String(signedPayload.depositMemo || '').trim();
      if (!hasValidDepositAddr || !memoStr.startsWith('SDEX1:IN:')) {
        return { ok: false, error: 'invalid_bonded_inbound_deposit_details' };
      }
    }
    if (requireDepositAddress && executionMode === 'passthrough_upstream') {
      const inChain = ASSET_CHAIN_MAP[String(signedPayload.inputAsset || '').toUpperCase()] || '';
      const venueStr = String(signedPayload.venue || '');
      const hasValidDepositAddr = Boolean(signedPayload.depositAddress && isValidChainAddressDaemon(inChain, signedPayload.depositAddress));
      const hasLifiExecTx = Boolean(
        (venueStr === 'lifi_crosschain' || venueStr.startsWith('lifi_crosschain+') ||
          venueStr === 'rubic_crosschain' || venueStr.startsWith('rubic_crosschain+') ||
          venueStr === 'relay_intents' || venueStr.startsWith('relay_intents+')) &&
        signedPayload.lifiTransactionRequest &&
        typeof signedPayload.lifiTransactionRequest === 'object' &&
        (signedPayload.lifiTransactionRequest.data || signedPayload.lifiTransactionRequest.to)
      );
      const hasSkipExecRoute = Boolean(
        (venueStr === 'skip_go' || venueStr.startsWith('skip_go+')) &&
        signedPayload.skipRoute &&
        typeof signedPayload.skipRoute === 'object' &&
        Array.isArray(signedPayload.skipRoute.operations)
      );
      const hasEvmChainedDex = Boolean(
        venueStr.startsWith('evm_dex_aggregator+') &&
        signedPayload.dexQuote &&
        typeof signedPayload.dexQuote === 'object' &&
        signedPayload.chainedDestAddr
      );
      if (!hasValidDepositAddr && !hasLifiExecTx && !hasSkipExecRoute && !hasEvmChainedDex) {
        return { ok: false, error: 'invalid_passthrough_deposit_address' };
      }
    }

    const { signatureHex: _dropSig, ...unsigned } = signedPayload;
    const msgBuf = Buffer.from(canonicalStringifyDaemon(unsigned), 'utf8');
    const pubKeyObj = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, 'hex')]),
      format: 'der',
      type: 'spki',
    });
    const valid = crypto.verify(null, msgBuf, pubKeyObj, Buffer.from(sigHex, 'hex'));
    if (!valid) return { ok: false, error: 'invalid_ed25519_signature' };

    return {
      ok: true,
      quoteId,
      solverId: expectedId,
      publicKeyHex: pubHex,
      executionMode,
      guaranteedOutAtomic: guaranteedOutBig.toString(),
      venue: String(signedPayload.venue || 'direct_l1_solver').slice(0, 160),
      route: Array.isArray(signedPayload.route)
        ? signedPayload.route.map((s) => String(s || '').trim().toUpperCase()).filter(Boolean)
        : [String(signedPayload.inputAsset || '').toUpperCase(), String(signedPayload.outputAsset || '').toUpperCase()],
      hopCount: Number(signedPayload.hopCount || Math.max(1, (Array.isArray(signedPayload.route) ? signedPayload.route.length : 2) - 1)),
      legs: Array.isArray(signedPayload.legs) ? signedPayload.legs : [],
      chainedMultiHop: Boolean(signedPayload.chainedMultiHop),
      chainedDestAddr: signedPayload.chainedDestAddr || null,
      depositAddress: signedPayload.depositAddress || null,
      depositMemo: signedPayload.depositMemo ?? null,
      boundDestAddr: signedPayload.boundDestAddr || null,
      boundRefundAddr: signedPayload.boundRefundAddr || null,
      expiresAtMs,
    };
  } catch (err) {
    return { ok: false, error: err?.message || 'verify_quote_failed' };
  }
}

function daemonDecOf(asset) {
  return ASSET_DECIMALS[String(asset || '').toUpperCase()] ?? 6;
}

function daemonAtomicToFloat(atomicBig, asset) {
  return Number(atomicBig) / 10 ** daemonDecOf(asset);
}

function daemonFloatToAtomic(val, asset) {
  if (!Number.isFinite(val) || val <= 0) return 0n;
  const dec = daemonDecOf(asset);
  if (dec <= 8 && val * (10 ** dec) <= Number.MAX_SAFE_INTEGER) {
    const scaled = Math.floor(val * (10 ** dec));
    return scaled > 0 ? BigInt(scaled) : 0n;
  }
  const fixed = val.toFixed(Math.min(dec + 2, 20));
  const [intPart, fracPart = ''] = fixed.split('.');
  if (!/^\d+$/.test(intPart)) return 0n;
  const frac = fracPart.slice(0, dec).padEnd(dec, '0');
  const raw = `${intPart}${frac}`.replace(/^0+/, '') || '0';
  return BigInt(raw);
}

function encodeXrplHexCurrency(code) {
  const s = String(code || '').toUpperCase();
  if (s.length <= 3) return s;
  const hex = Buffer.from(s, 'ascii').toString('hex').toUpperCase();
  return hex.padEnd(40, '0');
}

function formatXrplBookSpec(asset) {
  const up = String(asset || '').toUpperCase();
  if (up === 'XAH' || up === 'XRP') return { currency: up };
  if (up === 'EVR') return { currency: 'EVR', issuer: EVR_ISSUER };
  if (up === 'RLUSD') return { currency: encodeXrplHexCurrency('RLUSD'), issuer: RLUSD_ISSUER };
  if (up === 'USDC_XRP') return { currency: encodeXrplHexCurrency('USDC'), issuer: USDC_XRP_ISSUER };
  return null;
}

function parseXrplAmountNumber(amt) {
  if (typeof amt === 'string') return Number(amt) / 1e6;
  if (amt && typeof amt === 'object' && amt.value !== undefined) return Number(amt.value);
  return 0;
}

async function rpcJsonWithClient(urls, method, paramsObj, httpClient = httpReq, timeoutMs = 4500) {
  let lastErr = null;
  const body = JSON.stringify({ method, params: [paramsObj] });
  for (const url of urls) {
    try {
      const res = await httpClient(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        timeoutMs,
      });
      if (res.statusCode < 200 || res.statusCode >= 300) throw new Error(`HTTP ${res.statusCode}`);
      const parsed = JSON.parse(res.text || '{}');
      return parsed.result || parsed;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`RPC ${method} failed`);
}

function walkXrplBookOffers(offers, inputAmountFloat) {
  if (!Array.isArray(offers) || offers.length === 0 || !Number.isFinite(inputAmountFloat) || inputAmountFloat <= 0) {
    return { outFloat: 0, filledRatio: 0, levelsUsed: 0 };
  }
  let remIn = inputAmountFloat;
  let totalOut = 0;
  let levelsUsed = 0;
  for (const o of offers) {
    if (remIn <= 1e-12) break;
    const availPays = parseXrplAmountNumber(o.taker_pays_funded ?? o.TakerPays);
    const availGets = parseXrplAmountNumber(o.taker_gets_funded ?? o.TakerGets);
    if (!(availPays > 0) || !(availGets > 0)) continue;
    const takeIn = Math.min(remIn, availPays);
    totalOut += (takeIn / availPays) * availGets;
    remIn -= takeIn;
    levelsUsed += 1;
  }
  return {
    outFloat: totalOut,
    filledRatio: inputAmountFloat > 0 ? Math.max(0, Math.min(1, (inputAmountFloat - remIn) / inputAmountFloat)) : 0,
    levelsUsed,
  };
}

function walkCexDepthLevels(levels, inputFloat, side) {
  if (!Array.isArray(levels) || levels.length === 0 || !Number.isFinite(inputFloat) || inputFloat <= 0) {
    return { outFloat: 0, filledRatio: 0, levelsUsed: 0 };
  }
  let remIn = inputFloat;
  let totalOut = 0;
  let levelsUsed = 0;
  for (const lvl of levels) {
    if (remIn <= 1e-12) break;
    const px = Number(lvl[0]);
    const qtyBase = Number(lvl[1]);
    if (!(px > 0) || !(qtyBase > 0)) continue;
    if (side === 'sell_base') {
      const takeBase = Math.min(remIn, qtyBase);
      totalOut += takeBase * px;
      remIn -= takeBase;
      levelsUsed += 1;
    } else {
      const levelQuote = px * qtyBase;
      const takeQuote = Math.min(remIn, levelQuote);
      totalOut += takeQuote / px;
      remIn -= takeQuote;
      levelsUsed += 1;
    }
  }
  return {
    outFloat: totalOut,
    filledRatio: inputFloat > 0 ? Math.max(0, Math.min(1, (inputFloat - remIn) / inputFloat)) : 0,
    levelsUsed,
  };
}

async function fetchLiveUsdPricesDaemon({
  httpClient = httpReq,
  xahauRpcUrls = XAHAU_RPC_URLS,
  xrplRpcUrls = XRPL_RPC_URLS,
  timeoutMs = 4500,
} = {}) {
  const prices = {};
  const sources = {};
  const changes24h = {};
  const volumes24h = {};
  const krakenPairList = Object.values(KRAKEN_USD_PAIRS).map((x) => x.pair).join(',');

  const [krakenRes, bitrueEvrRes, bitrueXahRes, bitrueIotaRes, gateXprRes, coingeckoRes, xahBookRes, rlusdBookRes] = await Promise.allSettled([
    httpClient(`https://api.kraken.com/0/public/Ticker?pair=${encodeURIComponent(krakenPairList)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://openapi.bitrue.com/api/v1/ticker/24hr?symbol=EVRUSDT', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://openapi.bitrue.com/api/v1/ticker/24hr?symbol=XAHUSDT', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://openapi.bitrue.com/api/v1/ticker/24hr?symbol=IOTAUSDT', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://api.gateio.ws/api/v4/spot/tickers?currency_pair=XPR_USDT', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    httpClient('https://api.coingecko.com/api/v3/simple/price?ids=evernode,xahau,euro-coin,iota,proton&vs_currencies=usd&include_24hr_vol=true&include_24hr_change=true', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs,
    }),
    rpcJsonWithClient(
      xahauRpcUrls,
      'book_offers',
      { taker_gets: { currency: 'XAH' }, taker_pays: { currency: 'EVR', issuer: EVR_ISSUER }, limit: 5 },
      httpClient,
      timeoutMs
    ),
    rpcJsonWithClient(
      xrplRpcUrls,
      'book_offers',
      { taker_gets: { currency: 'XRP' }, taker_pays: { currency: encodeXrplHexCurrency('RLUSD'), issuer: RLUSD_ISSUER }, limit: 5 },
      httpClient,
      timeoutMs
    ),
  ]);

  if (krakenRes.status === 'fulfilled' && krakenRes.value.statusCode >= 200 && krakenRes.value.statusCode < 300) {
    try {
      const parsed = JSON.parse(krakenRes.value.text || '{}');
      const result = parsed?.result || {};
      for (const [sym, cfg] of Object.entries(KRAKEN_USD_PAIRS)) {
        for (const k of cfg.keys) {
          const entry = result[k];
          const px = Number(entry?.c?.[0] || entry?.a?.[0] || 0);
          if (Number.isFinite(px) && px > 0) {
            prices[sym] = px;
            sources[sym] = 'kraken';
            const openPx = Number(entry?.o || 0);
            if (Number.isFinite(openPx) && openPx > 0) {
              changes24h[sym] = ((px - openPx) / openPx) * 100;
            }
            const volBase = Number(entry?.v?.[1] || entry?.v?.[0] || 0);
            const vwap = Number(entry?.p?.[1] || entry?.p?.[0] || px);
            if (Number.isFinite(volBase) && volBase > 0 && Number.isFinite(vwap) && vwap > 0) {
              volumes24h[sym] = volBase * vwap;
            }
            break;
          }
        }
      }
    } catch {
      // ignore malformed ticker payload
    }
  }

  const parseBitrueTicker24h = (settled, assetSym) => {
    if (settled.status !== 'fulfilled' || settled.value.statusCode < 200 || settled.value.statusCode >= 300) return;
    try {
      const raw = JSON.parse(settled.value.text || 'null');
      const item = Array.isArray(raw) ? raw[0] : raw;
      if (!item || typeof item !== 'object') return;
      const px = Number(item.lastPrice ?? item.price ?? 0);
      if (Number.isFinite(px) && px > 0) {
        prices[assetSym] = px;
        sources[assetSym] = 'bitrue';
        const pct = Number(item.priceChangePercent);
        if (Number.isFinite(pct)) changes24h[assetSym] = pct;
        const qVol = Number(item.quoteVolume);
        if (Number.isFinite(qVol) && qVol > 0) volumes24h[assetSym] = qVol;
      }
    } catch {
      // ignore malformed Bitrue response
    }
  };
  parseBitrueTicker24h(bitrueEvrRes, 'EVR');
  parseBitrueTicker24h(bitrueXahRes, 'XAH');
  parseBitrueTicker24h(bitrueIotaRes, 'IOTA');

  if (gateXprRes.status === 'fulfilled' && gateXprRes.value.statusCode >= 200 && gateXprRes.value.statusCode < 300) {
    try {
      const raw = JSON.parse(gateXprRes.value.text || '[]');
      const item = Array.isArray(raw) ? raw[0] : raw;
      const px = Number(item?.last || 0);
      if (Number.isFinite(px) && px > 0) {
        prices.XPR = px;
        sources.XPR = 'gateio';
        const pct = Number(item?.change_percentage);
        if (Number.isFinite(pct)) changes24h.XPR = pct;
        const qVol = Number(item?.quote_volume);
        if (Number.isFinite(qVol) && qVol > 0) volumes24h.XPR = qVol;
      }
    } catch {
      // ignore malformed Gate.io ticker
    }
  }

  // Independent CoinGecko live market backup for EVR, XAH, EURC_SOL, IOTA, and XPR
  if (coingeckoRes.status === 'fulfilled' && coingeckoRes.value.statusCode >= 200 && coingeckoRes.value.statusCode < 300) {
    try {
      const cg = JSON.parse(coingeckoRes.value.text || '{}');
      const cgMap = [
        ['EVR', cg?.evernode],
        ['XAH', cg?.xahau],
        ['EURC_SOL', cg?.['euro-coin']],
        ['IOTA', cg?.iota],
        ['XPR', cg?.proton],
      ];
      for (const [sym, rec] of cgMap) {
        if (!rec || typeof rec !== 'object') continue;
        const px = Number(rec.usd || 0);
        if (!prices[sym] && Number.isFinite(px) && px > 0) {
          prices[sym] = px;
          sources[sym] = 'coingecko';
        }
        const pct = Number(rec.usd_24h_change);
        if (changes24h[sym] === undefined && Number.isFinite(pct)) {
          changes24h[sym] = pct;
        }
        const vol = Number(rec.usd_24h_vol);
        if (volumes24h[sym] === undefined && Number.isFinite(vol) && vol > 0) {
          volumes24h[sym] = vol;
        }
      }
    } catch {
      // ignore malformed CoinGecko response
    }
  }

  // Xahau L1 EVR/XAH cross-rate fallback if only one of EVR or XAH resolved
  if (xahBookRes.status === 'fulfilled' && Array.isArray(xahBookRes.value?.offers) && xahBookRes.value.offers.length > 0) {
    const top = xahBookRes.value.offers[0];
    const paysEvr = parseXrplAmountNumber(top.taker_pays_funded ?? top.TakerPays);
    const getsXah = parseXrplAmountNumber(top.taker_gets_funded ?? top.TakerGets);
    if (paysEvr > 0 && getsXah > 0) {
      const xahPerEvr = getsXah / paysEvr;
      if (!prices.EVR && prices.XAH > 0) {
        prices.EVR = xahPerEvr * prices.XAH;
        sources.EVR = 'xahau_dex';
      } else if (!prices.XAH && prices.EVR > 0) {
        prices.XAH = prices.EVR / xahPerEvr;
        sources.XAH = 'xahau_dex';
      }
    }
  }

  // Stablecoins anchored at 1.0 USD (or live XRPL RLUSD/XRP cross within [0.98, 1.02])
  let rlusdPx = 1.0;
  let rlusdSrc = 'peg_usd';
  if (
    rlusdBookRes.status === 'fulfilled' &&
    Array.isArray(rlusdBookRes.value?.offers) &&
    rlusdBookRes.value.offers.length > 0 &&
    prices.XRP > 0
  ) {
    const top = rlusdBookRes.value.offers[0];
    const paysRlusd = parseXrplAmountNumber(top.taker_pays_funded ?? top.TakerPays);
    const getsXrp = parseXrplAmountNumber(top.taker_gets_funded ?? top.TakerGets);
    if (paysRlusd > 0 && getsXrp > 0) {
      const implied = (getsXrp / paysRlusd) * prices.XRP;
      if (implied >= 0.98 && implied <= 1.02) {
        rlusdPx = implied;
        rlusdSrc = 'xrpl_dex';
      }
    }
  }
  const hasAnyLiveFeed = Object.keys(prices).length > 0;
  if (hasAnyLiveFeed) {
    prices.RLUSD = rlusdPx;
    sources.RLUSD = rlusdSrc;
    for (const s of ['USDC_XRP', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO']) {
      prices[s] = 1.0;
      sources[s] = 'peg_usd';
    }
  }

  return {
    ok: hasAnyLiveFeed,
    updatedAtMs: Date.now(),
    sourceCount: new Set(Object.values(sources)).size,
    prices,
    sources,
    changes24h,
    volumes24h,
  };
}

async function fetchCexUsdLegDepth(asset, inputFloat, side, httpClient, timeoutMs = 4500) {
  const up = String(asset || '').toUpperCase();
  if (STABLE_ASSETS.has(up)) {
    return { ok: true, outFloat: inputFloat, venue: 'usd_peg', feeBps: 0 };
  }
  if (KRAKEN_USD_PAIRS[up]) {
    const cfg = KRAKEN_USD_PAIRS[up];
    try {
      const res = await httpClient(`https://api.kraken.com/0/public/Depth?pair=${encodeURIComponent(cfg.pair)}&count=25`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        timeoutMs,
      });
      if (res.statusCode >= 200 && res.statusCode < 300) {
        const parsed = JSON.parse(res.text || '{}');
        const result = parsed?.result || {};
        const book = cfg.keys.map((k) => result[k]).find(Boolean) || Object.values(result)[0];
        const levels = side === 'sell_base' ? book?.bids : book?.asks;
        const walked = walkCexDepthLevels(levels, inputFloat, side);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          return { ok: true, outFloat: walked.outFloat, venue: 'kraken_l2', feeBps: 26 };
        }
      }
    } catch {
      // fall through to Bitrue
    }
  }
  if (BITRUE_USDT_SYMBOLS[up]) {
    const sym = BITRUE_USDT_SYMBOLS[up];
    try {
      const res = await httpClient(`https://openapi.bitrue.com/api/v1/depth?symbol=${encodeURIComponent(sym)}&limit=20`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        timeoutMs,
      });
      if (res.statusCode >= 200 && res.statusCode < 300) {
        const book = JSON.parse(res.text || '{}');
        const levels = side === 'sell_base' ? book?.bids : book?.asks;
        const walked = walkCexDepthLevels(levels, inputFloat, side);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          return { ok: true, outFloat: walked.outFloat, venue: 'bitrue_l2', feeBps: 20 };
        }
      }
    } catch {
      // ignore
    }
  }
  if (GATE_USDT_SYMBOLS[up]) {
    const pair = GATE_USDT_SYMBOLS[up];
    try {
      const res = await httpClient(`https://api.gateio.ws/api/v4/spot/order_book?currency_pair=${encodeURIComponent(pair)}&limit=20`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        timeoutMs,
      });
      if (res.statusCode >= 200 && res.statusCode < 300) {
        const book = JSON.parse(res.text || '{}');
        const levels = side === 'sell_base' ? book?.bids : book?.asks;
        const walked = walkCexDepthLevels(levels, inputFloat, side);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          return { ok: true, outFloat: walked.outFloat, venue: 'gate_l2', feeBps: 20 };
        }
      }
    } catch {
      // ignore
    }
  }
  return { ok: false, error: `no_l2_depth:${up}` };
}

async function quoteLiveOrderbooksFromDaemon({
  inputAsset,
  outputAsset,
  amountInAtomic,
  feeBps = 25,
  activateXahAccount = false,
  httpClient = httpReq,
  xahauRpcUrls = XAHAU_RPC_URLS,
  xrplRpcUrls = XRPL_RPC_URLS,
  timeoutMs = 4500,
} = {}) {
  const inUp = String(inputAsset || '').trim().toUpperCase();
  const outUp = String(outputAsset || '').trim().toUpperCase();
  if (!ASSET_DECIMALS[inUp] || !ASSET_DECIMALS[outUp] || inUp === outUp) {
    return { ok: false, error: 'unsupported_pair' };
  }
  let amtInBig;
  try {
    amtInBig = BigInt(amountInAtomic);
  } catch {
    return { ok: false, error: 'invalid_amount_in' };
  }
  if (amtInBig <= 0n) return { ok: false, error: 'non_positive_amount_in' };

  const inFloat = daemonAtomicToFloat(amtInBig, inUp);
  const protoFeeBps = Math.max(0, Math.min(500, Number(feeBps ?? 25)));
  const candidates = [];

  // Direct 1-leg Xahau L1 DEX book (EVR <-> XAH)
  if ((inUp === 'EVR' && outUp === 'XAH') || (inUp === 'XAH' && outUp === 'EVR')) {
    try {
      const book = await rpcJsonWithClient(
        xahauRpcUrls,
        'book_offers',
        { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec(inUp), limit: 20 },
        httpClient,
        timeoutMs
      );
      const walked = walkXrplBookOffers(book?.offers || [], inFloat);
      if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
        const grossAtomic = daemonFloatToAtomic(walked.outFloat, outUp);
        const netAtomic = (grossAtomic * BigInt(10000 - protoFeeBps - 20)) / 10000n;
        if (netAtomic > 0n) {
          candidates.push({
            venue: 'xahau_dex',
            venueLabel: 'Xahau Native L1 Orderbook',
            route: [inUp, outUp],
            grossOutAtomic: grossAtomic,
            netOutAtomic: netAtomic,
          });
        }
      }
    } catch {
      // ignore direct failure
    }
  }

  // Direct 1-leg XRPL L1 DEX book (RLUSD/USDC_XRP <-> XRP)
  if (
    (inUp === 'XRP' && (outUp === 'RLUSD' || outUp === 'USDC_XRP')) ||
    (outUp === 'XRP' && (inUp === 'RLUSD' || inUp === 'USDC_XRP'))
  ) {
    try {
      const book = await rpcJsonWithClient(
        xrplRpcUrls,
        'book_offers',
        { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec(inUp), limit: 20 },
        httpClient,
        timeoutMs
      );
      const walked = walkXrplBookOffers(book?.offers || [], inFloat);
      if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
        const grossAtomic = daemonFloatToAtomic(walked.outFloat, outUp);
        const netAtomic = (grossAtomic * BigInt(10000 - protoFeeBps - 20)) / 10000n;
        if (netAtomic > 0n) {
          candidates.push({
            venue: 'xrpl_dex',
            venueLabel: 'XRPL Native L1 Orderbook',
            route: [inUp, outUp],
            grossOutAtomic: grossAtomic,
            netOutAtomic: netAtomic,
          });
        }
      }
    } catch {
      // ignore direct failure
    }
  }

  // 2-leg real L2 orderbook USD pivot (works across all 18 assets)
  try {
    const leg1 = await fetchCexUsdLegDepth(inUp, inFloat, 'sell_base', httpClient, timeoutMs);
    if (leg1.ok && leg1.outFloat > 0) {
      const leg1NetUsd = leg1.outFloat * (1 - leg1.feeBps / 10000);
      const leg2 = await fetchCexUsdLegDepth(outUp, leg1NetUsd, 'buy_base', httpClient, timeoutMs);
      if (leg2.ok && leg2.outFloat > 0) {
        const grossAtomic = daemonFloatToAtomic(leg2.outFloat, outUp);
        const netAtomic = (grossAtomic * BigInt(10000 - protoFeeBps - leg2.feeBps)) / 10000n;
        if (netAtomic > 0n) {
          const venuesUsed = [...new Set([leg1.venue, leg2.venue].filter((v) => v && v !== 'usd_peg'))];
          const route = STABLE_ASSETS.has(inUp) || STABLE_ASSETS.has(outUp) ? [inUp, outUp] : [inUp, 'USD', outUp];
          candidates.push({
            venue: venuesUsed.join('+') || 'l2_orderbook',
            venueLabel: `Live L2 Orderbook (${venuesUsed.join(' -> ') || 'USD'})`,
            route,
            grossOutAtomic: grossAtomic,
            netOutAtomic: netAtomic,
          });
        }
      }
    }
  } catch {
    // ignore pivot failure
  }

  if (candidates.length === 0) {
    return { ok: false, error: 'no_live_orderbook_depth' };
  }
  candidates.sort((a, b) => (b.netOutAtomic > a.netOutAtomic ? 1 : b.netOutAtomic < a.netOutAtomic ? -1 : 0));
  const best = candidates[0];
  let finalNetOut = best.netOutAtomic;
  let xahActivationBundle = null;

  if (activateXahAccount && outUp === 'EVR') {
    const reserveXah = 1.2;
    const starterGasXah = 0.5;
    const totalXah = reserveXah + starterGasXah;
    let evrNeededFloat = 0;
    try {
      const xahBook = await rpcJsonWithClient(
        xahauRpcUrls,
        'book_offers',
        { taker_gets: { currency: 'EVR', issuer: EVR_ISSUER }, taker_pays: { currency: 'XAH' }, limit: 10 },
        httpClient,
        timeoutMs
      );
      const walked = walkXrplBookOffers(xahBook?.offers || [], totalXah);
      if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
        evrNeededFloat = walked.outFloat;
      }
    } catch {
      // fallback via USD depth
    }
    if (!(evrNeededFloat > 0)) {
      const xahUsd = await fetchCexUsdLegDepth('XAH', totalXah, 'sell_base', httpClient, timeoutMs).catch(() => null);
      const evrFromUsd = xahUsd?.ok ? await fetchCexUsdLegDepth('EVR', xahUsd.outFloat, 'buy_base', httpClient, timeoutMs).catch(() => null) : null;
      if (evrFromUsd?.ok && evrFromUsd.outFloat > 0) evrNeededFloat = evrFromUsd.outFloat;
    }
    if (evrNeededFloat > 0) {
      const evrNeededAtomic = daemonFloatToAtomic(evrNeededFloat, 'EVR');
      const coversActivation = finalNetOut > evrNeededAtomic;
      const netAfter = coversActivation ? finalNetOut - evrNeededAtomic : 0n;
      xahActivationBundle = {
        reserveXah,
        starterGasXah,
        totalXah,
        evrDeductionAtomic: evrNeededAtomic.toString(),
        coversActivation,
        netEvrAfterActivationAtomic: netAfter.toString(),
      };
      if (coversActivation) finalNetOut = netAfter;
    }
  }

  return {
    ok: true,
    venue: best.venue,
    venueLabel: best.venueLabel,
    route: best.route,
    amountInAtomic: amtInBig.toString(),
    grossOutAtomic: best.grossOutAtomic.toString(),
    netOutAtomic: finalNetOut.toString(),
    xahActivationBundle,
    quotedAtMs: Date.now(),
  };
}

/**
 * Pure-Node (zero external dependencies) Direct $0-Float Pass-Through Quote Engine.
 * Queries ONLY decentralized self-settling rails that require $0 operator/solver float:
 *   - Atomic Same-Ledger Native L1 DEXs (`executionMode: 'native_l1_dex'`):
 *       * Xahau Native DEX (`EVR <-> XAH`)
 *       * XRPL Native DEX (`XRP <-> RLUSD`, `XRP <-> USDC_XRP`)
 *       * Solana Jupiter v1 (`SOL <-> USDC_SOL <-> EURC_SOL`)
 *       * Stellar Native SDEX (`XLM <-> USDC_XLM`)
 *   - Decentralized Cross-Chain Intent/AMM Networks (`executionMode: 'passthrough_upstream'`):
 *       * NEAR Intents 1Click (`BTC, LTC, ZEC, DASH, SOL, USDC_SOL, NEAR, ADA, XRP, XLM, USDC_XLM`)
 *       * THORChain v3 (`BTC, LTC, SOL, XRP, ZEC`)
 * Strictly NEVER fabricates executable quotes from CEX orderbooks (`kraken_l2` / `bitrue_l2`).
 */
async function quoteDirectPassthroughFromDaemon({
  inputAsset,
  outputAsset,
  amountInAtomic,
  slippageBps = 100,
  activateXahAccount = false,
  dry = true,
  destAddr = null,
  refundAddr = null,
  httpClient = httpReq,
  xahauRpcUrls = XAHAU_RPC_URLS,
  xrplRpcUrls = XRPL_RPC_URLS,
  stellarHorizonUrls = STELLAR_HORIZON_URLS,
  near1ClickBaseUrl = NEAR_1CLICK_BASE_URL,
  thornodeBaseUrl = THORNODE_BASE_URL,
  thornodeFallbackUrl = undefined,
  mayaBaseUrl = undefined,
  relayBaseUrl = undefined,
  rubicBaseUrl = undefined,
  changeNowBaseUrl = CHANGENOW_BASE_URL,
  changeNowApiKey = process.env.CHANGENOW_API_KEY || null,
  jupiterBaseUrl = JUPITER_BASE_URL,
  lifiBaseUrl = LIFI_BASE_URL,
  kyberBaseUrl = KYBERSWAP_BASE_URL,
  veloraBaseUrl = VELORA_BASE_URL,
  openOceanBaseUrl = OPENOCEAN_BASE_URL,
  vestigeBaseUrl = VESTIGE_BASE_URL,
  minswapBaseUrl = MINSWAP_BASE_URL,
  skipGoBaseUrl = SKIP_GO_BASE_URL,
  chainflipMcpUrl = CHAINFLIP_MCP_URL,
  requireDistinctEvmRecipient = false,
  timeoutMs = 4500,
} = {}) {
  const isLoopbackMock = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/i.test(String(near1ClickBaseUrl || ''));
  thornodeFallbackUrl = thornodeFallbackUrl !== undefined
    ? thornodeFallbackUrl
    : (thornodeBaseUrl !== THORNODE_BASE_URL ? null : THORNODE_FALLBACK_URL);
  mayaBaseUrl = mayaBaseUrl !== undefined ? mayaBaseUrl : (isLoopbackMock ? near1ClickBaseUrl : MAYANODE_BASE_URL);
  relayBaseUrl = relayBaseUrl !== undefined ? relayBaseUrl : (isLoopbackMock ? near1ClickBaseUrl : RELAY_BASE_URL);
  rubicBaseUrl = rubicBaseUrl !== undefined ? rubicBaseUrl : (isLoopbackMock ? near1ClickBaseUrl : RUBIC_BASE_URL);
  const inUp = String(inputAsset || '').trim().toUpperCase();
  const outUp = String(outputAsset || '').trim().toUpperCase();
  if (!ASSET_DECIMALS[inUp] || !ASSET_DECIMALS[outUp] || inUp === outUp) {
    return { ok: false, error: 'unsupported_pair' };
  }
  if (activateXahAccount && outUp === 'EVR') {
    return { ok: false, error: 'xah_activation_requires_rfq_solver' };
  }
  let amtInBig;
  try {
    amtInBig = BigInt(amountInAtomic);
  } catch {
    return { ok: false, error: 'invalid_amount_in' };
  }
  if (amtInBig <= 0n) return { ok: false, error: 'non_positive_amount_in' };

  const inChain = ASSET_CHAIN_MAP[inUp] || inUp;
  const outChain = ASSET_CHAIN_MAP[outUp] || outUp;
  const inFloat = daemonAtomicToFloat(amtInBig, inUp);
  const slip = Math.max(10, Math.min(2000, Number(slippageBps || 100)));
  const isDry = Boolean(dry);
  const cleanDest = destAddr ? String(destAddr).trim() : null;
  const cleanRefund = refundAddr ? String(refundAddr).trim() : null;

  const jobs = [];
  let missingRefundError = false;

  // 1. Xahau Native DEX (EVR <-> XAH) — atomic OfferCreate
  if ((inUp === 'EVR' && outUp === 'XAH') || (inUp === 'XAH' && outUp === 'EVR')) {
    jobs.push(
      (async () => {
        const book = await rpcJsonWithClient(
          xahauRpcUrls,
          'book_offers',
          { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec(inUp), limit: 20 },
          httpClient,
          timeoutMs
        );
        const walked = walkXrplBookOffers(book?.offers || [], inFloat);
        if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
          const outAtomic = daemonFloatToAtomic(walked.outFloat, outUp);
          if (outAtomic > 0n) {
            return {
              executionMode: 'native_l1_dex',
              venue: 'xahau_dex',
              venueLabel: 'Xahau Native L1 DEX (Atomic)',
              route: [inUp, outUp],
              guaranteedOutAtomic: outAtomic,
            };
          }
        }
        return null;
      })()
    );
  }

  // 2. XRPL Native DEX (XRP <-> RLUSD <-> USDC_XRP, direct + XRP auto-bridge) — atomic OfferCreate
  if (
    inChain === 'XRP' &&
    outChain === 'XRP' &&
    ['XRP', 'RLUSD', 'USDC_XRP'].includes(inUp) &&
    ['XRP', 'RLUSD', 'USDC_XRP'].includes(outUp)
  ) {
    jobs.push(
      (async () => {
        let bestOut = 0n;
        let route = [inUp, outUp];
        try {
          const book = await rpcJsonWithClient(
            xrplRpcUrls,
            'book_offers',
            { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec(inUp), limit: 20 },
            httpClient,
            timeoutMs
          );
          const walked = walkXrplBookOffers(book?.offers || [], inFloat);
          if (walked.outFloat > 0 && walked.filledRatio >= 0.999) {
            bestOut = daemonFloatToAtomic(walked.outFloat, outUp);
          }
        } catch {
          // try auto-bridge below
        }
        if (inUp !== 'XRP' && outUp !== 'XRP') {
          try {
            const [b1, b2] = await Promise.all([
              rpcJsonWithClient(xrplRpcUrls, 'book_offers', { taker_gets: formatXrplBookSpec('XRP'), taker_pays: formatXrplBookSpec(inUp), limit: 20 }, httpClient, timeoutMs),
              rpcJsonWithClient(xrplRpcUrls, 'book_offers', { taker_gets: formatXrplBookSpec(outUp), taker_pays: formatXrplBookSpec('XRP'), limit: 20 }, httpClient, timeoutMs),
            ]);
            const w1 = walkXrplBookOffers(b1?.offers || [], inFloat);
            if (w1.outFloat > 0 && w1.filledRatio >= 0.999) {
              const w2 = walkXrplBookOffers(b2?.offers || [], w1.outFloat);
              if (w2.outFloat > 0 && w2.filledRatio >= 0.999) {
                const abOut = daemonFloatToAtomic(w2.outFloat, outUp);
                if (abOut > bestOut) {
                  bestOut = abOut;
                  route = [inUp, 'XRP', outUp];
                }
              }
            }
          } catch {
            // ignore auto-bridge failure
          }
        }
        if (bestOut > 0n) {
          return {
            executionMode: 'native_l1_dex',
            venue: 'xrpl_dex',
            venueLabel: 'XRPL Native L1 DEX (Atomic)',
            route,
            guaranteedOutAtomic: bestOut,
          };
        }
        return null;
      })()
    );
  }

  // 3. Solana Jupiter v1 (SOL <-> USDC_SOL <-> EURC_SOL) — atomic Solana swap tx
  if (DAEMON_JUPITER_MINTS[inUp] && DAEMON_JUPITER_MINTS[outUp]) {
    jobs.push(
      (async () => {
        const base = String(jupiterBaseUrl || JUPITER_BASE_URL).replace(/\/+$/, '');
        const qs = new URLSearchParams({
          inputMint: DAEMON_JUPITER_MINTS[inUp],
          outputMint: DAEMON_JUPITER_MINTS[outUp],
          amount: amtInBig.toString(),
          slippageBps: String(slip),
        });
        const res = await httpClient(`${base}/quote?${qs.toString()}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          timeoutMs,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) return null;
        const parsed = JSON.parse(res.text || '{}');
        const rawOut = parsed?.outAmount;
        if (!rawOut || !/^\d+$/.test(String(rawOut))) return null;
        const outAtomic = BigInt(rawOut);
        if (outAtomic <= 0n) return null;
        return {
          executionMode: 'native_l1_dex',
          venue: 'solana_jupiter',
          venueLabel: 'Solana Jupiter Aggregator (Atomic)',
          route: [inUp, outUp],
          guaranteedOutAtomic: outAtomic,
          jupiterQuote: parsed,
        };
      })()
    );
  }

  // 4. Stellar Native SDEX (XLM <-> USDC_XLM <-> SHX) — atomic path payment
  if (DAEMON_STELLAR_ASSETS[inUp] && DAEMON_STELLAR_ASSETS[outUp] && inUp !== outUp) {
    jobs.push(
      (async () => {
        const base = String((Array.isArray(stellarHorizonUrls) ? stellarHorizonUrls[0] : stellarHorizonUrls) || STELLAR_HORIZON_URLS[0]).replace(/\/+$/, '');
        const srcSpec = DAEMON_STELLAR_ASSETS[inUp];
        const dstSpec = DAEMON_STELLAR_ASSETS[outUp];
        const qs = new URLSearchParams({
          source_amount: inFloat.toFixed(7),
          source_asset_type: srcSpec.type,
        });
        if (srcSpec.type !== 'native') {
          qs.set('source_asset_code', srcSpec.code);
          qs.set('source_asset_issuer', srcSpec.issuer);
        }
        qs.set(
          'destination_assets',
          dstSpec.type === 'native' ? 'native' : `${dstSpec.code}:${dstSpec.issuer}`
        );
        const res = await httpClient(`${base}/paths/strict-send?${qs.toString()}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          timeoutMs,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) return null;
        const parsed = JSON.parse(res.text || '{}');
        const recs = parsed?._embedded?.records || [];
        let bestFloat = 0;
        let bestRec = null;
        for (const r of recs) {
          const val = Number(r?.destination_amount || 0);
          if (Number.isFinite(val) && val > bestFloat) {
            bestFloat = val;
            bestRec = r;
          }
        }
        if (!(bestFloat > 0) || !bestRec) return null;
        const outAtomic = daemonFloatToAtomic(bestFloat, outUp);
        if (outAtomic <= 0n) return null;
        const stellarPath = (Array.isArray(bestRec.path) ? bestRec.path : []).map((hop) =>
          hop.asset_type === 'native'
            ? { type: 'native' }
            : { code: hop.asset_code, issuer: hop.asset_issuer }
        );
        return {
          executionMode: 'native_l1_dex',
          venue: 'stellar_sdex',
          venueLabel: 'Stellar Native SDEX (Atomic)',
          route: [inUp, ...stellarPath.map((h) => h.code || 'XLM'), outUp],
          guaranteedOutAtomic: outAtomic,
          stellarPath,
        };
      })()
    );
  }

  // 4b. Same-Chain EVM DEX Aggregators (KyberSwap v1 + Velora v6.2 + LI.FI + OpenOcean v4)
  if (
    DAEMON_EVM_TOKENS[inUp] &&
    DAEMON_EVM_TOKENS[outUp] &&
    DAEMON_EVM_TOKENS[inUp].chainId === DAEMON_EVM_TOKENS[outUp].chainId
  ) {
    const tIn = DAEMON_EVM_TOKENS[inUp];
    const tOut = DAEMON_EVM_TOKENS[outUp];
    const cid = tIn.chainId;
    const kyberSlug = cid === 1 ? 'ethereum' : (cid === 43114 ? 'avalanche' : null);

    if (kyberSlug) {
      jobs.push(
        (async () => {
          const base = String(kyberBaseUrl || KYBERSWAP_BASE_URL).replace(/\/+$/, '');
          const qs = new URLSearchParams({ tokenIn: tIn.address, tokenOut: tOut.address, amountIn: amtInBig.toString() });
          const res = await httpClient(`${base}/${kyberSlug}/api/v1/routes?${qs.toString()}`, {
            method: 'GET',
            headers: { Accept: 'application/json', 'x-client-id': 'superdex' },
            timeoutMs,
          });
          if (res.statusCode < 200 || res.statusCode >= 300) return null;
          const parsed = JSON.parse(res.text || '{}');
          const outStr = parsed?.data?.routeSummary?.amountOut;
          if (!outStr || !/^\d+$/.test(String(outStr))) return null;
          const outAtomic = BigInt(outStr);
          if (outAtomic <= 0n) return null;
          return {
            executionMode: 'native_l1_dex',
            venue: 'evm_dex_aggregator',
            subVenue: 'kyberswap',
            venueLabel: 'KyberSwap EVM DEX Aggregator (Atomic)',
            chainId: cid,
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            approvalAddress: tIn.isNative ? null : (parsed?.data?.routerAddress || null),
            dexQuote: { provider: 'kyberswap', chainId: cid, routeSummary: parsed.data.routeSummary, routerAddress: parsed.data.routerAddress || null },
          };
        })()
      );
    }

    if (cid === 1 || cid === 43114) {
      jobs.push(
        (async () => {
          const base = String(veloraBaseUrl || VELORA_BASE_URL).replace(/\/+$/, '');
          const qs = new URLSearchParams({
            srcToken: tIn.address,
            srcDecimals: String(tIn.decimals),
            destToken: tOut.address,
            destDecimals: String(tOut.decimals),
            amount: amtInBig.toString(),
            side: 'SELL',
            network: String(cid),
            version: '6.2',
          });
          const res = await httpClient(`${base}/prices/?${qs.toString()}`, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            timeoutMs,
          });
          if (res.statusCode < 200 || res.statusCode >= 300) return null;
          const parsed = JSON.parse(res.text || '{}');
          const outStr = parsed?.priceRoute?.destAmount;
          if (!outStr || !/^\d+$/.test(String(outStr))) return null;
          const outAtomic = BigInt(outStr);
          if (outAtomic <= 0n) return null;
          return {
            executionMode: 'native_l1_dex',
            venue: 'evm_dex_aggregator',
            subVenue: 'velora',
            venueLabel: 'Velora / ParaSwap v6.2 EVM DEX (Atomic)',
            chainId: cid,
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            approvalAddress: tIn.isNative ? null : (parsed?.priceRoute?.tokenTransferProxy || null),
            dexQuote: { provider: 'velora', chainId: cid, priceRoute: parsed.priceRoute },
          };
        })()
      );
    }

    const needDistinctRecipient = Boolean(
      requireDistinctEvmRecipient ||
      (!isDry && cleanDest && cleanRefund && cleanDest.toLowerCase() !== cleanRefund.toLowerCase())
    );
    if ([1, 14, 43114].includes(cid)) {
      if (!needDistinctRecipient) {
        jobs.push(
          (async () => {
            const base = String(openOceanBaseUrl || OPENOCEAN_BASE_URL).replace(/\/+$/, '');
            const qs = new URLSearchParams({
              inTokenAddress: tIn.address,
              outTokenAddress: tOut.address,
              amountDecimals: amtInBig.toString(),
              gasPriceDecimals: '20000000000',
              slippage: (slip / 100).toFixed(2),
            });
            const res = await httpClient(`${base}/v4/${cid}/quote?${qs.toString()}`, {
              method: 'GET',
              headers: { Accept: 'application/json' },
              timeoutMs,
            });
            if (res.statusCode < 200 || res.statusCode >= 300) return null;
            const parsed = JSON.parse(res.text || '{}');
            const outStr = parsed?.data?.outAmount;
            if (!outStr || !/^\d+$/.test(String(outStr))) return null;
            const outAtomic = BigInt(outStr);
            if (outAtomic <= 0n) return null;
            return {
              executionMode: 'native_l1_dex',
              venue: 'evm_dex_aggregator',
              subVenue: 'openocean',
              venueLabel: 'OpenOcean v4 EVM DEX Aggregator (Atomic)',
              chainId: cid,
              route: [inUp, outUp],
              guaranteedOutAtomic: outAtomic,
              approvalAddress: tIn.isNative ? null : (parsed?.data?.to || null),
              dexQuote: { provider: 'openocean', chainId: cid, inTokenAddress: tIn.address, outTokenAddress: tOut.address, amountDecimals: amtInBig.toString() },
            };
          })()
        );
      }

      jobs.push(
        (async () => {
          const base = String(lifiBaseUrl || LIFI_BASE_URL).replace(/\/+$/, '');
          const fromAddr = (!isDry && cleanRefund && isValidChainAddressDaemon(inChain, cleanRefund)) ? cleanRefund : DAEMON_PROBE_ADDRESSES.ETH;
          const toAddr = (!isDry && cleanDest && isValidChainAddressDaemon(outChain, cleanDest)) ? cleanDest : fromAddr;
          const qs = new URLSearchParams({
            fromChain: String(cid),
            toChain: String(cid),
            fromToken: tIn.lifiAddr || tIn.address,
            toToken: tOut.lifiAddr || tOut.address,
            fromAmount: amtInBig.toString(),
            fromAddress: fromAddr,
            toAddress: toAddr,
            slippage: (slip / 10000).toFixed(4),
          });
          const res = await httpClient(`${base}/v1/quote?${qs.toString()}`, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            timeoutMs,
          });
          if (res.statusCode < 200 || res.statusCode >= 300) return null;
          const parsed = JSON.parse(res.text || '{}');
          const outStr = parsed?.estimate?.toAmount;
          if (!outStr || !/^\d+$/.test(String(outStr))) return null;
          const outAtomic = BigInt(outStr);
          if (outAtomic <= 0n) return null;
          return {
            executionMode: 'native_l1_dex',
            venue: 'evm_dex_aggregator',
            subVenue: `lifi:${parsed.tool || 'dex'}`,
            venueLabel: `LI.FI EVM DEX (${parsed.tool || 'Aggregated'})`,
            chainId: cid,
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            approvalAddress: tIn.isNative ? null : (parsed?.estimate?.approvalAddress || parsed?.transactionRequest?.to || null),
            lifiTransactionRequest: parsed?.transactionRequest || null,
          };
        })()
      );
    }
  }

  // 4c. Algorand Vestige v4 Native DEX Aggregator (ALGO <-> USDC_ALGO)
  if (DAEMON_ALGO_ASAS[inUp] !== undefined && DAEMON_ALGO_ASAS[outUp] !== undefined) {
    jobs.push(
      (async () => {
        const base = String(vestigeBaseUrl || VESTIGE_BASE_URL).replace(/\/+$/, '');
        const qs = new URLSearchParams({
          network_id: '0',
          from_asa: String(DAEMON_ALGO_ASAS[inUp]),
          to_asa: String(DAEMON_ALGO_ASAS[outUp]),
          amount: amtInBig.toString(),
          mode: 'sef',
        });
        const res = await httpClient(`${base}/swap/v4?${qs.toString()}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          timeoutMs,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) return null;
        const parsed = JSON.parse(res.text || '{}');
        const outStr = parsed?.amount_out;
        if (outStr === undefined || outStr === null || !/^\d+$/.test(String(outStr))) return null;
        const outAtomic = BigInt(outStr);
        if (outAtomic <= 0n) return null;
        return {
          executionMode: 'native_l1_dex',
          venue: 'algorand_vestige',
          venueLabel: 'Algorand Vestige v4 DEX Aggregator (Atomic)',
          route: [inUp, outUp],
          guaranteedOutAtomic: outAtomic,
          vestigeQuote: parsed,
        };
      })()
    );
  }

  // 4d. Cardano Minswap Native DEX Aggregator (ADA <-> NIGHT)
  if (DAEMON_MINSWAP_TOKENS[inUp] && DAEMON_MINSWAP_TOKENS[outUp]) {
    jobs.push(
      (async () => {
        const base = String(minswapBaseUrl || MINSWAP_BASE_URL).replace(/\/+$/, '');
        const res = await httpClient(`${base}/aggregator/estimate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            amount: amtInBig.toString(),
            token_in: DAEMON_MINSWAP_TOKENS[inUp],
            token_out: DAEMON_MINSWAP_TOKENS[outUp],
            slippage: Math.max(0.1, slip / 100),
            allow_multi_hops: true,
            amount_in_decimal: false,
          }),
          timeoutMs,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) return null;
        const parsed = JSON.parse(res.text || '{}');
        const outStr = parsed?.amount_out;
        if (!outStr || !/^\d+$/.test(String(outStr))) return null;
        const outAtomic = BigInt(outStr);
        if (outAtomic <= 0n) return null;
        return {
          executionMode: 'native_l1_dex',
          venue: 'cardano_minswap',
          venueLabel: 'Cardano Minswap DEX Aggregator (Atomic)',
          route: [inUp, outUp],
          guaranteedOutAtomic: outAtomic,
          minswapEstimate: parsed,
        };
      })()
    );
  }

  // 5. NEAR Intents 1Click ($0-float decentralized cross-chain intent network)
  if (DAEMON_NEAR_1CLICK_ASSETS[inUp] && DAEMON_NEAR_1CLICK_ASSETS[outUp] && inChain !== outChain) {
    const canCall1Click = isDry
      ? true
      : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest) && cleanRefund && isValidChainAddressDaemon(inChain, cleanRefund));
    if (!isDry && (!cleanRefund || !isValidChainAddressDaemon(inChain, cleanRefund))) {
      missingRefundError = true;
    }
    if (canCall1Click) {
      jobs.push(
        (async () => {
          const base = String(near1ClickBaseUrl || NEAR_1CLICK_BASE_URL).replace(/\/+$/, '');
          const wireIn = inUp === 'NEAR' ? scaleDecimalsBigIntDaemon(amtInBig, daemonDecOf('NEAR'), 24) : amtInBig;
          const payload = {
            dry: isDry,
            swapType: 'EXACT_INPUT',
            slippageTolerance: slip,
            originAsset: DAEMON_NEAR_1CLICK_ASSETS[inUp],
            depositType: 'ORIGIN_CHAIN',
            ...(inChain === 'XLM' ? { depositMode: 'MEMO' } : {}),
            destinationAsset: DAEMON_NEAR_1CLICK_ASSETS[outUp],
            amount: wireIn.toString(),
            refundTo: isDry ? (cleanRefund || DAEMON_PROBE_ADDRESSES[inChain]) : cleanRefund,
            refundType: 'ORIGIN_CHAIN',
            recipient: isDry ? (cleanDest || DAEMON_PROBE_ADDRESSES[outChain]) : cleanDest,
            recipientType: 'DESTINATION_CHAIN',
            deadline: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
          };
          const res = await httpClient(`${base}/v0/quote`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify(payload),
            timeoutMs,
          });
          if (res.statusCode < 200 || res.statusCode >= 300) return null;
          const parsed = JSON.parse(res.text || '{}');
          const q = parsed?.quote || parsed;
          const rawOut = q?.minAmountOut ?? q?.amountOut;
          if (!rawOut || !/^\d+$/.test(String(rawOut))) return null;
          let outAtomic = BigInt(rawOut);
          if (outUp === 'NEAR') {
            outAtomic = scaleDecimalsBigIntDaemon(outAtomic, 24, daemonDecOf('NEAR'));
          }
          if (outAtomic <= 0n) return null;
          const depAddr = q?.depositAddress ? String(q.depositAddress).trim() : null;
          const depMemo = q?.depositMemo ? String(q.depositMemo).trim() : null;
          if (!isDry) {
            if (!depAddr || !isValidChainAddressDaemon(inChain, depAddr)) return null;
          }
          return {
            executionMode: 'passthrough_upstream',
            venue: 'near_intents_1click',
            venueLabel: 'NEAR Intents 1Click (0-Float Direct)',
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(depMemo ? { depositMemo: depMemo } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest, boundRefundAddr: cleanRefund } : {}),
          };
        })()
      );
    }
  }

  // 6. THORChain v3 ($0-float decentralized cross-chain AMM with Liquify -> NineRealms failover)
  if (DAEMON_THOR_ASSETS[inUp] && DAEMON_THOR_ASSETS[outUp] && inChain !== outChain) {
    const canCallThor = isDry ? true : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest));
    if (canCallThor) {
      jobs.push(
        (async () => {
          const thorUrls = [...new Set([
            String(thornodeBaseUrl || THORNODE_BASE_URL).replace(/\/+$/, ''),
            thornodeFallbackUrl ? String(thornodeFallbackUrl).replace(/\/+$/, '') : '',
          ].filter(Boolean))];
          const amount1e8 = scaleDecimalsBigIntDaemon(amtInBig, daemonDecOf(inUp), 8);
          if (amount1e8 <= 0n) return null;
          const qs = new URLSearchParams({
            from_asset: DAEMON_THOR_ASSETS[inUp],
            to_asset: DAEMON_THOR_ASSETS[outUp],
            amount: amount1e8.toString(),
          });
          if (!isDry && cleanDest) qs.set('destination', cleanDest);
          let parsed = null;
          for (const base of thorUrls) {
            try {
              const res = await httpClient(`${base}/thorchain/quote/swap?${qs.toString()}`, {
                method: 'GET',
                headers: { Accept: 'application/json' },
                timeoutMs: Math.min(timeoutMs, 3200),
              });
              if (res.statusCode >= 200 && res.statusCode < 300) {
                const candidate = JSON.parse(res.text || '{}');
                if (candidate && !candidate.error && candidate.expected_amount_out) {
                  parsed = candidate;
                  break;
                }
              }
            } catch {
              // try fallback thornode endpoint
            }
          }
          if (!parsed || parsed.error || !parsed.expected_amount_out || !/^\d+$/.test(String(parsed.expected_amount_out))) {
            return null;
          }
          if (parsed.dust_threshold !== undefined && parsed.dust_threshold !== null) {
            if (amount1e8 <= BigInt(parsed.dust_threshold)) return null;
          }
          if (parsed.expiry !== undefined && parsed.expiry !== null) {
            const expMs = Number(parsed.expiry) * 1000;
            if (!Number.isFinite(expMs) || expMs <= Date.now() + 15_000) return null;
          }
          const outAtomic = scaleDecimalsBigIntDaemon(BigInt(parsed.expected_amount_out), 8, daemonDecOf(outUp));
          if (outAtomic <= 0n) return null;
          const depAddr = parsed.inbound_address ? String(parsed.inbound_address).trim() : null;
          const depMemo = parsed.memo ? String(parsed.memo).trim() : null;
          if (!isDry) {
            if (!depAddr || !isValidChainAddressDaemon(inChain, depAddr) || !depMemo) return null;
          }
          return {
            executionMode: 'passthrough_upstream',
            venue: 'thorchain_maya',
            venueLabel: 'THORChain Decentralized AMM (0-Float Direct)',
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(depMemo ? { depositMemo: depMemo } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest } : {}),
          };
        })()
      );
    }
  }

  // 7. LI.FI Cross-Chain Decentralized Aggregator (StargateV2, Mayan CCTP, Relay, Layerswap)
  if (
    DAEMON_LIFI_ASSETS[inUp] &&
    DAEMON_LIFI_ASSETS[outUp] &&
    DAEMON_LIFI_ASSETS[inUp].chainId !== DAEMON_LIFI_ASSETS[outUp].chainId
  ) {
    const src = DAEMON_LIFI_ASSETS[inUp];
    const dst = DAEMON_LIFI_ASSETS[outUp];
    const canCallLifi = isDry
      ? true
      : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest) && cleanRefund && isValidChainAddressDaemon(inChain, cleanRefund));
    if (!isDry && (!cleanRefund || !isValidChainAddressDaemon(inChain, cleanRefund))) {
      missingRefundError = true;
    }
    if (canCallLifi) {
      jobs.push(
        (async () => {
          const base = String(lifiBaseUrl || LIFI_BASE_URL).replace(/\/+$/, '');
          const rawFromAddress = isDry ? (cleanRefund || DAEMON_PROBE_ADDRESSES[inChain]) : cleanRefund;
          const rawToAddress = isDry ? (cleanDest || DAEMON_PROBE_ADDRESSES[outChain]) : cleanDest;
          const fromAddress = inChain === 'XDC' ? String(rawFromAddress || '').replace(/^xdc/i, '0x') : rawFromAddress;
          const toAddress = outChain === 'XDC' ? String(rawToAddress || '').replace(/^xdc/i, '0x') : rawToAddress;
          const qs = new URLSearchParams({
            fromChain: src.chainId,
            toChain: dst.chainId,
            fromToken: src.token,
            toToken: dst.token,
            fromAmount: amtInBig.toString(),
            fromAddress,
            toAddress,
            slippage: (slip / 10000).toFixed(4),
          });
          const res = await httpClient(`${base}/v1/quote?${qs.toString()}`, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            timeoutMs,
          });
          let parsed = null;
          let outStr = null;
          let bridgeTool = null;
          let approvalAddress = null;
          let tr = null;
          if (res.statusCode >= 200 && res.statusCode < 300) {
            parsed = JSON.parse(res.text || '{}');
            outStr = parsed?.estimate?.toAmount || null;
            bridgeTool = parsed?.tool || null;
            approvalAddress = parsed?.estimate?.approvalAddress || null;
            tr = parsed?.transactionRequest || null;
          }
          if (!outStr || !/^\d+$/.test(String(outStr))) {
            const advRes = await httpClient(`${base}/v1/advanced/routes`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
              body: JSON.stringify({
                fromChainId: Number(src.chainId),
                toChainId: Number(dst.chainId),
                fromTokenAddress: src.token,
                toTokenAddress: dst.token,
                fromAmount: amtInBig.toString(),
                ...(!isDry && cleanRefund ? { fromAddress } : {}),
                ...(!isDry && cleanDest ? { toAddress } : {}),
                options: { slippage: Number((slip / 10000).toFixed(4)) },
              }),
              timeoutMs,
            }).catch(() => ({ statusCode: 0 }));
            if (advRes.statusCode >= 200 && advRes.statusCode < 300) {
              const advParsed = JSON.parse(advRes.text || '{}');
              const r0 = advParsed?.routes?.[0] || null;
              if (r0?.toAmount && /^\d+$/.test(String(r0.toAmount))) {
                outStr = r0.toAmount;
                bridgeTool = r0.steps?.[0]?.tool || null;
                approvalAddress = r0.steps?.[0]?.estimate?.approvalAddress || null;
                tr = r0.steps?.[0]?.transactionRequest || null;
                if (!isDry && !tr && r0.steps?.[0] && cleanRefund && cleanDest) {
                  const stepRes = await httpClient(`${base}/v1/advanced/stepTransaction`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                    body: JSON.stringify({
                      ...r0.steps[0],
                      action: { ...(r0.steps[0].action || {}), fromAddress, toAddress },
                    }),
                    timeoutMs,
                  }).catch(() => ({ statusCode: 0 }));
                  if (stepRes.statusCode >= 200 && stepRes.statusCode < 300) {
                    const stepParsed = (() => { try { return JSON.parse(stepRes.text || '{}'); } catch { return {}; } })();
                    tr = stepParsed?.transactionRequest || null;
                    approvalAddress = stepParsed?.estimate?.approvalAddress || approvalAddress;
                  }
                }
              }
            }
          }
          if (!outStr || !/^\d+$/.test(String(outStr))) return null;
          const outAtomic = BigInt(outStr);
          if (outAtomic <= 0n) return null;
          const depAddr = src.kind === 'utxo' && tr?.to ? String(tr.to).trim() : null;
          return {
            executionMode: 'passthrough_upstream',
            venue: 'lifi_crosschain',
            bridgeTool,
            fromChainId: src.chainId,
            toChainId: dst.chainId,
            venueLabel: `LI.FI Cross-Chain (${bridgeTool || 'Decentralized Bridge'})`,
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(approvalAddress ? { approvalAddress } : {}),
            ...(tr ? { lifiTransactionRequest: tr } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest, boundRefundAddr: cleanRefund } : {}),
          };
        })()
      );
    }
  }

  // 8. Skip Go Cosmos IBC + Osmosis DEX Cross-Chain (ATOM <-> ETH/AVAX/SOL/USDC_SOL/LINK)
  if (
    DAEMON_SKIP_GO_ASSETS[inUp] &&
    DAEMON_SKIP_GO_ASSETS[outUp] &&
    (DAEMON_SKIP_GO_ASSETS[inUp].kind === 'cosmos' || DAEMON_SKIP_GO_ASSETS[outUp].kind === 'cosmos')
  ) {
    const src = DAEMON_SKIP_GO_ASSETS[inUp];
    const dst = DAEMON_SKIP_GO_ASSETS[outUp];
    jobs.push(
      (async () => {
        const base = String(skipGoBaseUrl || SKIP_GO_BASE_URL).replace(/\/+$/, '');
        const res = await httpClient(`${base}/v2/fungible/route`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            source_asset_denom: src.denom,
            source_asset_chain_id: src.chainId,
            dest_asset_denom: dst.denom,
            dest_asset_chain_id: dst.chainId,
            amount_in: amtInBig.toString(),
            allow_multi_tx: false,
            smart_relay: true,
            allow_unsafe: false,
          }),
          timeoutMs,
        });
        if (res.statusCode < 200 || res.statusCode >= 300) return null;
        const parsed = JSON.parse(res.text || '{}');
        const outStr = parsed?.amount_out;
        if (!outStr || !/^\d+$/.test(String(outStr))) return null;
        const outAtomic = BigInt(outStr);
        if (outAtomic <= 0n) return null;
        return {
          executionMode: 'passthrough_upstream',
          venue: 'skip_go',
          fromChainId: src.chainId,
          toChainId: dst.chainId,
          venueLabel: 'Skip Go Cosmos IBC + Osmosis DEX (0-Float)',
          route: [inUp, outUp],
          guaranteedOutAtomic: outAtomic,
          skipRoute: parsed,
          ...(!isDry && cleanDest ? { boundDestAddr: cleanDest } : {}),
          ...(!isDry && cleanRefund ? { boundRefundAddr: cleanRefund } : {}),
        };
      })()
    );
  }

  // 9. Chainflip Decentralized Cross-Chain AMM (DOT/BTC/ETH/SOL/USDC_SOL) — short timeout graceful failover
  if (DAEMON_CHAINFLIP_ASSETS[inUp] && DAEMON_CHAINFLIP_ASSETS[outUp] && inChain !== outChain) {
    jobs.push(
      (async () => {
        const src = DAEMON_CHAINFLIP_ASSETS[inUp];
        const dst = DAEMON_CHAINFLIP_ASSETS[outUp];
        const parseMcpToolResp = (res) => {
          if (!res || res.statusCode < 200 || res.statusCode >= 300) return null;
          const txt = String(res.text || '').trim();
          let rpc = null;
          if (txt.startsWith('{')) rpc = JSON.parse(txt);
          else {
            const dl = txt.split('\n').filter((l) => l.startsWith('data:'));
            for (let i = dl.length - 1; i >= 0; i--) {
              const p = dl[i].slice(5).trim();
              if (p.startsWith('{')) { rpc = JSON.parse(p); break; }
            }
          }
          if (!rpc || rpc.error || rpc.result?.isError) return null;
          const innerTxt = rpc.result?.content?.[0]?.text;
          return typeof innerTxt === 'string' && (innerTxt.trim().startsWith('{') || innerTxt.trim().startsWith('['))
            ? JSON.parse(innerTxt)
            : rpc.result?.structuredContent;
        };
        const quoteRes = await httpClient(chainflipMcpUrl || CHAINFLIP_MCP_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: {
              name: 'get_native_quotes',
              arguments: { sourceAsset: src.asset, destinationAsset: dst.asset, amount: amtInBig.toString() },
            },
          }),
          timeoutMs: Math.min(2000, timeoutMs),
        });
        const data = parseMcpToolResp(quoteRes);
        if (!data) return null;
        const list = Array.isArray(data) ? data : (Array.isArray(data?.quotes) ? data.quotes : [data]);
        let bestOut = 0n;
        let depAddr = null;
        for (const q of list) {
          if (!q || typeof q !== 'object') continue;
          const eg = q.egressAmount ?? q.egress_amount ?? q.estimatedOutput;
          if (eg !== undefined && eg !== null) {
            const out = /^\d+$/.test(String(eg)) ? BigInt(eg) : daemonFloatToAtomic(Number(eg), outUp);
            if (out > bestOut) {
              bestOut = out;
              depAddr = q.depositAddress || q.deposit_address || null;
            }
          }
        }
        if (bestOut <= 0n) return null;
        if (!isDry && !depAddr) {
          if (!cleanDest || !cleanRefund) return null;
          const startRes = await httpClient(chainflipMcpUrl || CHAINFLIP_MCP_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 2,
              method: 'tools/call',
              params: {
                name: 'start_swap',
                arguments: { sourceAsset: src.asset, destinationAsset: dst.asset, destinationAddress: cleanDest, refundAddress: cleanRefund },
              },
            }),
            timeoutMs: Math.min(3000, timeoutMs),
          });
          const started = parseMcpToolResp(startRes);
          depAddr = started?.depositAddress || started?.deposit_address || null;
          if (!depAddr) return null;
        }
        return {
          executionMode: 'passthrough_upstream',
          venue: 'chainflip',
          venueLabel: 'Chainflip Decentralized AMM (0-Float)',
          route: [inUp, outUp],
          guaranteedOutAtomic: bestOut,
          ...(depAddr ? { depositAddress: depAddr } : {}),
          ...(!isDry && cleanDest ? { boundDestAddr: cleanDest } : {}),
        };
      })()
    );
  }

  // 10. Maya Protocol Decentralized Cross-Chain AMM (BTC/ETH/ADA/ZEC)
  if (DAEMON_MAYA_ASSETS[inUp] && DAEMON_MAYA_ASSETS[outUp] && inChain !== outChain) {
    const canCallMaya = isDry ? true : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest));
    if (canCallMaya) {
      jobs.push(
        (async () => {
          const base = String(mayaBaseUrl || MAYANODE_BASE_URL).replace(/\/+$/, '');
          const amount1e8 = scaleDecimalsBigIntDaemon(amtInBig, daemonDecOf(inUp), 8);
          if (amount1e8 <= 0n) return null;
          const qs = new URLSearchParams({
            from_asset: DAEMON_MAYA_ASSETS[inUp],
            to_asset: DAEMON_MAYA_ASSETS[outUp],
            amount: amount1e8.toString(),
          });
          if (!isDry && cleanDest) qs.set('destination', cleanDest);
          const res = await httpClient(`${base}/mayachain/quote/swap?${qs.toString()}`, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            timeoutMs: Math.min(timeoutMs, 3500),
          });
          if (res.statusCode < 200 || res.statusCode >= 300) return null;
          const parsed = JSON.parse(res.text || '{}');
          if (parsed?.error || !parsed?.expected_amount_out || !/^\d+$/.test(String(parsed.expected_amount_out))) {
            return null;
          }
          const outAtomic = scaleDecimalsBigIntDaemon(BigInt(parsed.expected_amount_out), 8, daemonDecOf(outUp));
          if (outAtomic <= 0n) return null;
          const depAddr = parsed.inbound_address ? String(parsed.inbound_address).trim() : null;
          const depMemo = parsed.memo ? String(parsed.memo).trim() : null;
          if (!isDry && (!depAddr || !isValidChainAddressDaemon(inChain, depAddr) || !depMemo)) return null;
          return {
            executionMode: 'passthrough_upstream',
            venue: 'maya_protocol',
            venueLabel: 'Maya Protocol Decentralized AMM (0-Float Direct)',
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(depMemo ? { depositMemo: depMemo } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest } : {}),
          };
        })()
      );
    }
  }

  // 11. Relay Protocol Cross-Chain Intents (XRP/BTC/SOL/USDC_SOL/ETH/ERC-20s/AVAX)
  if (
    DAEMON_RELAY_ASSETS[inUp] &&
    DAEMON_RELAY_ASSETS[outUp] &&
    DAEMON_RELAY_ASSETS[inUp].chainId !== DAEMON_RELAY_ASSETS[outUp].chainId
  ) {
    const src = DAEMON_RELAY_ASSETS[inUp];
    const dst = DAEMON_RELAY_ASSETS[outUp];
    const canCallRelay = isDry
      ? true
      : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest) && cleanRefund && isValidChainAddressDaemon(inChain, cleanRefund));
    if (!isDry && (!cleanRefund || !isValidChainAddressDaemon(inChain, cleanRefund))) {
      missingRefundError = true;
    }
    if (canCallRelay) {
      jobs.push(
        (async () => {
          const base = String(relayBaseUrl || RELAY_BASE_URL).replace(/\/+$/, '');
          const userAddr = isDry ? (cleanRefund || DAEMON_PROBE_ADDRESSES[inChain]) : cleanRefund;
          const recipientAddr = isDry ? (cleanDest || DAEMON_PROBE_ADDRESSES[outChain]) : cleanDest;
          const res = await httpClient(`${base}/quote`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify({
              user: userAddr,
              originChainId: src.chainId,
              destinationChainId: dst.chainId,
              originCurrency: src.currency,
              destinationCurrency: dst.currency,
              recipient: recipientAddr,
              amount: amtInBig.toString(),
              tradeType: 'EXACT_INPUT',
            }),
            timeoutMs: Math.min(timeoutMs, 3800),
          });
          if (res.statusCode < 200 || res.statusCode >= 300) return null;
          const parsed = JSON.parse(res.text || '{}');
          const curOut = parsed?.details?.currencyOut;
          const rawOut = curOut?.minimumAmount ?? curOut?.amount;
          if (!rawOut || !/^\d+$/.test(String(rawOut))) return null;
          const outAtomic = BigInt(rawOut);
          if (outAtomic <= 0n) return null;
          const item0 = parsed?.steps?.[0]?.items?.[0] || null;
          const stepData = item0?.data || null;
          const relayRequestId = parsed?.requestId || parsed?.steps?.[0]?.requestId || null;
          const isEvmTx = Boolean(src.kind === 'evm' && stepData?.to && stepData?.data);
          const depAddr = !isEvmTx && stepData?.to ? String(stepData.to).trim() : null;
          const depMemo = !isEvmTx && stepData?.memo ? String(stepData.memo).trim() : null;
          if (!isDry && !isEvmTx && (!depAddr || !isValidChainAddressDaemon(inChain, depAddr))) return null;
          return {
            executionMode: 'passthrough_upstream',
            venue: 'relay_intents',
            venueLabel: 'Relay Protocol Cross-Chain Intents (0-Float Direct)',
            fromChainId: String(src.chainId),
            toChainId: String(dst.chainId),
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(relayRequestId ? { relayRequestId } : {}),
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(depMemo ? { depositMemo: depMemo } : {}),
            ...(isEvmTx ? { lifiTransactionRequest: { chainId: src.chainId, to: stepData.to, data: stepData.data, value: String(stepData.value || '0') } } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest, boundRefundAddr: cleanRefund } : {}),
          };
        })()
      );
    }
  }

  // 12. Rubic Cross-Chain v2 Aggregator (XMR, DOT, XDC, FLR, HBAR, ALGO, USDC_ALGO + 19 other L1s — zero API key)
  if (DAEMON_RUBIC_ASSETS[inUp] && DAEMON_RUBIC_ASSETS[outUp] && inChain !== outChain) {
    const src = DAEMON_RUBIC_ASSETS[inUp];
    const dst = DAEMON_RUBIC_ASSETS[outUp];
    const canCallRubic = isDry ? true : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest));
    if (canCallRubic) {
      jobs.push(
        (async () => {
          const base = String(rubicBaseUrl || RUBIC_BASE_URL).replace(/\/+$/, '');
          const srcTokenAmount = String(inFloat);
          const qBody = {
            srcTokenBlockchain: src.network,
            srcTokenAddress: src.address,
            srcTokenAmount,
            dstTokenBlockchain: dst.network,
            dstTokenAddress: dst.address,
            referrer: 'rubic.exchange',
          };
          const qRes = await httpClient(`${base}/api/routes/quoteBest`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify(qBody),
            timeoutMs: Math.min(timeoutMs, 4000),
          });
          if (qRes.statusCode < 200 || qRes.statusCode >= 300) return null;
          const qParsed = JSON.parse(qRes.text || '{}');
          if (qParsed?.error || !qParsed?.id || !qParsed?.estimate?.destinationTokenAmount) return null;
          const outNum = Number(qParsed.estimate.destinationTokenMinAmount || qParsed.estimate.destinationTokenAmount);
          if (!Number.isFinite(outNum) || outNum <= 0) return null;
          const outAtomic = daemonFloatToAtomic(outNum, outUp);
          if (outAtomic <= 0n) return null;

          let depAddr = null;
          let depMemo = null;
          let rubicExchangeId = null;
          let evmTxReq = null;
          if (!isDry) {
            const normReceiver = outChain === 'XDC' ? String(cleanDest).replace(/^xdc/i, '0x') : cleanDest;
            const normFrom = cleanRefund
              ? (inChain === 'XDC' ? String(cleanRefund).replace(/^xdc/i, '0x') : cleanRefund)
              : (inChain === 'XDC' ? DAEMON_PROBE_ADDRESSES.ETH : DAEMON_PROBE_ADDRESSES[inChain]);
            const swapRes = await httpClient(`${base}/api/routes/swap`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
              body: JSON.stringify({
                ...qBody,
                id: qParsed.id,
                receiver: normReceiver,
                fromAddress: normFrom,
                enableChecks: false,
              }),
              timeoutMs: Math.min(timeoutMs + 1500, 6000),
            });
            if (swapRes.statusCode < 200 || swapRes.statusCode >= 300) return null;
            const swapParsed = JSON.parse(swapRes.text || '{}');
            if (swapParsed?.error || !swapParsed?.transaction) return null;
            const txObj = swapParsed.transaction;
            rubicExchangeId = txObj.exchangeId || swapParsed.id || qParsed.id || null;
            if (txObj.depositAddress) {
              depAddr = String(txObj.depositAddress).trim();
              if (txObj.extraFields?.value) depMemo = String(txObj.extraFields.value).trim();
              if (!isValidChainAddressDaemon(inChain, depAddr)) return null;
            } else if (txObj.to && txObj.data) {
              evmTxReq = {
                to: txObj.to,
                data: txObj.data,
                value: String(txObj.value || '0'),
                ...(DAEMON_EVM_TOKENS[inUp]?.chainId ? { chainId: DAEMON_EVM_TOKENS[inUp].chainId } : {}),
              };
            } else {
              return null;
            }
          }
          return {
            executionMode: 'passthrough_upstream',
            venue: 'rubic_crosschain',
            bridgeTool: qParsed.providerType || 'rubic',
            venueLabel: `Rubic Cross-Chain v2 (${qParsed.providerType || 'Aggregator'})`,
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(rubicExchangeId ? { rubicExchangeId } : {}),
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(depMemo ? { depositMemo: depMemo } : {}),
            ...(evmTxReq ? { lifiTransactionRequest: evmTxReq } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest, ...(cleanRefund ? { boundRefundAddr: cleanRefund } : {}) } : {}),
          };
        })()
      );
    }
  }

  // 13. Optional ChangeNOW v2 Operator Key Passthrough (only enabled when CHANGENOW_API_KEY is explicitly configured)
  if (changeNowApiKey && DAEMON_CHANGENOW_MAP[inUp] && DAEMON_CHANGENOW_MAP[outUp] && inChain !== outChain) {
    const src = DAEMON_CHANGENOW_MAP[inUp];
    const dst = DAEMON_CHANGENOW_MAP[outUp];
    const canCallCn = isDry ? true : Boolean(cleanDest && isValidChainAddressDaemon(outChain, cleanDest));
    if (canCallCn) {
      jobs.push(
        (async () => {
          const base = String(changeNowBaseUrl || CHANGENOW_BASE_URL).replace(/\/+$/, '');
          const qs = new URLSearchParams({
            fromCurrency: src.currency,
            toCurrency: dst.currency,
            fromNetwork: src.network,
            toNetwork: dst.network,
            fromAmount: String(inFloat),
            flow: 'standard',
            type: 'direct',
          });
          const estRes = await httpClient(`${base}/v2/exchange/estimated-amount?${qs.toString()}`, {
            method: 'GET',
            headers: { Accept: 'application/json', 'x-changenow-api-key': String(changeNowApiKey) },
            timeoutMs: Math.min(timeoutMs, 3500),
          });
          if (estRes.statusCode < 200 || estRes.statusCode >= 300) return null;
          const est = JSON.parse(estRes.text || '{}');
          const outNum = Number(est?.toAmount || 0);
          if (!Number.isFinite(outNum) || outNum <= 0) return null;
          const outAtomic = daemonFloatToAtomic(outNum, outUp);
          if (outAtomic <= 0n) return null;
          let depAddr = null;
          let depMemo = null;
          let cnId = null;
          if (!isDry) {
            const createRes = await httpClient(`${base}/v2/exchange`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'x-changenow-api-key': String(changeNowApiKey) },
              body: JSON.stringify({
                fromCurrency: src.currency,
                toCurrency: dst.currency,
                fromNetwork: src.network,
                toNetwork: dst.network,
                fromAmount: String(inFloat),
                address: cleanDest,
                ...(cleanRefund ? { refundAddress: cleanRefund } : {}),
                flow: 'standard',
                type: 'direct',
              }),
              timeoutMs: Math.min(timeoutMs + 1000, 5500),
            });
            if (createRes.statusCode < 200 || createRes.statusCode >= 300) return null;
            const created = JSON.parse(createRes.text || '{}');
            depAddr = created?.payinAddress ? String(created.payinAddress).trim() : null;
            depMemo = created?.payinExtraId ? String(created.payinExtraId).trim() : null;
            cnId = created?.id || null;
            if (!depAddr || !isValidChainAddressDaemon(inChain, depAddr)) return null;
          }
          return {
            executionMode: 'passthrough_upstream',
            venue: 'changenow_v2',
            venueLabel: 'ChangeNOW v2 Cross-Chain (Operator Key)',
            route: [inUp, outUp],
            guaranteedOutAtomic: outAtomic,
            ...(cnId ? { rubicExchangeId: cnId } : {}),
            ...(depAddr ? { depositAddress: depAddr } : {}),
            ...(depMemo ? { depositMemo: depMemo } : {}),
            ...(!isDry ? { boundDestAddr: cleanDest, ...(cleanRefund ? { boundRefundAddr: cleanRefund } : {}) } : {}),
          };
        })()
      );
    }
  }

  if (jobs.length === 0) {
    return {
      ok: false,
      error: missingRefundError ? 'refund_address_required' : 'no_direct_passthrough_venue',
    };
  }

  const settled = await Promise.allSettled(jobs);
  const candidates = settled
    .filter((r) => r.status === 'fulfilled' && r.value && BigInt(r.value.guaranteedOutAtomic || 0n) > 0n)
    .map((r) => r.value)
    .sort((a, b) => {
      const ba = BigInt(a.guaranteedOutAtomic);
      const bb = BigInt(b.guaranteedOutAtomic);
      return bb > ba ? 1 : bb < ba ? -1 : 0;
    });

  if (candidates.length === 0) {
    return {
      ok: false,
      error: missingRefundError ? 'refund_address_required' : 'passthrough_venues_unavailable',
    };
  }
  return { ok: true, best: candidates[0], candidates };
}

// ---------------------------------------------------------------------------
// Automatic 1..4-Hop Cross-Venue Pathfinder & Backward Deposit-Address Chaining
// ---------------------------------------------------------------------------

const DAEMON_VENUE_GRAPH_SPECS = [
  { id: 'xahau_dex', assets: ['XAH', 'EVR'], cost: 10, crossChainOnly: false },
  { id: 'xrpl_dex', assets: ['XRP', 'RLUSD', 'USDC_XRP'], cost: 10, crossChainOnly: false },
  { id: 'stellar_sdex', assets: ['XLM', 'USDC_XLM', 'SHX'], cost: 10, crossChainOnly: false },
  { id: 'solana_jupiter', assets: ['SOL', 'USDC_SOL', 'EURC_SOL', 'ZBCN'], cost: 8, crossChainOnly: false },
  { id: 'evm_dex_aggregator', assets: ['ETH', 'QNT', 'LINK', 'ONDO', 'WLFI'], cost: 8, crossChainOnly: false },
  { id: 'algorand_vestige', assets: ['ALGO', 'USDC_ALGO'], cost: 10, crossChainOnly: false },
  { id: 'cardano_minswap', assets: ['ADA', 'NIGHT'], cost: 15, crossChainOnly: false },
  { id: 'thorchain_maya', assets: ['BTC', 'LTC', 'XRP', 'SOL', 'ZEC', 'ETH', 'DOGE', 'AVAX', 'ATOM'], cost: 18, crossChainOnly: true },
  {
    id: 'near_intents_1click',
    assets: ['BTC', 'LTC', 'ZEC', 'DASH', 'SOL', 'USDC_SOL', 'NEAR', 'ADA', 'XRP', 'XLM', 'USDC_XLM', 'ETH', 'LINK', 'DOGE', 'AVAX', 'SUI'],
    cost: 22,
    crossChainOnly: true,
  },
  {
    id: 'lifi_crosschain',
    assets: ['ETH', 'QNT', 'LINK', 'ONDO', 'WLFI', 'AVAX', 'FLR', 'XDC', 'SOL', 'USDC_SOL', 'EURC_SOL', 'ZBCN', 'SUI', 'BTC'],
    cost: 20,
    crossChainOnly: true,
  },
  { id: 'maya_protocol', assets: ['BTC', 'ETH', 'ADA', 'ZEC'], cost: 20, crossChainOnly: true },
  {
    id: 'relay_intents',
    assets: ['XRP', 'BTC', 'SOL', 'USDC_SOL', 'ETH', 'AVAX'],
    cost: 19,
    crossChainOnly: true,
  },
  {
    id: 'rubic_crosschain',
    assets: [
      'XMR', 'DOT', 'XDC', 'FLR', 'HBAR', 'ALGO', 'USDC_ALGO',
      'BTC', 'LTC', 'DOGE', 'ZEC', 'DASH', 'ADA', 'ATOM', 'NEAR',
      'XRP', 'XLM', 'SOL', 'USDC_SOL', 'SUI', 'ETH', 'AVAX',
    ],
    cost: 85,
    crossChainOnly: true,
  },
  { id: 'skip_go', assets: ['ATOM', 'ETH', 'AVAX', 'SOL', 'USDC_SOL', 'LINK'], cost: 17, crossChainOnly: true, requiresAsset: 'ATOM' },
  { id: 'chainflip', assets: ['DOT', 'BTC', 'ETH', 'SOL', 'USDC_SOL'], cost: 20, crossChainOnly: true },
];

const MEMO_FREE_DEPOSIT_CHAINS = new Set([
  'ETH', 'AVAX', 'FLR', 'XDC', 'SOL', 'BTC', 'LTC', 'DOGE', 'ZEC', 'DASH', 'ADA', 'NEAR', 'SUI', 'DOT', 'XMR', 'KAS', 'IOTA', 'VET',
]);
const CHAINABLE_ORIGIN_VENUES = new Set([
  'xrpl_dex', 'stellar_sdex', 'evm_dex_aggregator', 'lifi_crosschain',
  'skip_go', 'near_intents_1click', 'thorchain_maya', 'maya_protocol',
  'relay_intents', 'rubic_crosschain', 'chainflip', 'changenow_v2',
]);

const INTERMEDIATE_CHAIN_GAS_BUFFER = {
  ETH: 800_000_000_000_000n,
  AVAX: 5_000_000_000_000_000n,
  FLR: 50_000_000_000_000_000n,
  XDC: 50_000_000_000_000_000n,
  HBAR: 20_000_000n,
  VET: 100_000_000_000_000_000n,
  SOL: 1_500_000n,
  XRP: 100_000n,
  XAH: 100_000n,
  XLM: 100_000n,
  ADA: 300_000n,
  ATOM: 15_000n,
  BTC: 3_000n,
  LTC: 10_000n,
  DOGE: 1_000_000n,
  ZEC: 10_000n,
  DASH: 10_000n,
  ALGO: 5_000n,
  SUI: 10_000_000n,
  IOTA: 10_000_000n,
  NEAR: 100_000n,
  DOT: 500_000_000n,
  KAS: 5_000n,
  XMR: 50_000_000n,
  XPR: 100n,
};

function daemonVenueSupportsEdge(spec, a, b) {
  if (!spec || a === b) return false;
  if (!spec.assets.includes(a) || !spec.assets.includes(b)) return false;
  if (spec.requiresAsset && a !== spec.requiresAsset && b !== spec.requiresAsset) return false;
  if (spec.crossChainOnly && ASSET_CHAIN_MAP[a] === ASSET_CHAIN_MAP[b]) return false;
  return true;
}

let _cachedDaemonGraphAdj = null;

function getDaemonGraphAdjacency() {
  if (_cachedDaemonGraphAdj) return _cachedDaemonGraphAdj;
  const adj = new Map();
  for (const spec of DAEMON_VENUE_GRAPH_SPECS) {
    for (const a of spec.assets) {
      if (!adj.has(a)) adj.set(a, new Map());
      const row = adj.get(a);
      for (const b of spec.assets) {
        if (!daemonVenueSupportsEdge(spec, a, b)) continue;
        const edgeCost = spec.cost + 10;
        const prev = row.get(b);
        if (!prev || edgeCost < prev.cost) {
          row.set(b, { cost: edgeCost, venueId: spec.id, spec });
        }
      }
    }
  }
  _cachedDaemonGraphAdj = adj;
  return adj;
}

function findDaemonCandidatePaths(inUp, outUp, { maxHops = 4, maxPaths = 4 } = {}) {
  const src = String(inUp || '').trim().toUpperCase();
  const dst = String(outUp || '').trim().toUpperCase();
  const capHops = Math.max(1, Math.min(4, Number(maxHops || 4)));
  const limit = Math.max(1, Math.min(12, Number(maxPaths || 4)));
  if (!src || !dst || src === dst || capHops < 2) return [];

  const adj = getDaemonGraphAdjacency();
  if (!adj.has(src) || !adj.has(dst)) return [];

  const queue = [{ cost: 0, path: [src], specs: [] }];
  const found = [];
  const seen = new Set();
  const visitCounts = new Map();
  let steps = 0;

  while (queue.length > 0 && found.length < limit && steps < 4000) {
    steps += 1;
    queue.sort((a, b) => (a.cost !== b.cost ? a.cost - b.cost : a.path.length - b.path.length));
    const cur = queue.shift();
    const hops = cur.path.length - 1;
    const node = cur.path[cur.path.length - 1];

    if (node === dst) {
      if (hops >= 2) {
        const key = cur.path.join('>');
        if (!seen.has(key)) {
          seen.add(key);
          found.push(cur.path);
        }
      }
      continue;
    }
    if (hops >= capHops) continue;

    const vKey = `${node}:${hops}`;
    const vc = visitCounts.get(vKey) || 0;
    if (vc >= limit + 2) continue;
    visitCounts.set(vKey, vc + 1);

    const neighbors = adj.get(node);
    if (!neighbors) continue;
    for (const [next, edge] of neighbors.entries()) {
      if (cur.path.includes(next)) continue;
      if (hops === 0 && next === dst) continue;
      if (cur.specs.length > 0) {
        const prevSpec = cur.specs[cur.specs.length - 1];
        if (prevSpec.id === edge.spec.id && daemonVenueSupportsEdge(prevSpec, cur.path[cur.path.length - 2], next)) {
          continue;
        }
      }
      const isIntermediateToken = next !== dst && !INTERMEDIATE_CHAIN_GAS_BUFFER[next];
      queue.push({
        cost: cur.cost + edge.cost + (isIntermediateToken ? 4 : 0),
        path: [...cur.path, next],
        specs: [...cur.specs, edge.spec],
      });
    }
  }
  return found;
}

function deductIntermediateChainBuffer(asset, amountAtomic, { isSingleTxChained = false, slippageBps = 100 } = {}) {
  const amt = BigInt(amountAtomic || 0n);
  if (amt <= 0n) return 0n;
  const slip = BigInt(Math.max(10, Math.min(300, Number(slippageBps || 100))));
  const afterSlip = (amt * (10000n - slip)) / 10000n;
  if (afterSlip <= 0n) return 0n;
  if (isSingleTxChained) return afterSlip;
  const buf = INTERMEDIATE_CHAIN_GAS_BUFFER[String(asset || '').toUpperCase()] || 0n;
  return afterSlip > buf ? afterSlip - buf : 0n;
}

function isSingleTxChainableDaemonRoute(legs) {
  if (!Array.isArray(legs) || legs.length < 2) return false;
  const firstVenue = String(legs[0]?.venue || '');
  if (!CHAINABLE_ORIGIN_VENUES.has(firstVenue)) return false;

  for (let i = 1; i < legs.length; i++) {
    const leg = legs[i];
    const v = String(leg?.venue || '');
    const inAsset = String(leg?.inputAsset || '').toUpperCase();
    const inChain = ASSET_CHAIN_MAP[inAsset] || '';
    if (
      v !== 'near_intents_1click' &&
      v !== 'chainflip' &&
      v !== 'thorchain_maya' &&
      v !== 'maya_protocol' &&
      v !== 'relay_intents' &&
      v !== 'rubic_crosschain' &&
      v !== 'changenow_v2'
    ) {
      return false;
    }
    if ((v === 'thorchain_maya' || v === 'maya_protocol') && (inChain === 'ETH' || inChain === 'AVAX')) {
      return false;
    }
    if (MEMO_FREE_DEPOSIT_CHAINS.has(inChain)) continue;
    const isXrplChained = i === 1 && legs.length === 2 && firstVenue === 'xrpl_dex' && inChain === 'XRP';
    const isStellarChained = i === 1 && legs.length === 2 && firstVenue === 'stellar_sdex' && inChain === 'XLM';
    if (!isXrplChained && !isStellarChained) {
      return false;
    }
  }
  return true;
}

async function quoteMultiHopPassthroughFromDaemon(opts = {}) {
  const inUp = String(opts.inputAsset || '').trim().toUpperCase();
  const outUp = String(opts.outputAsset || '').trim().toUpperCase();
  const amtInBig = (() => { try { return BigInt(opts.amountInAtomic ?? '0'); } catch { return 0n; } })();
  if (!inUp || !outUp || inUp === outUp || amtInBig <= 0n) {
    return { ok: false, error: 'invalid_multihop_params' };
  }

  const isDry = opts.dry !== false;
  const slip = Math.max(10, Math.min(2000, Number(opts.slippageBps || 100)));
  const cleanDest = opts.destAddr ? String(opts.destAddr).trim() : null;
  const cleanRefund = opts.refundAddr ? String(opts.refundAddr).trim() : null;
  const intermediateRefundAddrs = opts.intermediateRefundAddrs && typeof opts.intermediateRefundAddrs === 'object'
    ? opts.intermediateRefundAddrs
    : {};
  const preferredRoute = Array.isArray(opts.preferredRoute) && opts.preferredRoute.length >= 2
    ? opts.preferredRoute.map((s) => String(s || '').trim().toUpperCase()).filter(Boolean)
    : null;
  const hopTimeoutMs = Math.max(1200, Math.min(4000, Number(opts.timeoutMs || 3500)));

  const commonOpts = {
    slippageBps: slip,
    httpClient: opts.httpClient,
    xahauRpcUrls: opts.xahauRpcUrls,
    xrplRpcUrls: opts.xrplRpcUrls,
    stellarHorizonUrls: opts.stellarHorizonUrls,
    near1ClickBaseUrl: opts.near1ClickBaseUrl,
    thornodeBaseUrl: opts.thornodeBaseUrl,
    thornodeFallbackUrl: opts.thornodeFallbackUrl,
    mayaBaseUrl: opts.mayaBaseUrl,
    relayBaseUrl: opts.relayBaseUrl,
    rubicBaseUrl: opts.rubicBaseUrl,
    changeNowBaseUrl: opts.changeNowBaseUrl,
    changeNowApiKey: opts.changeNowApiKey,
    jupiterBaseUrl: opts.jupiterBaseUrl,
    lifiBaseUrl: opts.lifiBaseUrl,
    kyberBaseUrl: opts.kyberBaseUrl,
    veloraBaseUrl: opts.veloraBaseUrl,
    openOceanBaseUrl: opts.openOceanBaseUrl,
    vestigeBaseUrl: opts.vestigeBaseUrl,
    minswapBaseUrl: opts.minswapBaseUrl,
    skipGoBaseUrl: opts.skipGoBaseUrl,
    chainflipMcpUrl: opts.chainflipMcpUrl,
    timeoutMs: hopTimeoutMs,
  };

  if (!isDry) {
    const forceMulti = Boolean(preferredRoute && preferredRoute.length > 2 && preferredRoute[0] === inUp && preferredRoute[preferredRoute.length - 1] === outUp);
    let directRes = null;
    if (!forceMulti) {
      directRes = await quoteDirectPassthroughFromDaemon({ ...opts, timeoutMs: hopTimeoutMs }).catch(() => null);
      if (directRes?.ok && directRes.best) return directRes;
    }

    const pathsToTry = [];
    if (forceMulti) pathsToTry.push(preferredRoute);
    for (const p of findDaemonCandidatePaths(inUp, outUp, { maxHops: 4, maxPaths: 4 })) {
      if (!pathsToTry.some((x) => x.join('>') === p.join('>'))) pathsToTry.push(p);
    }

    let lastErr = directRes?.error || 'no_chainable_multihop_route';
    for (const pathAssets of pathsToTry) {
      const dryLegs = [];
      let curAmt = amtInBig;
      let pathOk = true;
      for (let i = 0; i < pathAssets.length - 1; i++) {
        const a = pathAssets[i];
        const b = pathAssets[i + 1];
        const hopQ = await quoteDirectPassthroughFromDaemon({
          ...commonOpts,
          inputAsset: a,
          outputAsset: b,
          amountInAtomic: curAmt.toString(),
          dry: true,
          requireDistinctEvmRecipient: i === 0 && ASSET_CHAIN_MAP[a] === ASSET_CHAIN_MAP[b],
        }).catch(() => null);
        if (!hopQ?.ok || !hopQ.best) {
          pathOk = false;
          break;
        }
        let chosen = hopQ.best;
        if (i >= 1) {
          const passive = (hopQ.candidates || [hopQ.best]).find((c) => {
            const v = String(c.venue || '');
            const cChain = ASSET_CHAIN_MAP[a] || '';
            if (v === 'near_intents_1click' || v === 'chainflip' || v === 'rubic_crosschain' || v === 'relay_intents' || v === 'changenow_v2') return true;
            if ((v === 'thorchain_maya' || v === 'maya_protocol') && cChain !== 'ETH' && cChain !== 'AVAX') return true;
            return false;
          });
          if (passive) chosen = passive;
        }
        dryLegs.push({ ...chosen, inputAsset: a, outputAsset: b, amountInAtomic: curAmt.toString() });
        curAmt = deductIntermediateChainBuffer(b, chosen.guaranteedOutAtomic, { isSingleTxChained: true, slippageBps: slip });
        if (curAmt <= 0n) {
          pathOk = false;
          break;
        }
      }
      if (!pathOk || !isSingleTxChainableDaemonRoute(dryLegs)) continue;

      const outChainFinal = ASSET_CHAIN_MAP[outUp] || '';
      if (!cleanDest || !isValidChainAddressDaemon(outChainFinal, cleanDest)) {
        lastErr = 'invalid_destination_address';
        continue;
      }

      const allocatedLegs = new Array(dryLegs.length);
      let nextDestAddr = cleanDest;
      let nextDestMemo = null;
      let allocOk = true;

      for (let i = dryLegs.length - 1; i >= 1; i--) {
        const leg = dryLegs[i];
        const legInChain = ASSET_CHAIN_MAP[leg.inputAsset] || '';
        const midRefundRaw = intermediateRefundAddrs[legInChain] || intermediateRefundAddrs[legInChain.toLowerCase()] || null;
        const hopRefund = (midRefundRaw && isValidChainAddressDaemon(legInChain, midRefundRaw))
          ? String(midRefundRaw).trim()
          : (DAEMON_PROBE_ADDRESSES[legInChain] || '');
        const hopAlloc = await quoteDirectPassthroughFromDaemon({
          ...commonOpts,
          inputAsset: leg.inputAsset,
          outputAsset: leg.outputAsset,
          amountInAtomic: leg.amountInAtomic,
          dry: false,
          destAddr: nextDestAddr,
          refundAddr: hopRefund,
        }).catch(() => null);
        const passiveAlloc = hopAlloc?.ok
          ? (hopAlloc.candidates || [hopAlloc.best]).find((c) =>
              c && c.depositAddress && (
                c.venue === 'near_intents_1click' ||
                c.venue === 'chainflip' ||
                c.venue === 'rubic_crosschain' ||
                c.venue === 'relay_intents' ||
                c.venue === 'changenow_v2' ||
                ((c.venue === 'thorchain_maya' || c.venue === 'maya_protocol') && legInChain !== 'ETH' && legInChain !== 'AVAX')
              )
            )
          : null;
        if (!passiveAlloc || !passiveAlloc.depositAddress) {
          allocOk = false;
          lastErr = hopAlloc?.error || `hop_${i + 1}_deposit_allocation_failed`;
          break;
        }
        allocatedLegs[i] = {
          hopIndex: i,
          venue: passiveAlloc.venue,
          venueLabel: passiveAlloc.venueLabel || passiveAlloc.venue,
          inputAsset: leg.inputAsset,
          outputAsset: leg.outputAsset,
          amountInAtomic: leg.amountInAtomic,
          guaranteedOutAtomic: BigInt(passiveAlloc.guaranteedOutAtomic).toString(),
          depositAddress: passiveAlloc.depositAddress,
          ...(passiveAlloc.depositMemo ? { depositMemo: passiveAlloc.depositMemo } : {}),
        };
        nextDestAddr = passiveAlloc.depositAddress;
        nextDestMemo = passiveAlloc.depositMemo || null;
      }
      if (!allocOk || !nextDestAddr) continue;

      const hop0Dry = dryLegs[0];
      const hop0Venue = hop0Dry.venue;
      const inChain0 = ASSET_CHAIN_MAP[inUp] || '';
      const hop0OutAsset = hop0Dry.outputAsset;
      const finalOutAtomic = BigInt(allocatedLegs[allocatedLegs.length - 1].guaranteedOutAtomic);
      const venueComposite = [hop0Venue, ...allocatedLegs.slice(1).map((l) => l.venue)].join('+');

      let hop0Payload = null;
      if (hop0Venue === 'xrpl_dex') {
        const minDeliver = deductIntermediateChainBuffer(hop0OutAsset, hop0Dry.guaranteedOutAtomic, { isSingleTxChained: true, slippageBps: slip });
        hop0Payload = {
          depositAddress: nextDestAddr,
          ...(nextDestMemo ? { depositMemo: nextDestMemo } : {}),
          chainedDestAddr: nextDestAddr,
          chainedXrplCrossCurrency: {
            sendMaxAtomic: amtInBig.toString(),
            deliverAtomic: (minDeliver > 0n ? minDeliver : BigInt(hop0Dry.guaranteedOutAtomic)).toString(),
            midAsset: hop0OutAsset,
          },
        };
      } else if (hop0Venue === 'stellar_sdex') {
        hop0Payload = {
          depositAddress: nextDestAddr,
          ...(nextDestMemo ? { depositMemo: nextDestMemo } : {}),
          chainedDestAddr: nextDestAddr,
          stellarPath: Array.isArray(hop0Dry.stellarPath) ? hop0Dry.stellarPath : [],
          chainedStellarPathPayment: true,
        };
      } else if (hop0Venue === 'evm_dex_aggregator') {
        const evmHop0 = await quoteDirectPassthroughFromDaemon({
          ...commonOpts,
          inputAsset: inUp,
          outputAsset: hop0OutAsset,
          amountInAtomic: amtInBig.toString(),
          dry: false,
          destAddr: nextDestAddr,
          refundAddr: cleanRefund || DAEMON_PROBE_ADDRESSES.ETH,
          requireDistinctEvmRecipient: true,
        }).catch(() => null);
        const evmBest = evmHop0?.ok ? (evmHop0.candidates || [evmHop0.best]).find((c) => c && c.venue === 'evm_dex_aggregator' && (c.dexQuote || c.lifiTransactionRequest)) : null;
        if (!evmBest) {
          lastErr = 'evm_hop1_build_failed';
          continue;
        }
        hop0Payload = {
          subVenue: evmBest.subVenue || null,
          chainId: evmBest.chainId ?? 1,
          approvalAddress: evmBest.approvalAddress || null,
          dexQuote: evmBest.dexQuote || null,
          lifiTransactionRequest: evmBest.lifiTransactionRequest || null,
          chainedDestAddr: nextDestAddr,
        };
      } else if (hop0Venue === 'skip_go') {
        hop0Payload = {
          fromChainId: hop0Dry.fromChainId || 'cosmoshub-4',
          toChainId: hop0Dry.toChainId || null,
          skipRoute: hop0Dry.skipRoute || null,
          chainedDestAddr: nextDestAddr,
        };
      } else if (hop0Venue === 'lifi_crosschain') {
        if (!cleanRefund || !isValidChainAddressDaemon(inChain0, cleanRefund)) {
          lastErr = 'refund_address_required';
          continue;
        }
        const lifiHop0 = await quoteDirectPassthroughFromDaemon({
          ...commonOpts,
          inputAsset: inUp,
          outputAsset: hop0OutAsset,
          amountInAtomic: amtInBig.toString(),
          dry: false,
          destAddr: nextDestAddr,
          refundAddr: cleanRefund,
        }).catch(() => null);
        const lifiBest = lifiHop0?.ok ? (lifiHop0.candidates || [lifiHop0.best]).find((c) => c && c.venue === 'lifi_crosschain' && (c.lifiTransactionRequest || c.depositAddress)) : null;
        if (!lifiBest) {
          lastErr = lifiHop0?.error || 'lifi_hop1_allocation_failed';
          continue;
        }
        hop0Payload = {
          bridgeTool: lifiBest.bridgeTool || null,
          fromChainId: lifiBest.fromChainId || null,
          toChainId: lifiBest.toChainId || null,
          approvalAddress: lifiBest.approvalAddress || null,
          lifiTransactionRequest: lifiBest.lifiTransactionRequest || null,
          ...(lifiBest.depositAddress ? { depositAddress: lifiBest.depositAddress } : {}),
          chainedDestAddr: nextDestAddr,
        };
      } else {
        if (hop0Venue === 'near_intents_1click' && (!cleanRefund || !isValidChainAddressDaemon(inChain0, cleanRefund))) {
          lastErr = 'refund_address_required';
          continue;
        }
        const depHop0 = await quoteDirectPassthroughFromDaemon({
          ...commonOpts,
          inputAsset: inUp,
          outputAsset: hop0OutAsset,
          amountInAtomic: amtInBig.toString(),
          dry: false,
          destAddr: nextDestAddr,
          refundAddr: cleanRefund,
        }).catch(() => null);
        const depBest = depHop0?.ok ? (depHop0.candidates || [depHop0.best]).find((c) => c && c.depositAddress) : null;
        if (!depBest) {
          lastErr = depHop0?.error || 'hop1_deposit_allocation_failed';
          continue;
        }
        hop0Payload = {
          depositAddress: depBest.depositAddress,
          ...(depBest.depositMemo ? { depositMemo: depBest.depositMemo } : {}),
          chainedDestAddr: nextDestAddr,
        };
      }

      allocatedLegs[0] = {
        hopIndex: 0,
        venue: hop0Venue,
        venueLabel: hop0Dry.venueLabel || hop0Venue,
        inputAsset: inUp,
        outputAsset: hop0OutAsset,
        amountInAtomic: amtInBig.toString(),
        guaranteedOutAtomic: BigInt(hop0Dry.guaranteedOutAtomic).toString(),
        ...(hop0Payload.depositAddress ? { depositAddress: hop0Payload.depositAddress } : {}),
        ...(hop0Payload.depositMemo ? { depositMemo: hop0Payload.depositMemo } : {}),
        ...(hop0Payload.chainedDestAddr ? { targetDepositAddress: hop0Payload.chainedDestAddr } : {}),
      };

      const chainedCandidate = {
        executionMode: 'passthrough_upstream',
        chainedMultiHop: true,
        venue: venueComposite,
        venueLabel: `0-Float ${allocatedLegs.length}-Hop Direct (${pathAssets.join(' -> ')})`,
        route: pathAssets,
        hopCount: allocatedLegs.length,
        legs: allocatedLegs,
        guaranteedOutAtomic: finalOutAtomic,
        boundDestAddr: cleanDest,
        ...(cleanRefund ? { boundRefundAddr: cleanRefund } : {}),
        ...hop0Payload,
      };
      return { ok: true, best: chainedCandidate, candidates: [chainedCandidate] };
    }

    return { ok: false, error: lastErr };
  }

  // Dry quoting: race direct 1-hop rails + top 2..4-hop multi-venue paths under a strict deadline
  const startedAt = Date.now();
  const totalBudgetMs = Math.max(800, Math.min(10000, Number(opts.timeoutMs || 4500)));
  const isSameChainPair = ASSET_CHAIN_MAP[inUp] === ASSET_CHAIN_MAP[outUp];
  const directBudgetMs = Math.max(450, Math.min(3500, totalBudgetMs - 100));

  let directRes = null;
  let directCands = [];
  let candidatePaths = [];
  let directPromise = null;

  if (isSameChainPair) {
    // Same-chain pairs (e.g. ETH -> QNT): run direct DEXs first and skip cross-chain detours if direct succeeds
    directRes = await quoteDirectPassthroughFromDaemon({ ...opts, dry: true, timeoutMs: directBudgetMs }).catch(() => null);
    directCands = directRes?.ok
      ? (Array.isArray(directRes.candidates) && directRes.candidates.length > 0 ? directRes.candidates : (directRes.best ? [directRes.best] : []))
      : [];
    const remainingMs = totalBudgetMs - (Date.now() - startedAt) - 100;
    if (directCands.length === 0 && remainingMs >= 350) {
      candidatePaths = findDaemonCandidatePaths(inUp, outUp, { maxHops: 4, maxPaths: 3 });
    }
  } else {
    // Cross-chain pairs: start direct 1-hop and multi-hop candidate paths concurrently at t = 0
    directPromise = quoteDirectPassthroughFromDaemon({ ...opts, dry: true, timeoutMs: directBudgetMs }).catch(() => null);
    const maxCrossPaths = (inUp === 'ATOM' || outUp === 'ATOM') ? 2 : 3;
    candidatePaths = findDaemonCandidatePaths(inUp, outUp, { maxHops: 4, maxPaths: maxCrossPaths });
  }

  const settledSoFar = [];
  let multiJobsPromise = Promise.resolve();
  if (candidatePaths.length > 0) {
    const pathJobs = candidatePaths.map((pathAssets) => (async () => {
      let curAmt = amtInBig;
      const chosenLegs = [];
      for (let i = 0; i < pathAssets.length - 1; i++) {
        const hopLeftMs = totalBudgetMs - (Date.now() - startedAt) - 80;
        if (hopLeftMs < 250) return null;
        const a = pathAssets[i];
        const b = pathAssets[i + 1];
        const hopRes = await quoteDirectPassthroughFromDaemon({
          ...commonOpts,
          timeoutMs: Math.max(250, Math.min(4500, hopLeftMs)),
          inputAsset: a,
          outputAsset: b,
          amountInAtomic: curAmt.toString(),
          dry: true,
          requireDistinctEvmRecipient: i === 0 && ASSET_CHAIN_MAP[a] === ASSET_CHAIN_MAP[b],
        }).catch(() => null);
        if (!hopRes?.ok || !hopRes.best) return null;

        let chosen = hopRes.best;
        if (i >= 1) {
          const passive = (hopRes.candidates || [hopRes.best]).find((c) => {
            const v = String(c.venue || '');
            const cChain = ASSET_CHAIN_MAP[a] || '';
            if (v === 'near_intents_1click' || v === 'chainflip' || v === 'rubic_crosschain' || v === 'relay_intents' || v === 'changenow_v2') return true;
            if ((v === 'thorchain_maya' || v === 'maya_protocol') && cChain !== 'ETH' && cChain !== 'AVAX') return true;
            return false;
          });
          if (passive) chosen = passive;
        }
        chosenLegs.push({
          ...chosen,
          hopIndex: i,
          inputAsset: a,
          outputAsset: b,
          amountInAtomic: curAmt.toString(),
        });
        const chainableSoFar = isSingleTxChainableDaemonRoute(chosenLegs);
        curAmt = deductIntermediateChainBuffer(b, chosen.guaranteedOutAtomic, {
          isSingleTxChained: chainableSoFar || i === 0,
          slippageBps: slip,
        });
        if (curAmt <= 0n) return null;
      }

      const chainable = isSingleTxChainableDaemonRoute(chosenLegs);
      const finalOut = BigInt(chosenLegs[chosenLegs.length - 1].guaranteedOutAtomic);
      const venueComposite = chosenLegs.map((l) => l.venue).join('+');
      const legSummary = chosenLegs.map((l, idx) => ({
        hopIndex: idx,
        venue: l.venue,
        venueLabel: l.venueLabel || l.venue,
        executionMode: l.executionMode || 'passthrough_upstream',
        inputAsset: l.inputAsset,
        outputAsset: l.outputAsset,
        amountInAtomic: l.amountInAtomic,
        guaranteedOutAtomic: BigInt(l.guaranteedOutAtomic).toString(),
        ...(l.subVenue ? { subVenue: l.subVenue } : {}),
        ...(l.chainId !== undefined && l.chainId !== null ? { chainId: l.chainId } : {}),
        ...(l.bridgeTool ? { bridgeTool: l.bridgeTool } : {}),
        ...(l.fromChainId ? { fromChainId: l.fromChainId } : {}),
        ...(l.toChainId ? { toChainId: l.toChainId } : {}),
      }));

      const builtCand = {
        executionMode: chainable ? 'passthrough_upstream' : 'multihop_auto_relay',
        chainedMultiHop: chainable,
        venue: venueComposite,
        venueLabel: chainable
          ? `0-Float ${chosenLegs.length}-Hop Direct (${pathAssets.join(' -> ')})`
          : `Auto ${chosenLegs.length}-Hop Relay (${pathAssets.join(' -> ')})`,
        route: pathAssets,
        hopCount: chosenLegs.length,
        legs: legSummary,
        guaranteedOutAtomic: finalOut,
        ...(chosenLegs[0].subVenue ? { subVenue: chosenLegs[0].subVenue } : {}),
        ...(chosenLegs[0].chainId !== undefined && chosenLegs[0].chainId !== null ? { chainId: chosenLegs[0].chainId } : {}),
        ...(chosenLegs[0].bridgeTool ? { bridgeTool: chosenLegs[0].bridgeTool } : {}),
        ...(chosenLegs[0].fromChainId ? { fromChainId: chosenLegs[0].fromChainId } : {}),
        ...(chosenLegs[0].toChainId ? { toChainId: chosenLegs[0].toChainId } : {}),
        ...(chosenLegs[0].approvalAddress ? { approvalAddress: chosenLegs[0].approvalAddress } : {}),
        ...(chosenLegs[0].stellarPath ? { stellarPath: chosenLegs[0].stellarPath } : {}),
        ...(chosenLegs[0].dexQuote ? { dexQuote: chosenLegs[0].dexQuote } : {}),
        ...(chosenLegs[0].jupiterQuote ? { jupiterQuote: chosenLegs[0].jupiterQuote } : {}),
        ...(chosenLegs[0].vestigeQuote ? { vestigeQuote: chosenLegs[0].vestigeQuote } : {}),
        ...(chosenLegs[0].minswapEstimate ? { minswapEstimate: chosenLegs[0].minswapEstimate } : {}),
        ...(chosenLegs[0].lifiTransactionRequest ? { lifiTransactionRequest: chosenLegs[0].lifiTransactionRequest } : {}),
        ...(chosenLegs[0].skipRoute ? { skipRoute: chosenLegs[0].skipRoute } : {}),
      };
      if (BigInt(builtCand.guaranteedOutAtomic || 0n) > 0n) {
        settledSoFar.push(builtCand);
      }
      return builtCand;
    })());

    const multiWaitMs = Math.max(250, totalBudgetMs - (Date.now() - startedAt) - 60);
    multiJobsPromise = Promise.race([
      Promise.allSettled(pathJobs),
      new Promise((resolve) => {
        const t = setTimeout(resolve, multiWaitMs);
        if (typeof t.unref === 'function') t.unref();
      }),
    ]);
  }

  if (directPromise) {
    const [dRes] = await Promise.all([directPromise, multiJobsPromise]);
    directRes = dRes;
    directCands = directRes?.ok
      ? (Array.isArray(directRes.candidates) && directRes.candidates.length > 0 ? directRes.candidates : (directRes.best ? [directRes.best] : []))
      : [];
  } else {
    await multiJobsPromise;
  }

  const directVenueSet = new Set(directCands.map((c) => c.venue));
  const multiCands = settledSoFar.filter(
    (c) => !(directCands.length > 0 && Array.isArray(c.legs) && c.legs.every((l) => directVenueSet.has(l.venue)))
  );

  const allCands = [...directCands, ...multiCands].sort((a, b) => {
    const ba = BigInt(a.guaranteedOutAtomic);
    const bb = BigInt(b.guaranteedOutAtomic);
    if (bb !== ba) return bb > ba ? 1 : -1;
    const ha = Number(a.hopCount || (Array.isArray(a.route) ? a.route.length - 1 : 1));
    const hb = Number(b.hopCount || (Array.isArray(b.route) ? b.route.length - 1 : 1));
    if (ha !== hb) return ha - hb;
    return (b.chainedMultiHop ? 1 : 0) - (a.chainedMultiHop ? 1 : 0);
  });

  if (allCands.length === 0) {
    return { ok: false, error: directRes?.error || 'passthrough_venues_unavailable' };
  }
  return { ok: true, best: allCands[0], candidates: allCands };
}

function computeDaemonQuorumSecurity({ quorumSize = 1, quorumThreshold = 1, nodes = [] } = {}) {
  const list = Array.isArray(nodes) ? nodes : [];
  const n = Math.max(1, Number(quorumSize || list.length || 1));
  const t = Math.max(1, Math.min(n, Number(quorumThreshold || n)));
  const crashFaultTolerance = Math.max(0, n - t);
  const byzantineFaultTolerance = n >= 4 ? Math.floor((n - 1) / 3) : 0;
  const uniqueAsns = new Set(list.map((nd) => nd && nd.asn).filter(Boolean)).size;
  const uniqueSubnets = new Set(list.map((nd) => nd && (nd.slash16 || (nd.ip ? String(nd.ip).split('.').slice(0, 2).join('.') : null))).filter(Boolean)).size;
  const asnDiverse = list.length === 0 ? true : uniqueAsns >= Math.min(list.length, n);
  const tier = n <= 2 ? 'canary' : (n <= 4 ? 'standard' : (n <= 6 ? 'compact' : (n <= 9 ? 'sovereign' : 'production')));
  const productionGrade = n >= 4 && t >= 3 && crashFaultTolerance >= 1;
  const recommendation = !productionGrade
    ? 'Canary quorum (0 crash fault tolerance — 1 offline host halts consensus). Upgrade to 7-of-10 (--quorum-profile production) for production BFT.'
    : (n >= 10
      ? '7-of-10 Production BFT active (tolerates 3 simultaneous validator failures across 10 distinct BGP ASNs).'
      : (n >= 7
        ? '5-of-7 Sovereign BFT active (tolerates 2 simultaneous validator failures). Upgrade to 7-of-10 (--quorum-profile production) for f=3 fault tolerance.'
        : 'Compact/Standard BFT active (f=1 fault tolerance). Upgrade to 7-of-10 (--quorum-profile production) for f=3 fault tolerance and 7-ASN collusion bound.'));
  return {
    quorumSize: n,
    quorumThreshold: t,
    crashFaultTolerance,
    byzantineFaultTolerance,
    uniqueAsns,
    uniqueSubnets,
    asnDiverse,
    tier,
    productionGrade,
    recommendation,
  };
}

function momentToUnixTimestampMsDaemon(momentIdx) {
  const m = Number(momentIdx);
  if (!Number.isFinite(m) || m <= 0) return null;
  return (EVERNODE_MOMENT_BASE_IDX + Math.floor(m) * EVERNODE_MOMENT_SIZE_SEC) * 1000;
}

function currentEvernodeMomentDaemon(nowMs = Date.now()) {
  const nowSec = Math.floor(Number(nowMs || Date.now()) / 1000);
  return Math.floor((nowSec - EVERNODE_MOMENT_BASE_IDX) / EVERNODE_MOMENT_SIZE_SEC);
}

function parseXahauExtendSuccessMemos(transactions = [], operatorAddress = null) {
  const extendedByHost = {};
  if (!Array.isArray(transactions)) return extendedByHost;
  for (const item of transactions) {
    const txObj = item?.tx || item?.tx_json || item;
    const metaObj = item?.meta || item?.metaData || null;
    if (!txObj || typeof txObj !== 'object') continue;
    if (metaObj && metaObj.TransactionResult && metaObj.TransactionResult !== 'tesSUCCESS') continue;
    const hostAddr = typeof txObj.Account === 'string' ? txObj.Account.trim() : '';
    if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(hostAddr)) continue;
    if (operatorAddress && txObj.Destination && String(txObj.Destination).trim() !== operatorAddress) continue;
    const memos = Array.isArray(txObj.Memos) ? txObj.Memos : [];
    for (const mw of memos) {
      const memo = mw?.Memo || mw;
      if (!memo || typeof memo !== 'object') continue;
      const mType = String(memo.MemoType || '').trim().toUpperCase();
      const mData = String(memo.MemoData || '').trim().toUpperCase();
      if (mType !== EVN_EXTEND_SUCCESS_HEX || !/^[0-9A-F]{8}$/.test(mData)) continue;
      const newExpiryMoment = Buffer.from(mData, 'hex').readUInt32BE(0);
      if (newExpiryMoment > 0) {
        extendedByHost[hostAddr] = Math.max(Number(extendedByHost[hostAddr] || 0), newExpiryMoment);
      }
    }
  }
  return extendedByHost;
}

function computeClusterLeaseTelemetry({
  clusterWebMeta = {},
  liveOperator = null,
  liveExtendedMomentsByHost = {},
  evrXahRate = null,
  nowMs = Date.now(),
} = {}) {
  const now = Number(nowMs || Date.now());
  const curMoment = currentEvernodeMomentDaemon(now);
  const rawNodes = Array.isArray(clusterWebMeta.nodes) ? clusterWebMeta.nodes : [];
  const quorumSize = Math.max(1, Number(clusterWebMeta.quorumSize || rawNodes.length || 1));
  const quorumThreshold = Math.max(1, Math.min(quorumSize, Number(clusterWebMeta.quorumThreshold || quorumSize)));
  const targetLeaseMoments = Number(clusterWebMeta.targetLeaseMoments || 336);
  const operatorAddress =
    typeof clusterWebMeta.operatorAddress === 'string' && /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(clusterWebMeta.operatorAddress.trim())
      ? clusterWebMeta.operatorAddress.trim()
      : null;

  let exactBurnCount = 0;
  let sumBurnEvr = 0;
  const nodeLeases = rawNodes.map((nd, idx) => {
    const hostAddress = typeof nd?.hostAddress === 'string' ? nd.hostAddress.trim() : null;
    const staticExp = Number(nd?.expiryMoment || 0);
    const liveExt = hostAddress ? Number(liveExtendedMomentsByHost?.[hostAddress] || 0) : 0;
    const effectiveExpiryMoment = Math.max(staticExp || 0, liveExt || 0) || null;
    const expiryTimestampMs = effectiveExpiryMoment
      ? momentToUnixTimestampMsDaemon(effectiveExpiryMoment)
      : (Number(nd?.expiryTimestampMs || 0) > 0 ? Number(nd.expiryTimestampMs) : null);
    const remainingMs = expiryTimestampMs !== null ? Math.max(0, expiryTimestampMs - now) : null;
    const remainingHours = remainingMs !== null ? Number((remainingMs / 3_600_000).toFixed(2)) : null;
    const leaseAmountEvr = Number(nd?.leaseAmountEvr || 0) > 0 ? Number(nd.leaseAmountEvr) : null;
    if (leaseAmountEvr !== null) {
      exactBurnCount += 1;
      sumBurnEvr += leaseAmountEvr;
    } else if (expiryTimestampMs !== null) {
      sumBurnEvr += 0.001;
    }
    return {
      index: idx,
      domain: nd?.domain || nd?.host || `validator-${idx + 1}`,
      hostAddress,
      uriTokenId: nd?.uriTokenId || null,
      leaseAmountEvr,
      expiryMoment: effectiveExpiryMoment,
      extendedLive: Boolean(liveExt > 0 && liveExt > (staticExp || 0)),
      expiryTimestampMs,
      expiryIso: expiryTimestampMs ? new Date(expiryTimestampMs).toISOString() : null,
      remainingMs,
      remainingHours,
    };
  });

  const trackedNodes = nodeLeases.filter((n) => n.expiryTimestampMs !== null);
  if (trackedNodes.length === 0) {
    return {
      tracked: false,
      status: 'local',
      currentMoment: curMoment,
      targetLeaseMoments,
      operatorAddress,
      nodes: nodeLeases,
      extendCommand14d: 'npm run lease:extend',
      extendCommand30d: 'npm run lease:extend -- --days 30',
    };
  }

  const sortedExpiryMs = trackedNodes.map((n) => n.expiryTimestampMs).sort((a, b) => a - b);
  const validMoments = trackedNodes.map((n) => n.expiryMoment).filter((m) => Number.isFinite(m) && m > 0);
  const minExpiryMoment = validMoments.length > 0 ? Math.min(...validMoments) : null;
  const maxExpiryMoment = validMoments.length > 0 ? Math.max(...validMoments) : null;
  const shutoffTimestampMs = sortedExpiryMs[0];
  const quorumLossIdx = Math.min(sortedExpiryMs.length - 1, Math.max(0, quorumSize - quorumThreshold));
  const quorumLossTimestampMs = sortedExpiryMs[quorumLossIdx];
  const remainingMs = Math.max(0, shutoffTimestampMs - now);
  const remainingHours = Number((remainingMs / 3_600_000).toFixed(2));
  const remainingDays = Number((remainingMs / 86_400_000).toFixed(2));
  const quorumRemainingMs = Math.max(0, quorumLossTimestampMs - now);
  const quorumRemainingHours = Number((quorumRemainingMs / 3_600_000).toFixed(2));

  let status = 'healthy';
  if (remainingMs <= 0) status = 'expired';
  else if (remainingHours <= 12) status = 'critical';
  else if (remainingHours <= 72) status = 'warning';

  const evrBurnPerHour = Number(sumBurnEvr.toFixed(6));
  const evrBurnPerDay = Number((evrBurnPerHour * 24).toFixed(6));
  const evrNeeded7d = Number((evrBurnPerHour * 168).toFixed(6));
  const evrNeeded14d = Number((evrBurnPerHour * 336).toFixed(6));
  const evrNeeded30d = Number((evrBurnPerHour * 720).toFixed(6));

  const liveQueried = Boolean(liveOperator && liveOperator.ok);
  const operatorEvrBalance = liveQueried ? Number(Number(liveOperator.evrBalance || 0).toFixed(6)) : null;
  const operatorXahBalance = liveQueried ? Number(Number(liveOperator.xahBalance || 0).toFixed(6)) : null;
  const operatorOwnerCount = liveQueried ? Number(liveOperator.ownerCount || 0) : null;
  const reserveXah = operatorOwnerCount !== null ? 1.0 + 0.2 * operatorOwnerCount + 0.25 : null;
  const operatorFreeXah = liveQueried
    ? Number(Math.max(0, operatorXahBalance - reserveXah).toFixed(6))
    : null;
  const effectiveEvrXahRate =
    Number.isFinite(Number(evrXahRate)) && Number(evrXahRate) > 0 ? Number(evrXahRate) : 5.0;
  const purchasableEvrFromFreeXah = operatorFreeXah !== null
    ? Number((operatorFreeXah / effectiveEvrXahRate).toFixed(6))
    : null;
  const totalEvrFuelAvailable = operatorEvrBalance !== null
    ? Number((operatorEvrBalance + (purchasableEvrFromFreeXah || 0)).toFixed(6))
    : null;
  const walletExtraHours =
    totalEvrFuelAvailable !== null && evrBurnPerHour > 0
      ? Math.floor(totalEvrFuelAvailable / evrBurnPerHour)
      : null;
  const walletExtraDays = walletExtraHours !== null ? Number((walletExtraHours / 24).toFixed(2)) : null;
  const evrShortfallFor14d = totalEvrFuelAvailable !== null
    ? Number(Math.max(0, evrNeeded14d - totalEvrFuelAvailable).toFixed(6))
    : null;
  const xahEquivalentFor14dShortfall = evrShortfallFor14d !== null
    ? Number((evrShortfallFor14d * effectiveEvrXahRate * 1.1).toFixed(4))
    : null;
  const needsMoreEvr = Boolean(totalEvrFuelAvailable !== null && totalEvrFuelAvailable < evrNeeded14d);
  const nextExtendRecommendedByMs = Math.max(now, shutoffTimestampMs - 24 * 3_600_000);
  const topUpRecommendedByMs = needsMoreEvr
    ? nextExtendRecommendedByMs
    : (walletExtraHours !== null
        ? Math.max(now, shutoffTimestampMs + walletExtraHours * 3_600_000 - 24 * 3_600_000)
        : nextExtendRecommendedByMs);

  return {
    tracked: true,
    status,
    currentMoment: curMoment,
    targetLeaseMoments,
    minExpiryMoment,
    maxExpiryMoment,
    shutoffTimestampMs,
    shutoffIso: new Date(shutoffTimestampMs).toISOString(),
    quorumLossTimestampMs,
    quorumLossIso: new Date(quorumLossTimestampMs).toISOString(),
    remainingMs,
    remainingHours,
    remainingDays,
    quorumRemainingMs,
    quorumRemainingHours,
    evrBurnPerHour,
    evrBurnPerDay,
    burnRateEstimated: exactBurnCount < trackedNodes.length,
    evrNeeded7d,
    evrNeeded14d,
    evrNeeded30d,
    operatorAddress,
    liveWalletQueried: liveQueried,
    operatorEvrBalance,
    operatorXahBalance,
    operatorOwnerCount,
    operatorFreeXah,
    evrXahRate: Number(effectiveEvrXahRate.toFixed(4)),
    purchasableEvrFromFreeXah,
    totalEvrFuelAvailable,
    walletExtraHours,
    walletExtraDays,
    evrShortfallFor14d,
    xahEquivalentFor14dShortfall,
    needsMoreEvr,
    nextExtendRecommendedByMs,
    nextExtendRecommendedByIso: new Date(nextExtendRecommendedByMs).toISOString(),
    topUpRecommendedByMs,
    topUpRecommendedByIso: new Date(topUpRecommendedByMs).toISOString(),
    extendedLiveCount: trackedNodes.filter((n) => n.extendedLive).length,
    nodes: nodeLeases,
    extendCommand14d: 'npm run lease:extend',
    extendCommand30d: 'npm run lease:extend -- --days 30',
  };
}

function renderOperatorLoginHtml(errorMsg = '') {
  const errBanner = errorMsg
    ? `<div style="margin-top:14px;padding:10px 12px;border-radius:8px;background:rgba(239,68,68,0.14);border:1px solid rgba(239,68,68,0.36);color:#fca5a5;font-size:12.5px;display:flex;align-items:center;gap:8px;"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg><span>${errorMsg}</span></div>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SuperDex Operator — Sign In</title>
<style>
  @font-face { font-family: 'Inter'; src: url('/fonts/InterVariable.woff2') format('woff2'); font-weight: 100 900; font-display: swap; }
  @font-face { font-family: 'JetBrains Mono'; src: url('/fonts/JetBrainsMonoVariable.woff2') format('woff2'); font-weight: 100 800; font-display: swap; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background-color: #110F18;
    background-image: radial-gradient(rgba(255,255,255,0.085) 1px, transparent 1px);
    background-size: 20px 20px;
    color: #F7F7F8;
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
    padding: 20px;
  }
  .card {
    width: 100%; max-width: 410px; background: #181622;
    border: 1px solid rgba(255,255,255,0.08); border-radius: 12px; padding: 28px;
    box-shadow: 0 24px 64px rgba(0,0,0,0.6), 0 0 0 1px rgba(147,51,234,0.08);
  }
  .brand-row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; }
  .brand-left { display: flex; align-items: center; gap: 10px; }
  .mark {
    width: 30px; height: 30px; border-radius: 8px; background: #252234;
    border: 1px solid rgba(255,255,255,0.1); display: flex; align-items: center; justify-content: center;
  }
  .env-pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border-radius: 999px;
    background: rgba(168,85,247,0.14); border: 1px solid rgba(168,85,247,0.3);
    color: #C084FC; font-size: 11px; font-weight: 600; letter-spacing: 0.02em;
  }
  .dot { width: 6px; height: 6px; border-radius: 999px; background: #A855F7; }
  h1 { margin: 0 0 6px; font-size: 18px; font-weight: 600; letter-spacing: -0.02em; }
  p { margin: 0 0 18px; color: #9B99A9; font-size: 13px; line-height: 1.5; }
  label { display: block; font-size: 11.5px; font-weight: 500; color: #D4D2DF; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em; }
  input {
    width: 100%; padding: 10px 12px; border-radius: 8px;
    border: 1px solid rgba(255,255,255,0.12); background: #110F18; color: #F7F7F8;
    font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 12.5px; outline: none;
    transition: border-color 0.15s ease, box-shadow 0.15s ease;
  }
  input:focus { border-color: #9333EA; box-shadow: 0 0 0 3px rgba(147,51,234,0.22); }
  button {
    width: 100%; margin-top: 14px; padding: 10px 16px; border: 0; border-radius: 8px;
    background: #9333EA; color: #FFFFFF; font-weight: 600; font-size: 13px; cursor: pointer;
    transition: background 0.15s ease;
  }
  button:hover { background: #A855F7; }
  .foot {
    margin-top: 18px; padding-top: 14px; border-top: 1px solid rgba(255,255,255,0.07);
    font-size: 11.5px; color: #7E7C8E; display: flex; justify-content: space-between; align-items: center;
  }
  .foot a { color: #A19FB1; text-decoration: none; }
  .foot a:hover { color: #F7F7F8; }
</style>
</head>
<body>
  <div class="card">
    <div class="brand-row">
      <div class="brand-left">
        <div class="mark">
          <svg width="16" height="16" viewBox="0 0 128 128" fill="none"><path d="M54 22H74L86 34L34 86L12 64L30 46V68L61 37H39Z" fill="#F7F7F8"/><path d="M74 106H54L42 94L94 42L116 64L98 82V60L67 91H89Z" fill="#A855F7"/></svg>
        </div>
        <span style="font-size:13px;font-weight:600;letter-spacing:-0.01em;">superdex / operator</span>
      </div>
      <span class="env-pill"><span class="dot"></span>private</span>
    </div>
    <h1>Operator Console</h1>
    <p>Authenticate with your 256-bit operator token to access the cluster architecture canvas, Safe Enclave key custody, federated solvers, and live telemetry.</p>
    <form id="op-login-form">
      <label for="op-token-input">Operator Token</label>
      <input id="op-token-input" type="password" autocomplete="off" placeholder="Paste 64-char hex operator token..." required />
      <button type="submit" id="btn-op-login">Sign In to Project Console</button>
    </form>
    ${errBanner}
    <div class="foot">
      <span>SHA-256 Constant-Time Auth</span>
      <a href="/">Public Trading Terminal &rarr;</a>
    </div>
  </div>
  <script>
    document.getElementById('op-login-form').addEventListener('submit', function(e) {
      e.preventDefault();
      var v = (document.getElementById('op-token-input').value || '').trim();
      if (!v) return;
      window.location.href = '/operator?token=' + encodeURIComponent(v);
    });
  </script>
</body>
</html>`;
}

function sendJson(res, statusCode, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders,
  });
  res.end(body);
}

function isBlockedPrivateWebhookHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h === '::1' || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80:')) return true;
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  return false;
}

const ALLOWED_EVM_DEX_ROUTERS = new Set([
  '0x6131b5fae19ea4f9d964eac0408e4408b66337b5', // KyberSwap MetaAggregationRouterV2
  '0xdef171fe48cf0115b1d80b88dc8eab59176fee57', // ParaSwap / Velora Augustus v5
  '0x6a000f20005980200259b80c5102003040001068', // ParaSwap / Velora Augustus v6.2
  '0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae', // LI.FI Diamond
  '0x111111125421ca6dc452d289314280a0f8842a65', // 1inch AggregationRouterV6
  '0x6352a56caadc4f1e25cd6c75970fa768a3304e64', // OpenOcean ExchangeV2
]);

function isValidGithubRepoSlug(slug) {
  return /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(String(slug || '').trim());
}

function createSashimonoWebServer({
  webDir,
  clusterWebMeta = {},
  operatorTokenSha256 = null,
  allowPrivateWebhooks = null,
  stateFile = null,
  keyDir = null,
  cacheDir = null,
  tlsCertPath = null,
  tlsKeyPath = null,
  sashiVars = {},
  internalUserPort = null,
  xahauRpcUrls = XAHAU_RPC_URLS,
  xrplRpcUrls = XRPL_RPC_URLS,
  solanaRpcUrls = SOLANA_RPC_URLS,
  stellarHorizonUrls = STELLAR_HORIZON_URLS,
  moneroRpcUrls = XMR_RPC_URLS,
  near1ClickBaseUrl = NEAR_1CLICK_BASE_URL,
  thornodeBaseUrl = THORNODE_BASE_URL,
  thornodeFallbackUrl = undefined,
  mayaBaseUrl = undefined,
  relayBaseUrl = undefined,
  rubicBaseUrl = undefined,
  changeNowBaseUrl = CHANGENOW_BASE_URL,
  changeNowApiKey = process.env.CHANGENOW_API_KEY || null,
  jupiterBaseUrl = JUPITER_BASE_URL,
  lifiBaseUrl = LIFI_BASE_URL,
  kyberBaseUrl = KYBERSWAP_BASE_URL,
  veloraBaseUrl = VELORA_BASE_URL,
  openOceanBaseUrl = OPENOCEAN_BASE_URL,
  vestigeBaseUrl = VESTIGE_BASE_URL,
  minswapBaseUrl = MINSWAP_BASE_URL,
  skipGoBaseUrl = SKIP_GO_BASE_URL,
  chainflipMcpUrl = CHAINFLIP_MCP_URL,
  algodUrls = ALGOD_URLS,
  koiosUrls = KOIOS_URLS,
  cosmosLcdUrls = COSMOS_LCD_URLS,
  evmRpcUrlsByChain = EVM_RPC_URLS_BY_CHAIN,
  btcApiUrls = ['https://mempool.space/api'],
  ltcApiUrls = ['https://litecoinspace.org/api'],
  dogeApiUrls = ['https://api.blockcypher.com/v1/doge/main'],
  zecApiUrls = ['https://api.blockchair.com/zcash'],
  dashApiUrls = ['https://api.blockcypher.com/v1/dash/main'],
  nearRpcUrls = ['https://rpc.mainnet.near.org'],
  suiRpcUrls = ['https://fullnode.mainnet.sui.io:443'],
  iotaRpcUrls = ['https://api.mainnet.iota.cafe'],
  kaspaApiUrls = ['https://api.kaspa.org'],
  polkadotRpcUrls = ['https://polkadot-rpc.publicnode.com'],
  vechainRpcUrls = ['https://mainnet.vechain.org'],
  protonRpcUrls = ['https://proton.greymass.com'],
  enableDirectPassthrough = true,
  githubApiBase = 'https://api.github.com',
  httpClient = httpReq,
} = {}) {
  const isLoopbackMock = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/i.test(String(near1ClickBaseUrl || ''));
  thornodeFallbackUrl = thornodeFallbackUrl !== undefined
    ? thornodeFallbackUrl
    : (thornodeBaseUrl !== THORNODE_BASE_URL ? null : THORNODE_FALLBACK_URL);
  mayaBaseUrl = mayaBaseUrl !== undefined ? mayaBaseUrl : (isLoopbackMock ? near1ClickBaseUrl : MAYANODE_BASE_URL);
  relayBaseUrl = relayBaseUrl !== undefined ? relayBaseUrl : (isLoopbackMock ? near1ClickBaseUrl : RELAY_BASE_URL);
  rubicBaseUrl = rubicBaseUrl !== undefined ? rubicBaseUrl : (isLoopbackMock ? near1ClickBaseUrl : RUBIC_BASE_URL);
  const resolvedWebDir = path.resolve(webDir || path.join(__dirname, 'web'));
  const resolvedInternalUserPort = Number(
    internalUserPort || sashiVars?.INTERNAL_USER_PORT || process.env.INTERNAL_USER_PORT || 0
  );
  const servedByHost =
    (sashiVars?.HOST_DOMAIN_ADDRESS && String(sashiVars.HOST_DOMAIN_ADDRESS).trim()) ||
    null;
  const validatorHeaderVal = servedByHost || clusterWebMeta?.clusterId || 'local';
  const expectedTokenSha = String(
    operatorTokenSha256 || clusterWebMeta.operatorTokenSha256 || process.env.SUPERDEX_OPERATOR_TOKEN_SHA256 || ''
  ).trim().toLowerCase();

  // Derive deterministic shared Ed25519 keypair from operatorTokenSha256 when present so validators agree,
  // falling back to ephemeral RAM-only Ed25519 keypair when unset.
  const passthroughKeyPair = (() => {
    if (expectedTokenSha) {
      const seed32 = crypto.createHmac('sha256', Buffer.from(expectedTokenSha, 'utf8'))
        .update('SDEX_PASSTHROUGH_ATTESTER_V1', 'utf8')
        .digest();
      const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
      const privateKey = crypto.createPrivateKey({
        key: Buffer.concat([pkcs8Prefix, seed32]),
        format: 'der',
        type: 'pkcs8',
      });
      const publicKey = crypto.createPublicKey(privateKey);
      return { privateKey, publicKey };
    }
    return crypto.generateKeyPairSync('ed25519');
  })();
  const operatorLoginAttempts = new Map();
  const allowedEvmRoutersSet = new Set([
    ...ALLOWED_EVM_DEX_ROUTERS,
    ...(Array.isArray(clusterWebMeta?.allowedEvmRouters)
      ? clusterWebMeta.allowedEvmRouters.map((a) => String(a || '').trim().toLowerCase())
      : []),
  ]);
  const effectiveAllowPrivateWebhooks =
    allowPrivateWebhooks !== null && allowPrivateWebhooks !== undefined
      ? Boolean(allowPrivateWebhooks)
      : clusterWebMeta?.allowPrivateWebhooks !== undefined
        ? Boolean(clusterWebMeta.allowPrivateWebhooks)
        : httpClient !== httpReq;
  const passthroughPubDer = passthroughKeyPair.publicKey.export({ type: 'spki', format: 'der' });
  const passthroughPublicKeyHex = passthroughPubDer.subarray(passthroughPubDer.length - 32).toString('hex');
  const passthroughAttesterId = `sdex_${passthroughPublicKeyHex.slice(0, 16)}`;

  const signDaemonExecutableQuote = (fields = {}) => {
    const nowMs = Math.floor(Number(fields.issuedAtMs || Date.now()));
    const ttlMs = Math.max(5_000, Math.min(300_000, Number(fields.ttlMs || 45_000)));
    const expiresAtMs = Math.floor(Number(fields.expiresAtMs || (nowMs + ttlMs)));
    const inputAsset = String(fields.inputAsset || '').trim().toUpperCase();
    const outputAsset = String(fields.outputAsset || '').trim().toUpperCase();
    const route = Array.isArray(fields.route) && fields.route.length >= 2
      ? fields.route.map((s) => String(s || '').trim().toUpperCase()).filter(Boolean)
      : [inputAsset, outputAsset];
    const unsigned = {
      action: 'executable_solver_quote',
      quoteId: String(fields.quoteId || `sq_${nowMs.toString(36)}_${crypto.randomBytes(8).toString('hex')}`).slice(0, 96),
      clusterId: fields.clusterId ? String(fields.clusterId).trim().slice(0, 96) : null,
      solverId: passthroughAttesterId,
      trader: passthroughAttesterId,
      publicKeyHex: passthroughPublicKeyHex,
      inputAsset,
      outputAsset,
      amountInAtomic: BigInt(fields.amountInAtomic).toString(),
      guaranteedOutAtomic: BigInt(fields.guaranteedOutAtomic).toString(),
      activateXahAccount: Boolean(fields.activateXahAccount),
      venue: String(fields.venue || 'direct_passthrough').trim().slice(0, 160),
      route,
      issuedAtMs: nowMs,
      expiresAtMs,
    };
    if (fields.executionMode && VALID_EXECUTION_MODES.has(String(fields.executionMode))) {
      unsigned.executionMode = String(fields.executionMode);
    }
    if (fields.hopCount !== undefined && fields.hopCount !== null) {
      unsigned.hopCount = Math.max(1, Math.min(8, Number(fields.hopCount)));
    }
    if (Array.isArray(fields.legs) && fields.legs.length > 0) {
      unsigned.legs = fields.legs;
    }
    if (fields.chainedMultiHop) {
      unsigned.chainedMultiHop = true;
    }
    if (fields.chainedDestAddr) {
      unsigned.chainedDestAddr = String(fields.chainedDestAddr).trim().slice(0, 160);
    }
    if (fields.chainedXrplCrossCurrency && typeof fields.chainedXrplCrossCurrency === 'object' && !Array.isArray(fields.chainedXrplCrossCurrency)) {
      unsigned.chainedXrplCrossCurrency = fields.chainedXrplCrossCurrency;
    }
    if (fields.chainedStellarPathPayment) {
      unsigned.chainedStellarPathPayment = true;
    }
    if (fields.depositAddress) unsigned.depositAddress = String(fields.depositAddress).trim().slice(0, 160);
    if (fields.depositMemo) unsigned.depositMemo = String(fields.depositMemo).trim().slice(0, 256);
    if (fields.boundDestAddr) unsigned.boundDestAddr = String(fields.boundDestAddr).trim().slice(0, 160);
    if (fields.boundRefundAddr) unsigned.boundRefundAddr = String(fields.boundRefundAddr).trim().slice(0, 160);
    if (fields.jupiterQuote && typeof fields.jupiterQuote === 'object' && !Array.isArray(fields.jupiterQuote)) {
      unsigned.jupiterQuote = fields.jupiterQuote;
    }
    if (fields.subVenue) unsigned.subVenue = String(fields.subVenue).trim().slice(0, 64);
    if (fields.chainId !== undefined && fields.chainId !== null) unsigned.chainId = Number(fields.chainId);
    if (fields.bridgeTool) unsigned.bridgeTool = String(fields.bridgeTool).trim().slice(0, 64);
    if (fields.fromChainId) unsigned.fromChainId = String(fields.fromChainId).trim().slice(0, 48);
    if (fields.toChainId) unsigned.toChainId = String(fields.toChainId).trim().slice(0, 48);
    if (fields.approvalAddress) unsigned.approvalAddress = String(fields.approvalAddress).trim().slice(0, 128);
    if (Array.isArray(fields.stellarPath)) unsigned.stellarPath = fields.stellarPath;
    if (fields.dexQuote && typeof fields.dexQuote === 'object' && !Array.isArray(fields.dexQuote)) {
      unsigned.dexQuote = fields.dexQuote;
    }
    if (fields.vestigeQuote && typeof fields.vestigeQuote === 'object' && !Array.isArray(fields.vestigeQuote)) {
      unsigned.vestigeQuote = fields.vestigeQuote;
    }
    if (fields.minswapEstimate && typeof fields.minswapEstimate === 'object' && !Array.isArray(fields.minswapEstimate)) {
      unsigned.minswapEstimate = fields.minswapEstimate;
    }
    if (fields.lifiTransactionRequest && typeof fields.lifiTransactionRequest === 'object' && !Array.isArray(fields.lifiTransactionRequest)) {
      unsigned.lifiTransactionRequest = fields.lifiTransactionRequest;
    }
    if (fields.skipRoute && typeof fields.skipRoute === 'object' && !Array.isArray(fields.skipRoute)) {
      unsigned.skipRoute = fields.skipRoute;
    }
    if (fields.relayRequestId) unsigned.relayRequestId = String(fields.relayRequestId).trim().slice(0, 160);
    if (fields.rubicExchangeId) unsigned.rubicExchangeId = String(fields.rubicExchangeId).trim().slice(0, 160);
    if (fields.compositeReverseSolverMultiHop) unsigned.compositeReverseSolverMultiHop = true;
    if (fields.compositeSolverToSolver) unsigned.compositeSolverToSolver = true;
    const msgBuf = Buffer.from(canonicalStringifyDaemon(unsigned), 'utf8');
    const sigHex = crypto.sign(null, msgBuf, passthroughKeyPair.privateKey).toString('hex');
    return { ...unsigned, signatureHex: sigHex };
  };

  const federationEnabled = clusterWebMeta?.federationEnabled !== false;
  const federatedSolvers = new Map();
  const knownFederationPeers = new Set(
    (Array.isArray(clusterWebMeta?.federationPeers) ? clusterWebMeta.federationPeers : [])
      .map(normalizeFederationPeerUrl)
      .filter(Boolean)
  );
  const pendingQuoteRequests = new Map();
  const quotePollWaiters = new Set();
  const daemonEvrFlywheel = {
    quotesServedForEvr: 0,
    quotesServedForXah: 0,
    remitActivationQuotesServed: 0,
    passthroughEvrNotifications: 0,
  };
  let livePricesCache = { fetchedAtMs: 0, payload: null };
  let liveLeaseStateCache = {
    fetchedAtMs: 0,
    liveOperator: null,
    liveExtendedMomentsByHost: {},
    evrXahRate: null,
  };
  const leaseAlertFilePath = cacheDir ? path.join(cacheDir, 'lease-alerts.json') : null;
  const savedLeaseAlertCfg = readJsonSafe(leaseAlertFilePath, null);
  const leaseAlertConfig = {
    webhookUrl:
      typeof savedLeaseAlertCfg?.webhookUrl === 'string' && savedLeaseAlertCfg.webhookUrl.trim()
        ? savedLeaseAlertCfg.webhookUrl.trim()
        : null,
    warnHours:
      Array.isArray(savedLeaseAlertCfg?.warnHours) && savedLeaseAlertCfg.warnHours.length > 0
        ? savedLeaseAlertCfg.warnHours
            .map((h) => Number(h))
            .filter((h) => Number.isFinite(h) && h > 0 && h <= 720)
            .sort((a, b) => b - a)
        : [...DEFAULT_LEASE_WARN_HOURS],
    updatedAtMs: savedLeaseAlertCfg?.updatedAtMs || null,
  };
  if (leaseAlertConfig.warnHours.length === 0) {
    leaseAlertConfig.warnHours = [...DEFAULT_LEASE_WARN_HOURS];
  }
  const dispatchedLeaseAlerts = new Set();
  let lastAlertDispatchedAtMs = null;
  let lastAlertSummary = null;
  const eventLogs = [];
  let nextLogSeq = 1;
  const metricsHistory = [];
  let httpRequestsTotal = 0;
  let federationAnnouncementsTotal = 0;
  const startedAtMs = Date.now();

  const prunePendingQuoteRequests = () => {
    const now = Date.now();
    for (const [id, rec] of pendingQuoteRequests.entries()) {
      if (!rec || rec.closed || now > rec.expiresAtMs) {
        pendingQuoteRequests.delete(id);
      }
    }
  };

  const notifyQuotePollWaiters = () => {
    for (const waiter of [...quotePollWaiters]) {
      waiter.wake();
    }
  };

  const pushLog = (level, service, msg) => {
    const cleanMsg = String(msg || '').replace(/[0-9a-f]{64}/gi, (m) => (m.length === 64 ? m : m));
    eventLogs.push({
      id: `log-${nextLogSeq++}`,
      ts: new Date().toISOString(),
      level: ['info', 'warn', 'error'].includes(level) ? level : 'info',
      service: String(service || 'bft-core'),
      msg: cleanMsg.slice(0, 320),
    });
    while (eventLogs.length > MAX_EVENT_LOGS) eventLogs.shift();
  };

  const pruneActiveSolvers = () => {
    const now = Date.now();
    for (const [k, rec] of federatedSolvers.entries()) {
      if (!rec || now - Number(rec.lastSeenMs || 0) > FEDERATION_SOLVER_TTL_MS) {
        federatedSolvers.delete(k);
      }
    }
    return [...federatedSolvers.values()].sort((a, b) => Number(b.lastSeenMs || 0) - Number(a.lastSeenMs || 0));
  };

  const recordMetricSample = () => {
    const liveState = readJsonSafe(stateFile, null);
    const mem = process.memoryUsage();
    const load1m = Array.isArray(os.loadavg()) ? Number((os.loadavg()[0] || 0).toFixed(2)) : 0;
    const rfqs = sanitizeRfqIntents(liveState?.rfqIntents);
    metricsHistory.push({
      ts: Date.now(),
      rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
      heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
      cpuLoad1m: load1m,
      lastRound: Number(liveState?.lastRound ?? 0),
      httpRequestsTotal,
      settledRfqs: rfqs.filter((i) => i.status === 'settled').length,
    });
    while (metricsHistory.length > MAX_METRICS_HISTORY) metricsHistory.shift();
  };

  pushLog('info', 'bft-core', `SuperDex web & operator daemon initialized (cluster=${clusterWebMeta?.clusterId || 'local'}, mode=${clusterWebMeta?.mode || 'evernode'})`);
  const bootEnclave = inspectLocalSafeEnclave(keyDir);
  pushLog(
    bootEnclave.allSealed && bootEnclave.kekPresent ? 'info' : 'warn',
    'safe-enclave',
    `Safe Enclave startup posture: KEK=${bootEnclave.kekPresent ? bootEnclave.kekSource : 'not_mounted'}, sealed=${bootEnclave.filesSealed}/${bootEnclave.filesTotal}, isolatedVolume=${bootEnclave.isolatedKeysVolume}`
  );
  if (federationEnabled) {
    pushLog('info', 'solver-federation', `Shared Solver Federation active (/api/federation/rfqs, /api/federation/announce, peers=${knownFederationPeers.size})`);
  }
  recordMetricSample();
  const metricsTimer = setInterval(recordMetricSample, 15_000);
  if (typeof metricsTimer.unref === 'function') metricsTimer.unref();

  const fetchLiveOperatorLeaseState = async (forceRefresh = false) => {
    const now = Date.now();
    const opAddr =
      typeof clusterWebMeta?.operatorAddress === 'string' &&
      /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(clusterWebMeta.operatorAddress.trim())
        ? clusterWebMeta.operatorAddress.trim()
        : null;
    if (!opAddr) {
      return { liveOperator: null, liveExtendedMomentsByHost: {}, evrXahRate: null };
    }
    if (!forceRefresh && liveLeaseStateCache.fetchedAtMs > 0 && now - liveLeaseStateCache.fetchedAtMs < LEASE_TELEMETRY_CACHE_TTL_MS) {
      return liveLeaseStateCache;
    }

    const [infoRes, linesRes, txRes] = await Promise.allSettled([
      rpcJsonWithClient(xahauRpcUrls, 'account_info', { account: opAddr, ledger_index: 'validated' }, httpClient, 6000),
      rpcJsonWithClient(xahauRpcUrls, 'account_lines', { account: opAddr, peer: EVR_ISSUER, ledger_index: 'validated' }, httpClient, 6000),
      rpcJsonWithClient(xahauRpcUrls, 'account_tx', { account: opAddr, limit: 40, forward: false }, httpClient, 6000),
    ]);

    let liveOperator = null;
    if (infoRes.status === 'fulfilled' && infoRes.value?.account_data) {
      const acct = infoRes.value.account_data;
      const lines = linesRes.status === 'fulfilled' ? (linesRes.value?.lines || []) : [];
      const evrLine = lines.find((l) => String(l?.currency || '').toUpperCase() === 'EVR');
      liveOperator = {
        ok: true,
        address: opAddr,
        xahBalance: Number(acct.Balance || 0) / 1e6,
        ownerCount: Number(acct.OwnerCount || 0),
        evrBalance: evrLine ? Number(evrLine.balance || 0) : 0,
      };
    }

    const liveExtendedMomentsByHost =
      txRes.status === 'fulfilled' && Array.isArray(txRes.value?.transactions)
        ? parseXahauExtendSuccessMemos(txRes.value.transactions, opAddr)
        : (liveLeaseStateCache.liveExtendedMomentsByHost || {});

    let evrXahRate = null;
    const cachedPx = livePricesCache.payload?.prices;
    if (cachedPx && Number(cachedPx.EVR) > 0 && Number(cachedPx.XAH) > 0) {
      evrXahRate = Number(cachedPx.EVR) / Number(cachedPx.XAH);
    }

    liveLeaseStateCache = {
      fetchedAtMs: now,
      liveOperator: liveOperator || liveLeaseStateCache.liveOperator,
      liveExtendedMomentsByHost,
      evrXahRate,
    };
    return liveLeaseStateCache;
  };

  const getLeaseTelemetry = async (forceRefresh = false) => {
    const liveState = await fetchLiveOperatorLeaseState(forceRefresh).catch(() => ({
      liveOperator: null,
      liveExtendedMomentsByHost: {},
      evrXahRate: null,
    }));
    return computeClusterLeaseTelemetry({
      clusterWebMeta,
      liveOperator: liveState.liveOperator,
      liveExtendedMomentsByHost: liveState.liveExtendedMomentsByHost,
      evrXahRate: liveState.evrXahRate,
      nowMs: Date.now(),
    });
  };

  const checkAndDispatchLeaseAlerts = async (telemetryOverride = null) => {
    const telemetry = telemetryOverride || (await getLeaseTelemetry(false));
    if (!telemetry || !telemetry.tracked) {
      return { checked: true, alertsFired: 0 };
    }
    const sortedAsc = [...leaseAlertConfig.warnHours].sort((a, b) => a - b);
    let urgentThreshold = null;
    if (telemetry.status === 'expired' || telemetry.remainingMs <= 0) {
      urgentThreshold = 0;
    } else {
      for (const h of sortedAsc) {
        if (telemetry.remainingHours <= h) {
          urgentThreshold = h;
          break;
        }
      }
    }
    if (urgentThreshold === null) {
      return { checked: true, alertsFired: 0 };
    }
    const epochKey = `${telemetry.minExpiryMoment || 'ts'}:${urgentThreshold}`;
    if (dispatchedLeaseAlerts.has(epochKey)) {
      return { checked: true, alertsFired: 0, alreadyDispatched: true };
    }
    dispatchedLeaseAlerts.add(epochKey);
    // Also mark less-urgent thresholds for this same lease expiry epoch so we never double-alert
    for (const h of sortedAsc) {
      if (h > urgentThreshold) {
        dispatchedLeaseAlerts.add(`${telemetry.minExpiryMoment || 'ts'}:${h}`);
      }
    }

    const clusterId = clusterWebMeta?.clusterId || 'superdex';
    const sevLabel = urgentThreshold === 0 ? 'EXPIRED' : (urgentThreshold <= 12 ? 'CRITICAL' : 'WARNING');
    const evrNote = telemetry.needsMoreEvr && telemetry.evrShortfallFor14d > 0
      ? ` Fund operator wallet ${telemetry.operatorAddress || '(check CLI)'} with +${telemetry.evrShortfallFor14d} EVR (~${telemetry.xahEquivalentFor14dShortfall} XAH) for 14 more days.`
      : '';
    const summary = `[SuperDex Lease ${sevLabel}] Cluster ${clusterId} shuts off in ${telemetry.remainingHours}h (${telemetry.shutoffIso}).${evrNote} Run: npm run lease:extend`;
    pushLog(urgentThreshold <= 12 ? 'error' : 'warn', 'lease-watchdog', summary);
    lastAlertSummary = summary;

    let webhookSent = false;
    let webhookStatusCode = null;
    if (leaseAlertConfig.webhookUrl) {
      try {
        const whRes = await httpClient(leaseAlertConfig.webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            content: summary,
            text: summary,
            event: 'superdex_lease_alert',
            severity: sevLabel.toLowerCase(),
            thresholdHours: urgentThreshold,
            clusterId,
            status: telemetry.status,
            remainingHours: telemetry.remainingHours,
            shutoffIso: telemetry.shutoffIso,
            minExpiryMoment: telemetry.minExpiryMoment,
            operatorAddress: telemetry.operatorAddress,
            needsMoreEvr: telemetry.needsMoreEvr,
            evrShortfallFor14d: telemetry.evrShortfallFor14d,
            xahEquivalentFor14dShortfall: telemetry.xahEquivalentFor14dShortfall,
            extendCommand: telemetry.extendCommand14d,
          }),
          timeoutMs: 8000,
        });
        webhookStatusCode = whRes.statusCode;
        webhookSent = whRes.statusCode >= 200 && whRes.statusCode < 300;
        if (webhookSent) {
          lastAlertDispatchedAtMs = Date.now();
        }
      } catch (err) {
        pushLog('warn', 'lease-watchdog', `Webhook delivery failed: ${err?.message || err}`);
      }
    }
    return {
      checked: true,
      alertsFired: 1,
      thresholdHours: urgentThreshold,
      webhookSent,
      webhookStatusCode,
      summary,
    };
  };

  const leaseWatchdogTimer = setInterval(() => {
    checkAndDispatchLeaseAlerts().catch(() => {});
  }, LEASE_WATCHDOG_INTERVAL_MS);
  if (typeof leaseWatchdogTimer.unref === 'function') leaseWatchdogTimer.unref();

  const buildPublicMeta = () => {
    const liveState = readJsonSafe(stateFile, null);
    const {
      operatorTokenSha256: _drop1,
      operatorToken: _drop2,
      operatorAddress: _drop3,
      ...safeClusterMeta
    } = clusterWebMeta || {};
    const mergedVaults = {
      ...(safeClusterMeta.vaultAddresses || {}),
      ...(liveState?.vaultAddresses || {}),
    };
    const endpoints = Array.isArray(safeClusterMeta.endpoints) ? safeClusterMeta.endpoints : [];
    const nodes = Array.isArray(safeClusterMeta.nodes) ? safeClusterMeta.nodes : [];
    const rawSashiCustomDom =
      sashiVars?.CUSTOM_DOMAIN_ADDRESS && sashiVars.CUSTOM_DOMAIN_ADDRESS !== 'not.available.on.this.node'
        ? String(sashiVars.CUSTOM_DOMAIN_ADDRESS).trim()
        : null;
    const customDomain = safeClusterMeta.customDomain || rawSashiCustomDom || null;
    const publicUrl = safeClusterMeta.publicUrl || (customDomain ? `https://${customDomain}/` : null);
    return {
      name: 'superdex',
      version: safeClusterMeta.version || '0.1.0',
      commitSha: safeClusterMeta.commitSha || null,
      codeHash: safeClusterMeta.codeHash || null,
      repo: safeClusterMeta.repo || 'XRPLNick/superdex',
      branch: safeClusterMeta.branch || 'main',
      mode: safeClusterMeta.mode || 'evernode',
      clusterId: liveState?.clusterId || safeClusterMeta.clusterId || null,
      customDomain,
      publicUrl,
      servedByHost,
      quorumThreshold: Number(safeClusterMeta.quorumThreshold || endpoints.length || 1),
      quorumSize: Number(safeClusterMeta.quorumSize || nodes.length || endpoints.length || 1),
      feeBps: Number(safeClusterMeta.feeBps ?? 25),
      endpoints,
      nodes,
      vaultAddresses: mergedVaults,
      lastRound: liveState?.lastRound ?? null,
      clusterLocked: Boolean(liveState?.clusterLocked),
      hostedOnEvernode: Boolean(safeClusterMeta.hostedOnEvernode !== false && safeClusterMeta.mode === 'evernode'),
      federationEnabled,
      directPassthroughEnabled: Boolean(enableDirectPassthrough),
      passthroughAttesterId,
      passthroughAttesterPublicKeyHex: passthroughPublicKeyHex,
    };
  };

  const extractCandidateToken = (req, parsedUrl) => {
    const auth = String(req.headers.authorization || '');
    if (auth.toLowerCase().startsWith('bearer ')) return { token: auth.slice(7).trim(), source: 'header' };
    if (req.headers['x-operator-token']) return { token: String(req.headers['x-operator-token']).trim(), source: 'header' };
    const qTok = parsedUrl.searchParams.get('token');
    if (qTok) return { token: qTok.trim(), source: 'query' };
    const cookies = parseCookies(req.headers.cookie || '');
    if (cookies[COOKIE_NAME]) return { token: cookies[COOKIE_NAME].trim(), source: 'cookie' };
    return { token: '', source: null };
  };

  const isValidOperatorToken = (candidate) => {
    if (!expectedTokenSha || !candidate) return false;
    return constantTimeHexEqual(sha256Hex(candidate), expectedTokenSha);
  };

  const handleRequest = async (req, res) => {
    try {
      httpRequestsTotal += 1;
      const isTls = Boolean(req.socket && req.socket.encrypted);
      const parsedUrl = new URL(req.url || '/', `${isTls ? 'https' : 'http'}://${req.headers.host || 'localhost'}`);
      const pathname = parsedUrl.pathname;

      // 1. Public cluster metadata & Shared Solver Federation endpoints (strictly zero secrets)
      if (req.method === 'GET' && pathname === '/superdex-meta.json') {
        sendJson(res, 200, buildPublicMeta(), {
          'Access-Control-Allow-Origin': '*',
          'X-SuperDex-Validator': validatorHeaderVal,
        });
        return;
      }

      if (pathname.startsWith('/api/federation/')) {
        const corsHeaders = {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'X-SuperDex-Validator': validatorHeaderVal,
        };
        if (req.method === 'OPTIONS') {
          res.writeHead(204, corsHeaders);
          res.end();
          return;
        }
        if (!federationEnabled) {
          sendJson(res, 404, { ok: false, error: 'federation_disabled' }, corsHeaders);
          return;
        }
        if (req.method === 'GET' && pathname === '/api/federation/rfqs') {
          const pubMeta = buildPublicMeta();
          const liveState = readJsonSafe(stateFile, null);
          const allIntents = sanitizeRfqIntents(liveState?.rfqIntents);
          const openIntents = allIntents.filter((i) => i.status === 'open');
          const lockedIntents = allIntents.filter((i) => i.status === 'locked');
          const solverRegistry = Object.values(liveState?.solverRegistry || {}).filter(Boolean);
          sendJson(res, 200, {
            ok: true,
            clusterId: pubMeta.clusterId,
            codeHash: pubMeta.codeHash,
            quorumThreshold: pubMeta.quorumThreshold,
            quorumSize: pubMeta.quorumSize,
            endpoints: pubMeta.endpoints,
            rfqProtocolFeeBps: pubMeta.feeBps,
            lastRound: pubMeta.lastRound,
            openIntents,
            lockedIntents,
            activeSolvers: pruneActiveSolvers(),
            solverRegistry,
          }, corsHeaders);
          return;
        }
        if (req.method === 'POST' && pathname === '/api/federation/announce') {
          const body = await readJsonBody(req);
          const pubMeta = buildPublicMeta();
          const verified = verifyEd25519Announcement(body, { expectedClusterId: pubMeta.clusterId || null });
          if (!verified.ok) {
            pushLog('warn', 'solver-federation', `Rejected federation solver announcement (${verified.error})`);
            sendJson(res, 400, { ok: false, error: verified.error }, corsHeaders);
            return;
          }
          pruneActiveSolvers();
          if (!federatedSolvers.has(verified.solverId) && federatedSolvers.size >= MAX_FEDERATION_SOLVERS) {
            let oldestKey = null;
            let oldestTs = Infinity;
            for (const [k, v] of federatedSolvers.entries()) {
              if (Number(v.lastSeenMs || 0) < oldestTs) {
                oldestTs = Number(v.lastSeenMs || 0);
                oldestKey = k;
              }
            }
            if (oldestKey) federatedSolvers.delete(oldestKey);
          }
          federatedSolvers.set(verified.solverId, {
            solverId: verified.solverId,
            publicKeyHex: verified.publicKeyHex,
            label: verified.label,
            supportedAssets: verified.supportedAssets,
            venues: verified.venues,
            minEdgeBps: verified.minEdgeBps,
            lastSeenMs: Date.now(),
            verifiedEd25519: true,
          });
          federationAnnouncementsTotal += 1;
          pushLog(
            'info',
            'solver-federation',
            `Verified Ed25519 heartbeat from ${verified.solverId}${verified.label ? ` (${verified.label})` : ''} · assets=${verified.supportedAssets.length} venues=${verified.venues.length}`
          );
          sendJson(res, 200, {
            ok: true,
            solverId: verified.solverId,
            activeSolversCount: federatedSolvers.size,
          }, corsHeaders);
          return;
        }
        if (req.method === 'GET' && pathname === '/api/federation/peers') {
          sendJson(res, 200, { ok: true, peers: [...knownFederationPeers] }, corsHeaders);
          return;
        }
        if (req.method === 'GET' && pathname === '/api/federation/quote-requests') {
          prunePendingQuoteRequests();
          const solverId = String(parsedUrl.searchParams.get('solverId') || '').trim();
          const waitMs = Math.min(5000, Math.max(0, Number(parsedUrl.searchParams.get('waitMs') || 3500)));
          const assetFilterRaw = String(parsedUrl.searchParams.get('assets') || '').trim();
          const assetFilter = assetFilterRaw
            ? new Set(assetFilterRaw.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean))
            : null;

          const collectUnanswered = () => {
            prunePendingQuoteRequests();
            const out = [];
            for (const rec of pendingQuoteRequests.values()) {
              if (rec.closed) continue;
              if (solverId && rec.responses.has(solverId)) continue;
              if (assetFilter && (!assetFilter.has(rec.inputAsset) || !assetFilter.has(rec.outputAsset))) continue;
              out.push({
                requestId: rec.requestId,
                clusterId: rec.clusterId,
                inputAsset: rec.inputAsset,
                outputAsset: rec.outputAsset,
                amountInAtomic: rec.amountInAtomic,
                activateXahAccount: rec.activateXahAccount,
                createdAtMs: rec.createdAtMs,
                expiresAtMs: rec.expiresAtMs,
              });
            }
            return out;
          };

          const immediate = collectUnanswered();
          if (immediate.length > 0 || waitMs <= 0) {
            sendJson(res, 200, { ok: true, requests: immediate }, corsHeaders);
            return;
          }

          if (quotePollWaiters.size >= 128) {
            sendJson(res, 429, { ok: false, error: 'too_many_poll_waiters' }, corsHeaders);
            return;
          }
          await new Promise((resolve) => {
            let done = false;
            const finish = () => {
              if (done) return;
              done = true;
              clearTimeout(timer);
              quotePollWaiters.delete(waiter);
              req.off('close', finish);
              resolve();
            };
            const waiter = {
              solverId,
              wake() {
                if (collectUnanswered().length > 0) finish();
              },
              abort: finish,
            };
            const timer = setTimeout(finish, waitMs);
            if (typeof timer.unref === 'function') timer.unref();
            quotePollWaiters.add(waiter);
            req.on('close', finish);
          });

          if (!res.writableEnded) {
            sendJson(res, 200, { ok: true, requests: collectUnanswered() }, corsHeaders);
          }
          return;
        }
        if (req.method === 'POST' && pathname === '/api/federation/quote-response') {
          prunePendingQuoteRequests();
          const body = await readJsonBody(req);
          const requestId = String(body?.requestId || '').trim();
          const quote = body?.quote || null;
          const rec = pendingQuoteRequests.get(requestId);
          if (!rec || rec.closed || Date.now() > rec.expiresAtMs) {
            sendJson(res, 404, { ok: false, error: 'unknown_or_expired_request' }, corsHeaders);
            return;
          }
          const pubMeta = buildPublicMeta();
          const verified = verifyEd25519ExecutableQuote(quote, {
            expectedClusterId: pubMeta.clusterId || null,
            expectedInputAsset: rec.inputAsset,
            expectedOutputAsset: rec.outputAsset,
            expectedAmountInAtomic: rec.amountInAtomic,
            expectedActivateXahAccount: rec.activateXahAccount,
            minRemainingTtlMs: 3000,
          });
          if (!verified.ok) {
            pushLog('warn', 'solver-federation', `Rejected executable solver quote (${verified.error})`);
            sendJson(res, 400, { ok: false, error: verified.error }, corsHeaders);
            return;
          }
          const extMode = String(quote?.executionMode || 'rfq_vault').trim();
          if (extMode !== 'rfq_vault' && extMode !== 'rfq_bonded_inbound') {
            pushLog('warn', 'solver-federation', `Blocked external solver quote mode (${extMode})`);
            sendJson(res, 400, { ok: false, error: 'external_solver_mode_forbidden' }, corsHeaders);
            return;
          }
          const sanitizedQuote = { ...quote };
          delete sanitizedQuote.lifiTransactionRequest;
          delete sanitizedQuote.dexQuote;
          delete sanitizedQuote.skipRoute;
          const liveStateForBond = readJsonSafe(stateFile, null);
          const reqBond = (() => {
            try { return BigInt(clusterWebMeta?.rfqSolverBondAtomic || '0'); } catch { return 0n; }
          })();
          if (extMode === 'rfq_bonded_inbound' && reqBond > 0n && liveStateForBond?.balances) {
            const bondAsset = String(clusterWebMeta?.rfqSolverBondAsset || rec.outputAsset || 'EVR').toUpperCase();
            const solverBal = (() => {
              try { return BigInt(liveStateForBond.balances?.[verified.solverId]?.[bondAsset] || '0'); } catch { return 0n; }
            })();
            if (solverBal < reqBond) {
              sendJson(res, 400, { ok: false, error: 'insufficient_solver_bond' }, corsHeaders);
              return;
            }
          }
          if (!rec.responses.has(verified.solverId) && rec.responses.size >= 64) {
            const isRegistered = federatedSolvers.has(verified.solverId);
            if (!isRegistered) {
              sendJson(res, 429, { ok: false, error: 'quote_response_cap_reached' }, corsHeaders);
              return;
            }
            for (const existingId of rec.responses.keys()) {
              if (!federatedSolvers.has(existingId)) {
                rec.responses.delete(existingId);
                break;
              }
            }
            if (rec.responses.size >= 64) {
              sendJson(res, 429, { ok: false, error: 'quote_response_cap_reached' }, corsHeaders);
              return;
            }
          }
          rec.responses.set(verified.solverId, sanitizedQuote);
          if (federatedSolvers.has(verified.solverId)) {
            federatedSolvers.get(verified.solverId).lastSeenMs = Date.now();
          }
          if (rec.expectedSolvers > 0 && rec.responses.size >= rec.expectedSolvers && typeof rec.earlyResolve === 'function') {
            rec.earlyResolve();
          }
          sendJson(res, 200, {
            ok: true,
            requestId,
            quoteId: verified.quoteId,
            solverId: verified.solverId,
          }, corsHeaders);
          return;
        }
        if (req.method === 'POST' && pathname === '/api/federation/quote') {
          prunePendingQuoteRequests();
          const body = await readJsonBody(req);
          const inputAsset = String(body?.inputAsset || '').trim().toUpperCase();
          const outputAsset = String(body?.outputAsset || '').trim().toUpperCase();
          if (!ASSET_DECIMALS[inputAsset] || !ASSET_DECIMALS[outputAsset] || inputAsset === outputAsset) {
            sendJson(res, 400, { ok: false, error: 'unsupported_asset_pair' }, corsHeaders);
            return;
          }
          let amtInBig;
          try {
            amtInBig = BigInt(body?.amountInAtomic ?? body?.amountIn ?? '0');
          } catch {
            sendJson(res, 400, { ok: false, error: 'invalid_amount_in' }, corsHeaders);
            return;
          }
          if (amtInBig <= 0n) {
            sendJson(res, 400, { ok: false, error: 'non_positive_amount_in' }, corsHeaders);
            return;
          }
          const activateXahAccount = Boolean(body?.activateXahAccount && outputAsset === 'EVR');
          const isDry = body?.dry !== false;
          const destAddr = body?.destAddr ? String(body.destAddr).trim() : null;
          const refundAddr = body?.refundAddr ? String(body.refundAddr).trim() : null;
          const preferredRoute = Array.isArray(body?.preferredRoute) ? body.preferredRoute : null;
          const intermediateRefundAddrs = body?.intermediateRefundAddrs && typeof body.intermediateRefundAddrs === 'object'
            ? body.intermediateRefundAddrs
            : null;
          const slippageBps = Math.max(10, Math.min(2000, Number(body?.slippageBps || 100)));
          const preferredExecutionMode = body?.preferredExecutionMode ? String(body.preferredExecutionMode).trim() : null;
          const pubMeta = buildPublicMeta();
          const zeroFeeEvrPromo = outputAsset === 'EVR' || outputAsset === 'XAH';
          const effectiveFeeBps = zeroFeeEvrPromo ? 0 : Number(pubMeta.feeBps ?? 25);
          const requestId = `qreq_${Date.now().toString(36)}_${crypto.randomBytes(6).toString('hex')}`;

          // Fast path: Live dry=false pass-through deposit allocation (1-hop OR backward-chained multi-hop)
          if (!isDry && preferredExecutionMode === 'passthrough_upstream') {
            if (!enableDirectPassthrough) {
              sendJson(res, 200, {
                ok: true,
                requestId,
                executable: false,
                bestSolverQuote: null,
                allSolverQuotes: [],
                solverQuotesCount: 0,
                activeSolversCount: 0,
                liveMarketQuote: null,
                reason: 'direct_passthrough_disabled',
              }, corsHeaders);
              return;
            }
            const ptLive = await quoteMultiHopPassthroughFromDaemon({
              inputAsset,
              outputAsset,
              amountInAtomic: amtInBig.toString(),
              slippageBps,
              activateXahAccount,
              dry: false,
              destAddr,
              refundAddr,
              preferredRoute,
              intermediateRefundAddrs,
              httpClient,
              xahauRpcUrls,
              xrplRpcUrls,
              stellarHorizonUrls,
              near1ClickBaseUrl,
              thornodeBaseUrl,
              thornodeFallbackUrl,
              mayaBaseUrl,
              relayBaseUrl,
              rubicBaseUrl,
              changeNowBaseUrl,
              changeNowApiKey,
              jupiterBaseUrl,
              lifiBaseUrl,
              kyberBaseUrl,
              veloraBaseUrl,
              openOceanBaseUrl,
              vestigeBaseUrl,
              minswapBaseUrl,
              skipGoBaseUrl,
              chainflipMcpUrl,
              timeoutMs: Math.min(9000, Math.max(2500, Number(body?.timeoutMs || 6500))),
            }).catch((err) => ({ ok: false, error: err?.message || 'passthrough_live_failed' }));

            if (!ptLive?.ok || !ptLive.best) {
              sendJson(res, 200, {
                ok: true,
                requestId,
                executable: false,
                bestSolverQuote: null,
                allSolverQuotes: [],
                solverQuotesCount: 0,
                activeSolversCount: 0,
                liveMarketQuote: null,
                reason: ptLive?.error || 'passthrough_quote_unavailable',
              }, corsHeaders);
              return;
            }
            const signedAllPt = (Array.isArray(ptLive.candidates) && ptLive.candidates.length > 0 ? ptLive.candidates : [ptLive.best])
              .filter((c) => c && BigInt(c.guaranteedOutAtomic || 0n) > 0n)
              .map((cand) => signDaemonExecutableQuote({
                clusterId: pubMeta.clusterId || null,
                inputAsset,
                outputAsset,
                amountInAtomic: amtInBig.toString(),
                guaranteedOutAtomic: cand.guaranteedOutAtomic.toString(),
                activateXahAccount,
                venue: cand.venue,
                subVenue: cand.subVenue || null,
                chainId: cand.chainId ?? null,
                bridgeTool: cand.bridgeTool || null,
                fromChainId: cand.fromChainId || null,
                toChainId: cand.toChainId || null,
                approvalAddress: cand.approvalAddress || null,
                route: cand.route,
                hopCount: cand.hopCount ?? Math.max(1, (Array.isArray(cand.route) ? cand.route.length : 2) - 1),
                legs: cand.legs || null,
                chainedMultiHop: Boolean(cand.chainedMultiHop),
                chainedDestAddr: cand.chainedDestAddr || null,
                chainedXrplCrossCurrency: cand.chainedXrplCrossCurrency || null,
                chainedStellarPathPayment: Boolean(cand.chainedStellarPathPayment),
                executionMode: cand.executionMode,
                depositAddress: cand.depositAddress || null,
                depositMemo: cand.depositMemo || null,
                boundDestAddr: cand.boundDestAddr || null,
                boundRefundAddr: cand.boundRefundAddr || null,
                jupiterQuote: cand.jupiterQuote || null,
                stellarPath: cand.stellarPath || null,
                dexQuote: cand.dexQuote || null,
                vestigeQuote: cand.vestigeQuote || null,
                minswapEstimate: cand.minswapEstimate || null,
                lifiTransactionRequest: cand.lifiTransactionRequest || null,
                skipRoute: cand.skipRoute || null,
                relayRequestId: cand.relayRequestId || null,
                rubicExchangeId: cand.rubicExchangeId || null,
                ttlMs: 90_000,
              }));
            const signedPt = signedAllPt[0];
            if (outputAsset === 'EVR') {
              daemonEvrFlywheel.quotesServedForEvr += 1;
              daemonEvrFlywheel.passthroughEvrNotifications += 1;
            } else if (outputAsset === 'XAH') {
              daemonEvrFlywheel.quotesServedForXah += 1;
              daemonEvrFlywheel.passthroughEvrNotifications += 1;
            }
            if (activateXahAccount && outputAsset === 'EVR') {
              daemonEvrFlywheel.remitActivationQuotesServed += 1;
            }
            sendJson(res, 200, {
              ok: true,
              requestId,
              executable: true,
              executionMode: signedPt.executionMode,
              bestSolverQuote: signedPt,
              allSolverQuotes: signedAllPt,
              solverQuotesCount: signedAllPt.length,
              activeSolversCount: 0,
              liveMarketQuote: null,
              protocolFeeBpsApplied: effectiveFeeBps,
              zeroFeeEvrPromo,
              reason: null,
            }, corsHeaders);
            return;
          }

          const activeSolvers = pruneActiveSolvers().filter((s) => {
            if (!Array.isArray(s.supportedAssets) || s.supportedAssets.length === 0) return true;
            return s.supportedAssets.includes(inputAsset) && s.supportedAssets.includes(outputAsset);
          });
          const pollingSolverIds = new Set(
            [...quotePollWaiters].map((w) => w.solverId).filter(Boolean)
          );
          const expectedSolvers = Math.max(activeSolvers.length, pollingSolverIds.size);
          const waitBudgetMs = expectedSolvers > 0
            ? Math.min(2500, Math.max(150, Number(body?.timeoutMs || 1400)))
            : 120;

          while (pendingQuoteRequests.size >= MAX_PENDING_QUOTE_REQUESTS) {
            const oldestId = pendingQuoteRequests.keys().next().value;
            if (oldestId) pendingQuoteRequests.delete(oldestId);
            else break;
          }

          let earlyResolveFn = null;
          const waitPromise = new Promise((resolve) => {
            let resolved = false;
            const finish = () => {
              if (resolved) return;
              resolved = true;
              clearTimeout(timer);
              resolve();
            };
            earlyResolveFn = finish;
            const timer = setTimeout(finish, waitBudgetMs);
            if (typeof timer.unref === 'function') timer.unref();
          });

          const rec = {
            requestId,
            clusterId: pubMeta.clusterId || null,
            inputAsset,
            outputAsset,
            amountInAtomic: amtInBig.toString(),
            activateXahAccount,
            createdAtMs: Date.now(),
            expiresAtMs: Date.now() + QUOTE_REQ_TTL_MS,
            expectedSolvers: expectedSolvers > 0 ? expectedSolvers : 1,
            responses: new Map(),
            closed: false,
            earlyResolve: earlyResolveFn,
          };
          pendingQuoteRequests.set(requestId, rec);
          notifyQuotePollWaiters();

          const liveMarketPromise = quoteLiveOrderbooksFromDaemon({
            inputAsset,
            outputAsset,
            amountInAtomic: amtInBig.toString(),
            feeBps: effectiveFeeBps,
            activateXahAccount,
            httpClient,
            xahauRpcUrls,
            xrplRpcUrls,
          }).catch(() => null);

          const ptInnerMs = Math.min(5500, Math.max(1000, Number(body?.timeoutMs || 3800)));
          const passthroughPromise = enableDirectPassthrough
            ? quoteMultiHopPassthroughFromDaemon({
                inputAsset,
                outputAsset,
                amountInAtomic: amtInBig.toString(),
                slippageBps,
                activateXahAccount,
                dry: isDry,
                destAddr,
                refundAddr,
                preferredRoute,
                intermediateRefundAddrs,
                httpClient,
                xahauRpcUrls,
                xrplRpcUrls,
                stellarHorizonUrls,
                near1ClickBaseUrl,
                thornodeBaseUrl,
                thornodeFallbackUrl,
                mayaBaseUrl,
                relayBaseUrl,
                rubicBaseUrl,
                changeNowBaseUrl,
                changeNowApiKey,
                jupiterBaseUrl,
                lifiBaseUrl,
                kyberBaseUrl,
                veloraBaseUrl,
                openOceanBaseUrl,
                vestigeBaseUrl,
                minswapBaseUrl,
                skipGoBaseUrl,
                chainflipMcpUrl,
                timeoutMs: ptInnerMs,
              }).catch(() => null)
            : Promise.resolve(null);

          await waitPromise;
          rec.closed = true;
          pendingQuoteRequests.delete(requestId);

          const rfqQuotes = [...rec.responses.values()];
          const ptWaitMs = rfqQuotes.length > 0 ? 450 : (ptInnerMs + 350);
          const [liveMarketQuote, passthroughRes] = await Promise.all([
            Promise.race([
              liveMarketPromise,
              new Promise((r) => {
                const t = setTimeout(() => r(null), 900);
                if (typeof t.unref === 'function') t.unref();
              }),
            ]),
            Promise.race([
              passthroughPromise,
              new Promise((r) => {
                const t = setTimeout(() => r(null), ptWaitMs);
                if (typeof t.unref === 'function') t.unref();
              }),
            ]),
          ]);

          const combinedQuotes = [...rfqQuotes];
          if (passthroughRes?.ok) {
            const ptCands = Array.isArray(passthroughRes.candidates) && passthroughRes.candidates.length > 0
              ? passthroughRes.candidates
              : (passthroughRes.best ? [passthroughRes.best] : []);
            for (const cand of ptCands) {
              if (!cand || BigInt(cand.guaranteedOutAtomic || 0n) <= 0n) continue;
              const signedPt = signDaemonExecutableQuote({
                clusterId: pubMeta.clusterId || null,
                inputAsset,
                outputAsset,
                amountInAtomic: amtInBig.toString(),
                guaranteedOutAtomic: cand.guaranteedOutAtomic.toString(),
                activateXahAccount,
                venue: cand.venue,
                subVenue: cand.subVenue || null,
                chainId: cand.chainId ?? null,
                bridgeTool: cand.bridgeTool || null,
                fromChainId: cand.fromChainId || null,
                toChainId: cand.toChainId || null,
                approvalAddress: cand.approvalAddress || null,
                route: cand.route,
                hopCount: cand.hopCount ?? Math.max(1, (Array.isArray(cand.route) ? cand.route.length : 2) - 1),
                legs: cand.legs || null,
                chainedMultiHop: Boolean(cand.chainedMultiHop),
                chainedDestAddr: cand.chainedDestAddr || null,
                chainedXrplCrossCurrency: cand.chainedXrplCrossCurrency || null,
                chainedStellarPathPayment: Boolean(cand.chainedStellarPathPayment),
                executionMode: cand.executionMode,
                depositAddress: cand.depositAddress || null,
                depositMemo: cand.depositMemo || null,
                boundDestAddr: cand.boundDestAddr || null,
                boundRefundAddr: cand.boundRefundAddr || null,
                jupiterQuote: cand.jupiterQuote || null,
                stellarPath: cand.stellarPath || null,
                dexQuote: cand.dexQuote || null,
                vestigeQuote: cand.vestigeQuote || null,
                minswapEstimate: cand.minswapEstimate || null,
                lifiTransactionRequest: cand.lifiTransactionRequest || null,
                skipRoute: cand.skipRoute || null,
                relayRequestId: cand.relayRequestId || null,
                rubicExchangeId: cand.rubicExchangeId || null,
                ttlMs: 45_000,
              });
              combinedQuotes.push(signedPt);
            }
          }

          // 3-Way Bidirectional Composite Multi-Hop Routing:
          //   1. Forward Composite: Passthrough 1..2 Hops [in -> Pivot] -> Federated Solver [Pivot -> out]
          //   2. Reverse Composite: Federated Solver [in -> Pivot] -> Passthrough 1..2 Hops [Pivot -> out]
          //   3. Solver-to-Solver : Federated Solver A [in -> Pivot] -> Federated Solver B [Pivot -> out]
          const allActiveSolvers = pruneActiveSolvers();
          const hasSolverPool = allActiveSolvers.length > 0 || pollingSolverIds.size > 0;
          const dispatchInternalSolverSubQuote = async ({
            subInAsset,
            subOutAsset,
            subAmtInAtomic,
            subActivateXah = false,
            subTimeoutMs = 1400,
          }) => {
            const subReqId = `qsub_${Date.now().toString(36)}_${crypto.randomBytes(5).toString('hex')}`;
            let subResolveFn = null;
            const subWait = new Promise((resolve) => {
              let done = false;
              const finish = () => { if (!done) { done = true; clearTimeout(t); resolve(); } };
              subResolveFn = finish;
              const t = setTimeout(finish, Math.min(1800, Math.max(300, Number(subTimeoutMs || 1400))));
              if (typeof t.unref === 'function') t.unref();
            });
            const matchingSolvers = allActiveSolvers.filter((s) =>
              !Array.isArray(s.supportedAssets) ||
              s.supportedAssets.length === 0 ||
              (s.supportedAssets.includes(subInAsset) && s.supportedAssets.includes(subOutAsset))
            );
            const subRec = {
              requestId: subReqId,
              clusterId: pubMeta.clusterId || null,
              inputAsset: subInAsset,
              outputAsset: subOutAsset,
              amountInAtomic: BigInt(subAmtInAtomic).toString(),
              activateXahAccount: Boolean(subActivateXah && subOutAsset === 'EVR'),
              createdAtMs: Date.now(),
              expiresAtMs: Date.now() + QUOTE_REQ_TTL_MS,
              expectedSolvers: Math.max(1, matchingSolvers.length, pollingSolverIds.size),
              responses: new Map(),
              closed: false,
              earlyResolve: subResolveFn,
            };
            pendingQuoteRequests.set(subReqId, subRec);
            notifyQuotePollWaiters();
            await subWait;
            subRec.closed = true;
            pendingQuoteRequests.delete(subReqId);
            return [...subRec.responses.values()].sort((a, b) => {
              const ba = BigInt(a.guaranteedOutAtomic);
              const bb = BigInt(b.guaranteedOutAtomic);
              return bb > ba ? 1 : bb < ba ? -1 : 0;
            });
          };

          const passthroughSharedOpts = {
            slippageBps,
            dry: true,
            httpClient,
            xahauRpcUrls,
            xrplRpcUrls,
            stellarHorizonUrls,
            near1ClickBaseUrl,
            thornodeBaseUrl,
            thornodeFallbackUrl,
            mayaBaseUrl,
            relayBaseUrl,
            rubicBaseUrl,
            changeNowBaseUrl,
            changeNowApiKey,
            jupiterBaseUrl,
            lifiBaseUrl,
            kyberBaseUrl,
            veloraBaseUrl,
            openOceanBaseUrl,
            vestigeBaseUrl,
            minswapBaseUrl,
            skipGoBaseUrl,
            chainflipMcpUrl,
            timeoutMs: 2500,
          };

          if (combinedQuotes.length === 0 && hasSolverPool) {
            const VAULT_BRIDGE_PIVOTS = ['SOL', 'USDC_SOL', 'XRP', 'XLM', 'ETH', 'ADA', 'LTC', 'BTC', 'SUI', 'DOT', 'KAS', 'IOTA'];
            const subTimeoutMs = Math.min(1800, Math.max(400, Number(body?.timeoutMs || 1400)));

            // 1. Forward Composite: Passthrough [inputAsset -> Pivot] -> Federated Solver [Pivot -> outputAsset]
            if (enableDirectPassthrough) {
              const outputSolvers = allActiveSolvers.filter(
                (s) => !Array.isArray(s.supportedAssets) || s.supportedAssets.length === 0 || s.supportedAssets.includes(outputAsset)
              );
              const fwdPivots = VAULT_BRIDGE_PIVOTS.filter((p) => {
                if (p === inputAsset || p === outputAsset) return false;
                if (outputSolvers.length === 0) return true;
                return outputSolvers.some((s) => !Array.isArray(s.supportedAssets) || s.supportedAssets.length === 0 || s.supportedAssets.includes(p));
              });
              for (const pivotAsset of fwdPivots.slice(0, 4)) {
                const hop1Res = await quoteMultiHopPassthroughFromDaemon({
                  ...passthroughSharedOpts,
                  inputAsset,
                  outputAsset: pivotAsset,
                  amountInAtomic: amtInBig.toString(),
                }).catch(() => null);
                if (!hop1Res?.ok || !hop1Res.best) continue;
                const netPivotIn = deductIntermediateChainBuffer(pivotAsset, hop1Res.best.guaranteedOutAtomic, {
                  isSingleTxChained: false,
                  slippageBps,
                });
                if (netPivotIn <= 0n) continue;
                const subQuotes = await dispatchInternalSolverSubQuote({
                  subInAsset: pivotAsset,
                  subOutAsset: outputAsset,
                  subAmtInAtomic: netPivotIn,
                  subActivateXah: activateXahAccount,
                  subTimeoutMs,
                });
                if (subQuotes.length === 0) continue;

                const bestSub = subQuotes[0];
                const solverMode = bestSub.executionMode === 'rfq_bonded_inbound' ? 'rfq_bonded_inbound' : 'rfq_vault';
                const hop1Best = hop1Res.best;
                const hop1Legs = Array.isArray(hop1Best.legs) && hop1Best.legs.length > 0
                  ? hop1Best.legs
                  : [{
                      hopIndex: 0,
                      venue: hop1Best.venue,
                      venueLabel: hop1Best.venueLabel || hop1Best.venue,
                      executionMode: hop1Best.executionMode || 'passthrough_upstream',
                      inputAsset,
                      outputAsset: pivotAsset,
                      amountInAtomic: amtInBig.toString(),
                      guaranteedOutAtomic: BigInt(hop1Best.guaranteedOutAtomic).toString(),
                    }];
                const compLegs = [
                  ...hop1Legs,
                  {
                    hopIndex: hop1Legs.length,
                    venue: solverMode,
                    venueLabel: `Federated Solver ${bestSub.solverId}`,
                    executionMode: solverMode,
                    solverId: bestSub.solverId,
                    inputAsset: pivotAsset,
                    outputAsset,
                    amountInAtomic: netPivotIn.toString(),
                    guaranteedOutAtomic: bestSub.guaranteedOutAtomic,
                    solverQuote: bestSub,
                  },
                ];
                const hop1Route = Array.isArray(hop1Best.route) && hop1Best.route.length >= 2 ? hop1Best.route : [inputAsset, pivotAsset];
                const compRoute = [...hop1Route, outputAsset];
                const signedComp = signDaemonExecutableQuote({
                  clusterId: pubMeta.clusterId || null,
                  inputAsset,
                  outputAsset,
                  amountInAtomic: amtInBig.toString(),
                  guaranteedOutAtomic: bestSub.guaranteedOutAtomic,
                  activateXahAccount,
                  venue: `${hop1Best.venue}+${solverMode}`,
                  route: compRoute,
                  hopCount: compLegs.length,
                  legs: compLegs,
                  executionMode: 'multihop_auto_relay',
                  subVenue: hop1Best.subVenue || null,
                  chainId: hop1Best.chainId ?? null,
                  bridgeTool: hop1Best.bridgeTool || null,
                  fromChainId: hop1Best.fromChainId || null,
                  toChainId: hop1Best.toChainId || null,
                  approvalAddress: hop1Best.approvalAddress || null,
                  stellarPath: hop1Best.stellarPath || null,
                  dexQuote: hop1Best.dexQuote || null,
                  jupiterQuote: hop1Best.jupiterQuote || null,
                  vestigeQuote: hop1Best.vestigeQuote || null,
                  minswapEstimate: hop1Best.minswapEstimate || null,
                  lifiTransactionRequest: hop1Best.lifiTransactionRequest || null,
                  skipRoute: hop1Best.skipRoute || null,
                  relayRequestId: hop1Best.relayRequestId || null,
                  rubicExchangeId: hop1Best.rubicExchangeId || null,
                  ttlMs: 45_000,
                });
                combinedQuotes.push(signedComp);
                break;
              }
            }

            // 2. Reverse Composite: Federated Solver [inputAsset -> Pivot] -> Passthrough [Pivot -> outputAsset]
            if (combinedQuotes.length === 0 && enableDirectPassthrough) {
              const inputSolvers = allActiveSolvers.filter(
                (s) => !Array.isArray(s.supportedAssets) || s.supportedAssets.length === 0 || s.supportedAssets.includes(inputAsset)
              );
              const revPivots = VAULT_BRIDGE_PIVOTS.filter((p) => {
                if (p === inputAsset || p === outputAsset) return false;
                if (inputSolvers.length === 0) return true;
                return inputSolvers.some((s) => !Array.isArray(s.supportedAssets) || s.supportedAssets.length === 0 || s.supportedAssets.includes(p));
              });
              for (const pivotAsset of revPivots.slice(0, 4)) {
                const subQuotes = await dispatchInternalSolverSubQuote({
                  subInAsset: inputAsset,
                  subOutAsset: pivotAsset,
                  subAmtInAtomic: amtInBig,
                  subActivateXah: false,
                  subTimeoutMs,
                });
                if (subQuotes.length === 0) continue;
                const bestSub = subQuotes[0];
                const netPivotIn = deductIntermediateChainBuffer(pivotAsset, bestSub.guaranteedOutAtomic, {
                  isSingleTxChained: false,
                  slippageBps,
                });
                if (netPivotIn <= 0n) continue;
                const hop2Res = await quoteMultiHopPassthroughFromDaemon({
                  ...passthroughSharedOpts,
                  inputAsset: pivotAsset,
                  outputAsset,
                  amountInAtomic: netPivotIn.toString(),
                }).catch(() => null);
                if (!hop2Res?.ok || !hop2Res.best) continue;

                const solverMode = bestSub.executionMode === 'rfq_bonded_inbound' ? 'rfq_bonded_inbound' : 'rfq_vault';
                const hop2Best = hop2Res.best;
                const hop2Legs = Array.isArray(hop2Best.legs) && hop2Best.legs.length > 0
                  ? hop2Best.legs.map((l, idx) => ({ ...l, hopIndex: idx + 1 }))
                  : [{
                      hopIndex: 1,
                      venue: hop2Best.venue,
                      venueLabel: hop2Best.venueLabel || hop2Best.venue,
                      executionMode: hop2Best.executionMode || 'passthrough_upstream',
                      inputAsset: pivotAsset,
                      outputAsset,
                      amountInAtomic: netPivotIn.toString(),
                      guaranteedOutAtomic: BigInt(hop2Best.guaranteedOutAtomic).toString(),
                    }];
                const compLegs = [
                  {
                    hopIndex: 0,
                    venue: solverMode,
                    venueLabel: `Federated Solver ${bestSub.solverId}`,
                    executionMode: solverMode,
                    solverId: bestSub.solverId,
                    inputAsset,
                    outputAsset: pivotAsset,
                    amountInAtomic: amtInBig.toString(),
                    guaranteedOutAtomic: bestSub.guaranteedOutAtomic,
                    ...(bestSub.depositAddress ? { depositAddress: bestSub.depositAddress } : {}),
                    ...(bestSub.depositMemo ? { depositMemo: bestSub.depositMemo } : {}),
                    solverQuote: bestSub,
                  },
                  ...hop2Legs,
                ];
                const hop2Route = Array.isArray(hop2Best.route) && hop2Best.route.length >= 2 ? hop2Best.route : [pivotAsset, outputAsset];
                const compRoute = [inputAsset, ...hop2Route];
                const signedRev = signDaemonExecutableQuote({
                  clusterId: pubMeta.clusterId || null,
                  inputAsset,
                  outputAsset,
                  amountInAtomic: amtInBig.toString(),
                  guaranteedOutAtomic: BigInt(hop2Best.guaranteedOutAtomic).toString(),
                  activateXahAccount,
                  venue: `${solverMode}+${hop2Best.venue}`,
                  route: compRoute,
                  hopCount: compLegs.length,
                  legs: compLegs,
                  executionMode: 'multihop_auto_relay',
                  compositeReverseSolverMultiHop: true,
                  ttlMs: 45_000,
                });
                combinedQuotes.push(signedRev);
                break;
              }
            }

            // 3. Solver-to-Solver Composite: Solver A [inputAsset -> Pivot] -> Solver B [Pivot -> outputAsset]
            if (combinedQuotes.length === 0) {
              const s2sPivots = ['XRP', 'SOL', 'USDC_SOL', 'BTC', 'XAH'].filter((p) => p !== inputAsset && p !== outputAsset);
              for (const pivotAsset of s2sPivots) {
                const legAQuotes = await dispatchInternalSolverSubQuote({
                  subInAsset: inputAsset,
                  subOutAsset: pivotAsset,
                  subAmtInAtomic: amtInBig,
                  subActivateXah: false,
                  subTimeoutMs: Math.min(1200, subTimeoutMs),
                });
                if (legAQuotes.length === 0) continue;
                const bestA = legAQuotes[0];
                const netPivotIn = deductIntermediateChainBuffer(pivotAsset, bestA.guaranteedOutAtomic, {
                  isSingleTxChained: false,
                  slippageBps,
                });
                if (netPivotIn <= 0n) continue;
                const legBQuotes = await dispatchInternalSolverSubQuote({
                  subInAsset: pivotAsset,
                  subOutAsset: outputAsset,
                  subAmtInAtomic: netPivotIn,
                  subActivateXah: activateXahAccount,
                  subTimeoutMs: Math.min(1200, subTimeoutMs),
                });
                if (legBQuotes.length === 0) continue;
                const bestB = legBQuotes[0];
                const modeA = bestA.executionMode === 'rfq_bonded_inbound' ? 'rfq_bonded_inbound' : 'rfq_vault';
                const modeB = bestB.executionMode === 'rfq_bonded_inbound' ? 'rfq_bonded_inbound' : 'rfq_vault';
                const compLegs = [
                  {
                    hopIndex: 0,
                    venue: modeA,
                    venueLabel: `Federated Solver ${bestA.solverId}`,
                    executionMode: modeA,
                    solverId: bestA.solverId,
                    inputAsset,
                    outputAsset: pivotAsset,
                    amountInAtomic: amtInBig.toString(),
                    guaranteedOutAtomic: bestA.guaranteedOutAtomic,
                    ...(bestA.depositAddress ? { depositAddress: bestA.depositAddress } : {}),
                    ...(bestA.depositMemo ? { depositMemo: bestA.depositMemo } : {}),
                    solverQuote: bestA,
                  },
                  {
                    hopIndex: 1,
                    venue: modeB,
                    venueLabel: `Federated Solver ${bestB.solverId}`,
                    executionMode: modeB,
                    solverId: bestB.solverId,
                    inputAsset: pivotAsset,
                    outputAsset,
                    amountInAtomic: netPivotIn.toString(),
                    guaranteedOutAtomic: bestB.guaranteedOutAtomic,
                    ...(bestB.depositAddress ? { depositAddress: bestB.depositAddress } : {}),
                    ...(bestB.depositMemo ? { depositMemo: bestB.depositMemo } : {}),
                    solverQuote: bestB,
                  },
                ];
                const signedS2S = signDaemonExecutableQuote({
                  clusterId: pubMeta.clusterId || null,
                  inputAsset,
                  outputAsset,
                  amountInAtomic: amtInBig.toString(),
                  guaranteedOutAtomic: bestB.guaranteedOutAtomic,
                  activateXahAccount,
                  venue: `${modeA}+${modeB}`,
                  route: [inputAsset, pivotAsset, outputAsset],
                  hopCount: 2,
                  legs: compLegs,
                  executionMode: 'multihop_auto_relay',
                  compositeReverseSolverMultiHop: true,
                  compositeSolverToSolver: true,
                  ttlMs: 45_000,
                });
                combinedQuotes.push(signedS2S);
                break;
              }
            }
          }

          combinedQuotes.sort((a, b) => {
            const ba = BigInt(a.guaranteedOutAtomic);
            const bb = BigInt(b.guaranteedOutAtomic);
            if (bb !== ba) return bb > ba ? 1 : -1;
            const aRfq = !a.executionMode || a.executionMode === 'rfq_vault' ? 1 : 0;
            const bRfq = !b.executionMode || b.executionMode === 'rfq_vault' ? 1 : 0;
            return bRfq - aRfq;
          });
          const bestSolverQuote = combinedQuotes[0] || null;
          if (bestSolverQuote) {
            if (outputAsset === 'EVR') daemonEvrFlywheel.quotesServedForEvr += 1;
            else if (outputAsset === 'XAH') daemonEvrFlywheel.quotesServedForXah += 1;
            if (activateXahAccount && outputAsset === 'EVR') daemonEvrFlywheel.remitActivationQuotesServed += 1;
          }

          sendJson(res, 200, {
            ok: true,
            requestId,
            executable: Boolean(bestSolverQuote),
            executionMode: bestSolverQuote ? (bestSolverQuote.executionMode || 'rfq_vault') : null,
            bestSolverQuote,
            allSolverQuotes: combinedQuotes,
            solverQuotesCount: combinedQuotes.length,
            activeSolversCount: Math.max(activeSolvers.length, pollingSolverIds.size),
            liveMarketQuote: liveMarketQuote && liveMarketQuote.ok ? liveMarketQuote : null,
            protocolFeeBpsApplied: effectiveFeeBps,
            zeroFeeEvrPromo,
            reason: bestSolverQuote ? null : 'no_active_solver_quote',
          }, corsHeaders);
          return;
        }
        if (req.method === 'GET' && pathname === '/api/federation/passthrough-status') {
          const venue = String(parsedUrl.searchParams.get('venue') || '').trim().toLowerCase();
          const depositAddress = String(parsedUrl.searchParams.get('depositAddress') || '').trim();
          const txid = String(parsedUrl.searchParams.get('txid') || '').trim();
          if (venue === 'near_intents_1click') {
            if (!depositAddress) {
              sendJson(res, 400, { ok: false, error: 'missing_deposit_address' }, corsHeaders);
              return;
            }
            const base = String(near1ClickBaseUrl || NEAR_1CLICK_BASE_URL).replace(/\/+$/, '');
            const stRes = await httpClient(
              `${base}/v0/status?depositAddress=${encodeURIComponent(depositAddress)}`,
              { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 8000 }
            );
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 502, { ok: false, error: `1click_status_http_${stRes.statusCode}` }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            sendJson(res, 200, {
              ok: true,
              venue,
              status: String(parsed?.status || 'PENDING_DEPOSIT').toUpperCase(),
              destinationTxHashes: Array.isArray(parsed?.swapDetails?.destinationChainTxHashes)
                ? parsed.swapDetails.destinationChainTxHashes
                : [],
              raw: parsed,
            }, corsHeaders);
            return;
          }
          if (venue === 'thorchain_maya') {
            if (!txid) {
              sendJson(res, 400, { ok: false, error: 'missing_txid' }, corsHeaders);
              return;
            }
            const base = String(thornodeBaseUrl || THORNODE_BASE_URL).replace(/\/+$/, '');
            const stRes = await httpClient(
              `${base}/thorchain/tx/status/${encodeURIComponent(txid)}`,
              { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 8000 }
            );
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            const outDone = parsed?.stages?.outbound_signed?.completed === true;
            const outTx = parsed?.out_txs?.[0]?.id || parsed?.planned_out_txs?.[0]?.tx_id || null;
            sendJson(res, 200, {
              ok: true,
              venue,
              status: outDone ? 'SUCCESS' : (parsed?.stages?.inbound_observed?.completed ? 'PROCESSING' : 'PENDING_DEPOSIT'),
              destinationTxHashes: outTx ? [outTx] : [],
              raw: parsed,
            }, corsHeaders);
            return;
          }
          if (venue === 'lifi_crosschain') {
            if (!txid) {
              sendJson(res, 400, { ok: false, error: 'missing_txid' }, corsHeaders);
              return;
            }
            const base = String(lifiBaseUrl || LIFI_BASE_URL).replace(/\/+$/, '');
            const qs = new URLSearchParams({ txHash: txid });
            const fromChain = parsedUrl.searchParams.get('fromChain');
            const toChain = parsedUrl.searchParams.get('toChain');
            const bridge = parsedUrl.searchParams.get('bridge');
            if (fromChain) qs.set('fromChain', fromChain);
            if (toChain) qs.set('toChain', toChain);
            if (bridge) qs.set('bridge', bridge);
            const stRes = await httpClient(`${base}/v1/status?${qs.toString()}`, {
              method: 'GET',
              headers: { Accept: 'application/json' },
              timeoutMs: 8000,
            });
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            const rawSt = String(parsed?.status || 'PENDING').toUpperCase();
            const mapped = rawSt === 'DONE' ? 'SUCCESS' : (rawSt === 'FAILED' ? 'FAILED' : 'PROCESSING');
            const recvTx = parsed?.receiving?.txHash || null;
            sendJson(res, 200, {
              ok: true,
              venue,
              status: mapped,
              destinationTxHashes: recvTx ? [recvTx] : [],
              raw: parsed,
            }, corsHeaders);
            return;
          }
          if (venue === 'skip_go') {
            if (!txid) {
              sendJson(res, 400, { ok: false, error: 'missing_txid' }, corsHeaders);
              return;
            }
            const base = String(skipGoBaseUrl || SKIP_GO_BASE_URL).replace(/\/+$/, '');
            const chainId = parsedUrl.searchParams.get('chainId') || 'cosmoshub-4';
            const qs = new URLSearchParams({ tx_hash: txid, chain_id: chainId });
            const stRes = await httpClient(`${base}/v2/tx/status?${qs.toString()}`, {
              method: 'GET',
              headers: { Accept: 'application/json' },
              timeoutMs: 8000,
            });
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            const rawSt = String(parsed?.state || 'STATE_PENDING').toUpperCase();
            const mapped = rawSt.includes('COMPLETED_SUCCESS') ? 'SUCCESS' : (rawSt.includes('ERROR') ? 'FAILED' : 'PROCESSING');
            const outHashes = [];
            for (const seq of Array.isArray(parsed?.transfer_sequence) ? parsed.transfer_sequence : []) {
              const rx = seq?.ibc_transfer?.packet_txs?.receive_tx?.tx_hash || seq?.cctp_transfer?.txs?.receive_tx?.tx_hash;
              if (rx) outHashes.push(rx);
            }
            sendJson(res, 200, { ok: true, venue, status: mapped, destinationTxHashes: outHashes, raw: parsed }, corsHeaders);
            return;
          }
          if (venue === 'chainflip') {
            const swapId = parsedUrl.searchParams.get('swapId') || depositAddress || txid;
            if (!swapId) {
              sendJson(res, 400, { ok: false, error: 'missing_swap_id' }, corsHeaders);
              return;
            }
            const stRes = await httpClient(chainflipMcpUrl || CHAINFLIP_MCP_URL, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
              body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'check_status', arguments: { swapId: /^\d+$/.test(String(swapId)) ? Number(swapId) : swapId } } }),
              timeoutMs: 5000,
            }).catch(() => ({ statusCode: 0 }));
            sendJson(res, 200, { ok: true, venue, status: stRes.statusCode === 200 ? 'PROCESSING' : 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
            return;
          }
          if (venue === 'maya_protocol') {
            if (!txid) {
              sendJson(res, 400, { ok: false, error: 'missing_txid' }, corsHeaders);
              return;
            }
            const base = String(mayaBaseUrl || MAYANODE_BASE_URL).replace(/\/+$/, '');
            const stRes = await httpClient(`${base}/mayachain/tx/status/${encodeURIComponent(txid)}`, {
              method: 'GET',
              headers: { Accept: 'application/json' },
              timeoutMs: 8000,
            }).catch(() => ({ statusCode: 0 }));
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            const outDone = parsed?.stages?.outbound_signed?.completed === true;
            const outTx = parsed?.out_txs?.[0]?.id || parsed?.planned_out_txs?.[0]?.tx_id || null;
            sendJson(res, 200, {
              ok: true,
              venue,
              status: outDone ? 'SUCCESS' : (parsed?.stages?.inbound_observed?.completed ? 'PROCESSING' : 'PENDING_DEPOSIT'),
              destinationTxHashes: outTx ? [outTx] : [],
              raw: parsed,
            }, corsHeaders);
            return;
          }
          if (venue === 'relay_intents') {
            const requestId = parsedUrl.searchParams.get('requestId') || txid || depositAddress;
            if (!requestId) {
              sendJson(res, 400, { ok: false, error: 'missing_relay_request_id' }, corsHeaders);
              return;
            }
            const base = String(relayBaseUrl || RELAY_BASE_URL).replace(/\/+$/, '');
            const stRes = await httpClient(`${base}/intents/status?requestId=${encodeURIComponent(requestId)}`, {
              method: 'GET',
              headers: { Accept: 'application/json' },
              timeoutMs: 8000,
            }).catch(() => ({ statusCode: 0 }));
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            const rawSt = String(parsed?.status || 'waiting').toLowerCase();
            const mapped = rawSt === 'success' ? 'SUCCESS' : (rawSt === 'failure' || rawSt === 'refund' ? 'FAILED' : (rawSt === 'pending' || rawSt === 'submitted' ? 'PROCESSING' : 'PENDING_DEPOSIT'));
            const outHashes = Array.isArray(parsed?.txHashes) ? parsed.txHashes : [];
            sendJson(res, 200, { ok: true, venue, status: mapped, destinationTxHashes: outHashes, raw: parsed }, corsHeaders);
            return;
          }
          if (venue === 'rubic_crosschain') {
            if (!txid) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const base = String(rubicBaseUrl || RUBIC_BASE_URL).replace(/\/+$/, '');
            const stRes = await httpClient(`${base}/api/info/status?srcTxHash=${encodeURIComponent(txid)}`, {
              method: 'GET',
              headers: { Accept: 'application/json' },
              timeoutMs: 8000,
            }).catch(() => ({ statusCode: 0 }));
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            const rawSt = String(parsed?.status || 'PENDING').toUpperCase();
            const mapped = rawSt === 'SUCCESS' || rawSt === 'COMPLETED' ? 'SUCCESS'
              : (rawSt === 'FAIL' || rawSt === 'FAILED' || rawSt === 'REVERTED' ? 'FAILED'
                : (rawSt === 'NOT_FOUND' ? 'PENDING_DEPOSIT' : 'PROCESSING'));
            const dstTx = parsed?.destinationTxHash || parsed?.dstTxHash || null;
            sendJson(res, 200, { ok: true, venue, status: mapped, destinationTxHashes: dstTx ? [dstTx] : [], raw: parsed }, corsHeaders);
            return;
          }
          if (venue === 'changenow_v2' && changeNowApiKey) {
            const cnId = parsedUrl.searchParams.get('exchangeId') || txid || depositAddress;
            if (!cnId) {
              sendJson(res, 400, { ok: false, error: 'missing_exchange_id' }, corsHeaders);
              return;
            }
            const base = String(changeNowBaseUrl || CHANGENOW_BASE_URL).replace(/\/+$/, '');
            const stRes = await httpClient(`${base}/v2/exchange/by-id?id=${encodeURIComponent(cnId)}`, {
              method: 'GET',
              headers: { Accept: 'application/json', 'x-changenow-api-key': String(changeNowApiKey) },
              timeoutMs: 8000,
            }).catch(() => ({ statusCode: 0 }));
            if (stRes.statusCode < 200 || stRes.statusCode >= 300) {
              sendJson(res, 200, { ok: true, venue, status: 'PENDING_DEPOSIT', destinationTxHashes: [] }, corsHeaders);
              return;
            }
            const parsed = JSON.parse(stRes.text || '{}');
            const rawSt = String(parsed?.status || 'waiting').toLowerCase();
            const mapped = rawSt === 'finished' ? 'SUCCESS' : (rawSt === 'failed' || rawSt === 'refunded' ? 'FAILED' : (rawSt === 'waiting' ? 'PENDING_DEPOSIT' : 'PROCESSING'));
            const outTx = parsed?.payoutHash || null;
            sendJson(res, 200, { ok: true, venue, status: mapped, destinationTxHashes: outTx ? [outTx] : [], raw: parsed }, corsHeaders);
            return;
          }
          sendJson(res, 400, { ok: false, error: 'unsupported_passthrough_venue' }, corsHeaders);
          return;
        }
        if (req.method === 'POST' && pathname === '/api/federation/passthrough-notify') {
          const body = await readJsonBody(req);
          const venue = String(body?.venue || 'near_intents_1click').trim().toLowerCase();
          const txHash = String(body?.txHash || '').trim();
          const depositAddress = String(body?.depositAddress || '').trim();
          if (venue === 'near_intents_1click' && txHash && depositAddress) {
            const base = String(near1ClickBaseUrl || NEAR_1CLICK_BASE_URL).replace(/\/+$/, '');
            const subRes = await httpClient(`${base}/v0/deposit/submit`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
              body: JSON.stringify({ txHash, depositAddress }),
              timeoutMs: 8000,
            }).catch(() => ({ statusCode: 0 }));
            sendJson(res, 200, { ok: subRes.statusCode >= 200 && subRes.statusCode < 300, statusCode: subRes.statusCode }, corsHeaders);
            return;
          }
          sendJson(res, 200, { ok: true, skipped: true }, corsHeaders);
          return;
        }
        sendJson(res, 404, { ok: false, error: 'unknown_federation_endpoint' }, corsHeaders);
        return;
      }

      // 2. Non-custodial same-origin L1 helpers (zero keys handled by server)
      if (req.method === 'GET' && pathname === '/api/l1/live-prices') {
        const corsHeaders = { 'Access-Control-Allow-Origin': '*' };
        const now = Date.now();
        if (livePricesCache.payload && now - livePricesCache.fetchedAtMs < LIVE_PRICES_CACHE_TTL_MS) {
          sendJson(res, 200, livePricesCache.payload, corsHeaders);
          return;
        }
        const livePx = await fetchLiveUsdPricesDaemon({ httpClient, xahauRpcUrls }).catch(() => ({
          ok: false,
          updatedAtMs: Date.now(),
          sourceCount: 0,
          prices: {},
          sources: {},
        }));
        if (livePx.ok) {
          livePricesCache = { fetchedAtMs: now, payload: livePx };
        }
        sendJson(res, 200, livePx, corsHeaders);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/evr-flywheel') {
        const publicCors = { 'Access-Control-Allow-Origin': '*' };
        const liveState = readJsonSafe(stateFile, null);
        const pubMeta = buildPublicMeta();
        const rawHostHdr = String(req.headers.host || '127.0.0.1:8420').trim();
        const hostHdr = /^[A-Za-z0-9.:[\]-]{1,128}$/.test(rawHostHdr) ? rawHostHdr : '127.0.0.1:8420';
        const proto = req.socket?.encrypted ? 'https' : (String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim() === 'https' ? 'https' : 'http');
        const origin = `${proto}://${hostHdr}`;
        const widgetUrl = `${origin}/?widget=buy-evr&from=XRP&to=EVR`;
        const deepLinkUrl = `${origin}/?buy=EVR&from=XRP&to=EVR&amount=100`;
        const bftStats = liveState?.evrFlywheelStats || {
          totalEvrVolumeOutAtomic: '0',
          totalXahVolumeOutAtomic: '0',
          totalXahActivatedAccounts: 0,
          totalXahLockedReserveDrops: '0',
          totalFeesConvertedToEvrAtomic: '0',
          totalEvrLeaseMomentsFundedAtomic: '0',
          zeroFeePromoSwapsCount: 0,
        };
        sendJson(res, 200, {
          ok: true,
          clusterId: pubMeta.clusterId || null,
          zeroFeeEvrXahPromo: true,
          treasuryEvrAtomic: String(liveState?.treasuryBalances?.EVR || '0'),
          treasuryXahAtomic: String(liveState?.treasuryBalances?.XAH || '0'),
          bftStats,
          daemonStats: { ...daemonEvrFlywheel },
          widgetUrl,
          deepLinkUrl,
          iframeSnippet: `<iframe src="${widgetUrl}" width="440" height="580" style="border:0;border-radius:20px;overflow:hidden;" allow="clipboard-write" title="Buy Evernode (EVR) on SuperDex"></iframe>`,
        }, publicCors);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/l1/detect-inbound-tx') {
        const publicCors = { 'Access-Control-Allow-Origin': '*' };
        const chain = String(parsedUrl.searchParams.get('chain') || '').trim().toUpperCase();
        const destination = String(parsedUrl.searchParams.get('destination') || '').trim();
        const asset = String(parsedUrl.searchParams.get('asset') || '').trim().toUpperCase();
        const minAmountRaw = String(parsedUrl.searchParams.get('minAmountAtomic') || '0').trim();
        const memoFilter = String(parsedUrl.searchParams.get('memo') || '').trim();
        const senderFilter = String(parsedUrl.searchParams.get('sender') || '').trim();
        const minLedgerIdx = Math.max(0, Number(parsedUrl.searchParams.get('minLedgerIndex') || 0));
        if (chain !== 'XRP' && chain !== 'XAH') {
          sendJson(res, 400, { ok: false, error: 'unsupported_chain' }, publicCors);
          return;
        }
        if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(destination)) {
          sendJson(res, 400, { ok: false, error: 'invalid_destination_address' }, publicCors);
          return;
        }
        let minAmtBig = 0n;
        try {
          minAmtBig = BigInt(minAmountRaw || '0');
          if (minAmtBig < 0n) minAmtBig = 0n;
        } catch {
          sendJson(res, 400, { ok: false, error: 'invalid_min_amount_atomic' }, publicCors);
          return;
        }
        const rpcUrls = chain === 'XAH' ? xahauRpcUrls : xrplRpcUrls;
        const knownIssuers = {
          EVR: EVR_ISSUER,
          RLUSD: RLUSD_ISSUER,
          USDC_XRP: clusterWebMeta?.assets?.USDC_XRP?.issuer || 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE',
        };
        const decodeXrplCurr = (cur) => {
          const s = String(cur || '').trim();
          if (/^[0-9A-Fa-f]{40}$/.test(s)) {
            try {
              return Buffer.from(s, 'hex').toString('ascii').replace(/\0+$/g, '').trim().toUpperCase();
            } catch {
              return s.toUpperCase();
            }
          }
          return s.toUpperCase();
        };
        const decimalToAtomic = (valStr, decimals = 6) => {
          const raw = String(valStr || '0').trim();
          if (!raw) return 0n;
          const m = /^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(raw);
          if (!m) return 0n;
          let digits = m[1] + (m[2] || '');
          let fracLen = (m[2] || '').length;
          const exp = m[3] ? Number(m[3]) : 0;
          const shift = decimals + exp - fracLen;
          if (shift >= 0) {
            return BigInt(digits) * (10n ** BigInt(shift));
          }
          const cut = -shift;
          if (cut >= digits.length) return 0n;
          return BigInt(digits.slice(0, digits.length - cut));
        };
        const txResp = await rpcJsonWithClient(
          rpcUrls,
          'account_tx',
          {
            account: destination,
            ledger_index_min: minLedgerIdx > 0 ? minLedgerIdx : -1,
            ledger_index_max: -1,
            limit: 25,
            forward: false,
          },
          httpClient,
          10000
        ).catch((err) => ({ status: 'error', error_message: err?.message || 'account_tx_failed' }));
        if (txResp?.status === 'error' || !Array.isArray(txResp?.transactions)) {
          sendJson(res, 200, {
            ok: true,
            found: false,
            chain,
            destination,
            asset,
            txHash: null,
            error: txResp?.error_message || txResp?.error || null,
          }, publicCors);
          return;
        }
        const memoNeedle = memoFilter.toLowerCase();
        const isNativeTarget = asset === chain || (chain === 'XRP' && !asset) || (chain === 'XAH' && !asset);
        const wantIssuer = knownIssuers[asset] || null;
        if (!isNativeTarget && !wantIssuer) {
          sendJson(res, 400, { ok: false, error: 'unknown_iou_asset' }, publicCors);
          return;
        }
        let matched = null;
        for (const entry of txResp.transactions) {
          const tx = entry?.tx || entry?.tx_json || entry;
          const meta = entry?.meta || entry?.metaData || {};
          if (!tx || typeof tx !== 'object') continue;
          if (entry?.validated === false) continue;
          if (String(tx.TransactionType || '') !== 'Payment') continue;
          const engRes = String(meta.TransactionResult || '');
          if (engRes && engRes !== 'tesSUCCESS') continue;
          if (String(tx.Destination || '') !== destination) continue;
          if (senderFilter && String(tx.Account || '') !== senderFilter) continue;

          if (memoNeedle) {
            let memoOk = false;
            if (tx.DestinationTag !== undefined && tx.DestinationTag !== null && String(tx.DestinationTag) === memoFilter) {
              memoOk = true;
            }
            if (!memoOk && Array.isArray(tx.Memos)) {
              for (const mw of tx.Memos) {
                const mdHex = String(mw?.Memo?.MemoData || '').trim();
                if (!mdHex || !/^[0-9A-Fa-f]+$/.test(mdHex)) continue;
                const decoded = Buffer.from(mdHex, 'hex').toString('utf8');
                if (decoded.trim().toLowerCase() === memoNeedle) {
                  memoOk = true;
                  break;
                }
              }
            }
            if (!memoOk) continue;
          }

          const delivered = meta.delivered_amount ?? meta.DeliveredAmount ?? tx.Amount;
          let deliveredAtomic = 0n;
          if (isNativeTarget) {
            if (typeof delivered !== 'string' || !/^\d+$/.test(delivered)) continue;
            deliveredAtomic = BigInt(delivered);
          } else {
            if (!delivered || typeof delivered !== 'object') continue;
            const curCode = decodeXrplCurr(delivered.currency);
            if (asset && curCode !== asset) continue;
            if (wantIssuer && String(delivered.issuer || '') !== wantIssuer) continue;
            deliveredAtomic = decimalToAtomic(delivered.value, 6);
          }
          if (deliveredAtomic < minAmtBig) continue;
          matched = {
            txHash: String(tx.hash || entry?.hash || '').toUpperCase() || null,
            sender: String(tx.Account || ''),
            destination: String(tx.Destination || ''),
            deliveredAtomic: deliveredAtomic.toString(),
            ledgerIndex: Number(tx.ledger_index || entry?.ledger_index || 0),
          };
          break;
        }
        sendJson(res, 200, {
          ok: true,
          found: Boolean(matched),
          chain,
          destination,
          asset: asset || chain,
          ...(matched || { txHash: null }),
        }, publicCors);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/l1/xahau-account') {
        const address = String(parsedUrl.searchParams.get('address') || '').trim();
        if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(address)) {
          sendJson(res, 400, { ok: false, error: 'invalid_xahau_address' });
          return;
        }
        const info = await xahauRpc('account_info', { account: address, ledger_index: 'validated' }, xahauRpcUrls);
        if (info.status === 'error' || !info.account_data) {
          sendJson(res, 200, {
            ok: true,
            exists: false,
            address,
            balanceXah: '0',
            drops: '0',
            sequence: 0,
            ownerCount: 0,
            hasEvrTrustline: false,
            evrBalance: '0',
            ledgerIndex: Number(info.ledger_index || 0),
          });
          return;
        }
        const lines = await xahauRpc('account_lines', { account: address, peer: EVR_ISSUER, ledger_index: 'validated' }, xahauRpcUrls).catch(() => ({ lines: [] }));
        const feeInfo = await xahauRpc('fee', {}, xahauRpcUrls).catch(() => null);
        const evrLine = (lines.lines || []).find((l) => String(l.currency || '').toUpperCase() === 'EVR');
        const drops = BigInt(info.account_data.Balance || '0');
        const openFee = Number(feeInfo?.drops?.open_ledger_fee || 0);
        const recommendedFeeDrops = String(Math.max(1500, Number.isFinite(openFee) ? openFee * 4 : 1500));
        sendJson(res, 200, {
          ok: true,
          exists: true,
          address,
          balanceXah: (Number(drops) / 1e6).toFixed(6),
          drops: drops.toString(),
          sequence: Number(info.account_data.Sequence || 1),
          ownerCount: Number(info.account_data.OwnerCount || 0),
          hasEvrTrustline: Boolean(evrLine),
          evrBalance: evrLine ? String(evrLine.balance || '0') : '0',
          recommendedFeeDrops,
          ledgerIndex: Number(info.ledger_index || 0),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/xahau-broadcast') {
        const body = await readJsonBody(req);
        const txBlobHex = String(body.txBlobHex || '').trim().toUpperCase();
        if (!/^[0-9A-F]{40,}$/.test(txBlobHex)) {
          sendJson(res, 400, { ok: false, error: 'invalid_tx_blob_hex' });
          return;
        }
        const sub = await xahauRpc('submit', { tx_blob: txBlobHex }, xahauRpcUrls, 15000);
        const eng = String(sub.engine_result || sub.status || '');
        const txHash = String(body.txHash || sub.tx_json?.hash || '').toUpperCase();
        if (!['tesSUCCESS', 'terQUEUED', 'tefALREADY'].includes(eng) && !eng.startsWith('tes')) {
          sendJson(res, 400, {
            ok: false,
            engineResult: eng,
            txHash,
            error: sub.engine_result_message || eng || 'xahau_submit_failed',
          });
          return;
        }
        let validated = false;
        let ledgerIndex = 0;
        let finalResult = eng;
        if (txHash && /^[0-9A-F]{64}$/.test(txHash)) {
          const deadline = Date.now() + 35000;
          while (Date.now() < deadline) {
            const txRes = await xahauRpc('tx', { transaction: txHash }, xahauRpcUrls, 8000).catch(() => null);
            if (txRes && txRes.validated === true && txRes.meta) {
              validated = true;
              ledgerIndex = Number(txRes.ledger_index || 0);
              finalResult = String(txRes.meta.TransactionResult || eng);
              break;
            }
            await new Promise((r) => setTimeout(r, 1500));
          }
        }
        sendJson(res, 200, {
          ok: !validated || finalResult === 'tesSUCCESS',
          engineResult: finalResult,
          txHash,
          ledgerIndex,
          validated,
        });
        pushLog('info', 'l1-gateway', `Xahau L1 broadcast ${txHash ? txHash.slice(0, 12) + '...' : 'tx'} -> ${finalResult}${ledgerIndex ? ` (ledger #${ledgerIndex})` : ''}`);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/monero-decoys') {
        const body = await readJsonBody(req);
        const resDecoys = await buildLiveMoneroDecoyRing({
          globalIndex: body.globalIndex,
          ringSize: body.ringSize || 16,
          rpcUrls: moneroRpcUrls,
        });
        sendJson(res, 200, resDecoys);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/monero-broadcast') {
        const body = await readJsonBody(req);
        const rawHex = String(body.rawHex || '').trim().toLowerCase();
        if (!/^[0-9a-f]{100,}$/.test(rawHex)) {
          sendJson(res, 400, { ok: false, error: 'invalid_monero_raw_hex' });
          return;
        }
        const txid = String(body.txid || '').trim().toLowerCase();
        const bc = await moneroPost('/sendrawtransaction', { tx_as_hex: rawHex, do_not_relay: false }, moneroRpcUrls, 15000);
        const ok = bc?.status === 'OK';
        pushLog(ok ? 'info' : 'warn', 'l1-gateway', `Monero RingCT v2 broadcast ${txid ? txid.slice(0, 12) + '...' : 'tx'} -> ${bc?.status || 'ERROR'}`);
        sendJson(res, ok ? 200 : 400, {
          ok,
          txid,
          status: bc?.status || 'ERROR',
          reason: bc?.reason || null,
          notRelayed: Boolean(bc?.not_relayed),
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/l1/xrpl-account') {
        const address = String(parsedUrl.searchParams.get('address') || '').trim();
        if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(address)) {
          sendJson(res, 400, { ok: false, error: 'invalid_xrpl_address' });
          return;
        }
        const info = await rpcJsonWithClient(xrplRpcUrls, 'account_info', { account: address, ledger_index: 'validated' }, httpClient, 10000);
        if (info.status === 'error' || !info.account_data) {
          sendJson(res, 200, {
            ok: true,
            exists: false,
            address,
            balanceXrp: '0',
            drops: '0',
            sequence: 0,
            ownerCount: 0,
            hasRlusdTrustline: false,
            rlusdBalance: '0',
            hasUsdcTrustline: false,
            usdcBalance: '0',
            ledgerIndex: Number(info.ledger_index || 0),
          });
          return;
        }
        const rlusdHex = encodeXrplHexCurrency('RLUSD');
        const usdcHex = encodeXrplHexCurrency('USDC');
        const [lines, usdcLines, feeInfo] = await Promise.all([
          rpcJsonWithClient(xrplRpcUrls, 'account_lines', { account: address, peer: RLUSD_ISSUER, ledger_index: 'validated' }, httpClient, 10000).catch(() => ({ lines: [] })),
          rpcJsonWithClient(xrplRpcUrls, 'account_lines', { account: address, peer: USDC_XRP_ISSUER, ledger_index: 'validated' }, httpClient, 10000).catch(() => ({ lines: [] })),
          rpcJsonWithClient(xrplRpcUrls, 'fee', {}, httpClient, 8000).catch(() => null),
        ]);
        const rlusdLine = (lines.lines || []).find((l) => {
          const cur = String(l.currency || '').toUpperCase();
          return cur === 'RLUSD' || cur === rlusdHex;
        });
        const usdcLine = (usdcLines.lines || []).find((l) => {
          const cur = String(l.currency || '').toUpperCase();
          return cur === 'USDC' || cur === usdcHex;
        });
        const drops = BigInt(info.account_data.Balance || '0');
        const openFee = Number(feeInfo?.drops?.open_ledger_fee || 0);
        const recommendedFeeDrops = String(Math.max(15, Number.isFinite(openFee) ? Math.min(2000, openFee * 2) : 20));
        sendJson(res, 200, {
          ok: true,
          exists: true,
          address,
          balanceXrp: (Number(drops) / 1e6).toFixed(6),
          drops: drops.toString(),
          sequence: Number(info.account_data.Sequence || 1),
          ownerCount: Number(info.account_data.OwnerCount || 0),
          hasRlusdTrustline: Boolean(rlusdLine),
          rlusdBalance: rlusdLine ? String(rlusdLine.balance || '0') : '0',
          hasUsdcTrustline: Boolean(usdcLine),
          usdcBalance: usdcLine ? String(usdcLine.balance || '0') : '0',
          recommendedFeeDrops,
          ledgerIndex: Number(info.ledger_index || 0),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/xrpl-broadcast') {
        const body = await readJsonBody(req);
        const txBlobHex = String(body.txBlobHex || '').trim().toUpperCase();
        if (!/^[0-9A-F]{40,}$/.test(txBlobHex)) {
          sendJson(res, 400, { ok: false, error: 'invalid_tx_blob_hex' });
          return;
        }
        const sub = await rpcJsonWithClient(xrplRpcUrls, 'submit', { tx_blob: txBlobHex }, httpClient, 15000);
        const eng = String(sub.engine_result || sub.status || '');
        const txHash = String(body.txHash || sub.tx_json?.hash || '').toUpperCase();
        if (!['tesSUCCESS', 'terQUEUED', 'tefALREADY'].includes(eng) && !eng.startsWith('tes')) {
          sendJson(res, 400, {
            ok: false,
            engineResult: eng,
            txHash,
            error: sub.engine_result_message || eng || 'xrpl_submit_failed',
          });
          return;
        }
        let validated = false;
        let ledgerIndex = 0;
        let finalResult = eng;
        if (txHash && /^[0-9A-F]{64}$/.test(txHash)) {
          const deadline = Date.now() + 30000;
          while (Date.now() < deadline) {
            const txRes = await rpcJsonWithClient(xrplRpcUrls, 'tx', { transaction: txHash }, httpClient, 8000).catch(() => null);
            if (txRes && txRes.validated === true && txRes.meta) {
              validated = true;
              ledgerIndex = Number(txRes.ledger_index || 0);
              finalResult = String(txRes.meta.TransactionResult || eng);
              break;
            }
            await new Promise((r) => setTimeout(r, 1500));
          }
        }
        sendJson(res, 200, {
          ok: !validated || finalResult === 'tesSUCCESS',
          engineResult: finalResult,
          txHash,
          ledgerIndex,
          validated,
        });
        pushLog('info', 'l1-gateway', `XRPL L1 broadcast ${txHash ? txHash.slice(0, 12) + '...' : 'tx'} -> ${finalResult}${ledgerIndex ? ` (ledger #${ledgerIndex})` : ''}`);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/jupiter-swap-tx') {
        const body = await readJsonBody(req);
        const quoteResponse = body?.quoteResponse;
        const userPublicKey = String(body?.userPublicKey || '').trim();
        if (!quoteResponse || typeof quoteResponse !== 'object' || !isValidChainAddressDaemon('SOL', userPublicKey)) {
          sendJson(res, 400, { ok: false, error: 'invalid_jupiter_swap_params' });
          return;
        }
        const base = String(jupiterBaseUrl || JUPITER_BASE_URL).replace(/\/+$/, '');
        const jRes = await httpClient(`${base}/swap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            quoteResponse,
            userPublicKey,
            wrapAndUnwrapSol: true,
            dynamicComputeUnitLimit: true,
          }),
          timeoutMs: 12000,
        });
        if (jRes.statusCode < 200 || jRes.statusCode >= 300) {
          sendJson(res, 502, { ok: false, error: `jupiter_swap_http_${jRes.statusCode}` });
          return;
        }
        const parsed = JSON.parse(jRes.text || '{}');
        if (!parsed?.swapTransaction) {
          sendJson(res, 502, { ok: false, error: 'missing_jupiter_swap_transaction' });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          swapTransaction: parsed.swapTransaction,
          lastValidBlockHeight: parsed.lastValidBlockHeight || null,
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/solana-broadcast') {
        const body = await readJsonBody(req);
        const signedTxBase64 = String(body?.signedTxBase64 || '').trim();
        if (!signedTxBase64 || signedTxBase64.length < 40) {
          sendJson(res, 400, { ok: false, error: 'invalid_solana_tx_base64' });
          return;
        }
        let sig = null;
        let lastErr = null;
        for (const rpcUrl of solanaRpcUrls) {
          try {
            const rpcRes = await httpClient(rpcUrl, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                jsonrpc: '2.0',
                id: 1,
                method: 'sendTransaction',
                params: [signedTxBase64, { encoding: 'base64', skipPreflight: false, preflightCommitment: 'confirmed' }],
              }),
              timeoutMs: 15000,
            });
            const parsed = JSON.parse(rpcRes.text || '{}');
            if (parsed?.result && typeof parsed.result === 'string') {
              sig = parsed.result;
              break;
            }
            lastErr = parsed?.error?.message || `HTTP ${rpcRes.statusCode}`;
          } catch (err) {
            lastErr = err?.message || String(err);
          }
        }
        if (!sig) {
          sendJson(res, 400, { ok: false, error: lastErr || 'solana_broadcast_failed' });
          return;
        }
        pushLog('info', 'l1-gateway', `Solana L1 broadcast ${sig.slice(0, 14)}...`);
        sendJson(res, 200, { ok: true, txHash: sig, signature: sig });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/l1/stellar-account') {
        const address = String(parsedUrl.searchParams.get('address') || '').trim();
        if (!/^G[A-Z2-7]{55}$/.test(address)) {
          sendJson(res, 400, { ok: false, error: 'invalid_stellar_address' });
          return;
        }
        const base = String((Array.isArray(stellarHorizonUrls) ? stellarHorizonUrls[0] : stellarHorizonUrls) || STELLAR_HORIZON_URLS[0]).replace(/\/+$/, '');
        const accRes = await httpClient(`${base}/accounts/${encodeURIComponent(address)}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          timeoutMs: 10000,
        });
        if (accRes.statusCode === 404) {
          sendJson(res, 200, { ok: true, exists: false, address, sequence: '0', balanceXlm: '0', hasUsdcTrustline: false, usdcBalance: '0', hasShxTrustline: false, shxBalance: '0' });
          return;
        }
        if (accRes.statusCode < 200 || accRes.statusCode >= 300) {
          sendJson(res, 502, { ok: false, error: `stellar_horizon_http_${accRes.statusCode}` });
          return;
        }
        const acct = JSON.parse(accRes.text || '{}');
        const bals = Array.isArray(acct.balances) ? acct.balances : [];
        const nat = bals.find((b) => b.asset_type === 'native');
        const usdc = bals.find((b) => b.asset_code === 'USDC' && b.asset_issuer === XLM_USDC_ISSUER);
        const shx = bals.find((b) => b.asset_code === 'SHX' && b.asset_issuer === XLM_SHX_ISSUER);
        sendJson(res, 200, {
          ok: true,
          exists: true,
          address,
          sequence: String(acct.sequence || '0'),
          nextSequence: (BigInt(acct.sequence || '0') + 1n).toString(),
          balanceXlm: nat ? String(nat.balance) : '0',
          hasUsdcTrustline: Boolean(usdc),
          usdcBalance: usdc ? String(usdc.balance) : '0',
          hasShxTrustline: Boolean(shx),
          shxBalance: shx ? String(shx.balance) : '0',
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/stellar-broadcast') {
        const body = await readJsonBody(req);
        const envelopeBase64 = String(body?.envelopeBase64 || body?.tx || '').trim();
        if (!envelopeBase64 || envelopeBase64.length < 24) {
          sendJson(res, 400, { ok: false, error: 'invalid_stellar_envelope_base64' });
          return;
        }
        const base = String((Array.isArray(stellarHorizonUrls) ? stellarHorizonUrls[0] : stellarHorizonUrls) || STELLAR_HORIZON_URLS[0]).replace(/\/+$/, '');
        const subRes = await httpClient(`${base}/transactions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
          body: `tx=${encodeURIComponent(envelopeBase64)}`,
          timeoutMs: 15000,
        });
        const parsed = (() => { try { return JSON.parse(subRes.text || '{}'); } catch { return {}; } })();
        if (subRes.statusCode < 200 || subRes.statusCode >= 300 || !parsed?.hash) {
          sendJson(res, 400, { ok: false, error: parsed?.extras?.result_codes?.transaction || parsed?.title || `horizon_http_${subRes.statusCode}`, raw: parsed });
          return;
        }
        pushLog('info', 'l1-gateway', `Stellar L1 broadcast ${parsed.hash.slice(0, 14)}...`);
        sendJson(res, 200, { ok: true, txHash: parsed.hash, ledger: parsed.ledger || 0 });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/l1/evm-account') {
        const chainId = Number(parsedUrl.searchParams.get('chainId') || 1);
        const rawAddr = String(parsedUrl.searchParams.get('address') || '').trim();
        const normAddr = rawAddr.replace(/^xdc/i, '0x');
        if (!/^0x[0-9a-fA-F]{40}$/.test(normAddr)) {
          sendJson(res, 400, { ok: false, error: 'invalid_evm_address' });
          return;
        }
        const rpcs = evmRpcUrlsByChain[chainId] || EVM_RPC_URLS_BY_CHAIN[chainId];
        if (!Array.isArray(rpcs) || rpcs.length === 0) {
          sendJson(res, 400, { ok: false, error: `unsupported_evm_chain_${chainId}` });
          return;
        }
        const ethRpc = async (method, params) => {
          let lastErr = null;
          for (const u of rpcs) {
            try {
              const r = await httpClient(u, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
                timeoutMs: 10000,
              });
              const p = JSON.parse(r.text || '{}');
              if (p?.error) throw new Error(p.error.message || JSON.stringify(p.error));
              return p?.result;
            } catch (e) { lastErr = e; }
          }
          throw lastErr || new Error('evm_rpc_failed');
        };
        const token = String(parsedUrl.searchParams.get('token') || '').trim().replace(/^xdc/i, '0x');
        const spender = String(parsedUrl.searchParams.get('spender') || '').trim().replace(/^xdc/i, '0x');
        const addrPad = normAddr.slice(2).toLowerCase().padStart(64, '0');
        const [nonceHex, balHex, gasPriceHex, tokBalHex, allowHex] = await Promise.all([
          ethRpc('eth_getTransactionCount', [normAddr, 'pending']),
          ethRpc('eth_getBalance', [normAddr, 'latest']),
          ethRpc('eth_gasPrice', []),
          /^0x[0-9a-fA-F]{40}$/.test(token) && token.toLowerCase() !== '0x0000000000000000000000000000000000000000' && token.toLowerCase() !== '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'
            ? ethRpc('eth_call', [{ to: token, data: `0x70a08231${addrPad}` }, 'latest']).catch(() => '0x0')
            : Promise.resolve(null),
          /^0x[0-9a-fA-F]{40}$/.test(token) && /^0x[0-9a-fA-F]{40}$/.test(spender)
            ? ethRpc('eth_call', [{ to: token, data: `0xdd62ed3e${addrPad}${spender.slice(2).toLowerCase().padStart(64, '0')}` }, 'latest']).catch(() => '0x0')
            : Promise.resolve(null),
        ]);
        const gp = BigInt(gasPriceHex || '0x3b9aca00');
        const maxPrio = gp / 10n > 1_000_000_000n ? gp / 10n : 1_000_000_000n;
        sendJson(res, 200, {
          ok: true,
          chainId,
          address: normAddr,
          nonce: BigInt(nonceHex || '0x0').toString(),
          nativeBalanceWei: BigInt(balHex || '0x0').toString(),
          gasPriceWei: gp.toString(),
          maxPriorityFeePerGasWei: maxPrio.toString(),
          maxFeePerGasWei: (gp * 2n + maxPrio).toString(),
          ...(tokBalHex !== null ? { tokenBalanceAtomic: BigInt(tokBalHex === '0x' ? '0x0' : tokBalHex).toString() } : {}),
          ...(allowHex !== null ? { allowanceAtomic: BigInt(allowHex === '0x' ? '0x0' : allowHex).toString() } : {}),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/evm-build-dex-tx') {
        const body = await readJsonBody(req);
        const provider = String(body?.provider || body?.dexQuote?.provider || '').trim().toLowerCase();
        const chainId = Number(body?.chainId || body?.dexQuote?.chainId || 1);
        const sender = String(body?.senderAddress || '').trim().replace(/^xdc/i, '0x');
        const recipient = String(body?.recipientAddress || sender).trim().replace(/^xdc/i, '0x');
        const slippageBps = Math.max(10, Math.min(2000, Number(body?.slippageBps || 100)));
        if (!/^0x[0-9a-fA-F]{40}$/.test(sender) || !/^0x[0-9a-fA-F]{40}$/.test(recipient)) {
          sendJson(res, 400, { ok: false, error: 'invalid_evm_sender_or_recipient' });
          return;
        }
        if (provider === 'kyberswap' && body?.dexQuote?.routeSummary) {
          const slug = chainId === 43114 ? 'avalanche' : 'ethereum';
          const base = String(kyberBaseUrl || KYBERSWAP_BASE_URL).replace(/\/+$/, '');
          const bRes = await httpClient(`${base}/${slug}/api/v1/route/build`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'x-client-id': 'superdex' },
            body: JSON.stringify({
              routeSummary: body.dexQuote.routeSummary,
              sender,
              recipient,
              slippageTolerance: slippageBps,
              skipSimulateTx: true,
            }),
            timeoutMs: 12000,
          });
          const p = (() => { try { return JSON.parse(bRes.text || '{}'); } catch { return {}; } })();
          if (bRes.statusCode < 200 || bRes.statusCode >= 300 || !p?.data?.data || !p?.data?.routerAddress) {
            sendJson(res, 502, { ok: false, error: p?.message || `kyberswap_build_http_${bRes.statusCode}` });
            return;
          }
          if (!allowedEvmRoutersSet.has(String(p.data.routerAddress).trim().toLowerCase())) {
            sendJson(res, 400, { ok: false, error: 'untrusted_evm_dex_router' });
            return;
          }
          sendJson(res, 200, {
            ok: true,
            provider: 'kyberswap',
            chainId,
            to: p.data.routerAddress,
            data: p.data.data,
            value: String(body?.nativeValueWei || '0'),
            gasLimit: String(p.data.gas || 350000),
            approvalAddress: p.data.routerAddress,
          });
          return;
        }
        if (provider === 'velora' && body?.dexQuote?.priceRoute) {
          const base = String(veloraBaseUrl || VELORA_BASE_URL).replace(/\/+$/, '');
          const pr = body.dexQuote.priceRoute;
          const bRes = await httpClient(`${base}/transactions/${chainId}?ignoreChecks=true`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify({
              srcToken: pr.srcToken,
              destToken: pr.destToken,
              srcAmount: pr.srcAmount,
              priceRoute: pr,
              userAddress: sender,
              receiver: recipient,
              slippage: slippageBps,
            }),
            timeoutMs: 12000,
          });
          const p = (() => { try { return JSON.parse(bRes.text || '{}'); } catch { return {}; } })();
          if (bRes.statusCode < 200 || bRes.statusCode >= 300 || !p?.data || !p?.to) {
            sendJson(res, 502, { ok: false, error: p?.error || `velora_build_http_${bRes.statusCode}` });
            return;
          }
          if (!allowedEvmRoutersSet.has(String(p.to).trim().toLowerCase())) {
            sendJson(res, 400, { ok: false, error: 'untrusted_evm_dex_router' });
            return;
          }
          sendJson(res, 200, {
            ok: true,
            provider: 'velora',
            chainId,
            to: p.to,
            data: p.data,
            value: String(p.value || '0'),
            gasLimit: String(p.gas || 350000),
            approvalAddress: pr.tokenTransferProxy || p.to,
          });
          return;
        }
        if (provider === 'openocean' && body?.dexQuote?.inTokenAddress && body?.dexQuote?.outTokenAddress) {
          if (recipient.toLowerCase() !== sender.toLowerCase()) {
            sendJson(res, 400, { ok: false, error: 'openocean_does_not_support_distinct_recipient' });
            return;
          }
          const base = String(openOceanBaseUrl || OPENOCEAN_BASE_URL).replace(/\/+$/, '');
          const qs = new URLSearchParams({
            inTokenAddress: body.dexQuote.inTokenAddress,
            outTokenAddress: body.dexQuote.outTokenAddress,
            amountDecimals: String(body.dexQuote.amountDecimals || body.amountInAtomic),
            gasPriceDecimals: '20000000000',
            slippage: (slippageBps / 100).toFixed(2),
            account: sender,
          });
          const bRes = await httpClient(`${base}/v4/${chainId}/swap?${qs.toString()}`, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            timeoutMs: 12000,
          });
          const p = (() => { try { return JSON.parse(bRes.text || '{}'); } catch { return {}; } })();
          if (bRes.statusCode < 200 || bRes.statusCode >= 300 || !p?.data?.data || !p?.data?.to) {
            sendJson(res, 502, { ok: false, error: p?.error || `openocean_build_http_${bRes.statusCode}` });
            return;
          }
          sendJson(res, 200, {
            ok: true,
            provider: 'openocean',
            chainId,
            to: p.data.to,
            data: p.data.data,
            value: String(p.data.value || '0'),
            gasLimit: String(p.data.estimatedGas || 350000),
            approvalAddress: p.data.to,
          });
          return;
        }
        if (body?.lifiTransactionRequest?.to && body?.lifiTransactionRequest?.data) {
          const tr = body.lifiTransactionRequest;
          sendJson(res, 200, {
            ok: true,
            provider: 'lifi',
            chainId: Number(tr.chainId || chainId),
            to: tr.to,
            data: tr.data,
            value: String(tr.value || '0'),
            gasLimit: String(tr.gasLimit || 400000),
            approvalAddress: body?.approvalAddress || tr.to,
          });
          return;
        }
        sendJson(res, 400, { ok: false, error: 'unsupported_evm_dex_provider' });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/evm-broadcast') {
        const body = await readJsonBody(req);
        const chainId = Number(body?.chainId || 1);
        const rawTxHex = String(body?.rawTxHex || '').trim();
        if (!/^0x[0-9a-fA-F]{40,}$/.test(rawTxHex)) {
          sendJson(res, 400, { ok: false, error: 'invalid_evm_raw_tx_hex' });
          return;
        }
        const rpcs = evmRpcUrlsByChain[chainId] || EVM_RPC_URLS_BY_CHAIN[chainId];
        if (!Array.isArray(rpcs) || rpcs.length === 0) {
          sendJson(res, 400, { ok: false, error: `unsupported_evm_chain_${chainId}` });
          return;
        }
        let txHash = null;
        let lastErr = null;
        for (const u of rpcs) {
          try {
            const r = await httpClient(u, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
              body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [rawTxHex] }),
              timeoutMs: 15000,
            });
            const p = JSON.parse(r.text || '{}');
            if (p?.result && /^0x[0-9a-fA-F]{64}$/.test(String(p.result))) {
              txHash = p.result;
              break;
            }
            lastErr = p?.error?.message || `HTTP ${r.statusCode}`;
          } catch (e) { lastErr = e?.message || String(e); }
        }
        if (!txHash) {
          sendJson(res, 400, { ok: false, error: lastErr || 'evm_broadcast_failed' });
          return;
        }
        pushLog('info', 'l1-gateway', `EVM chainId=${chainId} broadcast ${txHash.slice(0, 14)}...`);
        sendJson(res, 200, { ok: true, chainId, txHash });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/algorand-swap-tx') {
        const body = await readJsonBody(req);
        const sender = String(body?.senderAddress || '').trim();
        const vestigeQuote = body?.vestigeQuote;
        const slippageBps = Math.max(10, Math.min(2000, Number(body?.slippageBps || 100)));
        if (!vestigeQuote || typeof vestigeQuote !== 'object' || !/^[A-Z2-7]{58}$/.test(sender)) {
          sendJson(res, 400, { ok: false, error: 'invalid_algorand_swap_params' });
          return;
        }
        const base = String(vestigeBaseUrl || VESTIGE_BASE_URL).replace(/\/+$/, '');
        const qs = new URLSearchParams({ sender, slippage: (slippageBps / 10000).toFixed(4) });
        const vRes = await httpClient(`${base}/swap/v4/transactions?${qs.toString()}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify(vestigeQuote),
          timeoutMs: 12000,
        });
        if (vRes.statusCode < 200 || vRes.statusCode >= 300) {
          sendJson(res, 502, { ok: false, error: `vestige_build_http_${vRes.statusCode}` });
          return;
        }
        const txns = JSON.parse(vRes.text || '[]');
        sendJson(res, 200, { ok: true, txns });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/algorand-broadcast') {
        const body = await readJsonBody(req);
        const signedGroupBase64 = String(body?.signedGroupBase64 || '').trim();
        if (!signedGroupBase64 || signedGroupBase64.length < 24) {
          sendJson(res, 400, { ok: false, error: 'invalid_algorand_tx_base64' });
          return;
        }
        const base = String((Array.isArray(algodUrls) ? algodUrls[0] : algodUrls) || ALGOD_URLS[0]).replace(/\/+$/, '');
        const aRes = await httpClient(`${base}/v2/transactions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-binary', Accept: 'application/json' },
          body: Buffer.from(signedGroupBase64, 'base64'),
          timeoutMs: 15000,
        });
        const parsed = (() => { try { return JSON.parse(aRes.text || '{}'); } catch { return {}; } })();
        if (aRes.statusCode < 200 || aRes.statusCode >= 300 || !parsed?.txId) {
          sendJson(res, 400, { ok: false, error: parsed?.message || `algod_http_${aRes.statusCode}` });
          return;
        }
        pushLog('info', 'l1-gateway', `Algorand L1 broadcast ${parsed.txId.slice(0, 14)}...`);
        sendJson(res, 200, { ok: true, txHash: parsed.txId, txId: parsed.txId });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/cardano-swap-tx') {
        const body = await readJsonBody(req);
        const sender = String(body?.senderAddress || '').trim();
        const est = body?.estimate || body?.minswapEstimate;
        const slippageBps = Math.max(10, Math.min(2000, Number(body?.slippageBps || 100)));
        if (!est || typeof est !== 'object' || !/^addr1[0-9a-z]{40,}$/.test(sender)) {
          sendJson(res, 400, { ok: false, error: 'invalid_cardano_swap_params' });
          return;
        }
        const base = String(minswapBaseUrl || MINSWAP_BASE_URL).replace(/\/+$/, '');
        const mRes = await httpClient(`${base}/aggregator/build-tx`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            sender,
            min_amount_out: String(est.min_amount_out || est.amount_out),
            estimate: {
              amount: String(est.amount_in),
              token_in: est.token_in,
              token_out: est.token_out,
              slippage: Math.max(0.1, slippageBps / 100),
              paths: est.paths || [],
            },
            amount_in_decimal: false,
          }),
          timeoutMs: 12000,
        });
        const parsed = (() => { try { return JSON.parse(mRes.text || '{}'); } catch { return {}; } })();
        if (mRes.statusCode < 200 || mRes.statusCode >= 300 || !parsed?.cbor) {
          sendJson(res, 400, { ok: false, error: parsed?.message || parsed?.error || `minswap_build_http_${mRes.statusCode}` });
          return;
        }
        sendJson(res, 200, { ok: true, cbor: parsed.cbor });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/cardano-broadcast') {
        const body = await readJsonBody(req);
        const signedTxHex = String(body?.signedTxHex || '').trim().replace(/^0x/i, '');
        if (!/^[0-9a-fA-F]{40,}$/.test(signedTxHex)) {
          sendJson(res, 400, { ok: false, error: 'invalid_cardano_cbor_hex' });
          return;
        }
        const base = String((Array.isArray(koiosUrls) ? koiosUrls[0] : koiosUrls) || KOIOS_URLS[0]).replace(/\/+$/, '');
        const kRes = await httpClient(`${base}/submittx`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/cbor', Accept: 'application/json' },
          body: Buffer.from(signedTxHex, 'hex'),
          timeoutMs: 15000,
        });
        if (kRes.statusCode < 200 || kRes.statusCode >= 300) {
          sendJson(res, 400, { ok: false, error: String(kRes.text || '').slice(0, 160) || `koios_http_${kRes.statusCode}` });
          return;
        }
        const txHash = String(kRes.text || '').trim().replace(/^"|"$/g, '') || body?.txHash || '';
        pushLog('info', 'l1-gateway', `Cardano L1 broadcast ${txHash.slice(0, 14)}...`);
        sendJson(res, 200, { ok: true, txHash });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/cosmos-swap-tx') {
        const body = await readJsonBody(req);
        const routeResp = body?.routeResp || body?.skipRoute;
        const addressList = Array.isArray(body?.addressList) ? body.addressList : [];
        const cosmosAddress = String(body?.cosmosAddress || addressList[0] || '').trim();
        const slippageBps = Math.max(10, Math.min(2000, Number(body?.slippageBps || 100)));
        if (!routeResp || typeof routeResp !== 'object' || addressList.length === 0) {
          sendJson(res, 400, { ok: false, error: 'invalid_cosmos_swap_params' });
          return;
        }
        const skipBase = String(skipGoBaseUrl || SKIP_GO_BASE_URL).replace(/\/+$/, '');
        const lcdBase = String((Array.isArray(cosmosLcdUrls) ? cosmosLcdUrls[0] : cosmosLcdUrls) || COSMOS_LCD_URLS[0]).replace(/\/+$/, '');
        const [msgsRes, accRes] = await Promise.all([
          httpClient(`${skipBase}/v2/fungible/msgs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify({
              source_asset_denom: routeResp.source_asset_denom,
              source_asset_chain_id: routeResp.source_asset_chain_id,
              dest_asset_denom: routeResp.dest_asset_denom,
              dest_asset_chain_id: routeResp.dest_asset_chain_id,
              amount_in: routeResp.amount_in,
              amount_out: routeResp.amount_out,
              address_list: addressList,
              operations: routeResp.operations,
              slippage_tolerance_percent: (slippageBps / 100).toFixed(2),
            }),
            timeoutMs: 12000,
          }),
          /^cosmos1[0-9a-z]{38,}$/.test(cosmosAddress)
            ? httpClient(`${lcdBase}/cosmos/auth/v1beta1/accounts/${encodeURIComponent(cosmosAddress)}`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 8000 }).catch(() => null)
            : Promise.resolve(null),
        ]);
        const msgsParsed = (() => { try { return JSON.parse(msgsRes.text || '{}'); } catch { return {}; } })();
        if (msgsRes.statusCode < 200 || msgsRes.statusCode >= 300 || !Array.isArray(msgsParsed?.msgs) || msgsParsed.msgs.length === 0) {
          sendJson(res, 502, { ok: false, error: msgsParsed?.message || `skip_msgs_http_${msgsRes.statusCode}` });
          return;
        }
        const accParsed = accRes && accRes.statusCode === 200 ? (() => { try { return JSON.parse(accRes.text || '{}'); } catch { return {}; } })() : {};
        const accObj = accParsed?.account?.base_account || accParsed?.account || {};
        sendJson(res, 200, {
          ok: true,
          msgs: msgsParsed.msgs,
          accountNumber: String(accObj.account_number || '0'),
          sequence: String(accObj.sequence || '0'),
          chainId: routeResp.source_asset_chain_id || 'cosmoshub-4',
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/cosmos-broadcast') {
        const body = await readJsonBody(req);
        const txBytesBase64 = String(body?.txBytesBase64 || '').trim();
        if (!txBytesBase64 || txBytesBase64.length < 24) {
          sendJson(res, 400, { ok: false, error: 'invalid_cosmos_tx_base64' });
          return;
        }
        const lcdBase = String((Array.isArray(cosmosLcdUrls) ? cosmosLcdUrls[0] : cosmosLcdUrls) || COSMOS_LCD_URLS[0]).replace(/\/+$/, '');
        const bRes = await httpClient(`${lcdBase}/cosmos/tx/v1beta1/txs`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({ tx_bytes: txBytesBase64, mode: 'BROADCAST_MODE_SYNC' }),
          timeoutMs: 15000,
        });
        const parsed = (() => { try { return JSON.parse(bRes.text || '{}'); } catch { return {}; } })();
        const code = Number(parsed?.tx_response?.code || 0);
        if (bRes.statusCode < 200 || bRes.statusCode >= 300 || code !== 0 || !parsed?.tx_response?.txhash) {
          sendJson(res, 400, { ok: false, error: parsed?.tx_response?.raw_log || `cosmos_broadcast_http_${bRes.statusCode}_code_${code}` });
          return;
        }
        pushLog('info', 'l1-gateway', `Cosmos L1 broadcast ${parsed.tx_response.txhash.slice(0, 14)}...`);
        sendJson(res, 200, { ok: true, txHash: parsed.tx_response.txhash });
        return;
      }

      // Generic Non-Custodial 27-Chain Tx-Params & Broadcast Gateway (strictly zero private keys)
      if ((req.method === 'GET' || req.method === 'POST') && pathname === '/api/l1/tx-params') {
        const body = req.method === 'POST' ? await readJsonBody(req) : {};
        const chain = String(body?.chain || parsedUrl.searchParams.get('chain') || '').trim().toUpperCase();
        const address = String(body?.address || parsedUrl.searchParams.get('address') || '').trim();
        const asset = String(body?.asset || parsedUrl.searchParams.get('asset') || chain).trim().toUpperCase();
        if (!chain) {
          sendJson(res, 400, { ok: false, error: 'missing_chain' });
          return;
        }
        try {
          if (chain === 'BTC' || chain === 'LTC') {
            const base = String((chain === 'BTC' ? btcApiUrls[0] : ltcApiUrls[0]) || '').replace(/\/+$/, '');
            const [utxoRes, feeRes] = await Promise.all([
              httpClient(`${base}/address/${encodeURIComponent(address)}/utxo`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 }),
              httpClient(`${base}/v1/fees/recommended`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 8000 }).catch(() => ({ statusCode: 0 })),
            ]);
            const utxos = utxoRes.statusCode === 200 ? JSON.parse(utxoRes.text || '[]') : [];
            const fees = feeRes.statusCode === 200 ? JSON.parse(feeRes.text || '{}') : {};
            sendJson(res, 200, { ok: true, chain, address, utxos, feeRateSatVb: Number(fees.halfHourFee || fees.fastestFee || (chain === 'BTC' ? 12 : 2)) });
            return;
          }
          if (chain === 'DOGE' || chain === 'DASH') {
            const base = String((chain === 'DOGE' ? dogeApiUrls[0] : dashApiUrls[0]) || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/addrs/${encodeURIComponent(address)}?unspentOnly=true&includeScript=true`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 });
            const p = r.statusCode === 200 ? JSON.parse(r.text || '{}') : {};
            const refs = [...(p.txrefs || []), ...(p.unconfirmed_txrefs || [])];
            const utxos = refs.map((u) => ({ txid: u.tx_hash, vout: u.tx_output_n, valueSats: String(u.value || 0), scriptPubKey: u.script || '' }));
            sendJson(res, 200, { ok: true, chain, address, utxos, balanceSats: String(p.final_balance || 0) });
            return;
          }
          if (chain === 'ZEC') {
            const base = String(zecApiUrls[0] || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/dashboards/address/${encodeURIComponent(address)}`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 });
            const p = r.statusCode === 200 ? JSON.parse(r.text || '{}') : {};
            const d = p?.data?.[address] || {};
            const utxos = (Array.isArray(d.utxo) ? d.utxo : []).map((u) => ({ txid: u.transaction_hash, vout: u.index, valueSats: String(u.value || 0) }));
            sendJson(res, 200, { ok: true, chain, address, utxos, balanceSats: String(d.address?.balance || 0) });
            return;
          }
          if (chain === 'SOL') {
            const rpcUrl = solanaRpcUrls[0];
            const [bhRes, balRes] = await Promise.all([
              httpClient(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getLatestBlockhash', params: [{ commitment: 'confirmed' }] }), timeoutMs: 10000 }),
              address ? httpClient(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'getBalance', params: [address] }), timeoutMs: 10000 }).catch(() => null) : Promise.resolve(null),
            ]);
            const bh = JSON.parse(bhRes.text || '{}')?.result?.value || {};
            const bal = balRes ? JSON.parse(balRes.text || '{}')?.result?.value : 0;
            sendJson(res, 200, { ok: true, chain, address, recentBlockhash: bh.blockhash || null, lastValidBlockHeight: bh.lastValidBlockHeight || 0, balanceLamports: String(bal || 0) });
            return;
          }
          if (chain === 'ADA' || chain === 'NIGHT') {
            const base = String((Array.isArray(koiosUrls) ? koiosUrls[0] : koiosUrls) || KOIOS_URLS[0]).replace(/\/+$/, '');
            const [uRes, tRes] = await Promise.all([
              httpClient(`${base}/address_utxos`, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ _addresses: [address], _extended: true }), timeoutMs: 10000 }),
              httpClient(`${base}/tip`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 8000 }).catch(() => ({ statusCode: 0 })),
            ]);
            const utxos = uRes.statusCode === 200 ? JSON.parse(uRes.text || '[]') : [];
            const tipArr = tRes.statusCode === 200 ? JSON.parse(tRes.text || '[]') : [];
            sendJson(res, 200, { ok: true, chain, address, utxos, absSlot: Number(tipArr?.[0]?.abs_slot || 0) });
            return;
          }
          if (chain === 'ALGO') {
            const base = String((Array.isArray(algodUrls) ? algodUrls[0] : algodUrls) || ALGOD_URLS[0]).replace(/\/+$/, '');
            const r = await httpClient(`${base}/v2/transactions/params`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 });
            const p = r.statusCode === 200 ? JSON.parse(r.text || '{}') : {};
            sendJson(res, 200, { ok: r.statusCode === 200, chain, address, params: p });
            return;
          }
          if (chain === 'NEAR') {
            const rpcUrl = nearRpcUrls[0];
            const pubKeyEd = String(body?.publicKey || parsedUrl.searchParams.get('publicKey') || '').trim();
            const [blkRes, keyRes] = await Promise.all([
              httpClient(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'block', params: { finality: 'final' } }), timeoutMs: 10000 }),
              pubKeyEd && address
                ? httpClient(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'query', params: { request_type: 'view_access_key', finality: 'final', account_id: address, public_key: pubKeyEd } }), timeoutMs: 10000 }).catch(() => null)
                : Promise.resolve(null),
            ]);
            const blk = JSON.parse(blkRes.text || '{}')?.result || {};
            const key = keyRes ? JSON.parse(keyRes.text || '{}')?.result || {} : {};
            sendJson(res, 200, { ok: true, chain, address, blockHash: blk.header?.hash || null, nonce: Number(key.nonce || 0) + 1 });
            return;
          }
          if (chain === 'ATOM') {
            const lcdBase = String((Array.isArray(cosmosLcdUrls) ? cosmosLcdUrls[0] : cosmosLcdUrls) || COSMOS_LCD_URLS[0]).replace(/\/+$/, '');
            const r = await httpClient(`${lcdBase}/cosmos/auth/v1beta1/accounts/${encodeURIComponent(address)}`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 });
            const p = r.statusCode === 200 ? JSON.parse(r.text || '{}') : {};
            const acc = p?.account?.base_account || p?.account || {};
            sendJson(res, 200, { ok: true, chain, address, chainId: 'cosmoshub-4', accountNumber: String(acc.account_number || '0'), sequence: String(acc.sequence || '0') });
            return;
          }
          if (chain === 'SUI' || chain === 'IOTA') {
            const rpcUrl = chain === 'SUI' ? suiRpcUrls[0] : iotaRpcUrls[0];
            const prefix = chain === 'SUI' ? 'suix' : 'iotax';
            const coinType = chain === 'SUI' ? '0x2::sui::SUI' : '0x2::iota::IOTA';
            const [cRes, gRes] = await Promise.all([
              httpClient(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: `${prefix}_getCoins`, params: [address, coinType, null, 20] }), timeoutMs: 10000 }),
              httpClient(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: `${prefix}_getReferenceGasPrice`, params: [] }), timeoutMs: 8000 }).catch(() => null),
            ]);
            const coins = JSON.parse(cRes.text || '{}')?.result?.data || [];
            const gasPrice = gRes ? (JSON.parse(gRes.text || '{}')?.result || '1000') : '1000';
            sendJson(res, 200, { ok: true, chain, address, coins, gasPrice: String(gasPrice) });
            return;
          }
          if (chain === 'KAS') {
            const base = String(kaspaApiUrls[0] || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/addresses/${encodeURIComponent(address)}/utxos`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 });
            const utxos = r.statusCode === 200 ? JSON.parse(r.text || '[]') : [];
            sendJson(res, 200, { ok: true, chain, address, utxos });
            return;
          }
          if (chain === 'DOT') {
            const rpcUrl = polkadotRpcUrls[0];
            const rpcCall = async (method, params) => {
              const r = await httpClient(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), timeoutMs: 10000 });
              return JSON.parse(r.text || '{}')?.result;
            };
            const [genesisHash, blockHash, runtimeVersion, nonce, metadataHex] = await Promise.all([
              rpcCall('chain_getBlockHash', [0]),
              rpcCall('chain_getBlockHash', []),
              rpcCall('state_getRuntimeVersion', []),
              address ? rpcCall('system_accountNextIndex', [address]).catch(() => 0) : Promise.resolve(0),
              rpcCall('state_getMetadata', []).catch(() => null),
            ]);
            sendJson(res, 200, {
              ok: true,
              chain,
              address,
              genesisHash,
              blockHash,
              specVersion: Number(runtimeVersion?.specVersion || 0),
              transactionVersion: Number(runtimeVersion?.transactionVersion || 0),
              nonce: Number(nonce || 0),
              metadataHex,
            });
            return;
          }
          if (chain === 'VET') {
            const base = String(vechainRpcUrls[0] || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/blocks/best`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 });
            const blk = r.statusCode === 200 ? JSON.parse(r.text || '{}') : {};
            const idHex = String(blk?.id || '0x0000000000000000');
            sendJson(res, 200, { ok: Boolean(blk?.id), chain, address, chainTag: 0x4a, blockRef: idHex.slice(0, 18), blockNumber: Number(blk?.number || 0) });
            return;
          }
          if (chain === 'XPR') {
            const base = String(protonRpcUrls[0] || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/v1/chain/get_info`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 });
            const info = r.statusCode === 200 ? JSON.parse(r.text || '{}') : {};
            sendJson(res, 200, { ok: Boolean(info?.chain_id), chain, address, chainId: info.chain_id, headBlockId: info.head_block_id, headBlockTime: info.head_block_time });
            return;
          }
          if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(chain)) {
            const cidMap = { ETH: 1, AVAX: 43114, FLR: 14, XDC: 50, HBAR: 295 };
            const cid = cidMap[chain];
            const normAddr = address.replace(/^xdc/i, '0x');
            const rpcs = evmRpcUrlsByChain[cid] || EVM_RPC_URLS_BY_CHAIN[cid] || [];
            const ethCall = async (method, params) => {
              const r = await httpClient(rpcs[0], { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), timeoutMs: 10000 });
              return JSON.parse(r.text || '{}')?.result;
            };
            const [nonceHex, balHex, gpHex] = await Promise.all([
              ethCall('eth_getTransactionCount', [normAddr, 'pending']),
              ethCall('eth_getBalance', [normAddr, 'latest']),
              ethCall('eth_gasPrice', []),
            ]);
            const gp = BigInt(gpHex || '0x3b9aca00');
            const maxPrio = gp / 10n > 1_000_000_000n ? gp / 10n : 1_000_000_000n;
            sendJson(res, 200, { ok: true, chain, chainId: cid, address: normAddr, nonce: BigInt(nonceHex || '0x0').toString(), nativeBalanceWei: BigInt(balHex || '0x0').toString(), gasPriceWei: gp.toString(), maxPriorityFeePerGasWei: maxPrio.toString(), maxFeePerGasWei: (gp * 2n + maxPrio).toString() });
            return;
          }
          if (chain === 'XRP' || chain === 'XAH') {
            const urls = chain === 'XAH' ? xahauRpcUrls : xrplRpcUrls;
            const info = await rpcJsonWithClient(urls, 'account_info', { account: address, ledger_index: 'validated' }, httpClient, 10000);
            const feeInfo = await rpcJsonWithClient(urls, 'fee', {}, httpClient, 8000).catch(() => null);
            const openFee = Number(feeInfo?.drops?.open_ledger_fee || 0);
            sendJson(res, 200, {
              ok: true,
              chain,
              address,
              exists: Boolean(info?.account_data),
              sequence: Number(info?.account_data?.Sequence || 0),
              drops: String(info?.account_data?.Balance || '0'),
              recommendedFeeDrops: String(Math.max(chain === 'XAH' ? 1500 : 20, Number.isFinite(openFee) ? Math.min(4000, openFee * 2) : 20)),
            });
            return;
          }
          if (chain === 'XLM') {
            const base = String((Array.isArray(stellarHorizonUrls) ? stellarHorizonUrls[0] : stellarHorizonUrls) || STELLAR_HORIZON_URLS[0]).replace(/\/+$/, '');
            const r = await httpClient(`${base}/accounts/${encodeURIComponent(address)}`, { method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000 });
            const acct = r.statusCode === 200 ? JSON.parse(r.text || '{}') : null;
            sendJson(res, 200, { ok: true, chain, address, exists: Boolean(acct?.sequence), sequence: String(acct?.sequence || '0'), nextSequence: acct?.sequence ? (BigInt(acct.sequence) + 1n).toString() : '1' });
            return;
          }
          if (chain === 'XMR') {
            const info = await moneroJsonRpc('get_info', {}, moneroRpcUrls, 10000);
            sendJson(res, 200, { ok: true, chain, address, height: Number(info?.height || 0) });
            return;
          }
          if (chain === 'CC') {
            const cantonUrl = process.env.CANTON_LEDGER_API_URL || null;
            if (!cantonUrl) {
              sendJson(res, 200, { ok: false, chain: 'CC', error: 'canton_participant_not_configured' });
              return;
            }
            sendJson(res, 200, { ok: true, chain: 'CC', address, participantConfigured: true, asset });
            return;
          }
          sendJson(res, 400, { ok: false, error: `unsupported_chain:${chain}` });
        } catch (err) {
          sendJson(res, 502, { ok: false, chain, error: err?.message || 'tx_params_fetch_failed' });
        }
        return;
      }

      if (req.method === 'POST' && pathname === '/api/l1/broadcast') {
        const body = await readJsonBody(req);
        const chain = String(body?.chain || '').trim().toUpperCase();
        if (!chain) {
          sendJson(res, 400, { ok: false, error: 'missing_chain' });
          return;
        }
        try {
          if (chain === 'BTC' || chain === 'LTC') {
            const rawHex = String(body.rawHex || '').trim().toLowerCase();
            if (!/^[0-9a-f]{40,}$/.test(rawHex)) { sendJson(res, 400, { ok: false, error: 'invalid_raw_hex' }); return; }
            const base = String((chain === 'BTC' ? btcApiUrls[0] : ltcApiUrls[0]) || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/tx`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: rawHex, timeoutMs: 15000 });
            if (r.statusCode < 200 || r.statusCode >= 300) { sendJson(res, 400, { ok: false, error: String(r.text || `HTTP ${r.statusCode}`).slice(0, 180) }); return; }
            const txid = String(r.text || '').trim();
            sendJson(res, 200, { ok: true, chain, txid, txHash: txid });
            return;
          }
          if (chain === 'DOGE' || chain === 'DASH') {
            const rawHex = String(body.rawHex || '').trim().toLowerCase();
            if (!/^[0-9a-f]{40,}$/.test(rawHex)) { sendJson(res, 400, { ok: false, error: 'invalid_raw_hex' }); return; }
            const base = String((chain === 'DOGE' ? dogeApiUrls[0] : dashApiUrls[0]) || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/txs/push`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ tx: rawHex }), timeoutMs: 15000 });
            const p = (() => { try { return JSON.parse(r.text || '{}'); } catch { return {}; } })();
            const txid = p?.tx?.hash || body.txid || null;
            if (r.statusCode < 200 || r.statusCode >= 300 || !txid) { sendJson(res, 400, { ok: false, error: p?.error || `HTTP ${r.statusCode}` }); return; }
            sendJson(res, 200, { ok: true, chain, txid, txHash: txid });
            return;
          }
          if (chain === 'ZEC') {
            const rawHex = String(body.rawHex || '').trim().toLowerCase();
            if (!/^[0-9a-f]{40,}$/.test(rawHex)) { sendJson(res, 400, { ok: false, error: 'invalid_raw_hex' }); return; }
            const base = String(zecApiUrls[0] || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/push/transaction`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ data: rawHex }), timeoutMs: 15000 });
            const p = (() => { try { return JSON.parse(r.text || '{}'); } catch { return {}; } })();
            const txid = p?.data?.transaction_hash || body.txid || null;
            if (r.statusCode < 200 || r.statusCode >= 300 || !txid) { sendJson(res, 400, { ok: false, error: p?.context?.error || `HTTP ${r.statusCode}` }); return; }
            sendJson(res, 200, { ok: true, chain, txid, txHash: txid });
            return;
          }
          if (chain === 'SOL') {
            const b64 = String(body.signedTxBase64 || '').trim();
            if (!b64) { sendJson(res, 400, { ok: false, error: 'missing_signedTxBase64' }); return; }
            const r = await httpClient(solanaRpcUrls[0], { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'sendTransaction', params: [b64, { encoding: 'base64', preflightCommitment: 'confirmed' }] }), timeoutMs: 15000 });
            const p = JSON.parse(r.text || '{}');
            if (!p?.result) { sendJson(res, 400, { ok: false, error: p?.error?.message || 'sol_broadcast_failed' }); return; }
            sendJson(res, 200, { ok: true, chain, txid: p.result, txHash: p.result });
            return;
          }
          if (chain === 'ADA' || chain === 'NIGHT') {
            const rawHex = String(body.signedTxHex || body.rawHex || '').trim().replace(/^0x/i, '');
            const base = String((Array.isArray(koiosUrls) ? koiosUrls[0] : koiosUrls) || KOIOS_URLS[0]).replace(/\/+$/, '');
            const r = await httpClient(`${base}/submittx`, { method: 'POST', headers: { 'Content-Type': 'application/cbor' }, body: Buffer.from(rawHex, 'hex'), timeoutMs: 15000 });
            if (r.statusCode < 200 || r.statusCode >= 300) { sendJson(res, 400, { ok: false, error: String(r.text || `HTTP ${r.statusCode}`).slice(0, 180) }); return; }
            const txid = String(r.text || '').trim().replace(/^"|"$/g, '') || body.txid || '';
            sendJson(res, 200, { ok: true, chain, txid, txHash: txid });
            return;
          }
          if (chain === 'ALGO') {
            const b64 = String(body.signedGroupBase64 || body.signedTxBase64 || '').trim();
            const base = String((Array.isArray(algodUrls) ? algodUrls[0] : algodUrls) || ALGOD_URLS[0]).replace(/\/+$/, '');
            const r = await httpClient(`${base}/v2/transactions`, { method: 'POST', headers: { 'Content-Type': 'application/x-binary', Accept: 'application/json' }, body: Buffer.from(b64, 'base64'), timeoutMs: 15000 });
            const p = (() => { try { return JSON.parse(r.text || '{}'); } catch { return {}; } })();
            if (r.statusCode < 200 || r.statusCode >= 300 || !p?.txId) { sendJson(res, 400, { ok: false, error: p?.message || `HTTP ${r.statusCode}` }); return; }
            sendJson(res, 200, { ok: true, chain, txid: p.txId, txHash: p.txId });
            return;
          }
          if (chain === 'NEAR') {
            const b64 = String(body.signedTxBase64 || '').trim();
            const r = await httpClient(nearRpcUrls[0], { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'broadcast_tx_commit', params: [b64] }), timeoutMs: 20000 });
            const p = JSON.parse(r.text || '{}');
            const txid = p?.result?.transaction?.hash || body.txid || null;
            if (!txid || p?.error) { sendJson(res, 400, { ok: false, error: p?.error?.message || 'near_broadcast_failed' }); return; }
            sendJson(res, 200, { ok: true, chain, txid, txHash: txid });
            return;
          }
          if (chain === 'ATOM') {
            const b64 = String(body.txBytesBase64 || '').trim();
            const lcdBase = String((Array.isArray(cosmosLcdUrls) ? cosmosLcdUrls[0] : cosmosLcdUrls) || COSMOS_LCD_URLS[0]).replace(/\/+$/, '');
            const r = await httpClient(`${lcdBase}/cosmos/tx/v1beta1/txs`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ tx_bytes: b64, mode: 'BROADCAST_MODE_SYNC' }), timeoutMs: 15000 });
            const p = JSON.parse(r.text || '{}');
            const code = Number(p?.tx_response?.code || 0);
            if (r.statusCode < 200 || r.statusCode >= 300 || code !== 0 || !p?.tx_response?.txhash) { sendJson(res, 400, { ok: false, error: p?.tx_response?.raw_log || 'cosmos_broadcast_failed' }); return; }
            sendJson(res, 200, { ok: true, chain, txid: p.tx_response.txhash, txHash: p.tx_response.txhash });
            return;
          }
          if (chain === 'SUI' || chain === 'IOTA') {
            const rpcUrl = chain === 'SUI' ? suiRpcUrls[0] : iotaRpcUrls[0];
            const method = chain === 'SUI' ? 'sui_executeTransactionBlock' : 'iota_executeTransactionBlock';
            const txBytesBase64 = String(body.txBytesBase64 || '').trim();
            const sigs = Array.isArray(body.signatures) ? body.signatures : (body.serializedSignatureBase64 ? [body.serializedSignatureBase64] : []);
            const r = await httpClient(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: [txBytesBase64, sigs, { showEffects: true }, 'WaitForLocalExecution'] }), timeoutMs: 20000 });
            const p = JSON.parse(r.text || '{}');
            const digest = p?.result?.digest || body.txid || null;
            if (!digest || p?.error) { sendJson(res, 400, { ok: false, error: p?.error?.message || 'move_broadcast_failed' }); return; }
            sendJson(res, 200, { ok: true, chain, txid: digest, txHash: digest });
            return;
          }
          if (chain === 'KAS') {
            const base = String(kaspaApiUrls[0] || '').replace(/\/+$/, '');
            const payload = body.rpcBody || body.transaction || body;
            const r = await httpClient(`${base}/transactions`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload), timeoutMs: 15000 });
            const p = (() => { try { return JSON.parse(r.text || '{}'); } catch { return {}; } })();
            const txid = p?.transactionId || p?.txid || body.txid || null;
            if (r.statusCode < 200 || r.statusCode >= 300 || !txid) { sendJson(res, 400, { ok: false, error: p?.error || `HTTP ${r.statusCode}` }); return; }
            sendJson(res, 200, { ok: true, chain, txid, txHash: txid });
            return;
          }
          if (chain === 'DOT') {
            const extHex = String(body.extrinsicHex || body.rawHex || '').trim();
            const r = await httpClient(polkadotRpcUrls[0], { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'author_submitExtrinsic', params: [extHex.startsWith('0x') ? extHex : `0x${extHex}`] }), timeoutMs: 15000 });
            const p = JSON.parse(r.text || '{}');
            if (!p?.result || p?.error) { sendJson(res, 400, { ok: false, error: p?.error?.message || 'dot_broadcast_failed' }); return; }
            sendJson(res, 200, { ok: true, chain, txid: p.result, txHash: p.result });
            return;
          }
          if (chain === 'VET') {
            const rawHex = String(body.rawHex || '').trim();
            const base = String(vechainRpcUrls[0] || '').replace(/\/+$/, '');
            const r = await httpClient(`${base}/transactions`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ raw: rawHex.startsWith('0x') ? rawHex : `0x${rawHex}` }), timeoutMs: 15000 });
            const p = (() => { try { return JSON.parse(r.text || '{}'); } catch { return {}; } })();
            if (r.statusCode < 200 || r.statusCode >= 300 || !p?.id) { sendJson(res, 400, { ok: false, error: String(r.text || `HTTP ${r.statusCode}`).slice(0, 180) }); return; }
            sendJson(res, 200, { ok: true, chain, txid: p.id, txHash: p.id });
            return;
          }
          if (chain === 'XPR') {
            const base = String(protonRpcUrls[0] || '').replace(/\/+$/, '');
            const pushBody = body.pushTransactionBody || body;
            const r = await httpClient(`${base}/v1/chain/push_transaction`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(pushBody), timeoutMs: 15000 });
            const p = (() => { try { return JSON.parse(r.text || '{}'); } catch { return {}; } })();
            const txid = p?.transaction_id || p?.processed?.id || null;
            if (r.statusCode < 200 || r.statusCode >= 300 || !txid) { sendJson(res, 400, { ok: false, error: p?.error?.details?.[0]?.message || `HTTP ${r.statusCode}` }); return; }
            sendJson(res, 200, { ok: true, chain, txid, txHash: txid });
            return;
          }
          if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(chain)) {
            const cidMap = { ETH: 1, AVAX: 43114, FLR: 14, XDC: 50, HBAR: 295 };
            const cid = Number(body.chainId || cidMap[chain]);
            const rawTxHex = String(body.rawTxHex || body.rawHex || '').trim();
            const rpcs = evmRpcUrlsByChain[cid] || EVM_RPC_URLS_BY_CHAIN[cid] || [];
            const r = await httpClient(rpcs[0], { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [rawTxHex] }), timeoutMs: 15000 });
            const p = JSON.parse(r.text || '{}');
            if (!p?.result) { sendJson(res, 400, { ok: false, error: p?.error?.message || 'evm_broadcast_failed' }); return; }
            sendJson(res, 200, { ok: true, chain, chainId: cid, txid: p.result, txHash: p.result });
            return;
          }
          if (chain === 'XRP' || chain === 'XAH') {
            const txBlobHex = String(body.txBlobHex || '').trim().toUpperCase();
            const urls = chain === 'XAH' ? xahauRpcUrls : xrplRpcUrls;
            const sub = await rpcJsonWithClient(urls, 'submit', { tx_blob: txBlobHex }, httpClient, 15000);
            const eng = String(sub.engine_result || sub.status || '');
            const txHash = String(body.txHash || sub.tx_json?.hash || '').toUpperCase();
            if (!['tesSUCCESS', 'terQUEUED', 'tefALREADY'].includes(eng) && !eng.startsWith('tes')) {
              sendJson(res, 400, { ok: false, error: sub.engine_result_message || eng || 'xrpl_submit_failed' });
              return;
            }
            sendJson(res, 200, { ok: true, chain, txid: txHash, txHash, engineResult: eng });
            return;
          }
          if (chain === 'XLM') {
            const envB64 = String(body.envelopeBase64 || body.tx || '').trim();
            const base = String((Array.isArray(stellarHorizonUrls) ? stellarHorizonUrls[0] : stellarHorizonUrls) || STELLAR_HORIZON_URLS[0]).replace(/\/+$/, '');
            const r = await httpClient(`${base}/transactions`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: `tx=${encodeURIComponent(envB64)}`, timeoutMs: 15000 });
            const p = (() => { try { return JSON.parse(r.text || '{}'); } catch { return {}; } })();
            if (r.statusCode < 200 || r.statusCode >= 300 || !p?.hash) { sendJson(res, 400, { ok: false, error: p?.title || 'stellar_broadcast_failed' }); return; }
            sendJson(res, 200, { ok: true, chain, txid: p.hash, txHash: p.hash });
            return;
          }
          if (chain === 'XMR') {
            const rawHex = String(body.rawHex || '').trim().toLowerCase();
            const bc = await moneroPost('/sendrawtransaction', { tx_as_hex: rawHex, do_not_relay: false }, moneroRpcUrls, 15000);
            const ok = bc?.status === 'OK';
            sendJson(res, ok ? 200 : 400, { ok, chain, txid: body.txid || '', txHash: body.txid || '', status: bc?.status || 'ERROR', reason: bc?.reason || null });
            return;
          }
          if (chain === 'CC') {
            sendJson(res, 403, { ok: false, error: 'canton_command_submission_disabled_on_public_proxy' });
            return;
          }
          sendJson(res, 400, { ok: false, error: `unsupported_chain:${chain}` });
        } catch (err) {
          sendJson(res, 502, { ok: false, chain, error: err?.message || 'broadcast_failed' });
        }
        return;
      }

      // 3. Private Operator Dashboard Auth & Endpoints
      if (pathname === '/operator/logout') {
        res.writeHead(302, {
          Location: '/operator',
          'Set-Cookie': `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${isTls ? '; Secure' : ''}`,
          'Cache-Control': 'no-store',
        });
        res.end();
        return;
      }

      if (pathname === '/api/operator/login' && req.method === 'POST') {
        const ip = String(req.socket?.remoteAddress || 'unknown');
        const nowTs = Date.now();
        const prevHits = (operatorLoginAttempts.get(ip) || []).filter((t) => nowTs - t < 60_000);
        if (prevHits.length >= 10) {
          sendJson(res, 429, { ok: false, error: 'too_many_login_attempts' });
          return;
        }
        const rawBody = await readJsonBody(req).catch(() => ({}));
        const candToken = String(rawBody?.token || '').trim();
        if (!isValidOperatorToken(candToken)) {
          prevHits.push(nowTs);
          operatorLoginAttempts.set(ip, prevHits);
          sendJson(res, 401, { ok: false, error: 'invalid_operator_token' });
          return;
        }
        operatorLoginAttempts.delete(ip);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(candToken)}; HttpOnly; SameSite=Strict; Path=/${isTls ? '; Secure' : ''}`,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      if (pathname === '/operator' || pathname.startsWith('/api/operator/')) {
        const { token, source } = extractCandidateToken(req, parsedUrl);
        const authed = isValidOperatorToken(token);

        if (pathname === '/operator' && req.method === 'GET') {
          if (authed && source === 'query') {
            res.writeHead(302, {
              Location: '/operator',
              'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/${isTls ? '; Secure' : ''}`,
              'Cache-Control': 'no-store',
            });
            res.end();
            return;
          }
          if (!authed) {
            res.writeHead(401, {
              'Content-Type': 'text/html; charset=utf-8',
              'Cache-Control': 'no-store',
            });
            res.end(renderOperatorLoginHtml(token ? 'Invalid operator token.' : ''));
            return;
          }
          const opHtmlPath = path.join(resolvedWebDir, 'operator.html');
          if (!fs.existsSync(opHtmlPath)) {
            res.writeHead(404, { 'Content-Type': 'text/plain' });
            res.end('operator.html not found');
            return;
          }
          const nonce = crypto.randomBytes(16).toString('base64');
          const opHtml = fs.readFileSync(opHtmlPath, 'utf8').replace('<script>', `<script nonce="${nonce}">`);
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer',
            'Content-Security-Policy': `default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'self'`,
          });
          res.end(opHtml);
          return;
        }

        if (!authed) {
          sendJson(res, 401, { ok: false, error: 'operator_auth_required' });
          return;
        }

        if (req.method === 'GET' && pathname === '/api/operator/overview') {
          const pubMeta = buildPublicMeta();
          const liveState = readJsonSafe(stateFile, null);
          const diag = readJsonSafe(path.join(cacheDir || process.env.SUPERDEX_CACHE_DIR || '/contract/cache', 'rpc-diag.json'), null);
          const enclave = inspectLocalSafeEnclave(keyDir);
          const rfqList = sanitizeRfqIntents(liveState?.rfqIntents);
          const rfqSummary = {
            total: rfqList.length,
            open: rfqList.filter((i) => i.status === 'open').length,
            locked: rfqList.filter((i) => i.status === 'locked').length,
            deliverySubmitted: rfqList.filter((i) => i.status === 'delivery_submitted').length,
            settled: rfqList.filter((i) => i.status === 'settled').length,
            intents: rfqList,
          };
          if (metricsHistory.length === 0 || Date.now() - metricsHistory[metricsHistory.length - 1].ts > 5000) {
            recordMetricSample();
          }
          const mem = process.memoryUsage();
          const runtimeMetrics = {
            uptimeSec: Math.max(0, Math.floor((Date.now() - startedAtMs) / 1000)),
            rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
            heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
            heapTotalMb: Number((mem.heapTotal / (1024 * 1024)).toFixed(1)),
            cpuLoad1m: Array.isArray(os.loadavg()) ? Number((os.loadavg()[0] || 0).toFixed(2)) : 0,
            nodeVersion: process.version,
            pid: process.pid,
            httpRequestsTotal,
            federationAnnouncementsTotal,
          };
          const quorumSecurity = computeDaemonQuorumSecurity({
            quorumSize: pubMeta.quorumSize,
            quorumThreshold: pubMeta.quorumThreshold,
            nodes: pubMeta.nodes,
          });
          const leaseTelemetry = await getLeaseTelemetry(parsedUrl.searchParams.get('refresh') === '1');
          const solverRegistry = Object.values(liveState?.solverRegistry || {}).filter(Boolean);
          sendJson(res, 200, {
            ok: true,
            ...pubMeta,
            operatorAddress: leaseTelemetry.operatorAddress || null,
            leaseTelemetry,
            leaseAlertConfig: {
              webhookUrl: leaseAlertConfig.webhookUrl,
              warnHours: [...leaseAlertConfig.warnHours],
              updatedAtMs: leaseAlertConfig.updatedAtMs,
              lastAlertDispatchedAtMs,
              lastAlertSummary,
            },
            safeEnclave: enclave,
            quorumSecurity,
            runtimeMetrics,
            metricsHistory: [...metricsHistory],
            recentLogs: [...eventLogs].reverse(),
            federation: {
              enabled: federationEnabled,
              rfqFeedUrl: '/api/federation/rfqs',
              announceUrl: '/api/federation/announce',
              peersUrl: '/api/federation/peers',
              activeSolvers: pruneActiveSolvers(),
              knownPeers: [...knownFederationPeers],
              solverRegistry,
            },
            vaultTotals: liveState?.vaultTotals || {},
            treasuryBalances: liveState?.treasuryBalances || {},
            rfqSummary,
            rpcDiagnostics: diag,
            timestampMs: Date.now(),
          });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/operator/lease-alerts') {
          const body = await readJsonBody(req);
          const rawWebhook = body?.webhookUrl !== undefined && body?.webhookUrl !== null
            ? String(body.webhookUrl).trim()
            : '';
          if (rawWebhook) {
            let parsedWh;
            try {
              parsedWh = new URL(rawWebhook);
            } catch {
              sendJson(res, 400, { ok: false, error: 'invalid_webhook_url' });
              return;
            }
            const allowedProtocol =
              parsedWh.protocol === 'https:' ||
              (effectiveAllowPrivateWebhooks && parsedWh.protocol === 'http:' && (parsedWh.hostname === '127.0.0.1' || parsedWh.hostname === 'localhost'));
            if (!allowedProtocol) {
              sendJson(res, 400, { ok: false, error: 'webhook_must_be_https' });
              return;
            }
            if (!effectiveAllowPrivateWebhooks && isBlockedPrivateWebhookHost(parsedWh.hostname)) {
              sendJson(res, 400, { ok: false, error: 'webhook_private_host_forbidden' });
              return;
            }
            leaseAlertConfig.webhookUrl = rawWebhook;
          } else {
            leaseAlertConfig.webhookUrl = null;
          }
          if (Array.isArray(body?.warnHours)) {
            const cleanHours = [...new Set(
              body.warnHours
                .map((h) => Number(h))
                .filter((h) => Number.isFinite(h) && h > 0 && h <= 720)
            )].sort((a, b) => b - a);
            if (cleanHours.length > 0) {
              leaseAlertConfig.warnHours = cleanHours;
            }
          }
          leaseAlertConfig.updatedAtMs = Date.now();
          dispatchedLeaseAlerts.clear();

          if (leaseAlertFilePath) {
            try {
              fs.mkdirSync(path.dirname(leaseAlertFilePath), { recursive: true });
              fs.writeFileSync(
                leaseAlertFilePath,
                JSON.stringify(leaseAlertConfig, null, 2),
                { mode: 0o600 }
              );
            } catch {
              // RAM-only persistence when container cache dir is read-only
            }
          }

          pushLog(
            'info',
            'lease-watchdog',
            `Updated shutoff & EVR alerts (webhook=${leaseAlertConfig.webhookUrl ? 'configured' : 'cleared'}, warnHours=[${leaseAlertConfig.warnHours.join(', ')}])`
          );
          const checkResult = await checkAndDispatchLeaseAlerts().catch((err) => ({
            checked: false,
            error: err?.message || String(err),
          }));
          sendJson(res, 200, {
            ok: true,
            leaseAlertConfig: {
              webhookUrl: leaseAlertConfig.webhookUrl,
              warnHours: [...leaseAlertConfig.warnHours],
              updatedAtMs: leaseAlertConfig.updatedAtMs,
              lastAlertDispatchedAtMs,
              lastAlertSummary,
            },
            checkResult,
          });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/operator/federation-peers') {
          const body = await readJsonBody(req);
          const action = String(body.action || 'add').trim().toLowerCase();
          const normUrl = normalizeFederationPeerUrl(body.peerUrl);
          if (!normUrl) {
            sendJson(res, 400, { ok: false, error: 'invalid_peer_url_https_required' });
            return;
          }
          if (action === 'remove') {
            knownFederationPeers.delete(normUrl);
            pushLog('info', 'solver-federation', `Operator removed federation peer ${normUrl}`);
          } else {
            if (knownFederationPeers.size >= MAX_FEDERATION_PEERS && !knownFederationPeers.has(normUrl)) {
              sendJson(res, 400, { ok: false, error: 'max_federation_peers_reached' });
              return;
            }
            knownFederationPeers.add(normUrl);
            pushLog('info', 'solver-federation', `Operator added federation peer ${normUrl}`);
          }
          sendJson(res, 200, { ok: true, peers: [...knownFederationPeers] });
          return;
        }

        if (req.method === 'GET' && pathname === '/api/operator/check-update') {
          const pubMeta = buildPublicMeta();
          const repo = String(parsedUrl.searchParams.get('repo') || pubMeta.repo || 'XRPLNick/superdex');
          if (!isValidGithubRepoSlug(repo)) {
            sendJson(res, 400, { ok: false, error: 'invalid_github_repo_slug' });
            return;
          }
          const branch = String(parsedUrl.searchParams.get('branch') || pubMeta.branch || 'main');
          const base = String(githubApiBase).replace(/\/+$/, '');
          const ghHeaders = {
            Accept: 'application/vnd.github+json',
            'User-Agent': `superdex-operator/${pubMeta.version}`,
          };
          const commitRes = await httpClient(`${base}/repos/${repo}/commits/${encodeURIComponent(branch)}`, {
            method: 'GET',
            headers: ghHeaders,
            timeoutMs: 8000,
          });
          if (commitRes.statusCode < 200 || commitRes.statusCode >= 300) {
            sendJson(res, 502, { ok: false, error: `github_http_${commitRes.statusCode}` });
            return;
          }
          const commitJson = JSON.parse(commitRes.text || '{}');
          const remoteSha = String(commitJson?.sha || '').trim() || null;
          const latestCommitMessage = String(commitJson?.commit?.message || '').split('\n')[0] || '';
          const latestCommitDate = commitJson?.commit?.committer?.date || commitJson?.commit?.author?.date || null;
          let latestRelease = null;
          try {
            const relRes = await httpClient(`${base}/repos/${repo}/releases/latest`, {
              method: 'GET',
              headers: ghHeaders,
              timeoutMs: 6000,
            });
            if (relRes.statusCode >= 200 && relRes.statusCode < 300) {
              const rel = JSON.parse(relRes.text || '{}');
              latestRelease = { tagName: rel.tag_name || null, htmlUrl: rel.html_url || null, publishedAt: rel.published_at || null };
            }
          } catch {
            // no releases yet is normal
          }
          const localSha = pubMeta.commitSha || null;
          const upToDate = Boolean(localSha && remoteSha && localSha.toLowerCase() === remoteSha.toLowerCase());
          pushLog(
            upToDate ? 'info' : 'warn',
            'github-sync',
            `GitHub check ${repo}@${branch}: ${upToDate ? 'UP_TO_DATE' : 'UPDATE_AVAILABLE'} (local=${(localSha || 'none').slice(0, 7)}, remote=${(remoteSha || 'none').slice(0, 7)})`
          );
          sendJson(res, 200, {
            ok: true,
            repo,
            branch,
            upToDate,
            status: upToDate ? 'UP_TO_DATE' : 'UPDATE_AVAILABLE',
            localVersion: pubMeta.version,
            localSha,
            remoteSha,
            latestCommitMessage,
            latestCommitDate,
            latestRelease,
            upgradeCommand: 'npm run update',
          });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/operator/test-webhook') {
          const body = await readJsonBody(req);
          const webhookUrl = String(body.webhookUrl || '').trim();
          let parsedWh;
          try {
            parsedWh = new URL(webhookUrl);
          } catch {
            sendJson(res, 400, { ok: false, error: 'invalid_webhook_url' });
            return;
          }
          const allowedProtocol =
            parsedWh.protocol === 'https:' ||
            (effectiveAllowPrivateWebhooks && parsedWh.protocol === 'http:' && (parsedWh.hostname === '127.0.0.1' || parsedWh.hostname === 'localhost'));
          if (!allowedProtocol) {
            sendJson(res, 400, { ok: false, error: 'webhook_must_be_https' });
            return;
          }
          if (!effectiveAllowPrivateWebhooks && isBlockedPrivateWebhookHost(parsedWh.hostname)) {
            sendJson(res, 400, { ok: false, error: 'webhook_private_host_forbidden' });
            return;
          }
          const pubMeta = buildPublicMeta();
          const summary = `[SuperDex Operator Alert] Test notification from ${pubMeta.clusterId || 'superdex'} (${pubMeta.repo}@${pubMeta.branch}, sha=${(pubMeta.commitSha || 'local').slice(0, 7)})`;
          const whRes = await httpClient(webhookUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content: summary, text: summary, clusterId: pubMeta.clusterId, commitSha: pubMeta.commitSha }),
            timeoutMs: 8000,
          });
          sendJson(res, 200, {
            ok: whRes.statusCode >= 200 && whRes.statusCode < 300,
            statusCode: whRes.statusCode,
          });
          return;
        }

        sendJson(res, 404, { ok: false, error: 'unknown_operator_endpoint' });
        return;
      }

      // 4. Static Public SuperDex Web Trading Terminal
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { 'Content-Type': 'text/plain' });
        res.end('Method Not Allowed');
        return;
      }
      const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      if (rel === 'operator.html') {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }
      const safeTarget = path.resolve(resolvedWebDir, rel);
      if (!safeTarget.startsWith(resolvedWebDir + path.sep) && safeTarget !== resolvedWebDir) {
        res.writeHead(403, { 'Content-Type': 'text/plain' });
        res.end('Forbidden');
        return;
      }
      if (!fs.existsSync(safeTarget) || fs.statSync(safeTarget).isDirectory()) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }
      const ext = path.extname(safeTarget).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=60',
      });
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      fs.createReadStream(safeTarget).pipe(res);
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, error: err?.message || 'internal_server_error' });
      }
    }
  };

  const handleUpgrade = (req, clientSocket, head) => {
    try {
      const parsed = new URL(req.url || '/', 'http://localhost');
      const isWsTunnel = parsed.pathname === '/ws' || parsed.pathname === '/hpws';
      if (!isWsTunnel || !(resolvedInternalUserPort > 0 && resolvedInternalUserPort <= 65535)) {
        clientSocket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
        clientSocket.destroy();
        return;
      }
      const upstream = tls.connect({
        host: '127.0.0.1',
        port: resolvedInternalUserPort,
        rejectUnauthorized: false,
      });
      const cleanup = () => {
        if (!clientSocket.destroyed) clientSocket.destroy();
        if (!upstream.destroyed) upstream.destroy();
      };
      upstream.once('secureConnect', () => {
        const hdrLines = [`GET / HTTP/1.1`];
        for (let i = 0; i < (req.rawHeaders || []).length; i += 2) {
          const hk = req.rawHeaders[i];
          const hv = req.rawHeaders[i + 1];
          if (!hk || hk.toLowerCase() === 'host') continue;
          hdrLines.push(`${hk}: ${hv}`);
        }
        hdrLines.push(`Host: 127.0.0.1:${resolvedInternalUserPort}`, '', '');
        upstream.write(hdrLines.join('\r\n'));
        if (head && head.length > 0) upstream.write(head);
        clientSocket.pipe(upstream);
        upstream.pipe(clientSocket);
      });
      upstream.on('error', cleanup);
      upstream.on('close', cleanup);
      clientSocket.on('error', cleanup);
      clientSocket.on('close', cleanup);
    } catch {
      if (!clientSocket.destroyed) clientSocket.destroy();
    }
  };

  const httpServer = http.createServer(handleRequest);
  httpServer.on('upgrade', handleUpgrade);
  const hasTls = Boolean(tlsCertPath && tlsKeyPath && fs.existsSync(tlsCertPath) && fs.existsSync(tlsKeyPath));
  let httpsServer = null;
  if (hasTls) {
    httpsServer = https.createServer(
      {
        cert: fs.readFileSync(tlsCertPath),
        key: fs.readFileSync(tlsKeyPath),
      },
      handleRequest
    );
    httpsServer.on('upgrade', handleUpgrade);
  }

  // Dual HTTPS + HTTP multiplexer on a single TCP port (peeks TLS ClientHello byte 0x16)
  const frontServer = hasTls
    ? net.createServer((socket) => {
        socket.setTimeout(15000, () => socket.destroy());
        socket.once('readable', () => {
          const chunk = socket.read(1);
          if (!chunk || chunk.length === 0) {
            socket.destroy();
            return;
          }
          socket.setTimeout(0);
          socket.unshift(chunk);
          if (chunk[0] === 0x16) {
            httpsServer.emit('connection', socket);
          } else {
            httpServer.emit('connection', socket);
          }
        });
        socket.on('error', () => {});
      })
    : httpServer;

  return {
    server: frontServer,
    httpServer,
    httpsServer,
    hasTls,
    listen(port, host = '0.0.0.0') {
      return new Promise((resolve, reject) => {
        frontServer.once('error', reject);
        frontServer.listen(port, host, () => {
          const addr = frontServer.address();
          resolve({ port: typeof addr === 'object' ? addr.port : port, host, hasTls });
        });
      });
    },
    close() {
      clearInterval(metricsTimer);
      clearInterval(leaseWatchdogTimer);
      for (const w of [...quotePollWaiters]) {
        if (typeof w.abort === 'function') w.abort();
        else if (typeof w.wake === 'function') w.wake();
      }
      quotePollWaiters.clear();
      for (const rec of pendingQuoteRequests.values()) {
        rec.closed = true;
        if (typeof rec.earlyResolve === 'function') rec.earlyResolve();
      }
      pendingQuoteRequests.clear();
      return new Promise((resolve) => {
        frontServer.close(() => resolve());
      });
    },
  };
}

async function runDaemonMain() {
  const baseDir = __dirname;
  // Never keep a working directory inside HotPocket's FUSE contract_fs mount.
  try {
    process.chdir(baseDir);
  } catch {
    // ignore chdir failure
  }
  const contractDir = process.env.CONTRACT_DIR || '/contract';
  const sashiVars = parseEnvVarsFile(path.join(contractDir, 'env.vars'));
  const clusterWebMeta = readJsonSafe(path.join(baseDir, 'cluster-web.json'), {});
  const webDir = fs.existsSync(path.join(baseDir, 'web'))
    ? path.join(baseDir, 'web')
    : path.resolve(baseDir, '..', 'web');

  const port = Number(
    process.env.SUPERDEX_WEB_PORT ||
      process.env.GP_TCP_PORT_1 ||
      sashiVars.INTERNAL_GPTCP1_PORT ||
      sashiVars.EXTERNAL_GPTCP1_PORT ||
      clusterWebMeta.gpTcpPort ||
      8420
  );
  const host = process.env.SUPERDEX_WEB_HOST || '0.0.0.0';
  const tlsCertPath = process.env.SUPERDEX_TLS_CERT || path.join(contractDir, 'cfg', 'tlscert.pem');
  const tlsKeyPath = process.env.SUPERDEX_TLS_KEY || path.join(contractDir, 'cfg', 'tlskey.pem');
  const stateFile = process.env.SUPERDEX_STATE_FILE || path.join(contractDir, 'contract_fs', 'seed', 'state', 'state.json');

  const daemon = createSashimonoWebServer({
    webDir,
    clusterWebMeta,
    stateFile,
    keyDir: process.env.SUPERDEX_KEY_DIR || null,
    cacheDir: process.env.SUPERDEX_CACHE_DIR || path.join(contractDir, 'cache'),
    tlsCertPath,
    tlsKeyPath,
    sashiVars,
  });

  const info = await daemon.listen(port, host);
  console.log(
    `[superdex-web-daemon] listening on ${info.host}:${info.port} (tls=${info.hasTls}, webDir=${webDir})`
  );
}

if (require.main === module) {
  runDaemonMain().catch((err) => {
    console.error('[superdex-web-daemon] fatal:', err?.message || err);
    process.exit(1);
  });
}

module.exports = {
  parseEnvVarsFile,
  sha256Hex,
  constantTimeHexEqual,
  canonicalStringifyDaemon,
  isValidChainAddressDaemon,
  verifyEd25519Announcement,
  verifyEd25519ExecutableQuote,
  fetchLiveUsdPricesDaemon,
  quoteLiveOrderbooksFromDaemon,
  quoteDirectPassthroughFromDaemon,
  quoteMultiHopPassthroughFromDaemon,
  findDaemonCandidatePaths,
  isSingleTxChainableDaemonRoute,
  computeDaemonQuorumSecurity,
  EVERNODE_MOMENT_BASE_IDX,
  EVERNODE_MOMENT_SIZE_SEC,
  EVN_EXTEND_SUCCESS_HEX,
  momentToUnixTimestampMsDaemon,
  parseXahauExtendSuccessMemos,
  computeClusterLeaseTelemetry,
  createSashimonoWebServer,
};
