(() => {
  'use strict';

  const {
    amounts,
    amm,
    orderbook,
    matcher,
    client,
    aggregator,
    txCodecs,
    taproot,
    solana,
    algorand,
    cardano,
    near,
    evm,
    cosmos,
    suiIota,
    zcashDash,
    monero,
    kaspa,
    polkadot,
    proton,
    canton,
    qr,
  } = window.SuperDexSDK;
  const Icons = window.SuperDexIcons;

  // -------------------------------------------------------------------------
  // Authoritative 10-Chain / 16-Asset Config & Real Mainnet Receipts
  // -------------------------------------------------------------------------
  const SANDBOX_CONFIG = {
    clusterId: 'superdex-mainnet-v1',
    maxSwapHops: 4,
    ammBaseFeeBps: 15,
    protocolTreasuryShareBps: 2000,
    streamMaxSlices: 100,
    streamIntervalRounds: 1,
    streamMaxConsecutiveSkips: 3,
    assets: client.SUPERDEX_COMPLIANT_CATALOG,
    pairs: [
      'BTC/USDC_SOL',
      'XMR/BTC',
      'XMR/RLUSD',
      'XMR/USDC_SOL',
      'XMR/XRP',
      'EVR/XMR',
      'SOL/USDC_SOL',
      'EVR/BTC',
      'BTC/RLUSD',
      'XRP/RLUSD',
      'XRP/USDC_SOL',
      'RLUSD/USDC_SOL',
      'USDC_SOL/USDC_XLM',
      'USDC_SOL/USDC_ALGO',
      'EURC_SOL/USDC_SOL',
      'LTC/BTC',
      'ALGO/USDC_ALGO',
      'ALGO/XRP',
      'NEAR/USDC_SOL',
      'SOL/XRP',
      'BTC/XRP',
      'BTC/XAH',
      'XAH/XRP',
      'XLM/XRP',
      'XAH/XLM',
      'ADA/XRP',
      'ADA/XLM',
      'EVR/XAH',
      'ZEC/BTC',
      'ZEC/USDC_SOL',
      'ZEC/RLUSD',
      'EVR/ZEC',
      'DASH/BTC',
      'DASH/USDC_SOL',
      'EVR/DASH',
      'BTC/ETH',
      'SOL/ETH',
      'EVR/ETH',
      'USDC_SOL/ETH',
      'QNT/ETH',
      'LINK/ETH',
      'AVAX/ETH',
      'ONDO/ETH',
      'WLFI/ETH',
      'XDC/ETH',
      'FLR/ETH',
      'VET/ETH',
      'USDC_SOL/QNT',
      'USDC_SOL/LINK',
      'USDC_SOL/AVAX',
      'USDC_SOL/ONDO',
      'USDC_SOL/WLFI',
      'USDC_SOL/XDC',
      'USDC_SOL/FLR',
      'USDC_SOL/VET',
      'DOGE/USDC_SOL',
      'DOGE/BTC',
      'HBAR/USDC_SOL',
      'KAS/USDC_SOL',
      'SUI/USDC_SOL',
      'IOTA/USDC_SOL',
      'CC/USDC_SOL',
      'DOT/USDC_SOL',
      'ATOM/USDC_SOL',
      'NIGHT/USDC_SOL',
      'NIGHT/ADA',
      'ZBCN/USDC_SOL',
      'ZBCN/SOL',
      'SHX/USDC_XLM',
      'SHX/XLM',
      'XPR/USDC_SOL',
    ],
  };

  const DEFAULT_VAULT_ADDRESSES = {
    BTC: 'bc1p5q8u7y3k4m9x2v6n8r0p4l2w7s9d5f3h1j6c8t2a4e9g0q5u7y3s2x4k8m',
    LTC: 'ltc1p5q8u7y3k4m9x2v6n8r0p4l2w7s9d5f3h1j6c8t2a4e9g0q5u7y3s9v7q2a',
    XMR: '49VA2bekMjTecLN4kd38wNDyYzvcJUxDxKZWSEbacgr58Vbq4rpNqKPK3VzzgekrdgjdWMRPiHRqL9eHos8gGTa78dfnA39',
    ZEC: 't1fUGNsMsuRVGxdoX4NSmveHeDbZaV9L9P5',
    DASH: 'Xt9LzNo3Dj6pQbWJT63seQBhVLAzkyyvco',
    SOL: 'Exx4BcDSaCWcPehKhA3a6rxjUi4pYGEX4HEK8jNVpps5',
    ALGO: 'Z56SAEX7WR3OBWOKFLYQE6H5JWJJQATJ53FZG3XXIBFBTI2KEIWDBDGQPI',
    NEAR: 'cf7d2012ffb476e0d9ca2af10278fd4d92980269eecb936ef7404a19a34a222c',
    ADA: 'addr1vx69cyxt8qj8qz6z4mwrdrledh2ka3m2f0gfykrz96g2umsxl5qjc',
    XRP: 'rasuPvuvCFo7zURopW4mxekwVPwNbJjq7e',
    XAH: 'rsCbmjKCT4wcn7owXQxf4c4EQ2XQ8KGnME',
    XLM: 'GDDE4VJO5Y47LLBAOEL4ZMK2E3QRM3AMJ7XGPJIMF62GXUMVPFY6FUJB',
    ETH: '0x5D3E7a1B2C94F08123456789aBcDeF0123456789',
    HBAR: '0.0.4829104',
    XDC: 'xdc5D3E7a1B2C94F08123456789aBcDeF0123456789',
    XPR: 'superdex.io',
    DOGE: 'D8vFz4p1L37jdg47HXKtSujChhP9f3doTK',
    AVAX: '0x5D3E7a1B2C94F08123456789aBcDeF0123456789',
    CC: 'superdex::1220a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0',
    SUI: '0x5d3e7a1b2c94f08123456789abcdef0123456789abcdef0123456789abcdef01',
    ATOM: 'cosmos1superdex0000000000000000000000000000q8x7k',
    DOT: '15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5',
    FLR: '0x5D3E7a1B2C94F08123456789aBcDeF0123456789',
    NIGHT: 'addr1vx69cyxt8qj8qz6z4mwrdrledh2ka3m2f0gfykrz96g2umsxl5qjc',
    VET: '0x5D3E7a1B2C94F08123456789aBcDeF0123456789',
    KAS: 'kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e',
    IOTA: '0x5d3e7a1b2c94f08123456789abcdef0123456789abcdef0123456789abcdef02',
  };

  const SAMPLE_DEST_ADDRESSES = {
    BTC: 'bc1p0trader8dest9taproot5example2address4vault7settlement0k8p3x',
    LTC: 'ltc1p0trader8dest9taproot5example2address4vault7settlement0r9m2a',
    XMR: '8C95vA4mGL9Q6auYe6YnwuWop53kM5hhU1PCtgGX25PuiD49DojrM2b5jfiKvjyDk3U5jaPYQ1Ymv5fz6c9k7XvgG1847yh',
    ZEC: 't1RSr79xfHYE8LALif4h9Puuft9pGgydJv3',
    DASH: 'XdgERueeYxsmudYcmX2Csn56ybS4Hozjy1',
    SOL: '7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV',
    ALGO: 'VCMJKWOY5P5P7SKMZFFOCEROPJCZOTIJMNIYNUCKH7LRO45JMJP6UYBIJA',
    NEAR: 'trader.near',
    ADA: 'addr1vy9traderdest00000000000000000000000000000000000000q9t2x7',
    XRP: 'rTraderDestinationXrpl111111111111',
    XAH: 'rTraderDestinationXahau11111111111',
    XLM: 'GTRADERDESTINATIONSTELLAR1111111111111111111111111111111',
    ETH: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
    HBAR: '0.0.1000001',
    XDC: 'xdc71C7656EC7ab88b098defB751B7401B5f6d8976F',
    XPR: 'traderacct',
    DOGE: 'D7Y55r5h2A6m3s9z8v2c4x1n7b5m9k3p2q',
    AVAX: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
    CC: 'trader::12209876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba',
    SUI: '0x71c7656ec7ab88b098defb751b7401b5f6d8976f71c7656ec7ab88b098defb75',
    ATOM: 'cosmos1traderdest0000000000000000000000000009k2x4',
    DOT: '14ShUZUYUR35RBZW6uVVt1zXDxmSQddkeDdXf1JkMA6P721N',
    FLR: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
    NIGHT: 'addr1vy9traderdest00000000000000000000000000000000000000q9t2x7',
    VET: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
    KAS: 'kaspa:qpzpfcdj27ypwpwwtf0a2t498r44f3v9u7r6w4x2t9e8v2n3m5p6q7s8w9y2c',
    IOTA: '0x71c7656ec7ab88b098defb751b7401b5f6d8976f71c7656ec7ab88b098defb76',
  };

  const SEED_USD_PRICES = {
    BTC: 45684.38,
    LTC: 42.13,
    XMR: 360.89,
    ZEC: 679.17,
    DASH: 29.21,
    SOL: 57.72,
    ALGO: 0.1048,
    NEAR: 2.34,
    ADA: 0.1304,
    XRP: 0.7703,
    XAH: 0.0318,
    XLM: 0.1177,
    EVR: 0.1368,
    RLUSD: 1.0,
    USDC_SOL: 1.0,
    EURC_SOL: 1.067,
    USDC_XLM: 1.0,
    USDC_ALGO: 1.0,
    ETH: 1546.15,
    QNT: 123.50,
    LINK: 7.952,
    ONDO: 0.1945,
    WLFI: 0.00684,
    HBAR: 0.04741,
    XDC: 0.02452,
    SHX: 0.002826,
    ZBCN: 0.00148,
    XPR: 0.001329,
    DOGE: 0.04939,
    AVAX: 6.02,
    CC: 0.07625,
    SUI: 0.5921,
    ATOM: 0.9548,
    DOT: 0.5863,
    FLR: 0.00417,
    NIGHT: 0.04099,
    VET: 0.004572,
    KAS: 0.02133,
    IOTA: 0.0244,
  };

  const TOKEN_PROFILES = {
    BTC: {
      routeChain: 'bitcoin', routeId: 'NATIVE',
      accent: '#F7931A', rgb: '247, 147, 26', ink: '#120A02',
      circ: 20_119_925, total: 21_000_000, ath: 126_198.07, athPeakFrac: 0.78,
      explorerLabel: 'Mempool.space', explorerUrl: 'https://mempool.space',
      siteUrl: 'https://bitcoin.org', twitterUrl: 'https://x.com/bitcoin',
      about: 'Bitcoin is a decentralized cryptocurrency originally described in a 2008 whitepaper by a person, or group of people, using the alias Satoshi Nakamoto and launched in January 2009. Bitcoin is a peer-to-peer online currency, meaning that all transactions happen directly between equal, independent network participants without the need for any intermediary to permit or facilitate them, secured by Proof-of-Work consensus with a fixed maximum supply of 21 million BTC.',
    },
    LTC: {
      routeChain: 'litecoin', routeId: 'NATIVE',
      accent: '#5B8DEF', rgb: '91, 141, 239', ink: '#FFFFFF',
      circ: 77_949_969, total: 84_000_000, ath: 412.96, athPeakFrac: 0.28,
      explorerLabel: 'Blockchair', explorerUrl: 'https://blockchair.com/litecoin',
      siteUrl: 'https://litecoin.org', twitterUrl: 'https://x.com/LitecoinProject',
      about: 'Litecoin (LTC) is a cryptocurrency designed to provide fast, secure, and low-cost payments by leveraging the unique properties of blockchain technology. Created by Charlie Lee and launched in October 2011 based on the Bitcoin protocol, Litecoin differs in terms of the Scrypt Proof-of-Work hashing algorithm used, a faster 2.5-minute block target time, and a hard-capped maximum supply of 84 million LTC.',
    },
    XMR: {
      routeChain: 'monero', routeId: 'NATIVE',
      accent: '#FF6600', rgb: '255, 102, 0', ink: '#120700',
      circ: 18_845_735, total: 18_845_735, ath: 798.91, athPeakFrac: 0.84,
      explorerLabel: 'XMRChain', explorerUrl: 'https://xmrchain.net',
      siteUrl: 'https://www.getmonero.org', twitterUrl: 'https://x.com/monero',
      about: 'Monero (XMR) is a decentralized, open-source cryptocurrency launched in April 2014 with a primary focus on private and censorship-resistant transactions. Unlike transparent blockchains where addresses and transaction histories are publicly traceable, Monero obscures senders, recipients, and transferred amounts by default for every transaction on the network using Ring Signatures, Ring Confidential Transactions (RingCT), Stealth Addresses, and RandomX Proof-of-Work.',
    },
    ZEC: {
      routeChain: 'zcash', routeId: 'NATIVE',
      accent: '#F4B728', rgb: '244, 183, 40', ink: '#120D02',
      circ: 17_020_000, total: 21_000_000, ath: 5_941.80, athPeakFrac: 0.14,
      explorerLabel: 'Blockchair', explorerUrl: 'https://blockchair.com/zcash',
      siteUrl: 'https://z.cash', twitterUrl: 'https://x.com/zcash',
      about: 'Zcash (ZEC) is a decentralized cryptocurrency focused on privacy and anonymity, launched in October 2016 from the original Bitcoin codebase with a fixed maximum supply of 21 million ZEC. It uses zero-knowledge Succinct Non-Interactive Arguments of Knowledge (zk-SNARK) technology so nodes on the network can verify transactions without revealing sensitive transaction metadata, offering both shielded addresses for private transactions and transparent addresses for public auditability.',
    },
    DASH: {
      routeChain: 'dash', routeId: 'NATIVE',
      accent: '#008CE7', rgb: '0, 140, 231', ink: '#FFFFFF',
      circ: 12_870_000, total: 18_900_000, ath: 1_642.22, athPeakFrac: 0.24,
      explorerLabel: 'Blockchair', explorerUrl: 'https://blockchair.com/dash',
      siteUrl: 'https://www.dash.org', twitterUrl: 'https://x.com/Dashpay',
      about: 'Dash (DASH)—short for Digital Cash—is an open-source blockchain and cryptocurrency focused on offering a fast, inexpensive global payments network that is decentralized in nature. Launched in January 2014 by Evan Duffield as a fork of Litecoin, Dash utilizes a two-tier network combining Proof-of-Work miners with collateralized Masternodes that power InstantSend near-instant transaction locking, ChainLocks 51%-attack protection, optional CoinJoin privacy, and a self-funding DAO treasury.',
    },
    SOL: {
      routeChain: 'solana', routeId: 'NATIVE',
      accent: '#14F195', rgb: '20, 241, 149', ink: '#06150E',
      circ: 595_703_365, total: 639_495_616, ath: 294.33, athPeakFrac: 0.70,
      explorerLabel: 'Solscan', explorerUrl: 'https://solscan.io',
      siteUrl: 'https://solana.com', twitterUrl: 'https://x.com/solana',
      about: 'Solana is a highly functional open-source project that banks on blockchain technology’s permissionless nature to provide decentralized finance (DeFi) and smart contract solutions. Officially launched in March 2020 by the Solana Foundation in Geneva, Switzerland, Solana introduces a hybrid consensus model combining Proof-of-History (PoH) developed by Anatoly Yakovenko with Proof-of-Stake (PoS) to deliver high throughput, sub-second block finality, and ultra-low transaction fees.',
    },
    ALGO: {
      routeChain: 'algorand', routeId: 'NATIVE',
      accent: '#17CAC6', rgb: '23, 202, 198', ink: '#06131A',
      circ: 9_088_361_193, total: 10_000_000_000, ath: 3.28, athPeakFrac: 0.18,
      explorerLabel: 'Pera Explorer', explorerUrl: 'https://explorer.perawallet.app',
      siteUrl: 'https://algorand.co', twitterUrl: 'https://x.com/Algorand',
      about: 'Algorand is a self-sustaining, decentralized, blockchain-based network that supports a wide range of secure, scalable, and efficient applications. Founded by MIT professor and Turing Award-winning cryptographer Silvio Micali and launched on mainnet in June 2019, Algorand uses a permissionless Pure Proof-of-Stake (PPoS) consensus protocol to achieve instant transaction finality and high throughput without mining or network forks.',
    },
    NEAR: {
      routeChain: 'near', routeId: 'NATIVE',
      accent: '#00EC97', rgb: '0, 236, 151', ink: '#06150E',
      circ: 1_314_729_009, total: 1_314_729_009, ath: 20.42, athPeakFrac: 0.34,
      explorerLabel: 'NearBlocks', explorerUrl: 'https://nearblocks.io',
      siteUrl: 'https://near.org', twitterUrl: 'https://x.com/NEARProtocol',
      about: 'NEAR Protocol is a layer-1 blockchain designed as a community-run cloud computing platform that eliminates limitations such as low transaction speeds, poor throughput, and weak interoperability. Using Nightshade sharding technology, Doomslug consensus, and human-readable account names rather than purely cryptographic wallet addresses, NEAR provides an approachable, high-performance environment for decentralized applications and chain-abstracted user experiences.',
    },
    ADA: {
      routeChain: 'cardano', routeId: 'NATIVE',
      accent: '#3B82F6', rgb: '59, 130, 246', ink: '#FFFFFF',
      circ: 36_855_326_151, total: 45_000_000_000, ath: 3.10, athPeakFrac: 0.30,
      explorerLabel: 'Cardanoscan', explorerUrl: 'https://cardanoscan.io',
      siteUrl: 'https://cardano.org', twitterUrl: 'https://x.com/Cardano',
      about: 'Cardano is a proof-of-stake blockchain platform founded in 2017 by Charles Hoskinson with the goal of allowing changemakers, innovators, and visionaries to bring about positive global change. Named after 19th-century polymath Gerolamo Cardano—with its native ADA token named after mathematician Ada Lovelace—Cardano runs on the peer-reviewed Ouroboros Proof-of-Stake consensus protocol to support smart contracts, decentralized applications, and on-chain governance.',
    },
    XRP: {
      routeChain: 'xrpl', routeId: 'NATIVE',
      accent: '#38BDF8', rgb: '56, 189, 248', ink: '#06131A',
      circ: 63_746_614_746, total: 99_985_531_706, ath: 3.84, athPeakFrac: 0.16,
      explorerLabel: 'XRPSCAN', explorerUrl: 'https://xrpscan.com',
      siteUrl: 'https://xrpl.org', twitterUrl: 'https://x.com/Ripple',
      about: 'XRP is the native digital asset on the XRP Ledger (XRPL)—an open-source, permissionless, and decentralized blockchain technology created in 2012 by David Schwartz, Jed McCaleb, and Arthur Britto. Built specifically for payments and financial settlement, XRP settles transactions on the ledger in 3 to 5 seconds using the XRP Ledger Consensus Protocol without Proof-of-Work mining, supporting high throughput, negligible transaction costs, and a built-in decentralized exchange.',
    },
    XAH: {
      routeChain: 'xahau', routeId: 'NATIVE',
      accent: '#F59E0B', rgb: '245, 158, 11', ink: '#140D02',
      circ: 288_685_483, total: 288_685_483, ath: 0.6403, athPeakFrac: 0.42,
      explorerLabel: 'Xahau Explorer', explorerUrl: 'https://xahauexplorer.com',
      siteUrl: 'https://xahau.network', twitterUrl: 'https://x.com/XahauNetwork',
      about: 'Xahau (XAH) is the native currency of the Xahau Network, a smart-contract sidechain for the XRP Ledger ecosystem launched in October 2023 by XRPL Labs, GateHub, Alloy Networks, and Evernode. Xahau introduces account-level smart contracts called Hooks—lightweight WebAssembly modules that execute custom logic before and after transactions—while XAH powers network transaction fees, account and object reserves, and protocol governance.',
    },
    XLM: {
      routeChain: 'stellar', routeId: 'NATIVE',
      accent: '#E5E7EB', rgb: '229, 231, 235', ink: '#111111',
      circ: 35_669_559_640, total: 50_001_786_837, ath: 0.9381, athPeakFrac: 0.16,
      explorerLabel: 'Stellar Expert', explorerUrl: 'https://stellar.expert',
      siteUrl: 'https://stellar.org', twitterUrl: 'https://x.com/StellarOrg',
      about: 'Stellar (XLM) is a peer-to-peer decentralized network created in 2014 by The Stellar Development Foundation and co-founder Jed McCaleb to connect the world’s financial systems and ensure a protocol for payment providers and financial institutions. Using the Stellar Consensus Protocol (SCP), the network moves financial resources swiftly and reliably at minimal cost, with its native asset Lumens (XLM) paying transaction fees, maintaining minimum balances, and acting as an intermediate bridge currency across borders.',
    },
    EVR: {
      routeChain: 'xahau', routeId: 'EVR',
      accent: '#40B66B', rgb: '64, 182, 107', ink: '#07150C',
      circ: 49_520_000, total: 72_253_440, ath: 0.6501, athPeakFrac: 0.46,
      explorerLabel: 'Xahau Explorer', explorerUrl: 'https://xahauexplorer.com',
      siteUrl: 'https://evernode.org', twitterUrl: 'https://x.com/EvernodeXRPL',
      about: 'Evernode is a global, permissionless, decentralised “layer 2” network tailored to hosting hyper-flexible, hyper-scalable dApps that perform as bespoke mini-blockchains (“AppChains”), empowering developers to build with their choice of language, functionality, geography, and scale, but without needing to invent their own consensus mechanism.',
    },
    RLUSD: {
      routeChain: 'xrpl', routeId: 'RLUSD',
      accent: '#006AFF', rgb: '0, 106, 255', ink: '#FFFFFF',
      circ: 3_064_403_787, total: 3_064_403_787, ath: 1.02, athPeakFrac: 0.50, stable: true,
      explorerLabel: 'XRPSCAN', explorerUrl: 'https://xrpscan.com',
      siteUrl: 'https://ripple.com/solutions/stablecoin', twitterUrl: 'https://x.com/Ripple',
      about: 'Ripple USD (RLUSD) is an enterprise-grade, U.S. dollar-denominated stablecoin issued by Standard Custody & Trust Company, LLC, a wholly owned subsidiary of Ripple Labs regulated by the New York Department of Financial Services (NYDFS). Designed for cross-border payments, liquidity provisioning, and institutional DeFi integration, every RLUSD token is backed 1:1 by U.S. dollar deposits, short-term U.S. government treasuries, and other cash equivalents with monthly third-party reserve attestations.',
    },
    USDC_SOL: {
      routeChain: 'solana', routeId: 'USDC',
      accent: '#0B53BF', rgb: '11, 83, 191', ink: '#FFFFFF',
      circ: 69_360_852_789, total: 69_360_852_789, ath: 1.17, athPeakFrac: 0.22, stable: true,
      explorerLabel: 'Solscan', explorerUrl: 'https://solscan.io',
      siteUrl: 'https://www.circle.com/usdc', twitterUrl: 'https://x.com/circle',
      about: 'USDC (USD Coin) is a fully collateralized U.S. dollar stablecoin issued by Circle that maintains a 1:1 peg to the U.S. dollar, backed 100% by highly liquid cash and cash-equivalent reserves including short-duration U.S. Treasuries with transparent monthly attestations. Issued natively on Solana as an SPL token, USDC enables near-instant, low-cost global digital dollar payments, on-chain trading, and 24/7 financial settlement.',
    },
    EURC_SOL: {
      routeChain: 'solana', routeId: 'EURC',
      accent: '#0B53BF', rgb: '11, 83, 191', ink: '#FFFFFF',
      circ: 404_731_147, total: 404_731_147, ath: 1.205, athPeakFrac: 0.58, stable: true,
      explorerLabel: 'Solscan', explorerUrl: 'https://solscan.io',
      siteUrl: 'https://www.circle.com/eurc', twitterUrl: 'https://x.com/circle',
      about: 'EURC (formerly Euro Coin) is a euro-backed stablecoin issued by Circle under the same full-reserve model as USDC and compliant with the European Union’s Markets in Crypto-Assets (MiCA) regulation. Backed 1:1 by euro-denominated reserves held at regulated financial institutions in the European Economic Area, native Solana EURC provides 24/7 instant on-chain euro liquidity, foreign exchange trading, and cross-border remittance.',
    },
    USDC_XLM: {
      routeChain: 'stellar', routeId: 'USDC',
      accent: '#0B53BF', rgb: '11, 83, 191', ink: '#FFFFFF',
      circ: 69_360_852_789, total: 69_360_852_789, ath: 1.17, athPeakFrac: 0.22, stable: true,
      explorerLabel: 'Stellar Expert', explorerUrl: 'https://stellar.expert',
      siteUrl: 'https://www.circle.com/usdc', twitterUrl: 'https://x.com/circle',
      about: 'USDC (USD Coin) is a fully collateralized U.S. dollar stablecoin issued by Circle and pegged 1:1 to the U.S. dollar, backed 100% by cash and short-duration U.S. Treasury reserves with monthly third-party attestations. Issued natively on the Stellar network, Stellar USDC connects regulated digital dollar liquidity directly to global fiat on/off-ramp anchors, cross-border payment corridors, and fast ~5-second settlement.',
    },
    USDC_ALGO: {
      routeChain: 'algorand', routeId: 'USDC',
      accent: '#0B53BF', rgb: '11, 83, 191', ink: '#FFFFFF',
      circ: 69_360_852_789, total: 69_360_852_789, ath: 1.17, athPeakFrac: 0.22, stable: true,
      explorerLabel: 'Pera Explorer', explorerUrl: 'https://explorer.perawallet.app',
      siteUrl: 'https://www.circle.com/usdc', twitterUrl: 'https://x.com/circle',
      about: 'USDC (USD Coin) is a fully collateralized U.S. dollar stablecoin issued by Circle and pegged 1:1 to the U.S. dollar, backed 100% by cash and short-duration U.S. Treasury reserves with monthly third-party attestations. Issued natively on Algorand as Algorand Standard Asset (ASA 31566704), Algorand USDC combines regulated dollar stability with instant Pure Proof-of-Stake finality and sub-cent network fees.',
    },
    ETH: {
      routeChain: 'ethereum', routeId: 'NATIVE',
      accent: '#627EEA', rgb: '98, 126, 234', ink: '#FFFFFF',
      circ: 120_720_000, total: 120_720_000, ath: 4_891.70, athPeakFrac: 0.44,
      explorerLabel: 'Etherscan', explorerUrl: 'https://etherscan.io',
      siteUrl: 'https://ethereum.org', twitterUrl: 'https://x.com/ethereum',
      about: 'Ethereum is a decentralized open-source blockchain system that features its own cryptocurrency, Ether (ETH). First described in a 2013 whitepaper by Vitalik Buterin and launched in July 2015, Ethereum works as a global platform for smart contracts, ERC-20 tokens, decentralized finance (DeFi), and rollup settlement secured by Proof-of-Stake validators.',
    },
    QNT: {
      routeChain: 'ethereum', routeId: 'QNT',
      accent: '#E2E8F0', rgb: '226, 232, 240', ink: '#111111',
      circ: 14_544_176, total: 14_881_364, ath: 428.38, athPeakFrac: 0.34,
      explorerLabel: 'Etherscan', explorerUrl: 'https://etherscan.io/token/0x4a220e6096b25eadb88358cb44068a3248254675',
      siteUrl: 'https://quant.network', twitterUrl: 'https://x.com/quant_network',
      about: 'Quant (QNT) launched in June 2018 with the goal of connecting blockchains and enterprise networks on a global scale without reducing the efficiency and interoperability of the network. Built around the Overledger operating system—the first blockchain API gateway designed for multi-ledger interoperability—QNT powers enterprise licensing, gateway staking, and institutional digital asset workflows across public and permissioned networks.',
    },
    LINK: {
      routeChain: 'ethereum', routeId: 'LINK',
      accent: '#2A5ADA', rgb: '42, 90, 218', ink: '#FFFFFF',
      circ: 657_099_970, total: 1_000_000_000, ath: 52.88, athPeakFrac: 0.32,
      explorerLabel: 'Etherscan', explorerUrl: 'https://etherscan.io/token/0x514910771af9ca656af840dff83e8264ecf986ca',
      siteUrl: 'https://chain.link', twitterUrl: 'https://x.com/chainlink',
      about: 'Founded in 2017, Chainlink is a blockchain abstraction layer and decentralized oracle network that enables universally connected smart contracts. Through decentralized price feeds, Proof of Reserve, and the Cross-Chain Interoperability Protocol (CCIP), Chainlink allows blockchains to securely interact with external market data, payment rails, and capital markets infrastructure.',
    },
    ONDO: {
      routeChain: 'ethereum', routeId: 'ONDO',
      accent: '#94A3B8', rgb: '148, 163, 184', ink: '#0B0E14',
      circ: 3_159_107_529, total: 10_000_000_000, ath: 2.14, athPeakFrac: 0.68,
      explorerLabel: 'Etherscan', explorerUrl: 'https://etherscan.io/token/0xfAbA6f8e4a5E8Ab82F62fe7C39859FA577269BE3',
      siteUrl: 'https://ondo.finance', twitterUrl: 'https://x.com/OndoFinance',
      about: 'Ondo Finance is an institutional-grade decentralized finance protocol focused on bringing tokenized real-world assets (RWAs)—including U.S. Treasuries and money market funds—on-chain. ONDO is the governance token of the Ondo DAO and Flux Finance, giving token holders direct oversight over protocol upgrades, economic parameters, and institutional liquidity infrastructure.',
    },
    WLFI: {
      routeChain: 'ethereum', routeId: 'WLFI',
      accent: '#EAAC08', rgb: '234, 172, 8', ink: '#140D02',
      circ: 24_669_070_265, total: 100_000_000_000, ath: 0.33, athPeakFrac: 0.56,
      explorerLabel: 'Etherscan', explorerUrl: 'https://etherscan.io/token/0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6',
      siteUrl: 'https://worldlibertyfinancial.com', twitterUrl: 'https://x.com/worldlibertyfi',
      about: 'World Liberty Financial (WLFI) is a decentralized finance protocol and governance ecosystem designed to expand global access to U.S. dollar-denominated stablecoins and non-custodial DeFi liquidity markets. Issued as an ERC-20 token on Ethereum, WLFI serves as the native governance token enabling holders to propose and vote on protocol deployments, treasury allocations, and ecosystem partnerships.',
    },
    HBAR: {
      routeChain: 'hedera', routeId: 'NATIVE',
      accent: '#CBD5E1', rgb: '203, 213, 225', ink: '#0A0A0A',
      circ: 42_240_000_000, total: 50_000_000_000, ath: 0.5701, athPeakFrac: 0.28,
      explorerLabel: 'HashScan', explorerUrl: 'https://hashscan.io/mainnet',
      siteUrl: 'https://hedera.com', twitterUrl: 'https://x.com/hedera',
      about: 'Hedera is an enterprise-grade, sustainable public distributed ledger built on the asynchronous Byzantine Fault Tolerant (aBFT) Hashgraph consensus algorithm rather than a conventional blockchain. Governed by a global council of leading organizations, Hedera delivers ~3-second finality, predictable low USD-denominated fees, and native tokenization powered by its HBAR cryptocurrency.',
    },
    XDC: {
      routeChain: 'xdc', routeId: 'NATIVE',
      accent: '#2563EB', rgb: '37, 99, 235', ink: '#FFFFFF',
      circ: 16_210_000_000, total: 37_950_000_000, ath: 0.1939, athPeakFrac: 0.28,
      explorerLabel: 'XDCScan', explorerUrl: 'https://xdcscan.com',
      siteUrl: 'https://xinfin.org', twitterUrl: 'https://x.com/XDC_Network_',
      about: 'XDC Network is an enterprise-ready, EVM-compatible hybrid layer-1 blockchain engineered for global trade finance, real-world asset tokenization, and ISO 20022-compatible institutional settlement. Powered by XinFin Delegated Proof-of-Stake (XDPoS 2.0) consensus with 2-second block times and near-zero gas fees, XDC bridges legacy financial messaging with programmable on-chain settlement.',
    },
    SHX: {
      routeChain: 'stellar', routeId: 'SHX',
      accent: '#38BDF8', rgb: '56, 189, 248', ink: '#06131A',
      circ: 5_793_905_504, total: 99_759_279_049, ath: 0.0556, athPeakFrac: 0.26,
      explorerLabel: 'Stellar Expert', explorerUrl: 'https://stellar.expert/explorer/public/asset/SHX-GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH',
      siteUrl: 'https://stronghold.co', twitterUrl: 'https://x.com/strongholdpay',
      about: 'Stronghold Token (SHX) is a native Stellar network utility and settlement token powering Stronghold’s payment infrastructure and merchant financial services. Leveraging Stellar’s built-in decentralized exchange (SDEX) and ~5-second finality, SHX facilitates real-time merchant settlement, liquidity provisioning, fee discounts, and community governance.',
    },
    ZBCN: {
      routeChain: 'solana', routeId: 'ZBCN',
      accent: '#45C1CB', rgb: '69, 193, 203', ink: '#06131A',
      circ: 78_640_000_000, total: 100_000_000_000, ath: 0.0070, athPeakFrac: 0.62,
      explorerLabel: 'Solscan', explorerUrl: 'https://solscan.io/token/ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU',
      siteUrl: 'https://zebec.io', twitterUrl: 'https://x.com/Zebec_HQ',
      about: 'Zebec Network (ZBCN) is a decentralized real-world payment and continuous settlement infrastructure network built natively on Solana. Migrated 1:10 from legacy ZBC into the unified ZBCN SPL token, Zebec powers real-time payroll streaming, crypto debit cards, treasury management, and DePIN point-of-sale payment flows.',
    },
    XPR: {
      routeChain: 'xpr', routeId: 'NATIVE',
      accent: '#7641E4', rgb: '118, 65, 228', ink: '#FFFFFF',
      circ: 27_650_000_000, total: 31_180_000_000, ath: 0.1000, athPeakFrac: 0.24,
      explorerLabel: 'XPR Explorer', explorerUrl: 'https://explorer.xprnetwork.org',
      siteUrl: 'https://xprnetwork.org', twitterUrl: 'https://x.com/XPRNetwork',
      about: 'XPR Network (formerly Proton) is a public layer-1 blockchain and smart-contract platform designed for consumer applications, peer-to-peer payments, and ISO 20022-ready financial identity. Built on Antelope Delegated Proof-of-Stake with sub-second block times, XPR Network features zero gas fees for users, human-readable @account names, and verified on-chain identity rails.',
    },
    DOGE: {
      routeChain: 'dogecoin', routeId: 'NATIVE',
      accent: '#C3A634', rgb: '195, 166, 52', ink: '#120E02',
      circ: 149_120_000_000, total: 149_120_000_000, ath: 0.7376, athPeakFrac: 0.30,
      explorerLabel: 'Blockchair', explorerUrl: 'https://blockchair.com/dogecoin',
      siteUrl: 'https://dogecoin.com', twitterUrl: 'https://x.com/dogecoin',
      about: 'Dogecoin (DOGE) is an open-source, peer-to-peer cryptocurrency created in December 2013 by Billy Markus and Jackson Palmer based on the Scrypt Proof-of-Work algorithm. Featuring 1-minute block intervals, merged-mining security alongside Litecoin, and negligible transfer fees, Dogecoin is widely used for tipping, micropayments, and community-driven digital commerce.',
    },
    AVAX: {
      routeChain: 'avalanche', routeId: 'NATIVE',
      accent: '#E84142', rgb: '232, 65, 66', ink: '#FFFFFF',
      circ: 416_380_000, total: 715_748_719, ath: 146.22, athPeakFrac: 0.32,
      explorerLabel: 'Snowtrace', explorerUrl: 'https://snowtrace.io',
      siteUrl: 'https://avax.network', twitterUrl: 'https://x.com/avax',
      about: 'Avalanche is a high-throughput layer-1 blockchain platform for decentralized applications and custom sovereign layer-1 networks (formerly Subnets). Powered by the Snowman probabilistic consensus family with sub-second finality and a three-chain architecture (X-Chain, P-Chain, and EVM-compatible C-Chain), AVAX secures the network through staking and pays transaction fees.',
    },
    CC: {
      routeChain: 'canton', routeId: 'NATIVE',
      accent: '#F3FF97', rgb: '243, 255, 151', ink: '#030206',
      circ: 26_500_000_000, total: 26_500_000_000, ath: 0.25, athPeakFrac: 0.64,
      explorerLabel: 'CantonScan', explorerUrl: 'https://cantonscan.com',
      siteUrl: 'https://canton.network', twitterUrl: 'https://x.com/CantonNetwork',
      about: 'Canton Coin (CC) is the native utility token of the Canton Network—the first public, permissionless blockchain network built specifically for institutional finance with configurable sub-transaction privacy. Powered by Daml smart contracts and Global Synchronizer atomic settlement across PartyId participants, Canton connects banks, asset managers, and regulated venues with real-time burn-and-mint tokenomics.',
    },
    SUI: {
      routeChain: 'sui', routeId: 'NATIVE',
      accent: '#4DA2FF', rgb: '77, 162, 255', ink: '#041224',
      circ: 3_249_982_900, total: 10_000_000_000, ath: 5.35, athPeakFrac: 0.72,
      explorerLabel: 'SuiVision', explorerUrl: 'https://suivision.xyz',
      siteUrl: 'https://sui.io', twitterUrl: 'https://x.com/SuiNetwork',
      about: 'Sui is a layer-1 blockchain and smart contract platform designed from the ground up to make digital asset ownership fast, private, secure, and accessible to everyone. Built around an object-centric Move programming model and Mysticeti consensus, Sui processes independent transactions in parallel for ~400ms finality and horizontally scalable throughput.',
    },
    ATOM: {
      routeChain: 'cosmos', routeId: 'NATIVE',
      accent: '#6F7390', rgb: '111, 115, 144', ink: '#FFFFFF',
      circ: 390_930_671, total: 390_930_671, ath: 44.70, athPeakFrac: 0.30,
      explorerLabel: 'Mintscan', explorerUrl: 'https://www.mintscan.io/cosmos',
      siteUrl: 'https://cosmos.network', twitterUrl: 'https://x.com/cosmos',
      about: 'Cosmos bills itself as the “Internet of Blockchains,” solving slow, expensive, and fragmented networks through a modular ecosystem of connected sovereign blockchains built with the Cosmos SDK and CometBFT consensus. ATOM is the native staking and governance asset of the Cosmos Hub, which routes Inter-Blockchain Communication (IBC) transfers and Interchain Security across dozens of chains.',
    },
    DOT: {
      routeChain: 'polkadot', routeId: 'NATIVE',
      accent: '#E6007A', rgb: '230, 0, 122', ink: '#FFFFFF',
      circ: 1_570_000_000, total: 1_570_000_000, ath: 55.00, athPeakFrac: 0.28,
      explorerLabel: 'Subscan', explorerUrl: 'https://polkadot.subscan.io',
      siteUrl: 'https://polkadot.com', twitterUrl: 'https://x.com/Polkadot',
      about: 'Polkadot is an open-source sharded multichain protocol founded by Ethereum co-founder Gavin Wood that connects and secures specialized blockchains (rollups/parachains) via shared Nominated Proof-of-Stake security and Cross-Consensus Messaging (XCM). DOT powers network staking, Agile Coretime allocation, and OpenGov on-chain governance.',
    },
    FLR: {
      routeChain: 'flare', routeId: 'NATIVE',
      accent: '#E62058', rgb: '230, 32, 88', ink: '#FFFFFF',
      circ: 63_200_000_000, total: 103_200_000_000, ath: 0.0797, athPeakFrac: 0.20,
      explorerLabel: 'Flare Explorer', explorerUrl: 'https://flare-explorer.flare.network',
      siteUrl: 'https://flare.network', twitterUrl: 'https://x.com/FlareNetworks',
      about: 'Flare (FLR) is an EVM-based layer-1 blockchain for data, enshrining decentralized data acquisition protocols directly at the network layer. Through the Flare Time Series Oracle (FTSO) and Flare Data Connector (FDC), Flare delivers trust-minimized price feeds, cross-chain state proofs, and FAssets bridging for non-smart-contract chains like BTC, XRP, and DOGE.',
    },
    NIGHT: {
      routeChain: 'midnight', routeId: 'NATIVE',
      accent: '#3B82F6', rgb: '59, 130, 246', ink: '#FFFFFF',
      circ: 16_607_000_000, total: 24_000_000_000, ath: 0.14, athPeakFrac: 0.66,
      explorerLabel: 'Midnight Explorer', explorerUrl: 'https://midnight.network',
      siteUrl: 'https://midnight.network', twitterUrl: 'https://x.com/MidnightNtwrk',
      about: 'Midnight (NIGHT) is a fourth-generation, zero-knowledge data-protection partner blockchain in the Cardano ecosystem built to safeguard commercial and personal data while enabling regulatory compliance. Using Compact smart contracts and zk-SNARK selective disclosure, NIGHT serves as the native unshielded utility and governance token that continuously generates shielded DUST capacity for private transactions.',
    },
    VET: {
      routeChain: 'vechain', routeId: 'NATIVE',
      accent: '#15BDFF', rgb: '21, 189, 255', ink: '#041224',
      circ: 85_985_041_177, total: 86_712_634_466, ath: 0.2782, athPeakFrac: 0.28,
      explorerLabel: 'VeChainStats', explorerUrl: 'https://vechainstats.com',
      siteUrl: 'https://vechain.org', twitterUrl: 'https://x.com/vechainofficial',
      about: 'VeChain (VET) is a versatile enterprise-grade layer-1 smart contract platform launched in 2015 to combine IoT sensors, NFC/RFID tracking, and blockchain verification for global supply chains and sustainability applications. Running Proof-of-Authority 2.0 consensus with a dual-token economic model, VET stores and transfers value while generating VTHO to keep transaction gas costs predictable.',
    },
    KAS: {
      routeChain: 'kaspa', routeId: 'NATIVE',
      accent: '#6FC7BA', rgb: '111, 199, 186', ink: '#041411',
      circ: 26_120_000_000, total: 28_704_026_601, ath: 0.2075, athPeakFrac: 0.62,
      explorerLabel: 'Kaspa Explorer', explorerUrl: 'https://explorer.kaspa.org',
      siteUrl: 'https://kaspa.org', twitterUrl: 'https://x.com/KaspaCurrency',
      about: 'Kaspa (KAS) is a decentralized, fair-launched Proof-of-Work cryptocurrency implementing the GHOSTDAG protocol—a scalable generalization of Nakamoto consensus. Rather than orphaning concurrent blocks, Kaspa’s BlockDAG orders parallel blocks in consensus to deliver rapid multi-block-per-second confirmations while preserving pure Proof-of-Work security and a fixed ~28.7B supply schedule.',
    },
    IOTA: {
      routeChain: 'iota', routeId: 'NATIVE',
      accent: '#60A5FA', rgb: '96, 165, 250', ink: '#07112D',
      circ: 3_760_000_000, total: 4_600_000_000, ath: 5.69, athPeakFrac: 0.14,
      explorerLabel: 'IOTA Explorer', explorerUrl: 'https://explorer.iota.org',
      siteUrl: 'https://www.iota.org', twitterUrl: 'https://x.com/iota',
      about: 'IOTA is a distributed ledger built for real-world trade, digital identity, supply chain digitization, and the Internet of Things. Upgraded through IOTA Rebased to an object-based MoveVM architecture with Mysticeti Delegated Proof-of-Stake consensus and full EVM interoperability, IOTA combines sub-second finality, low transaction costs, and sponsored gasless user experiences.',
    },
  };

  const VERIFIED_MAINNET_RECEIPTS = [
    {
      cluster: 'Cluster #6 · Zero-Prefund EVR → XMR + Safe Enclave',
      badge: '100% KEK sealed',
      desc: '0.004 EVR Xahau deposit auto-overflowed with vaultTotals.XMR = 0 to Tier-2 JIT RFQ; 16-member RingCT v2 + Bulletproofs+ delivered directly to 8… stealth subaddress & BFT-settled at 10/10 confs (10/10 & 15/15 AES-256-GCM sealed key files).',
      links: [
        { label: 'Xahau Deposit 9B7C6CA4…', url: 'https://xahauexplorer.com/en/tx/9B7C6CA4D2400D61E381378A220F81A4A5A8DB046D252BC31CA6DEC28DBBBE23' },
        { label: 'Monero Delivery baed5cc4…', url: 'https://xmrchain.net/tx/baed5cc4521438adc9347a63dafb30eb0ad864459d2b8ca7136e1d44e407b6b1' },
      ],
    },
    {
      cluster: 'Cluster #5 · Native Monero 3-of-4 FROST-CLSAG',
      badge: 'Bulletproofs+',
      desc: 'Live 3-of-4 threshold FROST-CLSAG + Schnorr DLEQ key images on Monero Mainnet: 1.5 ADA → 0.000818 XMR & inbound 8… subaddress XMR → ADA / RLUSD.',
      links: [
        { label: 'Cardano 54777440…', url: 'https://cardanoscan.io/transaction/547774402b894b9cd693f526ffee9a109dc298cdb96289aae2a7bb672078c99f' },
        { label: 'Monero FROST a3bd24cc…', url: 'https://xmrchain.net/tx/a3bd24cc0f9cf8f3b8f3004a086a2ea158505dfc639785e71b0dd818dd45a8d9' },
      ],
    },
    {
      cluster: 'Cluster #4 · Everlink ILP/STREAM + Native-DEX Keeper',
      badge: 'RFC-39 + Arb',
      desc: 'Windowed XRPL PayChannel ILP/STREAM micro-swaps settled to Cardano ed25519_FROST alongside live XRPL L1 DEX OfferCreate arbitrage.',
      links: [
        { label: 'XRPL Claim E68A6EAD…', url: 'https://xrpscan.com/tx/E68A6EAD662F91C9CB56FFAFB2DE779ACCBF051DF67ADD810A8F06DA026D466C' },
        { label: 'Cardano 8a36e45c…', url: 'https://cardanoscan.io/transaction/8a36e45c7884b8b968053971d4dcacee12a2e9a67eea22e72f799b8d1eacf555' },
      ],
    },
    {
      cluster: 'Cluster #3 · 4-Chain Atomic Multi-Hop & Taproot',
      badge: '4-of-5 FROST',
      desc: 'EVR → BTC → RLUSD & ADA → XRP → RLUSD multi-hop swaps plus 64-byte BIP-341 schnorr_FROST Bitcoin Taproot settlement.',
      links: [
        { label: 'EVR Deposit A00D0047…', url: 'https://xahauexplorer.com/en/tx/A00D0047BD842C543F46CF7FC18F42E8534C621C36381762B7315A3DBB87A54B' },
        { label: 'RLUSD Payout 026E9A4F…', url: 'https://xrpscan.com/tx/026E9A4F3C8321844C2D1F227ECBBD2DB9E6B325C1E11B9F2281B70ACD9BD3D8' },
        { label: 'BTC Taproot 6556c7a5…', url: 'https://mempool.space/tx/6556c7a534b60dcea032e83da5a62da5e39fb99242c9c5b43013fc1c98c839df' },
      ],
    },
    {
      cluster: 'Cluster #2 · Xahau Hybrid CLOB + Slip-Based AMM',
      badge: '4-of-5 MultiSign',
      desc: 'Retired Xahau vault (lsfDisableMaster = true); single 200,000 atomic XAH taker interleaved 100,000 EVR CLOB + 50,913 EVR AMM with on-ledger 4-of-5 MultiSign payouts.',
      links: [
        { label: '0.15 EVR 7A98A0E9…', url: 'https://xahauexplorer.com/en/tx/7A98A0E92CF0CBD11180FF15746D67F68EB9E793584CD39C428133AFF3919390' },
        { label: '0.20 XAH 1CFEEACD…', url: 'https://xahauexplorer.com/en/tx/1CFEEACD605C601D28DD6BAAF4A92AD2C7A96BBDDAC82AD15AD56D867F0D0F46' },
        { label: 'Master Retired 6788501F…', url: 'https://xahauexplorer.com/en/tx/6788501F5AF54D203977279B8F34F1E0EC6EA1AC30C94E728D9221FC6FDBA024' },
      ],
    },
  ];

  // -------------------------------------------------------------------------
  // State
  // -------------------------------------------------------------------------
  const traderIdentity = (() => {
    try {
      const saved = sessionStorage.getItem('superdex_trader_identity_v1');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (parsed && /^[0-9a-f]{64}$/i.test(String(parsed.secretKeyHex || '')) && parsed.traderId) {
          return parsed;
        }
      }
    } catch { /* ignore storage errors */ }
    const fresh = client.generateTraderIdentity();
    try {
      sessionStorage.setItem('superdex_trader_identity_v1', JSON.stringify(fresh));
    } catch { /* ignore storage errors */ }
    return fresh;
  })();
  let traderNonce = 0;
  let currentMode = 'sandbox';
  let activeExecTab = 'ultra'; // 'ultra' | 'limit' | 'stream' | 'rfq'
  let liveClient = null;
  let orderSide = 'buy';
  let orderTif = 'GTC';
  let inlineTif = 'GTC';
  let slippageBps = 100;
  let settlementMode = 'auto'; // 'auto' | 'rfq'
  let zeroVaultXmrSim = false;
  let railsDrawerOpen = false;
  let selectedPair = 'BTC/USDC_SOL';
  let engineState = null;
  let sandboxEngineState = null;
  let liveEngineState = null;
  let savedXmrBackup = null;
  let tapeEvents = [];
  let modalSide = 'from';
  let modalChainFilter = 'ALL';
  let modalFocusIdx = 0;
  let flipRotationCount = 0;
  let isAnimatingExec = false;
  let chartTimeframe = '1D'; // '1H' | '1D' | '1W' | '1M' | '1Y'
  let chartMode = 'area'; // 'area' | 'candles' | 'depth'
  let lowerBookTab = 'book'; // 'book' | 'trades' | 'pools'
  let obLayout = 'split'; // 'split' | 'stacked'
  let recentTradesByPair = {};
  let liveTradesByPair = {};
  const customTokenTrades = {};
  let lastChartSeries = null;
  let lastDepthGeom = null;
  let activeChartHoverIdx = null;

  // Live On-Cluster Derived Prices + Live Market Spot Feed + Executable Solver Quotes
  const liveUsdPrices = { ...SEED_USD_PRICES };
  const prevUsdPrices = { ...SEED_USD_PRICES };
  const tokenPriceDir = {};
  const tokenLiveTicks = {};
  let liveSpotFeedActive = false;
  let liveSpotPricesMap = {};
  let liveSpotChanges24hMap = {};
  let liveSpotVolumes24hMap = {};
  let hostedClusterMeta = null;
  let liveSpotPollTimer = null;
  let executableQuoteDebounceTimer = null;
  let executableQuoteTtlTimer = null;
  const liveQuoteState = {
    key: '',
    loading: false,
    seq: 0,
    executable: false,
    solverQuote: null,
    solverVerification: null,
    liveMarketQuote: null,
    solverQuotesCount: 0,
    error: null,
    fetchedAtMs: 0,
  };
  let activeView = 'trade'; // 'trade' | 'explore' | 'book' | 'vaults'
  let activeTokenPage = null; // e.g. 'SOL' when on #/explore/tokens/solana/NATIVE
  let exploreChainFilter = 'ALL';
  let exploreMainTab = 'tokens'; // 'tokens' | 'pools' | 'tx'
  let exploreCategory = 'all'; // 'all' | 'trending' | 'gainers' | 'l1' | 'stables' | 'privacy'
  let exploreVolTf = '1D'; // '1H' | '1D' | '1W' | '1M' | '1Y' | 'ALL'
  let exploreSortKey = 'vol'; // 'vol' | 'price' | '1h' | '1d' | 'fdv' | 'trending'
  let exploreSortAsc = false;
  let expTrendDidDrag = false;
  let tokChartTf = '1D'; // '1H' | '1D' | '1W' | '1M' | '1Y' | 'ALL'
  let tokChartStyle = 'line'; // 'line' | 'candles'
  let tokChartMetric = 'price'; // 'price' | 'volume' | 'tvl'
  let tokChartHoverIdx = null;
  let tokLowerTab = 'tx'; // 'tx' | 'pools'
  let tokTxFilterSide = 'all'; // 'all' | 'buy' | 'sell'
  let tokSwapTab = 'swap'; // 'swap' | 'limit' | 'buy' | 'sell'
  let tokSwapSell = null; // null shows token-accented "Select token ⌄"
  let tokSwapBuy = 'SOL';
  let lastTokChartSeries = null;
  let liveTickTimer = null;
  let ageTickTimer = null;
  let liveTickSeq = 0;

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const cloneState = (s) => JSON.parse(JSON.stringify(s));
  const decOf = (asset) => amounts.getAssetDecimals(SANDBOX_CONFIG, asset);
  const toAtomic = (decStr, asset) => amounts.parseDecimalToAtomic(String(decStr), decOf(asset), { truncate: true });
  const tickerOf = (asset) => Icons.DISPLAY_TICKER[asset] || asset;
  const getUsdPrice = (asset) => {
    if (currentMode === 'live') {
      const px = liveSpotPricesMap[asset];
      return Number.isFinite(px) && px > 0 ? px : 0;
    }
    return liveUsdPrices[asset] || SEED_USD_PRICES[asset] || 0;
  };
  const safeCrossSpot = (baseAsset, quoteAsset) => {
    const b = getUsdPrice(baseAsset);
    const q = getUsdPrice(quoteAsset);
    return b > 0 && q > 0 ? b / q : 0;
  };

  // -------------------------------------------------------------------------
  // 1:1 Uniswap 24-Currency FX Engine & 14-Language i18n Engine (Zero Emojis)
  // -------------------------------------------------------------------------
  const PREFS_CHECK_SVG = '<svg class="prefs-check-svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';

  const CURRENCY_CATALOG = [
    { code: 'USD', sym: '$',    rate: 1,      zeroDec: false },
    { code: 'ARS', sym: 'ARS ', rate: 1015,   zeroDec: false },
    { code: 'AUD', sym: 'A$',   rate: 1.53,   zeroDec: false },
    { code: 'BRL', sym: 'R$',   rate: 5.78,   zeroDec: false },
    { code: 'CAD', sym: 'CA$',  rate: 1.39,   zeroDec: false },
    { code: 'CNY', sym: '¥',    rate: 7.24,   zeroDec: false },
    { code: 'COP', sym: 'COP ', rate: 4380,   zeroDec: true  },
    { code: 'EUR', sym: '€',    rate: 0.937,  zeroDec: false },
    { code: 'GBP', sym: '£',    rate: 0.788,  zeroDec: false },
    { code: 'HKD', sym: 'HK$',  rate: 7.78,   zeroDec: false },
    { code: 'IDR', sym: 'Rp',   rate: 15850,  zeroDec: true  },
    { code: 'INR', sym: '₹',    rate: 84.4,   zeroDec: false },
    { code: 'JPY', sym: '¥',    rate: 154.5,  zeroDec: true  },
    { code: 'KRW', sym: '₩',    rate: 1395,   zeroDec: true  },
    { code: 'MXN', sym: 'MX$',  rate: 20.3,   zeroDec: false },
    { code: 'NZD', sym: 'NZ$',  rate: 1.70,   zeroDec: false },
    { code: 'NGN', sym: '₦',    rate: 1680,   zeroDec: true  },
    { code: 'PKR', sym: 'Rs',   rate: 278,    zeroDec: false },
    { code: 'RUB', sym: '₽',    rate: 98.5,   zeroDec: false },
    { code: 'SGD', sym: 'S$',   rate: 1.35,   zeroDec: false },
    { code: 'SEK', sym: 'kr ',  rate: 10.9,   zeroDec: false },
    { code: 'TRY', sym: '₺',    rate: 34.6,   zeroDec: false },
    { code: 'UAH', sym: '₴',    rate: 41.3,   zeroDec: false },
    { code: 'VND', sym: '₫',    rate: 25400,  zeroDec: true  },
  ];
  const CURRENCY_MAP = Object.fromEntries(CURRENCY_CATALOG.map((c) => [c.code, c]));

  const LANGUAGE_CATALOG = [
    { code: 'en',    native: 'English',           english: 'English' },
    { code: 'zh-CN', native: '简体中文',           english: 'Chinese, Simplified' },
    { code: 'zh-TW', native: '繁體中文',           english: 'Chinese, Traditional' },
    { code: 'es',    native: 'Español',           english: 'Spanish' },
    { code: 'fr',    native: 'Français',          english: 'French' },
    { code: 'de',    native: 'Deutsch',           english: 'German' },
    { code: 'ja',    native: '日本語',             english: 'Japanese' },
    { code: 'ko',    native: '한국어',             english: 'Korean' },
    { code: 'pt',    native: 'Português',         english: 'Portuguese' },
    { code: 'nl',    native: 'Nederlands',        english: 'Dutch' },
    { code: 'ru',    native: 'Русский',           english: 'Russian' },
    { code: 'tr',    native: 'Türkçe',            english: 'Turkish' },
    { code: 'vi',    native: 'Tiếng Việt',        english: 'Vietnamese' },
    { code: 'id',    native: 'Bahasa Indonesia',  english: 'Indonesian' },
  ];

  const I18N_STRINGS = {
    en: {
      'nav.trade': 'Trade', 'nav.explore': 'Explore', 'nav.book': 'Orderbook', 'nav.search': 'Search tokens & chains',
      'prefs.title': 'Global preferences', 'prefs.theme': 'Theme', 'prefs.auto': 'Auto', 'prefs.language': 'Language',
      'prefs.currency': 'Currency', 'prefs.consensus': 'Consensus', 'prefs.sandbox': 'Sandbox', 'prefs.quorum': 'Quorum',
      'prefs.bftRound': 'BFT Round', 'prefs.evrTreasury': 'EVR Lease Treasury', 'prefs.signer': 'Browser Signer',
      'hero.headline': 'Native swaps,<br/>zero bridges.',
      'hero.subcaption': 'Self-hostable web interface · Spin up your own cross-chain DEX on Evernode — zero central servers, zero gas.',
      'swap.tabSwap': 'Swap', 'swap.tabLimit': 'Limit', 'swap.tabStream': 'Stream', 'swap.tabRfq': '0-Prefund',
      'swap.sell': 'Sell', 'swap.buy': 'Buy', 'swap.maxSlippage': 'Max slippage', 'swap.settlementRail': 'Settlement rail',
      'swap.networkCost': 'Network cost',
      'cta.enterAmount': 'Enter an amount', 'cta.selectToken': 'Select a token', 'cta.swap': 'Swap',
      'cta.placeLimit': 'Place limit order', 'cta.swapRfq': 'Swap via 0-Prefund', 'cta.startSwapping': 'Start swapping',
      'stats.heading': 'No central website.<br/>Your own DEX on Evernode.',
      'stats.lead1': 'There’s no central website you need to visit. SuperDex ships with its own zero-backend web trading interface that you can host yourself anywhere.',
      'stats.lead2': 'You spin up your own cross-chain DEX on Evernode — choose your supported native L1 assets, configure your fees, and select your validator hosts.',
      'stats.pillTitle': 'SuperDex Protocol stats', 'stats.chains': 'Native L1 chains', 'stats.assets': 'Compliant assets',
      'stats.markets': 'Cross-chain markets', 'stats.enclave': 'Safe Enclave sealed',
      'bento.heading': 'Swap any coin, your way.',
      'bento.c1Cat': 'Self-Hosted Web App', 'bento.c1Title': 'Pick a coin.<br/>Swap native.',
      'bento.c1Sub': 'Trade real L1 coins across 27 blockchains from your own self-hosted app — zero bridges, zero gas.',
      'bento.c1Cta': 'Explore tokens',
      'bento.c2Cat': 'Safe Enclave Custody', 'bento.c2Title': 'Simple. Safe.<br/>Sealed in RAM.',
      'bento.c2Sub': 'Keys stay encrypted in volatile RAM while threshold FROST validators co-sign native payouts.',
      'bento.c3Cat': '0-Prefund Aggregator', 'bento.c3Title': 'Smarter swaps.<br/>Aggregated liquidity.',
      'bento.c3Sub': 'Enjoy direct L1 delivery, stealth privacy, and deep liquidity with $0 vaults.',
      'bento.c3Cta': 'Try 0-Prefund',
      'bento.c4Cat': 'Hybrid Orderbook + Pools', 'bento.c4Title': 'Tighter spreads,<br/>earn EVR fees.',
      'bento.c4Sub': 'Power cross-chain markets with zero-gas limit books and pools that auto-fund EVR.',
      'bento.c4Cta': 'Explore pools',
      'bento.c5Cat': 'Everlink ILP · STREAM', 'bento.c5Title': 'Stream big swaps,<br/>zero price slip.',
      'bento.c5Sub': 'Slice large cross-chain trades across BFT rounds automatically.',
      'bento.c5Cta': 'Stream a swap',
      'bento.c6Cat': 'Evernode AppChain', 'bento.c6Title': 'Your own DEX<br/>on Evernode.',
      'bento.c6Sub': 'Deploy your own instance, pick your native coins, and set your fees.',
      'bento.c6Cta': 'Connect quorum',
      'exp.kpiVol': '1D volume', 'exp.kpiTvl': 'Total SuperDex TVL', 'exp.kpiClob': 'Resting CLOB depth',
      'exp.kpiAmm': 'Slip AMM TVL', 'exp.kpiEvr': 'EVR lease treasury', 'exp.trending': 'Trending', 'exp.viewAll': 'View all',
      'exp.tokens': 'Tokens', 'exp.pools': 'Pools', 'exp.tx': 'Transactions', 'exp.filterTokens': 'Filter tokens',
      'exp.catAll': 'All', 'exp.catGainers': 'Top Gainers', 'exp.catL1': 'Layer 1s', 'exp.catStables': 'Stablecoins',
      'book.orderBook': 'Order Book', 'book.allPools': 'All 71 Pools',
      'modal.selectToken': 'Select a token', 'modal.searchPlaceholder': 'Search tokens or chains',
    },
    es: {
      'nav.trade': 'Operar', 'nav.explore': 'Explorar', 'nav.book': 'Libro de órdenes', 'nav.search': 'Buscar tokens y cadenas',
      'prefs.title': 'Preferencias globales', 'prefs.theme': 'Tema', 'prefs.auto': 'Auto', 'prefs.language': 'Idioma',
      'prefs.currency': 'Moneda', 'prefs.consensus': 'Consenso', 'prefs.sandbox': 'Simulación', 'prefs.quorum': 'Quórum',
      'prefs.bftRound': 'Ronda BFT', 'prefs.evrTreasury': 'Tesorería EVR', 'prefs.signer': 'Firmante local',
      'hero.headline': 'Swaps nativos,<br/>sin puentes.',
      'hero.subcaption': 'Interfaz web autoalojable · Lanza tu propio DEX multicadena en Evernode — sin servidores centrales ni gas.',
      'swap.tabSwap': 'Swap', 'swap.tabLimit': 'Límite', 'swap.tabStream': 'Stream', 'swap.tabRfq': '0-Prefund',
      'swap.sell': 'Vender', 'swap.buy': 'Comprar', 'swap.maxSlippage': 'Deslizamiento máx.', 'swap.settlementRail': 'Riel de liquidación',
      'swap.networkCost': 'Costo de red',
      'cta.enterAmount': 'Ingresa un monto', 'cta.selectToken': 'Selecciona un token', 'cta.swap': 'Intercambiar',
      'cta.placeLimit': 'Crear orden límite', 'cta.swapRfq': 'Swap vía 0-Prefund', 'cta.startSwapping': 'Empezar a operar',
      'stats.heading': 'Sin sitio central.<br/>Tu propio DEX en Evernode.',
      'stats.pillTitle': 'Estadísticas del protocolo SuperDex', 'stats.chains': 'Cadenas L1 nativas', 'stats.assets': 'Activos regulados',
      'stats.markets': 'Mercados multicadena', 'stats.enclave': 'Safe Enclave sellado',
      'bento.eyebrow': 'Pila de Ejecución Soberana',
      'bento.heading': 'Cada riel para liquidez L1 nativa.',
      'bento.sublead': 'Seis primitivas criptográficas — sin tokens envueltos, sin puentes, sin servidores centrales.',
      'bento.c1Cat': '27 Cadenas L1 Nativas', 'bento.c1Title': 'Monedas L1 reales.<br/>Cero tokens envueltos.',
      'bento.c1Cta': 'Explorar mercados', 'bento.c3Cta': 'Probar 0-Prefund', 'bento.c4Cta': 'Abrir libro',
      'bento.c5Cta': 'Transmitir swap', 'bento.c6Cta': 'Elegir validadores',
      'exp.kpiVol': 'Volumen 1D', 'exp.kpiTvl': 'TVL total SuperDex', 'exp.trending': 'Tendencias', 'exp.viewAll': 'Ver todo',
      'exp.tokens': 'Tokens', 'exp.pools': 'Pools', 'exp.tx': 'Transacciones', 'exp.filterTokens': 'Filtrar tokens',
      'exp.catAll': 'Todos', 'exp.catGainers': 'Mayores alzas', 'exp.catL1': 'Capa 1', 'exp.catStables': 'Estables',
      'book.orderBook': 'Libro de órdenes', 'book.allPools': 'Los 71 Pools',
      'modal.selectToken': 'Selecciona un token', 'modal.searchPlaceholder': 'Buscar tokens o cadenas',
    },
    fr: {
      'nav.trade': 'Échanger', 'nav.explore': 'Explorer', 'nav.book': 'Carnet d’ordres', 'nav.search': 'Rechercher jetons et réseaux',
      'prefs.title': 'Préférences globales', 'prefs.theme': 'Thème', 'prefs.auto': 'Auto', 'prefs.language': 'Langue',
      'prefs.currency': 'Devise', 'prefs.consensus': 'Consensus', 'prefs.sandbox': 'Bac à sable', 'prefs.quorum': 'Quorum',
      'prefs.bftRound': 'Ronde BFT', 'prefs.evrTreasury': 'Trésorerie EVR', 'prefs.signer': 'Signataire local',
      'hero.headline': 'Swaps natifs,<br/>zéro ponts.',
      'hero.subcaption': 'Interface web auto-hébergeable · Déployez votre propre DEX sur Evernode — sans serveurs centraux ni frais de gaz.',
      'swap.tabSwap': 'Swap', 'swap.tabLimit': 'Limite', 'swap.tabStream': 'Stream', 'swap.tabRfq': '0-Prefund',
      'swap.sell': 'Vendre', 'swap.buy': 'Acheter', 'swap.maxSlippage': 'Glissement max', 'swap.settlementRail': 'Rail de règlement',
      'swap.networkCost': 'Coût réseau',
      'cta.enterAmount': 'Saisir un montant', 'cta.selectToken': 'Choisir un jeton', 'cta.swap': 'Échanger',
      'cta.placeLimit': 'Placer un ordre limite', 'cta.swapRfq': 'Échanger via 0-Prefund', 'cta.startSwapping': 'Commencer',
      'stats.heading': 'Aucun site central.<br/>Votre DEX sur Evernode.',
      'stats.pillTitle': 'Statistiques du protocole SuperDex', 'stats.chains': 'Chaînes L1 natives', 'stats.assets': 'Actifs conformes',
      'stats.markets': 'Marchés inter-chaînes', 'stats.enclave': 'Safe Enclave scellé',
      'bento.eyebrow': 'Pile d’Exécution Souveraine',
      'bento.heading': 'Chaque rail pour la liquidité L1 native.',
      'bento.sublead': 'Six primitives cryptographiques — zéro jeton enveloppé, zéro pont, zéro serveur central.',
      'bento.c1Cta': 'Explorer les marchés', 'bento.c3Cta': 'Essayer 0-Prefund', 'bento.c4Cta': 'Ouvrir le carnet',
      'bento.c5Cta': 'Streamer un swap', 'bento.c6Cta': 'Choisir les validateurs',
      'exp.kpiVol': 'Volume 24h', 'exp.trending': 'Tendances', 'exp.viewAll': 'Tout voir',
      'exp.tokens': 'Jetons', 'exp.pools': 'Pools', 'exp.tx': 'Transactions', 'exp.filterTokens': 'Filtrer les jetons',
      'exp.catAll': 'Tous', 'exp.catGainers': 'Meilleures hausses', 'exp.catStables': 'Stablecoins',
      'book.orderBook': 'Carnet d’ordres', 'book.allPools': 'Les 71 Pools',
      'modal.selectToken': 'Choisir un jeton', 'modal.searchPlaceholder': 'Rechercher jetons ou réseaux',
    },
    de: {
      'nav.trade': 'Handeln', 'nav.explore': 'Entdecken', 'nav.book': 'Orderbuch', 'nav.search': 'Token & Chains suchen',
      'prefs.title': 'Globale Einstellungen', 'prefs.theme': 'Design', 'prefs.auto': 'Auto', 'prefs.language': 'Sprache',
      'prefs.currency': 'Währung', 'prefs.consensus': 'Konsens', 'prefs.sandbox': 'Sandbox', 'prefs.quorum': 'Quorum',
      'prefs.bftRound': 'BFT-Runde', 'prefs.evrTreasury': 'EVR-Treasury', 'prefs.signer': 'Browser-Signer',
      'hero.headline': 'Native Swaps,<br/>null Bridges.',
      'swap.tabSwap': 'Swap', 'swap.tabLimit': 'Limit', 'swap.tabStream': 'Stream', 'swap.tabRfq': '0-Prefund',
      'swap.sell': 'Verkaufen', 'swap.buy': 'Kaufen', 'swap.networkCost': 'Netzwerkkosten',
      'cta.enterAmount': 'Betrag eingeben', 'cta.selectToken': 'Token wählen', 'cta.swap': 'Tauschen',
      'cta.placeLimit': 'Limit-Order setzen', 'cta.startSwapping': 'Jetzt tauschen',
      'bento.eyebrow': 'Souveräner Execution-Stack',
      'bento.heading': 'Jede Schiene für native L1-Liquidität.',
      'bento.sublead': 'Sechs kryptografische Primitive — keine Wrapped Tokens, keine Bridges, keine zentralen Server.',
      'bento.c1Cta': 'Märkte entdecken', 'bento.c4Cta': 'Orderbuch öffnen',
      'exp.trending': 'Im Trend', 'exp.viewAll': 'Alle anzeigen', 'exp.tokens': 'Token', 'exp.pools': 'Pools',
      'exp.tx': 'Transaktionen', 'exp.filterTokens': 'Token filtern', 'exp.catAll': 'Alle', 'exp.catGainers': 'Top-Gewinner',
      'book.orderBook': 'Orderbuch', 'modal.selectToken': 'Token auswählen', 'modal.searchPlaceholder': 'Token oder Chains suchen',
    },
    ja: {
      'nav.trade': 'トレード', 'nav.explore': '探索', 'nav.book': '板情報', 'nav.search': 'トークン・チェーンを検索',
      'prefs.title': 'グローバル設定', 'prefs.theme': 'テーマ', 'prefs.auto': '自動', 'prefs.language': '言語',
      'prefs.currency': '通貨', 'prefs.consensus': 'コンセンサス', 'prefs.sandbox': 'サンドボックス', 'prefs.quorum': 'クォーラム',
      'prefs.bftRound': 'BFTラウンド', 'prefs.evrTreasury': 'EVRリース金庫', 'prefs.signer': 'ブラウザ署名者',
      'hero.headline': 'ネイティブスワップ、<br/>ブリッジ不要。',
      'hero.subcaption': 'セルフホスト可能なWeb UI · Evernode上で独自のクロスチェーンDEXを起動 — 中央サーバー不要、ガス代ゼロ。',
      'swap.tabSwap': 'スワップ', 'swap.tabLimit': '指値', 'swap.tabStream': 'ストリーム', 'swap.tabRfq': '0-Prefund',
      'swap.sell': '売却', 'swap.buy': '購入', 'swap.maxSlippage': '最大スリッページ', 'swap.settlementRail': '決済レール',
      'swap.networkCost': 'ネットワーク費用',
      'cta.enterAmount': '数量を入力', 'cta.selectToken': 'トークンを選択', 'cta.swap': 'スワップ',
      'cta.placeLimit': '指値注文を出す', 'cta.swapRfq': '0-Prefundでスワップ', 'cta.startSwapping': 'スワップを開始',
      'stats.heading': '中央サイト不要。<br/>Evernode上の自社DEX。',
      'stats.pillTitle': 'SuperDexプロトコル統計', 'stats.chains': 'ネイティブL1チェーン', 'stats.assets': '対応資産',
      'stats.markets': 'クロスチェーン市場', 'stats.enclave': 'Safe Enclave封印',
      'bento.eyebrow': 'ソブリン実行スタック',
      'bento.heading': 'ネイティブL1流動性の全レール。',
      'bento.sublead': '6つの暗号プリミティブ — ラップトークン不要、ブリッジ不要、中央サーバー不要。',
      'bento.c1Cat': '27ネイティブL1チェーン', 'bento.c1Title': '本物のL1資産。<br/>ラップリスクゼロ。',
      'bento.c1Cta': '市場を見る', 'bento.c3Cta': '0-Prefundを試す', 'bento.c4Cta': '板情報を開く',
      'bento.c5Cta': '分割スワップ', 'bento.c6Cta': 'バリデータを選択',
      'exp.kpiVol': '24時間出来高', 'exp.kpiTvl': 'SuperDex総TVL', 'exp.trending': 'トレンド', 'exp.viewAll': 'すべて表示',
      'exp.tokens': 'トークン', 'exp.pools': 'プール', 'exp.tx': '取引履歴', 'exp.filterTokens': 'トークンを絞り込む',
      'exp.catAll': 'すべて', 'exp.catGainers': '上昇率トップ', 'exp.catL1': 'レイヤー1', 'exp.catStables': 'ステーブルコイン',
      'book.orderBook': 'オーダーブック', 'book.allPools': '全71プール',
      'modal.selectToken': 'トークンを選択', 'modal.searchPlaceholder': 'トークンまたはチェーンを検索',
    },
    ko: {
      'nav.trade': '거래', 'nav.explore': '탐색', 'nav.book': '오더북', 'nav.search': '토큰 및 체인 검색',
      'prefs.title': '전역 설정', 'prefs.theme': '테마', 'prefs.auto': '자동', 'prefs.language': '언어',
      'prefs.currency': '통화', 'prefs.consensus': '합의', 'prefs.sandbox': '샌드박스', 'prefs.quorum': '쿼럼',
      'hero.headline': '네이티브 스왑,<br/>브리지 제로.',
      'swap.tabSwap': '스왑', 'swap.tabLimit': '지정가', 'swap.tabStream': '스트림', 'swap.tabRfq': '0-Prefund',
      'swap.sell': '매도', 'swap.buy': '매수', 'cta.enterAmount': '수량 입력', 'cta.selectToken': '토큰 선택',
      'cta.swap': '스왑', 'cta.startSwapping': '스왑 시작',
      'bento.eyebrow': '주권 실행 스택', 'bento.heading': '네이티브 L1 유동성을 위한 모든 레일.',
      'bento.sublead': '여섯 가지 암호화 프리미티브 — 래핑 토큰 제로, 브리지 제로, 중앙 서버 제로.',
      'exp.trending': '트렌딩', 'exp.viewAll': '모두 보기', 'exp.tokens': '토큰', 'exp.pools': '풀', 'exp.tx': '거래 내역',
      'exp.filterTokens': '토큰 필터', 'exp.catAll': '전체', 'exp.catGainers': '상승률 상위',
      'book.orderBook': '오더북', 'modal.selectToken': '토큰 선택',
    },
    'zh-CN': {
      'nav.trade': '交易', 'nav.explore': '探索', 'nav.book': '订单簿', 'nav.search': '搜索代币和链',
      'prefs.title': '全局偏好设置', 'prefs.theme': '主题', 'prefs.auto': '自动', 'prefs.language': '语言',
      'prefs.currency': '货币', 'prefs.consensus': '共识', 'prefs.sandbox': '沙盒', 'prefs.quorum': '法定节点',
      'hero.headline': '原生跨链兑换，<br/>零跨链桥。',
      'swap.tabSwap': '兑换', 'swap.tabLimit': '限价', 'swap.tabStream': '流式', 'swap.tabRfq': '零预存',
      'swap.sell': '卖出', 'swap.buy': '买入', 'cta.enterAmount': '输入数量', 'cta.selectToken': '选择代币',
      'cta.swap': '兑换', 'cta.startSwapping': '开始交易',
      'bento.eyebrow': '主权执行架构', 'bento.heading': '原生 L1 流动性的每一条通道。',
      'bento.sublead': '六大密码学原语 — 零封装代币，零跨链桥，零中心化服务器。',
      'exp.trending': '热门趋势', 'exp.viewAll': '查看全部', 'exp.tokens': '代币', 'exp.pools': '流动性池',
      'exp.tx': '交易记录', 'exp.filterTokens': '筛选代币', 'exp.catAll': '全部', 'exp.catGainers': '涨幅榜',
      'book.orderBook': '订单簿', 'modal.selectToken': '选择代币',
    },
    'zh-TW': {
      'nav.trade': '交易', 'nav.explore': '探索', 'nav.book': '訂單簿', 'nav.search': '搜尋代幣與鏈',
      'prefs.title': '全域偏好設定', 'prefs.theme': '主題', 'prefs.auto': '自動', 'prefs.language': '語言',
      'prefs.currency': '貨幣', 'prefs.consensus': '共識', 'prefs.sandbox': '沙盒', 'prefs.quorum': '法定節點',
      'hero.headline': '原生跨鏈兌換，<br/>零跨鏈橋。',
      'swap.tabSwap': '兌換', 'swap.tabLimit': '限價', 'swap.tabStream': '串流', 'swap.tabRfq': '零預存',
      'swap.sell': '賣出', 'swap.buy': '買入', 'cta.enterAmount': '輸入數量', 'cta.selectToken': '選擇代幣',
      'cta.swap': '兌換', 'cta.startSwapping': '開始交易',
      'bento.eyebrow': '主權執行架構', 'bento.heading': '原生 L1 流動性的每條通道。',
      'exp.trending': '熱門趨勢', 'exp.viewAll': '查看全部', 'exp.tokens': '代幣', 'exp.pools': '流動性池',
      'exp.tx': '交易紀錄', 'exp.filterTokens': '篩選代幣', 'exp.catAll': '全部', 'book.orderBook': '訂單簿',
      'modal.selectToken': '選擇代幣',
    },
    pt: {
      'nav.trade': 'Negociar', 'nav.explore': 'Explorar', 'nav.book': 'Livro de ofertas', 'nav.search': 'Buscar tokens e redes',
      'prefs.title': 'Preferências globais', 'prefs.theme': 'Tema', 'prefs.auto': 'Auto', 'prefs.language': 'Idioma',
      'prefs.currency': 'Moeda', 'hero.headline': 'Swaps nativos,<br/>zero pontes.',
      'swap.sell': 'Vender', 'swap.buy': 'Comprar', 'cta.enterAmount': 'Digite um valor', 'cta.selectToken': 'Selecionar token',
      'cta.startSwapping': 'Começar a negociar', 'bento.eyebrow': 'Pilha de Execução Soberana',
      'bento.heading': 'Cada trilho para liquidez L1 nativa.',
      'exp.trending': 'Em alta', 'exp.viewAll': 'Ver tudo', 'exp.tokens': 'Tokens', 'exp.pools': 'Pools', 'exp.tx': 'Transações',
      'exp.catAll': 'Todos', 'book.orderBook': 'Livro de ofertas', 'modal.selectToken': 'Selecionar token',
    },
    nl: {
      'nav.trade': 'Handelen', 'nav.explore': 'Verkennen', 'nav.book': 'Orderboek', 'nav.search': 'Zoek tokens en netwerken',
      'prefs.title': 'Algemene voorkeuren', 'prefs.theme': 'Thema', 'prefs.auto': 'Auto', 'prefs.language': 'Taal',
      'prefs.currency': 'Valuta', 'hero.headline': 'Native swaps,<br/>nul bridges.',
      'swap.sell': 'Verkopen', 'swap.buy': 'Kopen', 'cta.enterAmount': 'Voer een bedrag in', 'cta.selectToken': 'Selecteer token',
      'bento.heading': 'Elke rail voor native L1-liquiditeit.', 'exp.trending': 'Trending', 'exp.viewAll': 'Alles bekijken',
      'exp.tokens': 'Tokens', 'exp.pools': 'Pools', 'exp.tx': 'Transacties', 'exp.catAll': 'Alle', 'book.orderBook': 'Orderboek',
    },
    ru: {
      'nav.trade': 'Торговля', 'nav.explore': 'Обзор', 'nav.book': 'Стакан', 'nav.search': 'Поиск токенов и сетей',
      'prefs.title': 'Глобальные настройки', 'prefs.theme': 'Тема', 'prefs.auto': 'Авто', 'prefs.language': 'Язык',
      'prefs.currency': 'Валюта', 'hero.headline': 'Нативные свопы,<br/>без мостов.',
      'swap.sell': 'Продать', 'swap.buy': 'Купить', 'cta.enterAmount': 'Введите сумму', 'cta.selectToken': 'Выберите токен',
      'cta.swap': 'Обменять', 'bento.heading': 'Все рельсы для нативной L1-ликвидности.',
      'exp.trending': 'В тренде', 'exp.viewAll': 'Смотреть все', 'exp.tokens': 'Токены', 'exp.pools': 'Пулы',
      'exp.tx': 'Транзакции', 'exp.catAll': 'Все', 'book.orderBook': 'Книга ордеров',
    },
    tr: {
      'nav.trade': 'İşlem', 'nav.explore': 'Keşfet', 'nav.book': 'Emir Defteri', 'nav.search': 'Token ve ağ ara',
      'prefs.title': 'Genel tercihler', 'prefs.theme': 'Tema', 'prefs.auto': 'Oto', 'prefs.language': 'Dil',
      'prefs.currency': 'Para birimi', 'hero.headline': 'Yerel takaslar,<br/>sıfır köprü.',
      'swap.sell': 'Sat', 'swap.buy': 'Al', 'cta.enterAmount': 'Tutar girin', 'cta.selectToken': 'Token seçin',
      'bento.heading': 'Yerel L1 likiditesi için her hat.', 'exp.trending': 'Trend', 'exp.viewAll': 'Tümünü gör',
      'exp.tokens': 'Tokenlar', 'exp.pools': 'Havuzlar', 'exp.tx': 'İşlemler', 'exp.catAll': 'Tümü', 'book.orderBook': 'Emir Defteri',
    },
    vi: {
      'nav.trade': 'Giao dịch', 'nav.explore': 'Khám phá', 'nav.book': 'Sổ lệnh', 'nav.search': 'Tìm token và mạng',
      'prefs.title': 'Tùy chọn chung', 'prefs.theme': 'Giao diện', 'prefs.auto': 'Tự động', 'prefs.language': 'Ngôn ngữ',
      'prefs.currency': 'Tiền tệ', 'hero.headline': 'Hoán đổi gốc,<br/>không cần cầu nối.',
      'swap.sell': 'Bán', 'swap.buy': 'Mua', 'cta.enterAmount': 'Nhập số lượng', 'cta.selectToken': 'Chọn token',
      'bento.heading': 'Mọi tuyến đường cho thanh khoản L1 gốc.', 'exp.trending': 'Thịnh hành', 'exp.viewAll': 'Xem tất cả',
      'exp.tokens': 'Token', 'exp.pools': 'Bể thanh khoản', 'exp.tx': 'Giao dịch', 'exp.catAll': 'Tất cả', 'book.orderBook': 'Sổ lệnh',
    },
    id: {
      'nav.trade': 'Tukar', 'nav.explore': 'Jelajahi', 'nav.book': 'Buku Order', 'nav.search': 'Cari token & jaringan',
      'prefs.title': 'Preferensi global', 'prefs.theme': 'Tema', 'prefs.auto': 'Otomatis', 'prefs.language': 'Bahasa',
      'prefs.currency': 'Mata uang', 'hero.headline': 'Swap native,<br/>tanpa bridge.',
      'swap.sell': 'Jual', 'swap.buy': 'Beli', 'cta.enterAmount': 'Masukkan jumlah', 'cta.selectToken': 'Pilih token',
      'bento.heading': 'Setiap jalur untuk likuiditas L1 native.', 'exp.trending': 'Tren', 'exp.viewAll': 'Lihat semua',
      'exp.tokens': 'Token', 'exp.pools': 'Pool', 'exp.tx': 'Transaksi', 'exp.catAll': 'Semua', 'book.orderBook': 'Buku Order',
    },
  };

  let activeCurrency = 'USD';
  let activeLang = 'en';
  let themePref = 'dark';
  let activePrefsPane = 'root';

  function curInfo() {
    return CURRENCY_MAP[activeCurrency] || CURRENCY_MAP.USD;
  }

  function t(key, fallback) {
    const pack = I18N_STRINGS[activeLang] || I18N_STRINGS.en;
    return pack[key] || I18N_STRINGS.en[key] || fallback || key;
  }

  function fmtFiatZero(withDecimals = false) {
    const c = curInfo();
    return `${c.sym}${withDecimals && !c.zeroDec ? '0.00' : '0'}`;
  }

  function fmtFullFiat(usdVal) {
    const c = curInfo();
    const conv = Number(usdVal) * c.rate;
    if (!Number.isFinite(conv) || conv <= 0) return fmtFiatZero(true);
    const dec = c.zeroDec ? 0 : 2;
    return `${c.sym}${conv.toLocaleString(undefined, { minimumFractionDigits: dec, maximumFractionDigits: dec })}`;
  }

  function fmtAsset(atomic, asset, maxFrac = 6) {
    const raw = amounts.formatAtomicToDecimal(atomic, decOf(asset));
    const [intPart, fracPart] = raw.split('.');
    const withCommas = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    if (!fracPart) return withCommas;
    const clipped = fracPart.slice(0, maxFrac).replace(/0+$/, '');
    return clipped ? `${withCommas}.${clipped}` : withCommas;
  }

  function fmtUsd(atomic, asset) {
    const c = curInfo();
    const px = getUsdPrice(asset);
    const rawNum = Number(amounts.formatAtomicToDecimal(atomic, decOf(asset)));
    if (!Number.isFinite(rawNum) || rawNum <= 0) return fmtFiatZero(false);
    if (currentMode === 'live' && (!Number.isFinite(px) || px <= 0)) return '—';
    const val = rawNum * px * c.rate;
    if (!Number.isFinite(val) || val <= 0) return fmtFiatZero(false);
    if (c.zeroDec) {
      if (val >= 1) return `${c.sym}${Math.round(val).toLocaleString()}`;
      return `${c.sym}${val.toFixed(2)}`;
    }
    if (val >= 1000) return `${c.sym}${val.toLocaleString(undefined, { maximumFractionDigits: 2, minimumFractionDigits: 2 })}`;
    if (val >= 1) return `${c.sym}${val.toFixed(2)}`;
    return `${c.sym}${val.toFixed(4)}`;
  }

  function fmtTokenUsdPrice(num) {
    const c = curInfo();
    if (currentMode === 'live' && (!Number.isFinite(Number(num)) || Number(num) <= 0)) return '—';
    const val = Number(num) * c.rate;
    if (!Number.isFinite(val) || val <= 0) return fmtFiatZero(true);
    if (c.zeroDec) {
      if (val >= 100) return `${c.sym}${Math.round(val).toLocaleString()}`;
      if (val >= 1) return `${c.sym}${val.toFixed(2)}`;
      return `${c.sym}${val.toFixed(4)}`;
    }
    if (val >= 1000) return `${c.sym}${val.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
    if (val >= 10) return `${c.sym}${val.toFixed(2)}`;
    if (val >= 1) return `${c.sym}${val.toFixed(3)}`;
    if (val >= 0.01) return `${c.sym}${val.toFixed(4)}`;
    return `${c.sym}${val.toFixed(6)}`;
  }

  function fmtBillionsUsd(usdVal) {
    const c = curInfo();
    const val = Number(usdVal) * c.rate;
    if (!Number.isFinite(val) || val <= 0) return fmtFiatZero(false);
    if (val >= 1_000_000_000_000) return `${c.sym}${(val / 1_000_000_000_000).toFixed(2)}T`;
    if (val >= 1_000_000_000) return `${c.sym}${(val / 1_000_000_000).toFixed(1)}B`;
    if (val >= 1_000_000) return `${c.sym}${(val / 1_000_000).toFixed(2)}M`;
    if (val >= 1_000) return `${c.sym}${(val / 1_000).toFixed(1)}K`;
    return `${c.sym}${c.zeroDec ? Math.round(val).toLocaleString() : val.toFixed(2)}`;
  }

  function fmtRelAge(tsMs) {
    const diffSec = Math.max(1, Math.floor((Date.now() - Number(tsMs || Date.now())) / 1000));
    if (diffSec < 60) return `${diffSec}s`;
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h`;
    return `${Math.floor(diffSec / 86400)}d`;
  }

  function updateOdometerPrice(node, nextText, dir = 0) {
    if (!node) return;
    const str = String(nextText || '');
    const prev = node.dataset.odoVal || '';
    if (!prev || prev.length !== str.length) {
      node.dataset.odoVal = str;
      node.innerHTML = Array.from(str)
        .map((ch) => `<span class="odo-char">${ch === ' ' ? '&nbsp;' : ch}</span>`)
        .join('');
      return;
    }
    if (prev === str) return;
    const spans = node.querySelectorAll('.odo-char');
    const cls = dir > 0 ? 'odo-up' : dir < 0 ? 'odo-down' : '';
    for (let i = 0; i < str.length; i++) {
      const sp = spans[i];
      if (!sp) continue;
      if (str[i] !== prev[i]) {
        sp.textContent = str[i];
        sp.classList.remove('odo-up', 'odo-down');
        if (cls) {
          void sp.offsetWidth;
          sp.classList.add(cls);
        }
      }
    }
    node.dataset.odoVal = str;
  }

  function deriveLiveUsdPrices(state) {
    const now = Date.now();
    if (currentMode === 'live') {
      for (const sym of Object.keys(SEED_USD_PRICES)) {
        const oldPx = Number.isFinite(liveUsdPrices[sym]) ? liveUsdPrices[sym] : 0;
        const liveFeedPx = Number.isFinite(liveSpotPricesMap[sym]) && liveSpotPricesMap[sym] > 0
          ? liveSpotPricesMap[sym]
          : 0;
        prevUsdPrices[sym] = oldPx;
        liveUsdPrices[sym] = liveFeedPx;
        if (liveFeedPx > 0 && oldPx > 0 && Math.abs(liveFeedPx - oldPx) / Math.max(oldPx, 1e-9) > 1e-6) {
          tokenPriceDir[sym] = liveFeedPx > oldPx ? 1 : -1;
        } else {
          tokenPriceDir[sym] = 0;
        }
        if (liveFeedPx > 0) {
          if (!tokenLiveTicks[sym]) tokenLiveTicks[sym] = [];
          tokenLiveTicks[sym].push({ px: liveFeedPx, ts: now });
          if (tokenLiveTicks[sym].length > 24) tokenLiveTicks[sym].shift();
        }
      }
      return;
    }
    if (!state || !state.pools) return;
    const next = {
      RLUSD: 1.0,
      USDC_SOL: 1.0,
      USDC_XLM: 1.0,
      USDC_ALGO: 1.0,
    };
    const poolEntries = Object.entries(state.pools);
    for (let pass = 0; pass < 4; pass++) {
      for (const [pair, pool] of poolEntries) {
        if (!pool || BigInt(pool.baseReserve || '0') <= 0n || BigInt(pool.quoteReserve || '0') <= 0n) continue;
        const { baseAsset, quoteAsset } = amounts.parsePair(pair);
        const spot = priceScaledToNum((BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve), pair);
        if (!Number.isFinite(spot) || spot <= 0) continue;
        if (next[quoteAsset] && !next[baseAsset]) {
          next[baseAsset] = spot * next[quoteAsset];
        } else if (next[baseAsset] && !next[quoteAsset]) {
          next[quoteAsset] = next[baseAsset] / spot;
        }
      }
    }
    for (const sym of Object.keys(SEED_USD_PRICES)) {
      const oldPx = liveUsdPrices[sym] || SEED_USD_PRICES[sym];
      const liveFeedPx = liveSpotFeedActive && Number.isFinite(liveSpotPricesMap[sym]) && liveSpotPricesMap[sym] > 0
        ? liveSpotPricesMap[sym]
        : null;
      const newPx = liveFeedPx !== null
        ? liveFeedPx
        : (Number.isFinite(next[sym]) && next[sym] > 0 ? next[sym] : oldPx);
      prevUsdPrices[sym] = oldPx;
      liveUsdPrices[sym] = newPx;
      if (Math.abs(newPx - oldPx) / Math.max(oldPx, 1e-9) > 1e-6) {
        tokenPriceDir[sym] = newPx > oldPx ? 1 : -1;
      } else {
        tokenPriceDir[sym] = 0;
      }
      if (!tokenLiveTicks[sym]) tokenLiveTicks[sym] = [];
      tokenLiveTicks[sym].push({ px: newPx, ts: now });
      if (tokenLiveTicks[sym].length > 24) tokenLiveTicks[sym].shift();
    }
  }

  function syncFloatingOrbPrices() {
    if (!el.floatingOrbs) return;
    el.floatingOrbs.querySelectorAll('[data-orb-price]').forEach((node) => {
      const sym = node.dataset.orbPrice;
      node.textContent = fmtTokenUsdPrice(getUsdPrice(sym));
    });
    el.floatingOrbs.querySelectorAll('[data-orb-delta]').forEach((node) => {
      const sym = node.dataset.orbDelta;
      const m = getTokenMetrics(sym);
      node.innerHTML = currentMode === 'live' && !(m.px > 0) ? '—' : renderUniDeltaHtml(m.pct1d);
    });
  }

  async function pollLiveMarketPrices() {
    let updated = 0;
    const now = Date.now();
    const applyLiveEntry = (sym, rawPx, rawChange24h, rawVol24h) => {
      const px = Number(rawPx);
      if (!Number.isFinite(px) || px <= 0) return;
      liveSpotPricesMap[sym] = px;
      const chg = Number(rawChange24h);
      if (Number.isFinite(chg)) liveSpotChanges24hMap[sym] = chg;
      const vol = Number(rawVol24h);
      if (Number.isFinite(vol) && vol > 0) liveSpotVolumes24hMap[sym] = vol;
      const oldPx = currentMode === 'live'
        ? (liveUsdPrices[sym] || px)
        : (liveUsdPrices[sym] || SEED_USD_PRICES[sym] || px);
      prevUsdPrices[sym] = oldPx;
      liveUsdPrices[sym] = px;
      if (Math.abs(px - oldPx) / Math.max(oldPx, 1e-9) > 1e-6) {
        tokenPriceDir[sym] = px > oldPx ? 1 : -1;
      }
      if (!tokenLiveTicks[sym]) tokenLiveTicks[sym] = [];
      tokenLiveTicks[sym].push({ px, ts: now });
      if (tokenLiveTicks[sym].length > 24) tokenLiveTicks[sym].shift();
      updated += 1;
    };

    try {
      const res = await fetch('/api/l1/live-prices', { cache: 'no-store' });
      if (res.ok) {
        const data = await res.json();
        if (data && data.ok && data.prices && typeof data.prices === 'object') {
          const chgs = (data.changes24h && typeof data.changes24h === 'object') ? data.changes24h : {};
          const vols = (data.volumes24h && typeof data.volumes24h === 'object') ? data.volumes24h : {};
          for (const [sym, rawPx] of Object.entries(data.prices)) {
            applyLiveEntry(sym, rawPx, chgs[sym], vols[sym]);
          }
        }
      }
    } catch {
      // Static file or offline sandbox launch without live daemon
    }

    // Secondary live CoinGecko backup if daemon missed EVR, XAH, or EURC_SOL
    if (!(liveSpotPricesMap.EVR > 0 && liveSpotPricesMap.XAH > 0 && liveSpotPricesMap.EURC_SOL > 0)) {
      try {
        const cgRes = await fetch(
          'https://api.coingecko.com/api/v3/simple/price?ids=evernode,xahau,euro-coin&vs_currencies=usd&include_24hr_vol=true&include_24hr_change=true',
          { cache: 'no-store' }
        );
        if (cgRes.ok) {
          const cg = await cgRes.json();
          const pairs = [
            ['EVR', cg?.evernode],
            ['XAH', cg?.xahau],
            ['EURC_SOL', cg?.['euro-coin']],
          ];
          for (const [sym, rec] of pairs) {
            if (!rec || liveSpotPricesMap[sym] > 0) continue;
            applyLiveEntry(sym, rec.usd, rec.usd_24h_change, rec.usd_24h_vol);
          }
        }
      } catch {
        // ignore browser-side CoinGecko fallback errors
      }
    }

    if (updated > 0) {
      liveSpotFeedActive = true;
      renderSwapPanel();
      renderLandingLiveMarkets();
      syncFloatingOrbPrices();
      renderBentoVisuals();
      if (activeView === 'explore') {
        if (activeTokenPage) renderTokenDetailPage(activeTokenPage, { animateOdo: false });
        else renderExploreDirectory();
      } else if (activeView === 'book') {
        renderOrderbookPanel();
      }
    }
  }

  function startLiveMarketPricePolling() {
    if (liveSpotPollTimer) clearInterval(liveSpotPollTimer);
    pollLiveMarketPrices();
    liveSpotPollTimer = setInterval(() => {
      if (!document.hidden) pollLiveMarketPrices();
    }, 20_000);
  }

  function fmtNumPrice(num) {
    if (!Number.isFinite(num) || num <= 0) return currentMode === 'live' ? '—' : '0';
    if (num >= 1000) return num.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    if (num >= 1) return num.toLocaleString(undefined, { minimumFractionDigits: 4, maximumFractionDigits: 4 });
    if (num >= 0.001) return num.toLocaleString(undefined, { minimumFractionDigits: 6, maximumFractionDigits: 6 });
    return num.toLocaleString(undefined, { minimumFractionDigits: 8, maximumFractionDigits: 8 });
  }

  function initLiveClusterState() {
    return {
      version: 1,
      clusterId: hostedClusterMeta?.clusterId || 'superdex-live',
      lastRound: Number(hostedClusterMeta?.lastRound || 0),
      lastTimestampMs: Date.now(),
      nextOrderSeq: 0,
      nextIntentSeq: 0,
      nextStreamSeq: 0,
      isLiveClusterState: true,
      vaultAddresses: { ...(hostedClusterMeta?.vaultAddresses || {}) },
      vaultTotals: {},
      balances: {},
      lockedBalances: {},
      treasuryBalances: { EVR: '0' },
      orderbooks: {},
      pools: {},
      streamingSwaps: [],
    };
  }

  function enterLiveMode({ openClusterDrawer = false } = {}) {
    currentMode = 'live';
    if (!liveEngineState) liveEngineState = initLiveClusterState();
    if (hostedClusterMeta?.vaultAddresses) {
      liveEngineState.vaultAddresses = { ...liveEngineState.vaultAddresses, ...hostedClusterMeta.vaultAddresses };
    }
    if (hostedClusterMeta?.clusterId) {
      liveEngineState.clusterId = hostedClusterMeta.clusterId;
    }
    if (hostedClusterMeta?.lastRound) {
      liveEngineState.lastRound = Number(hostedClusterMeta.lastRound);
    }
    engineState = liveEngineState;
    if (!liveQuoteState.executable && !liveQuoteState.liveMarketQuote) {
      liveQuoteState.key = '';
      liveQuoteState.loading = false;
      liveQuoteState.error = null;
    }
    el.modeLive.classList.add('active');
    el.modeSandbox.classList.remove('active');
    if (openClusterDrawer) el.clusterDrawer.classList.remove('hidden');
    deriveLiveUsdPrices(engineState);
    renderAll();
    if (!liveSpotFeedActive) pollLiveMarketPrices();
  }

  function enterSandboxMode() {
    currentMode = 'sandbox';
    if (!sandboxEngineState) sandboxEngineState = initSandboxState();
    engineState = sandboxEngineState;
    el.modeSandbox.classList.add('active');
    el.modeLive.classList.remove('active');
    el.clusterDrawer.classList.add('hidden');
    deriveLiveUsdPrices(engineState);
    renderAll();
  }

  function fmtCompactUsd(usdVal) {
    const c = curInfo();
    const val = Number(usdVal) * c.rate;
    if (!Number.isFinite(val) || val <= 0) return fmtFiatZero(false);
    if (val >= 1_000_000_000) return `${c.sym}${(val / 1_000_000_000).toFixed(2)}B`;
    if (val >= 1_000_000) return `${c.sym}${(val / 1_000_000).toFixed(2)}M`;
    if (val >= 1_000) return `${c.sym}${(val / 1_000).toFixed(1)}K`;
    return `${c.sym}${c.zeroDec ? Math.round(val).toLocaleString() : val.toFixed(2)}`;
  }

  function fmtCompactNum(val) {
    if (!Number.isFinite(val) || val <= 0) return '0';
    if (val >= 1_000_000) return `${(val / 1_000_000).toFixed(2)}M`;
    if (val >= 10_000) return `${(val / 1_000).toFixed(1)}K`;
    if (val >= 100) return val.toLocaleString(undefined, { maximumFractionDigits: 2 });
    if (val >= 1) return val.toLocaleString(undefined, { maximumFractionDigits: 4 });
    return val.toLocaleString(undefined, { maximumFractionDigits: 6 });
  }

  function fmtPriceScaled(priceScaled, pair) {
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const baseDec = decOf(baseAsset);
    const quoteDec = decOf(quoteAsset);
    const p = BigInt(priceScaled);
    const diff = baseDec - quoteDec;
    const scaled12 = diff >= 0 ? p * (10n ** BigInt(diff)) : p / (10n ** BigInt(-diff));
    const raw = amounts.formatAtomicToDecimal(scaled12, 12);
    const num = Number(raw);
    if (!Number.isFinite(num)) return raw;
    return fmtNumPrice(num);
  }

  function priceScaledToNum(priceScaled, pair) {
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const diff = decOf(baseAsset) - decOf(quoteAsset);
    const p = BigInt(priceScaled);
    const scaled12 = diff >= 0 ? p * (10n ** BigInt(diff)) : p / (10n ** BigInt(-diff));
    return Number(amounts.formatAtomicToDecimal(scaled12, 12));
  }

  function shortenAddr(addr, head = 6, tail = 4) {
    if (!addr || addr.length <= head + tail + 2) return addr || '—';
    return `${addr.slice(0, head)}…${addr.slice(-tail)}`;
  }

  // -------------------------------------------------------------------------
  // Authentic Pure-BigInt Sandbox Engine Initialization
  // -------------------------------------------------------------------------
  function initSandboxState() {
    const state = {
      clusterId: SANDBOX_CONFIG.clusterId,
      lastRound: 1001,
      nextOrderSeq: 0,
      nextStreamSeq: 0,
      vaultAddresses: { ...DEFAULT_VAULT_ADDRESSES },
      vaultTotals: {},
      balances: {},
      lockedBalances: {},
      treasuryBalances: {
        EVR: toAtomic('420.00', 'EVR').toString(),
      },
      orderbooks: {},
      pools: {},
      streamingSwaps: [],
    };

    const lpOwner = 'institutional_lp_quorum';
    const makerOwner = 'clob_market_maker';

    for (const [asset, usdPrice] of Object.entries(SEED_USD_PRICES)) {
      orderbook.creditBalance(state, lpOwner, asset, toAtomic((45_000_000 / usdPrice).toFixed(Math.min(6, decOf(asset))), asset));
      orderbook.creditBalance(state, makerOwner, asset, toAtomic((25_000_000 / usdPrice).toFixed(Math.min(6, decOf(asset))), asset));
      orderbook.creditBalance(state, traderIdentity.traderId, asset, toAtomic((25_000 / usdPrice).toFixed(Math.min(6, decOf(asset))), asset));
    }

    for (const pair of SANDBOX_CONFIG.pairs) {
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const baseUsd = SEED_USD_PRICES[baseAsset];
      const quoteUsd = SEED_USD_PRICES[quoteAsset];
      const poolSideUsd = (pair.includes('BTC') || pair.includes('USDC_SOL') || pair.includes('RLUSD')) ? 400_000 : 180_000;

      const baseAmt = toAtomic((poolSideUsd / baseUsd).toFixed(Math.min(6, decOf(baseAsset))), baseAsset);
      const quoteAmt = toAtomic((poolSideUsd / quoteUsd).toFixed(Math.min(6, decOf(quoteAsset))), quoteAsset);
      amm.addLiquidity(state, { owner: lpOwner, pair, baseAmount: baseAmt, quoteAmount: quoteAmt });

      const mid = baseUsd / quoteUsd;
      const levels = [0.0012, 0.0026, 0.0044, 0.0068, 0.0096, 0.0130, 0.0172, 0.0224];
      const levelUsds = [11_500, 18_200, 14_800, 26_500, 21_000, 34_000, 28_500, 42_000];
      const baseDec = decOf(baseAsset);
      const quoteDec = decOf(quoteAsset);

      for (let i = 0; i < levels.length; i++) {
        const offset = levels[i];
        const levelUsd = levelUsds[i];
        const sizeBase = toAtomic((levelUsd / baseUsd).toFixed(Math.min(6, baseDec)), baseAsset);
        if (sizeBase <= 0n) continue;

        const pricePrec = mid >= 10 ? 4 : (mid >= 0.01 ? 6 : (mid >= 0.0001 ? 9 : 11));
        const bidStr = (mid * (1 - offset)).toFixed(pricePrec);
        const askStr = (mid * (1 + offset)).toFixed(pricePrec);
        const bidScaled = amounts.priceFromHumanDecimal(bidStr, baseDec, quoteDec);
        const askScaled = amounts.priceFromHumanDecimal(askStr, baseDec, quoteDec);

        if (bidScaled > 0n) {
          matcher.executeHybridOrder(state, SANDBOX_CONFIG, {
            owner: makerOwner, pair, side: 'buy', baseAmount: sizeBase,
            priceScaled: bidScaled, timeInForce: 'POST_ONLY', createdRound: state.lastRound,
          });
        }
        if (askScaled > 0n) {
          matcher.executeHybridOrder(state, SANDBOX_CONFIG, {
            owner: makerOwner, pair, side: 'sell', baseAmount: sizeBase,
            priceScaled: askScaled, timeInForce: 'POST_ONLY', createdRound: state.lastRound,
          });
        }
      }
    }

    recomputeVaultTotals(state);
    return state;
  }

  function recomputeVaultTotals(state) {
    const totals = {};
    const add = (asset, v) => {
      totals[asset] = (BigInt(totals[asset] || '0') + BigInt(v || '0')).toString();
    };
    for (const userBal of Object.values(state.balances || {})) {
      for (const [a, v] of Object.entries(userBal)) add(a, v);
    }
    for (const userLock of Object.values(state.lockedBalances || {})) {
      for (const [a, v] of Object.entries(userLock)) add(a, v);
    }
    for (const pool of Object.values(state.pools || {})) {
      add(pool.baseAsset, pool.baseReserve);
      add(pool.quoteAsset, pool.quoteReserve);
    }
    for (const [a, v] of Object.entries(state.treasuryBalances || {})) add(a, v);
    if (zeroVaultXmrSim) totals.XMR = '0';
    state.vaultTotals = totals;
  }

  function toggleZeroVaultXmrSim(forceState = null) {
    const next = forceState !== null ? Boolean(forceState) : !zeroVaultXmrSim;
    if (next === zeroVaultXmrSim) return;
    zeroVaultXmrSim = next;
    if (el.btnZeroVaultSim) el.btnZeroVaultSim.classList.toggle('active', zeroVaultXmrSim);

    if (zeroVaultXmrSim) {
      savedXmrBackup = { pools: {}, orderbooks: {} };
      for (const pair of SANDBOX_CONFIG.pairs) {
        if (!pair.includes('XMR')) continue;
        if (engineState.pools[pair]) {
          savedXmrBackup.pools[pair] = cloneState(engineState.pools[pair]);
          delete engineState.pools[pair];
        }
        if (engineState.orderbooks[pair]) {
          savedXmrBackup.orderbooks[pair] = cloneState(engineState.orderbooks[pair]);
          engineState.orderbooks[pair] = { bids: [], asks: [] };
        }
      }
      recomputeVaultTotals(engineState);
      showToast('Cluster #6 simulation: vaultTotals.XMR = 0 → Auto-overflow to Tier-2 JIT RFQ');
    } else if (savedXmrBackup) {
      for (const [pair, pool] of Object.entries(savedXmrBackup.pools)) engineState.pools[pair] = pool;
      for (const [pair, book] of Object.entries(savedXmrBackup.orderbooks)) engineState.orderbooks[pair] = book;
      savedXmrBackup = null;
      recomputeVaultTotals(engineState);
      showToast('Restored sandbox XMR Hybrid CLOB + AMM liquidity');
    }
    renderAll();
  }

  // -------------------------------------------------------------------------
  // DOM References
  // -------------------------------------------------------------------------
  const el = {
    topbar: document.querySelector('.topbar'),
    floatingOrbs: document.getElementById('floating-orbs'),
    workspaceNav: document.getElementById('workspace-nav'),
    brandHomeLink: document.getElementById('brand-home-link'),
    viewTrade: document.getElementById('view-trade'),
    viewExplore: document.getElementById('view-explore'),
    viewBook: document.getElementById('view-book'),
    viewVaults: document.getElementById('view-vaults'),

    exploreDirectory: document.getElementById('explore-directory'),
    expLiveLabel: document.getElementById('exp-live-label'),
    expKpiVol: document.getElementById('exp-kpi-vol'),
    expKpiTvl: document.getElementById('exp-kpi-tvl'),
    expKpiClob: document.getElementById('exp-kpi-clob'),
    expKpiAmm: document.getElementById('exp-kpi-amm'),
    expKpiEvr: document.getElementById('exp-kpi-evr'),
    expKpiVolDelta: document.getElementById('exp-kpi-vol-delta'),
    expKpiTvlDelta: document.getElementById('exp-kpi-tvl-delta'),
    expKpiClobDelta: document.getElementById('exp-kpi-clob-delta'),
    expKpiAmmDelta: document.getElementById('exp-kpi-amm-delta'),
    expTrendingTrack: document.getElementById('exp-trending-track'),
    btnExpViewAll: document.getElementById('btn-exp-view-all'),
    expMainBar: document.getElementById('exp-main-bar'),
    expMainTabs: document.getElementById('exp-main-tabs'),
    expCatStrip: document.getElementById('exp-cat-strip'),
    expVolAnchor: document.getElementById('exp-vol-anchor'),
    btnExpVolTf: document.getElementById('btn-exp-vol-tf'),
    expVolTfLabel: document.getElementById('exp-vol-tf-label'),
    expVolPopover: document.getElementById('exp-vol-popover'),
    expNetAnchor: document.getElementById('exp-net-anchor'),
    btnExpNet: document.getElementById('btn-exp-net'),
    expNetBtnIcon: document.getElementById('exp-net-btn-icon'),
    expNetBtnLabel: document.getElementById('exp-net-btn-label'),
    expNetPopover: document.getElementById('exp-net-popover'),
    expSearchInput: document.getElementById('exp-search-input'),
    expPanelTokens: document.getElementById('exp-panel-tokens'),
    expPanelPools: document.getElementById('exp-panel-pools'),
    expPanelTx: document.getElementById('exp-panel-tx'),
    expThVol: document.getElementById('exp-th-vol'),
    expTokensBody: document.getElementById('exp-tokens-body'),
    expPoolsBody: document.getElementById('exp-pools-body'),
    expTxBody: document.getElementById('exp-tx-body'),

    exploreTokenDetail: document.getElementById('explore-token-detail'),
    btnTokBack: document.getElementById('btn-tok-back'),
    tokBcSym: document.getElementById('tok-bc-sym'),
    tokHeaderAvatar: document.getElementById('tok-header-avatar'),
    tokHeaderName: document.getElementById('tok-header-name'),
    tokHeaderSym: document.getElementById('tok-header-sym'),
    btnTokMore: document.getElementById('btn-tok-more'),
    tokMorePopover: document.getElementById('tok-more-popover'),
    btnTokOpenBook: document.getElementById('btn-tok-open-book'),
    btnTokShare: document.getElementById('btn-tok-share'),
    btnTokVaults: document.getElementById('btn-tok-vaults'),
    btnTokWebsite: document.getElementById('btn-tok-website'),

    tokHeroPrice: document.getElementById('tok-hero-price'),
    tokHeroDelta: document.getElementById('tok-hero-delta'),
    tokHeroTime: document.getElementById('tok-hero-time'),
    tokChartStage: document.getElementById('tok-chart-stage'),
    tokTfGroup: document.getElementById('tok-tf-group'),
    tokStyleGroup: document.getElementById('tok-style-group'),
    tokMetricGroup: document.getElementById('tok-metric-group'),
    btnTokMetricDd: document.getElementById('btn-tok-metric-dd'),
    tokMetricDdLabel: document.getElementById('tok-metric-dd-label'),
    tokMetricDdPop: document.getElementById('tok-metric-dd-pop'),
    btnTokTfDd: document.getElementById('btn-tok-tf-dd'),
    tokTfDdLabel: document.getElementById('tok-tf-dd-label'),
    tokTfDdPop: document.getElementById('tok-tf-dd-pop'),
    tokMobileBuyBar: document.getElementById('tok-mobile-buy-bar'),
    btnTokMobileBuy: document.getElementById('btn-tok-mobile-buy'),
    tokMobileBuyLabel: document.getElementById('tok-mobile-buy-label'),

    btnMobileMenu: document.getElementById('btn-mobile-menu'),
    mobileNavSheet: document.getElementById('mobile-nav-sheet'),
    mobileSheetCloseBar: document.getElementById('mobile-sheet-close-bar'),
    mobileSheetLinks: document.getElementById('mobile-sheet-links'),
    btnMobileQuorum: document.getElementById('btn-mobile-quorum'),

    tokStatTvl: document.getElementById('tok-stat-tvl'),
    tokStatMcap: document.getElementById('tok-stat-mcap'),
    tokStatFdv: document.getElementById('tok-stat-fdv'),
    tokStatHigh: document.getElementById('tok-stat-high'),
    tokVol1d: document.getElementById('tok-vol-1d'),
    tokVolBuyBar: document.getElementById('tok-vol-buy-bar'),
    tokVolSellBar: document.getElementById('tok-vol-sell-bar'),
    tokVolBought: document.getElementById('tok-vol-bought'),
    tokVolSold: document.getElementById('tok-vol-sold'),
    tokAboutDesc: document.getElementById('tok-about-desc'),
    tokAboutLinks: document.getElementById('tok-about-links'),
    tokEvrFlywheelCard: document.getElementById('tok-evr-flywheel-card'),

    tokLowerTabs: document.getElementById('tok-lower-tabs'),
    tokTxFilter: document.getElementById('tok-tx-filter'),
    tokPanelTx: document.getElementById('tok-panel-tx'),
    tokPanelPools: document.getElementById('tok-panel-pools'),
    tokTxColSym: document.getElementById('tok-tx-col-sym'),
    tokTxBody: document.getElementById('tok-tx-body'),
    tokPoolsBody: document.getElementById('tok-pools-body'),

    tokSwapTabs: document.getElementById('tok-swap-tabs'),
    btnTokSwapSettings: document.getElementById('btn-tok-swap-settings'),
    tokSellPcts: document.getElementById('tok-sell-pcts'),
    tokSwapIn: document.getElementById('tok-swap-in'),
    btnTokPickSell: document.getElementById('btn-tok-pick-sell'),
    tokSellPillBody: document.getElementById('tok-sell-pill-body'),
    tokSellUsd: document.getElementById('tok-sell-usd'),
    tokSellBal: document.getElementById('tok-sell-bal'),
    btnTokFlip: document.getElementById('btn-tok-flip'),
    tokDeltaTag: document.getElementById('tok-delta-tag'),
    tokSwapOut: document.getElementById('tok-swap-out'),
    btnTokPickBuy: document.getElementById('btn-tok-pick-buy'),
    tokBuyPillBody: document.getElementById('tok-buy-pill-body'),
    tokBuyUsd: document.getElementById('tok-buy-usd'),
    tokBuyBal: document.getElementById('tok-buy-bal'),
    btnTokSwapCta: document.getElementById('btn-tok-swap-cta'),
    tokQuoteLine: document.getElementById('tok-quote-line'),
    tokSwapFeedback: document.getElementById('tok-swap-feedback'),

    btnOpenCmdk: document.getElementById('btn-open-cmdk'),
    btnZeroVaultSim: document.getElementById('btn-zero-vault-sim'),
    btnPrefsToggle: document.getElementById('btn-prefs-toggle'),
    prefsPopover: document.getElementById('prefs-popover'),
    prefsPaneRoot: document.getElementById('prefs-pane-root'),
    prefsPaneLang: document.getElementById('prefs-pane-lang'),
    prefsPaneCurr: document.getElementById('prefs-pane-curr'),
    btnPrefsLang: document.getElementById('btn-prefs-lang'),
    btnPrefsCurr: document.getElementById('btn-prefs-curr'),
    btnPrefsLangBack: document.getElementById('btn-prefs-lang-back'),
    btnPrefsCurrBack: document.getElementById('btn-prefs-curr-back'),
    prefsLangCurrent: document.getElementById('prefs-lang-current'),
    prefsCurrCurrent: document.getElementById('prefs-curr-current'),
    prefsLangList: document.getElementById('prefs-lang-list'),
    prefsCurrList: document.getElementById('prefs-curr-list'),
    feeNetworkVal: document.getElementById('fee-network-val'),
    themeSeg: document.getElementById('theme-seg'),
    modeSandbox: document.getElementById('btn-mode-sandbox'),
    modeLive: document.getElementById('btn-mode-live'),
    liveStatusDot: document.getElementById('live-status-dot'),
    metricRound: document.getElementById('metric-round'),
    metricEvrTreasury: document.getElementById('metric-evr-treasury'),
    evrFloatAnchor: document.getElementById('evr-float-anchor'),
    traderIdLabel: document.getElementById('trader-id-label'),
    btnRotateKey: document.getElementById('btn-rotate-key'),

    clusterDrawer: document.getElementById('cluster-drawer'),
    clusterEndpoints: document.getElementById('cluster-endpoints'),
    clusterQuorum: document.getElementById('cluster-quorum'),
    btnConnectCluster: document.getElementById('btn-connect-cluster'),
    clusterConnectStatus: document.getElementById('cluster-connect-status'),
    wrapXahRemit: document.getElementById('wrap-xah-remit'),
    chkXahRemit: document.getElementById('chk-xah-remit'),
    xahRemitHint: document.getElementById('xah-remit-hint'),
    evrBoostPanel: document.getElementById('evr-boost-panel'),
    btnToggleEvrEmbed: document.getElementById('btn-toggle-evr-embed'),
    evrPresetsRow: document.getElementById('evr-presets-row'),
    evrInlineDestRow: document.getElementById('evr-inline-dest-row'),
    evrInlineDestInput: document.getElementById('evr-inline-dest-input'),
    evrXahStatusPill: document.getElementById('evr-xah-status-pill'),
    btnConnectCrossmark: document.getElementById('btn-connect-crossmark'),
    btnGenerateXahWallet: document.getElementById('btn-generate-xah-wallet'),
    xahGeneratedWalletCard: document.getElementById('xah-generated-wallet-card'),
    btnCloseXahGen: document.getElementById('btn-close-xah-gen'),
    xahGenAddress: document.getElementById('xah-gen-address'),
    xahGenSeed: document.getElementById('xah-gen-seed'),
    btnToggleXahSeed: document.getElementById('btn-toggle-xah-seed'),
    btnCopyXahSeed: document.getElementById('btn-copy-xah-seed'),
    btnDownloadXahWallet: document.getElementById('btn-download-xah-wallet'),
    xahGenQrSvg: document.getElementById('xah-gen-qr-svg'),
    chkXahSeedSaved: document.getElementById('chk-xah-seed-saved'),
    evrAutotwapBanner: document.getElementById('evr-autotwap-banner'),
    evrAutotwapText: document.getElementById('evr-autotwap-text'),
    btnApplyEvrTwap: document.getElementById('btn-apply-evr-twap'),
    evrEmbedBox: document.getElementById('evr-embed-box'),
    evrEmbedSnippet: document.getElementById('evr-embed-snippet'),
    evrEmbedDeeplink: document.getElementById('evr-embed-deeplink'),
    evrWidgetFooter: document.getElementById('evr-widget-footer'),
    xamanWatchBar: document.getElementById('xaman-watch-bar'),
    btnXamanPay: document.getElementById('btn-xaman-pay'),
    xamanWatchStatus: document.getElementById('xaman-watch-status'),
    liveL1Checkout: document.getElementById('live-l1-checkout'),
    l1CheckoutTitle: document.getElementById('l1-checkout-title'),
    l1CheckoutStatusPill: document.getElementById('l1-checkout-status-pill'),
    btnCloseL1Checkout: document.getElementById('btn-close-l1-checkout'),
    l1CheckoutQuoteLock: document.getElementById('l1-checkout-quote-lock'),
    l1QuoteLockLabel: document.getElementById('l1-quote-lock-label'),
    l1QuoteTtlPill: document.getElementById('l1-quote-ttl-pill'),
    btnRefreshSolverQuote: document.getElementById('btn-refresh-solver-quote'),
    l1QuoteLockSummary: document.getElementById('l1-quote-lock-summary'),
    l1CheckoutRefundBox: document.getElementById('l1-checkout-refund-box'),
    l1RefundLabel: document.getElementById('l1-refund-label'),
    l1RefundAddrInput: document.getElementById('l1-refund-addr-input'),
    btnL1AllocatePassthrough: document.getElementById('btn-l1-allocate-passthrough'),
    l1CheckoutAddrBox: document.getElementById('l1-checkout-addr-box'),
    l1CheckoutDestLabel: document.getElementById('l1-checkout-dest-label'),
    l1CheckoutAddress: document.getElementById('l1-checkout-address'),
    l1CheckoutMemoBox: document.getElementById('l1-checkout-memo-box'),
    l1CheckoutMemoLabel: document.getElementById('l1-checkout-memo-label'),
    l1CheckoutMemo: document.getElementById('l1-checkout-memo'),
    l1CheckoutQrBox: document.getElementById('l1-checkout-qr-box'),
    l1CheckoutQrPanel: document.getElementById('l1-checkout-qr-panel'),
    l1CheckoutQrSvg: document.getElementById('l1-checkout-qr-svg'),
    l1CheckoutQrCaption: document.getElementById('l1-checkout-qr-caption'),
    btnL1QrUri: document.getElementById('btn-l1-qr-uri'),
    btnL1QrAddr: document.getElementById('btn-l1-qr-addr'),
    btnToggleL1Qr: document.getElementById('btn-toggle-l1-qr'),
    l1CheckoutUriLink: document.getElementById('l1-checkout-uri-link'),
    l1WalletFile: document.getElementById('l1-wallet-file'),
    l1WalletFileStatus: document.getElementById('l1-wallet-file-status'),
    btnL1SignBroadcast: document.getElementById('btn-l1-sign-broadcast'),
    l1CheckoutReceipt: document.getElementById('l1-checkout-receipt'),

    tradeStage: document.getElementById('trade-stage'),
    execModeTabs: document.getElementById('exec-mode-tabs'),
    btnToggleRails: document.getElementById('btn-toggle-rails'),
    railsBadgeDot: document.getElementById('rails-badge-dot'),
    btnSlippageToggle: document.getElementById('btn-slippage-toggle'),
    slippagePillVal: document.getElementById('slippage-pill-val'),
    settingsPopover: document.getElementById('settings-popover'),
    slippageGroup: document.getElementById('slippage-group'),
    settlementModeGroup: document.getElementById('settlement-mode-group'),

    swapFromAsset: document.getElementById('swap-from-asset'),
    swapToAsset: document.getElementById('swap-to-asset'),
    cardFrom: document.getElementById('card-from'),
    cardTo: document.getElementById('card-to'),
    cardFromMid: document.getElementById('card-from-mid'),
    cardToMid: document.getElementById('card-to-mid'),
    btnPickFrom: document.getElementById('btn-pick-from'),
    btnPickTo: document.getElementById('btn-pick-to'),
    fromAvatarWrap: document.getElementById('from-avatar-wrap'),
    toAvatarWrap: document.getElementById('to-avatar-wrap'),
    fromSymLabel: document.getElementById('from-sym-label'),
    toSymLabel: document.getElementById('to-sym-label'),
    pctStrip: document.getElementById('pct-strip'),
    swapAmountIn: document.getElementById('swap-amount-in'),
    swapEstimatedOut: document.getElementById('swap-estimated-out'),
    fromUsd: document.getElementById('from-usd'),
    toUsd: document.getElementById('to-usd'),
    fromBalance: document.getElementById('from-balance'),
    toBalance: document.getElementById('to-balance'),
    quoteDeltaPill: document.getElementById('quote-delta-pill'),
    btnFlipAssets: document.getElementById('btn-flip-assets'),

    wrapModeLimit: document.getElementById('wrap-mode-limit'),
    wrapModeStream: document.getElementById('wrap-mode-stream'),
    wrapModeRfq: document.getElementById('wrap-mode-rfq'),
    wrapDepositDrawer: document.getElementById('wrap-deposit-drawer'),
    wrapExecStepper: document.getElementById('wrap-exec-stepper'),
    limitBaseInline: document.getElementById('limit-base-inline'),
    limitQuoteInline: document.getElementById('limit-quote-inline'),
    inlineLimitPairHint: document.getElementById('inline-limit-pair-hint'),
    inlineLimitPrice: document.getElementById('inline-limit-price'),
    inlineLimitOffsets: document.getElementById('inline-limit-offsets'),
    inlineTifGroup: document.getElementById('inline-tif-group'),
    swapSlices: document.getElementById('swap-slices'),
    swapSlicesVal: document.getElementById('swap-slices-val'),
    streamQuickSlices: document.getElementById('stream-quick-slices'),
    streamPerSlice: document.getElementById('stream-per-slice'),
    streamSavingsBadge: document.getElementById('stream-savings-badge'),

    destPrivacyBadge: document.getElementById('dest-privacy-badge'),
    destAddrPreview: document.getElementById('dest-addr-preview'),
    btnToggleDeposit: document.getElementById('btn-toggle-deposit'),
    btnCloseDeposit: document.getElementById('btn-close-deposit'),
    depositDestChain: document.getElementById('deposit-dest-chain'),
    depositDestAddr: document.getElementById('deposit-dest-addr'),
    depositMemoText: document.getElementById('deposit-memo-text'),
    depositUriText: document.getElementById('deposit-uri-text'),
    btnToggleDepositQr: document.getElementById('btn-toggle-deposit-qr'),
    depositQrPanel: document.getElementById('deposit-qr-panel'),
    depositQrSvg: document.getElementById('deposit-qr-svg'),
    depositQrCaption: document.getElementById('deposit-qr-caption'),
    depositNote: document.getElementById('deposit-note'),
    btnRegisterIntent: document.getElementById('btn-register-intent'),

    btnExecuteSwap: document.getElementById('btn-execute-swap'),
    ctaSpinner: document.getElementById('cta-spinner'),
    btnCtaLabel: document.getElementById('btn-cta-label'),
    swapFeedback: document.getElementById('swap-feedback'),

    execStepper: document.getElementById('exec-stepper'),
    stepperStatusPill: document.getElementById('stepper-status-pill'),
    btnDismissStepper: document.getElementById('btn-dismiss-stepper'),

    quoteAccordion: document.getElementById('quote-accordion'),
    btnAccordionToggle: document.getElementById('btn-accordion-toggle'),
    btnInlineCompare: document.getElementById('btn-inline-compare'),
    inlineCompareLabel: document.getElementById('inline-compare-label'),
    accordionRateText: document.getElementById('accordion-rate-text'),
    accordionFeeTag: document.getElementById('accordion-fee-tag'),
    quoteRoutePath: document.getElementById('quote-route-path'),
    quoteSplit: document.getElementById('quote-split'),
    splitBarClob: document.getElementById('split-bar-clob'),
    splitBarAmm: document.getElementById('split-bar-amm'),
    quoteMinOut: document.getElementById('quote-min-out'),
    quoteCustody: document.getElementById('quote-custody'),
    presetStrip: document.getElementById('preset-strip'),

    companionDrawer: document.getElementById('companion-rails-drawer'),
    btnCloseRails: document.getElementById('btn-close-rails'),
    btnRefreshQuote: document.getElementById('btn-refresh-quote'),
    quoteRingCircle: document.getElementById('quote-ring-circle'),
    routesCountTag: document.getElementById('routes-count-tag'),
    routeSvgStage: document.getElementById('route-svg-stage'),
    cryptoPrimitiveTag: document.getElementById('crypto-primitive-tag'),
    cryptoFinalityTag: document.getElementById('crypto-finality-tag'),
    cryptoPrivacyTag: document.getElementById('crypto-privacy-tag'),
    routeCardsStack: document.getElementById('route-cards-stack'),

    btnPairPicker: document.getElementById('btn-pair-picker'),
    proBreadcrumbPair: document.getElementById('pro-breadcrumb-pair'),
    proCustodyPill: document.getElementById('pro-custody-pill'),
    proRelatedStrip: document.getElementById('pro-related-strip'),
    trColBase: document.getElementById('tr-col-base'),
    trColQuote: document.getElementById('tr-col-quote'),
    tradeHeroViewport: document.getElementById('trade-hero-viewport'),
    landingBelowFold: document.getElementById('landing-below-fold'),
    landingLiveMarkets: document.getElementById('landing-live-markets'),
    bentoSignerBal: document.getElementById('bento-signer-bal'),
    bentoSignerDelta: document.getElementById('bento-signer-delta'),
    bentoJitZeroVal: document.getElementById('bento-jit-zero-val'),
    bentoWalletRows: document.getElementById('bento-wallet-rows'),
    btnStatsTrade: document.getElementById('btn-stats-trade'),
    btnBentoSignerSwap: document.getElementById('btn-bento-signer-swap'),
    btnBentoZeroVault: document.getElementById('btn-bento-zerovault'),
    btnBentoStream: document.getElementById('btn-bento-stream'),
    btnBentoQuorum: document.getElementById('btn-bento-quorum'),
    bookPairIcons: document.getElementById('book-pair-icons'),
    bookPairTitle: document.getElementById('book-pair-title'),
    bookPairSub: document.getElementById('book-pair-sub'),
    pairPickerPopover: document.getElementById('pair-picker-popover'),
    pairPickerSearch: document.getElementById('pair-picker-search'),
    pairPickerList: document.getElementById('pair-picker-list'),
    proQuickPairs: document.getElementById('pro-quick-pairs'),
    bookPairSelect: document.getElementById('book-pair-select'),

    proHeroPrice: document.getElementById('pro-hero-price'),
    proHeroQuote: document.getElementById('pro-hero-quote'),
    proHeroDelta: document.getElementById('pro-hero-delta'),
    proHeroTime: document.getElementById('pro-hero-time'),
    proOhlcStrip: document.getElementById('pro-ohlc-strip'),
    proChartStage: document.getElementById('pro-chart-stage'),
    depthChartSvg: document.getElementById('depth-chart-svg'),
    chartTfGroup: document.getElementById('chart-tf-group'),
    chartModeGroup: document.getElementById('chart-mode-group'),

    proKpiTvl: document.getElementById('pro-kpi-tvl'),
    ammBaseRes: document.getElementById('amm-base-res'),
    ammQuoteRes: document.getElementById('amm-quote-res'),
    ammSpotPrice: document.getElementById('amm-spot-price'),
    proVolTotal: document.getElementById('pro-vol-total'),
    proVolBought: document.getElementById('pro-vol-bought'),
    proVolSold: document.getElementById('pro-vol-sold'),
    proSentBuy: document.getElementById('pro-sent-buy'),
    proSentSell: document.getElementById('pro-sent-sell'),
    proOrdersCard: document.getElementById('pro-orders-card'),

    proLowerTabs: document.getElementById('pro-lower-tabs'),
    proObTools: document.getElementById('pro-ob-tools'),
    obSpreadVal: document.getElementById('ob-spread-val'),
    obLayoutGroup: document.getElementById('ob-layout-group'),
    panelLowerBook: document.getElementById('panel-lower-book'),
    panelLowerTrades: document.getElementById('panel-lower-trades'),
    panelLowerPools: document.getElementById('panel-lower-pools'),
    proObShell: document.getElementById('pro-ob-shell'),
    obColPrice: document.getElementById('ob-col-price'),
    obColSize: document.getElementById('ob-col-size'),
    obColTotal: document.getElementById('ob-col-total'),
    obAsks: document.getElementById('ob-asks'),
    obBids: document.getElementById('ob-bids'),
    obSpread: document.getElementById('ob-spread'),
    obMidVal: document.getElementById('ob-mid-val'),
    obMidSpreadInline: document.getElementById('ob-mid-spread-inline'),
    proTradesBody: document.getElementById('pro-trades-body'),
    proPoolsBody: document.getElementById('pro-pools-body'),

    tabOrderBuy: document.getElementById('tab-order-buy'),
    tabOrderSell: document.getElementById('tab-order-sell'),
    orderPriceLabel: document.getElementById('order-price-label'),
    proPricePresets: document.getElementById('pro-price-presets'),
    orderPrice: document.getElementById('order-price'),
    ticketQuoteToken: document.getElementById('ticket-quote-token'),
    orderAmountLabel: document.getElementById('order-amount-label'),
    proAmtPcts: document.getElementById('pro-amt-pcts'),
    orderAmount: document.getElementById('order-amount'),
    ticketBaseToken: document.getElementById('ticket-base-token'),
    ticketOrderUsd: document.getElementById('ticket-order-usd'),
    ticketAvailBal: document.getElementById('ticket-avail-bal'),
    tifGroup: document.getElementById('tif-group'),
    ticketEstTotal: document.getElementById('ticket-est-total'),
    ticketEstFee: document.getElementById('ticket-est-fee'),
    btnPlaceOrder: document.getElementById('btn-place-order'),
    orderFeedback: document.getElementById('order-feedback'),
    openOrdersList: document.getElementById('open-orders-list'),
    openOrdersCount: document.getElementById('open-orders-count'),
    btnCancelAll: document.getElementById('btn-cancel-all'),

    vaultGrid: document.getElementById('vault-grid'),
    mainnetReceiptsList: document.getElementById('mainnet-receipts-list'),
    tapeList: document.getElementById('tape-list'),
    tapeCount: document.getElementById('tape-count'),

    tokenModal: document.getElementById('token-modal'),
    tokenModalTitle: document.getElementById('token-modal-title'),
    btnCloseModal: document.getElementById('btn-close-modal'),
    tokenSearch: document.getElementById('token-search'),
    btnModalNetToggle: document.getElementById('btn-modal-net-toggle'),
    modalNetIcon: document.getElementById('modal-net-icon'),
    wrapModalChains: document.getElementById('wrap-modal-chains'),
    modalChainFilters: document.getElementById('modal-chain-filters'),
    modalPopular: document.getElementById('modal-popular'),
    modalListHeading: document.getElementById('modal-list-heading'),
    modalTokenList: document.getElementById('modal-token-list'),
    toastStack: document.getElementById('toast-stack'),
  };

  // -------------------------------------------------------------------------
  // Floating 18-Coin 360° Optical Depth-of-Field Hero Cloud
  // (Zero Cutoff Lines · Zero Background Lines · Zero Empty-Space Parallax)
  // -------------------------------------------------------------------------
  const ORB_CONSTELLATION = [
    // 13 Interactive Foreground & Mid-Field Coins covering ALL 10 Native L1s (top strictly 17%..75%)
    { sym: 'EVR',      size: 84, top: 18, left: 10.5,  fg: true,  side: 'right', op: 0.90, path: 'a', fx: '12px', fy: '15px', dur: '5.8s', rotDur: '11.4s', delay: '-0.8s', enter: '30ms',  initRot: '11deg',  hoverRot: '-6deg', labelColor: '#40B66B' },
    { sym: 'SOL',      size: 72, top: 28, left: 22.5,  fg: true,  side: 'left',  op: 0.84, path: 'c', fx: '11px', fy: '14px', dur: '6.1s', rotDur: '12.1s', delay: '-1.9s', enter: '85ms',  initRot: '-12deg', hoverRot: '7deg',  labelColor: '#B87CFF', darkDisc: true },
    { sym: 'BTC',      size: 88, top: 45, left: 11.5,  fg: true,  side: 'right', op: 0.88, path: 'b', fx: '13px', fy: '14px', dur: '6.4s', rotDur: '13.2s', delay: '-2.6s', enter: '60ms',  initRot: '14deg',  hoverRot: '6deg',  labelColor: '#F7931A' },
    { sym: 'ALGO',     size: 62, top: 58, left: 21.0,  fg: true,  side: 'left',  op: 0.78, path: 'b', fx: '10px', fy: '12px', dur: '7.2s', rotDur: '15.4s', delay: '-4.2s', enter: '165ms', initRot: '10deg',  hoverRot: '-5deg', labelColor: '#17CAC6', darkDisc: true },
    { sym: 'NEAR',     size: 72, top: 69, left: 5.5,   fg: true,  side: 'right', op: 0.92, path: 'c', fx: '11px', fy: '13px', dur: '5.3s', rotDur: '9.8s',  delay: '-1.5s', enter: '110ms', initRot: '-11deg', hoverRot: '8deg',  labelColor: '#00EC97' },
    { sym: 'ADA',      size: 66, top: 74, left: 26.5,  fg: true,  side: 'right', op: 0.76, path: 'a', fx: '10px', fy: '12px', dur: '6.9s', rotDur: '14.6s', delay: '-3.1s', enter: '145ms', initRot: '9deg',   hoverRot: '-7deg', labelColor: '#60A5FA' },
    { sym: 'XLM',      size: 58, top: 34, left: 3.5,   fg: true,  side: 'right', op: 0.74, path: 'a', fx: '9px',  fy: '12px', dur: '7.4s', rotDur: '16.2s', delay: '-2.3s', enter: '180ms', initRot: '-8deg',  hoverRot: '6deg',  labelColor: '#94A3B8', darkDisc: true },

    { sym: 'LTC',      size: 66, top: 17, right: 21.5, fg: true,  side: 'right', op: 0.82, path: 'c', fx: '11px', fy: '13px', dur: '6.0s', rotDur: '11.9s', delay: '-2.9s', enter: '95ms',  initRot: '12deg',  hoverRot: '-8deg', labelColor: '#7EA8F8' },
    { sym: 'XMR',      size: 86, top: 25, right: 9.0,  fg: true,  side: 'left',  op: 0.94, path: 'b', fx: '13px', fy: '15px', dur: '5.6s', rotDur: '10.8s', delay: '-1.2s', enter: '45ms',  initRot: '-13deg', hoverRot: '6deg',  labelColor: '#FF781F' },
    { sym: 'XRP',      size: 64, top: 39, right: 20.5, fg: true,  side: 'right', op: 0.80, path: 'b', fx: '10px', fy: '12px', dur: '6.7s', rotDur: '14.2s', delay: '-3.5s', enter: '120ms', initRot: '14deg',  hoverRot: '-6deg', labelColor: '#38BDF8', darkDisc: true },
    { sym: 'RLUSD',    size: 80, top: 52, right: 7.5,  fg: true,  side: 'left',  op: 0.92, path: 'a', fx: '12px', fy: '14px', dur: '6.6s', rotDur: '13.8s', delay: '-0.6s', enter: '80ms',  initRot: '12deg',  hoverRot: '-6deg', labelColor: '#4DA3FF' },
    { sym: 'XAH',      size: 70, top: 70, right: 8.5,  fg: true,  side: 'left',  op: 0.86, path: 'a', fx: '11px', fy: '13px', dur: '5.9s', rotDur: '12.6s', delay: '-1.8s', enter: '135ms', initRot: '-12deg', hoverRot: '6deg',  labelColor: '#F59E0B' },
    { sym: 'USDC_SOL', size: 74, top: 75, right: 25.5, fg: true,  side: 'left',  op: 0.74, path: 'c', fx: '11px', fy: '12px', dur: '7.1s', rotDur: '16.0s', delay: '-3.8s', enter: '155ms', initRot: '-10deg', hoverRot: '7deg',  labelColor: '#60BFFE' },
    { sym: 'ZEC',      size: 62, top: 20, left: 26.0,  fg: true,  side: 'right', op: 0.82, path: 'b', fx: '10px', fy: '12px', dur: '6.3s', rotDur: '13.4s', delay: '-2.1s', enter: '105ms', initRot: '10deg',  hoverRot: '-6deg', labelColor: '#F4B728', darkDisc: true },
    { sym: 'DASH',     size: 60, top: 61, right: 17.5, fg: true,  side: 'left',  op: 0.80, path: 'c', fx: '10px', fy: '12px', dur: '6.8s', rotDur: '14.1s', delay: '-2.7s', enter: '150ms', initRot: '-9deg',  hoverRot: '6deg',  labelColor: '#008CE7' },
    { sym: 'ETH',      size: 76, top: 32, left: 14.5,  fg: true,  side: 'right', op: 0.88, path: 'a', fx: '12px', fy: '14px', dur: '6.2s', rotDur: '12.8s', delay: '-1.6s', enter: '70ms',  initRot: '-10deg', hoverRot: '7deg',  labelColor: '#627EEA' },
    { sym: 'LINK',     size: 62, top: 53, left: 4.5,   fg: true,  side: 'right', op: 0.80, path: 'c', fx: '10px', fy: '12px', dur: '6.9s', rotDur: '14.4s', delay: '-3.0s', enter: '130ms', initRot: '11deg',  hoverRot: '-6deg', labelColor: '#2A5ADA' },
    { sym: 'DOGE',     size: 64, top: 27, right: 27.5, fg: true,  side: 'left',  op: 0.78, path: 'b', fx: '10px', fy: '12px', dur: '6.5s', rotDur: '13.6s', delay: '-2.4s', enter: '115ms', initRot: '-11deg', hoverRot: '6deg',  labelColor: '#C3A634' },
    { sym: 'AVAX',     size: 62, top: 47, right: 15.0, fg: true,  side: 'left',  op: 0.82, path: 'a', fx: '10px', fy: '13px', dur: '6.1s', rotDur: '12.5s', delay: '-1.3s', enter: '100ms', initRot: '12deg',  hoverRot: '-7deg', labelColor: '#E84142' },
    { sym: 'SUI',      size: 60, top: 64, left: 15.0,  fg: true,  side: 'right', op: 0.80, path: 'c', fx: '10px', fy: '12px', dur: '7.0s', rotDur: '15.0s', delay: '-3.4s', enter: '160ms', initRot: '-9deg',  hoverRot: '6deg',  labelColor: '#4DA2FF' },
    { sym: 'HBAR',     size: 58, top: 19, right: 5.0,  fg: true,  side: 'left',  op: 0.76, path: 'b', fx: '9px',  fy: '11px', dur: '7.3s', rotDur: '15.8s', delay: '-2.8s', enter: '170ms', initRot: '8deg',   hoverRot: '-5deg', labelColor: '#CBD5E1', darkDisc: true },
    { sym: 'KAS',      size: 58, top: 72, right: 18.0, fg: true,  side: 'left',  op: 0.78, path: 'a', fx: '9px',  fy: '12px', dur: '6.7s', rotDur: '14.5s', delay: '-3.7s', enter: '175ms', initRot: '10deg',  hoverRot: '-6deg', labelColor: '#6FC7BA' },
    { sym: 'ONDO',     size: 56, top: 37, right: 3.8,  fg: true,  side: 'left',  op: 0.76, path: 'c', fx: '9px',  fy: '11px', dur: '7.5s', rotDur: '16.1s', delay: '-2.0s', enter: '185ms', initRot: '-8deg',  hoverRot: '5deg',  labelColor: '#94A3B8', darkDisc: true },

    // 5 Pure-Chromatic Deep Atmospheric Bokeh Coins (zero black discs; safely inside top 22%..74% feather zone)
    { sym: 'BTC',      size: 84, top: 44, right: 31.0, fg: false, op: 0.42, path: 'a', fx: '14px', fy: '16px', dur: '8.4s', rotDur: '18s', delay: '-1.4s', enter: '100ms', initRot: '8deg' },
    { sym: 'EVR',      size: 78, top: 45, left: 32.0,  fg: false, op: 0.30, path: 'c', fx: '13px', fy: '15px', dur: '8.8s', rotDur: '20s', delay: '-3.1s', enter: '140ms', initRot: '-10deg' },
    { sym: 'RLUSD',    size: 74, top: 22, left: 34.5,  fg: false, op: 0.30, path: 'a', fx: '12px', fy: '13px', dur: '8.6s', rotDur: '19s', delay: '-4.0s', enter: '160ms', initRot: '-8deg' },
    { sym: 'NEAR',     size: 72, top: 23, right: 34.0, fg: false, op: 0.28, path: 'b', fx: '12px', fy: '14px', dur: '9.1s', rotDur: '21s', delay: '-2.2s', enter: '125ms', initRot: '11deg' },
    { sym: 'XMR',      size: 64, top: 74, left: 46.0,  fg: false, op: 0.32, path: 'b', fx: '12px', fy: '13px', dur: '8.0s', rotDur: '17s', delay: '-0.9s', enter: '190ms', initRot: '10deg' },
  ];

  function renderFloatingOrbs() {
    el.floatingOrbs.innerHTML = ORB_CONSTELLATION
      .map((o) => {
        const rgb = Icons.ASSET_BRAND[o.sym]?.rgb || '64, 182, 107';
        const blurPx = (o.fg ? 430 / o.size : 2250 / o.size).toFixed(2);
        const pos = `${o.left !== undefined ? `left:${o.left}%;` : `right:${o.right}%;`}top:${o.top}%;`;
        const pathCls = o.path === 'b' ? ' path-b' : o.path === 'c' ? ' path-c' : '';
        const labelCol = o.labelColor || `rgb(${rgb})`;
        const style = `${pos}--orb-size:${o.size}px;--orb-rgb:${rgb};--orb-label-color:${labelCol};--orb-blur:${blurPx}px;--orb-op:${o.op};--fx:${o.fx};--fy:${o.fy};--dur:${o.dur};--rot-dur:${o.rotDur};--delay:${o.delay};--enter-delay:${o.enter};--init-rot:${o.initRot};--hover-rot:${o.hoverRot || '6deg'};`;

        if (!o.fg) {
          return `<div class="float-orb-item is-bg${pathCls}" style="${style}" aria-hidden="true">
            <div class="orb-enter-wrap">
              <div class="orb-float-track">
                <div class="orb-tilt-wrap">
                  <div class="orb-coin-btn">${Icons.getAssetSvg(o.sym, o.size)}</div>
                </div>
              </div>
            </div>
          </div>`;
        }

        const ticker = tickerOf(o.sym);
        const m = getTokenMetrics(o.sym);
        const darkCls = o.darkDisc ? ' is-dark-disc' : '';
        return `<div class="float-orb-item is-fg label-${o.side}${pathCls}" style="${style}">
          <div class="orb-enter-wrap">
            <div class="orb-float-track">
              <div class="orb-hit-area">
                <span class="orb-ring-pulse" aria-hidden="true"></span>
                <span class="orb-ring-outer" aria-hidden="true"></span>
                <span class="orb-ring-inner" aria-hidden="true"></span>
                <div class="orb-tilt-wrap">
                  <button type="button" class="orb-coin-btn${darkCls}" data-orb-sym="${o.sym}" title="Click to swap ${ticker} (Shift+Click for Buy)" aria-label="Select ${ticker}">
                    ${Icons.getAssetSvg(o.sym, o.size)}
                    <span class="orb-sheen" aria-hidden="true"></span>
                  </button>
                </div>
              </div>
              <span class="orb-hover-label">
                <span class="orb-lbl-top">
                  <span class="orb-lbl-sym">${ticker}</span>
                  <span class="orb-lbl-price tabular" data-orb-price="${o.sym}">${fmtTokenUsdPrice(m.px)}</span>
                </span>
                <span class="orb-lbl-delta tabular" data-orb-delta="${o.sym}">${renderUniDeltaHtml(m.pct1d)}</span>
              </span>
            </div>
          </div>
        </div>`;
      })
      .join('');
  }

  function hydrateQuickPairIcons() {
    document.querySelectorAll('[data-pair-icons]').forEach((slot) => {
      const [a, b] = slot.dataset.pairIcons.split(',');
      slot.innerHTML = `${Icons.getAssetSvg(a, 17)}${Icons.getAssetSvg(b, 17)}`;
    });
  }

  function updateAmbientHalo(fromAsset, toAsset) {
    const fRgb = Icons.ASSET_BRAND[fromAsset]?.rgb || '16, 185, 129';
    const tRgb = Icons.ASSET_BRAND[toAsset]?.rgb || '255, 102, 0';
    document.documentElement.style.setProperty('--from-rgb', fRgb);
    document.documentElement.style.setProperty('--to-rgb', tRgb);
  }

  function syncInputSizeClass(node, textStr) {
    node.classList.remove('size-md', 'size-sm');
    const len = String(textStr || '').length;
    if (len > 14) node.classList.add('size-sm');
    else if (len > 10) node.classList.add('size-md');
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(message, isError = false) {
    const item = document.createElement('div');
    item.className = `toast-item${isError ? ' error' : ''}`;
    const dot = document.createElement('span');
    dot.className = `status-dot ${isError ? 'crimson' : 'emerald'}`;
    const txt = document.createElement('span');
    txt.textContent = String(message == null ? '' : message);
    item.appendChild(dot);
    item.appendChild(txt);
    el.toastStack.appendChild(item);
    setTimeout(() => {
      item.style.opacity = '0';
      item.style.transform = 'translateX(12px)';
      item.style.transition = 'all 200ms ease';
      setTimeout(() => item.remove(), 220);
    }, 3400);
  }

  function triggerEvrFloat(deltaStr) {
    if (!deltaStr || deltaStr === '0.00' || !el.evrFloatAnchor) return;
    const span = document.createElement('span');
    span.className = 'evr-float-delta tabular';
    span.textContent = `+${deltaStr} EVR lease`;
    el.evrFloatAnchor.appendChild(span);
    setTimeout(() => span.remove(), 1650);
  }

  function showFeedback(node, message, isError = false) {
    node.textContent = message;
    node.classList.remove('hidden', 'error');
    if (isError) node.classList.add('error');
  }

  // -------------------------------------------------------------------------
  // Live Executable Solver Quotes + Real L2 Orderbook Pricing (Zero-Trust RAM Verification)
  // -------------------------------------------------------------------------
  function buildQuoteCacheKey(fromAsset, toAsset, amtInStr, wantActivateXah) {
    return `${fromAsset}:${toAsset}:${amtInStr}:${wantActivateXah ? '1' : '0'}`;
  }

  function verifySolverQuoteInRam(
    solverQuote,
    { fromAsset, toAsset, amtInStr, wantActivateXah, expectedDestAddr = null, requireDepositAddress = false, minRemainingTtlMs = 1000 }
  ) {
    if (!solverQuote || typeof solverQuote !== 'object') {
      return { ok: false, error: 'missing_solver_quote' };
    }
    const trustedAttesterKeys = hostedClusterMeta?.passthroughAttesterPublicKeyHex
      ? [hostedClusterMeta.passthroughAttesterPublicKeyHex]
      : null;
    return client.verifyExecutableSolverQuote(solverQuote, {
      expectedClusterId: hostedClusterMeta?.clusterId || null,
      expectedInputAsset: fromAsset,
      expectedOutputAsset: toAsset,
      expectedAmountInAtomic: amtInStr,
      expectedActivateXahAccount: Boolean(wantActivateXah && toAsset === 'EVR'),
      expectedDestAddr,
      requireBoundDestAddr: Boolean(expectedDestAddr),
      requireDepositAddress,
      minRemainingTtlMs,
      trustedAttesterPublicKeys: trustedAttesterKeys,
    });
  }

  async function fetchLiveExecutableQuoteNow(fromAsset, toAsset, amtIn, { wantActivateXah = false } = {}) {
    const amtInStr = amtIn.toString();
    const reqKey = buildQuoteCacheKey(fromAsset, toAsset, amtInStr, wantActivateXah);
    const mySeq = ++liveQuoteState.seq;
    liveQuoteState.key = reqKey;
    liveQuoteState.loading = true;
    liveQuoteState.executable = false;
    liveQuoteState.solverQuote = null;
    liveQuoteState.allSolverQuotes = [];
    liveQuoteState.solverVerification = null;
    liveQuoteState.liveMarketQuote = null;
    liveQuoteState.solverQuotesCount = 0;
    liveQuoteState.error = null;
    renderSwapPanel();
    if (activeView === 'explore' && activeTokenPage) renderTokenSwapWidget(activeTokenPage);

    try {
      const res = await fetch('/api/federation/quote', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: fromAsset,
          outputAsset: toAsset,
          amountInAtomic: amtInStr,
          activateXahAccount: Boolean(wantActivateXah && toAsset === 'EVR'),
          slippageBps,
          timeoutMs: 3800,
        }),
      });
      if (mySeq !== liveQuoteState.seq) return null;
      if (res.ok) {
        const data = await res.json();
        if (mySeq !== liveQuoteState.seq) return null;
        liveQuoteState.loading = false;
        liveQuoteState.fetchedAtMs = Date.now();
        liveQuoteState.solverQuotesCount = Number(data?.solverQuotesCount || 0);
        liveQuoteState.liveMarketQuote = data?.liveMarketQuote && data.liveMarketQuote.ok ? data.liveMarketQuote : null;

        if (data?.bestSolverQuote) {
          const ver = verifySolverQuoteInRam(data.bestSolverQuote, {
            fromAsset,
            toAsset,
            amtInStr,
            wantActivateXah,
            minRemainingTtlMs: 2000,
          });
          if (ver.ok) {
            liveQuoteState.executable = true;
            liveQuoteState.solverQuote = data.bestSolverQuote;
            liveQuoteState.solverVerification = ver;
            liveQuoteState.error = null;
            const verifiedAll = [];
            for (const qItem of Array.isArray(data.allSolverQuotes) ? data.allSolverQuotes : [data.bestSolverQuote]) {
              const vItem = verifySolverQuoteInRam(qItem, {
                fromAsset,
                toAsset,
                amtInStr,
                wantActivateXah,
                minRemainingTtlMs: 1000,
              });
              if (vItem.ok) {
                verifiedAll.push({
                  ok: true,
                  venue: qItem.venue,
                  subVenue: qItem.subVenue || null,
                  executionMode: qItem.executionMode || 'rfq_vault',
                  amountOutAtomic: BigInt(qItem.guaranteedOutAtomic),
                  netSolverOutAtomic: BigInt(qItem.guaranteedOutAtomic),
                  route: Array.isArray(qItem.route) ? qItem.route : [fromAsset, toAsset],
                  hopsCount: Number(qItem.hopCount || Math.max(1, (Array.isArray(qItem.route) ? qItem.route.length : 2) - 1)),
                  legs: Array.isArray(qItem.legs) ? qItem.legs : [],
                  chainedMultiHop: Boolean(qItem.chainedMultiHop),
                  solverQuote: qItem,
                });
              }
            }
            liveQuoteState.allSolverQuotes = verifiedAll;
          } else {
            liveQuoteState.executable = false;
            liveQuoteState.solverQuote = null;
            liveQuoteState.allSolverQuotes = [];
            liveQuoteState.solverVerification = ver;
            liveQuoteState.error = `Solver quote rejected (${ver.error})`;
          }
        } else {
          liveQuoteState.executable = false;
          liveQuoteState.solverQuote = null;
          liveQuoteState.allSolverQuotes = [];
          liveQuoteState.error = data?.reason || 'no_active_solver_quote';
        }
        renderSwapPanel();
        if (activeView === 'explore' && activeTokenPage) renderTokenSwapWidget(activeTokenPage);
        return liveQuoteState;
      }
    } catch {
      // Static-hosted fallback (no daemon): probe public L1/DEX orderbooks directly as indicative benchmark
    }

    if (mySeq !== liveQuoteState.seq) return null;
    try {
      if (typeof aggregator.quoteLiveMatrix === 'function') {
        const browserLive = await aggregator.quoteLiveMatrix({
          inputAsset: fromAsset,
          outputAsset: toAsset,
          amountInAtomic: amtIn,
          getDecimals: decOf,
          protocolFeeBps: 25,
          activateXahWallet: Boolean(wantActivateXah && toAsset === 'EVR'),
        });
        if (mySeq !== liveQuoteState.seq) return null;
        if (browserLive?.ok && browserLive.best && BigInt(browserLive.best.netSolverOutAtomic || '0') > 0n) {
          liveQuoteState.liveMarketQuote = {
            ok: true,
            venue: browserLive.best.venue,
            venueLabel: browserLive.best.venueLabel,
            route: browserLive.best.route || [fromAsset, toAsset],
            amountInAtomic: amtInStr,
            grossOutAtomic: String(browserLive.best.grossOutAtomic || browserLive.best.netSolverOutAtomic),
            netOutAtomic: String(browserLive.best.netSolverOutAtomic),
            xahActivationBundle: browserLive.xahActivationBundle || null,
            quotedAtMs: Date.now(),
          };
        }
      }
    } catch {
      // ignore browser probe failure
    }
    if (mySeq !== liveQuoteState.seq) return null;
    liveQuoteState.loading = false;
    liveQuoteState.executable = false;
    liveQuoteState.solverQuote = null;
    liveQuoteState.fetchedAtMs = Date.now();
    liveQuoteState.error = 'no_active_solver_quote';
    renderSwapPanel();
    if (activeView === 'explore' && activeTokenPage) renderTokenSwapWidget(activeTokenPage);
    return liveQuoteState;
  }

  function scheduleExecutableQuoteFetch(fromAsset, toAsset, amtIn, { immediate = false } = {}) {
    const wantActivateXah = Boolean(el.chkXahRemit && el.chkXahRemit.checked && toAsset === 'EVR');
    const reqKey = buildQuoteCacheKey(fromAsset, toAsset, amtIn.toString(), wantActivateXah);
    if (executableQuoteDebounceTimer) {
      clearTimeout(executableQuoteDebounceTimer);
      executableQuoteDebounceTimer = null;
    }
    liveQuoteState.key = reqKey;
    liveQuoteState.loading = true;
    liveQuoteState.executable = false;
    liveQuoteState.solverQuote = null;
    liveQuoteState.allSolverQuotes = [];
    liveQuoteState.solverVerification = null;
    liveQuoteState.liveMarketQuote = null;
    liveQuoteState.error = null;

    if (immediate) {
      fetchLiveExecutableQuoteNow(fromAsset, toAsset, amtIn, { wantActivateXah });
      return;
    }
    executableQuoteDebounceTimer = setTimeout(() => {
      executableQuoteDebounceTimer = null;
      fetchLiveExecutableQuoteNow(fromAsset, toAsset, amtIn, { wantActivateXah });
    }, 200);
  }

  function isCheckoutQuoteValid(ck, minRemainingTtlMs = 2000) {
    if (!ck || !ck.solverQuote) return false;
    const mode = ck.executionMode || ck.solverQuote.executionMode || 'rfq_vault';
    const ver = verifySolverQuoteInRam(ck.solverQuote, {
      fromAsset: ck.quote.fromAsset,
      toAsset: ck.quote.toAsset,
      amtInStr: ck.quote.amtIn.toString(),
      wantActivateXah: ck.wantActivateXah,
      expectedDestAddr: mode === 'passthrough_upstream' && ck.passthroughAllocated ? ck.destAddr : null,
      requireDepositAddress: mode === 'passthrough_upstream' && ck.passthroughAllocated,
      minRemainingTtlMs,
    });
    return ver.ok;
  }

  function executionQuoteBadgeText(sq, remSec) {
    const mode = sq?.executionMode || 'rfq_vault';
    const hops = Number(sq?.hopCount || Math.max(1, (Array.isArray(sq?.route) ? sq.route.length : 2) - 1));
    if (mode === 'native_l1_dex') return `Atomic L1 DEX Quote · ${remSec}s`;
    if (mode === 'multihop_auto_relay') return `Auto ${hops}-Hop Relay · ${remSec}s`;
    if (mode === 'rfq_bonded_inbound') return `Bonded Solver Quote · ${remSec}s`;
    if (mode === 'passthrough_upstream') {
      return sq?.chainedMultiHop || hops > 1
        ? `0-Float ${hops}-Hop Direct · ${remSec}s`
        : `0-Float Direct Quote · ${remSec}s`;
    }
    return hops > 1 ? `Solver ${hops}-Hop Quote · ${remSec}s` : `Executable Solver Quote · ${remSec}s`;
  }

  function canSignCheckoutInBrowser(ck) {
    if (!ck) return false;
    const mode = ck.executionMode || ck.solverQuote?.executionMode || 'rfq_vault';
    const venue = String(ck.solverQuote?.venue || '');
    const chain = ck.fromMeta?.chain || '';
    const hasContractExec = ((venue === 'lifi_crosschain' || venue.startsWith('lifi_crosschain+') ||
      venue === 'rubic_crosschain' || venue.startsWith('rubic_crosschain+') ||
      venue === 'relay_intents' || venue.startsWith('relay_intents+')) && Boolean(ck.solverQuote?.lifiTransactionRequest)) ||
      ((venue === 'skip_go' || venue.startsWith('skip_go+')) && Boolean(ck.solverQuote?.skipRoute)) ||
      (venue.startsWith('evm_dex_aggregator+') && Boolean(ck.solverQuote?.dexQuote && ck.solverQuote?.chainedDestAddr));
    if (mode === 'passthrough_upstream' && !ck.passthroughAllocated && !hasContractExec) return false;
    if (chain === 'SOL' && window.solana && typeof window.solana.connect === 'function') return true;
    if ((chain === 'XRP' || chain === 'XAH') && getXrplExtensionProvider()) return true;
    if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(chain) && window.ethereum && typeof window.ethereum.request === 'function') return true;
    if (chain === 'ATOM' && window.keplr && typeof window.keplr.enable === 'function') return true;
    if (chain === 'XLM' && window.freighterApi && typeof window.freighterApi.signTransaction === 'function') return true;
    return Boolean(loadedLocalSigner);
  }

  function syncCheckoutQuoteLockUi(ck) {
    if (!ck || !ck.solverQuote || !el.l1CheckoutQuoteLock) return;
    const remSec = Math.ceil((Number(ck.solverQuote.expiresAtMs) - Date.now()) / 1000);
    const expired = remSec <= 0;
    const warning = !expired && remSec <= 10;
    const mode = ck.executionMode || ck.solverQuote.executionMode || 'rfq_vault';
    const hops = Number(ck.solverQuote.hopCount || Math.max(1, (Array.isArray(ck.solverQuote.route) ? ck.solverQuote.route.length : 2) - 1));
    const modeTitle = mode === 'native_l1_dex'
      ? 'ATOMIC L1 NATIVE DEX QUOTE'
      : (mode === 'multihop_auto_relay'
        ? `AUTO ${hops}-HOP RELAY QUOTE`
        : (mode === 'rfq_bonded_inbound'
          ? 'BONDED SOLVER INBOUND QUOTE'
          : (mode === 'passthrough_upstream'
            ? (ck.solverQuote.chainedMultiHop || hops > 1 ? `0-FLOAT ${hops}-HOP CHAINED QUOTE` : '0-FLOAT DIRECT INTENT QUOTE')
            : 'EXECUTABLE SOLVER QUOTE')));

    el.l1CheckoutQuoteLock.classList.toggle('is-expired', expired);
    if (el.l1QuoteTtlPill) {
      el.l1QuoteTtlPill.classList.toggle('is-expired', expired);
      el.l1QuoteTtlPill.classList.toggle('is-warning', warning);
      el.l1QuoteTtlPill.textContent = expired ? 'QUOTE EXPIRED' : `TTL ${remSec}s`;
    }
    if (el.l1QuoteLockLabel) {
      el.l1QuoteLockLabel.textContent = expired
        ? `${modeTitle} · EXPIRED (REFRESH REQUIRED)`
        : `${modeTitle} · ED25519 VERIFIED`;
    }
    if (el.l1CheckoutQrPanel) {
      el.l1CheckoutQrPanel.classList.toggle('is-expired', expired);
    }
    if (el.l1CheckoutUriLink) {
      el.l1CheckoutUriLink.classList.toggle('is-disabled', expired);
    }
    if (expired) {
      el.btnL1SignBroadcast.disabled = true;
      if (el.l1CheckoutStatusPill && !String(el.l1CheckoutStatusPill.textContent || '').includes('Settled') && !String(el.l1CheckoutStatusPill.textContent || '').includes('Validated')) {
        el.l1CheckoutStatusPill.textContent = 'Quote Expired — Refresh Required';
      }
    } else {
      el.btnL1SignBroadcast.disabled = !canSignCheckoutInBrowser(ck);
      const chain = ck.fromMeta?.chain || '';
      if ((chain === 'XRP' || chain === 'XAH') && getXrplExtensionProvider() && !loadedLocalSigner) {
        el.btnL1SignBroadcast.textContent = `Sign with ${getXrplExtensionProvider().name}`;
      } else if (chain === 'SOL' && window.solana && typeof window.solana.connect === 'function' && !loadedLocalSigner) {
        el.btnL1SignBroadcast.textContent = 'Sign with Phantom';
      } else if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(chain) && window.ethereum && !loadedLocalSigner) {
        el.btnL1SignBroadcast.textContent = 'Sign with MetaMask';
      } else {
        el.btnL1SignBroadcast.textContent = 'Sign in Browser RAM & Broadcast to Mainnet';
      }
    }
  }

  function startExecutableQuoteTtlTicker() {
    if (executableQuoteTtlTimer) clearInterval(executableQuoteTtlTimer);
    executableQuoteTtlTimer = setInterval(() => {
      if (document.hidden) return;
      if (liveQuoteState.executable && liveQuoteState.solverQuote) {
        const remMs = Number(liveQuoteState.solverQuote.expiresAtMs) - Date.now();
        if (remMs <= 1000) {
          liveQuoteState.executable = false;
          liveQuoteState.solverQuote = null;
          liveQuoteState.error = 'solver_quote_expired';
          const fromAsset = el.swapFromAsset.value;
          const toAsset = el.swapToAsset.value;
          const rawAmt = el.swapAmountIn.value.trim();
          if (fromAsset && toAsset && fromAsset !== toAsset && rawAmt && /^\d+(\.\d+)?$/.test(rawAmt)) {
            const amtIn = toAtomic(rawAmt, fromAsset);
            if (amtIn > 0n) scheduleExecutableQuoteFetch(fromAsset, toAsset, amtIn, { immediate: true });
          } else {
            renderSwapPanel();
          }
        } else {
          const sec = Math.max(1, Math.ceil(remMs / 1000));
          if (el.quoteDeltaPill && el.quoteDeltaPill.dataset.execQuote === '1') {
            el.quoteDeltaPill.textContent = executionQuoteBadgeText(liveQuoteState.solverQuote, sec);
          }
        }
      }
      if (activeLiveCheckout && el.liveL1Checkout && !el.liveL1Checkout.classList.contains('hidden')) {
        syncCheckoutQuoteLockUi(activeLiveCheckout);
      }
    }, 1000);
  }

  function computeJitRfqQuote(fromAsset, toAsset, amtIn) {
    const wantActivateXah = Boolean(el.chkXahRemit && el.chkXahRemit.checked && toAsset === 'EVR');
    const amtInStr = amtIn.toString();
    const reqKey = buildQuoteCacheKey(fromAsset, toAsset, amtInStr, wantActivateXah);

    if (liveQuoteState.key !== reqKey) {
      scheduleExecutableQuoteFetch(fromAsset, toAsset, amtIn);
    }

    // Priority 1: Cryptographically verified Ed25519 Executable Solver Quote in browser RAM
    if (liveQuoteState.key === reqKey && liveQuoteState.executable && liveQuoteState.solverQuote) {
      const ver = verifySolverQuoteInRam(liveQuoteState.solverQuote, {
        fromAsset,
        toAsset,
        amtInStr,
        wantActivateXah,
        minRemainingTtlMs: 1000,
      });
      if (ver.ok) {
        const sq = liveQuoteState.solverQuote;
        const execMode = sq.executionMode || 'rfq_vault';
        const netOut = BigInt(sq.guaranteedOutAtomic);
        const minOut = (netOut * BigInt(10000 - slippageBps)) / 10000n;
        const route = Array.isArray(sq.route) && sq.route.length >= 2 ? sq.route : [fromAsset, toAsset];
        const hopsCount = Number(sq.hopCount || Math.max(1, route.length - 1));
        const venueLabel = execMode === 'native_l1_dex'
          ? `Direct Atomic L1 DEX (${sq.venue || 'native_dex'})`
          : (execMode === 'multihop_auto_relay'
            ? `Auto ${hopsCount}-Hop Relay (${route.map(tickerOf).join(' → ')})`
            : (execMode === 'passthrough_upstream'
              ? (sq.chainedMultiHop || hopsCount > 1
                ? `0-Float ${hopsCount}-Hop Direct (${sq.venue || 'chained'})`
                : `0-Float Direct Pass-Through (${sq.venue || 'upstream'})`)
              : `Verified Solver ${sq.solverId.slice(0, 11)}… (${sq.venue || 'direct_l1_solver'})`));
        const shortVenueLabel = execMode === 'native_l1_dex'
          ? `Atomic ${sq.subVenue || sq.venue || 'L1 DEX'}`
          : (execMode === 'multihop_auto_relay'
            ? `Auto ${hopsCount}-Hop`
            : (execMode === 'passthrough_upstream'
              ? (sq.chainedMultiHop || hopsCount > 1
                ? `Direct ${hopsCount}-Hop`
                : `Direct ${sq.venue === 'near_intents_1click' ? '1Click' : (sq.venue === 'thorchain_maya' ? 'THORChain' : (sq.venue === 'lifi_crosschain' ? `LI.FI (${sq.bridgeTool || 'Bridge'})` : (sq.venue === 'skip_go' ? 'Skip Go IBC' : (sq.venue || 'Rail'))))}`)
              : `Solver ${sq.solverId.slice(5, 11)}`));
        return {
          ok: true,
          isJitRfq: true,
          isExecutableSolverQuote: true,
          executionMode: execMode,
          quoteOrigin: execMode === 'rfq_vault' ? 'executable_solver' : execMode,
          quoteLoading: false,
          solverQuote: sq,
          solverVerification: ver,
          venue: sq.venue || 'direct_l1_solver',
          venueLabel,
          shortVenueLabel,
          fromAsset,
          toAsset,
          amtIn,
          amountOut: netOut,
          minOut: minOut > 0n ? minOut : 1n,
          clobOut: 0n,
          ammOut: 0n,
          route,
          hopsCount,
          legs: Array.isArray(sq.legs) ? sq.legs : [],
          chainedMultiHop: Boolean(sq.chainedMultiHop),
          candidates: Array.isArray(liveQuoteState.allSolverQuotes) ? liveQuoteState.allSolverQuotes : [],
          effectiveFeeBps: 25,
          xahActivationBundle: liveQuoteState.liveMarketQuote?.xahActivationBundle || null,
          slices: 1,
        };
      }
      liveQuoteState.executable = false;
      liveQuoteState.solverQuote = null;
    }

    // Priority 2: Real L2 Orderbook Live Market Quote (non-executable benchmark until solver signs)
    if (liveQuoteState.key === reqKey && liveQuoteState.liveMarketQuote?.ok) {
      const lmq = liveQuoteState.liveMarketQuote;
      const netOut = BigInt(lmq.netOutAtomic || '0');
      if (netOut > 0n) {
        const minOut = (netOut * BigInt(10000 - slippageBps)) / 10000n;
        const route = Array.isArray(lmq.route) && lmq.route.length >= 2 ? lmq.route : [fromAsset, toAsset];
        return {
          ok: true,
          isJitRfq: true,
          isExecutableSolverQuote: false,
          quoteOrigin: 'live_orderbook_indicative',
          quoteLoading: liveQuoteState.loading,
          solverQuote: null,
          venue: lmq.venue || 'l2_orderbook',
          venueLabel: lmq.venueLabel || 'Live Orderbook Indicative',
          shortVenueLabel: lmq.venue || 'L2 Indicative',
          fromAsset,
          toAsset,
          amtIn,
          amountOut: netOut,
          minOut: minOut > 0n ? minOut : 1n,
          clobOut: 0n,
          ammOut: 0n,
          route,
          hopsCount: Math.max(1, route.length - 1),
          legs: [],
          candidates: [],
          effectiveFeeBps: 25,
          xahActivationBundle: lmq.xahActivationBundle || null,
          slices: 1,
        };
      }
    }

    // Live Mode: NEVER compute or display offline deterministic pricing estimates!
    if (currentMode === 'live') {
      const isLoading = Boolean(liveQuoteState.loading);
      return {
        ok: false,
        isJitRfq: true,
        isExecutableSolverQuote: false,
        quoteLoading: isLoading,
        quoteOrigin: isLoading ? 'loading_live_quote' : 'unavailable_live',
        error: isLoading ? 'Fetching executable solver quote...' : 'Executable solver quote required',
      };
    }

    // Sandbox Mode Only: Offline / Pending Fetch Placeholder (explicitly non-executable!)
    const res = aggregator.quoteDeterministicMatrix({
      inputAsset: fromAsset,
      outputAsset: toAsset,
      amountInAtomic: amtIn,
      getUsdPrice,
      getDecimals: decOf,
      protocolFeeBps: 20,
      solverSpreadBps: 25,
      activateXahWallet: wantActivateXah,
    });
    if (!res.ok || !res.best || res.best.netSolverOutAtomic <= 0n) {
      return { ok: false, error: 'Unsupported pair or amount too small' };
    }
    const best = res.best;
    let netOut = best.netSolverOutAtomic;
    if (wantActivateXah && res.xahActivationBundle) {
      if (!res.xahActivationBundle.coversActivation) {
        return {
          ok: false,
          error: `Increase amount to cover ${res.xahActivationBundle.totalXah} XAH wallet + EVR trustline activation`,
        };
      }
      netOut = BigInt(res.xahActivationBundle.netEvrAfterActivationAtomic);
    }
    const minOut = (netOut * BigInt(10000 - slippageBps)) / 10000n;
    return {
      ok: true,
      isJitRfq: true,
      isExecutableSolverQuote: false,
      quoteOrigin: 'offline_indicative',
      quoteLoading: liveQuoteState.loading,
      solverQuote: null,
      venue: best.venue,
      venueLabel: best.venueLabel,
      shortVenueLabel: best.shortVenueLabel || best.venueLabel,
      fromAsset,
      toAsset,
      amtIn,
      amountOut: netOut,
      minOut: minOut > 0n ? minOut : 1n,
      clobOut: 0n,
      ammOut: 0n,
      route: best.route,
      hopsCount: best.hopsCount,
      legs: best.legs,
      candidates: res.candidates,
      effectiveFeeBps: best.effectiveFeeBps,
      xahActivationBundle: res.xahActivationBundle || null,
      slices: 1,
    };
  }

  function computeAmmOnlyBaseline(fromAsset, toAsset, amtIn, route) {
    if (!route || route.length < 2) return null;
    let curIn = amtIn;
    for (let i = 0; i < route.length - 1; i++) {
      const a = route[i];
      const b = route[i + 1];
      const pool = engineState.pools[`${a}/${b}`] || engineState.pools[`${b}/${a}`];
      if (!pool) return null;
      const q = amm.quoteAmmSwap(pool, a, curIn, SANDBOX_CONFIG);
      if (!q || !q.amountOut || q.amountOut <= 0n) return null;
      curIn = q.amountOut;
    }
    return curIn;
  }

  function computeHybridQuote(fromAsset, toAsset, amtIn, slices) {
    const simState = cloneState(engineState);
    let totalOut = 0n;
    let totalClob = 0n;
    let totalAmm = 0n;
    let route = null;
    let hopsCount = 0;

    if (slices <= 1) {
      const res = matcher.executeMultiHopSwap(simState, SANDBOX_CONFIG, {
        trader: traderIdentity.traderId,
        inputAsset: fromAsset,
        outputAsset: toAsset,
        amountIn: amtIn,
        minOut: 0n,
        useBalance: false,
        maxHops: SANDBOX_CONFIG.maxSwapHops,
      });
      if (!res.ok) return { ok: false, error: res.error };
      totalOut = res.amountOut;
      totalClob = res.clobOutTotal;
      totalAmm = res.ammOutTotal;
      route = res.route;
      hopsCount = res.hopsCount;
    } else {
      const perSlice = amtIn / BigInt(slices);
      let rem = amtIn;
      for (let i = 0; i < slices; i++) {
        const piece = i === slices - 1 ? rem : perSlice;
        if (piece <= 0n) break;
        const res = matcher.executeMultiHopSwap(simState, SANDBOX_CONFIG, {
          trader: traderIdentity.traderId,
          inputAsset: fromAsset,
          outputAsset: toAsset,
          amountIn: piece,
          minOut: 0n,
          useBalance: false,
          maxHops: SANDBOX_CONFIG.maxSwapHops,
        });
        if (!res.ok) return { ok: false, error: res.error };
        rem -= piece;
        totalOut += res.amountOut;
        totalClob += res.clobOutTotal;
        totalAmm += res.ammOutTotal;
        route = res.route;
        hopsCount = res.hopsCount;
      }
    }

    const minOut = (totalOut * BigInt(10000 - slippageBps)) / 10000n;
    return {
      ok: true,
      isJitRfq: false,
      fromAsset,
      toAsset,
      amtIn,
      amountOut: totalOut,
      minOut: minOut > 0n ? minOut : 1n,
      clobOut: totalClob,
      ammOut: totalAmm,
      route,
      hopsCount,
      slices,
    };
  }

  function computeRouteMatrix() {
    const fromAsset = el.swapFromAsset.value;
    const toAsset = el.swapToAsset.value;
    const rawAmt = el.swapAmountIn.value.trim();
    const slices = activeExecTab === 'stream' ? Math.max(2, Number(el.swapSlices.value || 6)) : 1;

    if (!fromAsset || !toAsset || fromAsset === toAsset) {
      return { ok: false, empty: true, error: 'Select two different tokens' };
    }
    if (!rawAmt || !/^\d+(\.\d+)?$/.test(rawAmt)) {
      return { ok: false, empty: true, error: 'Enter an amount' };
    }
    const amtIn = toAtomic(rawAmt, fromAsset);
    if (amtIn <= 0n) return { ok: false, empty: true, error: 'Enter an amount' };

    const hybrid = computeHybridQuote(fromAsset, toAsset, amtIn, slices);
    const singleSliceHybrid = slices > 1 ? computeHybridQuote(fromAsset, toAsset, amtIn, 1) : hybrid;
    const rfq = computeJitRfqQuote(fromAsset, toAsset, amtIn);
    const ammBaselineOut = hybrid.ok ? computeAmmOnlyBaseline(fromAsset, toAsset, amtIn, hybrid.route) : null;

    let activeQuote = null;
    if (settlementMode === 'rfq' || activeExecTab === 'rfq' || currentMode === 'live') {
      activeQuote = rfq;
    } else if (hybrid.ok) {
      activeQuote = hybrid;
    } else {
      activeQuote = { ...rfq, autoOverflowed: true };
    }

    let bpsVsAmm = null;
    if (hybrid.ok && ammBaselineOut && ammBaselineOut > 0n) {
      bpsVsAmm = Number(((hybrid.amountOut - ammBaselineOut) * 10000n) / ammBaselineOut);
    }

    let streamSavingsBps = null;
    if (slices > 1 && hybrid.ok && singleSliceHybrid.ok && singleSliceHybrid.amountOut > 0n) {
      streamSavingsBps = Number(((hybrid.amountOut - singleSliceHybrid.amountOut) * 10000n) / singleSliceHybrid.amountOut);
    }

    return {
      ok: Boolean(activeQuote && activeQuote.ok),
      empty: false,
      loading: Boolean(activeQuote?.quoteLoading),
      error: activeQuote?.error || null,
      fromAsset,
      toAsset,
      amtIn,
      slices,
      activeQuote,
      hybrid,
      rfq,
      ammBaselineOut,
      bpsVsAmm,
      streamSavingsBps,
    };
  }

  // -------------------------------------------------------------------------
  // Render Helpers: Companion Topology, 3-Rail Matrix, Depth Curve
  // -------------------------------------------------------------------------
  function renderAnimatedRouteTopology(matrix) {
    if (!matrix.ok || !matrix.activeQuote) {
      el.routeSvgStage.innerHTML = `<span class="muted-text" style="font-size:12.5px;">Enter an amount to preview multi-hop clearing</span>`;
      return;
    }

    const q = matrix.activeQuote;
    const routeSyms = Array.isArray(q.route) && q.route.length >= 2 ? q.route : [q.fromAsset, q.toAsset];
    const hops = routeSyms.map((sym) => ({
      sym,
      sub: Icons.CHAIN_NAMES[client.SUPERDEX_COMPLIANT_CATALOG[sym]?.chain] || sym,
    }));

    const lineColor = q.isJitRfq ? '#f97316' : '#10b981';
    const parts = [];

    hops.forEach((node, idx) => {
      const iconHtml = Icons.renderTokenAvatar(node.sym, { size: 30, showChainBadge: true });

      parts.push(`
        <div class="hop-node-pill">
          ${iconHtml}
          <span class="hop-node-name">${tickerOf(node.sym)}</span>
          <span class="hop-node-sub">${node.sub}</span>
        </div>
      `);

      if (idx < hops.length - 1) {
        const legMeta = q.isJitRfq && Array.isArray(q.legs) ? q.legs[idx] : null;
        const lbl = q.isJitRfq
          ? (legMeta?.shortLabel || q.shortVenueLabel || 'Direct L1')
          : (q.slices > 1 ? `${q.slices}x TWAP` : 'CLOB+AMM');
        parts.push(`
          <div class="hop-connector${q.isJitRfq ? ' is-rfq' : ''}">
            <span class="hop-connector-lbl">${lbl}</span>
            <svg viewBox="0 0 80 12" preserveAspectRatio="none" aria-hidden="true">
              <line x1="2" y1="6" x2="72" y2="6" stroke="rgba(155,155,155,0.22)" stroke-width="2" stroke-linecap="round"/>
              <line class="route-flow-line" x1="2" y1="6" x2="72" y2="6" stroke="${lineColor}" stroke-width="2" stroke-linecap="round"/>
              <polygon points="78,6 70,2.5 70,9.5" fill="${lineColor}"/>
            </svg>
          </div>
        `);
      }
    });

    el.routeSvgStage.innerHTML = `<div class="hop-graph-flex">${parts.join('')}</div>`;

    const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[q.toAsset];
    el.cryptoPrimitiveTag.textContent = toMeta.custody.replace('RFC 9591 ', '');
    el.cryptoFinalityTag.textContent = toMeta.finality;
    el.cryptoPrivacyTag.textContent = q.toAsset === 'XMR'
      ? (q.isJitRfq ? 'Stealth 8… · tx_key Redacted' : 'FROST-CLSAG · Ring 16')
      : 'Zero Oracles · Pure BigInt';
  }

  function renderRouteComparisonCards(matrix) {
    if (!matrix.ok) {
      el.routesCountTag.textContent = '0 rails';
      el.railsBadgeDot.textContent = '0';
      el.inlineCompareLabel.textContent = 'Rails';
      el.routeCardsStack.innerHTML = `<div class="muted-text" style="font-size:13px;padding:12px 4px;text-align:center;">${matrix.error || 'Enter an amount to compare rails.'}</div>`;
      return;
    }

    const { hybrid, rfq, ammBaselineOut, bpsVsAmm, activeQuote, toAsset, slices } = matrix;
    const toTicker = tickerOf(toAsset);
    const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[toAsset];
    const cards = [];

    // Rail 1: Interleaved Hybrid CLOB + AMM
    if (hybrid.ok) {
      const denom = hybrid.clobOut + hybrid.ammOut;
      const clobPct = denom > 0n ? Number((hybrid.clobOut * 1000n) / denom) / 10 : 0;
      const ammPct = Math.max(0, Math.round((100 - clobPct) * 10) / 10);
      const isSelected = !activeQuote.isJitRfq;
      const bestReturn = !rfq.ok || hybrid.amountOut >= rfq.amountOut;

      cards.push(`
        <button type="button" class="route-option-card${isSelected ? ' selected' : ''}" data-select-rail="auto">
          <div class="route-opt-top">
            <div class="route-opt-badges">
              ${bestReturn ? '<span class="route-badge best">Best return</span>' : ''}
              <span class="route-badge muted">${slices > 1 ? `Stream ${slices}x` : 'Hybrid CLOB + AMM'}</span>
              ${bpsVsAmm !== null && bpsVsAmm > 0 ? `<span class="route-badge best">+${bpsVsAmm} bps vs AMM</span>` : ''}
            </div>
            <span class="muted-text" style="font-size:11.5px;">${hybrid.hopsCount} ${hybrid.hopsCount === 1 ? 'hop' : 'hops'}</span>
          </div>
          <div class="route-opt-out">
            <span class="route-opt-left">
              ${Icons.renderTokenAvatar(toAsset, { size: 22, showChainBadge: true })}
              <span class="route-opt-amount tabular">${fmtAsset(hybrid.amountOut, toAsset, 6)} ${toTicker}</span>
            </span>
            <span class="route-opt-usd tabular">${fmtUsd(hybrid.amountOut, toAsset)}</span>
          </div>
          <div class="uni-split-bar">
            <div class="uni-split-clob" style="width:${clobPct}%"></div>
            <div class="uni-split-amm" style="width:${ammPct}%"></div>
          </div>
          <div class="route-opt-meta">
            <span>CLOB ${clobPct.toFixed(0)}% · AMM ${ammPct.toFixed(0)}%</span>
            <span>${toMeta.finality}</span>
          </div>
        </button>
      `);
    }

    // Rail 2: Tier-2 Zero-Prefund JIT RFQ Aggregator
    if (rfq.ok) {
      const isSelected = Boolean(activeQuote.isJitRfq);
      const isAutoOverflow = !hybrid.ok;
      const competingCount = Array.isArray(rfq.candidates) && rfq.candidates.length > 1
        ? rfq.candidates.length - 1
        : 0;
      const hopLbl = `${rfq.hopsCount || 1} ${(rfq.hopsCount || 1) === 1 ? 'hop' : 'hops'}`;
      const routePathStr = Array.isArray(rfq.route) ? rfq.route.map(tickerOf).join(' → ') : '';
      cards.push(`
        <button type="button" class="route-option-card rfq-card${isSelected ? ' selected' : ''}" data-select-rail="rfq">
          <div class="route-opt-top">
            <div class="route-opt-badges">
              <span class="route-badge jit">${isAutoOverflow ? 'Auto-overflow · $0 vault' : '0-Prefund JIT RFQ'}</span>
              ${competingCount > 0 ? `<span class="route-badge muted">+${competingCount} ${competingCount === 1 ? 'venue' : 'venues'}</span>` : ''}
              ${toAsset === 'XMR' ? '<span class="route-badge muted">tx_key redacted</span>' : ''}
            </div>
            <span class="muted-text" style="font-size:11.5px;">${hopLbl} · Direct L1</span>
          </div>
          <div class="route-opt-out">
            <span class="route-opt-left">
              ${Icons.renderTokenAvatar(toAsset, { size: 22, showChainBadge: true })}
              <span class="route-opt-amount tabular">${fmtAsset(rfq.amountOut, toAsset, 6)} ${toTicker}</span>
            </span>
            <span class="route-opt-usd tabular">${fmtUsd(rfq.amountOut, toAsset)}</span>
          </div>
          <div class="route-opt-meta">
            <span>${rfq.venueLabel}${routePathStr ? ` (${routePathStr})` : ''}</span>
            <span>${toMeta.finality}</span>
          </div>
        </button>
      `);
    }

    // Rail 3: Standard AMM-Only Baseline Benchmark
    if (ammBaselineOut && ammBaselineOut > 0n) {
      const deltaTxt = hybrid.ok && bpsVsAmm !== null && bpsVsAmm > 0
        ? `-${bpsVsAmm} bps vs Hybrid`
        : 'AMM baseline';
      cards.push(`
        <div class="route-option-card baseline-card" aria-label="Standard AMM-only benchmark">
          <div class="route-opt-top">
            <div class="route-opt-badges">
              <span class="route-badge muted">Standard AMM-only</span>
              <span class="route-badge muted">${deltaTxt}</span>
            </div>
            <span class="muted-text" style="font-size:11.5px;">No CLOB</span>
          </div>
          <div class="route-opt-out">
            <span class="route-opt-left">
              ${Icons.renderTokenAvatar(toAsset, { size: 22, showChainBadge: true })}
              <span class="route-opt-amount tabular muted-text">${fmtAsset(ammBaselineOut, toAsset, 6)} ${toTicker}</span>
            </span>
            <span class="route-opt-usd tabular">${fmtUsd(ammBaselineOut, toAsset)}</span>
          </div>
          <div class="route-opt-meta">
            <span>Pure pool without interleaved FIFO book</span>
            <span>Slip-fee exposed</span>
          </div>
        </div>
      `);
    }

    const railWord = cards.length === 1 ? 'rail' : 'rails';
    el.routesCountTag.textContent = `${cards.length} ${railWord} · pure BigInt`;
    el.railsBadgeDot.textContent = String(cards.length);
    el.inlineCompareLabel.textContent = `${cards.length} ${railWord}`;
    el.routeCardsStack.innerHTML = cards.join('');
  }

  // -------------------------------------------------------------------------
  // Pro Market Chart Engine (Uniswap Area · Jupiter Candles · Hybrid Depth)
  // -------------------------------------------------------------------------
  const TF_CONFIG = {
    '1H': { stepMs: 90_000, vol: 0.0036, label: 'past hour', fmt: (d) => d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) },
    '1D': { stepMs: 2_050_000, vol: 0.014, label: 'today', fmt: (d) => d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) },
    '1W': { stepMs: 14_400_000, vol: 0.032, label: 'past week', fmt: (d) => d.toLocaleDateString([], { month: 'short', day: 'numeric' }) },
    '1M': { stepMs: 61_700_000, vol: 0.062, label: 'past month', fmt: (d) => d.toLocaleDateString([], { month: 'short', day: 'numeric' }) },
    '1Y': { stepMs: 750_000_000, vol: 0.145, label: 'past year', fmt: (d) => d.toLocaleDateString([], { month: 'short', year: '2-digit' }) },
    'ALL': { stepMs: 3_600_000_000, vol: 0.24, label: 'all time', fmt: (d) => d.toLocaleDateString([], { month: 'short', year: 'numeric' }) },
  };

  function hashSeed(str) {
    let h = 2166136261 >>> 0;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return h >>> 0;
  }

  function makePrng(seed) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function buildMarketSeries(pair, tf, spotPrice) {
    const cfg = TF_CONFIG[tf] || TF_CONFIG['1D'];
    const rand = makePrng(hashSeed(`${pair}::${tf}`));
    const count = 42;
    const now = Date.now();
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const safeSpot = Number.isFinite(spotPrice) && spotPrice > 0 ? spotPrice : 0;
    if (safeSpot <= 0) {
      return Array.from({ length: count }, (_, i) => {
        const ts = new Date(now - (count - 1 - i) * cfg.stepMs);
        return { idx: i, open: 0, high: 0, low: 0, close: 0, volume: 0, ts, label: i === count - 1 ? 'Now' : cfg.fmt(ts) };
      });
    }
    const baseVolRef = (pair.includes('BTC') || pair.includes('USDC_SOL') ? 45_000 : 19_000) / (getUsdPrice(baseAsset) || 1);

    if (tf === 'ALL') {
      const bProf = TOKEN_PROFILES[baseAsset];
      const qProf = TOKEN_PROFILES[quoteAsset];
      const bAth = bProf?.ath || getUsdPrice(baseAsset);
      const qRef = qProf?.stable ? 1.0 : Math.max(getUsdPrice(quoteAsset), (qProf?.ath || 1) * 0.45);
      const peakRatio = Math.max(safeSpot * 1.15, bAth / Math.max(qRef, 1e-6));
      const peakIdx = Math.max(6, Math.min(count - 6, Math.round((count - 6) * (bProf?.athPeakFrac || 0.65))));
      const startRatio = Math.max(safeSpot * 0.18, Math.min(safeSpot * 0.55, peakRatio * 0.12));
      const out = [];
      let prevC = startRatio;
      for (let i = 0; i < count; i++) {
        let target;
        if (i <= peakIdx) {
          const t = i / peakIdx;
          target = startRatio + (peakRatio - startRatio) * Math.pow(t, 1.35);
          target *= 1 + Math.sin(t * Math.PI * 3.2) * 0.14 + (rand() - 0.5) * 0.08;
        } else {
          const t = (i - peakIdx) / (count - 1 - peakIdx);
          target = peakRatio + (safeSpot - peakRatio) * Math.pow(t, 0.85);
          target *= 1 + Math.sin(t * Math.PI * 2.4) * 0.09 + (rand() - 0.5) * 0.06;
        }
        const open = i === 0 ? startRatio : prevC;
        const close = i === count - 1 ? safeSpot : (i === peakIdx ? peakRatio * 0.985 : Math.max(startRatio * 0.5, Math.min(peakRatio * 0.99, target)));
        const high = i === peakIdx ? peakRatio : Math.max(open, close) * (1 + rand() * 0.05);
        const low = Math.min(open, close) * (1 - rand() * 0.05);
        const ts = new Date(now - (count - 1 - i) * cfg.stepMs);
        out.push({
          idx: i, open, high, low, close,
          volume: (0.6 + rand() * 1.6) * baseVolRef,
          ts, label: i === count - 1 ? 'Now' : cfg.fmt(ts),
        });
        prevC = close;
      }
      return out;
    }

    const raw = [];
    let cur = 1.0;
    const drift = (rand() - 0.42) * cfg.vol * 0.45;
    for (let i = 0; i < count; i++) {
      const wave = Math.sin(i * 0.28 + rand() * 0.4) * cfg.vol * 0.18;
      const shock = (rand() - 0.49) * cfg.vol * 0.55;
      const open = cur;
      const close = Math.max(0.25, open * (1 + drift / count + wave * 0.14 + shock));
      const wickUp = Math.max(open, close) * (1 + rand() * cfg.vol * 0.22);
      const wickDn = Math.min(open, close) * (1 - rand() * cfg.vol * 0.22);
      const volFactor = 0.55 + rand() * 1.45 + Math.abs(close - open) / (open * cfg.vol + 1e-9);
      raw.push({ open, high: wickUp, low: wickDn, close, volFactor });
      cur = close;
    }
    // Scale strictly so final close equals live AMM/CLOB spotPrice
    const scale = safeSpot / (raw[raw.length - 1].close || 1);
    return raw.map((r, i) => {
      const ts = new Date(now - (count - 1 - i) * cfg.stepMs);
      return {
        idx: i,
        open: r.open * scale,
        high: r.high * scale,
        low: r.low * scale,
        close: i === count - 1 ? safeSpot : r.close * scale,
        volume: r.volFactor * baseVolRef,
        ts,
        label: i === count - 1 ? 'Now' : cfg.fmt(ts),
      };
    });
  }

  function updateProHeroFromSeries(hoverIdx = null) {
    if (!lastChartSeries || !lastChartSeries.bars.length) return;
    const { bars, quoteT, tf, pool } = lastChartSeries;
    const first = bars[0];
    const target = hoverIdx !== null && bars[hoverIdx] ? bars[hoverIdx] : bars[bars.length - 1];
    const deltaPct = first.open > 0 ? ((target.close - first.open) / first.open) * 100 : 0;
    const isUp = deltaPct >= 0;
    const tfLbl = (TF_CONFIG[tf] || TF_CONFIG['1D']).label;

    el.proHeroPrice.textContent = fmtNumPrice(target.close);
    el.proHeroQuote.textContent = quoteT;
    el.proHeroDelta.textContent = `${isUp ? '▲' : '▼'} ${Math.abs(deltaPct).toFixed(2)}% ${tfLbl}`;
    el.proHeroDelta.classList.toggle('positive', isUp);
    el.proHeroDelta.classList.toggle('negative', !isUp);
    el.proHeroTime.textContent = hoverIdx !== null
      ? `${target.label} · Crosshair`
      : (pool ? 'Live · Interleaved CLOB + AMM' : '0-Vault Simulation · Tier-2 JIT RFQ');

    if (chartMode === 'candles') {
      el.proOhlcStrip.classList.remove('hidden');
      const cls = target.close >= target.open ? 'bull-text' : 'bear-text';
      el.proOhlcStrip.innerHTML = `
        <span>O <strong class="${cls}">${fmtNumPrice(target.open)}</strong></span>
        <span>H <strong class="${cls}">${fmtNumPrice(target.high)}</strong></span>
        <span>L <strong class="${cls}">${fmtNumPrice(target.low)}</strong></span>
        <span>C <strong class="${cls}">${fmtNumPrice(target.close)}</strong></span>
        <span>Vol <strong>${fmtCompactNum(target.volume)}</strong></span>
      `;
    } else {
      el.proOhlcStrip.classList.add('hidden');
    }
  }

  function renderAreaProChart(bars, hoverIdx = null) {
    const measuredW = el.proChartStage ? el.proChartStage.clientWidth : 0;
    const W = Math.max(300, Math.round(measuredW || 720));
    const H = 312;
    const padL = 12;
    const padR = 86;
    const padT = 20;
    const padB = 34;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    if (lastChartSeries) {
      lastChartSeries.W = W;
      lastChartSeries.padL = padL;
      lastChartSeries.padR = padR;
    }

    const closes = bars.map((b) => b.close);
    let minP = Math.min(...closes);
    let maxP = Math.max(...closes);
    const span = Math.max(maxP - minP, maxP * 0.004 || 1e-6);
    minP -= span * 0.14;
    maxP += span * 0.14;

    const xOf = (i) => padL + (i / (bars.length - 1)) * plotW;
    const yOf = (v) => padT + ((maxP - v) / (maxP - minP)) * plotH;

    const pts = bars.map((b, i) => ({ x: xOf(i), y: yOf(b.close), bar: b }));
    const isUp = bars[bars.length - 1].close >= bars[0].open;
    const strokeCol = isUp ? '#40B66B' : '#FF5F52';

    // Smooth midpoint quadratic spline (exact Uniswap Token Pro organic curve)
    let lineD = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
    for (let i = 1; i < pts.length - 1; i++) {
      const mx = ((pts[i].x + pts[i + 1].x) / 2).toFixed(1);
      const my = ((pts[i].y + pts[i + 1].y) / 2).toFixed(1);
      lineD += ` Q ${pts[i].x.toFixed(1)} ${pts[i].y.toFixed(1)}, ${mx} ${my}`;
    }
    const lastPt = pts[pts.length - 1];
    lineD += ` L ${lastPt.x.toFixed(1)} ${lastPt.y.toFixed(1)}`;
    const areaD = `${lineD} L ${lastPt.x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

    // Subtle dotted horizontal gridlines + crisp un-squished right Y-axis labels
    const gridLines = [0, 0.25, 0.5, 0.75, 1].map((t) => {
      const y = padT + t * plotH;
      const val = maxP - t * (maxP - minP);
      return `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(155,155,155,0.08)" stroke-dasharray="2 5"/>
        <text class="chart-axis-lbl" x="${W - 4}" y="${(y + 4).toFixed(1)}" text-anchor="end">${fmtNumPrice(val)}</text>`;
    }).join('');

    // Responsive bottom X-axis time ticks (4 on narrow viewports, 5 on desktop)
    const tickIdxs = W < 440
      ? [0, Math.round((bars.length - 1) * 0.5), bars.length - 1]
      : W < 540
        ? [0, Math.round((bars.length - 1) * 0.33), Math.round((bars.length - 1) * 0.66), bars.length - 1]
        : [0, 10, 21, 31, bars.length - 1];
    const xTicks = tickIdxs.map((idx) => {
      const anchor = idx === 0 ? 'start' : idx === bars.length - 1 ? 'end' : 'middle';
      return `<text class="chart-axis-lbl" x="${xOf(idx).toFixed(1)}" y="${H - 9}" text-anchor="${anchor}">${bars[idx].label}</text>`;
    }).join('');

    let overlay = `
      <circle cx="${lastPt.x.toFixed(1)}" cy="${lastPt.y.toFixed(1)}" r="9" fill="${strokeCol}" opacity="0.22"/>
      <circle cx="${lastPt.x.toFixed(1)}" cy="${lastPt.y.toFixed(1)}" r="4" fill="${strokeCol}" stroke="var(--bg-surface1)" stroke-width="1.8"/>
    `;

    if (hoverIdx !== null && pts[hoverIdx]) {
      const hp = pts[hoverIdx];
      overlay = `
        <line x1="${hp.x.toFixed(1)}" y1="${padT}" x2="${hp.x.toFixed(1)}" y2="${padT + plotH}" stroke="rgba(155,155,155,0.45)" stroke-dasharray="3 3"/>
        <line x1="${padL}" y1="${hp.y.toFixed(1)}" x2="${W - padR}" y2="${hp.y.toFixed(1)}" stroke="rgba(155,155,155,0.28)" stroke-dasharray="3 3"/>
        <circle cx="${hp.x.toFixed(1)}" cy="${hp.y.toFixed(1)}" r="8" fill="${strokeCol}" opacity="0.24"/>
        <circle cx="${hp.x.toFixed(1)}" cy="${hp.y.toFixed(1)}" r="4.5" fill="${strokeCol}" stroke="var(--bg-surface1)" stroke-width="2"/>
        <rect x="${W - padR + 4}" y="${(hp.y - 11).toFixed(1)}" width="${padR - 6}" height="22" rx="6" fill="${strokeCol}"/>
        <text x="${W - 6}" y="${(hp.y + 4).toFixed(1)}" text-anchor="end" fill="#06140d" font-size="11.5" font-weight="650" font-family="InterVar, sans-serif">${fmtNumPrice(hp.bar.close)}</text>
      `;
    }

    el.proChartStage.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Area price chart">
      <defs>
        <linearGradient id="proAreaGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${strokeCol}" stop-opacity="0.24"/>
          <stop offset="100%" stop-color="${strokeCol}" stop-opacity="0.00"/>
        </linearGradient>
      </defs>
      ${gridLines}
      <path d="${areaD}" fill="url(#proAreaGrad)"/>
      <path d="${lineD}" fill="none" stroke="${strokeCol}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
      ${overlay}
      ${xTicks}
    </svg>`;
  }

  function renderCandlesProChart(bars, hoverIdx = null) {
    const measuredW = el.proChartStage ? el.proChartStage.clientWidth : 0;
    const W = Math.max(300, Math.round(measuredW || 720));
    const H = 312;
    const padL = 12;
    const padR = 86;
    const padT = 18;
    const padB = 34;
    const plotW = W - padL - padR;
    const priceH = 204;
    const volTop = padT + priceH + 8;
    const volH = H - padB - volTop;
    if (lastChartSeries) {
      lastChartSeries.W = W;
      lastChartSeries.padL = padL;
      lastChartSeries.padR = padR;
    }

    let minP = Math.min(...bars.map((b) => b.low));
    let maxP = Math.max(...bars.map((b) => b.high));
    const span = Math.max(maxP - minP, maxP * 0.004 || 1e-6);
    minP -= span * 0.1;
    maxP += span * 0.1;
    const maxV = Math.max(...bars.map((b) => b.volume), 1e-6);

    const stepX = plotW / bars.length;
    const bodyW = Math.max(3, stepX * 0.62);
    const xOf = (i) => padL + (i + 0.5) * stepX;
    const yOf = (v) => padT + ((maxP - v) / (maxP - minP)) * priceH;

    const gridLines = [0, 0.33, 0.66, 1].map((t) => {
      const y = padT + t * priceH;
      const val = maxP - t * (maxP - minP);
      return `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(155,155,155,0.13)" stroke-dasharray="2 5"/>
        <text class="chart-axis-lbl" x="${W - 4}" y="${(y + 4).toFixed(1)}" text-anchor="end">${fmtNumPrice(val)}</text>`;
    }).join('');

    const candlesSvg = bars.map((b, i) => {
      const cx = xOf(i);
      const isBull = b.close >= b.open;
      const col = isBull ? '#21C95E' : '#FF5F52';
      const yHigh = yOf(b.high);
      const yLow = yOf(b.low);
      const yTop = yOf(Math.max(b.open, b.close));
      const yBot = yOf(Math.min(b.open, b.close));
      const bh = Math.max(2, yBot - yTop);
      const vh = Math.max(2, (b.volume / maxV) * volH);
      const vy = volTop + volH - vh;
      const isHov = hoverIdx === i;
      return `
        <line x1="${cx.toFixed(1)}" y1="${yHigh.toFixed(1)}" x2="${cx.toFixed(1)}" y2="${yLow.toFixed(1)}" stroke="${col}" stroke-width="${isHov ? 1.8 : 1.25}"/>
        <rect x="${(cx - bodyW / 2).toFixed(1)}" y="${yTop.toFixed(1)}" width="${bodyW.toFixed(1)}" height="${bh.toFixed(1)}" rx="1.4" fill="${col}" fill-opacity="${isHov ? 1 : 0.92}"/>
        <rect x="${(cx - bodyW / 2).toFixed(1)}" y="${vy.toFixed(1)}" width="${bodyW.toFixed(1)}" height="${vh.toFixed(1)}" rx="1" fill="${col}" fill-opacity="${isHov ? 0.55 : 0.22}"/>
      `;
    }).join('');

    const lastBar = bars[bars.length - 1];
    const lastY = yOf(lastBar.close);
    const liveCol = lastBar.close >= lastBar.open ? '#21C95E' : '#FF5F52';

    const tickIdxs = W < 440
      ? [0, Math.round((bars.length - 1) * 0.5), bars.length - 1]
      : W < 540
        ? [0, Math.round((bars.length - 1) * 0.33), Math.round((bars.length - 1) * 0.66), bars.length - 1]
        : [0, 10, 21, 31, bars.length - 1];
    const xTicks = tickIdxs.map((idx) => {
      const anchor = idx === 0 ? 'start' : idx === bars.length - 1 ? 'end' : 'middle';
      return `<text class="chart-axis-lbl" x="${xOf(idx).toFixed(1)}" y="${H - 9}" text-anchor="${anchor}">${bars[idx].label}</text>`;
    }).join('');

    let hoverOverlay = '';
    if (hoverIdx !== null && bars[hoverIdx]) {
      const hb = bars[hoverIdx];
      const hx = xOf(hoverIdx);
      const hy = yOf(hb.close);
      hoverOverlay = `
        <line x1="${hx.toFixed(1)}" y1="${padT}" x2="${hx.toFixed(1)}" y2="${volTop + volH}" stroke="rgba(155,155,155,0.45)" stroke-dasharray="3 3"/>
        <line x1="${padL}" y1="${hy.toFixed(1)}" x2="${W - padR}" y2="${hy.toFixed(1)}" stroke="rgba(155,155,155,0.28)" stroke-dasharray="3 3"/>
      `;
    }

    el.proChartStage.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="OHLC candlestick chart">
      ${gridLines}
      <line x1="${padL}" y1="${volTop - 2}" x2="${W - padR}" y2="${volTop - 2}" stroke="rgba(155,155,155,0.1)"/>
      ${candlesSvg}
      <line x1="${padL}" y1="${lastY.toFixed(1)}" x2="${W - padR}" y2="${lastY.toFixed(1)}" stroke="${liveCol}" stroke-opacity="0.45" stroke-dasharray="3 3"/>
      <rect x="${W - padR + 4}" y="${(lastY - 11).toFixed(1)}" width="${padR - 6}" height="22" rx="6" fill="${liveCol}"/>
      <text x="${W - 6}" y="${(lastY + 4).toFixed(1)}" text-anchor="end" fill="#06140d" font-size="11.5" font-weight="650" font-family="InterVar, sans-serif">${fmtNumPrice(lastBar.close)}</text>
      ${hoverOverlay}
      ${xTicks}
    </svg>`;
  }

  function renderDepthChart(pair, book, pool) {
    const measuredW = el.proChartStage ? el.proChartStage.clientWidth : 0;
    const W = Math.max(300, Math.round(measuredW || 720));
    const H = 312;
    const padL = 12;
    const padR = 110;
    const padT = 32;
    const padB = 34;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const midX = padL + plotW / 2;

    if (!pool) {
      const msg = '<div class="muted-text" style="height:100%;display:grid;place-items:center;padding:24px;text-align:center;font-size:13px;">Zero vault liquidity (0-Vault simulation active — Tier-2 JIT RFQ serves this pair with $0 pre-funded reserves)</div>';
      el.depthChartSvg.innerHTML = msg;
      if (chartMode === 'depth') el.proChartStage.innerHTML = msg;
      return;
    }

    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const bids = (book.bids || []).slice(0, 8);
    const asks = (book.asks || []).slice(0, 8);
    const spotNum = priceScaledToNum((BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve), pair);

    let cumBid = 0;
    const bidSteps = [];
    bids.forEach((o, i) => {
      cumBid += Number(amounts.formatAtomicToDecimal(o.remainingBase, decOf(baseAsset)));
      const x = midX - 10 - ((i + 1) / Math.max(bids.length, 1)) * (plotW / 2 - 14);
      bidSteps.push({ x, val: cumBid, px: priceScaledToNum(o.priceScaled, pair) });
    });

    let cumAsk = 0;
    const askSteps = [];
    asks.forEach((o, i) => {
      cumAsk += Number(amounts.formatAtomicToDecimal(o.remainingBase, decOf(baseAsset)));
      const x = midX + 10 + ((i + 1) / Math.max(asks.length, 1)) * (plotW / 2 - 14);
      askSteps.push({ x, val: cumAsk, px: priceScaledToNum(o.priceScaled, pair) });
    });

    const maxV = Math.max(1e-6, ...bidSteps.map((p) => p.val), ...askSteps.map((p) => p.val)) * 1.15;
    const yOf = (v) => padT + plotH - (v / maxV) * plotH;
    const baseY = padT + plotH;

    // Stepped cumulative bid wall (right-to-left from mid)
    let bidLine = '';
    let bidFill = '';
    if (bidSteps.length) {
      let d = `M ${midX - 8} ${baseY.toFixed(1)}`;
      let prevY = baseY;
      bidSteps.forEach((p) => {
        const py = yOf(p.val);
        d += ` L ${p.x.toFixed(1)} ${prevY.toFixed(1)} L ${p.x.toFixed(1)} ${py.toFixed(1)}`;
        prevY = py;
      });
      d += ` L ${padL} ${prevY.toFixed(1)}`;
      bidLine = d;
      bidFill = `${d} L ${padL} ${baseY.toFixed(1)} Z`;
    }

    // Stepped cumulative ask wall (left-to-right from mid)
    let askLine = '';
    let askFill = '';
    if (askSteps.length) {
      let d = `M ${midX + 8} ${baseY.toFixed(1)}`;
      let prevY = baseY;
      askSteps.forEach((p) => {
        const py = yOf(p.val);
        d += ` L ${p.x.toFixed(1)} ${prevY.toFixed(1)} L ${p.x.toFixed(1)} ${py.toFixed(1)}`;
        prevY = py;
      });
      d += ` L ${(W - padR - 4).toFixed(1)} ${prevY.toFixed(1)}`;
      askLine = d;
      askFill = `${d} L ${(W - padR - 4).toFixed(1)} ${baseY.toFixed(1)} Z`;
    }

    // Continuous dashed AMM slip-based curve underneath both sides
    const ammYEdge = yOf(maxV * 0.42);
    const ammYMid = baseY - 12;
    const ammPath = `M ${padL} ${ammYEdge.toFixed(1)} Q ${(padL + midX) / 2} ${(ammYMid - 18).toFixed(1)}, ${midX.toFixed(1)} ${ammYMid.toFixed(1)} Q ${(midX + W - padR) / 2} ${(ammYMid - 18).toFixed(1)}, ${W - padR} ${ammYEdge.toFixed(1)}`;

    const yGrid = [0, 0.33, 0.66, 1].map((t) => {
      const y = padT + t * plotH;
      const val = maxV * (1 - t);
      const valShort = val >= 1000 ? fmtCompactNum(val) : (val >= 1 ? val.toFixed(2) : val.toFixed(4));
      return `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR - 4}" y2="${y.toFixed(1)}" stroke="rgba(155,155,155,0.13)" stroke-dasharray="2 5"/>
        <text class="chart-axis-lbl" x="${W - 4}" y="${(y + 4).toFixed(1)}" text-anchor="end">${valShort} ${tickerOf(baseAsset)}</text>`;
    }).join('');

    const leftPx = bidSteps.length ? fmtNumPrice(bidSteps[bidSteps.length - 1].px) : fmtNumPrice(spotNum * 0.98);
    const rightPx = askSteps.length ? fmtNumPrice(askSteps[askSteps.length - 1].px) : fmtNumPrice(spotNum * 1.02);

    const svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="CLOB and AMM depth chart">
      <defs>
        <linearGradient id="gBidPro" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#21C95E" stop-opacity="0.32"/><stop offset="100%" stop-color="#21C95E" stop-opacity="0.02"/></linearGradient>
        <linearGradient id="gAskPro" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#FF5F52" stop-opacity="0.32"/><stop offset="100%" stop-color="#FF5F52" stop-opacity="0.02"/></linearGradient>
      </defs>
      ${yGrid}
      ${bidFill ? `<path d="${bidFill}" fill="url(#gBidPro)"/>` : ''}
      ${bidLine ? `<path d="${bidLine}" fill="none" stroke="#21C95E" stroke-width="2"/>` : ''}
      ${askFill ? `<path d="${askFill}" fill="url(#gAskPro)"/>` : ''}
      ${askLine ? `<path d="${askLine}" fill="none" stroke="#FF5F52" stroke-width="2"/>` : ''}
      <path d="${ammPath}" fill="none" stroke="#38BDF8" stroke-width="1.8" stroke-dasharray="5 4"/>
      <line x1="${midX.toFixed(1)}" y1="${padT}" x2="${midX.toFixed(1)}" y2="${baseY}" stroke="rgba(155,155,155,0.34)" stroke-dasharray="3 3"/>
      <text x="${padL + 4}" y="19" fill="#21C95E" font-size="11.5" font-weight="600" font-family="InterVar, sans-serif">● CLOB Bids</text>
      <text x="${padL + 92}" y="19" fill="#FF5F52" font-size="11.5" font-weight="600" font-family="InterVar, sans-serif">● CLOB Asks</text>
      <text x="${padL + 182}" y="19" fill="#38BDF8" font-size="11.5" font-weight="600" font-family="InterVar, sans-serif">--- Slip AMM</text>
      <text class="chart-axis-lbl" x="${padL}" y="${H - 9}" text-anchor="start">${leftPx}</text>
      <text class="chart-axis-lbl" x="${midX.toFixed(1)}" y="${H - 9}" text-anchor="middle" font-weight="600">Mid ${fmtNumPrice(spotNum)} ${tickerOf(quoteAsset)}</text>
      <text class="chart-axis-lbl" x="${W - padR}" y="${H - 9}" text-anchor="end">${rightPx}</text>
    </svg>`;

    el.depthChartSvg.innerHTML = svg;
    if (chartMode === 'depth') {
      el.proChartStage.innerHTML = svg;
    }
    lastDepthGeom = { W, padL, padR, midX, bidSteps, askSteps, baseT: tickerOf(baseAsset), quoteT: tickerOf(quoteAsset) };
  }

  function renderProChart(pair, book, pool, hoverIdx = null) {
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const spotNum = pool && BigInt(pool.baseReserve) > 0n
      ? priceScaledToNum((BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve), pair)
      : safeCrossSpot(baseAsset, quoteAsset);

    const bars = buildMarketSeries(pair, chartTimeframe, spotNum);
    lastChartSeries = { pair, tf: chartTimeframe, bars, quoteT: tickerOf(quoteAsset), pool };
    updateProHeroFromSeries(hoverIdx);

    // Keep legacy depth chart synced and render active mode
    renderDepthChart(pair, book, pool);
    if (chartMode === 'area') {
      renderAreaProChart(bars, hoverIdx);
    } else if (chartMode === 'candles') {
      renderCandlesProChart(bars, hoverIdx);
    }
  }

  // -------------------------------------------------------------------------
  // Core Panel Renderers
  // -------------------------------------------------------------------------
  function renderTopTelemetry() {
    el.metricRound.textContent = `#${engineState.lastRound}`;
    const evrAtomic = engineState.treasuryBalances?.EVR || '0';
    el.metricEvrTreasury.textContent = `${fmtAsset(evrAtomic, 'EVR', 2)} EVR`;
    el.traderIdLabel.textContent = shortenAddr(traderIdentity.traderId, 6, 4);
  }

  function renderSwapPanel() {
    const fromAsset = el.swapFromAsset.value;
    const toAsset = el.swapToAsset.value;
    const fromMeta = client.SUPERDEX_COMPLIANT_CATALOG[fromAsset];
    const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[toAsset];
    const fromTicker = tickerOf(fromAsset);
    const toTicker = tickerOf(toAsset);

    updateAmbientHalo(fromAsset, toAsset);

    // Sync Quick-Pair chip highlight beneath widget only when an amount is entered
    const rawAmtCheck = el.swapAmountIn.value.trim();
    const hasPosAmt = /^\d+(\.\d+)?$/.test(rawAmtCheck) && Number(rawAmtCheck) > 0;
    el.presetStrip.querySelectorAll('.quick-pair-chip').forEach((chip) => {
      chip.classList.toggle('active', hasPosAmt && chip.dataset.from === fromAsset && chip.dataset.to === toAsset);
    });

    // Authentic Vector Avatars inside Uniswap 38px Token Pills
    el.fromAvatarWrap.innerHTML = Icons.renderTokenAvatar(fromAsset, { size: 26, showChainBadge: true });
    el.toAvatarWrap.innerHTML = Icons.renderTokenAvatar(toAsset, { size: 26, showChainBadge: true });
    el.fromSymLabel.textContent = fromTicker;
    el.toSymLabel.textContent = toTicker;

    const fromBal = orderbook.getBalance(engineState, traderIdentity.traderId, fromAsset);
    const toBal = orderbook.getBalance(engineState, traderIdentity.traderId, toAsset);
    el.fromBalance.textContent = `${fmtAsset(fromBal, fromAsset, 4)} ${fromTicker}`;
    el.toBalance.textContent = `${fmtAsset(toBal, toAsset, 4)} ${toTicker}`;

    // Seamless CSS Grid Morph for Limit (above Sell), Stream, and 0-Prefund
    el.wrapModeLimit.classList.toggle('open', activeExecTab === 'limit');
    el.wrapModeStream.classList.toggle('open', activeExecTab === 'stream');
    el.wrapModeRfq.classList.toggle('open', activeExecTab === 'rfq');

    const slices = activeExecTab === 'stream' ? Math.max(2, Number(el.swapSlices.value || 6)) : 1;
    el.swapSlicesVal.textContent = `${slices} rounds`;

    if (el.feeNetworkVal) {
      el.feeNetworkVal.textContent = `${fmtFiatZero(true)} (hpws BFT)`;
    }
    const rawAmt = el.swapAmountIn.value.trim();
    syncInputSizeClass(el.swapAmountIn, rawAmt);
    if (/^\d+(\.\d+)?$/.test(rawAmt) && Number(rawAmt) > 0) {
      const amtIn = toAtomic(rawAmt, fromAsset);
      el.fromUsd.textContent = fmtUsd(amtIn, fromAsset);
      if (slices > 1) {
        el.streamPerSlice.textContent = `Per round: ${fmtAsset(amtIn / BigInt(slices), fromAsset, 4)} ${fromTicker}`;
      }
    } else {
      el.fromUsd.textContent = fmtFiatZero(false);
    }

    // Inline Limit card ABOVE Sell
    const directPair = SANDBOX_CONFIG.pairs.find(
      (p) => p === `${fromAsset}/${toAsset}` || p === `${toAsset}/${fromAsset}`
    );
    const limitPair = directPair || selectedPair;
    const { baseAsset: lBase, quoteAsset: lQuote } = amounts.parsePair(limitPair);
    el.limitBaseInline.innerHTML = `${Icons.getAssetSvg(lBase, 18)}<span>${tickerOf(lBase)}</span>`;
    el.limitQuoteInline.innerHTML = `${Icons.getAssetSvg(lQuote, 20)}<span>${tickerOf(lQuote)}</span>`;
    el.inlineLimitPairHint.textContent = directPair ? `${tickerOf(lBase)}/${tickerOf(lQuote)} CLOB` : `Book: ${tickerOf(lBase)}/${tickerOf(lQuote)}`;
    if (activeExecTab === 'limit' && !el.inlineLimitPrice.dataset.userEdited) {
      const px = safeCrossSpot(lBase, lQuote);
      el.inlineLimitPrice.value = px > 0 ? (px >= 10 ? px.toFixed(2) : px.toFixed(5)) : '';
    }

    // Compute 3-rail pure-BigInt route matrix
    const matrix = computeRouteMatrix();
    renderAnimatedRouteTopology(matrix);
    renderRouteComparisonCards(matrix);

    if (!matrix.ok) {
      const isLiveNonEmpty = currentMode === 'live' && !matrix.empty;
      const isLiveLoading = isLiveNonEmpty && Boolean(matrix.loading);
      el.swapEstimatedOut.textContent = isLiveNonEmpty ? (isLiveLoading ? '…' : '—') : '0';
      el.swapEstimatedOut.classList.add('is-empty');
      el.toUsd.textContent = isLiveNonEmpty ? '—' : fmtFiatZero(false);
      el.quoteDeltaPill.textContent = isLiveNonEmpty
        ? (isLiveLoading ? 'Requesting Solver Quote...' : 'No Live Quote')
        : '';
      el.quoteDeltaPill.dataset.execQuote = '0';
      el.quoteDeltaPill.classList.toggle('is-rfq', isLiveNonEmpty);
      el.quoteAccordion.classList.toggle('hidden', Boolean(matrix.empty));
      el.accordionRateText.textContent = `1 ${fromTicker} = —`;
      el.quoteRoutePath.textContent = '—';
      el.quoteSplit.textContent = '—';
      el.quoteMinOut.textContent = '—';
      el.quoteCustody.textContent = '—';
      el.splitBarClob.style.width = '0%';
      el.splitBarAmm.style.width = '0%';
      el.btnExecuteSwap.classList.add('is-muted');
      el.btnExecuteSwap.classList.remove('is-rfq');
      el.btnExecuteSwap.disabled = true;
      if (el.ctaSpinner) el.ctaSpinner.classList.toggle('hidden', !isLiveLoading);
      el.btnCtaLabel.textContent = matrix.empty
        ? t('cta.enterAmount', 'Enter an amount')
        : (isLiveLoading ? 'Fetching executable solver quote...' : (matrix.error || t('cta.enterAmount', 'Enter an amount')));
      renderDepositDrawer(null);
      return;
    }

    el.quoteAccordion.classList.remove('hidden');

    const quote = matrix.activeQuote;
    const outFmt = fmtAsset(quote.amountOut, toAsset, 6);
    el.swapEstimatedOut.textContent = outFmt;
    el.swapEstimatedOut.classList.remove('is-empty');
    syncInputSizeClass(el.swapEstimatedOut, outFmt);
    el.swapEstimatedOut.classList.remove('quote-pulse');
    void el.swapEstimatedOut.offsetWidth;
    el.swapEstimatedOut.classList.add('quote-pulse');

    el.toUsd.textContent = fmtUsd(quote.amountOut, toAsset);

    const inNum = Number(amounts.formatAtomicToDecimal(quote.amtIn, decOf(fromAsset)));
    const outNum = Number(amounts.formatAtomicToDecimal(quote.amountOut, decOf(toAsset)));
    const rate = inNum > 0 ? outNum / inNum : 0;
    const rateStr = rate >= 100 ? rate.toFixed(2) : rate >= 1 ? rate.toFixed(4) : rate.toFixed(6);
    const fromUnitUsd = getUsdPrice(fromAsset);
    const unitUsd = fmtTokenUsdPrice(fromUnitUsd);
    el.accordionRateText.textContent = `1 ${fromTicker} = ${rateStr} ${toTicker} (${unitUsd})`;

    el.btnExecuteSwap.classList.remove('is-muted', 'is-rfq');
    el.btnExecuteSwap.disabled = false;
    if (el.ctaSpinner) el.ctaSpinner.classList.add('hidden');
    el.quoteDeltaPill.classList.remove('is-rfq');
    el.quoteDeltaPill.dataset.execQuote = '0';

    if (activeExecTab === 'limit') {
      el.quoteDeltaPill.textContent = `Zero-gas · ${inlineTif}`;
      el.btnCtaLabel.textContent = t('cta.placeLimit', 'Place limit order');
      el.accordionFeeTag.textContent = '0% maker';
    } else if (quote.isJitRfq) {
      el.quoteDeltaPill.classList.add('is-rfq');
      if (quote.isExecutableSolverQuote && quote.solverQuote) {
        const remSec = Math.max(1, Math.ceil((Number(quote.solverQuote.expiresAtMs) - Date.now()) / 1000));
        const execMode = quote.executionMode || quote.solverQuote.executionMode || 'rfq_vault';
        el.quoteDeltaPill.dataset.execQuote = '1';
        el.quoteDeltaPill.textContent = executionQuoteBadgeText(quote.solverQuote, remSec);
        el.btnExecuteSwap.classList.add('is-rfq');
        el.btnExecuteSwap.disabled = false;
        el.btnCtaLabel.textContent = execMode === 'native_l1_dex'
          ? 'Approve Atomic L1 Swap'
          : (execMode === 'multihop_auto_relay'
            ? `Approve ${quote.hopsCount || 2}-Hop Auto Swap`
            : (execMode === 'passthrough_upstream'
              ? (quote.chainedMultiHop ? `Approve ${quote.hopsCount || 2}-Hop Direct Swap` : 'Approve 0-Float Direct Swap')
              : 'Approve Executable Swap'));
      } else if (currentMode === 'live') {
        el.quoteDeltaPill.textContent = quote.quoteLoading
          ? 'Requesting Solver Quote...'
          : (quote.quoteOrigin === 'live_orderbook_indicative' ? 'Live Orderbook Indicative' : 'Awaiting Solver Quote');
        el.btnExecuteSwap.classList.add('is-muted');
        el.btnExecuteSwap.disabled = true;
        if (el.ctaSpinner) el.ctaSpinner.classList.toggle('hidden', !quote.quoteLoading);
        el.btnCtaLabel.textContent = quote.quoteLoading
          ? 'Fetching executable solver quote...'
          : 'Executable solver quote required';
      } else {
        el.quoteDeltaPill.textContent = quote.quoteLoading
          ? 'Requesting Solver Quote...'
          : (quote.quoteOrigin === 'live_orderbook_indicative' ? 'Live Orderbook Indicative' : 'Sandbox Indicative');
        el.btnExecuteSwap.classList.add('is-rfq');
        el.btnExecuteSwap.disabled = false;
        el.btnCtaLabel.textContent = 'Simulate Sandbox Swap';
      }
      el.accordionFeeTag.textContent = '0.25% · 0 gas';
      el.quoteRoutePath.innerHTML = (Array.isArray(quote.route) && quote.route.length >= 2 ? quote.route : [fromAsset, toAsset])
        .map((sym) => `${Icons.getAssetSvg(sym, 15)} ${tickerOf(sym)}`)
        .join(' → ');
      el.quoteSplit.textContent = quote.venueLabel || 'Direct L1 Solver 100%';
      el.splitBarClob.style.width = '100%';
      el.splitBarAmm.style.width = '0%';
    } else {
      const denom = quote.clobOut + quote.ammOut;
      const clobPct = denom > 0n ? Number((quote.clobOut * 1000n) / denom) / 10 : 0;
      const ammPct = Math.max(0, Math.round((100 - clobPct) * 10) / 10);
      el.quoteDeltaPill.textContent = matrix.bpsVsAmm && matrix.bpsVsAmm > 0
        ? `+${matrix.bpsVsAmm} bps vs AMM`
        : 'Hybrid CLOB + AMM';
      el.btnCtaLabel.textContent = slices > 1 ? `Start ${slices}-round stream` : t('cta.swap', 'Swap');
      el.accordionFeeTag.textContent = '0 gas · EVR lease';
      el.quoteRoutePath.innerHTML = quote.route
        .map((sym) => `${Icons.getAssetSvg(sym, 15)} ${tickerOf(sym)}`)
        .join(' → ');
      el.quoteSplit.textContent = `CLOB ${clobPct.toFixed(0)}% · AMM ${ammPct.toFixed(0)}%`;
      el.splitBarClob.style.width = `${clobPct}%`;
      el.splitBarAmm.style.width = `${ammPct}%`;
      if (matrix.streamSavingsBps !== null) {
        el.streamSavingsBadge.textContent = matrix.streamSavingsBps >= 0
          ? `Saves +${matrix.streamSavingsBps} bps vs single-round`
          : `Streaming across ${slices} rounds`;
      }
    }

    el.quoteMinOut.textContent = `${fmtAsset(quote.minOut, toAsset, 6)} ${toTicker}`;
    el.quoteCustody.textContent = `${toMeta.custody.replace('RFC 9591 ', '')} · ${toMeta.finality}`;
    renderDepositDrawer(quote);
  }

  function renderDepositDrawer(quote) {
    const fromAsset = el.swapFromAsset.value;
    const toAsset = el.swapToAsset.value;
    const fromMeta = client.SUPERDEX_COMPLIANT_CATALOG[fromAsset];
    const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[toAsset];
    if (!fromMeta || !toMeta) return;

    el.depositDestChain.textContent = toMeta.chain;
    if (!el.depositDestAddr.dataset.userEdited || el.depositDestAddr.dataset.chain !== toMeta.chain) {
      el.depositDestAddr.value = SAMPLE_DEST_ADDRESSES[toMeta.chain] || '';
      el.depositDestAddr.dataset.chain = toMeta.chain;
    }
    const destAddr = el.depositDestAddr.value.trim() || SAMPLE_DEST_ADDRESSES[toMeta.chain];
    const isXmr = toMeta.chain === 'XMR';
    el.btnToggleDeposit.classList.toggle('is-privacy', isXmr);
    el.destPrivacyBadge.textContent = isXmr ? '8…' : toMeta.chain;
    el.destAddrPreview.textContent = shortenAddr(destAddr, 5, 4);

    const useRfqMemo = Boolean(quote?.isJitRfq || settlementMode === 'rfq' || activeExecTab === 'rfq');
    const slices = activeExecTab === 'stream' ? Math.max(2, Number(el.swapSlices.value || 6)) : 1;
    const wantActivateXah = Boolean(el.chkXahRemit && el.chkXahRemit.checked && toAsset === 'EVR');
    const isEvrOrXahBuy = toAsset === 'EVR' || toAsset === 'XAH';
    if (el.evrBoostPanel) {
      el.evrBoostPanel.classList.toggle('hidden', !isEvrOrXahBuy && !isEmbedWidget);
      if (el.evrInlineDestRow) {
        el.evrInlineDestRow.classList.toggle('hidden', !isEvrOrXahBuy);
        if (isEvrOrXahBuy && el.evrInlineDestInput && document.activeElement !== el.evrInlineDestInput) {
          el.evrInlineDestInput.value = el.depositDestAddr.dataset.userEdited ? el.depositDestAddr.value.trim() : '';
        }
      }
      if (el.evrAutotwapBanner) {
        const rawAmtNum = /^\d+(\.\d+)?$/.test(rawAmtCheck) ? Number(rawAmtCheck) : 0;
        const usdInVal = rawAmtNum > 0 ? rawAmtNum * Number(getUsdPrice(fromAsset) || 0) : 0;
        const impactVal = Number(quote?.impactBps ?? quote?.slippageBps ?? 0);
        const showTwap = toAsset === 'EVR' && activeExecTab !== 'stream' && (usdInVal >= 500 || impactVal >= 150);
        el.evrAutotwapBanner.classList.toggle('hidden', !showTwap);
        if (showTwap && el.evrAutotwapText) {
          el.evrAutotwapText.textContent = impactVal >= 150
            ? `Estimated ${(impactVal / 100).toFixed(2)}% price impact — split into 6x TWAP for smoother EVR entry.`
            : `Large ~$${Math.round(usdInVal).toLocaleString()} EVR buy — split into 6x TWAP to reduce slip.`;
        }
      }
      if (el.evrEmbedSnippet || el.evrEmbedDeeplink) {
        const baseOrigin = (typeof window !== 'undefined' && window.location?.origin && window.location.origin !== 'null')
          ? window.location.origin
          : 'https://your-superdex-node';
        const wUrl = `${baseOrigin}/?widget=buy-evr&from=${encodeURIComponent(fromAsset)}&to=EVR`;
        const dUrl = `${baseOrigin}/?buy=EVR&from=${encodeURIComponent(fromAsset)}&to=EVR&amount=100`;
        if (el.evrEmbedSnippet) {
          el.evrEmbedSnippet.textContent = `<iframe src="${wUrl}" width="440" height="580" style="border:0;border-radius:20px;overflow:hidden;" allow="clipboard-write" title="Buy Evernode (EVR) on SuperDex"></iframe>`;
        }
        if (el.evrEmbedDeeplink) el.evrEmbedDeeplink.textContent = dUrl;
      }
    }
    if (el.wrapXahRemit) {
      el.wrapXahRemit.classList.toggle('hidden', toAsset !== 'EVR');
      if (toAsset === 'EVR' && el.xahRemitHint) {
        const bundle = quote?.xahActivationBundle;
        if (wantActivateXah && bundle) {
          el.xahRemitHint.textContent = bundle.coversActivation
            ? `XLS-55d Remit active: bundles ${bundle.totalXah} XAH (${bundle.reserveXah} reserve + ${bundle.starterGasXah} gas) + net ${fmtAsset(BigInt(bundle.netEvrAfterActivationAtomic), 'EVR', 4)} EVR in 1 atomic tx.`
            : `XLS-55d Remit active: atomic Xahau Remit bundles XAH + EVR with zero prior TrustSet (full 0-XAH activation requires >= ${bundle.totalXah} XAH equivalent).`;
        } else if (!el.xahRemitHint.dataset.liveChecked) {
          el.xahRemitHint.textContent = 'Atomically activates a 0 XAH address, auto-creates the EVR trustline, and delivers XAH + EVR in one ~4s tx.';
        }
      }
    }
    const memo = useRfqMemo
      ? client.buildRfqMemo({
          outputAsset: toAsset,
          destChain: toMeta.chain,
          destAddr,
          minOutAtomic: (quote?.ok && quote.minOut > 0n ? quote.minOut : 1n).toString(),
          activateXahAccount: wantActivateXah,
        })
      : client.buildSwapMemo({
          outputAsset: toAsset,
          destChain: toMeta.chain,
          destAddr,
          minOutAtomic: quote?.ok ? quote.minOut.toString() : '0',
          slices,
          route: quote?.ok && quote.route.length > 2 ? quote.route : null,
          activateXahAccount: wantActivateXah,
        });
    const resolvedVaultAddr =
      quote?.solverQuote?.depositAddress ||
      engineState.vaultAddresses[fromMeta.chain] ||
      DEFAULT_VAULT_ADDRESSES[fromMeta.chain] ||
      '';
    const uriInfo = client.buildL1DepositUri({
      chain: fromMeta.chain,
      vaultAddress: resolvedVaultAddr,
      amountDecimal: el.swapAmountIn.value.trim() || '0',
      memo,
      assetConfig: fromMeta,
    });

    el.depositMemoText.textContent = memo;
    el.depositUriText.textContent = uriInfo.uri;
    const isDirectNoVault = currentMode === 'live' && !engineState.vaultAddresses[fromMeta.chain];
    el.depositNote.textContent = isDirectNoVault
      ? `${uriInfo.note} (0-Prefund Direct L1 / Pass-Through rail — deposit address allocated at checkout)`
      : `${uriInfo.note} (Vault: ${shortenAddr(uriInfo.vaultAddress, 10, 8)})`;
    if (el.depositQrPanel && !el.depositQrPanel.classList.contains('hidden')) {
      renderDepositDrawerQr(uriInfo.uri, fromMeta.chain);
    }
  }

  function renderDepositDrawerQr(uri, chain) {
    if (!qr || !el.depositQrSvg) return;
    try {
      const payload = String(uri || el.depositUriText?.textContent || '').trim();
      if (!payload) return;
      el.depositQrSvg.innerHTML = qr.renderQrSvg(payload, { size: 148, margin: 2, label: `${chain || 'L1'} deposit URI QR code` });
      if (el.depositQrCaption) {
        el.depositQrCaption.textContent = `${chain || 'L1'} Payment URI (${payload.length} B) · Generated locally in browser RAM`;
      }
    } catch (err) {
      el.depositQrSvg.textContent = `QR unavailable: ${err.message}`;
    }
  }

  function getPairTrades(pair) {
    if (currentMode === 'live') {
      return liveTradesByPair[pair] || [];
    }
    if (!recentTradesByPair[pair]) {
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const rand = makePrng(hashSeed(`trades::${pair}`));
      const mid = safeCrossSpot(baseAsset, quoteAsset);
      const baseUsd = getUsdPrice(baseAsset);
      const now = Date.now();
      const offsetsSec = [11, 34, 72, 138, 255, 390, 560, 790, 1080, 1340, 1710, 2140];
      const routes = ['CLOB', 'Hybrid', 'AMM', 'Hybrid', 'CLOB', 'JIT RFQ'];
      const wallets = ['sdex_9f…a41c', 'sdex_4b…8e2d', 'sdex_71…c09f', 'sdex_2e…55ab', 'sdex_c8…31ef', 'sdex_5a…90d2'];
      recentTradesByPair[pair] = offsetsSec.map((sec) => {
        const side = rand() > 0.44 ? 'buy' : 'sell';
        const px = mid * (1 + (rand() - 0.5) * 0.0045);
        const usd = 450 + rand() * 14_500;
        const sizeBase = usd / Math.max(baseUsd, 1e-6);
        const totalQuote = sizeBase * px;
        const tsMs = now - sec * 1000;
        return {
          tsMs,
          time: fmtRelAge(tsMs),
          side,
          priceStr: fmtNumPrice(px),
          sizeStr: fmtCompactNum(sizeBase),
          totalStr: fmtCompactNum(totalQuote),
          usdNum: usd,
          usdStr: fmtCompactUsd(usd),
          route: routes[Math.floor(rand() * routes.length)],
          wallet: wallets[Math.floor(rand() * wallets.length)],
        };
      });
    }
    return recentTradesByPair[pair];
  }

  function recordPairTrade(pair, { side, priceNum, sizeStr, totalStr, route, wallet }) {
    if (!pair || !SANDBOX_CONFIG.pairs.includes(pair)) return;
    const { baseAsset } = amounts.parsePair(pair);
    const numBase = Number(String(sizeStr).replace(/,/g, ''));
    const usdEst = Number.isFinite(numBase) ? numBase * getUsdPrice(baseAsset) : 0;
    const list = currentMode === 'live'
      ? (liveTradesByPair[pair] || (liveTradesByPair[pair] = []))
      : getPairTrades(pair);
    const tsMs = Date.now();
    list.unshift({
      tsMs,
      time: fmtRelAge(tsMs),
      side,
      priceStr: fmtNumPrice(priceNum),
      sizeStr,
      totalStr,
      usdNum: usdEst,
      usdStr: usdEst > 0 ? fmtCompactUsd(usdEst) : `${curInfo().sym}—`,
      route,
      wallet: wallet || shortenAddr(traderIdentity.traderId, 6, 4),
    });
    if (list.length > 30) list.pop();
  }

  function renderPairPickerList() {
    const q = (el.pairPickerSearch.value || '').trim().toLowerCase();
    const filtered = SANDBOX_CONFIG.pairs.filter((pair) => {
      if (!q) return true;
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const bMeta = client.SUPERDEX_COMPLIANT_CATALOG[baseAsset];
      const qMeta = client.SUPERDEX_COMPLIANT_CATALOG[quoteAsset];
      const hay = `${pair} ${tickerOf(baseAsset)}/${tickerOf(quoteAsset)} ${bMeta?.name || ''} ${qMeta?.name || ''} ${Icons.CHAIN_NAMES[bMeta?.chain] || ''} ${Icons.CHAIN_NAMES[qMeta?.chain] || ''}`.toLowerCase();
      return hay.includes(q);
    });

    if (filtered.length === 0) {
      el.pairPickerList.innerHTML = `<div class="muted-text" style="padding:18px;text-align:center;font-size:12.5px;">No matching markets.</div>`;
      return;
    }

    el.pairPickerList.innerHTML = filtered
      .map((pair) => {
        const { baseAsset, quoteAsset } = amounts.parsePair(pair);
        const bMeta = client.SUPERDEX_COMPLIANT_CATALOG[baseAsset];
        const qMeta = client.SUPERDEX_COMPLIANT_CATALOG[quoteAsset];
        const pool = engineState.pools[pair];
        const spot = pool && BigInt(pool.baseReserve) > 0n
          ? fmtPriceScaled((BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve), pair)
          : '0-Vault JIT';
        const tvlUsd = pool
          ? Number(amounts.formatAtomicToDecimal(pool.baseReserve, decOf(baseAsset))) * getUsdPrice(baseAsset)
            + Number(amounts.formatAtomicToDecimal(pool.quoteReserve, decOf(quoteAsset))) * getUsdPrice(quoteAsset)
          : 0;
        return `<button type="button" class="pair-pick-row${pair === selectedPair ? ' active' : ''}" data-pick-pair="${pair}">
          <span class="pair-pick-left">
            <span class="pair-dual-icons">${Icons.getAssetSvg(baseAsset, 22)}${Icons.getAssetSvg(quoteAsset, 22)}</span>
            <span>
              <div style="font-weight:600;font-size:13.5px;">${tickerOf(baseAsset)} / ${tickerOf(quoteAsset)}</div>
              <div class="muted-text" style="font-size:11px;">${Icons.CHAIN_NAMES[bMeta?.chain] || bMeta?.chain} · ${Icons.CHAIN_NAMES[qMeta?.chain] || qMeta?.chain}</div>
            </span>
          </span>
          <span class="pair-pick-right tabular">
            <span style="font-size:12.5px;font-weight:550;">${spot}</span>
            <span class="muted-text" style="font-size:11px;">TVL ${tvlUsd > 0 ? fmtCompactUsd(tvlUsd) : fmtFiatZero(false)}</span>
          </span>
        </button>`;
      })
      .join('');
  }

  function renderMiniSparklineSvg(pair, spotNum) {
    const bars = buildMarketSeries(pair, '1D', spotNum);
    const closes = bars.map((b) => b.close);
    const minP = Math.min(...closes);
    const maxP = Math.max(...closes);
    const span = Math.max(maxP - minP, maxP * 0.002 || 1e-8);
    const isUp = bars[bars.length - 1].close >= bars[0].open;
    const col = isUp ? '#21C95E' : '#FF5F52';
    const pts = bars
      .filter((_, i) => i % 2 === 0 || i === bars.length - 1)
      .map((b, i, arr) => {
        const x = (i / (arr.length - 1)) * 68 + 2;
        const y = 24 - ((b.close - minP) / span) * 20;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
    const pct = bars[0].open > 0 ? ((bars[bars.length - 1].close - bars[0].open) / bars[0].open) * 100 : 0;
    return {
      isUp,
      deltaStr: `${isUp ? '▲' : '▼'} ${Math.abs(pct).toFixed(2)}%`,
      svg: `<svg width="72" height="28" viewBox="0 0 72 28" fill="none" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="${col}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
    };
  }

  function renderRelatedMarkets(activePair) {
    if (!el.proRelatedStrip) return;
    const featured = ['EVR/XMR', 'EVR/XAH', 'BTC/USDC_SOL', 'XMR/RLUSD', 'SOL/USDC_SOL', 'XRP/RLUSD'];
    const picks = featured.filter((p) => p !== activePair).slice(0, 4);
    el.proRelatedStrip.innerHTML = picks
      .map((p) => {
        const { baseAsset, quoteAsset } = amounts.parsePair(p);
        const pool = engineState.pools[p];
        const spotNum = pool && BigInt(pool.baseReserve) > 0n
          ? priceScaledToNum((BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve), p)
          : safeCrossSpot(baseAsset, quoteAsset);
        const spark = renderMiniSparklineSvg(p, spotNum);
        const showDash = currentMode === 'live' && !(spotNum > 0);
        return `<button type="button" class="pro-related-card" data-rel-pair="${p}">
          <div class="pro-rel-top">
            <span class="pair-dual-icons">${Icons.getAssetSvg(baseAsset, 24)}${Icons.getAssetSvg(quoteAsset, 24)}</span>
            ${spark.svg}
          </div>
          <div class="pro-rel-name">${tickerOf(baseAsset)} / ${tickerOf(quoteAsset)}</div>
          <div class="pro-rel-bottom tabular">
            <span class="mono">${fmtNumPrice(spotNum)}</span>
            <span class="${showDash ? 'muted-text' : (spark.isUp ? 'bull-text' : 'bear-text')}">${showDash ? '—' : spark.deltaStr}</span>
          </div>
        </button>`;
      })
      .join('');
  }

  const BENTO_HERO_TOKENS = [
    { sym: 'EVR',   name: 'Evernode' },
    { sym: 'RLUSD', name: 'Ripple USD' },
    { sym: 'XMR',   name: 'Monero' },
    { sym: 'BTC',   name: 'Bitcoin' },
  ];

  function renderLandingLiveMarkets() {
    if (!el.landingLiveMarkets) return;
    el.landingLiveMarkets.innerHTML = BENTO_HERO_TOKENS
      .map((item) => {
        const m = getTokenMetrics(item.sym);
        const priceStr = fmtTokenUsdPrice(m.px);
        const isLiveUnavailable = currentMode === 'live' && !(m.px > 0);
        const pct = Number.isFinite(m.pct1d) ? m.pct1d : 0;
        const deltaCls = isLiveUnavailable || Math.abs(pct) < 0.005 ? 'muted-text' : (pct >= 0 ? 'bull-text' : 'bear-text');
        return `<button type="button" class="bento-token-row" data-open-token="${item.sym}">
          <span class="bento-tok-left">
            ${Icons.renderTokenAvatar(item.sym, { size: 36, showChainBadge: true })}
            <span class="bento-tok-names">
              <span class="bento-tok-name">${item.name}</span>
              <span class="bento-tok-sym">${tickerOf(item.sym)}</span>
            </span>
          </span>
          <span class="bento-tok-right tabular">
            <span class="bento-tok-price" data-bento-price="${item.sym}">${priceStr}</span>
            <span class="bento-tok-delta ${deltaCls}" data-bento-delta="${item.sym}">${isLiveUnavailable ? '—' : renderUniDeltaHtml(pct)}</span>
          </span>
        </button>`;
      })
      .join('');
  }

  function renderBentoVisuals() {
    const statsAvatars = document.getElementById('stats-l1-avatars');
    if (statsAvatars) {
      statsAvatars.innerHTML = ['EVR', 'XAH', 'RLUSD', 'XMR', 'BTC', 'SOL']
        .map((sym) => `<span class="stats-av-chip">${Icons.getAssetSvg(sym, 22)}</span>`)
        .join('');
    }
    document.querySelectorAll('[data-bento-coin]').forEach((node) => {
      const sym = node.dataset.bentoCoin;
      const sz = Number(node.dataset.coinSize) || 52;
      if (sym) node.innerHTML = Icons.getAssetSvg(sym, sz);
    });
    if (el.bentoJitZeroVal) {
      el.bentoJitZeroVal.textContent = fmtFiatZero(false);
    }
    if (el.bentoSignerBal) {
      const c = curInfo();
      const balVal = 25000 * c.rate;
      if (c.zeroDec) {
        el.bentoSignerBal.innerHTML = `${c.sym}${Math.round(balVal).toLocaleString()}`;
      } else {
        const [whole, frac] = balVal.toFixed(2).split('.');
        const wholeFmt = Number(whole).toLocaleString();
        el.bentoSignerBal.innerHTML = `${c.sym}${wholeFmt}<span class="bento-phone-cents">.${frac}</span>`;
      }
    }
    if (el.bentoSignerDelta) {
      el.bentoSignerDelta.textContent = `▲ ${fmtFullFiat(642.18)} (2.64%)`;
    }
    if (el.bentoWalletRows) {
      const previewRows = [
        { sym: 'EVR', w1: 72, w2: 44, r1: 56, r2: 36 },
        { sym: 'XMR', w1: 60, w2: 36, r1: 48, r2: 30 },
      ];
      el.bentoWalletRows.innerHTML = previewRows
        .map((row) => `<div class="bento-phone-row">
          <div class="bento-phone-row-l">
            ${Icons.getAssetSvg(row.sym, 34)}
            <div class="bento-cute-bars">
              <span class="bento-cute-bar" style="width:${row.w1}px"></span>
              <span class="bento-cute-bar is-dim" style="width:${row.w2}px"></span>
            </div>
          </div>
          <div class="bento-cute-bars is-right">
            <span class="bento-cute-bar" style="width:${row.r1}px"></span>
            <span class="bento-cute-bar is-dim" style="width:${row.r2}px"></span>
          </div>
        </div>`)
        .join('');
    }
  }

  function animateStatCountUp(node) {
    if (!node || node.dataset.counted) return;
    node.dataset.counted = '1';
    const target = Number(node.dataset.countup);
    if (!Number.isFinite(target) || target <= 0) return;
    const suffix = node.dataset.suffix || '';
    const dur = 860;
    const start = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - start) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      node.textContent = `${Math.round(target * eased)}${suffix}`;
      if (p < 1) requestAnimationFrame(tick);
      else node.textContent = `${target}${suffix}`;
    };
    requestAnimationFrame(tick);
  }

  function initScrollRevealAndCountUp() {
    const targets = document.querySelectorAll('.reveal-on-scroll');
    if (!targets.length) return;
    if (!('IntersectionObserver' in window)) {
      targets.forEach((node) => node.classList.add('is-visible'));
      return;
    }
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add('is-visible');
        entry.target.querySelectorAll('[data-countup]').forEach(animateStatCountUp);
        if (entry.target.hasAttribute('data-countup')) animateStatCountUp(entry.target);
        io.unobserve(entry.target);
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -24px 0px' });
    targets.forEach((node) => io.observe(node));
  }

  function renderRecentTrades(pair) {
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const baseT = tickerOf(baseAsset);
    const quoteT = tickerOf(quoteAsset);
    if (el.trColBase) el.trColBase.textContent = baseT;
    if (el.trColQuote) el.trColQuote.textContent = 'For';
    const trades = getPairTrades(pair);
    el.proTradesBody.innerHTML = trades
      .map((t) => `<div class="pro-table-row trades-cols tabular">
        <span class="muted-text" data-ts-ms="${t.tsMs || Date.now()}">${t.tsMs ? fmtRelAge(t.tsMs) : t.time}</span>
        <span><span class="trade-side-pill ${t.side}">${t.side === 'buy' ? 'Buy' : 'Sell'}</span></span>
        <span class="r tr-amt-cell mono"><span>${t.sizeStr} ${baseT}</span>${Icons.getAssetSvg(baseAsset, 18)}</span>
        <span class="r tr-amt-cell mono"><span>${t.totalStr} ${quoteT}</span>${Icons.getAssetSvg(quoteAsset, 18)}</span>
        <span class="r mono">${t.usdStr || '—'}</span>
        <span class="r"><span class="uni-sub-pill">${t.route}</span></span>
      </div>`)
      .join('');
  }

  function renderAllPoolsTable() {
    el.proPoolsBody.innerHTML = SANDBOX_CONFIG.pairs
      .map((pair, idx) => {
        const { baseAsset, quoteAsset } = amounts.parsePair(pair);
        const pool = engineState.pools[pair];
        const book = engineState.orderbooks[pair] || { bids: [], asks: [] };
        const ordersCount = (book.bids?.length || 0) + (book.asks?.length || 0);
        const spot = pool && BigInt(pool.baseReserve) > 0n
          ? `${fmtPriceScaled((BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve), pair)} ${tickerOf(quoteAsset)}`
          : '<span class="amber-text">0-Vault JIT</span>';
        const tvlUsd = pool
          ? Number(amounts.formatAtomicToDecimal(pool.baseReserve, decOf(baseAsset))) * getUsdPrice(baseAsset)
            + Number(amounts.formatAtomicToDecimal(pool.quoteReserve, decOf(quoteAsset))) * getUsdPrice(quoteAsset)
          : 0;
        const suffixAsset = quoteAsset.includes('_') ? quoteAsset : (baseAsset.includes('_') ? baseAsset : null);
        const netBadge = suffixAsset ? ` <span class="muted-text" style="font-size:11px;font-weight:450;">${Icons.CHAIN_NAMES[client.SUPERDEX_COMPLIANT_CATALOG[suffixAsset]?.chain] || ''}</span>` : '';
        return `<div class="pro-table-row pools-cols clickable tabular${pair === selectedPair ? ' active' : ''}" data-pool-pair="${pair}" style="${pair === selectedPair ? 'background:var(--accent-tint);' : ''}">
          <span class="muted-text">${idx + 1}</span>
          <span class="pool-name-cell">
            <span class="pair-dual-icons">${Icons.getAssetSvg(baseAsset, 22)}${Icons.getAssetSvg(quoteAsset, 22)}</span>
            <span>${tickerOf(baseAsset)} / ${tickerOf(quoteAsset)}${netBadge}</span>
          </span>
          <span class="r mono">${spot}</span>
          <span class="r">${tvlUsd > 0 ? fmtCompactUsd(tvlUsd) : `<span class="amber-text">${fmtFiatZero(false)}</span>`}</span>
          <span class="r muted-text">${ordersCount} resting</span>
          <span class="r emerald-text">0.15%</span>
        </div>`;
      })
      .join('');
  }

  function updateTicketSummary() {
    const pair = selectedPair;
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const baseT = tickerOf(baseAsset);
    const quoteT = tickerOf(quoteAsset);

    const px = Number((el.orderPrice.value || '').replace(/,/g, ''));
    const amt = Number((el.orderAmount.value || '').replace(/,/g, ''));
    const hasAmt = Number.isFinite(amt) && amt > 0;
    const baseUsd = hasAmt ? amt * getUsdPrice(baseAsset) : 0;
    el.ticketOrderUsd.textContent = baseUsd > 0 ? fmtCompactUsd(baseUsd) : fmtFiatZero(false);

    const availAsset = orderSide === 'buy' ? quoteAsset : baseAsset;
    const availBal = orderbook.getBalance(engineState, traderIdentity.traderId, availAsset);
    el.ticketAvailBal.textContent = `Avail: ${fmtAsset(availBal, availAsset, 4)} ${tickerOf(availAsset)}`;

    if (Number.isFinite(px) && px > 0 && hasAmt) {
      const totQuote = px * amt;
      el.ticketEstTotal.textContent = `${fmtCompactNum(totQuote)} ${quoteT}`;
    } else {
      el.ticketEstTotal.textContent = '—';
    }

    el.ticketEstFee.textContent = orderTif === 'POST_ONLY' ? '0% maker (POST_ONLY)' : '0% maker · 0.15% taker';
    el.btnPlaceOrder.classList.toggle('pro-cta-buy', orderSide === 'buy');
    el.btnPlaceOrder.classList.toggle('pro-cta-sell', orderSide === 'sell');
    el.btnPlaceOrder.classList.toggle('is-empty-cta', !hasAmt);
    el.btnPlaceOrder.textContent = hasAmt ? (orderSide === 'buy' ? `Buy ${baseT}` : `Sell ${baseT}`) : 'Enter an amount';
  }

  function renderProOrderTicket(pair) {
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    el.ticketQuoteToken.innerHTML = `${Icons.getAssetSvg(quoteAsset, 20)}<span>${tickerOf(quoteAsset)}</span>`;
    el.ticketBaseToken.innerHTML = `${Icons.getAssetSvg(baseAsset, 20)}<span>${tickerOf(baseAsset)}</span>`;
    updateTicketSummary();
  }

  function renderOrderbookPanel() {
    const pair = selectedPair;
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const baseT = tickerOf(baseAsset);
    const quoteT = tickerOf(quoteAsset);
    const bMeta = client.SUPERDEX_COMPLIANT_CATALOG[baseAsset];
    const qMeta = client.SUPERDEX_COMPLIANT_CATALOG[quoteAsset];
    const pool = engineState.pools[pair];
    const book = engineState.orderbooks[pair] || { bids: [], asks: [] };

    // Header identity, Uniswap /explore/tokens/ breadcrumb & quick-pair highlight
    if (el.proBreadcrumbPair) el.proBreadcrumbPair.textContent = `${baseT} / ${quoteT}`;
    if (el.proCustodyPill) {
      const cust = (qMeta?.chain === 'XMR' ? qMeta.custody : bMeta?.custody) || 'RFC 9591 FROST';
      el.proCustodyPill.textContent = cust.replace('RFC 9591 ', '');
    }
    el.bookPairIcons.innerHTML = `${Icons.getAssetSvg(baseAsset, 30)}${Icons.getAssetSvg(quoteAsset, 30)}`;
    el.bookPairTitle.textContent = `${baseT} / ${quoteT}`;
    el.bookPairSub.textContent = `${Icons.CHAIN_NAMES[bMeta?.chain] || bMeta?.chain} ↔ ${Icons.CHAIN_NAMES[qMeta?.chain] || qMeta?.chain} · 0.15% base`;
    el.proQuickPairs.querySelectorAll('.pro-qp-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.pair === pair);
    });
    renderPairPickerList();
    renderRelatedMarkets(pair);

    // Dynamic column labels for both Stacked and Split modes
    el.obColPrice.textContent = `Price (${quoteT})`;
    el.obColSize.textContent = `Size (${baseT})`;
    el.obColTotal.textContent = `Total (${quoteT})`;
    el.proObShell.querySelectorAll('.ob-lbl-total').forEach((n) => { n.textContent = `Total (${quoteT})`; });
    el.proObShell.querySelectorAll('.ob-lbl-size').forEach((n) => { n.textContent = `Size (${baseT})`; });
    el.orderPriceLabel.textContent = `Limit price (${quoteT})`;
    el.orderAmountLabel.textContent = `Amount (${baseT})`;

    // KPIs & 24h sentiment flow bar
    let spotNum = safeCrossSpot(baseAsset, quoteAsset);
    if (pool && BigInt(pool.baseReserve) > 0n) {
      const spotScaled = (BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve);
      const spotFormatted = fmtPriceScaled(spotScaled, pair);
      spotNum = priceScaledToNum(spotScaled, pair);
      const baseResNum = Number(amounts.formatAtomicToDecimal(pool.baseReserve, decOf(baseAsset)));
      const quoteResNum = Number(amounts.formatAtomicToDecimal(pool.quoteReserve, decOf(quoteAsset)));
      const tvlUsd = baseResNum * getUsdPrice(baseAsset) + quoteResNum * getUsdPrice(quoteAsset);

      el.proKpiTvl.textContent = fmtCompactUsd(tvlUsd);
      el.ammBaseRes.textContent = `${fmtCompactNum(baseResNum)} ${baseT}`;
      el.ammQuoteRes.textContent = `${fmtCompactNum(quoteResNum)} ${quoteT}`;
      el.ammSpotPrice.textContent = `${spotFormatted} ${quoteT}`;
      el.obMidVal.textContent = `${spotFormatted} ${quoteT}`;

      if (!el.orderPrice.dataset.userEdited) el.orderPrice.value = spotFormatted.replace(/,/g, '');
      if (!el.orderAmount.dataset.userEdited) {
        el.orderAmount.value = '';
      }

      const flowSeed = makePrng(hashSeed(`flow::${pair}`));
      const buyShare = Math.round(46 + flowSeed() * 18);
      const vol24h = tvlUsd * (1.35 + flowSeed() * 0.9);
      if (el.proVolTotal) el.proVolTotal.textContent = fmtFullFiat(vol24h);
      el.proVolBought.textContent = `${fmtCompactUsd((vol24h * buyShare) / 100)} bought`;
      el.proVolSold.textContent = `${fmtCompactUsd((vol24h * (100 - buyShare)) / 100)} sold`;
      el.proSentBuy.style.width = `${buyShare}%`;
      el.proSentSell.style.width = `${100 - buyShare}%`;
    } else {
      el.proKpiTvl.textContent = `${fmtFiatZero(false)} (JIT)`;
      el.ammBaseRes.textContent = `0 ${baseT}`;
      el.ammQuoteRes.textContent = `0 ${quoteT}`;
      el.ammSpotPrice.textContent = '0-Vault JIT';
      el.obMidVal.textContent = '0-Vault (JIT active)';
      if (el.proVolTotal) el.proVolTotal.textContent = fmtFiatZero(true);
      el.proVolBought.textContent = 'Tier-2 JIT active';
      el.proVolSold.textContent = `${fmtFiatZero(false)} vault needed`;
      el.proSentBuy.style.width = '100%';
      el.proSentSell.style.width = '0%';
      if (!el.orderPrice.dataset.userEdited) el.orderPrice.value = spotNum > 0 ? fmtNumPrice(spotNum).replace(/,/g, '') : '';
      if (!el.orderAmount.dataset.userEdited) el.orderAmount.value = '';
    }

    // Interactive 3-Mode Chart
    renderProChart(pair, book, pool, activeChartHoverIdx);

    // Orderbook Layout (Split vs Stacked) + 8 Cumulative Levels per Side
    el.proObShell.classList.toggle('is-split', obLayout === 'split');
    el.proObShell.classList.toggle('is-stacked', obLayout === 'stacked');

    const rawBids = (book.bids || []).slice(0, 8);
    const rawAsks = (book.asks || []).slice(0, 8);

    // Spread readout
    if (rawBids.length && rawAsks.length) {
      const bestBid = priceScaledToNum(rawBids[0].priceScaled, pair);
      const bestAsk = priceScaledToNum(rawAsks[0].priceScaled, pair);
      const diff = Math.max(0, bestAsk - bestBid);
      const spreadPct = bestBid > 0 ? (diff / ((bestAsk + bestBid) / 2)) * 100 : 0;
      const spreadTxt = `${fmtNumPrice(diff)} ${quoteT} (${spreadPct.toFixed(2)}%)`;
      el.obSpreadVal.textContent = spreadTxt;
      el.obMidSpreadInline.textContent = `Spread ${spreadPct.toFixed(2)}%`;
    } else {
      el.obSpreadVal.textContent = pool ? 'AMM continuous' : 'JIT RFQ';
      el.obMidSpreadInline.textContent = pool ? 'AMM continuous' : 'JIT RFQ';
    }

    // Build cumulative totals from best level outward
    const buildCumRows = (rows) => {
      let cumBase = 0n;
      let cumQuote = 0n;
      return rows.map((o) => {
        const b = BigInt(o.remainingBase);
        const q = amounts.quoteForBaseFloor(o.remainingBase, o.priceScaled);
        cumBase += b;
        cumQuote += q;
        return { order: o, cumBase, cumQuote };
      });
    };

    const bidEntries = buildCumRows(rawBids);
    const askEntries = buildCumRows(rawAsks);
    const maxCum = [
      bidEntries.length ? bidEntries[bidEntries.length - 1].cumBase : 1n,
      askEntries.length ? askEntries[askEntries.length - 1].cumBase : 1n,
    ].reduce((a, b) => (b > a ? b : a), 1n);

    const renderBookRows = (entries, side) => {
      if (entries.length === 0) {
        return `<div class="muted-text" style="padding:18px;text-align:center;font-size:12.5px;">No resting ${side}s — ${pool ? 'AMM absorbs flow' : 'JIT RFQ active'}</div>`;
      }
      const list = (obLayout === 'stacked' && side === 'ask') ? [...entries].reverse() : entries;
      return list
        .map(({ order: o, cumBase, cumQuote }) => {
          const pct = Math.min(100, Math.max(8, Number((cumBase * 100n) / maxCum)));
          const px = fmtPriceScaled(o.priceScaled, pair);
          const sz = fmtAsset(o.remainingBase, baseAsset, 4);
          const tot = fmtCompactNum(Number(amounts.formatAtomicToDecimal(cumQuote, decOf(quoteAsset))));
          const isMine = o.owner === traderIdentity.traderId;
          const dot = isMine ? '<span class="ob-own-dot" title="Your open order"></span>' : '';
          const pxCls = side === 'bid' ? 'bull-text' : 'bear-text';

          if (obLayout === 'split' && side === 'bid') {
            return `<div class="ob-row tabular" data-price="${px.replace(/,/g, '')}" data-side="bid">
              <div class="ob-depth bid" style="width:${pct}%"></div>
              <span class="muted-text">${tot}</span>
              <span>${sz}</span>
              <span class="${pxCls}">${dot}${px}</span>
            </div>`;
          }
          return `<div class="ob-row tabular" data-price="${px.replace(/,/g, '')}" data-side="${side}">
            <div class="ob-depth ${side}" style="width:${pct}%"></div>
            <span class="${pxCls}">${dot}${px}</span>
            <span>${sz}</span>
            <span class="muted-text">${tot}</span>
          </div>`;
        })
        .join('');
    };

    el.obBids.innerHTML = renderBookRows(bidEntries, 'bid');
    el.obAsks.innerHTML = renderBookRows(askEntries, 'ask');

    renderRecentTrades(pair);
    renderAllPoolsTable();
    renderProOrderTicket(pair);
    renderOpenOrders();
  }

  function renderOpenOrders() {
    const mine = [];
    for (const [pair, book] of Object.entries(engineState.orderbooks || {})) {
      for (const side of ['bids', 'asks']) {
        for (const o of book[side] || []) {
          if (o.owner === traderIdentity.traderId) mine.push({ pair, side: side === 'bids' ? 'buy' : 'sell', order: o });
        }
      }
    }
    el.openOrdersCount.textContent = `${mine.length} open`;
    el.btnCancelAll.classList.toggle('hidden', mine.length === 0);
    if (el.proOrdersCard) el.proOrdersCard.classList.toggle('hidden', mine.length === 0);
    if (mine.length === 0) {
      el.openOrdersList.innerHTML = '';
      return;
    }
    el.openOrdersList.innerHTML = mine
      .map(({ pair, side, order }) => {
        const { baseAsset, quoteAsset } = amounts.parsePair(pair);
        const px = fmtPriceScaled(order.priceScaled, pair);
        const sz = fmtAsset(order.remainingBase, baseAsset, 4);
        return `<div class="open-order-row tabular">
          <div>
            <span class="${side === 'buy' ? 'bull-text' : 'bear-text'}" style="font-weight:600;">${side.toUpperCase()} ${tickerOf(baseAsset)}/${tickerOf(quoteAsset)}</span>
            <div class="muted-text">${sz} ${tickerOf(baseAsset)} @ ${px} ${tickerOf(quoteAsset)}</div>
          </div>
          <button type="button" class="btn-cancel-mini" data-cancel-pair="${pair}" data-cancel-id="${order.id}">Cancel</button>
        </div>`;
      })
      .join('');
  }

  function renderVaultMatrix() {
    if (!el.vaultGrid) return;
    const chains = client.SUPPORTED_CHAINS;
    const assetsByChain = {};
    for (const c of chains) assetsByChain[c] = [];
    for (const [sym, meta] of Object.entries(client.SUPERDEX_COMPLIANT_CATALOG)) {
      if (assetsByChain[meta.chain]) assetsByChain[meta.chain].push(sym);
    }

    el.vaultGrid.innerHTML = chains
      .map((chain) => {
        const nativeMeta = client.SUPERDEX_COMPLIANT_CATALOG[chain];
        const addr = engineState.vaultAddresses[chain] || 'Pending DKG';
        const shortAddr = shortenAddr(addr, 11, 7);
        const assetSummary = assetsByChain[chain]
          .map((sym) => {
            const val = engineState.vaultTotals[sym] || '0';
            if (sym === 'XMR' && val === '0') return '<span class="amber-text">0 XMR (JIT active)</span>';
            return `${fmtAsset(val, sym, 1)} ${tickerOf(sym)}`;
          })
          .join(' · ');
        return `<div class="vault-card">
          <div class="vault-top">
            <div class="vault-chain-title">
              ${Icons.getChainSvg(chain, 32)}
              <span>${nativeMeta.name}</span>
            </div>
            <span class="vault-custody">${nativeMeta.custody.replace('RFC 9591 ', '')}</span>
          </div>
          <div class="vault-bottom tabular">
            <span class="vault-addr mono" data-copy="${addr}" title="Copy ${chain} threshold vault address">${shortAddr}</span>
            <span class="vault-assets">${assetSummary}</span>
          </div>
        </div>`;
      })
      .join('');
  }

  function renderMainnetReceipts() {
    if (!el.mainnetReceiptsList) return;
    el.mainnetReceiptsList.innerHTML = VERIFIED_MAINNET_RECEIPTS
      .map((r) => `
        <div class="receipt-item">
          <div class="receipt-head">
            <span class="receipt-title">${r.cluster}</span>
            <span class="uni-sub-pill emerald-text">${r.badge}</span>
          </div>
          <div class="receipt-desc">${r.desc}</div>
          <div class="receipt-links">
            ${r.links.map((l) => `<a class="receipt-link" href="${l.url}" target="_blank" rel="noopener noreferrer">${l.label} ↗</a>`).join('')}
          </div>
        </div>
      `)
      .join('');
  }

  function renderTape() {
    if (!el.tapeList || !el.tapeCount) return;
    el.tapeCount.textContent = `${tapeEvents.length} ${tapeEvents.length === 1 ? 'event' : 'events'}`;
    if (tapeEvents.length === 0) {
      el.tapeList.innerHTML = '<div class="muted-text" style="font-size:13px;padding:8px 0;">Execute a swap, stream, or limit order to see deterministic BFT settlement events.</div>';
      return;
    }
    el.tapeList.innerHTML = tapeEvents
      .slice(0, 25)
      .map((ev) => `<div class="tape-item ${ev.kind}">
        <div class="tape-item-top tabular">
          <span class="${ev.kind === 'order' ? 'cobalt-text' : ev.kind === 'rfq' ? 'amber-text' : 'emerald-text'}" style="font-weight:600;">${ev.title}</span>
          <span>R#${ev.round}</span>
        </div>
        <div class="tape-item-meta">
          <span>${ev.detail}</span>
          <span class="mono">${ev.sig ? ev.sig.slice(0, 10) + '…' : 'atomic'}</span>
        </div>
      </div>`)
      .join('');
  }

  function pushTapeEvent(ev) {
    tapeEvents.unshift(ev);
    if (tapeEvents.length > 50) tapeEvents.pop();
    renderTape();
  }

  // -------------------------------------------------------------------------
  // Animated 4-Stage Execution Stepper
  // -------------------------------------------------------------------------
  function setStepperState(stepNum, status, detailText = null) {
    const item = el.execStepper.querySelector(`[data-step="${stepNum}"]`);
    if (!item) return;
    item.classList.remove('active', 'done');
    const numEl = item.querySelector('.step-num');
    if (status === 'active') {
      item.classList.add('active');
      numEl.textContent = String(stepNum);
    } else if (status === 'done') {
      item.classList.add('done');
      numEl.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';
    } else {
      numEl.textContent = String(stepNum);
    }
    if (detailText) {
      const detailNode = document.getElementById(`step-${stepNum}-detail`);
      if (detailNode) detailNode.textContent = detailText;
    }
  }

  async function animateExecutionSteps({ sigHex, isRfq, routeLabel, outLabel, toAsset, evrDelta, round }) {
    isAnimatingExec = true;
    el.ctaSpinner.classList.remove('hidden');
    el.wrapExecStepper.classList.add('open');
    el.stepperStatusPill.textContent = 'Confirming…';
    el.stepperStatusPill.className = 'uni-sub-pill amber-text tabular';

    for (let i = 1; i <= 4; i++) setStepperState(i, 'idle');

    setStepperState(1, 'active', `Signing canonical intent with ${shortenAddr(traderIdentity.traderId, 6, 4)}…`);
    await sleep(130);
    setStepperState(1, 'done', `Ed25519 verified · sig ${sigHex.slice(0, 12)}…`);

    setStepperState(2, 'active', 'Collecting private NPL BFT quorum votes…');
    await sleep(150);
    setStepperState(2, 'done', `Quorum agreed R#${round} · Safe Enclave KEK sealed`);

    setStepperState(3, 'active', isRfq ? 'Solver broadcasting direct L1 delivery…' : `Clearing ${routeLabel}…`);
    await sleep(170);
    setStepperState(3, 'done', isRfq
      ? `Direct L1 verified · ${toAsset === 'XMR' ? 'tx_key redacted' : 'memo bound'}`
      : `Settled ${outLabel} via ${routeLabel}`);

    setStepperState(4, 'active', 'Crediting output & EVR lease treasury…');
    await sleep(120);
    setStepperState(4, 'done', `Finalized ${outLabel}${evrDelta !== '0.00' ? ` · +${evrDelta} EVR lease` : ''}`);

    el.stepperStatusPill.textContent = `Settled R#${round}`;
    el.stepperStatusPill.className = 'uni-sub-pill emerald-text tabular';
    el.ctaSpinner.classList.add('hidden');
    triggerEvrFloat(evrDelta);
    isAnimatingExec = false;
  }

  // -------------------------------------------------------------------------
  // Uniswap 412px Token Selector Modal (5 Quick Tiles + 10-Chain Vector Dropdown)
  // -------------------------------------------------------------------------
  function openTokenModal(side = 'from') {
    modalSide = side;
    modalChainFilter = 'ALL';
    modalFocusIdx = 0;
    el.tokenModalTitle.textContent = 'Select a token';
    el.tokenSearch.value = '';
    el.wrapModalChains.classList.remove('open');
    el.btnModalNetToggle.classList.remove('active');
    el.btnModalNetToggle.setAttribute('aria-expanded', 'false');
    renderModalNetButton();
    renderModalChainFilters();
    renderModalPopular();
    renderModalTokenList();
    el.tokenModal.classList.remove('hidden');
    requestAnimationFrame(() => {
      el.tokenSearch.value = '';
      el.tokenSearch.focus();
    });
  }

  function closeTokenModal() {
    el.tokenModal.classList.add('hidden');
  }

  function renderModalNetButton() {
    el.modalNetIcon.innerHTML = modalChainFilter === 'ALL'
      ? Icons.renderAllNetworksIcon(20)
      : Icons.getChainSvg(modalChainFilter, 18);
  }

  function renderModalChainFilters() {
    const chains = ['ALL', ...client.SUPPORTED_CHAINS];
    el.modalChainFilters.innerHTML = chains
      .map((c) => {
        const icon = c === 'ALL' ? Icons.renderAllNetworksIcon(16) : Icons.getChainSvg(c, 16);
        const label = c === 'ALL' ? 'All networks' : Icons.CHAIN_NAMES[c] || c;
        return `<button type="button" class="chain-filter-btn${modalChainFilter === c ? ' active' : ''}" data-chain-filter="${c}">${icon}<span>${label}</span></button>`;
      })
      .join('');
  }

  function renderModalPopular() {
    // 5 Uniswap-style rounded-square quick-token tiles
    const quick5 = ['EVR', 'XMR', 'BTC', 'RLUSD', 'USDC_SOL'];
    el.modalPopular.innerHTML = quick5
      .map((sym) => `<button type="button" class="quick-token-tile" data-pick-symbol="${sym}">
        ${Icons.renderTokenAvatar(sym, { size: 32, showChainBadge: true })}
        <span class="quick-tile-sym">${tickerOf(sym)}</span>
      </button>`)
      .join('');
  }

  function getFilteredCatalog() {
    const q = el.tokenSearch.value.trim().toLowerCase();
    return Object.values(client.SUPERDEX_COMPLIANT_CATALOG).filter((a) => {
      if (modalChainFilter !== 'ALL' && a.chain !== modalChainFilter) return false;
      if (!q) return true;
      return (
        a.symbol.toLowerCase().includes(q) ||
        tickerOf(a.symbol).toLowerCase().includes(q) ||
        a.name.toLowerCase().includes(q) ||
        a.chain.toLowerCase().includes(q) ||
        (Icons.CHAIN_NAMES[a.chain] || '').toLowerCase().includes(q) ||
        (Array.isArray(a.aliases) && a.aliases.some((al) => al.toLowerCase().includes(q))) ||
        a.badges.some((b) => b.toLowerCase().includes(q))
      );
    });
  }

  function renderModalTokenList() {
    const list = getFilteredCatalog();
    const activeSym = modalSide === 'from'
      ? el.swapFromAsset.value
      : modalSide === 'to'
        ? el.swapToAsset.value
        : modalSide === 'tok-sell'
          ? (tokSwapSell || '')
          : (tokSwapBuy || '');
    el.modalListHeading.textContent = modalChainFilter === 'ALL'
      ? `Tokens across ${client.SUPPORTED_CHAINS.length} native L1s (${list.length})`
      : `${Icons.CHAIN_NAMES[modalChainFilter] || modalChainFilter} tokens (${list.length})`;

    if (list.length === 0) {
      el.modalTokenList.innerHTML = `<div class="muted-text" style="padding:24px;text-align:center;font-size:13.5px;">No matching tokens found.</div>`;
      return;
    }

    modalFocusIdx = Math.min(modalFocusIdx, list.length - 1);
    el.modalTokenList.innerHTML = list
      .map((a, idx) => {
        const bal = orderbook.getBalance(engineState, traderIdentity.traderId, a.symbol);
        const isSel = a.symbol === activeSym;
        const chainLabel = Icons.CHAIN_NAMES[a.chain] || a.chain;
        const subBadge = a.badges[0] ? ` · ${a.badges[0]}` : '';
        return `<button type="button" class="modal-token-row${isSel ? ' is-selected' : ''}${idx === modalFocusIdx ? ' focused' : ''}" data-pick-symbol="${a.symbol}" role="option" aria-selected="${isSel}">
          <div class="modal-token-left">
            ${Icons.renderTokenAvatar(a.symbol, { size: 38, showChainBadge: true })}
            <div class="modal-token-info">
              <span class="modal-token-name">${a.name}</span>
              <span class="modal-token-sub">${tickerOf(a.symbol)} · ${chainLabel}${subBadge}</span>
            </div>
          </div>
          <div class="modal-token-right tabular">
            <span class="modal-token-bal">${fmtAsset(bal, a.symbol, 4)}</span>
            <span class="modal-token-usd">${fmtUsd(bal, a.symbol)}</span>
          </div>
        </button>`;
      })
      .join('');
  }

  function selectTokenFromModal(symbol) {
    if (modalSide === 'tok-sell' || modalSide === 'tok-buy') {
      if (modalSide === 'tok-sell') {
        if (tokSwapBuy === symbol) tokSwapBuy = tokSwapSell;
        tokSwapSell = symbol;
      } else {
        if (tokSwapSell === symbol) tokSwapSell = tokSwapBuy;
        tokSwapBuy = symbol;
      }
      closeTokenModal();
      if (activeTokenPage) renderTokenSwapWidget(activeTokenPage);
      return;
    }
    const otherSelect = modalSide === 'from' ? el.swapToAsset : el.swapFromAsset;
    const targetSelect = modalSide === 'from' ? el.swapFromAsset : el.swapToAsset;
    if (otherSelect.value === symbol) otherSelect.value = targetSelect.value;
    targetSelect.value = symbol;
    delete el.inlineLimitPrice.dataset.userEdited;
    closeTokenModal();
    renderSwapPanel();
  }

  // -------------------------------------------------------------------------
  // Explore Directory, 1:1 Single-Coin Live Pages & Hash Router
  // -------------------------------------------------------------------------
  const ORDERED_TOKEN_SYMS = [
    'BTC', 'ETH', 'SOL', 'XRP', 'DOGE', 'ADA', 'LINK', 'AVAX', 'SUI', 'HBAR',
    'DOT', 'ATOM', 'XMR', 'ZEC', 'QNT', 'ONDO', 'NEAR', 'LTC', 'KAS', 'VET',
    'XDC', 'CC', 'NIGHT', 'IOTA', 'FLR', 'WLFI', 'DASH', 'XLM', 'ALGO', 'EVR',
    'XAH', 'SHX', 'ZBCN', 'XPR', 'RLUSD', 'USDC_SOL', 'EURC_SOL', 'USDC_XLM', 'USDC_ALGO',
  ];

  function tokenRouteOf(sym) {
    const p = TOKEN_PROFILES[sym];
    if (!p) return '#/explore';
    return `#/explore/tokens/${p.routeChain}/${p.routeId}`;
  }

  function findTokenByRoute(chainSlug, idSlug) {
    const cLow = String(chainSlug || '').toLowerCase();
    const iLow = String(idSlug || '').toLowerCase();
    for (const [sym, p] of Object.entries(TOKEN_PROFILES)) {
      if (p.routeChain.toLowerCase() === cLow && p.routeId.toLowerCase() === iLow) return sym;
    }
    for (const sym of Object.keys(TOKEN_PROFILES)) {
      if (sym.toLowerCase() === iLow || tickerOf(sym).toLowerCase() === iLow) return sym;
    }
    return null;
  }

  function parseHashRoute() {
    const raw = (window.location.hash || '').replace(/^#\/?/, '').trim();
    if (!raw || raw === 'trade') return { view: 'trade', tokenSym: null };
    if (raw === 'book' || raw === 'orderbook') return { view: 'book', tokenSym: null };
    if (raw === 'vaults' || raw === 'proofs' || raw === 'explore' || raw === 'explore/tokens') return { view: 'explore', tokenSym: null };
    const m = raw.match(/^explore\/tokens\/([^/]+)\/([^/?#]+)/i);
    if (m) {
      const sym = findTokenByRoute(m[1], m[2]);
      return { view: 'explore', tokenSym: sym || 'SOL' };
    }
    return { view: 'trade', tokenSym: null };
  }

  function getPairsForToken(sym) {
    return SANDBOX_CONFIG.pairs.filter((pair) => {
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      return baseAsset === sym || quoteAsset === sym;
    });
  }

  function computeTokenSeriesRaw(sym, tf) {
    const cfg = TF_CONFIG[tf] || TF_CONFIG['1D'];
    const profile = TOKEN_PROFILES[sym] || TOKEN_PROFILES.SOL;
    const livePx = getUsdPrice(sym);
    const count = 46;
    if (currentMode === 'live' && !(livePx > 0)) {
      const emptyRaw = Array.from({ length: count }, () => ({ open: 0, high: 0, low: 0, close: 0, vFac: 0 }));
      return { cfg, raw: emptyRaw, scale: 0, livePx: 0 };
    }
    const anchorPx = currentMode === 'live' ? livePx : (livePx || SEED_USD_PRICES[sym] || 1);
    const rand = makePrng(hashSeed(`tokusd::${sym}::${tf}`));

    // All-Time trajectory: spans multi-year market cycle peaking at exact CoinMarketCap ATH
    if (tf === 'ALL' && !profile.stable) {
      const ath = Math.max(profile.ath || anchorPx, livePx);
      const peakIdx = Math.max(6, Math.min(count - 6, Math.round((count - 6) * (profile.athPeakFrac || 0.65))));
      const startPx = Math.max(anchorPx * 0.14, Math.min(anchorPx * 0.42, ath * 0.08));
      const raw = [];
      let prevC = startPx;
      for (let i = 0; i < count; i++) {
        let target;
        if (i <= peakIdx) {
          const t = i / peakIdx;
          target = startPx + (ath - startPx) * Math.pow(t, 1.38);
          target *= 1 + Math.sin(t * Math.PI * 3.1) * 0.16 + (rand() - 0.5) * 0.08;
        } else {
          const t = (i - peakIdx) / (count - 1 - peakIdx);
          target = ath + (livePx - ath) * Math.pow(t, 0.82);
          target *= 1 + Math.sin(t * Math.PI * 2.2) * 0.10 + (rand() - 0.5) * 0.06;
        }
        const open = i === 0 ? startPx : prevC;
        const close = i === count - 1
          ? livePx
          : (i === peakIdx ? ath * 0.992 : Math.max(startPx * 0.5, Math.min(ath * 0.985, target)));
        const high = i === peakIdx ? ath : Math.min(ath * 0.99, Math.max(open, close) * (1 + rand() * 0.06));
        const low = Math.max(startPx * 0.4, Math.min(open, close) * (1 - rand() * 0.06));
        const vFac = 0.5 + rand() * 1.6 + (i === peakIdx ? 1.4 : 0);
        raw.push({ open, high, low, close, vFac });
        prevC = close;
      }
      return { cfg, raw, scale: 1, livePx };
    }

    const volScale = profile.stable ? 0.0005 : cfg.vol;
    const raw = [];
    let cur = 1.0;
    const drift = (rand() - 0.43) * volScale * 0.52;
    for (let i = 0; i < count; i++) {
      const wave = Math.sin(i * 0.31 + rand() * 0.45) * volScale * 0.22;
      const shock = (rand() - 0.49) * volScale * 0.58;
      const open = cur;
      const close = Math.max(0.25, open * (1 + drift / count + wave * 0.14 + shock));
      const wickUp = Math.max(open, close) * (1 + rand() * volScale * 0.2);
      const wickDn = Math.min(open, close) * (1 - rand() * volScale * 0.2);
      const vFac = 0.45 + rand() * 1.55 + Math.abs(close - open) / (open * Math.max(volScale, 1e-4));
      raw.push({ open, high: wickUp, low: wickDn, close, vFac });
      cur = close;
    }
    const scale = anchorPx / (raw[raw.length - 1].close || 1);
    return { cfg, raw, scale, livePx };
  }

  function getTokenMetrics(sym) {
    const profile = TOKEN_PROFILES[sym] || TOKEN_PROFILES.SOL;
    const px = getUsdPrice(sym);
    const pairs = getPairsForToken(sym);

    let tvlUsd = 0;
    let clobUsd = 0;
    for (const pair of pairs) {
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const pool = engineState.pools[pair];
      if (pool) {
        const bVal = Number(amounts.formatAtomicToDecimal(pool.baseReserve, decOf(baseAsset))) * getUsdPrice(baseAsset);
        const qVal = Number(amounts.formatAtomicToDecimal(pool.quoteReserve, decOf(quoteAsset))) * getUsdPrice(quoteAsset);
        tvlUsd += bVal + qVal;
      }
      const book = engineState.orderbooks[pair];
      if (book) {
        for (const side of ['bids', 'asks']) {
          for (const o of book[side] || []) {
            clobUsd += Number(amounts.formatAtomicToDecimal(o.remainingBase, decOf(baseAsset))) * getUsdPrice(baseAsset);
          }
        }
      }
    }

    const s1h = computeTokenSeriesRaw(sym, '1H');
    const s1d = computeTokenSeriesRaw(sym, '1D');
    const open1h = s1h.raw[0].open * s1h.scale;
    const open1d = s1d.raw[0].open * s1d.scale;
    const pct1h = open1h > 0 ? ((px - open1h) / open1h) * 100 : 0;
    const liveChg1d = liveSpotFeedActive && Number.isFinite(liveSpotChanges24hMap[sym])
      ? liveSpotChanges24hMap[sym]
      : null;
    const pct1d = liveChg1d !== null ? liveChg1d : (open1d > 0 ? ((px - open1d) / open1d) * 100 : 0);

    const prng = makePrng(hashSeed(`tokmetrics::${sym}`));
    const isLiveOffline = currentMode === 'live' && !(px > 0);
    const liveVol1d = liveSpotFeedActive && Number.isFinite(liveSpotVolumes24hMap[sym]) && liveSpotVolumes24hMap[sym] > 0
      ? liveSpotVolumes24hMap[sym]
      : null;
    const vol1d = isLiveOffline
      ? 0
      : (liveVol1d !== null
          ? Math.max(tvlUsd, liveVol1d)
          : Math.max(tvlUsd * (1.15 + prng() * 1.4), 120_000 + prng() * 680_000));
    const buyPct = isLiveOffline ? 50 : Math.round(45 + prng() * 16);
    const boughtUsd = isLiveOffline ? 0 : (vol1d * buyPct) / 100;
    const soldUsd = isLiveOffline ? 0 : vol1d - boughtUsd;
    const buyTxns = isLiveOffline ? 0 : Math.round(280 + prng() * 2600);
    const sellTxns = isLiveOffline ? 0 : Math.round(240 + prng() * 2400);

    return {
      sym,
      profile,
      px,
      pct1h,
      pct1d,
      tvlUsd,
      clobUsd,
      vol1d,
      buyPct,
      boughtUsd,
      soldUsd,
      buyTxns,
      sellTxns,
      mcap: px * profile.circ,
      fdv: px * profile.total,
      ath: Math.max(profile.ath || px, px),
      pairs,
    };
  }

  function buildTokenUsdSeries(sym, tf) {
    const { cfg, raw, scale, livePx } = computeTokenSeriesRaw(sym, tf);
    const count = raw.length;
    const now = Date.now();
    const metrics = getTokenMetrics(sym);
    const baseBarVol = metrics.vol1d / count;
    const baseTvl = Math.max(metrics.tvlUsd, 180_000);
    const ticks = tokenLiveTicks[sym] || [];

    return raw.map((r, i) => {
      const ts = new Date(now - (count - 1 - i) * cfg.stepMs);
      let close = r.close * scale;
      let open = r.open * scale;
      let high = r.high * scale;
      let low = r.low * scale;
      if (i === count - 1) {
        close = livePx;
        high = Math.max(high, livePx);
        low = Math.min(low, livePx);
      } else if (ticks.length > 2 && i >= count - 6) {
        const tIdx = Math.max(0, ticks.length - (count - i));
        const tPx = ticks[tIdx]?.px;
        if (Number.isFinite(tPx) && tPx > 0) {
          close = close * 0.5 + tPx * 0.5;
          high = Math.max(high, close);
          low = Math.min(low, close);
        }
      }
      const tvlCurve = baseTvl * (0.86 + (i / (count - 1)) * 0.14 + Math.sin(i * 0.24) * 0.035);
      return {
        idx: i,
        open,
        high,
        low,
        close,
        volume: r.vFac * baseBarVol,
        tvl: i === count - 1 ? baseTvl : tvlCurve,
        ts,
        label: i === count - 1 ? 'Now' : cfg.fmt(ts),
        fullTime: i === count - 1
          ? `Live · BFT R#${engineState.lastRound}`
          : ts.toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }),
      };
    });
  }

  function renderTokenMiniSparkline(sym) {
    const bars = buildTokenUsdSeries(sym, '1D');
    const closes = bars.map((b) => b.close);
    const minP = Math.min(...closes);
    const maxP = Math.max(...closes);
    const span = Math.max(maxP - minP, maxP * 0.001 || 1e-8);
    const isUp = bars[bars.length - 1].close >= bars[0].open;
    const col = isUp ? '#40B66B' : '#FF5F52';
    const pts = bars
      .filter((_, i) => i % 2 === 0 || i === bars.length - 1)
      .map((b, i, arr) => {
        const x = (i / (arr.length - 1)) * 88 + 2;
        const y = 26 - ((b.close - minP) / span) * 22;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
    return `<svg width="92" height="30" viewBox="0 0 92 30" fill="none" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="${col}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  }

  const EXP_VOL_TFS = [
    { id: '1H', label: '1H volume', short: '1H vol', mul: 1 / 19.5 },
    { id: '1D', label: '1D volume', short: 'Volume', mul: 1 },
    { id: '1W', label: '1W volume', short: '1W vol', mul: 6.4 },
    { id: '1M', label: '1M volume', short: '1M vol', mul: 26.8 },
    { id: '1Y', label: '1Y volume', short: '1Y vol', mul: 294 },
    { id: 'ALL', label: 'All volume', short: 'All vol', mul: 610 },
  ];

  const EXP_CHECK_SVG = '<span class="exp-pop-check" aria-hidden="true"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></span>';

  function getExploreVolumeForTf(metrics, tf) {
    const entry = EXP_VOL_TFS.find((t) => t.id === tf) || EXP_VOL_TFS[1];
    return (metrics?.vol1d || 0) * entry.mul;
  }

  function getTrendingScore(sym, metrics) {
    const p = TOKEN_PROFILES[sym];
    const m = metrics || getTokenMetrics(sym);
    const stableDamp = p?.stable ? 0.12 : 1;
    const spotlightBoost = (sym === 'SOL' || sym === 'XMR' || sym === 'EVR' || sym === 'BTC' || sym === 'XRP') ? 16 : 0;
    return stableDamp * (Math.log10(Math.max(m.vol1d, 1000)) * 18 + Math.abs(m.pct1d) * 9 + spotlightBoost);
  }

  function getTrendingTokenList() {
    const nonStables = ORDERED_TOKEN_SYMS.filter((sym) => client.SUPERDEX_COMPLIANT_CATALOG[sym] && !TOKEN_PROFILES[sym]?.stable);
    let pool = nonStables;
    if (exploreChainFilter !== 'ALL') {
      const chainMatches = ORDERED_TOKEN_SYMS.filter((sym) => client.SUPERDEX_COMPLIANT_CATALOG[sym]?.chain === exploreChainFilter);
      if (chainMatches.length > 0) pool = chainMatches;
    }
    return [...pool]
      .sort((a, b) => getTrendingScore(b) - getTrendingScore(a))
      .slice(0, 10);
  }

  function renderUniDeltaHtml(pct, { neutralText = false } = {}) {
    const val = Number.isFinite(pct) ? pct : 0;
    if (Math.abs(val) < 0.005) {
      return `<span class="uni-tri flat">▲</span><span class="${neutralText ? '' : 'muted-text'}">0%</span>`;
    }
    const isUp = val >= 0;
    return `<span class="uni-tri ${isUp ? 'up' : 'down'}">${isUp ? '▲' : '▼'}</span><span>${Math.abs(val).toFixed(2)}%</span>`;
  }

  function renderTrendingAreaSparkline(sym) {
    const bars = buildTokenUsdSeries(sym, '1D');
    const sampled = bars.filter((_, i) => i % 3 === 0 || i === bars.length - 1);
    const closes = sampled.map((b) => b.close);
    const minP = Math.min(...closes);
    const maxP = Math.max(...closes);
    const span = Math.max(maxP - minP, maxP * 0.001 || 1e-8);
    const isUp = bars[bars.length - 1].close >= bars[0].open;
    const col = isUp ? '#40B66B' : '#FF5F52';
    const W = 68;
    const H = 38;
    const pts = sampled.map((b, i) => ({
      x: (i / Math.max(sampled.length - 1, 1)) * (W - 4) + 2,
      y: (H - 5) - ((b.close - minP) / span) * (H - 11),
    }));
    let lineD = `M${pts[0].x.toFixed(1)},${pts[0].y.toFixed(1)}`;
    for (let i = 1; i < pts.length; i++) {
      const prev = pts[i - 1];
      const cur = pts[i];
      const mx = ((prev.x + cur.x) / 2).toFixed(1);
      const my = ((prev.y + cur.y) / 2).toFixed(1);
      lineD += ` Q${prev.x.toFixed(1)},${prev.y.toFixed(1)} ${mx},${my}`;
    }
    const last = pts[pts.length - 1];
    lineD += ` L${last.x.toFixed(1)},${last.y.toFixed(1)}`;
    const areaD = `${lineD} L${last.x.toFixed(1)},${(H - 1).toFixed(1)} L${pts[0].x.toFixed(1)},${(H - 1).toFixed(1)} Z`;
    const gradId = `expTrGrad_${sym.replace(/[^a-zA-Z0-9_]/g, '')}`;
    return `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${col}" stop-opacity="0.22"/>
          <stop offset="100%" stop-color="${col}" stop-opacity="0.00"/>
        </linearGradient>
      </defs>
      <path d="${areaD}" fill="url(#${gradId})"/>
      <path d="${lineD}" fill="none" stroke="${col}" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>`;
  }

  function renderExploreTrending() {
    if (!el.expTrendingTrack) return;
    const prevScroll = el.expTrendingTrack.scrollLeft;
    const trendingSyms = getTrendingTokenList();
    el.expTrendingTrack.innerHTML = trendingSyms
      .map((sym) => {
        const meta = client.SUPERDEX_COMPLIANT_CATALOG[sym];
        const m = getTokenMetrics(sym);
        return `<button type="button" class="exp-trend-card" data-trend-sym="${sym}" role="listitem">
          ${Icons.renderTokenAvatar(sym, { size: 32, showChainBadge: true })}
          <span class="exp-trend-meta">
            <span class="exp-trend-name">${meta.name}</span>
            <span class="exp-trend-sub tabular">
              <span>${tickerOf(sym)}</span>
              <span class="exp-trend-delta" data-trend-pct="${sym}">${renderUniDeltaHtml(m.pct1d, { neutralText: true })}</span>
            </span>
          </span>
          <span class="exp-trend-spark" data-trend-spark="${sym}">${renderTrendingAreaSparkline(sym)}</span>
        </button>`;
      })
      .join('');
    el.expTrendingTrack.scrollLeft = prevScroll;
  }

  function renderExploreControlsAndPopovers() {
    const tfObj = EXP_VOL_TFS.find((t) => t.id === exploreVolTf) || EXP_VOL_TFS[1];
    if (el.expVolTfLabel) el.expVolTfLabel.textContent = tfObj.label;
    if (el.expVolPopover) {
      el.expVolPopover.innerHTML = EXP_VOL_TFS
        .map((t) => `<button type="button" class="exp-pop-item${t.id === exploreVolTf ? ' active' : ''}" data-pick-vol-tf="${t.id}" role="menuitem">
          <span>${t.label}</span>
          ${t.id === exploreVolTf ? EXP_CHECK_SVG : ''}
        </button>`)
        .join('');
    }
    if (el.expNetBtnIcon) {
      el.expNetBtnIcon.innerHTML = exploreChainFilter === 'ALL'
        ? Icons.renderAllNetworksIcon(18)
        : Icons.getChainSvg(exploreChainFilter, 18);
    }
    if (el.expNetBtnLabel) {
      if (exploreChainFilter === 'ALL') {
        el.expNetBtnLabel.textContent = '';
        el.expNetBtnLabel.classList.add('hidden');
      } else {
        el.expNetBtnLabel.textContent = Icons.CHAIN_NAMES[exploreChainFilter] || exploreChainFilter;
        el.expNetBtnLabel.classList.remove('hidden');
      }
    }
    if (el.expNetPopover) {
      const chains = ['ALL', ...client.SUPPORTED_CHAINS];
      el.expNetPopover.innerHTML = chains
        .map((c) => {
          const icon = c === 'ALL' ? Icons.renderAllNetworksIcon(18) : Icons.getChainSvg(c, 18);
          const label = c === 'ALL' ? 'All networks' : (Icons.CHAIN_NAMES[c] || c);
          const active = exploreChainFilter === c;
          return `<button type="button" class="exp-pop-item${active ? ' active' : ''}" data-pick-exp-chain="${c}" role="menuitem">
            <span class="exp-pop-item-left">${icon}<span>${label}</span></span>
            ${active ? EXP_CHECK_SVG : ''}
          </button>`;
        })
        .join('');
    }
    if (el.expVolAnchor) {
      el.expVolAnchor.classList.toggle('hidden', exploreMainTab === 'tx');
    }
    if (el.expCatStrip) {
      el.expCatStrip.classList.toggle('hidden', exploreMainTab !== 'tokens');
      el.expCatStrip.querySelectorAll('[data-exp-cat]').forEach((btn) => {
        const match = btn.dataset.expCat === exploreCategory;
        btn.classList.toggle('active', match);
        btn.setAttribute('aria-selected', match ? 'true' : 'false');
      });
    }
    if (el.expMainTabs) {
      el.expMainTabs.querySelectorAll('[data-exp-tab]').forEach((btn) => {
        const match = btn.dataset.expTab === exploreMainTab;
        btn.classList.toggle('active', match);
        btn.setAttribute('aria-selected', match ? 'true' : 'false');
      });
    }
    if (el.expSearchInput) {
      el.expSearchInput.placeholder = exploreMainTab === 'pools'
        ? 'Filter pools'
        : exploreMainTab === 'tx'
          ? 'Filter transactions'
          : 'Filter tokens';
    }
    if (el.expPanelTokens) {
      const sortLabels = { price: 'Price', '1h': '1H', '1d': '1D', fdv: 'FDV', vol: tfObj.short };
      const arrow = exploreSortAsc ? '↑' : '↓';
      el.expPanelTokens.querySelectorAll('[data-exp-sort]').forEach((btn) => {
        const key = btn.dataset.expSort;
        const isActive = exploreSortKey === key;
        btn.classList.toggle('active', isActive);
        btn.textContent = isActive ? `${arrow} ${sortLabels[key]}` : sortLabels[key];
      });
    }
  }

  function renderExplorePools(q) {
    if (!el.expPoolsBody) return;
    const rows = SANDBOX_CONFIG.pairs
      .map((pair) => {
        const { baseAsset, quoteAsset } = amounts.parsePair(pair);
        const bMeta = client.SUPERDEX_COMPLIANT_CATALOG[baseAsset];
        const qMeta = client.SUPERDEX_COMPLIANT_CATALOG[quoteAsset];
        const pool = engineState.pools[pair];
        const book = engineState.orderbooks[pair] || { bids: [], asks: [] };
        const tvlUsd = pool
          ? Number(amounts.formatAtomicToDecimal(pool.baseReserve, decOf(baseAsset))) * getUsdPrice(baseAsset)
            + Number(amounts.formatAtomicToDecimal(pool.quoteReserve, decOf(quoteAsset))) * getUsdPrice(quoteAsset)
          : 0;
        const volEntry = EXP_VOL_TFS.find((t) => t.id === exploreVolTf) || EXP_VOL_TFS[1];
        const volUsd = tvlUsd * 1.48 * volEntry.mul;
        const ordersCount = (book.bids?.length || 0) + (book.asks?.length || 0);
        return { pair, baseAsset, quoteAsset, bMeta, qMeta, tvlUsd, volUsd, ordersCount };
      })
      .filter((r) => {
        if (exploreChainFilter !== 'ALL' && r.bMeta?.chain !== exploreChainFilter && r.qMeta?.chain !== exploreChainFilter) {
          return false;
        }
        if (!q) return true;
        const hay = `${r.pair} ${tickerOf(r.baseAsset)}/${tickerOf(r.quoteAsset)} ${r.bMeta?.name || ''} ${r.qMeta?.name || ''} ${Icons.CHAIN_NAMES[r.bMeta?.chain] || ''} ${Icons.CHAIN_NAMES[r.qMeta?.chain] || ''}`.toLowerCase();
        return hay.includes(q);
      })
      .sort((a, b) => b.volUsd - a.volUsd);

    if (rows.length === 0) {
      el.expPoolsBody.innerHTML = `<div class="muted-text" style="padding:36px;text-align:center;font-size:14px;">No native L1 pools match your filter.</div>`;
      return;
    }

    el.expPoolsBody.innerHTML = rows
      .map((r, idx) => `<button type="button" class="exp-table-row exp-pool-cols is-clickable tabular" data-exp-pool="${r.pair}">
        <span class="exp-rank">${idx + 1}</span>
        <span class="exp-tok-cell">
          <span class="pair-dual-icons">${Icons.getAssetSvg(r.baseAsset, 26)}${Icons.getAssetSvg(r.quoteAsset, 26)}</span>
          <span class="exp-tok-stack">
            <span class="exp-tok-name">${tickerOf(r.baseAsset)} / ${tickerOf(r.quoteAsset)}</span>
            <span class="exp-tok-chain-sub">${r.bMeta?.name || r.baseAsset} · ${r.qMeta?.name || r.quoteAsset}</span>
          </span>
        </span>
        <span class="exp-pool-rail">${Icons.CHAIN_NAMES[r.bMeta?.chain] || r.bMeta?.chain} ↔ ${Icons.CHAIN_NAMES[r.qMeta?.chain] || r.qMeta?.chain}</span>
        <span><span class="exp-fee-pill">0.15%</span></span>
        <span class="r exp-price-val">${r.tvlUsd > 0 ? fmtCompactUsd(r.tvlUsd) : `<span class="amber-text">${fmtFiatZero(false)} JIT</span>`}</span>
        <span class="r muted-text">${r.volUsd > 0 ? fmtCompactUsd(r.volUsd) : '—'}</span>
        <span class="r muted-text">${r.ordersCount} resting</span>
      </button>`)
      .join('');
  }

  function renderExploreTransactions(q) {
    if (!el.expTxBody) return;
    const merged = [];
    for (const pair of SANDBOX_CONFIG.pairs) {
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const bMeta = client.SUPERDEX_COMPLIANT_CATALOG[baseAsset];
      const qMeta = client.SUPERDEX_COMPLIANT_CATALOG[quoteAsset];
      if (exploreChainFilter !== 'ALL' && bMeta?.chain !== exploreChainFilter && qMeta?.chain !== exploreChainFilter) {
        continue;
      }
      const list = currentMode === 'live'
      ? (liveTradesByPair[pair] || (liveTradesByPair[pair] = []))
      : getPairTrades(pair);
      for (const t of list.slice(0, 4)) {
        const isBuy = t.side === 'buy';
        const sellSym = isBuy ? quoteAsset : baseAsset;
        const buySym = isBuy ? baseAsset : quoteAsset;
        const sellAmt = isBuy ? t.totalStr : t.sizeStr;
        const buyAmt = isBuy ? t.sizeStr : t.totalStr;
        if (q) {
          const hay = `${sellSym} ${buySym} ${tickerOf(sellSym)} ${tickerOf(buySym)} ${bMeta?.name || ''} ${qMeta?.name || ''} ${t.wallet || ''}`.toLowerCase();
          if (!hay.includes(q)) continue;
        }
        merged.push({
          tsMs: t.tsMs || Date.now(),
          sellSym,
          buySym,
          sellAmt,
          buyAmt,
          usdStr: t.usdStr || '—',
          wallet: t.wallet || 'sdex_9f…a41c',
        });
      }
    }
    merged.sort((a, b) => b.tsMs - a.tsMs);
    const topRows = merged.slice(0, 24);

    if (topRows.length === 0) {
      el.expTxBody.innerHTML = `<div class="muted-text" style="padding:36px;text-align:center;font-size:14px;">No matching cross-chain swaps yet.</div>`;
      return;
    }

    el.expTxBody.innerHTML = topRows
      .map((r) => `<div class="exp-table-row exp-tx-cols tabular">
        <span class="muted-text" data-ts-ms="${r.tsMs}">${fmtRelAge(r.tsMs)}</span>
        <span class="exp-tx-type">Swap ${tickerOf(r.sellSym)} <span class="muted-text">for</span> ${tickerOf(r.buySym)}</span>
        <span class="r exp-price-val">${r.usdStr}</span>
        <span class="r">
          <button type="button" class="exp-tx-tok-btn" data-exp-open-token="${r.sellSym}">
            <span>${r.sellAmt} ${tickerOf(r.sellSym)}</span>
            ${Icons.getAssetSvg(r.sellSym, 18)}
          </button>
        </span>
        <span class="r">
          <button type="button" class="exp-tx-tok-btn" data-exp-open-token="${r.buySym}">
            <span>${r.buyAmt} ${tickerOf(r.buySym)}</span>
            ${Icons.getAssetSvg(r.buySym, 18)}
          </button>
        </span>
        <span class="r muted-text mono" style="font-size:12.5px;">${r.wallet}</span>
      </div>`)
      .join('');
  }

  function renderExploreDirectory() {
    if (!el.exploreDirectory) return;

    // 5-Column Open Borderless Protocol Summary KPIs
    let totalAmm = 0;
    let totalClob = 0;
    let totalVol = 0;
    for (const pair of SANDBOX_CONFIG.pairs) {
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const pool = engineState.pools[pair];
      if (pool) {
        const pTvl = Number(amounts.formatAtomicToDecimal(pool.baseReserve, decOf(baseAsset))) * getUsdPrice(baseAsset)
          + Number(amounts.formatAtomicToDecimal(pool.quoteReserve, decOf(quoteAsset))) * getUsdPrice(quoteAsset);
        totalAmm += pTvl;
        totalVol += pTvl * 1.48;
      }
      const book = engineState.orderbooks[pair];
      if (book) {
        for (const side of ['bids', 'asks']) {
          for (const o of book[side] || []) {
            totalClob += Number(amounts.formatAtomicToDecimal(o.remainingBase, decOf(baseAsset))) * getUsdPrice(baseAsset);
          }
        }
      }
    }
    const totalTvl = totalAmm + totalClob;
    const avgPct1d = ORDERED_TOKEN_SYMS
      .filter((s) => !TOKEN_PROFILES[s]?.stable)
      .reduce((acc, s, _, arr) => acc + getTokenMetrics(s).pct1d / arr.length, 0);
    const fmtKpiDelta = (baseDelta) => {
      const d = baseDelta + avgPct1d * 0.25;
      const isUp = d >= 0;
      return `<span class="uni-tri ${isUp ? 'up' : 'down'}">${isUp ? '▲' : '▼'}</span><span>${Math.abs(d).toFixed(2)}% today</span>`;
    };

    if (el.expKpiVol) el.expKpiVol.textContent = fmtBillionsUsd(totalVol);
    if (el.expKpiTvl) el.expKpiTvl.textContent = fmtBillionsUsd(totalTvl);
    if (el.expKpiClob) el.expKpiClob.textContent = fmtBillionsUsd(totalClob);
    if (el.expKpiAmm) el.expKpiAmm.textContent = fmtBillionsUsd(totalAmm);
    if (el.expKpiEvr) el.expKpiEvr.textContent = `${fmtAsset(engineState.treasuryBalances?.EVR || '0', 'EVR', 2)} EVR`;
    if (el.expKpiVolDelta) el.expKpiVolDelta.innerHTML = fmtKpiDelta(2.54);
    if (el.expKpiTvlDelta) el.expKpiTvlDelta.innerHTML = fmtKpiDelta(1.92);
    if (el.expKpiClobDelta) el.expKpiClobDelta.innerHTML = fmtKpiDelta(2.41);
    if (el.expKpiAmmDelta) el.expKpiAmmDelta.innerHTML = fmtKpiDelta(1.68);
    if (el.expLiveLabel) {
      el.expLiveLabel.textContent = `${currentMode === 'live' ? 'Quorum' : 'Live'} · BFT R#${engineState.lastRound}`;
    }

    renderExploreTrending();
    renderExploreControlsAndPopovers();

    if (el.expPanelTokens) el.expPanelTokens.classList.toggle('hidden', exploreMainTab !== 'tokens');
    if (el.expPanelPools) el.expPanelPools.classList.toggle('hidden', exploreMainTab !== 'pools');
    if (el.expPanelTx) el.expPanelTx.classList.toggle('hidden', exploreMainTab !== 'tx');

    const q = (el.expSearchInput?.value || '').trim().toLowerCase();
    if (exploreMainTab === 'pools') {
      renderExplorePools(q);
      return;
    }
    if (exploreMainTab === 'tx') {
      renderExploreTransactions(q);
      return;
    }

    const privacySyms = new Set(['XMR', 'ZEC', 'DASH', 'NIGHT', 'CC', 'EVR', 'XAH']);
    const metricEntries = ORDERED_TOKEN_SYMS
      .filter((sym) => {
        const meta = client.SUPERDEX_COMPLIANT_CATALOG[sym];
        const prof = TOKEN_PROFILES[sym];
        if (!meta) return false;
        if (exploreChainFilter !== 'ALL' && meta.chain !== exploreChainFilter) return false;
        if (exploreCategory === 'trending' && prof?.stable) return false;
        if (exploreCategory === 'l1' && prof?.stable) return false;
        if (exploreCategory === 'stables' && !prof?.stable) return false;
        if (exploreCategory === 'privacy' && !privacySyms.has(sym)) return false;
        if (!q) return true;
        const aliasText = Array.isArray(meta.aliases) ? meta.aliases.join(' ') : '';
        const hay = `${sym} ${tickerOf(sym)} ${meta.name} ${meta.chain} ${Icons.CHAIN_NAMES[meta.chain] || ''} ${aliasText}`.toLowerCase();
        return hay.includes(q);
      })
      .map((sym) => {
        const m = getTokenMetrics(sym);
        return {
          sym,
          meta: client.SUPERDEX_COMPLIANT_CATALOG[sym],
          m,
          volTf: getExploreVolumeForTf(m, exploreVolTf),
          trendScore: getTrendingScore(sym, m),
        };
      });

    let rows = metricEntries;
    if (exploreCategory === 'gainers') {
      const positives = rows.filter((r) => r.m.pct1d > 0);
      if (positives.length > 0) rows = positives;
    }

    const dir = exploreSortAsc ? 1 : -1;
    rows.sort((a, b) => {
      if (exploreSortKey === 'trending') return (a.trendScore - b.trendScore) * dir;
      if (exploreSortKey === 'price') return (a.m.px - b.m.px) * dir;
      if (exploreSortKey === '1h') return (a.m.pct1h - b.m.pct1h) * dir;
      if (exploreSortKey === '1d') return (a.m.pct1d - b.m.pct1d) * dir;
      if (exploreSortKey === 'fdv') return (a.m.fdv - b.m.fdv) * dir;
      return (a.volTf - b.volTf) * dir;
    });

    if (rows.length === 0) {
      el.expTokensBody.innerHTML = `<div class="muted-text" style="padding:36px;text-align:center;font-size:14px;">No native L1 tokens match your filter.</div>`;
      return;
    }

    el.expTokensBody.innerHTML = rows
      .map(({ sym, meta, m, volTf }, idx) => {
        const netName = Icons.CHAIN_NAMES[meta.chain] || meta.chain;
        const showChainSub = netName.toLowerCase() !== meta.name.toLowerCase();
        const pxStr = fmtTokenUsdPrice(m.px);
        const odoHtml = Array.from(pxStr).map((c) => `<span class="odo-char">${c}</span>`).join('');
        return `<button type="button" class="exp-table-row exp-tok-cols is-clickable tabular" data-exp-open-token="${sym}">
          <span class="exp-rank">${idx + 1}</span>
          <span class="exp-tok-cell">
            ${Icons.renderTokenAvatar(sym, { size: 36, showChainBadge: true })}
            <span class="exp-tok-stack">
              <span class="exp-tok-top">
                <span class="exp-tok-name">${meta.name}</span>
              </span>
              <span class="exp-tok-bot">
                <span class="exp-tok-sym">${tickerOf(sym)}</span>
                ${showChainSub ? `<span class="exp-tok-chain-sub">${netName}</span>` : ''}
              </span>
            </span>
          </span>
          <span class="r exp-price-val" data-exp-price="${sym}" data-odo-val="${pxStr}">${odoHtml}</span>
          <span class="r exp-pct-val" data-exp-1h="${sym}">${renderUniDeltaHtml(m.pct1h)}</span>
          <span class="r exp-pct-val" data-exp-1d="${sym}">${renderUniDeltaHtml(m.pct1d)}</span>
          <span class="r muted-text">${fmtBillionsUsd(m.fdv)}</span>
          <span class="r muted-text">${fmtCompactUsd(volTf)}</span>
          <span class="r exp-spark-cell">${renderTokenMiniSparkline(sym)}</span>
        </button>`;
      })
      .join('');
  }

  function updateExploreDirectoryPricesOnly() {
    if (!el.exploreDirectory || el.exploreDirectory.classList.contains('hidden')) return;
    if (el.expLiveLabel) {
      el.expLiveLabel.textContent = `${currentMode === 'live' ? 'Quorum' : 'Live'} · BFT R#${engineState.lastRound}`;
    }
    if (el.expKpiEvr) {
      el.expKpiEvr.textContent = `${fmtAsset(engineState.treasuryBalances?.EVR || '0', 'EVR', 2)} EVR`;
    }
    // Update Trending cards in-place without resetting horizontal scrollLeft
    if (el.expTrendingTrack) {
      el.expTrendingTrack.querySelectorAll('[data-trend-pct]').forEach((node) => {
        const sym = node.dataset.trendPct;
        const m = getTokenMetrics(sym);
        node.innerHTML = renderUniDeltaHtml(m.pct1d, { neutralText: true });
      });
      el.expTrendingTrack.querySelectorAll('[data-trend-spark]').forEach((node) => {
        const sym = node.dataset.trendSpark;
        node.innerHTML = renderTrendingAreaSparkline(sym);
      });
    }
    if (exploreMainTab === 'tx') {
      const q = (el.expSearchInput?.value || '').trim().toLowerCase();
      renderExploreTransactions(q);
      return;
    }
    if (exploreMainTab !== 'tokens') return;
    el.expTokensBody.querySelectorAll('[data-exp-price]').forEach((node) => {
      const sym = node.dataset.expPrice;
      const m = getTokenMetrics(sym);
      updateOdometerPrice(node, fmtTokenUsdPrice(m.px), tokenPriceDir[sym] || 0);
      const n1h = el.expTokensBody.querySelector(`[data-exp-1h="${sym}"]`);
      const n1d = el.expTokensBody.querySelector(`[data-exp-1d="${sym}"]`);
      if (n1h) n1h.innerHTML = renderUniDeltaHtml(m.pct1h);
      if (n1d) n1d.innerHTML = renderUniDeltaHtml(m.pct1d);
    });
  }

  function updateTokHeroFromSeries(sym, hoverIdx = null, animateOdo = false) {
    if (!lastTokChartSeries || !lastTokChartSeries.bars.length) return;
    const { bars, metric, tf } = lastTokChartSeries;
    const first = bars[0];
    const target = hoverIdx !== null && bars[hoverIdx] ? bars[hoverIdx] : bars[bars.length - 1];
    const tfLbl = (TF_CONFIG[tf] || TF_CONFIG['1D']).label;

    if (metric === 'volume' || metric === 'tvl') {
      const val = metric === 'volume' ? target.volume : target.tvl;
      const valStr = fmtCompactUsd(val);
      el.tokHeroPrice.dataset.odoVal = '';
      el.tokHeroPrice.textContent = valStr;
      el.tokHeroDelta.textContent = metric === 'volume' ? `Interval volume · ${tfLbl}` : `SuperDex pool TVL`;
      el.tokHeroDelta.className = 'tok-hero-delta tabular muted-text';
      el.tokHeroTime.textContent = target.fullTime;
      return;
    }

    const pxStr = fmtTokenUsdPrice(target.close);
    if (hoverIdx !== null) {
      el.tokHeroPrice.dataset.odoVal = '';
      el.tokHeroPrice.textContent = pxStr;
    } else if (animateOdo) {
      updateOdometerPrice(el.tokHeroPrice, pxStr, tokenPriceDir[sym] || 0);
    } else {
      updateOdometerPrice(el.tokHeroPrice, pxStr, 0);
    }

    const diffUsd = target.close - first.open;
    const diffPct = first.open > 0 ? (diffUsd / first.open) * 100 : 0;
    const isUp = diffUsd >= 0;
    const absUsdStr = Math.abs(diffUsd) >= 1
      ? `$${Math.abs(diffUsd).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
      : `$${Math.abs(diffUsd).toFixed(4)}`;
    const deltaStr = `${isUp ? '▲' : '▼'} ${absUsdStr} (${Math.abs(diffPct).toFixed(2)}%)`;

    el.tokHeroDelta.textContent = deltaStr;
    el.tokHeroDelta.className = `tok-hero-delta tabular ${isUp ? 'positive' : 'negative'}`;
    el.tokHeroTime.textContent = hoverIdx !== null ? target.fullTime : `Live · BFT R#${engineState.lastRound}`;
  }

  function renderTokenDetailChart(sym, hoverIdx = null, animateOdo = false) {
    const profile = TOKEN_PROFILES[sym] || TOKEN_PROFILES.SOL;
    const bars = buildTokenUsdSeries(sym, tokChartTf);

    const measuredW = el.tokChartStage ? el.tokChartStage.clientWidth : 0;
    const W = Math.max(300, Math.round(measuredW || 720));
    const H = 320;
    const padL = 8;
    const padR = 84;
    const padT = 22;
    const padB = 34;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const accent = profile.accent;

    lastTokChartSeries = { sym, tf: tokChartTf, metric: tokChartMetric, style: tokChartStyle, bars, W, padL, padR };

    // Hide Line/Candles toggle when viewing Volume or TVL (exact Uniswap behavior)
    if (el.tokStyleGroup) {
      el.tokStyleGroup.classList.toggle('hidden', tokChartMetric !== 'price');
    }

    updateTokHeroFromSeries(sym, hoverIdx, animateOdo);

    // Responsive X-axis ticks: 3 crisp ticks on mobile (<440px), 4 on tablet, 6 on desktop
    const tickIdxs = W < 440
      ? [0, Math.round((bars.length - 1) * 0.5), bars.length - 1]
      : W < 560
        ? [0, Math.round((bars.length - 1) * 0.33), Math.round((bars.length - 1) * 0.66), bars.length - 1]
        : [0, 9, 18, 27, 36, bars.length - 1];

    // Volume or TVL Bar Chart
    if (tokChartMetric === 'volume' || tokChartMetric === 'tvl') {
      const vals = bars.map((b) => (tokChartMetric === 'volume' ? b.volume : b.tvl));
      const maxV = Math.max(...vals, 1) * 1.12;
      const stepX = plotW / bars.length;
      const barW = Math.max(4, stepX * 0.64);
      const xOf = (i) => padL + (i + 0.5) * stepX;

      const yGrid = [0, 0.33, 0.66, 1].map((t) => {
        const y = padT + t * plotH;
        const v = maxV * (1 - t);
        return `<text class="chart-axis-lbl" x="${W - 4}" y="${(y + 4).toFixed(1)}" text-anchor="end">${fmtCompactUsd(v)}</text>`;
      }).join('');

      const barsSvg = bars.map((b, i) => {
        const v = tokChartMetric === 'volume' ? b.volume : b.tvl;
        const bh = Math.max(3, (v / maxV) * plotH);
        const y = padT + plotH - bh;
        const op = hoverIdx === null ? 0.72 : (hoverIdx === i ? 1.0 : 0.25);
        return `<rect x="${(xOf(i) - barW / 2).toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="2.5" fill="${accent}" fill-opacity="${op}"/>`;
      }).join('');

      const xTicks = tickIdxs.map((idx) => {
        const anchor = idx === 0 ? 'start' : idx === bars.length - 1 ? 'end' : 'middle';
        return `<text class="chart-axis-lbl" x="${xOf(idx).toFixed(1)}" y="${H - 9}" text-anchor="${anchor}">${bars[idx].label}</text>`;
      }).join('');

      el.tokChartStage.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${sym} ${tokChartMetric} chart">
        ${yGrid}
        ${barsSvg}
        ${xTicks}
      </svg>`;
      return;
    }

    // Price Candles Chart
    if (tokChartStyle === 'candles') {
      let minP = Math.min(...bars.map((b) => b.low));
      let maxP = Math.max(...bars.map((b) => b.high));
      const span = Math.max(maxP - minP, maxP * 0.004 || 1e-6);
      minP -= span * 0.1;
      maxP += span * 0.1;
      const stepX = plotW / bars.length;
      const bodyW = Math.max(3, stepX * 0.6);
      const xOf = (i) => padL + (i + 0.5) * stepX;
      const yOf = (v) => padT + ((maxP - v) / (maxP - minP)) * plotH;

      const yGrid = [0, 0.25, 0.5, 0.75, 1].map((t) => {
        const y = padT + t * plotH;
        const val = maxP - t * (maxP - minP);
        return `<text class="chart-axis-lbl" x="${W - 4}" y="${(y + 4).toFixed(1)}" text-anchor="end">${fmtTokenUsdPrice(val)}</text>`;
      }).join('');

      const candlesSvg = bars.map((b, i) => {
        const cx = xOf(i);
        const isBull = b.close >= b.open;
        const col = isBull ? '#40B66B' : '#FF5F52';
        const yTop = yOf(Math.max(b.open, b.close));
        const yBot = yOf(Math.min(b.open, b.close));
        const bh = Math.max(2, yBot - yTop);
        const dim = hoverIdx !== null && i > hoverIdx ? 0.32 : 0.94;
        return `
          <line x1="${cx.toFixed(1)}" y1="${yOf(b.high).toFixed(1)}" x2="${cx.toFixed(1)}" y2="${yOf(b.low).toFixed(1)}" stroke="${col}" stroke-opacity="${dim}" stroke-width="1.35"/>
          <rect x="${(cx - bodyW / 2).toFixed(1)}" y="${yTop.toFixed(1)}" width="${bodyW.toFixed(1)}" height="${bh.toFixed(1)}" rx="1.4" fill="${col}" fill-opacity="${dim}"/>
        `;
      }).join('');

      const xTicks = tickIdxs.map((idx) => {
        const anchor = idx === 0 ? 'start' : idx === bars.length - 1 ? 'end' : 'middle';
        return `<text class="chart-axis-lbl" x="${xOf(idx).toFixed(1)}" y="${H - 9}" text-anchor="${anchor}">${bars[idx].label}</text>`;
      }).join('');

      let hoverLine = '';
      if (hoverIdx !== null && bars[hoverIdx]) {
        const hx = xOf(hoverIdx);
        hoverLine = `<line x1="${hx.toFixed(1)}" y1="${padT}" x2="${hx.toFixed(1)}" y2="${padT + plotH}" stroke="rgba(155,155,155,0.45)" stroke-dasharray="3 3"/>`;
      }

      el.tokChartStage.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${sym} candlestick chart">
        ${yGrid}
        ${candlesSvg}
        ${hoverLine}
        ${xTicks}
      </svg>`;
      return;
    }

    // 1:1 Uniswap Token-Branded Line/Area Chart with Right-of-Cursor Dimming + Pulsing Live Dot
    const closes = bars.map((b) => b.close);
    let minP = Math.min(...closes);
    let maxP = Math.max(...closes);
    const span = Math.max(maxP - minP, maxP * 0.003 || 1e-6);
    minP -= span * 0.14;
    maxP += span * 0.14;

    const xOf = (i) => padL + (i / (bars.length - 1)) * plotW;
    const yOf = (v) => padT + ((maxP - v) / (maxP - minP)) * plotH;
    const pts = bars.map((b, i) => ({ x: xOf(i), y: yOf(b.close), bar: b }));

    let lineD = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
    for (let i = 1; i < pts.length - 1; i++) {
      const mx = ((pts[i].x + pts[i + 1].x) / 2).toFixed(1);
      const my = ((pts[i].y + pts[i + 1].y) / 2).toFixed(1);
      lineD += ` Q ${pts[i].x.toFixed(1)} ${pts[i].y.toFixed(1)}, ${mx} ${my}`;
    }
    const lastPt = pts[pts.length - 1];
    lineD += ` L ${lastPt.x.toFixed(1)} ${lastPt.y.toFixed(1)}`;
    const areaD = `${lineD} L ${lastPt.x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

    const yGrid = [0, 0.25, 0.5, 0.75, 1].map((t) => {
      const y = padT + t * plotH;
      const val = maxP - t * (maxP - minP);
      return `<text class="chart-axis-lbl" x="${W - 4}" y="${(y + 4).toFixed(1)}" text-anchor="end">${fmtTokenUsdPrice(val)}</text>`;
    }).join('');

    const xTicks = tickIdxs.map((idx) => {
      const anchor = idx === 0 ? 'start' : idx === bars.length - 1 ? 'end' : 'middle';
      return `<text class="chart-axis-lbl" x="${xOf(idx).toFixed(1)}" y="${H - 9}" text-anchor="${anchor}">${bars[idx].label}</text>`;
    }).join('');

    let curveMarkup = '';
    let overlay = '';
    if (hoverIdx !== null && pts[hoverIdx]) {
      const hp = pts[hoverIdx];
      curveMarkup = `
        <g clip-path="url(#tokClipLeft)">
          <path d="${areaD}" fill="url(#tokAreaGrad)"/>
          <path d="${lineD}" fill="none" stroke="${accent}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
        </g>
        <g clip-path="url(#tokClipRight)" opacity="0.30">
          <path d="${lineD}" fill="none" stroke="${accent}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </g>
      `;
      overlay = `
        <line x1="${hp.x.toFixed(1)}" y1="${padT}" x2="${hp.x.toFixed(1)}" y2="${padT + plotH}" stroke="rgba(155,155,155,0.45)" stroke-dasharray="3 3"/>
        <circle cx="${hp.x.toFixed(1)}" cy="${hp.y.toFixed(1)}" r="8" fill="${accent}" opacity="0.24"/>
        <circle cx="${hp.x.toFixed(1)}" cy="${hp.y.toFixed(1)}" r="4.5" fill="${accent}" stroke="var(--bg-ground)" stroke-width="2"/>
      `;
    } else {
      curveMarkup = `
        <path d="${areaD}" fill="url(#tokAreaGrad)"/>
        <path d="${lineD}" fill="none" stroke="${accent}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
      `;
      overlay = `
        <circle class="tok-live-svg-halo" cx="${lastPt.x.toFixed(1)}" cy="${lastPt.y.toFixed(1)}" r="5" fill="${accent}" opacity="0.45"/>
        <circle cx="${lastPt.x.toFixed(1)}" cy="${lastPt.y.toFixed(1)}" r="4" fill="${accent}" stroke="var(--bg-ground)" stroke-width="2"/>
      `;
    }

    const clipX = hoverIdx !== null && pts[hoverIdx] ? pts[hoverIdx].x.toFixed(1) : W;
    el.tokChartStage.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${sym} live price chart">
      <defs>
        <linearGradient id="tokAreaGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${accent}" stop-opacity="0.22"/>
          <stop offset="100%" stop-color="${accent}" stop-opacity="0.00"/>
        </linearGradient>
        <clipPath id="tokClipLeft"><rect x="0" y="0" width="${clipX}" height="${H}"/></clipPath>
        <clipPath id="tokClipRight"><rect x="${clipX}" y="0" width="${W}" height="${H}"/></clipPath>
      </defs>
      ${yGrid}
      ${curveMarkup}
      ${overlay}
      ${xTicks}
    </svg>`;
  }

  function renderTokenTransactions(sym) {
    if (!el.tokTxBody) return;
    const pairs = getPairsForToken(sym);
    const symT = tickerOf(sym);
    if (el.tokTxColSym) el.tokTxColSym.textContent = symT;

    const merged = [...(customTokenTrades[sym] || [])];
    for (const pair of pairs) {
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const list = currentMode === 'live'
      ? (liveTradesByPair[pair] || (liveTradesByPair[pair] = []))
      : getPairTrades(pair);
      for (const t of list) {
        const isBase = baseAsset === sym;
        const tokSide = isBase ? t.side : (t.side === 'buy' ? 'sell' : 'buy');
        const counterSym = isBase ? quoteAsset : baseAsset;
        const tokAmt = isBase ? t.sizeStr : t.totalStr;
        const counterAmt = isBase ? t.totalStr : t.sizeStr;
        merged.push({
          tsMs: t.tsMs || Date.now(),
          side: tokSide,
          usdStr: t.usdStr || '—',
          tokAmt,
          counterAmt,
          counterSym,
          wallet: t.wallet || 'sdex_9f…a41c',
        });
      }
    }
    merged.sort((a, b) => b.tsMs - a.tsMs);
    const filtered = merged.filter((r) => tokTxFilterSide === 'all' || r.side === tokTxFilterSide).slice(0, 14);

    if (filtered.length === 0) {
      el.tokTxBody.innerHTML = `<div class="muted-text" style="padding:24px;text-align:center;font-size:13.5px;">No matching transactions yet.</div>`;
      return;
    }

    el.tokTxBody.innerHTML = filtered
      .map((r) => `<div class="tok-table-row tok-tx-cols tabular">
        <span class="muted-text" data-ts-ms="${r.tsMs}">${fmtRelAge(r.tsMs)}</span>
        <span class="tok-tx-type ${r.side}">${r.side === 'buy' ? 'Buy' : 'Sell'}</span>
        <span class="r">${r.usdStr}</span>
        <span class="r mono">${r.tokAmt}</span>
        <span class="r">
          <button type="button" class="tok-counter-link" data-jump-token="${r.counterSym}" title="Open ${tickerOf(r.counterSym)} token page">
            <span>${r.counterAmt} ${tickerOf(r.counterSym)}</span>
            ${Icons.getAssetSvg(r.counterSym, 17)}
          </button>
        </span>
        <span class="r muted-text mono" style="font-size:12px;">${r.wallet}</span>
      </div>`)
      .join('');
  }

  function renderTokenPools(sym) {
    if (!el.tokPoolsBody) return;
    const pairs = getPairsForToken(sym);
    el.tokPoolsBody.innerHTML = pairs
      .map((pair, idx) => {
        const { baseAsset, quoteAsset } = amounts.parsePair(pair);
        const pool = engineState.pools[pair];
        const book = engineState.orderbooks[pair] || { bids: [], asks: [] };
        const ordersCount = (book.bids?.length || 0) + (book.asks?.length || 0);
        const tvlUsd = pool
          ? Number(amounts.formatAtomicToDecimal(pool.baseReserve, decOf(baseAsset))) * getUsdPrice(baseAsset)
            + Number(amounts.formatAtomicToDecimal(pool.quoteReserve, decOf(quoteAsset))) * getUsdPrice(quoteAsset)
          : 0;
        const vol1d = tvlUsd * 1.42;
        return `<button type="button" class="tok-table-row tok-pool-cols is-clickable tabular" data-tok-open-pair="${pair}">
          <span class="muted-text">${idx + 1}</span>
          <span class="pool-name-cell">
            <span class="pair-dual-icons">${Icons.getAssetSvg(baseAsset, 22)}${Icons.getAssetSvg(quoteAsset, 22)}</span>
            <span>${tickerOf(baseAsset)} / ${tickerOf(quoteAsset)}</span>
          </span>
          <span class="r">${tvlUsd > 0 ? fmtCompactUsd(tvlUsd) : `<span class="amber-text">${fmtFiatZero(false)} JIT</span>`}</span>
          <span class="r muted-text">${vol1d > 0 ? fmtCompactUsd(vol1d) : '—'}</span>
          <span class="r muted-text">${ordersCount} resting</span>
          <span class="r bull-text">0.15%</span>
        </button>`;
      })
      .join('');
  }

  function computeTokenWidgetQuote() {
    if (!tokSwapSell || !tokSwapBuy || tokSwapSell === tokSwapBuy) {
      return { ok: false, reason: 'select' };
    }
    const rawAmt = (el.tokSwapIn?.value || '').trim();
    if (!rawAmt || !/^\d+(\.\d+)?$/.test(rawAmt) || Number(rawAmt) <= 0) {
      return { ok: false, reason: 'amount' };
    }
    const amtIn = toAtomic(rawAmt, tokSwapSell);
    if (amtIn <= 0n) return { ok: false, reason: 'amount' };
    if (currentMode === 'live') {
      const rfq = computeJitRfqQuote(tokSwapSell, tokSwapBuy, amtIn);
      if (rfq.ok) return { ok: true, quote: rfq };
      return {
        ok: false,
        reason: rfq.quoteLoading ? 'loading' : 'error',
        loading: Boolean(rfq.quoteLoading),
        error: rfq.error || 'Executable solver quote required',
      };
    }
    const hybrid = computeHybridQuote(tokSwapSell, tokSwapBuy, amtIn, 1);
    if (hybrid.ok) return { ok: true, quote: hybrid };
    const rfq = computeJitRfqQuote(tokSwapSell, tokSwapBuy, amtIn);
    if (rfq.ok) return { ok: true, quote: { ...rfq, autoOverflowed: true } };
    return { ok: false, reason: 'error', error: rfq.error || 'No route available' };
  }

  function renderTokenSwapWidget(sym) {
    if (!el.exploreTokenDetail) return;

    // Render Sell Pill (token-accented "Select token ⌄" when null, else standard dark token pill)
    if (el.tokSellPcts) el.tokSellPcts.classList.toggle('hidden', !tokSwapSell);
    if (tokSwapSell) {
      el.btnTokPickSell.classList.remove('is-select');
      el.tokSellPillBody.innerHTML = `<span class="tok-pill-inner">${Icons.renderTokenAvatar(tokSwapSell, { size: 22, showChainBadge: false })}<span>${tickerOf(tokSwapSell)}</span></span>`;
      const sBal = orderbook.getBalance(engineState, traderIdentity.traderId, tokSwapSell);
      el.tokSellBal.textContent = `${fmtAsset(sBal, tokSwapSell, 4)} ${tickerOf(tokSwapSell)}`;
    } else {
      el.btnTokPickSell.classList.add('is-select');
      el.tokSellPillBody.textContent = 'Select token';
      el.tokSellBal.textContent = '';
    }

    // Render Buy Pill (pre-selected to current token)
    if (tokSwapBuy) {
      el.btnTokPickBuy.classList.remove('is-select');
      el.tokBuyPillBody.innerHTML = `<span class="tok-pill-inner">${Icons.renderTokenAvatar(tokSwapBuy, { size: 22, showChainBadge: false })}<span>${tickerOf(tokSwapBuy)}</span></span>`;
      const bBal = orderbook.getBalance(engineState, traderIdentity.traderId, tokSwapBuy);
      el.tokBuyBal.textContent = `${fmtAsset(bBal, tokSwapBuy, 4)} ${tickerOf(tokSwapBuy)}`;
    } else {
      el.btnTokPickBuy.classList.add('is-select');
      el.tokBuyPillBody.textContent = 'Select token';
      el.tokBuyBal.textContent = '';
    }

    const rawAmt = (el.tokSwapIn?.value || '').trim();
    if (tokSwapSell && /^\d+(\.\d+)?$/.test(rawAmt) && Number(rawAmt) > 0) {
      el.tokSellUsd.textContent = fmtUsd(toAtomic(rawAmt, tokSwapSell), tokSwapSell);
    } else {
      el.tokSellUsd.textContent = fmtFiatZero(false);
    }

    const qRes = computeTokenWidgetQuote();
    if (!qRes.ok) {
      const isLiveLoading = qRes.reason === 'loading';
      const isLiveUnavailable = currentMode === 'live' && qRes.reason === 'error';
      el.tokSwapOut.textContent = isLiveLoading ? '…' : (isLiveUnavailable ? '—' : '0');
      el.tokSwapOut.classList.add('is-empty');
      el.tokBuyUsd.textContent = (isLiveLoading || isLiveUnavailable) ? '—' : fmtFiatZero(false);
      el.tokDeltaTag.textContent = isLiveLoading ? 'Requesting Solver Quote...' : (isLiveUnavailable ? 'No Live Quote' : '');
      el.tokQuoteLine.classList.add('hidden');
      el.btnTokSwapCta.classList.add('is-tinted');
      el.btnTokSwapCta.classList.remove('is-ready');
      el.btnTokSwapCta.disabled = Boolean(isLiveLoading || isLiveUnavailable);
      el.btnTokSwapCta.textContent = qRes.reason === 'select'
        ? t('cta.selectToken', 'Select a token')
        : qRes.reason === 'amount'
          ? t('cta.enterAmount', 'Enter an amount')
          : (qRes.error || 'Unavailable');
      return;
    }

    const q = qRes.quote;
    el.tokSwapOut.textContent = fmtAsset(q.amountOut, tokSwapBuy, 6);
    el.tokSwapOut.classList.remove('is-empty');
    el.tokBuyUsd.textContent = fmtUsd(q.amountOut, tokSwapBuy);
    if (currentMode === 'live') {
      el.tokDeltaTag.textContent = q.isExecutableSolverQuote ? 'Executable Solver Quote' : 'Live Orderbook Indicative';
    } else {
      el.tokDeltaTag.textContent = q.isJitRfq ? '0-Prefund JIT' : 'Hybrid CLOB+AMM';
    }

    const inN = Number(amounts.formatAtomicToDecimal(q.amtIn, decOf(tokSwapSell)));
    const outN = Number(amounts.formatAtomicToDecimal(q.amountOut, decOf(tokSwapBuy)));
    const rate = inN > 0 ? outN / inN : 0;
    el.tokQuoteLine.innerHTML = `<span>1 ${tickerOf(tokSwapSell)} = ${fmtNumPrice(rate)} ${tickerOf(tokSwapBuy)}</span>`;
    el.tokQuoteLine.classList.remove('hidden');

    if (currentMode === 'live' && !q.isExecutableSolverQuote) {
      el.btnTokSwapCta.classList.add('is-tinted');
      el.btnTokSwapCta.classList.remove('is-ready');
      el.btnTokSwapCta.disabled = true;
      el.btnTokSwapCta.textContent = 'Executable solver quote required';
    } else {
      el.btnTokSwapCta.classList.remove('is-tinted');
      el.btnTokSwapCta.classList.add('is-ready');
      el.btnTokSwapCta.disabled = false;
      el.btnTokSwapCta.textContent = currentMode === 'live'
        ? 'Approve Executable Swap'
        : `Swap ${tickerOf(tokSwapSell)} for ${tickerOf(tokSwapBuy)}`;
    }
  }

  function handleTokenSwapExecute() {
    if (!activeTokenPage) return;
    if (!tokSwapSell) {
      openTokenModal('tok-sell');
      return;
    }
    if (!tokSwapBuy) {
      openTokenModal('tok-buy');
      return;
    }
    const qRes = computeTokenWidgetQuote();
    if (!qRes.ok || !qRes.quote) {
      el.tokSwapIn.focus();
      return;
    }
    const q = qRes.quote;
    if (currentMode === 'live') {
      if (!q.isExecutableSolverQuote || !q.solverQuote) {
        showFeedback(el.tokSwapFeedback, 'Executable solver quote required before approving live transactions.', true);
        return;
      }
      el.swapFromAsset.value = tokSwapSell;
      el.swapToAsset.value = tokSwapBuy;
      el.swapAmountIn.value = (el.tokSwapIn?.value || '').trim();
      setWorkspaceView('trade');
      renderSwapPanel();
      handleExecuteSwap();
      return;
    }
    const fromBal = orderbook.getBalance(engineState, traderIdentity.traderId, q.fromAsset);
    if (currentMode === 'sandbox' && fromBal < q.amtIn) {
      showFeedback(el.tokSwapFeedback, `Insufficient ${tickerOf(q.fromAsset)} balance in sandbox wallet.`, true);
      return;
    }

    traderNonce += 1;
    const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[q.toAsset];
    const signed = client.signSuperDexAction(
      {
        action: q.isJitRfq ? 'create_rfq_intent' : 'swap',
        trader: traderIdentity.traderId,
        nonce: traderNonce,
        inputAsset: q.fromAsset,
        outputAsset: q.toAsset,
        amountIn: q.amtIn.toString(),
        minOut: q.minOut.toString(),
        destChain: toMeta.chain,
      },
      traderIdentity.secretKeyHex
    );
    if (!client.verifySuperDexAction(signed)) {
      showFeedback(el.tokSwapFeedback, 'Ed25519 signature verification failed.', true);
      return;
    }

    engineState.lastRound += 1;
    let outAmt = q.amountOut;
    if (q.isJitRfq) {
      orderbook.debitBalance(engineState, traderIdentity.traderId, q.fromAsset, q.amtIn);
      orderbook.creditBalance(engineState, traderIdentity.traderId, q.toAsset, q.amountOut);
    } else {
      const exec = matcher.executeMultiHopSwap(engineState, SANDBOX_CONFIG, {
        trader: traderIdentity.traderId,
        inputAsset: q.fromAsset,
        outputAsset: q.toAsset,
        amountIn: q.amtIn,
        minOut: q.minOut,
        useBalance: true,
        maxHops: SANDBOX_CONFIG.maxSwapHops,
      });
      if (!exec.ok) {
        showFeedback(el.tokSwapFeedback, `Swap reverted: ${exec.error}`, true);
        return;
      }
      outAmt = exec.amountOut;
    }
    engineState.treasuryBalances.EVR = (BigInt(engineState.treasuryBalances.EVR || '0') + toAtomic('0.18', 'EVR')).toString();
    recomputeVaultTotals(engineState);
    deriveLiveUsdPrices(engineState);

    const directPair = SANDBOX_CONFIG.pairs.find(
      (p) => p === `${q.fromAsset}/${q.toAsset}` || p === `${q.toAsset}/${q.fromAsset}`
    );
    const traderShort = shortenAddr(traderIdentity.traderId, 6, 4);
    const inNumVal = Number(amounts.formatAtomicToDecimal(q.amtIn, decOf(q.fromAsset)));
    const outNumVal = Number(amounts.formatAtomicToDecimal(outAmt, decOf(q.toAsset)));
    if (directPair) {
      const { baseAsset, quoteAsset } = amounts.parsePair(directPair);
      const isSellBase = q.fromAsset === baseAsset;
      const baseN = isSellBase ? inNumVal : outNumVal;
      const quoteN = isSellBase ? outNumVal : inNumVal;
      if (baseN > 0) {
        recordPairTrade(directPair, {
          side: isSellBase ? 'sell' : 'buy',
          priceNum: quoteN / baseN,
          sizeStr: fmtCompactNum(baseN),
          totalStr: fmtCompactNum(quoteN),
          route: q.isJitRfq ? 'JIT RFQ' : 'Hybrid',
          wallet: traderShort,
        });
      }
    } else {
      // Multi-hop or direct cross-asset swap: record exact counter-asset on both tokens' feeds
      const tsMs = Date.now();
      const usdVal = inNumVal * getUsdPrice(q.fromAsset);
      const usdStr = usdVal > 0 ? fmtCompactUsd(usdVal) : `${curInfo().sym}—`;
      const pushTokTx = (symKey, entry) => {
        if (!customTokenTrades[symKey]) customTokenTrades[symKey] = [];
        customTokenTrades[symKey].unshift(entry);
        if (customTokenTrades[symKey].length > 20) customTokenTrades[symKey].pop();
      };
      pushTokTx(q.toAsset, {
        tsMs, side: 'buy', usdStr,
        tokAmt: fmtCompactNum(outNumVal),
        counterAmt: fmtCompactNum(inNumVal),
        counterSym: q.fromAsset,
        wallet: traderShort,
      });
      pushTokTx(q.fromAsset, {
        tsMs, side: 'sell', usdStr,
        tokAmt: fmtCompactNum(inNumVal),
        counterAmt: fmtCompactNum(outNumVal),
        counterSym: q.toAsset,
        wallet: traderShort,
      });
    }

    const inStr = fmtAsset(q.amtIn, q.fromAsset, 4);
    const outStr = fmtAsset(outAmt, q.toAsset, 6);
    el.tokSwapIn.value = '';
    showFeedback(el.tokSwapFeedback, `Settled R#${engineState.lastRound}: ${inStr} ${tickerOf(q.fromAsset)} → ${outStr} ${tickerOf(q.toAsset)}`);
    showToast(`Swapped ${inStr} ${tickerOf(q.fromAsset)} for ${outStr} ${tickerOf(q.toAsset)}`);
    pushTapeEvent({
      kind: q.isJitRfq ? 'rfq' : 'swap',
      round: engineState.lastRound,
      title: `SWAP ${inStr} ${tickerOf(q.fromAsset)} → ${outStr} ${tickerOf(q.toAsset)}`,
      detail: `${q.isJitRfq ? '0-Prefund JIT' : q.route.map(tickerOf).join(' → ')} · token page`,
      sig: signed.signatureHex,
    });
    renderTopTelemetry();
    renderTokenDetailPage(activeTokenPage, { animateOdo: true });
  }

  function renderTokenDetailPage(sym, { animateOdo = false } = {}) {
    if (!sym || !TOKEN_PROFILES[sym] || !el.exploreTokenDetail) return;
    const meta = client.SUPERDEX_COMPLIANT_CATALOG[sym];
    const m = getTokenMetrics(sym);
    const p = m.profile;
    const symT = tickerOf(sym);

    // Inject per-token dynamic accent variables on single-coin view + mobile sticky Buy bar
    el.exploreTokenDetail.style.setProperty('--tok-accent', p.accent);
    el.exploreTokenDetail.style.setProperty('--tok-rgb', p.rgb);
    el.exploreTokenDetail.style.setProperty('--tok-accent-ink', p.ink);
    if (el.tokMobileBuyBar) {
      el.tokMobileBuyBar.style.setProperty('--tok-accent', p.accent);
      el.tokMobileBuyBar.style.setProperty('--tok-accent-ink', p.ink);
    }

    // Breadcrumb & Header
    el.tokBcSym.textContent = symT;
    el.tokHeaderAvatar.innerHTML = Icons.renderTokenAvatar(sym, { size: 42, showChainBadge: true });
    el.tokHeaderName.textContent = meta.name;
    el.tokHeaderSym.textContent = symT;
    syncTokMobileChartDropdowns();

    // Interactive Chart + Hero Odometer
    renderTokenDetailChart(sym, tokChartHoverIdx, animateOdo);

    // 4-Column Borderless Stats
    el.tokStatTvl.textContent = m.tvlUsd > 0 ? fmtCompactUsd(m.tvlUsd) : `${fmtFiatZero(false)} (JIT)`;
    el.tokStatMcap.textContent = fmtBillionsUsd(m.mcap);
    el.tokStatFdv.textContent = fmtBillionsUsd(m.fdv);
    el.tokStatHigh.textContent = fmtTokenUsdPrice(m.ath);

    // 1D Volume + Bought / Sold Split Bar
    el.tokVol1d.textContent = fmtFullFiat(m.vol1d);
    el.tokVolBuyBar.style.width = `${m.buyPct}%`;
    el.tokVolSellBar.style.width = `${100 - m.buyPct}%`;
    el.tokVolBought.textContent = `${fmtCompactUsd(m.boughtUsd)} bought · ${m.buyTxns.toLocaleString()} txns`;
    el.tokVolSold.textContent = `${fmtCompactUsd(m.soldUsd)} sold · ${m.sellTxns.toLocaleString()} txns`;

    // About + Exact 3 Uniswap Icon+Label Pills (Explorer, Website, Twitter)
    el.tokAboutDesc.textContent = p.about;
    const explorerSvg = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11.5" cy="11.5" r="8"/><circle cx="11.5" cy="11.5" r="3"/><path d="m14 14 4.5 4.5"/></svg>';
    const globeSvg = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><ellipse cx="12" cy="12" rx="4.2" ry="9.5"/><path d="M2.8 12h18.4"/></svg>';
    const xSvg = '<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>';
    el.tokAboutLinks.innerHTML = `
      <a class="tok-about-pill" href="${p.explorerUrl}" target="_blank" rel="noopener noreferrer">${explorerSvg}<span>${p.explorerLabel}</span></a>
      <a class="tok-about-pill" href="${p.siteUrl}" target="_blank" rel="noopener noreferrer">${globeSvg}<span>Website</span></a>
      <a class="tok-about-pill" href="${p.twitterUrl || p.siteUrl}" target="_blank" rel="noopener noreferrer">${xSvg}<span>Twitter</span></a>
    `;

    // Lower Tabs: Transactions & Pools
    renderTokenTransactions(sym);
    renderTokenPools(sym);
    renderTokenSwapWidget(sym);
    renderTokenFlywheelCard(sym);
  }

  const TOK_METRIC_OPTS = [
    { id: 'price', label: 'Price' },
    { id: 'volume', label: 'Volume' },
    { id: 'tvl', label: 'TVL' },
  ];
  const TOK_TF_OPTS = [
    { id: '1H', label: '1H' },
    { id: '1D', label: '1D' },
    { id: '1W', label: '1W' },
    { id: '1M', label: '1M' },
    { id: '1Y', label: '1Y' },
    { id: 'ALL', label: 'All' },
  ];

  function syncTokMobileChartDropdowns() {
    const mObj = TOK_METRIC_OPTS.find((x) => x.id === tokChartMetric) || TOK_METRIC_OPTS[0];
    const tfObj = TOK_TF_OPTS.find((x) => x.id === tokChartTf) || TOK_TF_OPTS[1];
    if (el.tokMetricDdLabel) el.tokMetricDdLabel.textContent = mObj.label;
    if (el.tokTfDdLabel) el.tokTfDdLabel.textContent = tfObj.label;
    if (el.tokMetricDdPop) {
      el.tokMetricDdPop.innerHTML = TOK_METRIC_OPTS
        .map((opt) => `<button type="button" class="exp-pop-item${opt.id === tokChartMetric ? ' active' : ''}" data-pick-tok-metric="${opt.id}" role="menuitem">
          <span>${opt.label}</span>
          ${opt.id === tokChartMetric ? EXP_CHECK_SVG : ''}
        </button>`)
        .join('');
    }
    if (el.tokTfDdPop) {
      el.tokTfDdPop.innerHTML = TOK_TF_OPTS
        .map((opt) => `<button type="button" class="exp-pop-item${opt.id === tokChartTf ? ' active' : ''}" data-pick-tok-tf="${opt.id}" role="menuitem">
          <span>${opt.label}</span>
          ${opt.id === tokChartTf ? EXP_CHECK_SVG : ''}
        </button>`)
        .join('');
    }
  }

  function syncMobileTokenBuyBar() {
    const onTokenDetail = activeView === 'explore' && Boolean(activeTokenPage);
    if (el.tokMobileBuyBar) {
      el.tokMobileBuyBar.classList.toggle('hidden', !onTokenDetail);
    }
  }

  function openExploreDirectory({ pushHash = true } = {}) {
    activeTokenPage = null;
    tokChartHoverIdx = null;
    el.exploreDirectory.classList.remove('hidden');
    el.exploreTokenDetail.classList.add('hidden');
    syncMobileTokenBuyBar();
    setWorkspaceView('explore', { skipHash: true });
    if (pushHash && window.location.hash !== '#/explore') {
      window.location.hash = '#/explore';
    }
    renderExploreDirectory();
  }

  function openTokenPage(sym, { pushHash = true } = {}) {
    const resolved = TOKEN_PROFILES[sym] ? sym : 'SOL';
    const switchedToken = activeTokenPage !== resolved;
    activeTokenPage = resolved;
    tokChartHoverIdx = null;
    if (switchedToken) {
      tokChartTf = '1D';
      tokChartStyle = 'line';
      tokChartMetric = 'price';
      tokLowerTab = 'tx';
      tokTxFilterSide = 'all';
      tokSwapTab = 'swap';
      tokSwapSell = null;
      tokSwapBuy = resolved;
      if (el.tokSwapIn) el.tokSwapIn.value = '';
      if (el.tokSwapFeedback) el.tokSwapFeedback.classList.add('hidden');
      if (el.tokHeroPrice) el.tokHeroPrice.dataset.odoVal = '';

      el.tokTfGroup.querySelectorAll('[data-tok-tf]').forEach((b) => b.classList.toggle('active', b.dataset.tokTf === '1D'));
      el.tokStyleGroup.querySelectorAll('[data-tok-style]').forEach((b) => b.classList.toggle('active', b.dataset.tokStyle === 'line'));
      el.tokMetricGroup.querySelectorAll('[data-tok-metric]').forEach((b) => b.classList.toggle('active', b.dataset.tokMetric === 'price'));
      el.tokLowerTabs.querySelectorAll('[data-tok-tab]').forEach((b) => {
        const m = b.dataset.tokTab === 'tx';
        b.classList.toggle('active', m);
        b.setAttribute('aria-selected', m ? 'true' : 'false');
      });
      el.tokPanelTx.classList.add('active');
      el.tokPanelPools.classList.remove('active');
      el.tokTxFilter.classList.remove('hidden');
      el.tokTxFilter.querySelectorAll('[data-tx-filter]').forEach((b) => b.classList.toggle('active', b.dataset.txFilter === 'all'));
      el.tokSwapTabs.querySelectorAll('[data-tok-swap-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tokSwapTab === 'swap'));
    }

    el.exploreDirectory.classList.add('hidden');
    el.exploreTokenDetail.classList.remove('hidden');
    setWorkspaceView('explore', { skipHash: true });
    const targetHash = tokenRouteOf(resolved);
    if (pushHash && window.location.hash !== targetHash) {
      window.location.hash = targetHash;
    }
    renderTokenDetailPage(resolved, { animateOdo: false });
    requestAnimationFrame(() => {
      if (activeTokenPage === resolved) renderTokenDetailChart(resolved, tokChartHoverIdx, false);
    });
    window.scrollTo({ top: 0, behavior: 'auto' });
    syncMobileTokenBuyBar();
  }

  function syncFromHash() {
    const route = parseHashRoute();
    if (route.view === 'explore') {
      if (route.tokenSym) openTokenPage(route.tokenSym, { pushHash: false });
      else openExploreDirectory({ pushHash: false });
    } else {
      activeTokenPage = null;
      setWorkspaceView(route.view, { skipHash: true });
    }
  }

  // -------------------------------------------------------------------------
  // Sovereign Live Price / BFT Round Ticker (2.6s) + 1s Relative Age Ticker
  // -------------------------------------------------------------------------
  async function runLiveHeartbeatTick() {
    if (document.hidden || isAnimatingExec || !engineState) return;
    liveTickSeq += 1;

    // Live Quorum Mode: poll readonly validator cluster when connected (never run synthetic sandbox ticks in Live Mode)
    if (currentMode === 'live') {
      if (!liveClient) return;
      try {
        const statusRes = await liveClient.queryReadQuorum({ type: 'status' });
        if (statusRes.quorumMet && statusRes.value?.lastRound) {
          engineState.lastRound = statusRes.value.lastRound;
          renderTopTelemetry();
          if (activeView === 'explore') {
            if (activeTokenPage && tokChartHoverIdx === null) renderTokenDetailPage(activeTokenPage, { animateOdo: true });
            else if (!activeTokenPage) updateExploreDirectoryPricesOnly();
          }
        }
      } catch {
        // Non-fatal network hiccup; keep last agreed quorum state
      }
      return;
    }

    // Sandbox Mode: execute 2 genuine pure-BigInt AMM micro-orderflow swaps on-cluster
    const candidatePairs = [];
    if (activeView === 'explore' && activeTokenPage) {
      const tp = getPairsForToken(activeTokenPage).filter((p) => engineState.pools[p]);
      if (tp.length) candidatePairs.push(tp[liveTickSeq % tp.length]);
    } else if (activeView === 'book' && engineState.pools[selectedPair]) {
      candidatePairs.push(selectedPair);
    }

    const availablePairs = SANDBOX_CONFIG.pairs.filter((p) => engineState.pools[p]);
    if (availablePairs.length > 0) {
      const rotPair = availablePairs[(liveTickSeq * 5) % availablePairs.length];
      if (!candidatePairs.includes(rotPair)) candidatePairs.push(rotPair);
      if (candidatePairs.length < 2) {
        const rot2 = availablePairs[(liveTickSeq * 7 + 3) % availablePairs.length];
        if (!candidatePairs.includes(rot2)) candidatePairs.push(rot2);
      }
    }

    const tickPrng = makePrng(hashSeed(`tick::${engineState.lastRound}::${liveTickSeq}`));
    const wallets = ['sdex_9f…a41c', 'sdex_4b…8e2d', 'sdex_71…c09f', 'sdex_2e…55ab', 'sdex_c8…31ef'];
    let anyMoved = false;

    for (const pair of candidatePairs) {
      const pool = engineState.pools[pair];
      if (!pool || BigInt(pool.baseReserve) <= 0n || BigInt(pool.quoteReserve) <= 0n) continue;
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const seedSpot = (SEED_USD_PRICES[baseAsset] || 1) / (SEED_USD_PRICES[quoteAsset] || 1);
      const curSpot = priceScaledToNum((BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve), pair);
      const ratio = seedSpot > 0 ? curSpot / seedSpot : 1;

      // Mean-revert tightly inside ±0.6% around live CoinMarketCap price with realistic micro-trades
      let buyBase = tickPrng() > 0.48;
      if (ratio > 1.006) buyBase = false;
      else if (ratio < 0.994) buyBase = true;

      const inAsset = buyBase ? quoteAsset : baseAsset;
      const inReserve = BigInt(buyBase ? pool.quoteReserve : pool.baseReserve);
      const bpsSize = BigInt(Math.round(4 + tickPrng() * 10)); // 0.04% - 0.14% of pool side
      const dx = (inReserve * bpsSize) / 10000n;
      if (dx <= 0n) continue;

      const res = amm.applyAmmSwap(engineState, pair, inAsset, dx, SANDBOX_CONFIG);
      if (res && res.amountOut > 0n) {
        anyMoved = true;
        const baseN = Number(amounts.formatAtomicToDecimal(buyBase ? res.amountOut : dx, decOf(baseAsset)));
        const quoteN = Number(amounts.formatAtomicToDecimal(buyBase ? dx : res.amountOut, decOf(quoteAsset)));
        if (baseN > 0) {
          recordPairTrade(pair, {
            side: buyBase ? 'buy' : 'sell',
            priceNum: quoteN / baseN,
            sizeStr: fmtCompactNum(baseN),
            totalStr: fmtCompactNum(quoteN),
            route: tickPrng() > 0.45 ? 'Hybrid' : 'AMM',
            wallet: wallets[Math.floor(tickPrng() * wallets.length)],
          });
        }
      }
    }

    if (!anyMoved) return;
    engineState.lastRound += 1;
    engineState.treasuryBalances.EVR = (BigInt(engineState.treasuryBalances.EVR || '0') + toAtomic('0.02', 'EVR')).toString();
    deriveLiveUsdPrices(engineState);
    renderTopTelemetry();

    // Update visible view surgically without interrupting typing or hover crosshair scrub
    if (activeView === 'explore') {
      if (activeTokenPage) {
        if (tokChartHoverIdx === null) {
          renderTokenDetailChart(activeTokenPage, null, true);
        }
        const mLive = getTokenMetrics(activeTokenPage);
        el.tokStatTvl.textContent = mLive.tvlUsd > 0 ? fmtCompactUsd(mLive.tvlUsd) : `${fmtFiatZero(false)} (JIT)`;
        el.tokStatMcap.textContent = fmtBillionsUsd(mLive.mcap);
        el.tokStatFdv.textContent = fmtBillionsUsd(mLive.fdv);
        el.tokStatHigh.textContent = fmtTokenUsdPrice(mLive.ath);
        el.tokVol1d.textContent = fmtFullFiat(mLive.vol1d);
        renderTokenTransactions(activeTokenPage);
        if (tokLowerTab === 'pools') renderTokenPools(activeTokenPage);
        if (document.activeElement !== el.tokSwapIn) renderTokenSwapWidget(activeTokenPage);
      } else {
        updateExploreDirectoryPricesOnly();
      }
    } else if (activeView === 'trade') {
      // Smoothly update Home Bento Card 1 live coin prices & Floating Orb live 1D deltas in-place
      if (el.landingLiveMarkets) {
        BENTO_HERO_TOKENS.forEach((item) => {
          const m = getTokenMetrics(item.sym);
          const pNode = el.landingLiveMarkets.querySelector(`[data-bento-price="${item.sym}"]`);
          const dNode = el.landingLiveMarkets.querySelector(`[data-bento-delta="${item.sym}"]`);
          const dir = (liveTickSeq % 2 === 0 ? 1 : -1) * (m.pct1d >= 0 ? 1 : -1);
          if (pNode) updateOdometerPrice(pNode, fmtTokenUsdPrice(m.px), dir);
          if (dNode) {
            const pct = Number.isFinite(m.pct1d) ? m.pct1d : 0;
            dNode.className = `bento-tok-delta ${Math.abs(pct) < 0.005 ? 'muted-text' : (pct >= 0 ? 'bull-text' : 'bear-text')}`;
            dNode.innerHTML = renderUniDeltaHtml(pct);
          }
        });
      }
      if (el.floatingOrbs) {
        el.floatingOrbs.querySelectorAll('[data-orb-price]').forEach((node) => {
          const sym = node.dataset.orbPrice;
          node.textContent = fmtTokenUsdPrice(getUsdPrice(sym));
        });
        el.floatingOrbs.querySelectorAll('[data-orb-delta]').forEach((node) => {
          const sym = node.dataset.orbDelta;
          node.innerHTML = renderUniDeltaHtml(getTokenMetrics(sym).pct1d);
        });
      }
    } else if (activeView === 'book' && activeChartHoverIdx === null) {
      const pair = selectedPair;
      const pool = engineState.pools[pair];
      const book = engineState.orderbooks[pair] || { bids: [], asks: [] };
      renderProChart(pair, book, pool, null);
      if (lowerBookTab === 'trades') renderRecentTrades(pair);
      else if (lowerBookTab === 'pools') renderAllPoolsTable();
    }
  }

  function startLiveTicker() {
    if (liveTickTimer) clearInterval(liveTickTimer);
    liveTickTimer = setInterval(runLiveHeartbeatTick, 2600);
  }

  function startAgeTicker() {
    if (ageTickTimer) clearInterval(ageTickTimer);
    ageTickTimer = setInterval(() => {
      if (document.hidden) return;
      document.querySelectorAll('[data-ts-ms]').forEach((node) => {
        const ts = Number(node.dataset.tsMs);
        if (Number.isFinite(ts) && ts > 0) node.textContent = fmtRelAge(ts);
      });
    }, 1000);
  }

  function renderAll() {
    deriveLiveUsdPrices(engineState);
    renderTopTelemetry();
    renderSwapPanel();
    renderLandingLiveMarkets();
    syncFloatingOrbPrices();
    renderBentoVisuals();
    renderOrderbookPanel();
    renderVaultMatrix();
    renderTape();
    if (activeView === 'explore') {
      if (activeTokenPage) renderTokenDetailPage(activeTokenPage, { animateOdo: false });
      else renderExploreDirectory();
    }
  }

  // -------------------------------------------------------------------------
  // Execution Handlers (Swap, Limit, Stream, Cancel, Live Quorum)
  // -------------------------------------------------------------------------
  async function handleExecuteSwap() {
    if (isAnimatingExec) return;
    if (activeExecTab === 'limit') {
      await handleInlineLimitOrder();
      return;
    }

    const matrix = computeRouteMatrix();
    if (!matrix.ok || !matrix.activeQuote) {
      if (!matrix.empty) showFeedback(el.swapFeedback, `Swap rejected: ${matrix.error}`, true);
      return;
    }
    const quote = matrix.activeQuote;
    const wantActivateXah = Boolean(el.chkXahRemit && el.chkXahRemit.checked && quote.toAsset === 'EVR');

    if (currentMode === 'live' && quote.isJitRfq) {
      const preCheck = quote.isExecutableSolverQuote && quote.solverQuote
        ? verifySolverQuoteInRam(quote.solverQuote, {
            fromAsset: quote.fromAsset,
            toAsset: quote.toAsset,
            amtInStr: quote.amtIn.toString(),
            wantActivateXah,
            minRemainingTtlMs: 3000,
          })
        : { ok: false, error: 'executable_solver_quote_required' };
      if (!preCheck.ok) {
        scheduleExecutableQuoteFetch(quote.fromAsset, quote.toAsset, quote.amtIn, { immediate: true });
        showFeedback(
          el.swapFeedback,
          `Executable solver quote required or expired (${preCheck.error}) — fetching a fresh Ed25519-signed solver quote before transaction approval.`,
          true
        );
        return;
      }
    }

    const fromBal = orderbook.getBalance(engineState, traderIdentity.traderId, quote.fromAsset);
    if (currentMode === 'sandbox' && fromBal < quote.amtIn) {
      showFeedback(el.swapFeedback, `Insufficient ${tickerOf(quote.fromAsset)} balance in sandbox wallet.`, true);
      return;
    }

    traderNonce += 1;
    const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[quote.toAsset];
    const destAddr = (el.depositDestAddr.value || '').trim() || SAMPLE_DEST_ADDRESSES[toMeta.chain];
    const actionPayload = quote.isJitRfq
      ? {
          action: 'create_rfq_intent',
          trader: traderIdentity.traderId,
          nonce: traderNonce,
          inputAsset: quote.fromAsset,
          amountIn: quote.amtIn.toString(),
          outputAsset: quote.toAsset,
          destChain: toMeta.chain,
          destAddr,
          minAmountOut: (quote.minOut > 0n ? quote.minOut : 1n).toString(),
          activateXahAccount: wantActivateXah,
          ...(quote.solverQuote ? { solverQuote: quote.solverQuote } : {}),
        }
      : {
          action: 'swap',
          trader: traderIdentity.traderId,
          nonce: traderNonce,
          inputAsset: quote.fromAsset,
          outputAsset: quote.toAsset,
          amountIn: quote.amtIn.toString(),
          minOut: quote.minOut.toString(),
          slices: quote.slices,
          ...(quote.minOut > 0n && quote.slices <= 1
            ? {
                allowRfqFallback: true,
                destChain: toMeta.chain,
                destAddr,
                ...(quote.solverQuote ? { solverQuote: quote.solverQuote } : {}),
              }
            : {}),
        };

    const signed = client.signSuperDexAction(actionPayload, traderIdentity.secretKeyHex);
    if (!client.verifySuperDexAction(signed)) {
      showFeedback(el.swapFeedback, 'Local Ed25519 signature verification failed.', true);
      return;
    }

    if (currentMode === 'live') {
      await openLiveL1Checkout(quote, destAddr);
      return;
    }

    const fromT = tickerOf(quote.fromAsset);
    const toT = tickerOf(quote.toAsset);

    if (quote.isJitRfq) {
      engineState.lastRound += 1;
      orderbook.debitBalance(engineState, traderIdentity.traderId, quote.fromAsset, quote.amtIn);
      orderbook.creditBalance(engineState, traderIdentity.traderId, quote.toAsset, quote.amountOut);
      engineState.treasuryBalances.EVR = (BigInt(engineState.treasuryBalances.EVR || '0') + toAtomic('0.22', 'EVR')).toString();
      recomputeVaultTotals(engineState);

      const outStr = fmtAsset(quote.amountOut, quote.toAsset, 6);
      const inStr = fmtAsset(quote.amtIn, quote.fromAsset, 4);
      await animateExecutionSteps({
        sigHex: signed.signatureHex, isRfq: true, routeLabel: quote.venueLabel,
        outLabel: `${outStr} ${toT}`, toAsset: quote.toAsset, evrDelta: '0.22', round: engineState.lastRound,
      });
      showToast(`Swapped ${inStr} ${fromT} → ${outStr} ${toT} (0-Prefund Direct L1)`);
      pushTapeEvent({
        kind: 'rfq', round: engineState.lastRound,
        title: `JIT RFQ ${inStr} ${fromT} → ${outStr} ${toT}`,
        detail: `${quote.venueLabel} · 0-prefund direct L1`, sig: signed.signatureHex,
      });
      const directRfqPair = SANDBOX_CONFIG.pairs.find((p) => p === `${quote.fromAsset}/${quote.toAsset}` || p === `${quote.toAsset}/${quote.fromAsset}`);
      if (directRfqPair) {
        const { baseAsset: bA, quoteAsset: qA } = amounts.parsePair(directRfqPair);
        const isSell = quote.fromAsset === bA;
        const baseN = Number(amounts.formatAtomicToDecimal(isSell ? quote.amtIn : quote.amountOut, decOf(bA)));
        const quoteN = Number(amounts.formatAtomicToDecimal(isSell ? quote.amountOut : quote.amtIn, decOf(qA)));
        if (baseN > 0) recordPairTrade(directRfqPair, { side: isSell ? 'sell' : 'buy', priceNum: quoteN / baseN, sizeStr: fmtCompactNum(baseN), totalStr: fmtCompactNum(quoteN), route: 'JIT RFQ' });
      }
      renderAll();
      return;
    }

    let execResult;
    if (quote.slices <= 1) {
      engineState.lastRound += 1;
      execResult = matcher.executeMultiHopSwap(engineState, SANDBOX_CONFIG, {
        trader: traderIdentity.traderId, inputAsset: quote.fromAsset, outputAsset: quote.toAsset,
        amountIn: quote.amtIn, minOut: quote.minOut, useBalance: true, maxHops: SANDBOX_CONFIG.maxSwapHops,
      });
      if (!execResult.ok) {
        showFeedback(el.swapFeedback, `Swap reverted: ${execResult.error}`, true);
        return;
      }
    } else {
      engineState.nextStreamSeq = (engineState.nextStreamSeq || 0) + 1;
      const stream = matcher.enqueueStreamingSwap(engineState, SANDBOX_CONFIG, {
        id: `stream-${engineState.nextStreamSeq}`, trader: traderIdentity.traderId,
        inputAsset: quote.fromAsset, outputAsset: quote.toAsset, totalIn: quote.amtIn,
        minOutTotal: quote.minOut, slices: quote.slices, startRound: engineState.lastRound, fundedFromVault: false,
      });
      let finished = [];
      for (let step = 0; step < quote.slices + 3 && finished.length === 0; step++) {
        engineState.lastRound += 1;
        finished = matcher.tickStreamingSwaps(engineState, SANDBOX_CONFIG, engineState.lastRound);
      }
      const done = finished.find((s) => s.id === stream.id) || stream;
      const totalOutBig = BigInt(done.totalOut || '0');
      if (totalOutBig > 0n) orderbook.creditBalance(engineState, traderIdentity.traderId, quote.toAsset, totalOutBig);
      if (BigInt(done.remainingIn || '0') > 0n) orderbook.creditBalance(engineState, traderIdentity.traderId, quote.fromAsset, BigInt(done.remainingIn));
      execResult = { ok: totalOutBig >= quote.minOut, route: quote.route, amountOut: totalOutBig };
    }

    engineState.treasuryBalances.EVR = (BigInt(engineState.treasuryBalances.EVR || '0') + toAtomic('0.18', 'EVR')).toString();
    recomputeVaultTotals(engineState);

    const outStr = fmtAsset(execResult.amountOut, quote.toAsset, 6);
    const inStr = fmtAsset(quote.amtIn, quote.fromAsset, 4);
    await animateExecutionSteps({
      sigHex: signed.signatureHex, isRfq: false,
      routeLabel: quote.route.map(tickerOf).join(' → '),
      outLabel: `${outStr} ${toT}`, toAsset: quote.toAsset, evrDelta: '0.18', round: engineState.lastRound,
    });
    showToast(`Swapped ${inStr} ${fromT} for ${outStr} ${toT}`);
    pushTapeEvent({
      kind: 'swap', round: engineState.lastRound,
      title: `SWAP ${inStr} ${fromT} → ${outStr} ${toT}`,
      detail: `${quote.route.map(tickerOf).join(' → ')}${quote.slices > 1 ? ` · ${quote.slices} rounds` : ' · atomic'}`,
      sig: signed.signatureHex,
    });
    const directSwapPair = SANDBOX_CONFIG.pairs.find((p) => p === `${quote.fromAsset}/${quote.toAsset}` || p === `${quote.toAsset}/${quote.fromAsset}`);
    if (directSwapPair) {
      const { baseAsset: bA, quoteAsset: qA } = amounts.parsePair(directSwapPair);
      const isSell = quote.fromAsset === bA;
      const baseN = Number(amounts.formatAtomicToDecimal(isSell ? quote.amtIn : execResult.amountOut, decOf(bA)));
      const quoteN = Number(amounts.formatAtomicToDecimal(isSell ? execResult.amountOut : quote.amtIn, decOf(qA)));
      if (baseN > 0) recordPairTrade(directSwapPair, { side: isSell ? 'sell' : 'buy', priceNum: quoteN / baseN, sizeStr: fmtCompactNum(baseN), totalStr: fmtCompactNum(quoteN), route: quote.slices > 1 ? 'Stream' : 'Hybrid' });
    }
    renderAll();
  }

  async function handleInlineLimitOrder() {
    const fromAsset = el.swapFromAsset.value;
    const toAsset = el.swapToAsset.value;
    const directPair = SANDBOX_CONFIG.pairs.find(
      (p) => p === `${fromAsset}/${toAsset}` || p === `${toAsset}/${fromAsset}`
    );
    const pair = directPair || selectedPair;
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const side = fromAsset === baseAsset ? 'sell' : 'buy';
    const pxStr = el.inlineLimitPrice.value.trim();
    const rawIn = el.swapAmountIn.value.trim();

    if (!/^\d+(\.\d+)?$/.test(pxStr) || !/^\d+(\.\d+)?$/.test(rawIn)) {
      showFeedback(el.swapFeedback, 'Enter valid positive limit price and amount.', true);
      return;
    }

    const pxNum = Number(pxStr);
    const baseAmtStr = side === 'sell'
      ? rawIn
      : (pxNum > 0 ? (Number(rawIn) / pxNum).toFixed(Math.min(6, decOf(baseAsset))) : '0');
    const baseAtomic = toAtomic(baseAmtStr, baseAsset);
    const limitPriceScaled = amounts.priceFromHumanDecimal(pxStr, decOf(baseAsset), decOf(quoteAsset));
    if (baseAtomic <= 0n || limitPriceScaled <= 0n) {
      showFeedback(el.swapFeedback, 'Limit amount and price must be > 0.', true);
      return;
    }

    traderNonce += 1;
    const signed = client.signSuperDexAction(
      {
        action: 'place_order', trader: traderIdentity.traderId, nonce: traderNonce,
        pair, side, baseAmount: baseAtomic.toString(), priceScaled: limitPriceScaled.toString(), timeInForce: inlineTif,
      },
      traderIdentity.secretKeyHex
    );

    try {
      engineState.lastRound += 1;
      const res = matcher.executeHybridOrder(engineState, SANDBOX_CONFIG, {
        owner: traderIdentity.traderId, pair, side, baseAmount: baseAtomic,
        priceScaled: limitPriceScaled, timeInForce: inlineTif, createdRound: engineState.lastRound,
      });
      if (!res.ok) {
        showFeedback(el.swapFeedback, `Limit order rejected: ${res.error}`, true);
        return;
      }
      recomputeVaultTotals(engineState);
      selectedPair = pair;
      el.bookPairSelect.value = pair;
      const filledBase = fmtAsset(res.filledBase || 0n, baseAsset, 4);
      await animateExecutionSteps({
        sigHex: signed.signatureHex, isRfq: false,
        routeLabel: `CLOB ${side.toUpperCase()} ${tickerOf(baseAsset)}/${tickerOf(quoteAsset)}`,
        outLabel: `${filledBase} ${tickerOf(baseAsset)} filled`, toAsset: baseAsset, evrDelta: '0.00', round: engineState.lastRound,
      });
      showToast(`Signed ${side.toUpperCase()} limit order submitted (${inlineTif})`);
      pushTapeEvent({
        kind: 'order', round: engineState.lastRound,
        title: `LIMIT ${side.toUpperCase()} ${fmtAsset(baseAtomic, baseAsset, 4)} ${tickerOf(baseAsset)} @ ${pxStr}`,
        detail: `${tickerOf(baseAsset)}/${tickerOf(quoteAsset)} · ${inlineTif}`, sig: signed.signatureHex,
      });
      renderAll();
    } catch (err) {
      showFeedback(el.swapFeedback, `Limit order error: ${err.message}`, true);
    }
  }

  async function handlePlaceOrder() {
    const pair = selectedPair;
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const pxStr = el.orderPrice.value.trim();
    const amtStr = el.orderAmount.value.trim();

    if (!/^\d+(\.\d+)?$/.test(pxStr) || !/^\d+(\.\d+)?$/.test(amtStr)) {
      showFeedback(el.orderFeedback, 'Enter valid positive limit price and amount.', true);
      return;
    }

    const baseAtomic = toAtomic(amtStr, baseAsset);
    const limitPriceScaled = amounts.priceFromHumanDecimal(pxStr, decOf(baseAsset), decOf(quoteAsset));
    if (baseAtomic <= 0n || limitPriceScaled <= 0n) {
      showFeedback(el.orderFeedback, 'Amount and price must be > 0.', true);
      return;
    }

    traderNonce += 1;
    const signed = client.signSuperDexAction(
      {
        action: 'place_order', trader: traderIdentity.traderId, nonce: traderNonce,
        pair, side: orderSide, baseAmount: baseAtomic.toString(), priceScaled: limitPriceScaled.toString(), timeInForce: orderTif,
      },
      traderIdentity.secretKeyHex
    );

    if (!client.verifySuperDexAction(signed)) {
      showFeedback(el.orderFeedback, 'Ed25519 signature check failed.', true);
      return;
    }

    try {
      engineState.lastRound += 1;
      const res = matcher.executeHybridOrder(engineState, SANDBOX_CONFIG, {
        owner: traderIdentity.traderId, pair, side: orderSide, baseAmount: baseAtomic,
        priceScaled: limitPriceScaled, timeInForce: orderTif, createdRound: engineState.lastRound,
      });
      if (!res.ok) {
        showFeedback(el.orderFeedback, `Order rejected: ${res.error}`, true);
        return;
      }
      recomputeVaultTotals(engineState);
      const filledBase = fmtAsset(res.filledBase || 0n, baseAsset, 4);
      const rested = res.restingOrder ? ` · Rested ${fmtAsset(res.restingOrder.remainingBase, baseAsset, 4)} ${tickerOf(baseAsset)}` : '';
      showFeedback(el.orderFeedback, `Signed ${orderSide.toUpperCase()} ${tickerOf(baseAsset)}/${tickerOf(quoteAsset)} (${orderTif}) — Filled ${filledBase}${rested}`);
      showToast(`${orderSide.toUpperCase()} ${amtStr} ${tickerOf(baseAsset)} @ ${pxStr} ${tickerOf(quoteAsset)}`);
      pushTapeEvent({
        kind: 'order', round: engineState.lastRound,
        title: `${orderSide.toUpperCase()} ${amtStr} ${tickerOf(baseAsset)} @ ${pxStr} ${tickerOf(quoteAsset)}`,
        detail: `${tickerOf(baseAsset)}/${tickerOf(quoteAsset)} · ${orderTif}`, sig: signed.signatureHex,
      });
      if (res.filledBase && BigInt(res.filledBase) > 0n) {
        const filledNum = Number(amounts.formatAtomicToDecimal(res.filledBase, decOf(baseAsset)));
        const pxNum = Number(pxStr);
        recordPairTrade(pair, { side: orderSide, priceNum: pxNum, sizeStr: fmtCompactNum(filledNum), totalStr: fmtCompactNum(filledNum * pxNum), route: 'CLOB' });
      }
      renderAll();
    } catch (err) {
      showFeedback(el.orderFeedback, `Order error: ${err.message}`, true);
    }
  }

  function handleCancelOrder(pair, orderId) {
    traderNonce += 1;
    const signed = client.signSuperDexAction(
      { action: 'cancel_order', trader: traderIdentity.traderId, nonce: traderNonce, pair, orderId },
      traderIdentity.secretKeyHex
    );
    const res = orderbook.cancelOrder(engineState, { owner: traderIdentity.traderId, pair, orderId });
    if (!res.ok) {
      showToast(`Cancel failed: ${res.error}`, true);
      return;
    }
    engineState.lastRound += 1;
    recomputeVaultTotals(engineState);
    showToast(`Canceled order ${orderId} — collateral unlocked`);
    pushTapeEvent({
      kind: 'order', round: engineState.lastRound,
      title: `CANCEL ${orderId} (${pair})`, detail: 'Locked collateral unlocked', sig: signed.signatureHex,
    });
    renderAll();
  }

  function handleRegisterDepositIntent() {
    const fromMeta = client.SUPERDEX_COMPLIANT_CATALOG[el.swapFromAsset.value];
    const memo = el.depositMemoText.textContent.trim();
    if (!fromMeta || !memo) return;

    traderNonce += 1;
    const signed = client.signSuperDexAction(
      {
        action: 'register_deposit_intent', trader: traderIdentity.traderId, nonce: traderNonce,
        chain: fromMeta.chain, senderAddr: SAMPLE_DEST_ADDRESSES[fromMeta.chain], memo, ttlRounds: 500,
      },
      traderIdentity.secretKeyHex
    );
    const verified = client.verifySuperDexAction(signed);
    engineState.lastRound += 1;
    const msg = verified
      ? `Deposit intent signed for ${fromMeta.chain} (${signed.signatureHex.slice(0, 12)}…)`
      : 'Deposit intent signing failed.';
    showFeedback(el.swapFeedback, msg, !verified);
    showToast(msg, !verified);
    pushTapeEvent({
      kind: 'order', round: engineState.lastRound,
      title: `DEPOSIT INTENT (${fromMeta.chain})`, detail: `Memo-less fallback bound · TTL 500r`, sig: signed.signatureHex,
    });
    renderTopTelemetry();
  }

  let loadedLocalSigner = null;
  let activeLiveCheckout = null;
  let liveRfqPollTimer = null;
  let l1CheckoutQrMode = 'uri'; // 'uri' | 'addr'

  function renderLiveCheckoutQr() {
    if (!qr || !el.l1CheckoutQrSvg || !activeLiveCheckout) return;
    const mode = l1CheckoutQrMode === 'addr' ? 'addr' : 'uri';
    if (el.btnL1QrUri) el.btnL1QrUri.classList.toggle('active', mode === 'uri');
    if (el.btnL1QrAddr) el.btnL1QrAddr.classList.toggle('active', mode === 'addr');
    const payload = mode === 'uri' && activeLiveCheckout.uri
      ? activeLiveCheckout.uri
      : activeLiveCheckout.depositAddr;
    if (!payload) return;
    try {
      el.l1CheckoutQrSvg.innerHTML = qr.renderQrSvg(payload, {
        size: 152,
        margin: 2,
        label: `${activeLiveCheckout.fromMeta.chain} ${mode === 'uri' ? 'payment URI' : 'deposit address'} QR code`,
      });
      if (el.l1CheckoutQrCaption) {
        el.l1CheckoutQrCaption.textContent =
          mode === 'uri'
            ? `${activeLiveCheckout.fromMeta.chain} Payment URI (${payload.length} B · amount${activeLiveCheckout.fromMeta.chain === 'XMR' ? ' pre-filled, zero memo' : ' + SDEX1 memo'})`
            : `${activeLiveCheckout.fromMeta.chain} Deposit Address Only (${shortenAddr(activeLiveCheckout.depositAddr, 10, 8)})`;
      }
    } catch {
      // Fallback to raw address if a very long memo URI exceeds QR v12 capacity
      try {
        el.l1CheckoutQrSvg.innerHTML = qr.renderQrSvg(activeLiveCheckout.depositAddr, { size: 152, margin: 2 });
        if (el.l1CheckoutQrCaption) {
          el.l1CheckoutQrCaption.textContent = `${activeLiveCheckout.fromMeta.chain} Deposit Address (${shortenAddr(activeLiveCheckout.depositAddr, 10, 8)})`;
        }
      } catch {
        el.l1CheckoutQrSvg.textContent = '';
      }
    }
  }

  function stopLiveRfqPolling() {
    if (liveRfqPollTimer) {
      clearInterval(liveRfqPollTimer);
      liveRfqPollTimer = null;
    }
    stopXamanLedgerWatcher();
  }

  let isEmbedWidget = false;
  let generatedXahWallet = null;
  let xahSeedRevealed = false;
  let xahProbeTimer = null;
  let xamanWatchTimer = null;
  let flywheelCardCache = null;

  function stopXamanLedgerWatcher() {
    if (xamanWatchTimer) {
      clearInterval(xamanWatchTimer);
      xamanWatchTimer = null;
    }
  }

  function getXrplExtensionProvider() {
    if (typeof window === 'undefined') return null;
    if (window.crossmark && (window.crossmark.methods || window.crossmark.async)) {
      return { name: 'Crossmark', kind: 'crossmark', api: window.crossmark };
    }
    if (window.xrpl && typeof window.xrpl.signAndSubmit === 'function') {
      return { name: 'Crossmark', kind: 'crossmark-xrpl', api: window.xrpl };
    }
    if (window.gemWallet && typeof window.gemWallet.sendPayment === 'function') {
      return { name: 'GemWallet', kind: 'gemwallet', api: window.gemWallet };
    }
    return null;
  }

  async function connectXrplExtension() {
    const prov = getXrplExtensionProvider();
    if (!prov) {
      showFeedback(el.swapFeedback, 'No Xahau/XRPL browser extension detected. Install Crossmark or GemWallet, or click Create New Wallet.', true);
      return null;
    }
    try {
      let addr = null;
      if (prov.kind === 'crossmark') {
        const res = prov.api.async?.signInAndWait ? await prov.api.async.signInAndWait() : await prov.api.methods?.signInAndWait?.();
        addr = res?.response?.data?.address || res?.data?.address || null;
      } else if (prov.kind === 'crossmark-xrpl') {
        const res = await prov.api.signIn?.();
        addr = res?.address || res?.response?.data?.address || null;
      } else if (prov.kind === 'gemwallet') {
        const res = await prov.api.getAddress?.();
        addr = res?.result?.address || res?.address || null;
      }
      if (!addr || !/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(addr)) {
        throw new Error(`${prov.name} did not return a valid r... address`);
      }
      if (el.evrInlineDestInput) el.evrInlineDestInput.value = addr;
      el.depositDestAddr.value = addr;
      el.depositDestAddr.dataset.userEdited = '1';
      el.depositDestAddr.dataset.chain = 'XAH';
      showToast(`Connected ${prov.name}: ${shortenAddr(addr, 6, 4)}`);
      autoDetectXahauRecipientStatus(addr);
      renderSwapPanel();
      return addr;
    } catch (err) {
      showFeedback(el.swapFeedback, `${prov.name} connection cancelled: ${err?.message || err}`, true);
      return null;
    }
  }

  async function signAndBroadcastViaXrplExtension({ chain, destination, amountObj, memo = '', isNumericTag = false }) {
    const prov = getXrplExtensionProvider();
    if (!prov) throw new Error('No Xahau/XRPL browser extension connected');
    const tx = {
      TransactionType: 'Payment',
      Destination: destination,
      Amount: amountObj,
      ...(chain === 'XAH' ? { NetworkID: 21337 } : {}),
      ...(isNumericTag && /^\d+$/.test(String(memo || '').trim())
        ? { DestinationTag: Number(memo) }
        : (memo ? { Memos: [{ Memo: { MemoData: Array.from(new TextEncoder().encode(memo)).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase() } }] } : {})),
    };
    if (prov.kind === 'crossmark') {
      const fn = prov.api.async?.signAndSubmitAndWait || prov.api.methods?.signAndSubmitAndWait;
      if (typeof fn !== 'function') throw new Error('Crossmark extension missing signAndSubmitAndWait');
      const res = await fn(tx);
      const hash = res?.response?.data?.resp?.result?.hash || res?.response?.data?.hash || res?.data?.hash || null;
      if (!hash) throw new Error('Crossmark did not return a transaction hash');
      return { ok: true, txid: String(hash).toUpperCase(), wallet: 'Crossmark' };
    }
    if (prov.kind === 'crossmark-xrpl') {
      const res = await prov.api.signAndSubmit(tx);
      const hash = res?.result?.hash || res?.hash || null;
      if (!hash) throw new Error('Crossmark did not return a transaction hash');
      return { ok: true, txid: String(hash).toUpperCase(), wallet: 'Crossmark' };
    }
    if (prov.kind === 'gemwallet') {
      const res = await prov.api.sendPayment({
        amount: amountObj,
        destination,
        ...(isNumericTag && /^\d+$/.test(String(memo || '').trim()) ? { destinationTag: Number(memo) } : {}),
        ...(memo && !isNumericTag ? { memos: [{ memo: { memoData: Array.from(new TextEncoder().encode(memo)).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase() } }] } : {}),
      });
      const hash = res?.result?.hash || res?.hash || null;
      if (!hash) throw new Error('GemWallet did not return a transaction hash');
      return { ok: true, txid: String(hash).toUpperCase(), wallet: 'GemWallet' };
    }
    throw new Error('Unsupported XRPL/Xahau extension');
  }

  async function signAndBroadcastViaBrowserExtension({ chain, asset, toAddr, amountAtomic, memo = '' }) {
    const c = String(chain || '').trim().toUpperCase();
    const sym = String(asset || c).trim().toUpperCase();
    const meta = client.SUPERDEX_COMPLIANT_CATALOG[sym] || { chain: c, decimals: decOf(sym) };
    const amtBig = BigInt(amountAtomic);

    if (c === 'SOL' && typeof window !== 'undefined' && window.solana && typeof window.solana.connect === 'function') {
      const conn = await window.solana.connect();
      const sender = conn?.publicKey?.toString() || window.solana.publicKey?.toString();
      if (!sender) throw new Error('Phantom did not return a Solana public key');
      const tp = await (await fetch(`/api/l1/tx-params?chain=SOL&address=${encodeURIComponent(sender)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !tp.recentBlockhash) throw new Error(tp.error || 'Failed to fetch Solana blockhash');
      const msgBytes = meta.mint
        ? solana.buildSolanaSplTransferMessage({
            fromOwnerPub32: solana.decodeSolanaBase58(sender),
            toOwnerPub32: solana.decodeSolanaBase58(toAddr),
            mintPub32: solana.decodeSolanaBase58(meta.mint),
            amountAtomic: amtBig,
            decimals: decOf(sym),
            recentBlockhash: tp.recentBlockhash,
            memoText: memo || '',
          })
        : solana.buildSolanaSolTransferMessage({
            fromPub32: solana.decodeSolanaBase58(sender),
            toPub32: solana.decodeSolanaBase58(toAddr),
            lamports: amtBig,
            recentBlockhash: tp.recentBlockhash,
            memoText: memo || '',
          });
      const msgArr = msgBytes instanceof Uint8Array ? msgBytes : new Uint8Array(msgBytes);
      const wire = new Uint8Array(1 + 64 + msgArr.length);
      wire[0] = 1;
      wire.set(msgArr, 65);
      if (typeof window.solana.signAndSendTransaction !== 'function') {
        throw new Error('Connected Solana wallet does not support signAndSendTransaction');
      }
      const sent = await window.solana.signAndSendTransaction({ serialize: () => wire, message: msgArr });
      const sig = typeof sent === 'string' ? sent : sent?.signature;
      if (!sig) throw new Error('Phantom did not return a transaction signature');
      return { ok: true, txid: String(sig), wallet: 'Phantom', sender };
    }

    if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(c) && typeof window !== 'undefined' && window.ethereum && typeof window.ethereum.request === 'function') {
      const accts = await window.ethereum.request({ method: 'eth_requestAccounts' });
      const sender = Array.isArray(accts) ? accts[0] : null;
      if (!sender) throw new Error('MetaMask did not return an EVM account');
      const targetChainId = Number(evm?.EVM_CHAIN_IDS?.[c] || 1);
      const chainHex = '0x' + targetChainId.toString(16);
      try {
        await window.ethereum.request({
          method: 'wallet_switchEthereumChain',
          params: [{ chainId: chainHex }],
        });
      } catch {
        // user may already be on chain or wallet handles switch internally
      }
      const normTo = String(toAddr || '').replace(/^xdc/i, '0x');
      const txParam = meta.tokenContract
        ? {
            from: sender,
            to: meta.tokenContract,
            value: '0x0',
            data: '0xa9059cbb'
              + normTo.replace(/^0x/i, '').toLowerCase().padStart(64, '0')
              + amtBig.toString(16).padStart(64, '0'),
          }
        : {
            from: sender,
            to: normTo,
            value: '0x' + amtBig.toString(16),
          };
      const txHash = await window.ethereum.request({
        method: 'eth_sendTransaction',
        params: [txParam],
      });
      if (!txHash) throw new Error('MetaMask did not return a transaction hash');
      return { ok: true, txid: String(txHash), wallet: 'MetaMask', sender };
    }

    throw new Error(`No supported browser extension wallet for ${c}`);
  }

  function createClientXahauWallet() {
    if (!txCodecs?.encodeXrplEd25519Seed || !txCodecs?.deriveXrplKeypairFromSecret) {
      throw new Error('Xahau wallet generator unavailable in bundle');
    }
    const entropy = new Uint8Array(16);
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      crypto.getRandomValues(entropy);
    } else {
      throw new Error('Browser CSPRNG (crypto.getRandomValues) unavailable');
    }
    const seed = txCodecs.encodeXrplEd25519Seed(entropy);
    const kp = txCodecs.deriveXrplKeypairFromSecret(seed);
    generatedXahWallet = {
      address: kp.account || kp.address,
      seed,
      publicKeyHex: kp.signingPubKeyHex || kp.publicKeyHex || kp.pubKeyHex || null,
      createdAt: new Date().toISOString(),
    };
    xahSeedRevealed = false;
    if (el.xahGenAddress) el.xahGenAddress.textContent = generatedXahWallet.address;
    if (el.xahGenSeed) el.xahGenSeed.textContent = '•••••••••••••••••••••••••••••';
    if (el.btnToggleXahSeed) el.btnToggleXahSeed.textContent = 'Reveal';
    if (el.chkXahSeedSaved) el.chkXahSeedSaved.checked = false;
    if (el.xahGenQrSvg && qr?.renderQrSvg) {
      el.xahGenQrSvg.innerHTML = qr.renderQrSvg(seed, { size: 156, margin: 2, label: 'Xahau Family Seed QR for Xaman import' });
    }
    if (el.xahGeneratedWalletCard) el.xahGeneratedWalletCard.classList.remove('hidden');
    if (el.evrInlineDestInput) el.evrInlineDestInput.value = generatedXahWallet.address;
    el.depositDestAddr.value = generatedXahWallet.address;
    el.depositDestAddr.dataset.userEdited = '1';
    el.depositDestAddr.dataset.chain = 'XAH';
    if (el.chkXahRemit) el.chkXahRemit.checked = true;
    if (el.evrXahStatusPill) {
      el.evrXahStatusPill.classList.remove('hidden', 'is-ready');
      el.evrXahStatusPill.classList.add('is-activate');
      el.evrXahStatusPill.textContent = 'New · Auto-Activate via Remit';
    }
    renderSwapPanel();
    showToast(`Generated Xahau wallet ${shortenAddr(generatedXahWallet.address, 6, 4)} — back up your Family Seed!`);
    return generatedXahWallet;
  }

  function autoDetectXahauRecipientStatus(addr) {
    if (xahProbeTimer) clearTimeout(xahProbeTimer);
    if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(addr || '')) {
      if (el.evrXahStatusPill) el.evrXahStatusPill.classList.add('hidden');
      return;
    }
    xahProbeTimer = setTimeout(() => { probeXahauDestAccount(addr); }, 450);
  }

  async function renderTokenFlywheelCard(sym) {
    const card = el.tokEvrFlywheelCard;
    if (!card) return;
    if (sym !== 'EVR' && sym !== 'XAH') {
      card.classList.add('hidden');
      return;
    }
    card.classList.remove('hidden');
    if (!flywheelCardCache || Date.now() - flywheelCardCache.ts > 20_000) {
      try {
        const r = await fetch('/api/evr-flywheel', { cache: 'no-store' });
        if (r.ok) {
          const d = await r.json();
          if (d?.ok) flywheelCardCache = { ts: Date.now(), data: d };
        }
      } catch {
        // graceful offline fallback below
      }
    }
    const d = flywheelCardCache?.data;
    const bft = d?.bftStats || {};
    const dm = d?.daemonStats || {};
    const evrVol = Number(BigInt(bft.totalEvrVolumeOutAtomic || '0')) / 1e6;
    const xahLocked = Number(BigInt(bft.totalXahLockedReserveDrops || '0')) / 1e6;
    const boughtBack = Number(BigInt(bft.totalFeesConvertedToEvrAtomic || '0')) / 1e6;
    const promoCount = Number(bft.zeroFeePromoSwapsCount || 0) + Number(dm.quotesServedForEvr || 0) + Number(dm.quotesServedForXah || 0);
    card.innerHTML = `
      <div class="evr-flywheel-title">
        <span>EVR &amp; XAH Flywheel Impact</span>
        <span class="evr-boost-badge">0% Protocol Fee</span>
      </div>
      <div class="evr-flywheel-grid tabular">
        <div class="evr-flywheel-stat">
          <span class="evr-flywheel-stat-label">EVR Settled</span>
          <span class="evr-flywheel-stat-val">${evrVol.toLocaleString(undefined, { maximumFractionDigits: 2 })} EVR</span>
        </div>
        <div class="evr-flywheel-stat">
          <span class="evr-flywheel-stat-label">XAH Reserve Locked</span>
          <span class="evr-flywheel-stat-val">${xahLocked.toLocaleString(undefined, { maximumFractionDigits: 2 })} XAH</span>
        </div>
        <div class="evr-flywheel-stat">
          <span class="evr-flywheel-stat-label">Fee Buybacks to EVR</span>
          <span class="evr-flywheel-stat-val">${boughtBack.toLocaleString(undefined, { maximumFractionDigits: 2 })} EVR</span>
        </div>
        <div class="evr-flywheel-stat">
          <span class="evr-flywheel-stat-label">0%-Fee Quotes/Swaps</span>
          <span class="evr-flywheel-stat-val">${promoCount.toLocaleString()}</span>
        </div>
      </div>
    `;
  }

  function startXamanLedgerWatcher(ck) {
    stopXamanLedgerWatcher();
    if (!ck || !ck.depositAddr || (ck.fromMeta?.chain !== 'XRP' && ck.fromMeta?.chain !== 'XAH')) return;
    const chain = ck.fromMeta.chain;
    const asset = ck.quote.fromAsset;
    const minAmountAtomic = ck.quote.amtIn.toString();
    const memo = ck.memo || '';
    if (el.xamanWatchStatus) {
      el.xamanWatchStatus.classList.remove('hidden');
      el.xamanWatchStatus.textContent = `Watching ${chain} ledger for payment...`;
    }
    const deadline = Date.now() + 180_000;
    const tick = async () => {
      if (Date.now() > deadline || activeLiveCheckout !== ck) {
        stopXamanLedgerWatcher();
        if (el.xamanWatchStatus && Date.now() > deadline) {
          el.xamanWatchStatus.textContent = 'Watcher timed out — click Watch Ledger to resume.';
        }
        return;
      }
      try {
        const qs = new URLSearchParams({ chain, destination: ck.depositAddr, asset, minAmountAtomic });
        if (memo) qs.set('memo', memo);
        if (ck.startLedgerIndex && Number(ck.startLedgerIndex) > 0) qs.set('minLedgerIndex', String(ck.startLedgerIndex));
        const r = await fetch(`/api/l1/detect-inbound-tx?${qs.toString()}`, { cache: 'no-store' });
        if (!r.ok) return;
        const d = await r.json();
        if (d?.ok && d.found && d.txHash) {
          stopXamanLedgerWatcher();
          if (el.xamanWatchStatus) {
            el.xamanWatchStatus.textContent = `Payment detected! ${shortenAddr(d.txHash, 8, 6)}`;
          }
          el.l1CheckoutStatusPill.textContent = `Payment Validated #${d.ledgerIndex || 'ok'}`;
          el.l1CheckoutReceipt.classList.remove('hidden');
          el.l1CheckoutReceipt.textContent = [
            `Status    : Inbound ${chain} Payment Detected on Ledger`,
            `TX Hash   : ${d.txHash}`,
            `Sender    : ${d.sender || 'unknown'}`,
            `Delivered : ${d.deliveredAtomic} atomic (${asset})`,
            `Ledger    : #${d.ledgerIndex || 'validated'}`,
          ].join('\n');
          showToast(`${chain} payment detected on-ledger: ${d.txHash.slice(0, 12)}...`);
          if (ck.executionMode === 'passthrough_upstream') {
            startLivePassthroughPolling(ck, d.txHash);
          } else {
            startLiveRfqPolling(ck, d.txHash);
          }
        }
      } catch {
        // retry next interval
      }
    };
    tick();
    xamanWatchTimer = setInterval(tick, 3500);
  }

  function applyUrlDeepLinkParams() {
    if (typeof window === 'undefined' || !window.location?.search) return;
    const params = new URLSearchParams(window.location.search);
    const widgetParam = String(params.get('widget') || '').trim().toLowerCase();
    const embedParam = String(params.get('embed') || '').trim().toLowerCase();
    isEmbedWidget = widgetParam === 'buy-evr' || widgetParam === 'evr' || embedParam === '1' || embedParam === 'true';
    document.body.classList.toggle('is-embed-widget', isEmbedWidget);

    const rawBuy = String(params.get('buy') || '').trim().toUpperCase();
    const rawFrom = String(params.get('from') || '').trim().toUpperCase();
    const rawTo = String(params.get('to') || (rawBuy || '')).trim().toUpperCase();
    const rawAmt = String(params.get('amount') || '').trim();
    const rawDest = String(params.get('dest') || '').trim();

    if (rawFrom && client.SUPERDEX_COMPLIANT_CATALOG[rawFrom]) {
      el.swapFromAsset.value = rawFrom;
    }
    if (rawTo && client.SUPERDEX_COMPLIANT_CATALOG[rawTo]) {
      el.swapToAsset.value = rawTo;
    }
    if (el.swapFromAsset.value === el.swapToAsset.value) {
      el.swapFromAsset.value = el.swapToAsset.value === 'XRP' ? 'SOL' : 'XRP';
    }
    if (rawAmt && /^\d+(?:\.\d+)?$/.test(rawAmt)) {
      el.swapAmountIn.value = rawAmt;
    }
    if (rawDest) {
      el.depositDestAddr.value = rawDest;
      el.depositDestAddr.dataset.userEdited = '1';
      const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[el.swapToAsset.value];
      if (toMeta) el.depositDestAddr.dataset.chain = toMeta.chain;
      if (el.evrInlineDestInput && (el.swapToAsset.value === 'EVR' || el.swapToAsset.value === 'XAH')) {
        el.evrInlineDestInput.value = rawDest;
        autoDetectXahauRecipientStatus(rawDest);
      }
    }
    if (isEmbedWidget && el.evrWidgetFooter) {
      el.evrWidgetFooter.classList.remove('hidden');
    }
  }

  async function probeXahauDestAccount(addr) {
    if (!el.xahRemitHint || el.swapToAsset.value !== 'EVR') return;
    if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(addr || '')) return;
    try {
      let d = null;
      const r = await fetch(`/api/l1/xahau-account?address=${encodeURIComponent(addr)}`, { cache: 'no-store' }).catch(() => null);
      if (r && r.ok) {
        d = await r.json().catch(() => null);
      } else {
        // Direct public Xahau JSON-RPC fallback for standalone/sandbox usage
        const infoResp = await fetch('https://xahau.network', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ method: 'account_info', params: [{ account: addr, ledger_index: 'validated' }] }),
        }).catch(() => null);
        if (infoResp && infoResp.ok) {
          const j = await infoResp.json().catch(() => null);
          const res = j?.result;
          if (res?.status === 'error' || !res?.account_data) {
            d = { ok: true, exists: false, balanceXah: '0', hasEvrTrustline: false, evrBalance: '0' };
          } else {
            const linesResp = await fetch('https://xahau.network', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ method: 'account_lines', params: [{ account: addr, peer: 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8', ledger_index: 'validated' }] }),
            }).catch(() => null);
            const lj = linesResp && linesResp.ok ? await linesResp.json().catch(() => null) : null;
            const evrLine = (lj?.result?.lines || []).find((l) => String(l.currency || '').toUpperCase() === 'EVR');
            d = {
              ok: true,
              exists: true,
              balanceXah: (Number(BigInt(res.account_data.Balance || '0')) / 1e6).toFixed(6),
              hasEvrTrustline: Boolean(evrLine),
              evrBalance: evrLine ? String(evrLine.balance || '0') : '0',
            };
          }
        }
      }
      if (!d || !d.ok) return;
      el.xahRemitHint.dataset.liveChecked = addr;
      if (!d.exists) {
        if (el.chkXahRemit) el.chkXahRemit.checked = true;
        el.xahRemitHint.textContent = `Brand-new 0 XAH account detected (${shortenAddr(addr, 6, 4)}) — XLS-55d Remit auto-enabled to activate account + EVR trustline in 1 tx.`;
        if (el.evrXahStatusPill) {
          el.evrXahStatusPill.classList.remove('hidden', 'is-ready');
          el.evrXahStatusPill.classList.add('is-activate');
          el.evrXahStatusPill.textContent = 'New · Auto-Activate';
        }
      } else if (!d.hasEvrTrustline) {
        if (el.chkXahRemit) el.chkXahRemit.checked = true;
        el.xahRemitHint.textContent = `Active Xahau account (${d.balanceXah} XAH, no EVR trustline) — XLS-55d Remit will auto-create your EVR trustline + deliver EVR.`;
        if (el.evrXahStatusPill) {
          el.evrXahStatusPill.classList.remove('hidden', 'is-ready');
          el.evrXahStatusPill.classList.add('is-activate');
          el.evrXahStatusPill.textContent = 'No EVR Line · Remit Auto-On';
        }
      } else {
        if (el.chkXahRemit) el.chkXahRemit.checked = false;
        el.xahRemitHint.textContent = `Active Xahau account (${d.balanceXah} XAH, ${d.evrBalance} EVR) — ready for direct EVR delivery.`;
        if (el.evrXahStatusPill) {
          el.evrXahStatusPill.classList.remove('hidden', 'is-activate');
          el.evrXahStatusPill.classList.add('is-ready');
          el.evrXahStatusPill.textContent = 'EVR Ready';
        }
      }
      renderSwapPanel();
    } catch {
      // ignore offline probe failure
    }
  }

  function encodeXrplCurrencyCodeBrowser(code) {
    const s = String(code || '').toUpperCase();
    if (s.length <= 3) return s;
    let hex = '';
    for (let i = 0; i < s.length; i++) {
      hex += s.charCodeAt(i).toString(16).padStart(2, '0');
    }
    return hex.toUpperCase().padEnd(40, '0');
  }

  function signerAddressForChain(signerObj, chain) {
    if (!signerObj || typeof signerObj !== 'object') return null;
    const low = String(chain || '').toLowerCase();
    const up = String(chain || '').toUpperCase();
    return signerObj[low]?.address || signerObj[up]?.address || signerObj[low]?.account || signerObj[up]?.account || null;
  }

  function deriveRelayWalletForChain(chain) {
    const c = String(chain || '').trim().toUpperCase();
    const low = c.toLowerCase();
    if (loadedLocalSigner && (loadedLocalSigner[low] || loadedLocalSigner[c])) {
      const w = loadedLocalSigner[low] || loadedLocalSigner[c];
      if (w?.address || w?.account) return { ...w, address: w.address || w.account, fromLoadedSigner: true };
    }
    if (!traderIdentity?.secretKeyHex || typeof client.deriveDeterministicRelayKeyHex !== 'function') return null;
    try {
      const privHex = client.deriveDeterministicRelayKeyHex(traderIdentity.secretKeyHex, c);
      const privBytes = client.hexToBytes(privHex);
      if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR', 'VET'].includes(c) && evm?.deriveEvmWalletFromPrivKey) {
        const w = evm.deriveEvmWalletFromPrivKey(privBytes);
        return { address: c === 'XDC' ? w.xdcAddress : w.address, privKeyHex: privHex, ephemeral: true };
      }
      if ((c === 'XRP' || c === 'XAH') && txCodecs?.encodeXrplEd25519Seed && txCodecs?.deriveXrplKeypairFromSecret) {
        const seed = txCodecs.encodeXrplEd25519Seed(privBytes.slice(0, 16));
        const kp = txCodecs.deriveXrplKeypairFromSecret(seed);
        return { address: kp.account, seed, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'XLM' && txCodecs?.encodeStellarPublicKey) {
        const pub = client.deriveTraderIdentity(privHex).publicKeyHex;
        return { address: txCodecs.encodeStellarPublicKey(client.hexToBytes(pub)), privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'SOL' && solana?.solanaAddressFromEd25519Pub) {
        const pub = client.deriveTraderIdentity(privHex).publicKeyHex;
        return { address: solana.solanaAddressFromEd25519Pub(client.hexToBytes(pub)), secretKeyHex: privHex, privKeyHex: privHex, ephemeral: true };
      }
      if ((c === 'ADA' || c === 'NIGHT') && cardano?.deriveCardanoWalletFromPrivKey) {
        const w = cardano.deriveCardanoWalletFromPrivKey(privBytes, 'mainnet');
        return { address: w.address, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'ALGO' && algorand?.deriveAlgorandWalletFromPrivKey) {
        const w = algorand.deriveAlgorandWalletFromPrivKey(privBytes);
        return { address: w.address, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'ATOM' && cosmos?.deriveCosmosWalletFromPrivKey) {
        const w = cosmos.deriveCosmosWalletFromPrivKey(privBytes, 'cosmos');
        return { address: w.address, privKeyHex: privHex, ephemeral: true };
      }
      if ((c === 'SUI' || c === 'IOTA') && suiIota?.deriveMoveWalletFromPrivKey) {
        const w = suiIota.deriveMoveWalletFromPrivKey(privBytes, c);
        return { address: w.address, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'DOGE' && zcashDash?.deriveDogecoinSingleKeyWallet) {
        const w = zcashDash.deriveDogecoinSingleKeyWallet(privBytes);
        return { address: w.address, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'ZEC' && zcashDash?.deriveZcashTransparentWallet) {
        const w = zcashDash.deriveZcashTransparentWallet(privBytes);
        return { address: w.address, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'DASH' && zcashDash?.deriveDashSingleKeyWallet) {
        const w = zcashDash.deriveDashSingleKeyWallet(privBytes);
        return { address: w.address, privKeyHex: privHex, ephemeral: true };
      }
      if ((c === 'BTC' || c === 'LTC') && taproot?.deriveSingleKeyTaprootWallet) {
        const w = taproot.deriveSingleKeyTaprootWallet(privBytes, { network: c === 'LTC' ? 'litecoin' : 'mainnet' });
        return { address: w.address, scriptPubKeyHex: w.scriptPubKeyHex, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'NEAR' && near?.nearImplicitAccountFromEd25519Pub) {
        const pub = client.deriveTraderIdentity(privHex).publicKeyHex;
        return { address: near.nearImplicitAccountFromEd25519Pub(client.hexToBytes(pub)), publicKeyHex: pub, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'KAS' && kaspa?.deriveKaspaWalletFromPrivKey) {
        const w = kaspa.deriveKaspaWalletFromPrivKey(privBytes, 'kaspa');
        return { address: w.address, scriptPubKeyHex: w.scriptPubKeyHex, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'DOT' && polkadot?.derivePolkadotWalletFromPrivKey) {
        const w = polkadot.derivePolkadotWalletFromPrivKey(privBytes, 0);
        return { address: w.address, publicKeyHex: w.pubKeyHex, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'XPR' && proton?.deriveProtonWalletFromPrivKey) {
        const acct = loadedLocalSigner?.xpr?.account || loadedLocalSigner?.XPR?.account || null;
        const w = proton.deriveProtonWalletFromPrivKey(privBytes, acct);
        return { address: acct || w.publicKey, account: acct, publicKey: w.publicKey, privKeyHex: privHex, ephemeral: true };
      }
      if (c === 'XMR' && monero?.deriveMoneroPrimaryAddress) {
        const viewHex = client.deriveDeterministicRelayKeyHex(traderIdentity.secretKeyHex, 'XMR_VIEW');
        const addr = monero.deriveMoneroPrimaryAddress(privHex, viewHex, 'mainnet');
        return { address: addr, spendPrivHex: privHex, viewPrivHex: viewHex, ephemeral: true };
      }
    } catch {
      return null;
    }
    return null;
  }

  // Non-secret Multi-Hop Relay Checkpoints & Universal 27-Chain Non-Custodial Broadcaster
  const ACTIVE_RELAYS_STORAGE_KEY = 'superdex_active_relays_v1';

  function loadActiveRelays() {
    try {
      const raw = localStorage.getItem(ACTIVE_RELAYS_STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveActiveRelayCheckpoint(cp) {
    if (!cp || !cp.id) return;
    try {
      // Strictly non-secret metadata only (never persist private keys/seeds)
      const safe = {
        id: String(cp.id),
        route: Array.isArray(cp.route) ? cp.route : [],
        legs: Array.isArray(cp.legs) ? cp.legs.map((l) => ({
          hopIndex: l.hopIndex,
          venue: l.venue,
          inputAsset: l.inputAsset,
          outputAsset: l.outputAsset,
          amountInAtomic: String(l.amountInAtomic || '0'),
          guaranteedOutAtomic: String(l.guaranteedOutAtomic || '0'),
        })) : [],
        currentLegIdx: Number(cp.currentLegIdx || 0),
        relayAddressesByChain: cp.relayAddressesByChain || {},
        destAddr: cp.destAddr || '',
        minFinalOutAtomic: String(cp.minFinalOutAtomic || '1'),
        createdAtMs: Number(cp.createdAtMs || Date.now()),
        updatedAtMs: Date.now(),
        status: String(cp.status || 'in_progress'),
        lastError: cp.lastError ? String(cp.lastError).slice(0, 240) : null,
      };
      const all = loadActiveRelays().filter((x) => x && x.id !== safe.id).slice(-14);
      all.push(safe);
      localStorage.setItem(ACTIVE_RELAYS_STORAGE_KEY, JSON.stringify(all));
    } catch {
      // ignore storage quota failures
    }
  }

  function removeActiveRelayCheckpoint(id) {
    try {
      const all = loadActiveRelays().filter((x) => x && x.id !== id);
      localStorage.setItem(ACTIVE_RELAYS_STORAGE_KEY, JSON.stringify(all));
    } catch {
      // ignore
    }
  }

  function getSignerWalletForChain(chain, fallbackRelay = false) {
    const c = String(chain || '').trim().toUpperCase();
    const low = c.toLowerCase();
    if (loadedLocalSigner) {
      const direct = loadedLocalSigner[low] || loadedLocalSigner[c];
      if (direct && (direct.address || direct.account || direct.privKeyHex || direct.secretKeyHex || direct.seed)) {
        return { ...direct, address: direct.address || direct.account };
      }
      if (['AVAX', 'FLR', 'XDC', 'HBAR', 'VET'].includes(c) && (loadedLocalSigner.eth || loadedLocalSigner.ETH)) {
        const ethW = loadedLocalSigner.eth || loadedLocalSigner.ETH;
        return { ...ethW, address: c === 'XDC' && ethW.xdcAddress ? ethW.xdcAddress : ethW.address };
      }
      if (c === 'NIGHT' && (loadedLocalSigner.ada || loadedLocalSigner.ADA)) {
        return loadedLocalSigner.ada || loadedLocalSigner.ADA;
      }
    }
    return fallbackRelay ? deriveRelayWalletForChain(c) : null;
  }

  async function signAndBroadcastChainTransfer({
    chain,
    asset,
    wallet,
    toAddr,
    amountAtomic,
    memo = '',
    isNumericTag = false,
  }) {
    const c = String(chain || '').trim().toUpperCase();
    const sym = String(asset || c).trim().toUpperCase();
    const meta = client.SUPERDEX_COMPLIANT_CATALOG[sym] || { chain: c, decimals: decOf(sym) };
    const amtBig = BigInt(amountAtomic);
    if (!wallet) throw new Error(`Missing local signer wallet for ${c}`);
    const privHex = wallet.privKeyHex || wallet.secretKeyHex || wallet.privKey32 || null;

    // 1. Xahau / XRPL
    if (c === 'XAH' || c === 'XRP') {
      const isXah = c === 'XAH';
      if (!wallet.address || !wallet.seed) throw new Error(`Signer missing ${c.toLowerCase()}.address / seed`);
      const acc = await (await fetch(`${isXah ? '/api/l1/xahau-account' : '/api/l1/xrpl-account'}?address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!acc.ok || !acc.exists) throw new Error(`${c} sender ${wallet.address} not funded`);
      const amountObj = meta.issuer
        ? {
            currency: encodeXrplCurrencyCodeBrowser(meta.onChainCode || sym),
            issuer: meta.issuer,
            value: amounts.formatAtomicToDecimal(amtBig, decOf(sym)),
          }
        : amtBig.toString();
      const txFields = txCodecs.buildXrplPayment({
        account: wallet.address,
        destination: toAddr,
        amount: amountObj,
        feeDrops: String(acc.recommendedFeeDrops || (isXah ? '1500' : '25')),
        sequence: Number(acc.sequence),
        ...(isXah ? { networkId: 21337 } : {}),
        ...(isNumericTag && /^\d+$/.test(String(memo).trim()) ? { destinationTag: Number(memo) } : (memo ? { memoText: memo } : {})),
      });
      const signed = txCodecs.signXrplSingleSigAny(txFields, wallet.seed);
      const bc = await (await fetch(isXah ? '/api/l1/xahau-broadcast' : '/api/l1/xrpl-broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ txBlobHex: signed.txBlobHex, txHash: signed.txHash }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || bc.engineResult || `${c} broadcast failed`);
      return { ok: true, txid: bc.txHash || signed.txHash, ledgerIndex: bc.ledgerIndex || 0 };
    }

    // 2. Stellar (XLM / USDC_XLM / SHX)
    if (c === 'XLM') {
      if (!wallet.address || !privHex) throw new Error('Signer missing xlm.address / privKeyHex');
      const acc = await (await fetch(`/api/l1/stellar-account?address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!acc.ok || !acc.exists) throw new Error(`Stellar sender ${wallet.address} not funded`);
      const txBody = txCodecs.buildStellarPaymentTx({
        source: wallet.address,
        destination: toAddr,
        asset: meta.issuer ? { code: meta.onChainCode || sym, issuer: meta.issuer } : 'XLM',
        amountStroops: amtBig,
        feeStroops: 200,
        sequence: BigInt(acc.nextSequence || (BigInt(acc.sequence || '0') + 1n)),
        memoText: memo ? String(memo).slice(0, 28) : '',
      });
      const sig = txCodecs.signStellarTx(txBody, client.hexToBytes(privHex));
      const env = txCodecs.attachStellarSignatures(txBody, [sig]);
      const bc = await (await fetch('/api/l1/stellar-broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ envelopeBase64: env.toString('base64') }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Stellar broadcast failed');
      return { ok: true, txid: bc.txHash };
    }

    // 3. Solana (SOL / USDC_SOL / EURC_SOL / ZBCN)
    if (c === 'SOL') {
      if (!wallet.address || !privHex) throw new Error('Signer missing sol.address / secretKeyHex');
      const tp = await (await fetch(`/api/l1/tx-params?chain=SOL&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !tp.recentBlockhash) throw new Error(tp.error || 'Failed to fetch Solana blockhash');
      const msgBytes = meta.mint
        ? solana.buildSolanaSplTransferMessage({
            fromOwnerPub32: solana.decodeSolanaBase58(wallet.address),
            toOwnerPub32: solana.decodeSolanaBase58(toAddr),
            mintPub32: solana.decodeSolanaBase58(meta.mint),
            amountAtomic: amtBig,
            decimals: decOf(sym),
            recentBlockhash: tp.recentBlockhash,
            memoText: memo || '',
          })
        : solana.buildSolanaSolTransferMessage({
            fromPub32: solana.decodeSolanaBase58(wallet.address),
            toPub32: solana.decodeSolanaBase58(toAddr),
            lamports: amtBig,
            recentBlockhash: tp.recentBlockhash,
            memoText: memo || '',
          });
      // Wrap legacy message into unsigned 1-sig wire tx and sign cleanly
      const rawWire = new Uint8Array(1 + 64 + msgBytes.length);
      rawWire[0] = 1;
      rawWire.set(msgBytes, 65);
      let b64 = '';
      for (let i = 0; i < rawWire.length; i++) b64 += String.fromCharCode(rawWire[i]);
      const signed = txCodecs.signSolanaWireTransaction({
        wireBase64: btoa(b64),
        signerPriv32: client.hexToBytes(privHex),
        requireFeePayer: true,
      });
      const bc = await (await fetch('/api/l1/solana-broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ signedTxBase64: signed.signedBase64 || signed.wireBase64 }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Solana broadcast failed');
      return { ok: true, txid: bc.txHash };
    }

    // 4. EVM chains (ETH, QNT, LINK, ONDO, WLFI, AVAX, FLR, XDC, HBAR)
    if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(c)) {
      if (!wallet.address || !privHex) throw new Error(`Signer missing ${c.toLowerCase()}.address / privKeyHex`);
      const cid = Number(evm.EVM_CHAIN_IDS[c] || 1);
      const normFrom = String(wallet.address).replace(/^xdc/i, '0x');
      const normTo = String(toAddr).replace(/^xdc/i, '0x');
      const acc = await (await fetch(`/api/l1/evm-account?chainId=${cid}&address=${encodeURIComponent(normFrom)}`, { cache: 'no-store' })).json();
      if (!acc.ok) throw new Error(acc.error || `Failed to read ${c} account`);
      const useLegacy = cid === 50 || cid === 295;
      const memoHex = memo ? Array.from(new TextEncoder().encode(memo)).map((b) => b.toString(16).padStart(2, '0')).join('') : '';
      let txTo = normTo;
      let txVal = amtBig;
      let txData = memoHex ? `0x${memoHex}` : '0x';
      let gasLimit = memoHex ? 35000n : 21000n;
      if (meta.tokenContract) {
        txTo = meta.tokenContract;
        txVal = 0n;
        const baseCalldata = evm.encodeErc20Transfer(normTo, amtBig);
        txData = memoHex ? `${baseCalldata}${memoHex}` : baseCalldata;
        gasLimit = 95000n;
      }
      const signed = evm.signEvmTransaction({
        chainId: cid,
        nonce: BigInt(acc.nonce || '0'),
        to: txTo,
        value: txVal,
        data: txData,
        gasLimit,
        ...(useLegacy
          ? { type: 0, gasPrice: BigInt(acc.gasPriceWei || '10000000000') }
          : { type: 2, maxFeePerGas: BigInt(acc.maxFeePerGasWei || '30000000000'), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei || '1500000000') }),
        privKey32: privHex,
      });
      const bc = await (await fetch('/api/l1/evm-broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chainId: cid, rawTxHex: signed.rawHex }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || `${c} broadcast failed`);
      return { ok: true, txid: bc.txHash };
    }

    // 5. VeChain Thor (VET)
    if (c === 'VET') {
      if (!privHex) throw new Error('Signer missing vet.privKeyHex');
      const tp = await (await fetch(`/api/l1/tx-params?chain=VET&address=${encodeURIComponent(wallet.address || '')}`, { cache: 'no-store' })).json();
      if (!tp.ok) throw new Error(tp.error || 'Failed to read VeChain best block');
      const memoHex = memo ? `0x${Array.from(new TextEncoder().encode(memo)).map((b) => b.toString(16).padStart(2, '0')).join('')}` : '0x';
      const signed = evm.signVechainThorTransaction({
        chainTag: Number(tp.chainTag ?? 0x4a),
        blockRef: tp.blockRef || '0x0000000100000000',
        clauses: [{ to: toAddr, value: amtBig, data: memoHex }],
        gas: memo ? 45000 : 21000,
        nonce: BigInt(Date.now()),
        privKey32: privHex,
      });
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: 'VET', rawHex: signed.rawHex }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'VeChain broadcast failed');
      return { ok: true, txid: bc.txid };
    }

    // 6. Bitcoin / Litecoin (Taproot single-key)
    if (c === 'BTC' || c === 'LTC') {
      if (!wallet.address || !privHex) throw new Error(`Signer missing ${c.toLowerCase()}.address / privKeyHex`);
      const tp = await (await fetch(`/api/l1/tx-params?chain=${c}&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !Array.isArray(tp.utxos) || tp.utxos.length === 0) throw new Error(`No spendable ${c} UTXOs on ${wallet.address}`);
      const ownW = taproot.deriveSingleKeyTaprootWallet(client.hexToBytes(privHex), { network: c === 'LTC' ? 'litecoin' : 'mainnet' });
      const feeSats = BigInt(Math.max(400, Number(tp.feeRateSatVb || 5) * 180));
      let totalIn = 0n;
      const selected = [];
      for (const u of tp.utxos) {
        const val = BigInt(u.value || u.valueSats || 0);
        if (val <= 0n) continue;
        selected.push({ txid: u.txid, vout: Number(u.vout), valueSats: val, scriptPubKey: ownW.scriptPubKeyHex, sequence: 0xfffffffd });
        totalIn += val;
        if (totalIn >= amtBig + feeSats) break;
      }
      if (totalIn < amtBig + feeSats) throw new Error(`Insufficient ${c} UTXO balance (${totalIn} < ${amtBig + feeSats})`);
      const outputs = [{ valueSats: amtBig, scriptPubKey: taproot.scriptPubKeyFromAddress(toAddr, c === 'LTC' ? 'litecoin' : 'mainnet') }];
      if (memo) outputs.push({ valueSats: 0n, scriptPubKey: taproot.buildOpReturnScript(memo) });
      const change = totalIn - amtBig - feeSats;
      if (change >= 546n) outputs.push({ valueSats: change, scriptPubKey: ownW.scriptPubKeyHex });
      const witnesses = selected.map((_, idx) => {
        const sighash = taproot.computeTapSighash({ version: 2, locktime: 0, inputs: selected, outputs, inputIndex: idx });
        const sig64 = taproot.signSingleKeyTaprootSighash(client.hexToBytes(privHex), sighash);
        return [sig64];
      });
      const built = taproot.serializeSegWitTx({ version: 2, locktime: 0, inputs: selected, outputs, witnesses });
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: c, rawHex: built.rawHex }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || `${c} broadcast failed`);
      return { ok: true, txid: bc.txid || built.txid };
    }

    // 7. Dogecoin / Zcash / Dash
    if (c === 'DOGE' || c === 'ZEC' || c === 'DASH') {
      if (!wallet.address || !privHex) throw new Error(`Signer missing ${c.toLowerCase()}.address / privKeyHex`);
      const tp = await (await fetch(`/api/l1/tx-params?chain=${c}&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !Array.isArray(tp.utxos) || tp.utxos.length === 0) throw new Error(`No spendable ${c} UTXOs on ${wallet.address}`);
      const ownW = c === 'DOGE'
        ? zcashDash.deriveDogecoinSingleKeyWallet(client.hexToBytes(privHex))
        : (c === 'ZEC' ? zcashDash.deriveZcashTransparentWallet(client.hexToBytes(privHex)) : zcashDash.deriveDashSingleKeyWallet(client.hexToBytes(privHex)));
      const feeSats = c === 'DOGE' ? 1_000_000n : 10_000n;
      let totalIn = 0n;
      const selected = [];
      for (const u of tp.utxos) {
        const val = BigInt(u.valueSats || u.value || 0);
        if (val <= 0n) continue;
        selected.push({ txid: u.txid, vout: Number(u.vout), valueSats: val });
        totalIn += val;
        if (totalIn >= amtBig + feeSats) break;
      }
      if (totalIn < amtBig + feeSats) throw new Error(`Insufficient ${c} balance`);
      const destSpk = c === 'DOGE'
        ? zcashDash.dogecoinScriptPubKeyFromAddress(toAddr)
        : (c === 'ZEC'
          ? zcashDash.zcashScriptPubKeyFromAddress(toAddr)
          : zcashDash.dashScriptPubKeyFromAddress(toAddr));
      const outputs = [{ valueSats: amtBig, scriptPubKey: destSpk }];
      if (memo) outputs.push({ valueSats: 0n, scriptPubKey: taproot.buildOpReturnScript(memo) });
      const change = totalIn - amtBig - feeSats;
      if (change > 1000n) outputs.push({ valueSats: change, scriptPubKey: ownW.scriptPubKeyHex });
      const signed = c === 'ZEC'
        ? zcashDash.signSingleKeyZcashTransparentTx({ utxos: selected, outputs, privKey32: client.hexToBytes(privHex) })
        : (c === 'DOGE'
          ? zcashDash.signSingleKeyDogecoinTx({ utxos: selected, outputs, privKey32: client.hexToBytes(privHex) })
          : zcashDash.signSingleKeyDashTx({ utxos: selected, outputs, privKey32: client.hexToBytes(privHex) }));
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: c, rawHex: signed.rawHex, txid: signed.txid }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || `${c} broadcast failed`);
      return { ok: true, txid: bc.txid || signed.txid };
    }

    // 8. Cardano (ADA / NIGHT)
    if (c === 'ADA' || c === 'NIGHT') {
      if (!wallet.address || !privHex) throw new Error('Signer missing ada.address / privKeyHex');
      const tp = await (await fetch(`/api/l1/tx-params?chain=${c}&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !Array.isArray(tp.utxos) || tp.utxos.length === 0) throw new Error(`No spendable Cardano UTXOs on ${wallet.address}`);
      const feeLov = 220_000n;
      const inputs = [];
      let totalLov = 0n;
      for (const u of tp.utxos) {
        inputs.push({ txid: u.tx_hash || u.txid, vout: Number(u.tx_index ?? u.vout ?? 0) });
        totalLov += BigInt(u.value || 0);
        if (sym === 'ADA' && totalLov >= amtBig + feeLov + 1_200_000n) break;
      }
      const outputs = sym === 'NIGHT'
        ? [{ address: toAddr, valueLovelace: 1_500_000n, multiAssets: [{ policyIdHex: meta.policyId, assetNameHex: meta.assetNameHex || '4e49474854', amount: amtBig }] }]
        : [{ address: toAddr, valueLovelace: amtBig }];
      const spentLov = sym === 'NIGHT' ? 1_500_000n : amtBig;
      if (totalLov > spentLov + feeLov + 1_000_000n) {
        outputs.push({ address: wallet.address, valueLovelace: totalLov - spentLov - feeLov });
      }
      const aux = memo ? cardano.buildCardanoCip20AuxDataCbor(memo) : null;
      const cBody = cardano.buildCardanoTxBodyCbor({
        inputs,
        outputs,
        feeLovelace: feeLov,
        ttl: tp.absSlot ? tp.absSlot + 7200 : null,
        auxiliaryDataHashHex: aux ? aux.auxHashHex : null,
      });
      const unsigned = cardano.encodeCbor([new cardano.RawCbor(cBody.txBodyCbor), new Map(), true, aux ? new cardano.RawCbor(aux.auxCbor) : null]);
      const signed = cardano.signUnsignedCardanoTxCbor({ unsignedTxHexOrBuf: unsigned, privKey32: client.hexToBytes(privHex) });
      const bc = await (await fetch('/api/l1/cardano-broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ signedTxHex: signed.rawHex, txHash: signed.txid }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Cardano broadcast failed');
      return { ok: true, txid: bc.txHash || signed.txid };
    }

    // 9. Algorand (ALGO / USDC_ALGO)
    if (c === 'ALGO') {
      if (!wallet.address || !privHex) throw new Error('Signer missing algo.address / privKeyHex');
      const tp = await (await fetch(`/api/l1/tx-params?chain=ALGO&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !tp.params) throw new Error(tp.error || 'Failed to read Algorand params');
      const p = tp.params;
      const txObj = meta.assetId
        ? algorand.buildAlgorandAssetTransferTx({
            sender: wallet.address,
            receiver: toAddr,
            assetId: Number(meta.assetId),
            amountAtomic: amtBig,
            feeMicroAlgo: Math.max(1000, Number(p['min-fee'] || 1000)),
            firstValid: Number(p['last-round']),
            lastValid: Number(p['last-round']) + 1000,
            genesisHashBase64: p['genesis-hash'],
            genesisId: p['genesis-id'],
            noteText: memo || '',
          })
        : algorand.buildAlgorandPayTx({
            sender: wallet.address,
            receiver: toAddr,
            amountMicroAlgo: amtBig,
            feeMicroAlgo: Math.max(1000, Number(p['min-fee'] || 1000)),
            firstValid: Number(p['last-round']),
            lastValid: Number(p['last-round']) + 1000,
            genesisHashBase64: p['genesis-hash'],
            genesisId: p['genesis-id'],
            noteText: memo || '',
          });
      const signed = algorand.signAlgorandAtomicTxGroup({ txns: [txObj.unsignedBytesBase64 || txObj], privKey32: privHex, signerAddress: wallet.address });
      const bc = await (await fetch('/api/l1/algorand-broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ signedGroupBase64: signed.signedGroupBase64 }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Algorand broadcast failed');
      return { ok: true, txid: bc.txHash };
    }

    // 10. NEAR Protocol
    if (c === 'NEAR') {
      if (!wallet.address || !privHex) throw new Error('Signer missing near.address / privKeyHex');
      const pubHex = wallet.publicKeyHex || client.deriveTraderIdentity(privHex).publicKeyHex;
      const pubEd = `ed25519:${solana.encodeSolanaBase58(client.hexToBytes(pubHex))}`;
      const tp = await (await fetch(`/api/l1/tx-params?chain=NEAR&address=${encodeURIComponent(wallet.address)}&publicKey=${encodeURIComponent(pubEd)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !tp.blockHash) throw new Error(tp.error || 'Failed to read NEAR block hash');
      const yocto = amtBig * (10n ** 16n);
      const signed = near.signNearTransferSingleKey({
        signerPriv32: client.hexToBytes(privHex),
        signerId: wallet.address,
        receiverId: toAddr,
        amountYocto: yocto,
        nonce: BigInt(tp.nonce || 1),
        blockHash: tp.blockHash,
      });
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: 'NEAR', signedTxBase64: signed.signedBase64, txid: signed.txid }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'NEAR broadcast failed');
      return { ok: true, txid: bc.txid || signed.txid };
    }

    // 11. Cosmos Hub (ATOM)
    if (c === 'ATOM') {
      if (!wallet.address || !privHex) throw new Error('Signer missing atom.address / privKeyHex');
      const tp = await (await fetch(`/api/l1/tx-params?chain=ATOM&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok) throw new Error(tp.error || 'Failed to read Cosmos account');
      const msg = cosmos.encodeCosmosMsgSend({ fromAddress: wallet.address, toAddress: toAddr, amount: [{ denom: 'uatom', amount: amtBig.toString() }] });
      const signed = cosmos.buildAndSignCosmosTx({
        messages: [msg],
        chainId: tp.chainId || 'cosmoshub-4',
        accountNumber: BigInt(tp.accountNumber || '0'),
        sequence: BigInt(tp.sequence || '0'),
        gasLimit: 120000,
        feeAmount: [{ denom: 'uatom', amount: '5000' }],
        memo: memo || '',
        privKey32: privHex,
      });
      const bc = await (await fetch('/api/l1/cosmos-broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ txBytesBase64: signed.txBytesBase64 }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Cosmos broadcast failed');
      return { ok: true, txid: bc.txHash };
    }

    // 12. Sui / IOTA Rebased (Move BCS PTB)
    if (c === 'SUI' || c === 'IOTA') {
      if (!wallet.address || !privHex) throw new Error(`Signer missing ${c.toLowerCase()}.address / privKeyHex`);
      const tp = await (await fetch(`/api/l1/tx-params?chain=${c}&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !Array.isArray(tp.coins) || tp.coins.length === 0) throw new Error(`No spendable ${c} coins on ${wallet.address}`);
      const gasCoins = tp.coins.slice(0, 4).map((coin) => ({
        objectId: coin.coinObjectId,
        version: coin.version,
        digest: coin.digest,
      }));
      const builtMove = suiIota.buildMoveNativeTransferTxBytes({
        senderAddress: wallet.address,
        recipientAddress: toAddr,
        amountAtomic: amtBig,
        gasCoins,
        gasPrice: BigInt(tp.gasPrice || '1000'),
        gasBudget: 10_000_000n,
        memoText: memo || null,
      });
      const signed = suiIota.signMoveTransactionBytes({ txBytesBase64OrBuf: builtMove.txBytes, privKey32: privHex });
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: c, txBytesBase64: signed.txBytesBase64, serializedSignatureBase64: signed.serializedSignatureBase64, txid: signed.txDigest }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || `${c} broadcast failed`);
      return { ok: true, txid: bc.txid || signed.txDigest };
    }

    // 13. Kaspa (BIP-340 Schnorr)
    if (c === 'KAS') {
      if (!wallet.address || !privHex) throw new Error('Signer missing kas.address / privKeyHex');
      const tp = await (await fetch(`/api/l1/tx-params?chain=KAS&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !Array.isArray(tp.utxos) || tp.utxos.length === 0) throw new Error(`No spendable KAS UTXOs on ${wallet.address}`);
      const utxos = tp.utxos.map((u) => ({
        txid: u.outpoint?.transactionId || u.txid,
        vout: Number(u.outpoint?.index ?? u.vout ?? 0),
        amountSompi: BigInt(u.utxoEntry?.amount ?? u.amountSompi ?? 0),
        scriptPubKeyHex: u.utxoEntry?.scriptPublicKey?.scriptPublicKey || u.scriptPubKeyHex,
      }));
      const unsignedTx = kaspa.buildUnsignedKaspaTransfer({
        utxos,
        toAddress: toAddr,
        amountSompi: amtBig,
        changeAddress: wallet.address,
        feeSompi: 5000n,
        payloadText: memo || null,
      });
      const signed = kaspa.signKaspaTransferSingleKey({ unsignedTx, privKey32: client.hexToBytes(privHex) });
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: 'KAS', rpcBody: signed.rpcBody, txid: signed.txid }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Kaspa broadcast failed');
      return { ok: true, txid: bc.txid || signed.txid };
    }

    // 14. Polkadot (SCALE Extrinsic Ed25519)
    if (c === 'DOT') {
      if (!wallet.address || !privHex) throw new Error('Signer missing dot.address / privKeyHex');
      const tp = await (await fetch(`/api/l1/tx-params?chain=DOT&address=${encodeURIComponent(wallet.address)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !tp.genesisHash) throw new Error(tp.error || 'Failed to read Polkadot runtime params');
      const indices = tp.metadataHex ? polkadot.resolvePolkadotMetadataV14(tp.metadataHex) : undefined;
      const built = polkadot.buildPolkadotTransferExtrinsic({
        signerPub32: client.hexToBytes(wallet.publicKeyHex || polkadot.derivePolkadotWalletFromPrivKey(client.hexToBytes(privHex)).pubKeyHex),
        toAddress: toAddr,
        amountPlanck: amtBig,
        memoText: memo || null,
        nonce: Number(tp.nonce || 0),
        specVersion: Number(tp.specVersion || 1000000),
        txVersion: Number(tp.transactionVersion || 1),
        genesisHashHex: tp.genesisHash,
        blockHashHex: tp.blockHash || tp.genesisHash,
        ...(indices ? { callIndices: indices } : {}),
      });
      const signed = polkadot.signPolkadotExtrinsicSingleKey({ built, privKey32: client.hexToBytes(privHex) });
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: 'DOT', extrinsicHex: signed.extrinsicHex, txid: signed.txid }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Polkadot broadcast failed');
      return { ok: true, txid: bc.txid || signed.txid };
    }

    // 15. XPR Network / Proton (Antelope EOSIO)
    if (c === 'XPR') {
      const acct = wallet.account || wallet.address;
      if (!acct || !privHex) throw new Error('Signer missing xpr.account / privKeyHex');
      const tp = await (await fetch(`/api/l1/tx-params?chain=XPR&address=${encodeURIComponent(acct)}`, { cache: 'no-store' })).json();
      if (!tp.ok || !tp.chainId || !tp.headBlockId) throw new Error(tp.error || 'Failed to read Proton chain info');
      const signed = proton.buildAndSignProtonTransfer({
        fromAccount: acct,
        toAccount: toAddr,
        amountAtomic: amtBig,
        memo: memo || '',
        chainIdHex: tp.chainId,
        headBlockIdHex: tp.headBlockId,
        headBlockTimeIso: tp.headBlockTime,
        privKey32: client.hexToBytes(privHex),
      });
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: 'XPR', pushTransactionBody: signed.pushTransactionBody }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Proton broadcast failed');
      return { ok: true, txid: bc.txid || signed.txid };
    }

    // 16. Monero (RingCT v2)
    if (c === 'XMR') {
      const enote = wallet.enote || (Array.isArray(wallet.enotes) ? wallet.enotes[0] : null);
      if (!wallet.spendPrivHex || !wallet.viewPrivHex || !enote) {
        throw new Error('Loaded signer JSON missing xmr spendPrivHex / viewPrivHex / enote');
      }
      const dec = await (await fetch('/api/l1/monero-decoys', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ globalIndex: enote.globalIndex, ringSize: 16 }),
      })).json();
      if (!dec.ok || !Array.isArray(dec.ring) || dec.ring.length !== 16) throw new Error(dec.error || 'Failed to gather 16 Monero decoys');
      const feePico = monero.estimateMoneroFeePiconero(1, 2, {
        feePerBytePiconero: BigInt(dec.feePerBytePiconero || '20000'),
        quantizationMask: BigInt(dec.quantizationMask || '10000'),
      });
      const enoteAmt = BigInt(enote.amountPiconero);
      const changeAmt = enoteAmt - amtBig - feePico;
      if (changeAmt <= 0n) throw new Error(`Monero enote (${enoteAmt}) too small for deposit (${amtBig}) + fee (${feePico})`);
      const signedXmr = monero.signSingleKeyMoneroRingCtTx({
        inputs: [{ ...enote, amountPiconero: enoteAmt, ring: dec.ring }],
        outputs: [
          { address: toAddr, amountPiconero: amtBig, isChange: false },
          { address: wallet.address, amountPiconero: changeAmt, isChange: true },
        ],
        feePiconero: feePico,
        spendPrivKey: wallet.spendPrivHex,
        viewPrivKey: wallet.viewPrivHex,
        network: 'mainnet',
      });
      const bc = await (await fetch('/api/l1/monero-broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rawHex: signedXmr.rawHex, txid: signedXmr.txid }),
      })).json();
      if (!bc.ok) throw new Error(bc.reason || bc.status || bc.error || 'Monero broadcast rejected');
      return { ok: true, txid: signedXmr.txid };
    }

    // 17. Canton Coin (CIP-0056 via configured participant)
    if (c === 'CC') {
      const senderParty = wallet.partyId || wallet.address;
      if (!senderParty) throw new Error('Signer missing cc.partyId');
      const commandPayload = canton.buildCantonTransferCommand({
        senderParty,
        receiverParty: toAddr,
        amountAtomic: amtBig,
        memoText: memo || '',
      });
      const bc = await (await fetch('/api/l1/broadcast', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: 'CC', commandPayload }),
      })).json();
      if (!bc.ok) throw new Error(bc.error || 'Canton participant not configured or rejected transfer');
      return { ok: true, txid: bc.txid };
    }

    throw new Error(`Unsupported L1 transfer chain: ${c}`);
  }

  async function sweepRelayWalletToUser(relayCheckpoint, userRefundAddress = null) {
    if (!relayCheckpoint || !Array.isArray(relayCheckpoint.legs)) throw new Error('Invalid relay checkpoint');
    const stuckLeg = relayCheckpoint.legs[relayCheckpoint.currentLegIdx] || relayCheckpoint.legs[1] || relayCheckpoint.legs[0];
    const stuckAsset = stuckLeg.inputAsset;
    const stuckMeta = client.SUPERDEX_COMPLIANT_CATALOG[stuckAsset];
    if (!stuckMeta) throw new Error(`Unknown relay asset: ${stuckAsset}`);
    const relayW = deriveRelayWalletForChain(stuckMeta.chain);
    if (!relayW?.address) throw new Error(`Cannot re-derive relay key for ${stuckMeta.chain}`);
    const targetAddr = (userRefundAddress || signerAddressForChain(loadedLocalSigner, stuckMeta.chain) || '').trim();
    if (!targetAddr || !client.isValidChainAddress(stuckMeta.chain, targetAddr)) {
      throw new Error(`Provide a valid ${stuckMeta.chain} refund address to sweep funds from relay ${relayW.address}`);
    }
    const amt = BigInt(stuckLeg.amountInAtomic || '0');
    if (amt <= 0n) throw new Error('Zero relay sweep amount');
    const res = await signAndBroadcastChainTransfer({
      chain: stuckMeta.chain,
      asset: stuckAsset,
      wallet: relayW,
      toAddr: targetAddr,
      amountAtomic: amt,
      memo: `SDEX1:SWEEP:${relayCheckpoint.id}`,
    });
    removeActiveRelayCheckpoint(relayCheckpoint.id);
    return { ...res, chain: stuckMeta.chain, asset: stuckAsset, from: relayW.address, to: targetAddr };
  }

  function renderRelayRecoveryAction(relayCheckpoint) {
    if (!el.l1CheckoutReceipt || !el.l1CheckoutReceipt.parentElement) return;
    let box = document.getElementById('l1-relay-recovery-box');
    if (!box) {
      box = document.createElement('div');
      box.id = 'l1-relay-recovery-box';
      box.style.cssText = 'margin-top:10px;padding:10px 12px;border-radius:10px;border:1px solid rgba(245,158,11,0.45);background:rgba(245,158,11,0.08);display:flex;flex-direction:column;gap:8px;';
      el.l1CheckoutReceipt.insertAdjacentElement('afterend', box);
    }
    const stuckLeg = relayCheckpoint.legs?.[relayCheckpoint.currentLegIdx] || relayCheckpoint.legs?.[1] || relayCheckpoint.legs?.[0];
    const stuckChain = client.SUPERDEX_COMPLIANT_CATALOG[stuckLeg?.inputAsset]?.chain || '';
    const defaultRefund = signerAddressForChain(loadedLocalSigner, stuckChain) || '';
    box.innerHTML = '';
    const hdr = document.createElement('div');
    hdr.style.cssText = 'font-size:12px;font-weight:600;color:#fbbf24;';
    hdr.textContent = `Recovery Available: Sweep ${stuckLeg?.inputAsset || stuckChain} from intermediate relay wallet`;
    const inp = document.createElement('input');
    inp.type = 'text';
    inp.placeholder = `Your ${stuckChain} receiving address...`;
    inp.value = defaultRefund;
    inp.style.cssText = 'width:100%;padding:7px 10px;border-radius:8px;border:1px solid rgba(255,255,255,0.16);background:rgba(0,0,0,0.28);color:inherit;font-family:monospace;font-size:12px;';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-secondary';
    btn.textContent = `Recover / Sweep ${stuckLeg?.inputAsset || stuckChain} Relay Funds`;
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      btn.textContent = 'Sweeping Relay Funds...';
      try {
        const sw = await sweepRelayWalletToUser(relayCheckpoint, inp.value.trim());
        showToast(`Swept ${sw.asset} back to ${shortenAddr(sw.to, 8, 6)} (tx: ${String(sw.txid).slice(0, 14)}...)`);
        el.l1CheckoutReceipt.textContent += `\nRecovery TX: ${sw.txid} -> ${sw.to}`;
        box.remove();
      } catch (err) {
        showFeedback(el.swapFeedback, `Relay sweep failed: ${err.message}`, true);
        btn.disabled = false;
        btn.textContent = `Recover / Sweep ${stuckLeg?.inputAsset || stuckChain} Relay Funds`;
      }
    });
    box.appendChild(hdr);
    box.appendChild(inp);
    box.appendChild(btn);
  }

  function startLivePassthroughPolling(checkout, inboundTxid = null) {
    stopLiveRfqPolling();
    const sq = checkout?.solverQuote || {};
    const legs = Array.isArray(sq.legs) && sq.legs.length > 0 ? sq.legs : null;
    const isMultiLeg = Boolean(legs && legs.length >= 2);
    const pollableHops = isMultiLeg
      ? legs.filter((l) => [
          'near_intents_1click', 'thorchain_maya', 'maya_protocol',
          'lifi_crosschain', 'relay_intents', 'rubic_crosschain',
          'skip_go', 'chainflip', 'changenow_v2',
        ].includes(l.venue))
      : [{
          hopIndex: 0,
          venue: sq.venue || '',
          inputAsset: checkout.quote.fromAsset,
          outputAsset: checkout.quote.toAsset,
          depositAddress: checkout?.depositAddr || sq.depositAddress || '',
          fromChainId: sq.fromChainId || null,
          toChainId: sq.toChainId || null,
          bridgeTool: sq.bridgeTool || null,
          relayRequestId: sq.relayRequestId || null,
          rubicExchangeId: sq.rubicExchangeId || null,
        }];
    let currentHopCursor = 0;
    let currentTxid = inboundTxid;
    const hopStatuses = {};

    const renderPtLine = (st) => {
      const routeDisp = Array.isArray(sq.route) && sq.route.length >= 2
        ? sq.route.map(tickerOf).join(' -> ')
        : `${checkout.quote.fromAsset} -> ${checkout.quote.toAsset}`;
      const lines = [
        `Rail       : ${isMultiLeg ? `0-Float ${legs.length}-Hop Chained` : '0-Float Direct Pass-Through'} (${sq.venue || ''})`,
        `Route      : ${routeDisp}`,
        `Deposit To : ${checkout?.depositAddr || sq.chainedDestAddr || sq.lifiTransactionRequest?.to || 'L1 Contract'}`,
        `Dest Addr  : ${checkout.destAddr}`,
      ];
      if (inboundTxid) lines.push(`Origin TX  : ${inboundTxid}`);
      if (isMultiLeg) {
        for (const l of legs) {
          const stLabel = hopStatuses[l.hopIndex] || (l.hopIndex === 0 && inboundTxid ? 'SUBMITTED' : 'PENDING');
          lines.push(`  Hop ${l.hopIndex + 1}/${legs.length}  : ${l.inputAsset} -> ${l.outputAsset} (${l.venue}) [${stLabel}]`);
        }
      }
      if (st?.status) {
        lines.push(`Status     : ${st.status}`);
        if (Array.isArray(st.destinationTxHashes) && st.destinationTxHashes.length > 0) {
          lines.push(`Dest TX    : ${st.destinationTxHashes.join(', ')}`);
        }
        const total = pollableHops.length;
        const doneAll = st.status === 'SUCCESS' && currentHopCursor >= total - 1;
        el.l1CheckoutStatusPill.textContent =
          doneAll ? 'Settled on L1' :
          st.status === 'PROCESSING' || (st.status === 'SUCCESS' && !doneAll) ? (total > 1 ? `Hop ${Math.min(total, currentHopCursor + 1)}/${total} Settling` : 'Processing Cross-Chain') :
          st.status === 'REFUNDED' || st.status === 'FAILED' ? `Upstream ${st.status}` :
          'Awaiting Deposit';
      } else {
        lines.push('Status     : Awaiting L1 deposit / cross-chain settlement...');
      }
      el.l1CheckoutReceipt.classList.remove('hidden');
      el.l1CheckoutReceipt.textContent = lines.join('\n');
    };
    renderPtLine(null);

    const pollOnce = async () => {
      const hop = pollableHops[currentHopCursor];
      if (!hop) {
        stopLiveRfqPolling();
        return;
      }
      try {
        const qs = new URLSearchParams({ venue: hop.venue });
        if (hop.depositAddress) qs.set('depositAddress', hop.depositAddress);
        if (currentTxid && (currentHopCursor === 0 || !hop.depositAddress)) qs.set('txid', currentTxid);
        if (hop.fromChainId || sq.fromChainId) qs.set('fromChain', String(hop.fromChainId || sq.fromChainId));
        if (hop.toChainId || sq.toChainId) qs.set('toChain', String(hop.toChainId || sq.toChainId));
        if (hop.bridgeTool || sq.bridgeTool) qs.set('bridge', String(hop.bridgeTool || sq.bridgeTool));
        if (hop.venue === 'skip_go' && (hop.fromChainId || sq.fromChainId)) qs.set('chainId', String(hop.fromChainId || sq.fromChainId));
        if (hop.venue === 'relay_intents' && (hop.relayRequestId || sq.relayRequestId)) qs.set('requestId', String(hop.relayRequestId || sq.relayRequestId));
        if ((hop.venue === 'changenow_v2' || hop.venue === 'rubic_crosschain') && (hop.rubicExchangeId || sq.rubicExchangeId)) qs.set('exchangeId', String(hop.rubicExchangeId || sq.rubicExchangeId));
        const r = await fetch(`/api/federation/passthrough-status?${qs.toString()}`, { cache: 'no-store' });
        if (!r.ok) return;
        const st = await r.json();
        if (!st?.ok) return;
        hopStatuses[hop.hopIndex] = st.status;
        if (st.status === 'SUCCESS' && currentHopCursor < pollableHops.length - 1) {
          if (Array.isArray(st.destinationTxHashes) && st.destinationTxHashes[0]) {
            currentTxid = st.destinationTxHashes[0];
          }
          currentHopCursor += 1;
          renderPtLine({ ...st, status: 'PROCESSING' });
          return;
        }
        renderPtLine(st);
        if (st.status === 'SUCCESS') {
          stopLiveRfqPolling();
          showToast(`0-Float Swap (${checkout.quote.fromAsset} -> ${checkout.quote.toAsset}) SETTLED on L1!`);
        } else if (st.status === 'FAILED' || st.status === 'REFUNDED') {
          stopLiveRfqPolling();
        }
      } catch {
        // non-fatal polling hiccup
      }
    };
    pollOnce();
    liveRfqPollTimer = setInterval(pollOnce, 6000);
  }

  async function allocateLivePassthroughCheckout(ck, refundAddr) {
    if (!ck) return false;
    const fromMeta = ck.fromMeta;
    const venue = String(ck.solverQuote?.venue || '');
    const firstLegVenue = Array.isArray(ck.solverQuote?.legs) && ck.solverQuote.legs[0]?.venue
      ? ck.solverQuote.legs[0].venue
      : venue;
    const cleanRefund = refundAddr ? String(refundAddr).trim() : null;
    if (firstLegVenue === 'near_intents_1click' || firstLegVenue === 'lifi_crosschain') {
      if (!cleanRefund || !client.isValidChainAddress(fromMeta.chain, cleanRefund)) {
        el.l1CheckoutStatusPill.textContent = 'Refund Addr Required';
        showFeedback(
          el.swapFeedback,
          `Enter a valid ${fromMeta.chain} refund/sender address (for non-custodial L1 refund protection) before allocating this swap.`,
          true
        );
        return false;
      }
    }
    const routeList = Array.isArray(ck.solverQuote?.route) && ck.solverQuote.route.length >= 2
      ? ck.solverQuote.route
      : [ck.quote.fromAsset, ck.quote.toAsset];
    const intermediateRefundAddrs = {};
    for (const midAsset of routeList.slice(1, -1)) {
      const midChain = client.SUPERDEX_COMPLIANT_CATALOG[midAsset]?.chain;
      if (midChain && !intermediateRefundAddrs[midChain]) {
        const rw = deriveRelayWalletForChain(midChain);
        if (rw?.address) intermediateRefundAddrs[midChain] = rw.address;
      }
    }
    el.l1CheckoutStatusPill.textContent = routeList.length > 2 ? `Allocating ${routeList.length - 1}-Hop Chain...` : 'Allocating Deposit...';
    el.l1CheckoutAddress.textContent = `Requesting live bound deposit address from ${venue}...`;
    if (el.btnL1AllocatePassthrough) el.btnL1AllocatePassthrough.disabled = true;
    try {
      const res = await fetch('/api/federation/quote', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: ck.quote.fromAsset,
          outputAsset: ck.quote.toAsset,
          amountInAtomic: ck.quote.amtIn.toString(),
          slippageBps,
          dry: false,
          destAddr: ck.destAddr,
          refundAddr: cleanRefund,
          preferredRoute: routeList.length > 2 ? routeList : undefined,
          intermediateRefundAddrs,
          preferredExecutionMode: 'passthrough_upstream',
          timeoutMs: 8500,
        }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (!data?.ok || !data?.executable || !data?.bestSolverQuote) {
        throw new Error(data?.reason || 'passthrough_allocation_failed');
      }
      const ver = verifySolverQuoteInRam(data.bestSolverQuote, {
        fromAsset: ck.quote.fromAsset,
        toAsset: ck.quote.toAsset,
        amtInStr: ck.quote.amtIn.toString(),
        wantActivateXah: false,
        expectedDestAddr: ck.destAddr,
        requireDepositAddress: true,
        minRemainingTtlMs: 3000,
      });
      const bq = data.bestSolverQuote;
      const hasBoundExec = Boolean(
        ver.depositAddress ||
        bq.lifiTransactionRequest ||
        bq.skipRoute ||
        (bq.dexQuote && bq.chainedDestAddr)
      );
      if (!ver.ok || !hasBoundExec) {
        throw new Error(ver.error || 'missing_verified_deposit_address');
      }
      ck.solverQuote = bq;
      ck.depositAddr = ver.depositAddress || bq.chainedDestAddr || bq.lifiTransactionRequest?.to || '';
      ck.memo = ver.depositMemo || '';
      ck.refundAddr = cleanRefund;
      ck.passthroughAllocated = true;

      const guaranteedOut = BigInt(ck.solverQuote.guaranteedOutAtomic);
      const minOut = (guaranteedOut * BigInt(10000 - slippageBps)) / 10000n;
      const routeDisp = Array.isArray(bq.route) && bq.route.length >= 2 ? bq.route.map(tickerOf).join(' -> ') : `${ck.quote.fromAsset} -> ${ck.quote.toAsset}`;
      if (el.l1QuoteLockSummary) {
        el.l1QuoteLockSummary.textContent = `${bq.quoteId} · ${routeDisp} · Guaranteed >= ${fmtAsset(guaranteedOut, ck.quote.toAsset, 6)} ${tickerOf(ck.quote.toAsset)} (Min ${fmtAsset(minOut > 0n ? minOut : 1n, ck.quote.toAsset, 6)})`;
      }
      el.l1CheckoutDestLabel.textContent = bq.chainedMultiHop
        ? `${fromMeta.chain} SINGLE-TX ${bq.hopCount || 2}-HOP CHAINED SWAP (${bq.venue})`
        : `${fromMeta.chain} DIRECT UPSTREAM DEPOSIT (${bq.venue})`;
      el.l1CheckoutAddress.textContent = ck.depositAddr;
      if (ck.memo) {
        el.l1CheckoutMemoBox.classList.remove('hidden');
        if (el.l1CheckoutMemoLabel) el.l1CheckoutMemoLabel.textContent = 'UPSTREAM SWAP MEMO / TAG';
        el.l1CheckoutMemo.textContent = ck.memo;
      } else {
        el.l1CheckoutMemoBox.classList.add('hidden');
      }
      const uriInfo = client.buildL1DepositUri({
        chain: fromMeta.chain,
        vaultAddress: ck.depositAddr,
        amountDecimal: ck.amountDecimal || '0',
        memo: ck.memo || '',
        assetConfig: fromMeta,
      });
      ck.uri = uriInfo.uri;
      el.l1CheckoutUriLink.href = uriInfo.uri;
      if (el.l1CheckoutQrBox) el.l1CheckoutQrBox.classList.remove('hidden');
      renderLiveCheckoutQr();
      el.l1CheckoutStatusPill.textContent = bq.chainedMultiHop ? 'Ready (1-Tx Multi-Hop)' : 'Awaiting L1 Deposit';
      syncCheckoutQuoteLockUi(ck);
      startLivePassthroughPolling(ck);
      showFeedback(
        el.swapFeedback,
        `Bound ${routeDisp} route allocated ($0 vault/solver float). Approve ${ck.amountDecimal} ${tickerOf(ck.quote.fromAsset)} to receive ${tickerOf(ck.quote.toAsset)} directly at ${shortenAddr(ck.destAddr, 8, 6)}.`
      );
      return true;
    } catch (err) {
      ck.passthroughAllocated = false;
      ck.depositAddr = '';
      el.l1CheckoutStatusPill.textContent = 'Allocation Failed';
      el.l1CheckoutAddress.textContent = `Upstream deposit allocation failed (${err.message}).`;
      showFeedback(el.swapFeedback, `Direct pass-through allocation failed: ${err.message}`, true);
      syncCheckoutQuoteLockUi(ck);
      return false;
    } finally {
      if (el.btnL1AllocatePassthrough) el.btnL1AllocatePassthrough.disabled = false;
    }
  }

  async function openLiveL1Checkout(quote, destAddr) {
    stopLiveRfqPolling();
    const fromMeta = client.SUPERDEX_COMPLIANT_CATALOG[quote.fromAsset];
    const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[quote.toAsset];
    if (!destAddr || destAddr === SAMPLE_DEST_ADDRESSES[toMeta.chain] || !client.isValidChainAddress(toMeta.chain, destAddr)) {
      setDepositDrawerOpen(true);
      el.depositDestAddr.focus();
      showFeedback(el.swapFeedback, `Enter a valid ${toMeta.chain} receiving address in Recipient L1 address before broadcasting on Mainnet.`, true);
      return;
    }
    if (generatedXahWallet && destAddr === generatedXahWallet.address && el.chkXahSeedSaved && !el.chkXahSeedSaved.checked) {
      if (el.xahGeneratedWalletCard) el.xahGeneratedWalletCard.classList.remove('hidden');
      el.chkXahSeedSaved.focus();
      showFeedback(el.swapFeedback, 'Back up your newly generated Xahau Family Seed and check the confirmation box before swapping.', true);
      return;
    }
    const wantActivateXah = Boolean(el.chkXahRemit && el.chkXahRemit.checked && quote.toAsset === 'EVR');
    const quoteCheck = quote.isExecutableSolverQuote && quote.solverQuote
      ? verifySolverQuoteInRam(quote.solverQuote, {
          fromAsset: quote.fromAsset,
          toAsset: quote.toAsset,
          amtInStr: quote.amtIn.toString(),
          wantActivateXah,
          minRemainingTtlMs: 3000,
        })
      : { ok: false, error: 'executable_solver_quote_required' };
    if (!quoteCheck.ok) {
      showFeedback(
        el.swapFeedback,
        `Cannot open L1 checkout without a valid Ed25519-signed Executable Quote (${quoteCheck.error}).`,
        true
      );
      return;
    }
    const executionMode = quoteCheck.executionMode || quote.solverQuote.executionMode || 'rfq_vault';
    const guaranteedOut = BigInt(quote.solverQuote.guaranteedOutAtomic);
    const exactMinOut = (guaranteedOut * BigInt(10000 - slippageBps)) / 10000n;
    const minOutStr = (exactMinOut > 0n ? exactMinOut : 1n).toString();
    const memo = executionMode === 'rfq_vault'
      ? client.buildSwapMemo({
          outputAsset: quote.toAsset,
          destChain: toMeta.chain,
          destAddr,
          minOutAtomic: minOutStr,
          activateXahAccount: wantActivateXah,
        })
      : '';

    el.liveL1Checkout.classList.remove('hidden');
    el.l1CheckoutReceipt.classList.add('hidden');
    el.l1CheckoutReceipt.textContent = '';
    if (el.l1CheckoutRefundBox) el.l1CheckoutRefundBox.classList.add('hidden');
    if (el.l1CheckoutQrBox) el.l1CheckoutQrBox.classList.remove('hidden');
    if (el.xamanWatchBar) el.xamanWatchBar.classList.toggle('hidden', fromMeta.chain !== 'XRP' && fromMeta.chain !== 'XAH');
    if (el.xamanWatchStatus) { el.xamanWatchStatus.classList.add('hidden'); el.xamanWatchStatus.textContent = ''; }
    if (el.l1CheckoutMemoLabel) el.l1CheckoutMemoLabel.textContent = 'SDEX1 MEMO';
    const modeTag = executionMode === 'native_l1_dex'
      ? ' (Atomic L1 DEX)'
      : (executionMode === 'passthrough_upstream' ? ` (0-Float ${quote.solverQuote.venue})` : (wantActivateXah ? ' (XLS-55d Remit)' : ''));
    el.l1CheckoutTitle.textContent = `Live Mainnet ${tickerOf(quote.fromAsset)} -> ${tickerOf(quote.toAsset)}${modeTag}`;
    el.l1CheckoutStatusPill.textContent = 'Preparing...';
    el.btnL1SignBroadcast.disabled = true;
    if (el.l1QuoteLockSummary) {
      const guaranteedFmt = fmtAsset(guaranteedOut, quote.toAsset, 6);
      const minFmt = fmtAsset(BigInt(minOutStr), quote.toAsset, 6);
      el.l1QuoteLockSummary.textContent = `${quote.solverQuote.quoteId} · ${executionMode === 'rfq_vault' ? quote.solverQuote.solverId : quote.solverQuote.venue} · Guaranteed >= ${guaranteedFmt} ${tickerOf(quote.toAsset)} (Min ${minFmt} @ ${(slippageBps / 100).toFixed(2)}% slip)`;
    }

    const amountDecimal = el.swapAmountIn.value.trim();

    // Branch A: Same-Ledger Atomic Native L1 DEX (EVR<->XAH, XRP<->RLUSD, SOL<->USDC/EURC, XLM<->USDC_XLM)
    if (executionMode === 'native_l1_dex') {
      el.l1CheckoutDestLabel.textContent = `ATOMIC L1 NATIVE DEX EXECUTION (${quote.solverQuote.venue.toUpperCase()} · $0 VAULT DEPOSIT)`;
      el.l1CheckoutAddress.textContent = `Direct on-chain swap on ${fromMeta.chain} -> Recipient ${destAddr}`;
      el.l1CheckoutMemoBox.classList.add('hidden');
      if (el.l1CheckoutQrBox) el.l1CheckoutQrBox.classList.add('hidden');
      el.l1CheckoutUriLink.href = '#';
      el.l1CheckoutStatusPill.textContent = 'Ready for Atomic L1 Sign';

      activeLiveCheckout = {
        quote,
        solverQuote: quote.solverQuote,
        executionMode,
        minOutAtomic: minOutStr,
        fromMeta,
        toMeta,
        destAddr,
        depositAddr: '',
        allocatedMinor: null,
        memo: '',
        uri: '',
        wantActivateXah: false,
        amountDecimal,
      };
      syncCheckoutQuoteLockUi(activeLiveCheckout);
      showFeedback(
        el.swapFeedback,
        `Atomic ${quote.solverQuote.venue} swap verified ($0 vault/solver float). ${fromMeta.chain === 'SOL' && window.solana ? 'Click Sign & Broadcast to approve in your Solana wallet, or load local signer JSON.' : 'Load your local signer JSON in browser RAM and click Sign & Broadcast to execute atomically on L1.'}`
      );
      return;
    }

    // Branch B: 0-Float Direct Cross-Chain Pass-Through (1-Hop OR Single-Tx Chained Multi-Hop)
    if (executionMode === 'passthrough_upstream') {
      let autoRefund = signerAddressForChain(loadedLocalSigner, fromMeta.chain) || '';
      if (!autoRefund && fromMeta.chain === 'SOL' && window.solana?.publicKey?.toString) {
        autoRefund = window.solana.publicKey.toString();
      } else if (!autoRefund && ['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(fromMeta.chain) && window.ethereum?.selectedAddress) {
        autoRefund = String(window.ethereum.selectedAddress);
      }
      const firstLegVenue = Array.isArray(quote.solverQuote.legs) && quote.solverQuote.legs[0]?.venue
        ? quote.solverQuote.legs[0].venue
        : quote.solverQuote.venue;
      activeLiveCheckout = {
        quote,
        solverQuote: quote.solverQuote,
        executionMode,
        minOutAtomic: minOutStr,
        fromMeta,
        toMeta,
        destAddr,
        refundAddr: autoRefund || null,
        passthroughAllocated: false,
        depositAddr: '',
        allocatedMinor: null,
        memo: '',
        uri: '',
        wantActivateXah: false,
        amountDecimal,
      };
      el.l1CheckoutMemoBox.classList.add('hidden');
      if (el.l1CheckoutQrBox) el.l1CheckoutQrBox.classList.add('hidden');
      if (firstLegVenue === 'near_intents_1click' || firstLegVenue === 'lifi_crosschain') {
        if (el.l1CheckoutRefundBox) el.l1CheckoutRefundBox.classList.remove('hidden');
        if (el.l1RefundLabel) el.l1RefundLabel.textContent = `YOUR ${fromMeta.chain} SENDER / REFUND ADDRESS (NON-CUSTODIAL PROTECTION)`;
        if (el.l1RefundAddrInput) {
          el.l1RefundAddrInput.placeholder = `Enter your ${fromMeta.chain} address...`;
          if (autoRefund) el.l1RefundAddrInput.value = autoRefund;
        }
        const curRefund = (el.l1RefundAddrInput?.value || autoRefund || '').trim();
        if (curRefund && client.isValidChainAddress(fromMeta.chain, curRefund)) {
          await allocateLivePassthroughCheckout(activeLiveCheckout, curRefund);
        } else {
          el.l1CheckoutDestLabel.textContent = `${fromMeta.chain} DIRECT UPSTREAM DEPOSIT (AWAITING SENDER / REFUND ADDRESS)`;
          el.l1CheckoutAddress.textContent = `Enter your ${fromMeta.chain} address above and click Allocate Deposit.`;
          el.l1CheckoutStatusPill.textContent = 'Refund Addr Required';
          syncCheckoutQuoteLockUi(activeLiveCheckout);
        }
      } else {
        await allocateLivePassthroughCheckout(activeLiveCheckout, autoRefund || null);
      }
      return;
    }

    // Branch B2: Automated Non-Custodial Multi-Step Relay (Active Multi-Hop & Composite Passthrough + Solver)
    if (executionMode === 'multihop_auto_relay') {
      const legs = Array.isArray(quote.solverQuote.legs) ? quote.solverQuote.legs : [];
      const routeDisp = Array.isArray(quote.solverQuote.route) ? quote.solverQuote.route.map(tickerOf).join(' -> ') : `${quote.fromAsset} -> ${quote.toAsset}`;
      const relayWallets = {};
      for (const l of legs.slice(0, -1)) {
        const midChain = client.SUPERDEX_COMPLIANT_CATALOG[l.outputAsset]?.chain;
        if (midChain && !relayWallets[midChain]) {
          relayWallets[midChain] = deriveRelayWalletForChain(midChain);
        }
      }
      activeLiveCheckout = {
        quote,
        solverQuote: quote.solverQuote,
        executionMode,
        minOutAtomic: minOutStr,
        fromMeta,
        toMeta,
        destAddr,
        relayWallets,
        depositAddr: '',
        allocatedMinor: null,
        memo: '',
        uri: '',
        wantActivateXah,
        amountDecimal,
      };
      el.l1CheckoutDestLabel.textContent = `AUTO ${legs.length}-HOP NON-CUSTODIAL RELAY (${routeDisp})`;
      el.l1CheckoutAddress.textContent = `Origin ${fromMeta.chain} -> Auto-Relay in Browser RAM -> Recipient ${destAddr}`;
      el.l1CheckoutMemoBox.classList.add('hidden');
      if (el.l1CheckoutQrBox) el.l1CheckoutQrBox.classList.add('hidden');
      el.l1CheckoutStatusPill.textContent = `Ready (${legs.length}-Hop Auto)`;
      syncCheckoutQuoteLockUi(activeLiveCheckout);
      showFeedback(
        el.swapFeedback,
        `Automated ${legs.length}-hop route verified (${routeDisp}). Click Sign & Broadcast to execute all hops automatically to ${shortenAddr(destAddr, 8, 6)}.`
      );
      return;
    }

    // Branch B3: Validator-Verified Bonded Solver Inbound (`rfq_bonded_inbound`, e.g., HBAR/VET/XPR/XDC/NIGHT/CC)
    if (executionMode === 'rfq_bonded_inbound') {
      const depositAddr = String(quote.solverQuote.depositAddress || '').trim();
      const inboundMemo = String(quote.solverQuote.depositMemo || `SDEX1:IN:${quote.solverQuote.quoteId}`).trim();
      if (!depositAddr || !client.isValidChainAddress(fromMeta.chain, depositAddr)) {
        el.l1CheckoutStatusPill.textContent = 'Invalid Bonded Inbound';
        showFeedback(el.swapFeedback, `Bonded solver quote missing valid ${fromMeta.chain} inbound deposit address.`, true);
        return;
      }
      el.l1CheckoutDestLabel.textContent = `${fromMeta.chain} BONDED SOLVER INBOUND ADDRESS (${quote.solverQuote.solverId})`;
      el.l1CheckoutAddress.textContent = depositAddr;
      el.l1CheckoutMemoBox.classList.remove('hidden');
      if (el.l1CheckoutMemoLabel) el.l1CheckoutMemoLabel.textContent = 'BONDED INBOUND MEMO (REQUIRED)';
      el.l1CheckoutMemo.textContent = inboundMemo;
      el.l1CheckoutStatusPill.textContent = 'Ready (Bonded Solver Inbound)';
      const uriInfo = client.buildL1DepositUri({
        chain: fromMeta.chain,
        vaultAddress: depositAddr,
        amountDecimal: amountDecimal || '0',
        memo: inboundMemo,
        assetConfig: fromMeta,
      });
      el.l1CheckoutUriLink.href = uriInfo.uri;
      activeLiveCheckout = {
        quote,
        solverQuote: quote.solverQuote,
        executionMode: 'rfq_bonded_inbound',
        minOutAtomic: minOutStr,
        fromMeta,
        toMeta,
        destAddr,
        depositAddr,
        allocatedMinor: null,
        memo: inboundMemo,
        uri: uriInfo.uri,
        wantActivateXah,
        amountDecimal,
      };
      renderLiveCheckoutQr();
      syncCheckoutQuoteLockUi(activeLiveCheckout);
      showFeedback(
        el.swapFeedback,
        `Validator-bonded solver ${quote.solverQuote.solverId} quote verified. Click Sign & Broadcast to lock solver bond, transfer ${amountDecimal} ${tickerOf(quote.fromAsset)}, and settle on L1.`
      );
      return;
    }

    // Branch C: Standard 7-of-10 FROST Vault RFQ Solver Settlement
    let depositAddr = engineState.vaultAddresses[fromMeta.chain] || '';
    let allocatedMinor = null;

    if (fromMeta.chain === 'XMR') {
      el.l1CheckoutDestLabel.textContent = 'ALLOCATING CLUSTER 8... STEALTH SUBADDRESS...';
      el.l1CheckoutAddress.textContent = 'Signing & submitting register_deposit_intent over wss://...';
      el.l1CheckoutMemoBox.classList.add('hidden');
      try {
        traderNonce += 1;
        const refundAddr = loadedLocalSigner?.xmr?.address || SAMPLE_DEST_ADDRESSES.XMR;
        const regRes = await liveClient.submitSignedAction(
          {
            action: 'register_deposit_intent',
            trader: traderIdentity.traderId,
            nonce: traderNonce,
            chain: 'XMR',
            memo,
            refundAddr,
            ttlRounds: 2000,
          },
          traderIdentity.secretKeyHex
        );
        const firstResp = regRes?.accepted?.[0]?.response;
        const outputs = Array.isArray(firstResp?.outputs) ? firstResp.outputs : [];
        const regEv = outputs.find((o) => o && o.type === 'deposit_intent_registered' && o.chain === 'XMR');
        if (!regRes.ok || !regEv || !String(regEv.depositAddress || '').startsWith('8')) {
          throw new Error(`Cluster did not return 8... subaddress (${JSON.stringify(firstResp || regRes.errors)})`);
        }
        depositAddr = regEv.depositAddress;
        allocatedMinor = regEv.subaddrMinor;
        el.l1CheckoutDestLabel.textContent = `CLUSTER 8... STEALTH SUBADDRESS (MINOR #${allocatedMinor} · ZERO MEMO)`;
        el.l1CheckoutAddress.textContent = depositAddr;
        el.l1CheckoutStatusPill.textContent = 'Subaddress Ready';
      } catch (err) {
        el.l1CheckoutStatusPill.textContent = 'Intent Failed';
        showFeedback(el.swapFeedback, `Failed to allocate Cluster XMR subaddress: ${err.message}`, true);
        return;
      }
    } else {
      if (!depositAddr) {
        el.l1CheckoutStatusPill.textContent = 'No Vault Rail';
        showFeedback(
          el.swapFeedback,
          `This cluster has no ${fromMeta.chain} threshold vault configured — select a direct pass-through rail (NEAR 1Click / THORChain / Jupiter / SDEX) or swap from a vaulted L1.`,
          true
        );
        return;
      }
      el.l1CheckoutDestLabel.textContent = `${fromMeta.chain} VAULT ADDRESS`;
      el.l1CheckoutAddress.textContent = depositAddr;
      el.l1CheckoutMemoBox.classList.remove('hidden');
      el.l1CheckoutMemo.textContent = memo;
      el.l1CheckoutStatusPill.textContent = 'Awaiting L1 Deposit';
    }

    const uriInfo = client.buildL1DepositUri({
      chain: fromMeta.chain,
      vaultAddress: depositAddr,
      amountDecimal: amountDecimal || '0',
      memo: fromMeta.chain === 'XMR' ? '' : memo,
      assetConfig: fromMeta,
    });
    el.l1CheckoutUriLink.href = uriInfo.uri;

    activeLiveCheckout = {
      quote,
      solverQuote: quote.solverQuote,
      executionMode: 'rfq_vault',
      minOutAtomic: minOutStr,
      fromMeta,
      toMeta,
      destAddr,
      depositAddr,
      allocatedMinor,
      memo,
      uri: uriInfo.uri,
      wantActivateXah,
      amountDecimal,
    };
    renderLiveCheckoutQr();
    syncCheckoutQuoteLockUi(activeLiveCheckout);
    showFeedback(
      el.swapFeedback,
      fromMeta.chain === 'XMR'
        ? `Cluster allocated stealth subaddress ${shortenAddr(depositAddr, 8, 6)} (minor #${allocatedMinor}). Solver quote ${quote.solverQuote.quoteId} verified — load signer JSON and approve.`
        : `Executable solver quote ${quote.solverQuote.quoteId} verified. Ready to broadcast ${activeLiveCheckout.amountDecimal} ${tickerOf(quote.fromAsset)} to vault ${shortenAddr(depositAddr, 8, 6)}.`
    );
  }

  function startLiveRfqPolling(checkout, depositTxid) {
    stopLiveRfqPolling();
    const renderPollLine = (intent) => {
      const lines = [
        `Deposit TX : ${depositTxid}`,
        `Pair       : ${checkout.quote.fromAsset} -> ${checkout.quote.toAsset}${checkout.wantActivateXah ? ' (XLS-55d Remit)' : ''}`,
        `Dest Addr  : ${checkout.destAddr}`,
      ];
      if (intent) {
        lines.push(`RFQ Intent : ${intent.id} | status=${intent.status}`);
        if (intent.deliveryClaim?.txid) lines.push(`Solver TX  : ${intent.deliveryClaim.txid}`);
        if (intent.settledTxid) lines.push(`Settled TX : ${intent.settledTxid} (2/2 BFT CONFIRMED)`);
        el.l1CheckoutStatusPill.textContent =
          intent.status === 'settled' ? 'Settled 2/2 BFT' :
          intent.status === 'delivery_submitted' ? 'Solver Delivered (Confirming)' :
          `RFQ ${intent.status}`;
      } else {
        lines.push('RFQ Intent : waiting for L1 confirmation & validator quorum observation...');
      }
      el.l1CheckoutReceipt.classList.remove('hidden');
      el.l1CheckoutReceipt.textContent = lines.join('\n');
    };
    renderPollLine(null);

    const pollOnce = async () => {
      if (!liveClient) return;
      try {
        const res = await liveClient.getRfqIntents({});
        if (!res.ok || !Array.isArray(res.value?.intents)) return;
        const match = res.value.intents.find(
          (it) =>
            it &&
            (checkout.intentId
              ? it.id === checkout.intentId
              : (it.inputAsset === checkout.quote.fromAsset &&
                 it.outputAsset === checkout.quote.toAsset &&
                 it.destAddr === checkout.destAddr &&
                 (!depositTxid || !it.inboundTxid || String(it.inboundTxid).toLowerCase() === String(depositTxid).toLowerCase())))
        );
        if (match) {
          renderPollLine(match);
          if (match.status === 'settled') {
            stopLiveRfqPolling();
            showToast(`Live Mainnet Swap ${match.id} SETTLED on Evernode BFT!`);
          }
        }
      } catch {
        // non-fatal polling hiccup
      }
    };
    pollOnce();
    liveRfqPollTimer = setInterval(pollOnce, 6000);
  }

  async function handleSignAndBroadcastLiveL1() {
    if (!activeLiveCheckout || !canSignCheckoutInBrowser(activeLiveCheckout)) return;
    const ck = activeLiveCheckout;
    const execMode = ck.executionMode || ck.solverQuote?.executionMode || 'rfq_vault';
    const finalVer = verifySolverQuoteInRam(ck.solverQuote, {
      fromAsset: ck.quote.fromAsset,
      toAsset: ck.quote.toAsset,
      amtInStr: ck.quote.amtIn.toString(),
      wantActivateXah: ck.wantActivateXah,
      expectedDestAddr: execMode === 'passthrough_upstream' ? ck.destAddr : null,
      requireDepositAddress: execMode === 'passthrough_upstream',
      minRemainingTtlMs: 2000,
    });
    if (!finalVer.ok) {
      syncCheckoutQuoteLockUi(ck);
      const errMsg = `Executable quote expired or invalid (${finalVer.error}). Click Refresh Quote before approving.`;
      el.l1CheckoutReceipt.classList.remove('hidden');
      el.l1CheckoutReceipt.textContent = errMsg;
      showFeedback(el.swapFeedback, errMsg, true);
      return;
    }
    el.btnL1SignBroadcast.disabled = true;
    el.l1CheckoutStatusPill.textContent = 'Signing in RAM...';
    el.l1CheckoutReceipt.classList.remove('hidden');
    el.l1CheckoutReceipt.textContent = 'Signing native L1 transaction locally inside browser RAM...';

    try {
      // A. Direct Atomic L1 Native DEX Swaps (OfferCreate on Xahau/XRPL, Jupiter on Solana)
      if (execMode === 'native_l1_dex') {
        const formatLedgerAmount = (assetKey, meta, atomicBig) => {
          if (meta?.issuer) {
            return {
              currency: encodeXrplCurrencyCodeBrowser(meta.onChainCode || assetKey),
              issuer: meta.issuer,
              value: amounts.formatAtomicToDecimal(atomicBig, decOf(assetKey)),
            };
          }
          return atomicBig.toString();
        };

        if (ck.fromMeta.chain === 'XAH' || ck.fromMeta.chain === 'XRP') {
          const isXah = ck.fromMeta.chain === 'XAH';
          const w = isXah ? loadedLocalSigner?.xah : (loadedLocalSigner?.xrp || loadedLocalSigner?.XRP);
          if (!w?.address || !w?.seed) {
            throw new Error(`Loaded signer JSON missing ${isXah ? 'xah' : 'xrp'}.address / seed`);
          }
          const acctEndpoint = isXah ? '/api/l1/xahau-account' : '/api/l1/xrpl-account';
          const bcEndpoint = isXah ? '/api/l1/xahau-broadcast' : '/api/l1/xrpl-broadcast';
          const accRes = await fetch(`${acctEndpoint}?address=${encodeURIComponent(w.address)}`, { cache: 'no-store' });
          const acc = await accRes.json();
          if (!acc.ok || !acc.exists) throw new Error(`${ck.fromMeta.chain} sender ${w.address} not funded`);
          let seq = Number(acc.sequence);
          const feeDrops = String(acc.recommendedFeeDrops || (isXah ? '1500' : '25'));

          // Auto-create trustline when buying EVR, RLUSD, or USDC_XRP on-ledger if missing
          const needsTrust = (ck.quote.toAsset === 'EVR' && !acc.hasEvrTrustline) ||
            (ck.quote.toAsset === 'RLUSD' && !acc.hasRlusdTrustline) ||
            (ck.quote.toAsset === 'USDC_XRP' && !acc.hasUsdcTrustline);
          if (needsTrust && ck.toMeta.issuer) {
            el.l1CheckoutStatusPill.textContent = `Setting ${tickerOf(ck.quote.toAsset)} Trustline...`;
            const trustTx = txCodecs.buildXrplTrustSet({
              account: w.address,
              currency: encodeXrplCurrencyCodeBrowser(ck.toMeta.onChainCode || ck.quote.toAsset),
              issuer: ck.toMeta.issuer,
              limitValue: '1000000000',
              feeDrops,
              sequence: seq,
              ...(isXah ? { networkId: 21337 } : {}),
            });
            const signedTrust = txCodecs.signXrplSingleSigAny(trustTx, w.seed);
            const tRes = await fetch(bcEndpoint, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ txBlobHex: signedTrust.txBlobHex, txHash: signedTrust.txHash }),
            });
            const tJson = await tRes.json();
            if (!tJson.ok) throw new Error(tJson.error || tJson.engineResult || 'TrustSet failed');
            seq += 1;
          }

          const minOutBig = BigInt(ck.minOutAtomic || ck.solverQuote.guaranteedOutAtomic);
          const offerTx = txCodecs.buildXrplOfferCreate({
            account: w.address,
            takerGets: formatLedgerAmount(ck.quote.fromAsset, ck.fromMeta, ck.quote.amtIn),
            takerPays: formatLedgerAmount(ck.quote.toAsset, ck.toMeta, minOutBig),
            flags: 0x00080000, // tfImmediateOrCancel
            feeDrops,
            sequence: seq,
            ...(isXah ? { networkId: 21337 } : {}),
          });
          const signedOffer = txCodecs.signXrplSingleSigAny(offerTx, w.seed);
          el.l1CheckoutStatusPill.textContent = `Broadcasting ${ck.fromMeta.chain} DEX Swap...`;
          const bcRes = await fetch(bcEndpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ txBlobHex: signedOffer.txBlobHex, txHash: signedOffer.txHash }),
          });
          const bc = await bcRes.json();
          if (!bc.ok) throw new Error(bc.error || bc.engineResult || 'Atomic DEX OfferCreate failed');
          el.l1CheckoutStatusPill.textContent = `Settled Atomic #${bc.ledgerIndex || 'ok'}`;
          el.l1CheckoutReceipt.textContent = [
            `Rail      : Atomic ${ck.solverQuote.venue} (OfferCreate IoC)`,
            `Pair      : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}`,
            `TX Hash   : ${bc.txHash}`,
            `Ledger    : #${bc.ledgerIndex || 'validated'} (${bc.engineResult || 'tesSUCCESS'})`,
            `Account   : ${w.address}`,
          ].join('\n');
          showToast(`Atomic ${ck.fromMeta.chain} DEX swap validated: ${bc.txHash.slice(0, 14)}...`);
          return;
        }

        if (ck.fromMeta.chain === 'SOL') {
          if (!ck.solverQuote.jupiterQuote) throw new Error('Missing Jupiter quote payload; refresh quote');
          let userPublicKey = null;
          let signedTxBase64 = null;
          if (window.solana && typeof window.solana.connect === 'function') {
            el.l1CheckoutStatusPill.textContent = 'Connecting Solana Wallet...';
            const conn = await window.solana.connect();
            userPublicKey = conn?.publicKey?.toString() || window.solana.publicKey?.toString();
            const txRes = await fetch('/api/l1/jupiter-swap-tx', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ quoteResponse: ck.solverQuote.jupiterQuote, userPublicKey }),
            });
            const txJson = await txRes.json();
            if (!txJson.ok || !txJson.swapTransaction) throw new Error(txJson.error || 'Failed to build Jupiter tx');
            el.l1CheckoutStatusPill.textContent = 'Approve in Solana Wallet...';
            const bin = Uint8Array.from(atob(txJson.swapTransaction), (c) => c.charCodeAt(0));
            if (typeof window.solana.signAndSendTransaction === 'function') {
              const sent = await window.solana.signAndSendTransaction({ serialize: () => bin, message: bin });
              const sig = typeof sent === 'string' ? sent : sent?.signature;
              if (sig) {
                el.l1CheckoutStatusPill.textContent = 'Settled Atomic (Solana)';
                el.l1CheckoutReceipt.textContent = `Rail    : Atomic Solana Jupiter\nPair    : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}\nTX Sig  : ${sig}\nWallet  : ${userPublicKey}`;
                showToast(`Solana Jupiter swap broadcast: ${sig.slice(0, 14)}...`);
                return;
              }
            }
            throw new Error('Connected Solana wallet did not expose VersionedTransaction signing; use a local SOL signer JSON or Phantom extension');
          }
          const solW = loadedLocalSigner?.sol || loadedLocalSigner?.SOL;
          if (!solW?.address || !(solW.privKey32 || solW.secretKeyHex)) {
            throw new Error('Connect Phantom/Solflare or load a local signer JSON with sol.address & sol.secretKeyHex');
          }
          userPublicKey = solW.address;
          const txRes = await fetch('/api/l1/jupiter-swap-tx', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ quoteResponse: ck.solverQuote.jupiterQuote, userPublicKey }),
          });
          const txJson = await txRes.json();
          if (!txJson.ok || !txJson.swapTransaction) throw new Error(txJson.error || 'Failed to build Jupiter swap tx');
          if (typeof txCodecs.signSolanaWireTransaction !== 'function') {
            throw new Error('Solana wire signer unavailable in browser bundle');
          }
          const signedSol = txCodecs.signSolanaWireTransaction({
            wireBase64: txJson.swapTransaction,
            signerPriv32: client.hexToBytes(solW.secretKeyHex || solW.privKey32),
            requireFeePayer: true,
          });
          signedTxBase64 = signedSol.signedBase64 || signedSol.wireBase64;
          el.l1CheckoutStatusPill.textContent = 'Broadcasting SOL...';
          const bcRes = await fetch('/api/l1/solana-broadcast', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ signedTxBase64 }),
          });
          const bc = await bcRes.json();
          if (!bc.ok) throw new Error(bc.error || 'Solana broadcast failed');
          el.l1CheckoutStatusPill.textContent = 'Settled Atomic (Solana)';
          el.l1CheckoutReceipt.textContent = `Rail    : Atomic Solana Jupiter\nPair    : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}\nTX Sig  : ${bc.txHash}\nWallet  : ${userPublicKey}`;
          showToast(`Solana Jupiter swap broadcast: ${bc.txHash.slice(0, 14)}...`);
          return;
        }

        if (ck.fromMeta.chain === 'XLM') {
          const xlmW = loadedLocalSigner?.xlm || loadedLocalSigner?.XLM;
          if (!xlmW?.address || !(xlmW.privKey32 || xlmW.privKeyHex || xlmW.secretKeyHex)) {
            throw new Error('Load a local signer JSON with xlm.address & xlm.privKeyHex to sign Stellar SDEX swaps');
          }
          const accRes = await fetch(`/api/l1/stellar-account?address=${encodeURIComponent(xlmW.address)}`, { cache: 'no-store' });
          const acc = await accRes.json();
          if (!acc.ok || !acc.exists) throw new Error(`Stellar account ${xlmW.address} not funded`);
          const resolveStellarAsset = (sym, meta) => (meta?.issuer ? { code: meta.onChainCode || sym, issuer: meta.issuer } : 'XLM');
          const minOutBig = BigInt(ck.minOutAtomic || ck.solverQuote.guaranteedOutAtomic);
          const priv32 = client.hexToBytes(xlmW.privKeyHex || xlmW.secretKeyHex || xlmW.privKey32);
          const txBody = txCodecs.buildStellarPathPaymentStrictSendTx({
            source: xlmW.address,
            destination: ck.destAddr || xlmW.address,
            sendAsset: resolveStellarAsset(ck.quote.fromAsset, ck.fromMeta),
            sendAmountStroops: ck.quote.amtIn,
            destAsset: resolveStellarAsset(ck.quote.toAsset, ck.toMeta),
            destMinStroops: minOutBig > 0n ? minOutBig : 1n,
            path: Array.isArray(ck.solverQuote.stellarPath) ? ck.solverQuote.stellarPath : [],
            feeStroops: 200,
            sequence: BigInt(acc.nextSequence || (BigInt(acc.sequence || '0') + 1n)),
          });
          const sig = txCodecs.signStellarTx(txBody, priv32);
          const env = txCodecs.attachStellarSignatures(txBody, [sig]);
          el.l1CheckoutStatusPill.textContent = 'Broadcasting Stellar SDEX...';
          const bcRes = await fetch('/api/l1/stellar-broadcast', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ envelopeBase64: env.toString('base64') }),
          });
          const bc = await bcRes.json();
          if (!bc.ok) throw new Error(bc.error || 'Stellar SDEX broadcast failed');
          el.l1CheckoutStatusPill.textContent = `Settled Atomic (Stellar #${bc.ledger || 'ok'})`;
          el.l1CheckoutReceipt.textContent = `Rail    : Atomic Stellar Native SDEX\nPair    : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}\nTX Hash : ${bc.txHash}\nAccount : ${xlmW.address}`;
          showToast(`Stellar SDEX swap validated: ${bc.txHash.slice(0, 14)}...`);
          return;
        }

        if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(ck.fromMeta.chain)) {
          const chainId = Number(ck.solverQuote.chainId || evm.EVM_CHAIN_IDS[ck.fromMeta.chain] || 1);
          const isErc20 = Boolean(ck.fromMeta.tokenContract);
          const evmLocal = loadedLocalSigner?.eth || loadedLocalSigner?.ETH || loadedLocalSigner?.[ck.fromMeta.chain.toLowerCase()] || loadedLocalSigner?.[ck.fromMeta.chain];
          const useMetaMask = Boolean(window.ethereum && typeof window.ethereum.request === 'function' && !evmLocal?.privKeyHex && !evmLocal?.secretKeyHex);
          let senderAddr = evmLocal?.address || null;
          if (useMetaMask) {
            el.l1CheckoutStatusPill.textContent = 'Connecting EVM Wallet...';
            const accts = await window.ethereum.request({ method: 'eth_requestAccounts' });
            senderAddr = accts?.[0];
          }
          if (!senderAddr) throw new Error(`Connect MetaMask/Rabby or load local signer JSON for ${ck.fromMeta.chain}`);
          const builtRes = await fetch('/api/l1/evm-build-dex-tx', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              provider: ck.solverQuote.dexQuote?.provider || (ck.solverQuote.lifiTransactionRequest ? 'lifi' : ''),
              chainId,
              senderAddress: senderAddr,
              recipientAddress: ck.destAddr || senderAddr,
              slippageBps,
              amountInAtomic: ck.quote.amtIn.toString(),
              nativeValueWei: isErc20 ? '0' : ck.quote.amtIn.toString(),
              dexQuote: ck.solverQuote.dexQuote || null,
              lifiTransactionRequest: ck.solverQuote.lifiTransactionRequest || null,
              approvalAddress: ck.solverQuote.approvalAddress || null,
            }),
          });
          const built = await builtRes.json();
          if (!built.ok) throw new Error(built.error || 'Failed to build EVM DEX calldata');
          const accQs = new URLSearchParams({
            chainId: String(chainId),
            address: senderAddr,
            ...(isErc20 ? { token: ck.fromMeta.tokenContract } : {}),
            ...(isErc20 && built.approvalAddress ? { spender: built.approvalAddress } : {}),
          });
          const acc = await (await fetch(`/api/l1/evm-account?${accQs.toString()}`, { cache: 'no-store' })).json();
          if (!acc.ok) throw new Error(acc.error || 'Failed to read EVM account state');

          if (useMetaMask) {
            if (isErc20 && built.approvalAddress && BigInt(acc.allowanceAtomic || '0') < ck.quote.amtIn) {
              el.l1CheckoutStatusPill.textContent = `Approving ${tickerOf(ck.quote.fromAsset)}...`;
              await window.ethereum.request({
                method: 'eth_sendTransaction',
                params: [{ from: senderAddr, to: ck.fromMeta.tokenContract, data: evm.encodeErc20Approve(built.approvalAddress, ck.quote.amtIn) }],
              });
            }
            el.l1CheckoutStatusPill.textContent = 'Approve Swap in Wallet...';
            const txHash = await window.ethereum.request({
              method: 'eth_sendTransaction',
              params: [{
                from: senderAddr,
                to: built.to,
                data: built.data,
                value: `0x${BigInt(built.value || '0').toString(16)}`,
              }],
            });
            el.l1CheckoutStatusPill.textContent = 'Submitted (EVM DEX)';
            el.l1CheckoutReceipt.textContent = `Rail    : Atomic EVM DEX (${built.provider})\nPair    : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}\nTX Hash : ${txHash}\nAccount : ${senderAddr}`;
            showToast(`EVM DEX swap submitted: ${String(txHash).slice(0, 14)}...`);
            return;
          }

          const privHex = evmLocal.privKeyHex || evmLocal.secretKeyHex || evmLocal.privKey32;
          let nonce = BigInt(acc.nonce || '0');
          const useLegacy = chainId === 50 || chainId === 295;
          if (isErc20 && built.approvalAddress && BigInt(acc.allowanceAtomic || '0') < ck.quote.amtIn) {
            el.l1CheckoutStatusPill.textContent = `Approving ${tickerOf(ck.quote.fromAsset)}...`;
            const apprSigned = evm.signEvmTransaction({
              chainId,
              nonce,
              to: ck.fromMeta.tokenContract,
              value: 0n,
              data: evm.encodeErc20Approve(built.approvalAddress, ck.quote.amtIn),
              gasLimit: 75000n,
              ...(useLegacy ? { type: 0, gasPrice: BigInt(acc.gasPriceWei) } : { type: 2, maxFeePerGas: BigInt(acc.maxFeePerGasWei), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei) }),
              privKey32: privHex,
            });
            const aBc = await (await fetch('/api/l1/evm-broadcast', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ chainId, rawTxHex: apprSigned.rawHex }),
            })).json();
            if (!aBc.ok) throw new Error(aBc.error || 'ERC-20 approve failed');
            nonce += 1n;
          }
          const swapSigned = evm.signEvmTransaction({
            chainId,
            nonce,
            to: built.to,
            value: BigInt(built.value || '0'),
            data: built.data,
            gasLimit: BigInt(built.gasLimit || '350000'),
            ...(useLegacy ? { type: 0, gasPrice: BigInt(acc.gasPriceWei) } : { type: 2, maxFeePerGas: BigInt(acc.maxFeePerGasWei), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei) }),
            privKey32: privHex,
          });
          el.l1CheckoutStatusPill.textContent = 'Broadcasting EVM DEX...';
          const bc = await (await fetch('/api/l1/evm-broadcast', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chainId, rawTxHex: swapSigned.rawHex }),
          })).json();
          if (!bc.ok) throw new Error(bc.error || 'EVM DEX broadcast failed');
          el.l1CheckoutStatusPill.textContent = 'Submitted (EVM DEX)';
          el.l1CheckoutReceipt.textContent = `Rail    : Atomic EVM DEX (${built.provider})\nPair    : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}\nTX Hash : ${bc.txHash}\nAccount : ${senderAddr}`;
          showToast(`EVM DEX swap broadcast: ${bc.txHash.slice(0, 14)}...`);
          return;
        }

        if (ck.fromMeta.chain === 'ALGO') {
          const algoW = loadedLocalSigner?.algo || loadedLocalSigner?.ALGO;
          if (!algoW?.address || !(algoW.privKeyHex || algoW.secretKeyHex || algoW.privKey32)) {
            throw new Error('Load local signer JSON with algo.address & algo.privKeyHex for Algorand Vestige swaps');
          }
          if (!ck.solverQuote.vestigeQuote) throw new Error('Missing Vestige quote payload; refresh quote');
          const built = await (await fetch('/api/l1/algorand-swap-tx', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ vestigeQuote: ck.solverQuote.vestigeQuote, senderAddress: algoW.address, slippageBps }),
          })).json();
          if (!built.ok || !Array.isArray(built.txns)) throw new Error(built.error || 'Failed to build Vestige swap group');
          const signed = algorand.signAlgorandAtomicTxGroup({
            txns: built.txns,
            privKey32: algoW.privKeyHex || algoW.secretKeyHex || algoW.privKey32,
            signerAddress: algoW.address,
          });
          el.l1CheckoutStatusPill.textContent = 'Broadcasting Algorand...';
          const bc = await (await fetch('/api/l1/algorand-broadcast', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ signedGroupBase64: signed.signedGroupBase64 }),
          })).json();
          if (!bc.ok) throw new Error(bc.error || 'Algorand Vestige broadcast failed');
          el.l1CheckoutStatusPill.textContent = 'Settled Atomic (Algorand)';
          el.l1CheckoutReceipt.textContent = `Rail    : Atomic Algorand Vestige v4\nPair    : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}\nTX ID   : ${bc.txHash}\nAccount : ${algoW.address}`;
          showToast(`Algorand Vestige swap broadcast: ${bc.txHash.slice(0, 14)}...`);
          return;
        }

        if (ck.fromMeta.chain === 'ADA' || ck.fromMeta.chain === 'NIGHT') {
          const adaW = loadedLocalSigner?.ada || loadedLocalSigner?.ADA || loadedLocalSigner?.night || loadedLocalSigner?.NIGHT;
          if (!adaW?.address || !(adaW.privKeyHex || adaW.secretKeyHex || adaW.privKey32)) {
            throw new Error('Load local signer JSON with ada.address & ada.privKeyHex for Cardano Minswap swaps');
          }
          if (!ck.solverQuote.minswapEstimate) throw new Error('Missing Minswap estimate payload; refresh quote');
          const built = await (await fetch('/api/l1/cardano-swap-tx', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ estimate: ck.solverQuote.minswapEstimate, senderAddress: adaW.address, slippageBps }),
          })).json();
          if (!built.ok || !built.cbor) throw new Error(built.error || 'Failed to build Minswap CBOR tx');
          const signed = cardano.signUnsignedCardanoTxCbor({
            unsignedTxHexOrBuf: built.cbor,
            privKey32: adaW.privKeyHex || adaW.secretKeyHex || adaW.privKey32,
          });
          el.l1CheckoutStatusPill.textContent = 'Broadcasting Cardano...';
          const bc = await (await fetch('/api/l1/cardano-broadcast', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ signedTxHex: signed.rawHex, txHash: signed.txid }),
          })).json();
          if (!bc.ok) throw new Error(bc.error || 'Cardano Minswap broadcast failed');
          el.l1CheckoutStatusPill.textContent = 'Submitted (Cardano Minswap)';
          el.l1CheckoutReceipt.textContent = `Rail    : Atomic Cardano Minswap DEX\nPair    : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}\nTX Hash : ${bc.txHash || signed.txid}\nAccount : ${adaW.address}`;
          showToast(`Cardano Minswap swap broadcast: ${(bc.txHash || signed.txid).slice(0, 14)}...`);
          return;
        }

        throw new Error(`Browser direct atomic DEX signer enabled for XAH, XRP, SOL, XLM, EVM, ALGO & ADA; use your ${ck.fromMeta.chain} wallet for ${ck.quote.fromAsset}`);
      }

      // A2. Single-Tx Chained Multi-Hop Origin Execution (XRPL Cross-Currency Payment, Stellar PathPayment+Memo, EVM DEX->Deposit, LI.FI, Skip Go)
      if (execMode === 'passthrough_upstream' && ck.solverQuote?.chainedXrplCrossCurrency) {
        const w = loadedLocalSigner?.xrp || loadedLocalSigner?.XRP;
        if (!w?.address || !w?.seed) {
          throw new Error('Load local signer JSON with xrp.address & xrp.seed to sign chained XRPL Cross-Currency swap');
        }
        const acc = await (await fetch(`/api/l1/xrpl-account?address=${encodeURIComponent(w.address)}`, { cache: 'no-store' })).json();
        if (!acc.ok || !acc.exists) throw new Error(`XRPL account ${w.address} not funded`);
        const cc = ck.solverQuote.chainedXrplCrossCurrency;
        const sendMaxObj = ck.fromMeta.issuer
          ? {
              currency: encodeXrplCurrencyCodeBrowser(ck.fromMeta.onChainCode || ck.quote.fromAsset),
              issuer: ck.fromMeta.issuer,
              value: amounts.formatAtomicToDecimal(ck.quote.amtIn, decOf(ck.quote.fromAsset)),
            }
          : ck.quote.amtIn.toString();
        const isNumericTag = /^\d+$/.test(String(ck.memo || '').trim());
        const payTx = txCodecs.buildXrplPayment({
          account: w.address,
          destination: ck.depositAddr,
          amount: String(cc.deliverAtomic),
          sendMax: sendMaxObj,
          feeDrops: String(acc.recommendedFeeDrops || '25'),
          sequence: Number(acc.sequence),
          ...(isNumericTag ? { destinationTag: Number(ck.memo) } : (ck.memo ? { memoText: ck.memo } : {})),
        });
        const signed = txCodecs.signXrplSingleSigAny(payTx, w.seed);
        el.l1CheckoutStatusPill.textContent = 'Broadcasting 1-Tx XRPL Multi-Hop...';
        const bc = await (await fetch('/api/l1/xrpl-broadcast', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ txBlobHex: signed.txBlobHex, txHash: signed.txHash }),
        })).json();
        if (!bc.ok) throw new Error(bc.error || bc.engineResult || 'XRPL cross-currency payment failed');
        const hop2Venue = ck.solverQuote.legs?.[1]?.venue || 'near_intents_1click';
        if (hop2Venue === 'near_intents_1click') {
          await fetch('/api/federation/passthrough-notify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ venue: 'near_intents_1click', txHash: bc.txHash, depositAddress: ck.depositAddr }),
          }).catch(() => {});
        }
        showToast(`Chained XRPL DEX + Cross-Chain tx validated: ${bc.txHash.slice(0, 14)}...`);
        startLivePassthroughPolling(ck, bc.txHash);
        return;
      }

      if (execMode === 'passthrough_upstream' && ck.solverQuote?.chainedStellarPathPayment) {
        const xlmW = loadedLocalSigner?.xlm || loadedLocalSigner?.XLM;
        if (!xlmW?.address || !(xlmW.privKey32 || xlmW.privKeyHex || xlmW.secretKeyHex)) {
          throw new Error('Load local signer JSON with xlm.address & xlm.privKeyHex to sign chained Stellar SDEX swap');
        }
        const acc = await (await fetch(`/api/l1/stellar-account?address=${encodeURIComponent(xlmW.address)}`, { cache: 'no-store' })).json();
        if (!acc.ok || !acc.exists) throw new Error(`Stellar account ${xlmW.address} not funded`);
        const resolveStellarAsset = (sym, meta) => (meta?.issuer ? { code: meta.onChainCode || sym, issuer: meta.issuer } : 'XLM');
        const hop0OutSym = ck.solverQuote.legs?.[0]?.outputAsset || 'XLM';
        const hop0OutMeta = client.SUPERDEX_COMPLIANT_CATALOG[hop0OutSym];
        const hop0MinOut = (BigInt(ck.solverQuote.legs?.[0]?.guaranteedOutAtomic || '1') * BigInt(10000 - slippageBps)) / 10000n;
        const priv32 = client.hexToBytes(xlmW.privKeyHex || xlmW.secretKeyHex || xlmW.privKey32);
        const txBody = txCodecs.buildStellarPathPaymentStrictSendTx({
          source: xlmW.address,
          destination: ck.depositAddr,
          sendAsset: resolveStellarAsset(ck.quote.fromAsset, ck.fromMeta),
          sendAmountStroops: ck.quote.amtIn,
          destAsset: resolveStellarAsset(hop0OutSym, hop0OutMeta),
          destMinStroops: hop0MinOut > 0n ? hop0MinOut : 1n,
          path: Array.isArray(ck.solverQuote.stellarPath) ? ck.solverQuote.stellarPath : [],
          feeStroops: 200,
          sequence: BigInt(acc.nextSequence || (BigInt(acc.sequence || '0') + 1n)),
          memoText: ck.memo || '',
        });
        const sig = txCodecs.signStellarTx(txBody, priv32);
        const env = txCodecs.attachStellarSignatures(txBody, [sig]);
        el.l1CheckoutStatusPill.textContent = 'Broadcasting 1-Tx Stellar Multi-Hop...';
        const bc = await (await fetch('/api/l1/stellar-broadcast', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ envelopeBase64: env.toString('base64') }),
        })).json();
        if (!bc.ok) throw new Error(bc.error || 'Chained Stellar SDEX broadcast failed');
        showToast(`Chained Stellar SDEX + Cross-Chain tx validated: ${bc.txHash.slice(0, 14)}...`);
        startLivePassthroughPolling(ck, bc.txHash);
        return;
      }

      if (execMode === 'passthrough_upstream' && String(ck.solverQuote?.venue || '').startsWith('evm_dex_aggregator+') && ck.solverQuote?.chainedDestAddr) {
        const chainId = Number(ck.solverQuote.chainId || evm.EVM_CHAIN_IDS[ck.fromMeta.chain] || 1);
        const isErc20 = Boolean(ck.fromMeta.tokenContract);
        const evmLocal = loadedLocalSigner?.eth || loadedLocalSigner?.ETH || loadedLocalSigner?.[ck.fromMeta.chain.toLowerCase()];
        const useMetaMask = Boolean(window.ethereum && typeof window.ethereum.request === 'function' && !evmLocal?.privKeyHex && !evmLocal?.secretKeyHex);
        const senderAddr = useMetaMask ? (await window.ethereum.request({ method: 'eth_requestAccounts' }))?.[0] : evmLocal?.address;
        if (!senderAddr) throw new Error(`Connect EVM wallet or load local signer JSON for ${ck.fromMeta.chain}`);
        const built = await (await fetch('/api/l1/evm-build-dex-tx', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            provider: ck.solverQuote.dexQuote?.provider || (ck.solverQuote.lifiTransactionRequest ? 'lifi' : ''),
            chainId,
            senderAddress: senderAddr,
            recipientAddress: ck.solverQuote.chainedDestAddr,
            slippageBps,
            amountInAtomic: ck.quote.amtIn.toString(),
            nativeValueWei: isErc20 ? '0' : ck.quote.amtIn.toString(),
            dexQuote: ck.solverQuote.dexQuote || null,
            lifiTransactionRequest: ck.solverQuote.lifiTransactionRequest || null,
            approvalAddress: ck.solverQuote.approvalAddress || null,
          }),
        })).json();
        if (!built.ok) throw new Error(built.error || 'Failed to build chained EVM DEX tx');
        const accQs = new URLSearchParams({
          chainId: String(chainId),
          address: senderAddr,
          ...(isErc20 ? { token: ck.fromMeta.tokenContract } : {}),
          ...(isErc20 && built.approvalAddress ? { spender: built.approvalAddress } : {}),
        });
        const acc = await (await fetch(`/api/l1/evm-account?${accQs.toString()}`, { cache: 'no-store' })).json();
        if (!acc.ok) throw new Error(acc.error || 'Failed to read EVM account');
        let txHash;
        if (useMetaMask) {
          if (isErc20 && built.approvalAddress && BigInt(acc.allowanceAtomic || '0') < ck.quote.amtIn) {
            await window.ethereum.request({
              method: 'eth_sendTransaction',
              params: [{ from: senderAddr, to: ck.fromMeta.tokenContract, data: evm.encodeErc20Approve(built.approvalAddress, ck.quote.amtIn) }],
            });
          }
          txHash = await window.ethereum.request({
            method: 'eth_sendTransaction',
            params: [{ from: senderAddr, to: built.to, data: built.data, value: `0x${BigInt(built.value || '0').toString(16)}` }],
          });
        } else {
          const privHex = evmLocal.privKeyHex || evmLocal.secretKeyHex || evmLocal.privKey32;
          let nonce = BigInt(acc.nonce || '0');
          if (isErc20 && built.approvalAddress && BigInt(acc.allowanceAtomic || '0') < ck.quote.amtIn) {
            const appr = evm.signEvmTransaction({
              chainId, nonce, to: ck.fromMeta.tokenContract, value: 0n,
              data: evm.encodeErc20Approve(built.approvalAddress, ck.quote.amtIn), gasLimit: 75000n,
              maxFeePerGas: BigInt(acc.maxFeePerGasWei), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei), privKey32: privHex,
            });
            await fetch('/api/l1/evm-broadcast', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ chainId, rawTxHex: appr.rawHex }) });
            nonce += 1n;
          }
          const signed = evm.signEvmTransaction({
            chainId, nonce, to: built.to, value: BigInt(built.value || '0'), data: built.data,
            gasLimit: BigInt(built.gasLimit || '400000'), maxFeePerGas: BigInt(acc.maxFeePerGasWei), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei), privKey32: privHex,
          });
          const bc = await (await fetch('/api/l1/evm-broadcast', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ chainId, rawTxHex: signed.rawHex }) })).json();
          if (!bc.ok) throw new Error(bc.error || 'Chained EVM DEX broadcast failed');
          txHash = bc.txHash;
        }
        await fetch('/api/federation/passthrough-notify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ venue: 'near_intents_1click', txHash, depositAddress: ck.solverQuote.chainedDestAddr }),
        }).catch(() => {});
        el.l1CheckoutStatusPill.textContent = 'Bridging 1-Tx EVM Multi-Hop...';
        showToast(`Chained EVM DEX + Cross-Chain tx submitted: ${String(txHash).slice(0, 14)}...`);
        startLivePassthroughPolling(ck, txHash);
        return;
      }

      // A3. Cross-Chain Contract/IBC Execution (LI.FI / Rubic / Relay EVM/SOL & Skip Go Cosmos IBC — 1-Hop OR Chained Multi-Hop)
      if (
        execMode === 'passthrough_upstream' &&
        (String(ck.solverQuote?.venue || '').startsWith('lifi_crosschain') ||
          String(ck.solverQuote?.venue || '').startsWith('rubic_crosschain') ||
          String(ck.solverQuote?.venue || '').startsWith('relay_intents')) &&
        ck.solverQuote?.lifiTransactionRequest
      ) {
        const tr = ck.solverQuote.lifiTransactionRequest;
        if (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(ck.fromMeta.chain)) {
          const chainId = Number(tr.chainId || ck.solverQuote.fromChainId || evm.EVM_CHAIN_IDS[ck.fromMeta.chain] || 1);
          const isErc20 = Boolean(ck.fromMeta.tokenContract);
          const evmLocal = getSignerWalletForChain(ck.fromMeta.chain);
          const useMetaMask = Boolean(window.ethereum && typeof window.ethereum.request === 'function' && !evmLocal?.privKeyHex && !evmLocal?.secretKeyHex);
          const senderAddr = useMetaMask ? (await window.ethereum.request({ method: 'eth_requestAccounts' }))?.[0] : evmLocal?.address;
          if (!senderAddr) throw new Error(`Connect EVM wallet or load local signer JSON for ${ck.fromMeta.chain}`);
          const normSender = String(senderAddr).replace(/^xdc/i, '0x');
          const accQs = new URLSearchParams({
            chainId: String(chainId),
            address: normSender,
            ...(isErc20 ? { token: ck.fromMeta.tokenContract } : {}),
            ...(isErc20 && ck.solverQuote.approvalAddress ? { spender: ck.solverQuote.approvalAddress } : {}),
          });
          const acc = await (await fetch(`/api/l1/evm-account?${accQs.toString()}`, { cache: 'no-store' })).json();
          if (!acc.ok) throw new Error(acc.error || 'Failed to read EVM account state');
          const useLegacy = chainId === 50 || chainId === 295;
          let txHash;
          if (useMetaMask) {
            if (isErc20 && ck.solverQuote.approvalAddress && BigInt(acc.allowanceAtomic || '0') < ck.quote.amtIn) {
              await window.ethereum.request({
                method: 'eth_sendTransaction',
                params: [{ from: normSender, to: ck.fromMeta.tokenContract, data: evm.encodeErc20Approve(ck.solverQuote.approvalAddress, ck.quote.amtIn) }],
              });
            }
            txHash = await window.ethereum.request({
              method: 'eth_sendTransaction',
              params: [{ from: normSender, to: tr.to, data: tr.data, value: `0x${BigInt(tr.value || '0').toString(16)}` }],
            });
          } else {
            const privHex = evmLocal.privKeyHex || evmLocal.secretKeyHex || evmLocal.privKey32;
            let nonce = BigInt(acc.nonce || '0');
            if (isErc20 && ck.solverQuote.approvalAddress && BigInt(acc.allowanceAtomic || '0') < ck.quote.amtIn) {
              const appr = evm.signEvmTransaction({
                chainId, nonce, to: ck.fromMeta.tokenContract, value: 0n,
                data: evm.encodeErc20Approve(ck.solverQuote.approvalAddress, ck.quote.amtIn), gasLimit: 75000n,
                ...(useLegacy ? { type: 0, gasPrice: BigInt(acc.gasPriceWei) } : { type: 2, maxFeePerGas: BigInt(acc.maxFeePerGasWei), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei) }),
                privKey32: privHex,
              });
              await fetch('/api/l1/evm-broadcast', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ chainId, rawTxHex: appr.rawHex }) });
              nonce += 1n;
            }
            const signed = evm.signEvmTransaction({
              chainId, nonce, to: tr.to, value: BigInt(tr.value || '0'), data: tr.data,
              gasLimit: BigInt(tr.gasLimit || '450000'),
              ...(useLegacy ? { type: 0, gasPrice: BigInt(acc.gasPriceWei) } : { type: 2, maxFeePerGas: BigInt(acc.maxFeePerGasWei), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei) }),
              privKey32: privHex,
            });
            const bc = await (await fetch('/api/l1/evm-broadcast', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ chainId, rawTxHex: signed.rawHex }) })).json();
            if (!bc.ok) throw new Error(bc.error || `${ck.solverQuote.venue} EVM broadcast failed`);
            txHash = bc.txHash;
          }
          el.l1CheckoutStatusPill.textContent = `Bridging via ${ck.solverQuote.venue}...`;
          showToast(`Cross-chain EVM tx submitted: ${String(txHash).slice(0, 14)}...`);
          startLivePassthroughPolling(ck, txHash);
          return;
        }
        if (ck.fromMeta.chain === 'SOL' && tr.data) {
          const solW = getSignerWalletForChain('SOL');
          if (!solW?.address || !(solW.privKeyHex || solW.secretKeyHex || solW.privKey32)) {
            throw new Error('Load local signer JSON with sol.address & sol.secretKeyHex for Solana bridge swaps');
          }
          const signed = txCodecs.signSolanaWireTransaction({
            wireBase64: tr.data,
            signerPriv32: client.hexToBytes(solW.secretKeyHex || solW.privKeyHex || solW.privKey32),
            requireFeePayer: true,
          });
          const bc = await (await fetch('/api/l1/solana-broadcast', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ signedTxBase64: signed.signedBase64 }),
          })).json();
          if (!bc.ok) throw new Error(bc.error || 'Solana cross-chain broadcast failed');
          el.l1CheckoutStatusPill.textContent = `Bridging via ${ck.solverQuote.venue}...`;
          showToast(`Solana cross-chain tx broadcast: ${bc.txHash.slice(0, 14)}...`);
          startLivePassthroughPolling(ck, bc.txHash);
          return;
        }
      }

      if (execMode === 'passthrough_upstream' && String(ck.solverQuote?.venue || '').startsWith('skip_go') && ck.solverQuote?.skipRoute && ck.fromMeta.chain === 'ATOM') {
        const atomW = loadedLocalSigner?.atom || loadedLocalSigner?.ATOM;
        if (!atomW?.address || !(atomW.privKeyHex || atomW.secretKeyHex || atomW.privKey32)) {
          throw new Error('Load local signer JSON with atom.address & atom.privKeyHex for Skip Go Cosmos IBC swaps');
        }
        const route = ck.solverQuote.skipRoute;
        const hrpMap = { 'cosmoshub-4': 'cosmos', 'osmosis-1': 'osmo', 'noble-1': 'noble', 'axelar-dojo-1': 'axelar', 'neutron-1': 'neutron', 'stride-1': 'stride' };
        const externalTargetAddr = ck.solverQuote.chainedDestAddr || ck.destAddr;
        const addressList = (route.required_chain_addresses || []).map((cid) => {
          const s = String(cid);
          if (/^\d+$/.test(s) || s === 'solana') return externalTargetAddr;
          return cosmos.convertCosmosAddressPrefix(atomW.address, hrpMap[s] || 'cosmos');
        });
        const built = await (await fetch('/api/l1/cosmos-swap-tx', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ routeResp: route, addressList, cosmosAddress: atomW.address, slippageBps }),
        })).json();
        if (!built.ok || !built.msgs?.[0]?.multi_chain_msg) throw new Error(built.error || 'Failed to build Skip Go IBC msg');
        const msg = cosmos.parseSkipGoCosmosMsg(built.msgs[0].multi_chain_msg);
        const signed = cosmos.buildAndSignCosmosTx({
          messages: [msg],
          chainId: built.chainId || 'cosmoshub-4',
          accountNumber: BigInt(built.accountNumber || '0'),
          sequence: BigInt(built.sequence || '0'),
          gasLimit: 350000,
          feeAmount: [{ denom: 'uatom', amount: '9000' }],
          privKey32: atomW.privKeyHex || atomW.secretKeyHex || atomW.privKey32,
        });
        const bc = await (await fetch('/api/l1/cosmos-broadcast', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ txBytesBase64: signed.txBytesBase64 }),
        })).json();
        if (!bc.ok) throw new Error(bc.error || 'Cosmos IBC broadcast failed');
        el.l1CheckoutStatusPill.textContent = 'IBC Bridging (Skip Go)...';
        showToast(`Cosmos Skip Go IBC tx broadcast: ${bc.txHash.slice(0, 14)}...`);
        startLivePassthroughPolling(ck, bc.txHash);
        return;
      }

      // A4. Automated Multi-Step Relay Execution (Forward Composite, Reverse Composite, Solver-to-Solver & Active Multi-Hop)
      if (execMode === 'multihop_auto_relay') {
        const legs = Array.isArray(ck.solverQuote?.legs) ? ck.solverQuote.legs : [];
        if (legs.length < 2) throw new Error('Invalid multi-hop relay legs; refresh quote');
        const hop0 = legs[0];
        const hop0OutMeta = client.SUPERDEX_COMPLIANT_CATALOG[hop0.outputAsset];
        const relayW = ck.relayWallets?.[hop0OutMeta?.chain] || deriveRelayWalletForChain(hop0OutMeta?.chain);
        if (!relayW?.address) {
          throw new Error(`Unable to derive non-custodial relay wallet for intermediate chain ${hop0OutMeta?.chain}`);
        }
        const relayAddressesByChain = {};
        for (const [k, w] of Object.entries(ck.relayWallets || {})) {
          if (w?.address) relayAddressesByChain[k] = w.address;
        }
        relayAddressesByChain[hop0OutMeta.chain] = relayW.address;
        const relayCheckpoint = {
          id: `rel_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`,
          route: ck.solverQuote.route || [],
          legs,
          currentLegIdx: 0,
          relayAddressesByChain,
          destAddr: ck.destAddr,
          minFinalOutAtomic: ck.minOutAtomic || ck.solverQuote.guaranteedOutAtomic || '1',
          createdAtMs: Date.now(),
          status: 'hop_0_pending',
          lastError: null,
        };
        saveActiveRelayCheckpoint(relayCheckpoint);

        el.l1CheckoutStatusPill.textContent = `Executing Hop 1/${legs.length}...`;
        const logLines = [
          `Mode       : Automated ${legs.length}-Hop Non-Custodial Relay`,
          `Relay ID   : ${relayCheckpoint.id}`,
          `Route      : ${(ck.solverQuote.route || []).join(' -> ')}`,
          `Relay Addr : ${hop0OutMeta.chain} ${relayW.address}${relayW.ephemeral ? ' (deterministic in-RAM key)' : ''}`,
          `Final Dest : ${ck.destAddr}`,
        ];
        const flushLog = () => {
          el.l1CheckoutReceipt.classList.remove('hidden');
          el.l1CheckoutReceipt.textContent = logLines.join('\n');
        };
        flushLog();

        const executeRelayDownstream = async (legIdx, arrivedAmtAtomic) => {
          const curLeg = legs[legIdx];
          if (!curLeg) return;
          relayCheckpoint.currentLegIdx = legIdx;
          relayCheckpoint.status = `hop_${legIdx}_executing`;
          saveActiveRelayCheckpoint(relayCheckpoint);

          const isFinal = legIdx === legs.length - 1;
          const curInMeta = client.SUPERDEX_COMPLIANT_CATALOG[curLeg.inputAsset];
          const curOutMeta = client.SUPERDEX_COMPLIANT_CATALOG[curLeg.outputAsset];
          const curWallet = ck.relayWallets?.[curInMeta?.chain] || deriveRelayWalletForChain(curInMeta?.chain);
          const nextDest = isFinal
            ? ck.destAddr
            : (ck.relayWallets?.[curOutMeta?.chain] || deriveRelayWalletForChain(curOutMeta?.chain))?.address;
          const legAmt = BigInt(arrivedAmtAtomic || curLeg.amountInAtomic || '0');
          el.l1CheckoutStatusPill.textContent = `Executing Hop ${legIdx + 1}/${legs.length}...`;
          logLines.push(`Hop ${legIdx + 1}/${legs.length}    : Signing ${curLeg.inputAsset} -> ${curLeg.outputAsset} (${curLeg.venue})...`);
          flushLog();

          try {
            // Downstream Federated Solver Leg (BOTH rfq_vault AND rfq_bonded_inbound across ALL 27 pivot chains!)
            if (curLeg.venue === 'rfq_vault' || curLeg.venue === 'rfq_bonded_inbound') {
              const isBonded = curLeg.venue === 'rfq_bonded_inbound';
              let subSq = curLeg.solverQuote || null;
              // Auto-requote if sub-quote expired while waiting for Hop 1 confirmation
              if (!subSq || Number(subSq.expiresAtMs || 0) <= Date.now() + 5000) {
                logLines.push(`Hop ${legIdx + 1} Note : Sub-quote expired after Hop 1; auto-requoting solver...`);
                flushLog();
                for (let attempt = 1; attempt <= 3; attempt++) {
                  const rq = await (await fetch('/api/federation/quote', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                      inputAsset: curLeg.inputAsset,
                      outputAsset: curLeg.outputAsset,
                      amountInAtomic: legAmt.toString(),
                      activateXahAccount: Boolean(ck.wantActivateXah && curLeg.outputAsset === 'EVR'),
                      slippageBps,
                      timeoutMs: 4500,
                    }),
                  })).json().catch(() => null);
                  if (rq?.ok && rq.bestSolverQuote) {
                    const reqMin = (BigInt(curLeg.guaranteedOutAtomic || '1') * BigInt(10000 - slippageBps)) / 10000n;
                    if (BigInt(rq.bestSolverQuote.guaranteedOutAtomic) >= reqMin) {
                      subSq = rq.bestSolverQuote;
                      break;
                    }
                  }
                }
              }
              const minOutFinal = (BigInt(subSq?.guaranteedOutAtomic || curLeg.guaranteedOutAtomic || '1') * BigInt(10000 - slippageBps)) / 10000n;
              let targetAddr;
              let txMemo;
              let openedIntentId = null;

              if (isBonded || subSq?.executionMode === 'rfq_bonded_inbound') {
                if (!liveClient) throw new Error('Live BFT cluster connection required for bonded solver leg');
                if (!subSq?.depositAddress) throw new Error('Bonded solver sub-quote missing inbound depositAddress');
                traderNonce += 1;
                const openRes = await liveClient.submitSignedAction({
                  action: 'open_bonded_inbound_rfq',
                  trader: traderIdentity.traderId,
                  nonce: traderNonce,
                  inputAsset: curLeg.inputAsset,
                  outputAsset: curLeg.outputAsset,
                  amountIn: legAmt.toString(),
                  minAmountOut: (minOutFinal > 0n ? minOutFinal : 1n).toString(),
                  solverQuote: subSq,
                  destAddr: nextDest,
                  refundAddr: curWallet.address,
                }, traderIdentity.secretKeyHex);
                const openEv = (openRes?.accepted?.[0]?.response?.outputs || []).find((o) => o && o.type === 'rfq_bonded_inbound_opened');
                openedIntentId = openEv?.intentId || null;
                targetAddr = subSq.depositAddress;
                txMemo = subSq.depositMemo || `SDEX1:IN:${subSq.quoteId}`;
              } else {
                targetAddr = engineState.vaultAddresses[curInMeta.chain];
                if (!targetAddr) throw new Error(`No ${curInMeta.chain} threshold vault configured for solver hop`);
                txMemo = client.buildSwapMemo({
                  outputAsset: curLeg.outputAsset,
                  destChain: curOutMeta.chain,
                  destAddr: nextDest,
                  minOutAtomic: (minOutFinal > 0n ? minOutFinal : 1n).toString(),
                  activateXahAccount: Boolean(ck.wantActivateXah && curLeg.outputAsset === 'EVR'),
                });
              }

              const sent = await signAndBroadcastChainTransfer({
                chain: curInMeta.chain,
                asset: curLeg.inputAsset,
                wallet: curWallet,
                toAddr: targetAddr,
                amountAtomic: legAmt,
                memo: txMemo,
              });
              if (openedIntentId && liveClient) {
                traderNonce += 1;
                await liveClient.submitSignedAction({
                  action: 'claim_rfq_inbound',
                  trader: traderIdentity.traderId,
                  nonce: traderNonce,
                  intentId: openedIntentId,
                  txid: sent.txid,
                }, traderIdentity.secretKeyHex).catch(() => {});
              }
              logLines.push(`Hop ${legIdx + 1} TX   : ${sent.txid} -> ${shortenAddr(targetAddr, 8, 6)} (${curInMeta.chain})`);
              flushLog();
              relayCheckpoint.status = 'settled_submitted';
              removeActiveRelayCheckpoint(relayCheckpoint.id);
              startLiveRfqPolling(ck, sent.txid);
              return;
            }

            // Fresh live quote for downstream DEX / cross-chain bridge leg (auto-requote up to 3 attempts within slippage)
            let sq = null;
            let lastReason = 'downstream_quote_failed';
            const expectedFloor = (BigInt(curLeg.guaranteedOutAtomic || '1') * BigInt(10000 - slippageBps * 2)) / 10000n;
            for (let attempt = 1; attempt <= 3; attempt++) {
              const qRes = await (await fetch('/api/federation/quote', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  inputAsset: curLeg.inputAsset,
                  outputAsset: curLeg.outputAsset,
                  amountInAtomic: legAmt.toString(),
                  slippageBps,
                  dry: false,
                  destAddr: nextDest,
                  refundAddr: curWallet.address,
                  preferredExecutionMode: 'passthrough_upstream',
                  timeoutMs: 7500,
                }),
              })).json().catch(() => null);
              if (qRes?.ok && qRes.bestSolverQuote) {
                const gotOut = BigInt(qRes.bestSolverQuote.guaranteedOutAtomic || '0');
                if (gotOut >= expectedFloor || attempt === 3) {
                  sq = qRes.bestSolverQuote;
                  break;
                }
                lastReason = `slippage_exceeded:${gotOut}<${expectedFloor}`;
              } else {
                lastReason = qRes?.reason || lastReason;
              }
            }
            if (!sq) throw new Error(`Downstream hop ${legIdx + 1} quote failed (${lastReason})`);

            let hopTxid = null;
            if (curLeg.venue === 'evm_dex_aggregator' && sq.dexQuote) {
              const chainId = Number(sq.chainId || 1);
              const built = await (await fetch('/api/l1/evm-build-dex-tx', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  provider: sq.dexQuote.provider,
                  chainId,
                  senderAddress: curWallet.address,
                  recipientAddress: nextDest,
                  slippageBps,
                  amountInAtomic: legAmt.toString(),
                  nativeValueWei: curInMeta.tokenContract ? '0' : legAmt.toString(),
                  dexQuote: sq.dexQuote,
                }),
              })).json();
              if (!built.ok) throw new Error(built.error || 'Downstream EVM DEX build failed');
              const acc = await (await fetch(`/api/l1/evm-account?chainId=${chainId}&address=${encodeURIComponent(curWallet.address)}`, { cache: 'no-store' })).json();
              if (!acc.ok) throw new Error('Downstream EVM account read failed');
              const signed = evm.signEvmTransaction({
                chainId, nonce: BigInt(acc.nonce || '0'), to: built.to, value: BigInt(built.value || '0'),
                data: built.data, gasLimit: BigInt(built.gasLimit || '350000'),
                maxFeePerGas: BigInt(acc.maxFeePerGasWei), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei),
                privKey32: curWallet.privKeyHex,
              });
              const bc = await (await fetch('/api/l1/evm-broadcast', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ chainId, rawTxHex: signed.rawHex }),
              })).json();
              if (!bc.ok) throw new Error(bc.error || 'Downstream EVM DEX broadcast failed');
              hopTxid = bc.txHash;
            } else if (curLeg.venue === 'solana_jupiter' && sq.jupiterQuote) {
              const txJson = await (await fetch('/api/l1/jupiter-swap-tx', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ quoteResponse: sq.jupiterQuote, userPublicKey: curWallet.address }),
              })).json();
              if (!txJson.ok || !txJson.swapTransaction) throw new Error(txJson.error || 'Downstream Jupiter tx failed');
              const signedSol = txCodecs.signSolanaWireTransaction({
                wireBase64: txJson.swapTransaction,
                signerPriv32: client.hexToBytes(curWallet.secretKeyHex || curWallet.privKeyHex),
                requireFeePayer: true,
              });
              const bc = await (await fetch('/api/l1/solana-broadcast', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ signedTxBase64: signedSol.signedBase64 || signedSol.wireBase64 }),
              })).json();
              if (!bc.ok) throw new Error(bc.error || 'Downstream Solana broadcast failed');
              hopTxid = bc.txHash;
            } else if (curLeg.venue === 'cardano_minswap' && sq.minswapEstimate) {
              const built = await (await fetch('/api/l1/cardano-swap-tx', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ estimate: sq.minswapEstimate, senderAddress: curWallet.address, slippageBps }),
              })).json();
              if (!built.ok || !built.cbor) throw new Error(built.error || 'Downstream Minswap build failed');
              const signed = cardano.signUnsignedCardanoTxCbor({ unsignedTxHexOrBuf: built.cbor, privKey32: curWallet.privKeyHex });
              const bc = await (await fetch('/api/l1/cardano-broadcast', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ signedTxHex: signed.rawHex, txHash: signed.txid }),
              })).json();
              if (!bc.ok) throw new Error(bc.error || 'Downstream Cardano broadcast failed');
              hopTxid = bc.txHash || signed.txid;
            } else if (curLeg.venue === 'algorand_vestige' && sq.vestigeQuote) {
              const built = await (await fetch('/api/l1/algorand-swap-tx', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ vestigeQuote: sq.vestigeQuote, senderAddress: curWallet.address, slippageBps }),
              })).json();
              if (!built.ok || !Array.isArray(built.txns)) throw new Error(built.error || 'Downstream Vestige build failed');
              const signed = algorand.signAlgorandAtomicTxGroup({ txns: built.txns, privKey32: curWallet.privKeyHex, signerAddress: curWallet.address });
              const bc = await (await fetch('/api/l1/algorand-broadcast', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ signedGroupBase64: signed.signedGroupBase64 }),
              })).json();
              if (!bc.ok) throw new Error(bc.error || 'Downstream Algorand broadcast failed');
              hopTxid = bc.txHash;
            } else if (sq.lifiTransactionRequest && ['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(curInMeta.chain)) {
              const tr = sq.lifiTransactionRequest;
              const cid = Number(tr.chainId || evm.EVM_CHAIN_IDS[curInMeta.chain] || 1);
              const acc = await (await fetch(`/api/l1/evm-account?chainId=${cid}&address=${encodeURIComponent(curWallet.address.replace(/^xdc/i, '0x'))}`, { cache: 'no-store' })).json();
              const useLegacy = cid === 50 || cid === 295;
              const signed = evm.signEvmTransaction({
                chainId: cid, nonce: BigInt(acc.nonce || '0'), to: tr.to, value: BigInt(tr.value || '0'),
                data: tr.data, gasLimit: BigInt(tr.gasLimit || '450000'),
                ...(useLegacy ? { type: 0, gasPrice: BigInt(acc.gasPriceWei) } : { type: 2, maxFeePerGas: BigInt(acc.maxFeePerGasWei), maxPriorityFeePerGas: BigInt(acc.maxPriorityFeePerGasWei) }),
                privKey32: curWallet.privKeyHex,
              });
              const bc = await (await fetch('/api/l1/evm-broadcast', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ chainId: cid, rawTxHex: signed.rawHex }),
              })).json();
              if (!bc.ok) throw new Error(bc.error || 'Downstream bridge EVM broadcast failed');
              hopTxid = bc.txHash;
            } else if (sq.depositAddress) {
              const isNumTag = /^\d+$/.test(String(sq.depositMemo || '').trim());
              const sent = await signAndBroadcastChainTransfer({
                chain: curInMeta.chain,
                asset: curLeg.inputAsset,
                wallet: curWallet,
                toAddr: sq.depositAddress,
                amountAtomic: legAmt,
                memo: sq.depositMemo || '',
                isNumericTag: isNumTag,
              });
              hopTxid = sent.txid;
              if (sq.venue === 'near_intents_1click') {
                await fetch('/api/federation/passthrough-notify', {
                  method: 'POST', headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ venue: 'near_intents_1click', txHash: hopTxid, depositAddress: sq.depositAddress }),
                }).catch(() => {});
              }
            } else {
              throw new Error(`No executable payload returned for downstream venue ${sq.venue}`);
            }

            logLines.push(`Hop ${legIdx + 1} TX   : ${hopTxid} (${sq.venue} -> ${shortenAddr(nextDest, 8, 6)})`);
            el.l1CheckoutStatusPill.textContent = isFinal ? 'Settled Multi-Hop' : `Hop ${legIdx + 1} Submitted`;
            flushLog();
            if (isFinal) {
              removeActiveRelayCheckpoint(relayCheckpoint.id);
              showToast(`Auto ${legs.length}-hop swap SETTLED to ${shortenAddr(ck.destAddr, 8, 6)}!`);
            } else {
              await executeRelayDownstream(legIdx + 1, legs[legIdx + 1]?.amountInAtomic);
            }
          } catch (downErr) {
            relayCheckpoint.status = 'failed_recoverable';
            relayCheckpoint.lastError = downErr?.message || String(downErr);
            saveActiveRelayCheckpoint(relayCheckpoint);
            logLines.push(`Hop ${legIdx + 1} ERR  : ${relayCheckpoint.lastError}`);
            logLines.push(`Recovery   : Funds remain in your deterministic ${curInMeta.chain} relay wallet (${curWallet?.address}). Use Recover / Sweep below.`);
            flushLog();
            el.l1CheckoutStatusPill.textContent = 'Hop Failed — Sweep Available';
            renderRelayRecoveryAction(relayCheckpoint);
            throw downErr;
          }
        };

        // Reverse Composite / Solver-to-Solver: Hop 0 is a Federated Solver Leg (rfq_vault | rfq_bonded_inbound)
        if (hop0.venue === 'rfq_vault' || hop0.venue === 'rfq_bonded_inbound') {
          const originWallet = getSignerWalletForChain(ck.fromMeta.chain);
          if (!originWallet) throw new Error(`Load local signer JSON for ${ck.fromMeta.chain} to execute Hop 1`);
          const subSq = hop0.solverQuote;
          const minOut0 = (BigInt(subSq?.guaranteedOutAtomic || hop0.guaranteedOutAtomic || '1') * BigInt(10000 - slippageBps)) / 10000n;
          let target0;
          let memo0;
          let openedIntentId = null;
          if (hop0.venue === 'rfq_bonded_inbound' || subSq?.executionMode === 'rfq_bonded_inbound') {
            if (!liveClient) throw new Error('Live BFT cluster connection required for bonded Hop 1');
            traderNonce += 1;
            const openRes = await liveClient.submitSignedAction({
              action: 'open_bonded_inbound_rfq',
              trader: traderIdentity.traderId,
              nonce: traderNonce,
              inputAsset: hop0.inputAsset,
              outputAsset: hop0.outputAsset,
              amountIn: ck.quote.amtIn.toString(),
              minAmountOut: (minOut0 > 0n ? minOut0 : 1n).toString(),
              solverQuote: subSq,
              destAddr: relayW.address,
              refundAddr: originWallet.address,
            }, traderIdentity.secretKeyHex);
            const openEv = (openRes?.accepted?.[0]?.response?.outputs || []).find((o) => o && o.type === 'rfq_bonded_inbound_opened');
            openedIntentId = openEv?.intentId || null;
            target0 = subSq.depositAddress;
            memo0 = subSq.depositMemo || `SDEX1:IN:${subSq.quoteId}`;
          } else {
            target0 = engineState.vaultAddresses[ck.fromMeta.chain];
            if (!target0) throw new Error(`No ${ck.fromMeta.chain} threshold vault configured for Hop 1`);
            memo0 = client.buildSwapMemo({
              outputAsset: hop0.outputAsset,
              destChain: hop0OutMeta.chain,
              destAddr: relayW.address,
              minOutAtomic: (minOut0 > 0n ? minOut0 : 1n).toString(),
            });
          }
          const sent0 = await signAndBroadcastChainTransfer({
            chain: ck.fromMeta.chain,
            asset: hop0.inputAsset,
            wallet: originWallet,
            toAddr: target0,
            amountAtomic: ck.quote.amtIn,
            memo: memo0,
          });
          if (openedIntentId && liveClient) {
            traderNonce += 1;
            await liveClient.submitSignedAction({
              action: 'claim_rfq_inbound',
              trader: traderIdentity.traderId,
              nonce: traderNonce,
              intentId: openedIntentId,
              txid: sent0.txid,
            }, traderIdentity.secretKeyHex).catch(() => {});
          }
          logLines.push(`Hop 1 TX   : ${sent0.txid} (${hop0.venue} -> relay ${shortenAddr(relayW.address, 8, 6)})`);
          flushLog();
          el.l1CheckoutStatusPill.textContent = `Hop 1/${legs.length} Confirming (BFT)...`;
          stopLiveRfqPolling();
          liveRfqPollTimer = setInterval(async () => {
            if (!liveClient) return;
            try {
              const res = await liveClient.getRfqIntents({});
              const match = (res?.value?.intents || []).find((it) =>
                (openedIntentId && it.id === openedIntentId) ||
                (it.inputAsset === hop0.inputAsset && it.outputAsset === hop0.outputAsset && it.destAddr === relayW.address)
              );
              if (match && match.status === 'settled') {
                stopLiveRfqPolling();
                logLines.push(`Hop 1/${legs.length}    : SETTLED on BFT -> triggering Hop 2/${legs.length} automatically...`);
                flushLog();
                await executeRelayDownstream(1, legs[1]?.amountInAtomic);
              }
            } catch {
              // keep polling
            }
          }, 6000);
          showToast(`Hop 1 (${hop0.inputAsset} -> ${hop0.outputAsset}) broadcast! Hop 2 will auto-execute on BFT settlement.`);
          return;
        }

        // Standard Forward Composite / Multi-Hop: Allocate Leg 0 targeting intermediate non-custodial relay address
        const refund0 = signerAddressForChain(loadedLocalSigner, ck.fromMeta.chain) || deriveRelayWalletForChain(ck.fromMeta.chain)?.address || null;
        const leg0Res = await (await fetch('/api/federation/quote', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            inputAsset: hop0.inputAsset,
            outputAsset: hop0.outputAsset,
            amountInAtomic: ck.quote.amtIn.toString(),
            slippageBps,
            dry: false,
            destAddr: relayW.address,
            refundAddr: refund0,
            preferredExecutionMode: 'passthrough_upstream',
            timeoutMs: 7500,
          }),
        })).json();
        if (!leg0Res?.ok || !leg0Res.bestSolverQuote) {
          throw new Error(leg0Res?.reason || `Hop 1 (${hop0.inputAsset} -> ${hop0.outputAsset}) allocation failed`);
        }
        const leg0Quote = leg0Res.bestSolverQuote;
        logLines.push(`Hop 1/${legs.length}    : Allocated ${leg0Quote.venue} -> ${shortenAddr(relayW.address, 8, 6)}`);
        let hop0Txid = null;
        const originWallet = getSignerWalletForChain(ck.fromMeta.chain);
        if (leg0Quote.depositAddress) {
          ck.depositAddr = leg0Quote.depositAddress;
          ck.memo = leg0Quote.depositMemo || '';
          logLines.push(`Hop 1 Dep  : ${leg0Quote.depositAddress}${leg0Quote.depositMemo ? ` (memo: ${leg0Quote.depositMemo})` : ''}`);
          if (originWallet) {
            const isNumTag = /^\d+$/.test(String(ck.memo || '').trim());
            const sent0 = await signAndBroadcastChainTransfer({
              chain: ck.fromMeta.chain,
              asset: hop0.inputAsset,
              wallet: originWallet,
              toAddr: leg0Quote.depositAddress,
              amountAtomic: ck.quote.amtIn,
              memo: ck.memo || '',
              isNumericTag: isNumTag,
            });
            hop0Txid = sent0.txid;
            logLines.push(`Hop 1 TX   : ${hop0Txid} (auto-broadcast from loaded signer)`);
            if (leg0Quote.venue === 'near_intents_1click') {
              await fetch('/api/federation/passthrough-notify', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ venue: 'near_intents_1click', txHash: hop0Txid, depositAddress: leg0Quote.depositAddress }),
              }).catch(() => {});
            }
          } else {
            const uriInfo = client.buildL1DepositUri({
              chain: ck.fromMeta.chain,
              vaultAddress: ck.depositAddr,
              amountDecimal: ck.amountDecimal || '0',
              memo: ck.memo || '',
              assetConfig: ck.fromMeta,
            });
            ck.uri = uriInfo.uri;
            el.l1CheckoutUriLink.href = uriInfo.uri;
            if (el.l1CheckoutQrBox) el.l1CheckoutQrBox.classList.remove('hidden');
            renderLiveCheckoutQr();
          }
        }
        flushLog();
        el.l1CheckoutStatusPill.textContent = hop0Txid ? `Hop 1/${legs.length} Settling (Auto-Relay)` : `Hop 1/${legs.length} Armed (Auto-Relay)`;
        stopLiveRfqPolling();
        if (leg0Quote.depositAddress || hop0Txid) {
          liveRfqPollTimer = setInterval(async () => {
            try {
              const qs = new URLSearchParams({ venue: leg0Quote.venue });
              if (leg0Quote.depositAddress) qs.set('depositAddress', leg0Quote.depositAddress);
              if (hop0Txid) qs.set('txid', hop0Txid);
              if (leg0Quote.relayRequestId) qs.set('requestId', leg0Quote.relayRequestId);
              if (leg0Quote.rubicExchangeId) qs.set('exchangeId', leg0Quote.rubicExchangeId);
              const st = await (await fetch(`/api/federation/passthrough-status?${qs.toString()}`, { cache: 'no-store' })).json();
              if (st?.ok && st.status === 'SUCCESS') {
                stopLiveRfqPolling();
                logLines.push(`Hop 1/${legs.length}    : SETTLED -> triggering Hop 2/${legs.length} automatically...`);
                flushLog();
                await executeRelayDownstream(1, legs[1]?.amountInAtomic);
              }
            } catch {
              // keep polling
            }
          }, 6000);
        }
        showToast(hop0Txid
          ? `Hop 1 broadcast (${String(hop0Txid).slice(0, 12)}...). SuperDex will auto-execute Hop 2 on settlement.`
          : `Auto ${legs.length}-hop relay armed: send Hop 1 deposit and SuperDex executes Hop 2 automatically.`);
        return;
      }

      // B0. Validator-Verified Bonded Solver Inbound (`rfq_bonded_inbound`)
      if (execMode === 'rfq_bonded_inbound') {
        const originWallet = getSignerWalletForChain(ck.fromMeta.chain);
        if (!originWallet) throw new Error(`Load local signer JSON for ${ck.fromMeta.chain} to execute bonded solver swap`);
        if (!liveClient) throw new Error('Connect to live Evernode cluster before executing bonded solver swap');
        el.l1CheckoutStatusPill.textContent = 'Locking Solver Bond...';
        traderNonce += 1;
        const openRes = await liveClient.submitSignedAction({
          action: 'open_bonded_inbound_rfq',
          trader: traderIdentity.traderId,
          nonce: traderNonce,
          inputAsset: ck.quote.fromAsset,
          outputAsset: ck.quote.toAsset,
          amountIn: ck.quote.amtIn.toString(),
          minAmountOut: (ck.minOutAtomic || ck.solverQuote.guaranteedOutAtomic).toString(),
          solverQuote: ck.solverQuote,
          destAddr: ck.destAddr,
          refundAddr: originWallet.address,
        }, traderIdentity.secretKeyHex);
        const openEv = (openRes?.accepted?.[0]?.response?.outputs || []).find((o) => o && o.type === 'rfq_bonded_inbound_opened');
        if (!openRes.ok || !openEv?.intentId) {
          throw new Error(`Cluster rejected open_bonded_inbound_rfq (${JSON.stringify(openRes?.accepted?.[0]?.response || openRes?.errors)})`);
        }
        el.l1CheckoutStatusPill.textContent = `Broadcasting ${ck.fromMeta.chain}...`;
        const sent = await signAndBroadcastChainTransfer({
          chain: ck.fromMeta.chain,
          asset: ck.quote.fromAsset,
          wallet: originWallet,
          toAddr: ck.depositAddr,
          amountAtomic: ck.quote.amtIn,
          memo: ck.memo,
        });
        el.l1CheckoutStatusPill.textContent = 'Submitting BFT Inbound Proof...';
        traderNonce += 1;
        await liveClient.submitSignedAction({
          action: 'claim_rfq_inbound',
          trader: traderIdentity.traderId,
          nonce: traderNonce,
          intentId: openEv.intentId,
          txid: sent.txid,
        }, traderIdentity.secretKeyHex);
        el.l1CheckoutStatusPill.textContent = `Bonded Inbound Sent (${ck.fromMeta.chain})`;
        showToast(`${ck.fromMeta.chain} bonded inbound tx broadcast (${String(sent.txid).slice(0, 14)}...). Validators verifying...`);
        startLiveRfqPolling(ck, sent.txid);
        return;
      }

      // B. Direct XRPL / Xahau origin-chain transfer (works for BOTH rfq_vault AND passthrough_upstream!)
      if (ck.fromMeta.chain === 'XAH' || ck.fromMeta.chain === 'XRP') {
        const isXah = ck.fromMeta.chain === 'XAH';
        const w = isXah ? loadedLocalSigner?.xah : (loadedLocalSigner?.xrp || loadedLocalSigner?.XRP);
        const amountObj = ck.fromMeta.issuer
          ? {
              currency: encodeXrplCurrencyCodeBrowser(ck.fromMeta.onChainCode || ck.quote.fromAsset),
              issuer: ck.fromMeta.issuer,
              value: amounts.formatAtomicToDecimal(ck.quote.amtIn, decOf(ck.quote.fromAsset)),
            }
          : ck.quote.amtIn.toString();
        const isNumericTag = execMode === 'passthrough_upstream' && /^\d+$/.test(String(ck.memo || '').trim());
        if ((!w?.address || !w?.seed) && getXrplExtensionProvider()) {
          el.l1CheckoutStatusPill.textContent = `Approve in ${getXrplExtensionProvider().name}...`;
          const extRes = await signAndBroadcastViaXrplExtension({
            chain: ck.fromMeta.chain,
            destination: ck.depositAddr,
            amountObj,
            memo: ck.memo,
            isNumericTag,
          });
          el.l1CheckoutStatusPill.textContent = `Sent via ${extRes.wallet}`;
          el.l1CheckoutReceipt.textContent = [
            `Wallet    : ${extRes.wallet}`,
            `Pair      : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}`,
            `TX Hash   : ${extRes.txid}`,
            `Dest      : ${ck.depositAddr}`,
          ].join('\n');
          showToast(`${ck.fromMeta.chain} payment broadcast via ${extRes.wallet}: ${extRes.txid.slice(0, 12)}...`);
          if (execMode === 'passthrough_upstream') startLivePassthroughPolling(ck, extRes.txid);
          else startLiveRfqPolling(ck, extRes.txid);
          return;
        }
        if (!w?.address || !w?.seed) {
          throw new Error(`Loaded signer JSON missing ${isXah ? 'xah' : 'xrp'}.address / seed (or connect Crossmark/GemWallet)`);
        }
        const acctEndpoint = isXah ? '/api/l1/xahau-account' : '/api/l1/xrpl-account';
        const bcEndpoint = isXah ? '/api/l1/xahau-broadcast' : '/api/l1/xrpl-broadcast';
        const accRes = await fetch(`${acctEndpoint}?address=${encodeURIComponent(w.address)}`, { cache: 'no-store' });
        const acc = await accRes.json();
        if (!acc.ok || !acc.exists) throw new Error(`${ck.fromMeta.chain} sender ${w.address} not funded`);
        const txFields = txCodecs.buildXrplPayment({
          account: w.address,
          destination: ck.depositAddr,
          amount: amountObj,
          feeDrops: String(acc.recommendedFeeDrops || (isXah ? '1500' : '25')),
          sequence: Number(acc.sequence),
          ...(isXah ? { networkId: 21337 } : {}),
          ...(isNumericTag ? { destinationTag: Number(ck.memo) } : (ck.memo ? { memoText: ck.memo } : {})),
        });
        const signed = txCodecs.signXrplSingleSigAny(txFields, w.seed);
        el.l1CheckoutStatusPill.textContent = `Broadcasting ${ck.fromMeta.chain}...`;
        const bcRes = await fetch(bcEndpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ txBlobHex: signed.txBlobHex, txHash: signed.txHash }),
        });
        const bc = await bcRes.json();
        if (!bc.ok) throw new Error(bc.error || bc.engineResult || `${ck.fromMeta.chain} broadcast failed`);
        el.l1CheckoutStatusPill.textContent = `${ck.fromMeta.chain} Validated #${bc.ledgerIndex || 'ok'}`;
        showToast(`${ck.fromMeta.chain} Mainnet deposit validated: ${bc.txHash.slice(0, 14)}...`);
        if (execMode === 'passthrough_upstream') {
          await fetch('/api/federation/passthrough-notify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ venue: ck.solverQuote.venue, txHash: bc.txHash, depositAddress: ck.depositAddr }),
          }).catch(() => {});
          startLivePassthroughPolling(ck, bc.txHash);
        } else {
          startLiveRfqPolling(ck, bc.txHash);
        }
        return;
      }

      if (ck.fromMeta.chain === 'XMR') {
        const xmrW = loadedLocalSigner.xmr;
        const enote = xmrW?.enote || (Array.isArray(xmrW?.enotes) ? xmrW.enotes[0] : null);
        if (!xmrW?.spendPrivHex || !xmrW?.viewPrivHex || !enote) {
          throw new Error('Loaded signer JSON missing xmr spendPrivHex / viewPrivHex / enote');
        }
        el.l1CheckoutStatusPill.textContent = 'Fetching 16 Decoys...';
        const decRes = await fetch('/api/l1/monero-decoys', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ globalIndex: enote.globalIndex, ringSize: 16 }),
        });
        const dec = await decRes.json();
        if (!dec.ok || !Array.isArray(dec.ring) || dec.ring.length !== 16) {
          throw new Error(dec.error || 'Failed to gather 16 Monero Mainnet decoys');
        }
        el.l1CheckoutStatusPill.textContent = 'Signing RingCT v2...';
        const feePiconero = monero.estimateMoneroFeePiconero(1, 2, {
          feePerBytePiconero: BigInt(dec.feePerBytePiconero || '20000'),
          quantizationMask: BigInt(dec.quantizationMask || '10000'),
        });
        const enoteAmt = BigInt(enote.amountPiconero);
        const changeAmt = enoteAmt - ck.quote.amtIn - feePiconero;
        if (changeAmt <= 0n) {
          throw new Error(`Monero enote (${enoteAmt}) too small for deposit (${ck.quote.amtIn}) + fee (${feePiconero})`);
        }
        const signedXmr = monero.signSingleKeyMoneroRingCtTx({
          inputs: [{
            ...enote,
            amountPiconero: enoteAmt,
            ring: dec.ring,
          }],
          outputs: [
            { address: ck.depositAddr, amountPiconero: ck.quote.amtIn, isChange: false },
            { address: xmrW.address, amountPiconero: changeAmt, isChange: true },
          ],
          feePiconero,
          spendPrivKey: xmrW.spendPrivHex,
          viewPrivKey: xmrW.viewPrivHex,
          network: 'mainnet',
        });
        el.l1CheckoutStatusPill.textContent = 'Broadcasting XMR...';
        const bcRes = await fetch('/api/l1/monero-broadcast', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rawHex: signedXmr.rawHex, txid: signedXmr.txid }),
        });
        const bc = await bcRes.json();
        if (!bc.ok) throw new Error(bc.reason || bc.status || bc.error || 'Monero broadcast rejected');
        el.l1CheckoutStatusPill.textContent = 'XMR Broadcast (Ring 16)';
        showToast(`Monero Mainnet RingCT v2 broadcast: ${signedXmr.txid.slice(0, 14)}...`);
        startLiveRfqPolling(ck, signedXmr.txid);
        return;
      }

      // C. Universal Non-Custodial L1 Origin Transfer for ALL remaining 25 chains (BTC, LTC, DOGE, ZEC, DASH, SOL, ADA, NIGHT, ALGO, NEAR, ATOM, SUI, IOTA, KAS, DOT, ETH, AVAX, FLR, XDC, HBAR, VET, XLM, XPR, CC)
      const originWallet = getSignerWalletForChain(ck.fromMeta.chain);
      if (!originWallet && (
        (ck.fromMeta.chain === 'SOL' && window.solana && typeof window.solana.connect === 'function') ||
        (['ETH', 'AVAX', 'FLR', 'XDC', 'HBAR'].includes(ck.fromMeta.chain) && window.ethereum && typeof window.ethereum.request === 'function')
      )) {
        el.l1CheckoutStatusPill.textContent = `Approve in ${ck.fromMeta.chain === 'SOL' ? 'Phantom' : 'MetaMask'}...`;
        const extSent = await signAndBroadcastViaBrowserExtension({
          chain: ck.fromMeta.chain,
          asset: ck.quote.fromAsset,
          toAddr: ck.depositAddr,
          amountAtomic: ck.quote.amtIn,
          memo: ck.memo || '',
        });
        el.l1CheckoutStatusPill.textContent = `Sent via ${extSent.wallet}`;
        el.l1CheckoutReceipt.textContent = [
          `Wallet    : ${extSent.wallet} (${extSent.sender})`,
          `Pair      : ${ck.quote.fromAsset} -> ${ck.quote.toAsset}`,
          `TX Hash   : ${extSent.txid}`,
          `Dest      : ${ck.depositAddr}`,
        ].join('\n');
        showToast(`${ck.fromMeta.chain} payment broadcast via ${extSent.wallet}: ${String(extSent.txid).slice(0, 12)}...`);
        if (execMode === 'passthrough_upstream') {
          if (ck.solverQuote?.venue === 'near_intents_1click') {
            await fetch('/api/federation/passthrough-notify', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ venue: 'near_intents_1click', txHash: extSent.txid, depositAddress: ck.depositAddr }),
            }).catch(() => {});
          }
          startLivePassthroughPolling(ck, extSent.txid);
        } else {
          startLiveRfqPolling(ck, extSent.txid);
        }
        return;
      }
      if (!originWallet) {
        throw new Error(`Load local signer JSON with ${ck.fromMeta.chain.toLowerCase()} credentials or scan Wallet URI to deposit ${ck.quote.fromAsset}`);
      }
      el.l1CheckoutStatusPill.textContent = `Broadcasting ${ck.fromMeta.chain}...`;
      const isNumTag = execMode === 'passthrough_upstream' && /^\d+$/.test(String(ck.memo || '').trim());
      const sent = await signAndBroadcastChainTransfer({
        chain: ck.fromMeta.chain,
        asset: ck.quote.fromAsset,
        wallet: originWallet,
        toAddr: ck.depositAddr,
        amountAtomic: ck.quote.amtIn,
        memo: ck.memo || '',
        isNumericTag: isNumTag,
      });
      el.l1CheckoutStatusPill.textContent = `${ck.fromMeta.chain} Broadcast`;
      showToast(`${ck.fromMeta.chain} Mainnet deposit broadcast: ${String(sent.txid).slice(0, 14)}...`);
      if (execMode === 'passthrough_upstream') {
        if (ck.solverQuote?.venue === 'near_intents_1click') {
          await fetch('/api/federation/passthrough-notify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ venue: 'near_intents_1click', txHash: sent.txid, depositAddress: ck.depositAddr }),
          }).catch(() => {});
        }
        startLivePassthroughPolling(ck, sent.txid);
      } else {
        startLiveRfqPolling(ck, sent.txid);
      }
      return;
    } catch (err) {
      el.l1CheckoutStatusPill.textContent = 'Broadcast Error';
      el.l1CheckoutReceipt.textContent = `Error: ${err.message}`;
      showFeedback(el.swapFeedback, `L1 signing/broadcast failed: ${err.message}`, true);
      el.btnL1SignBroadcast.disabled = false;
    }
  }

  async function handleConnectLiveCluster({ silentToast = false } = {}) {
    const raw = el.clusterEndpoints.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    const quorum = Number(el.clusterQuorum.value || 1);
    if (raw.length === 0) {
      el.clusterConnectStatus.textContent = 'Enter at least one wss:// validator endpoint.';
      return;
    }
    el.clusterConnectStatus.textContent = `Querying ${raw.length} validators for ${quorum}-of-${raw.length} quorum…`;
    liveClient = new client.SuperDexQuorumClient({ endpoints: raw, quorumThreshold: quorum, timeoutMs: 7500, writeTimeoutMs: 45000 });
    try {
      const [statusRes, vaultsRes] = await Promise.all([
        liveClient.queryReadQuorum({ type: 'status' }),
        liveClient.queryReadQuorum({ type: 'vaults' }),
      ]);
      if (statusRes.quorumMet && statusRes.value) {
        el.liveStatusDot.className = 'status-dot emerald';
        el.clusterConnectStatus.textContent = `Quorum verified (${statusRes.agreedCount}/${statusRes.totalEndpoints}) · Round #${statusRes.value.lastRound}`;
        if (!liveEngineState) liveEngineState = initLiveClusterState();
        if (vaultsRes.quorumMet && vaultsRes.value?.vaultAddresses) {
          liveEngineState.vaultAddresses = { ...liveEngineState.vaultAddresses, ...vaultsRes.value.vaultAddresses };
          if (vaultsRes.value.vaultTotals) liveEngineState.vaultTotals = { ...liveEngineState.vaultTotals, ...vaultsRes.value.vaultTotals };
        }
        if (statusRes.value.treasuryBalances) {
          liveEngineState.treasuryBalances = { ...liveEngineState.treasuryBalances, ...statusRes.value.treasuryBalances };
        }
        liveEngineState.lastRound = statusRes.value.lastRound || liveEngineState.lastRound;
        if (currentMode === 'live') engineState = liveEngineState;
        renderAll();
        if (!silentToast) showToast(`Connected to Evernode Quorum (${statusRes.agreedCount}/${statusRes.totalEndpoints})`);
      } else {
        el.liveStatusDot.className = 'status-dot crimson';
        el.clusterConnectStatus.textContent = `Quorum not met (${statusRes.agreedCount}/${quorum} required). Awaiting live validators.`;
      }
    } catch (err) {
      el.liveStatusDot.className = 'status-dot crimson';
      el.clusterConnectStatus.textContent = `Connection error: ${err.message}`;
    }
  }

  async function autoConnectFromHostedMeta() {
    try {
      const r = await fetch('/superdex-meta.json', { cache: 'no-store' });
      if (!r.ok) return;
      const meta = await r.json();
      hostedClusterMeta = meta;
      if (!meta || !Array.isArray(meta.endpoints) || meta.endpoints.length === 0) return;
      el.clusterEndpoints.value = meta.endpoints.join('\n');
      el.clusterQuorum.value = String(meta.quorumThreshold || meta.endpoints.length);
      enterLiveMode({ openClusterDrawer: false });
      await handleConnectLiveCluster({ silentToast: true });
    } catch {
      // Static file or offline launch without /superdex-meta.json — stay in Sandbox
    }
  }

  // -------------------------------------------------------------------------
  // Navigation, Drawer Toggles, Theme & Event Wiring
  // -------------------------------------------------------------------------
  function setWorkspaceView(viewName, { skipHash = false } = {}) {
    const resolvedView = viewName === 'vaults' ? 'explore' : viewName;
    activeView = resolvedView;
    el.workspaceNav.querySelectorAll('.nav-link').forEach((btn) => {
      const match = btn.dataset.view === resolvedView;
      btn.classList.toggle('active', match);
      btn.setAttribute('aria-selected', match ? 'true' : 'false');
    });
    if (el.mobileSheetLinks) {
      el.mobileSheetLinks.querySelectorAll('[data-mobile-nav]').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.mobileNav === resolvedView);
      });
    }
    el.viewTrade.classList.toggle('active', resolvedView === 'trade');
    if (el.viewExplore) el.viewExplore.classList.toggle('active', resolvedView === 'explore');
    el.viewBook.classList.toggle('active', resolvedView === 'book');
    if (el.viewVaults) el.viewVaults.classList.toggle('active', false);
    // Floating orbs are always active on Trade hero and hidden on Explore / Orderbook
    el.floatingOrbs.classList.toggle('is-minimal', resolvedView !== 'trade');
    syncMobileTokenBuyBar();
    if (resolvedView === 'book') {
      requestAnimationFrame(() => {
        if (activeView === 'book') renderOrderbookPanel();
      });
    }

    if (!skipHash) {
      const nextHash = resolvedView === 'explore'
        ? (activeTokenPage ? tokenRouteOf(activeTokenPage) : '#/explore')
        : resolvedView === 'book'
          ? '#/orderbook'
          : '#trade';
      if (window.location.hash !== nextHash) {
        window.location.hash = nextHash;
      }
    }
  }

  function setRailsDrawerOpen(next) {
    railsDrawerOpen = Boolean(next);
    el.tradeStage.classList.toggle('rails-open', railsDrawerOpen);
    el.companionDrawer.setAttribute('aria-hidden', railsDrawerOpen ? 'false' : 'true');
    el.btnToggleRails.classList.toggle('active', railsDrawerOpen);
    el.btnToggleRails.setAttribute('aria-expanded', railsDrawerOpen ? 'true' : 'false');
    el.btnInlineCompare.classList.toggle('active', railsDrawerOpen);
  }

  function setExecTab(tabName) {
    activeExecTab = tabName;
    el.execModeTabs.querySelectorAll('.uni-mode-tab').forEach((b) => {
      const match = b.dataset.execTab === tabName;
      b.classList.toggle('active', match);
      b.setAttribute('aria-selected', match ? 'true' : 'false');
    });
    if (tabName === 'rfq') {
      settlementMode = 'rfq';
    } else if (tabName === 'ultra' || tabName === 'stream') {
      settlementMode = 'auto';
    }
    el.settlementModeGroup.querySelectorAll('.uni-seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.mode === settlementMode);
    });
    delete el.inlineLimitPrice.dataset.userEdited;
    renderSwapPanel();
  }

  function resolveEffectiveTheme(pref) {
    if (pref === 'auto') {
      return window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    }
    return pref === 'light' ? 'light' : 'dark';
  }

  function applyTheme(pref) {
    const mode = pref === 'auto' || pref === 'light' || pref === 'dark' ? pref : 'dark';
    themePref = mode;
    const effective = resolveEffectiveTheme(mode);
    const root = document.documentElement;
    root.classList.add('theme-switching');
    root.setAttribute('data-theme', effective);
    try { localStorage.setItem('superdex-theme', mode); } catch {}
    el.themeSeg.querySelectorAll('.uni-seg-btn').forEach((b) => {
      const isAct = b.dataset.themePick === mode;
      b.classList.toggle('active', isAct);
      b.setAttribute('aria-checked', isAct ? 'true' : 'false');
    });
    void root.offsetHeight;
    requestAnimationFrame(() => {
      root.classList.remove('theme-switching');
    });
  }

  function initTheme() {
    let saved = 'dark';
    try { saved = localStorage.getItem('superdex-theme') || 'dark'; } catch {}
    applyTheme(saved);
    if (window.matchMedia) {
      const mq = window.matchMedia('(prefers-color-scheme: light)');
      const onChange = () => { if (themePref === 'auto') applyTheme('auto'); };
      if (mq.addEventListener) mq.addEventListener('change', onChange);
    }
  }

  function showPrefsPane(pane) {
    activePrefsPane = pane === 'lang' || pane === 'curr' ? pane : 'root';
    if (el.prefsPaneRoot) el.prefsPaneRoot.classList.toggle('hidden', activePrefsPane !== 'root');
    if (el.prefsPaneLang) el.prefsPaneLang.classList.toggle('hidden', activePrefsPane !== 'lang');
    if (el.prefsPaneCurr) el.prefsPaneCurr.classList.toggle('hidden', activePrefsPane !== 'curr');
    if (el.prefsPopover) el.prefsPopover.scrollTop = 0;
  }

  function renderPrefsLists() {
    const curLangObj = LANGUAGE_CATALOG.find((l) => l.code === activeLang) || LANGUAGE_CATALOG[0];
    if (el.prefsLangCurrent) el.prefsLangCurrent.textContent = curLangObj.native;
    if (el.prefsCurrCurrent) el.prefsCurrCurrent.textContent = activeCurrency;

    if (el.prefsLangList) {
      el.prefsLangList.innerHTML = LANGUAGE_CATALOG
        .map((l) => `<button type="button" class="prefs-option-row${l.code === activeLang ? ' active' : ''}" data-pick-lang="${l.code}" role="option" aria-selected="${l.code === activeLang ? 'true' : 'false'}">
          <span class="prefs-lang-stack">
            <span class="prefs-lang-native">${l.native}</span>
            <span class="prefs-lang-en">${l.english}</span>
          </span>
          ${l.code === activeLang ? PREFS_CHECK_SVG : ''}
        </button>`)
        .join('');
    }

    if (el.prefsCurrList) {
      el.prefsCurrList.innerHTML = CURRENCY_CATALOG
        .map((c) => `<button type="button" class="prefs-option-row${c.code === activeCurrency ? ' active' : ''}" data-pick-curr="${c.code}" role="option" aria-selected="${c.code === activeCurrency ? 'true' : 'false'}">
          <span class="prefs-option-left">
            ${Icons.getCurrencyFlagSvg(c.code, 20)}
            <span class="prefs-curr-code">${c.code}</span>
          </span>
          ${c.code === activeCurrency ? PREFS_CHECK_SVG : ''}
        </button>`)
        .join('');
    }
  }

  function setCurrency(code, { skipRender = false } = {}) {
    activeCurrency = CURRENCY_MAP[code] ? code : 'USD';
    try { localStorage.setItem('superdex-currency', activeCurrency); } catch {}
    renderPrefsLists();
    if (!skipRender) {
      renderFloatingOrbs();
      renderAll();
    }
  }

  function applyLanguage(langCode, { skipRender = false } = {}) {
    activeLang = I18N_STRINGS[langCode] ? langCode : 'en';
    document.documentElement.lang = activeLang;
    try { localStorage.setItem('superdex-lang', activeLang); } catch {}
    document.querySelectorAll('[data-i18n]').forEach((node) => {
      const key = node.dataset.i18n;
      const val = t(key, '');
      if (val) node.textContent = val;
    });
    document.querySelectorAll('[data-i18n-html]').forEach((node) => {
      const key = node.dataset.i18nHtml;
      const val = t(key, '');
      if (val) node.innerHTML = val;
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
      const key = node.dataset.i18nPlaceholder;
      const val = t(key, '');
      if (val) node.setAttribute('placeholder', val);
    });
    renderPrefsLists();
    if (!skipRender) {
      renderAll();
    }
  }

  function initLocalePreferences() {
    let savedCurr = 'USD';
    let savedLang = 'en';
    try {
      savedCurr = localStorage.getItem('superdex-currency') || 'USD';
      savedLang = localStorage.getItem('superdex-lang') || 'en';
    } catch {}
    setCurrency(savedCurr, { skipRender: true });
    applyLanguage(savedLang, { skipRender: true });
  }

  function populateSelectors() {
    const assetOptions = Object.values(client.SUPERDEX_COMPLIANT_CATALOG)
      .map((a) => `<option value="${a.symbol}">${tickerOf(a.symbol)} (${a.chain})</option>`)
      .join('');
    el.swapFromAsset.innerHTML = assetOptions;
    el.swapToAsset.innerHTML = assetOptions;
    el.swapFromAsset.value = 'XRP';
    el.swapToAsset.value = 'EVR';

    el.bookPairSelect.innerHTML = SANDBOX_CONFIG.pairs
      .map((p) => {
        const { baseAsset, quoteAsset } = amounts.parsePair(p);
        const suffixAsset = quoteAsset.includes('_') ? quoteAsset : (baseAsset.includes('_') ? baseAsset : null);
        const suffix = suffixAsset ? ` · ${Icons.CHAIN_NAMES[client.SUPERDEX_COMPLIANT_CATALOG[suffixAsset]?.chain] || ''}` : '';
        return `<option value="${p}">${tickerOf(baseAsset)} / ${tickerOf(quoteAsset)}${suffix}</option>`;
      })
      .join('');
    el.bookPairSelect.value = selectedPair;
  }

  function closePopovers() {
    el.prefsPopover.classList.add('hidden');
    showPrefsPane('root');
    el.btnPrefsToggle.classList.remove('active');
    el.btnPrefsToggle.setAttribute('aria-expanded', 'false');
    el.settingsPopover.classList.add('hidden');
    el.btnSlippageToggle.classList.remove('active');
    el.btnSlippageToggle.setAttribute('aria-expanded', 'false');
    if (el.pairPickerPopover) {
      el.pairPickerPopover.classList.add('hidden');
      el.btnPairPicker.setAttribute('aria-expanded', 'false');
    }
    if (el.expVolPopover) {
      el.expVolPopover.classList.add('hidden');
      el.btnExpVolTf.classList.remove('active');
      el.btnExpVolTf.setAttribute('aria-expanded', 'false');
    }
    if (el.expNetPopover) {
      el.expNetPopover.classList.add('hidden');
      el.btnExpNet.classList.remove('active');
      el.btnExpNet.setAttribute('aria-expanded', 'false');
    }
    if (el.tokMorePopover) {
      el.tokMorePopover.classList.add('hidden');
      if (el.btnTokMore) el.btnTokMore.setAttribute('aria-expanded', 'false');
    }
    if (el.tokMetricDdPop) {
      el.tokMetricDdPop.classList.add('hidden');
      if (el.btnTokMetricDd) el.btnTokMetricDd.setAttribute('aria-expanded', 'false');
    }
    if (el.tokTfDdPop) {
      el.tokTfDdPop.classList.add('hidden');
      if (el.btnTokTfDd) el.btnTokTfDd.setAttribute('aria-expanded', 'false');
    }
  }

  function closeMobileNavSheet() {
    if (!el.mobileNavSheet) return;
    el.mobileNavSheet.classList.add('hidden');
    if (el.btnMobileMenu) {
      el.btnMobileMenu.classList.remove('active');
      el.btnMobileMenu.setAttribute('aria-expanded', 'false');
    }
  }

  function wireEvents() {
    // Subtle header glass on scroll
    window.addEventListener('scroll', () => {
      el.topbar.classList.toggle('scrolled', window.scrollY > 8);
    }, { passive: true });

    // Re-render active 1:1 SVG chart cleanly on viewport resize
    let chartResizeTimer = null;
    window.addEventListener('resize', () => {
      if (chartResizeTimer) clearTimeout(chartResizeTimer);
      chartResizeTimer = setTimeout(() => {
        if (activeView === 'explore' && activeTokenPage) {
          renderTokenDetailChart(activeTokenPage, tokChartHoverIdx, false);
        } else if (activeView === 'book') {
          renderOrderbookPanel();
        }
      }, 120);
    }, { passive: true });

    window.addEventListener('hashchange', syncFromHash);

    // Workspace navigation
    el.workspaceNav.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.nav-link');
      if (!btn) return;
      if (btn.dataset.view === 'explore') {
        openExploreDirectory();
      } else {
        activeTokenPage = null;
        setWorkspaceView(btn.dataset.view);
      }
    });
    el.brandHomeLink.addEventListener('click', (evt) => {
      evt.preventDefault();
      activeTokenPage = null;
      setWorkspaceView('trade');
    });

    // Mobile Hamburger Bottom-Sheet Drawer
    if (el.btnMobileMenu && el.mobileNavSheet) {
      el.btnMobileMenu.addEventListener('click', (evt) => {
        evt.stopPropagation();
        closePopovers();
        const willOpen = el.mobileNavSheet.classList.contains('hidden');
        el.mobileNavSheet.classList.toggle('hidden', !willOpen);
        el.btnMobileMenu.classList.toggle('active', willOpen);
        el.btnMobileMenu.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      });
      el.mobileNavSheet.addEventListener('click', (evt) => {
        if (evt.target === el.mobileNavSheet) closeMobileNavSheet();
      });
    }
    if (el.mobileSheetCloseBar) {
      el.mobileSheetCloseBar.addEventListener('click', closeMobileNavSheet);
    }
    if (el.mobileSheetLinks) {
      el.mobileSheetLinks.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-mobile-nav]');
        if (!btn) return;
        const targetView = btn.dataset.mobileNav;
        closeMobileNavSheet();
        if (targetView === 'explore') {
          openExploreDirectory();
        } else {
          activeTokenPage = null;
          setWorkspaceView(targetView);
        }
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
    }
    if (el.btnMobileQuorum) {
      el.btnMobileQuorum.addEventListener('click', () => {
        closeMobileNavSheet();
        currentMode = 'live';
        el.modeLive.classList.add('active');
        el.modeSandbox.classList.remove('active');
        el.clusterDrawer.classList.remove('hidden');
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
    }

    // Global Preferences (...) 3-Pane Popover
    el.btnPrefsToggle.addEventListener('click', (evt) => {
      evt.stopPropagation();
      const willOpen = el.prefsPopover.classList.contains('hidden');
      closePopovers();
      if (willOpen) {
        showPrefsPane('root');
        renderPrefsLists();
        el.prefsPopover.classList.remove('hidden');
        el.btnPrefsToggle.classList.add('active');
        el.btnPrefsToggle.setAttribute('aria-expanded', 'true');
      }
    });

    // Prevent clicks inside #prefs-popover (including replaced innerHTML list rows) from triggering document click-outside
    el.prefsPopover.addEventListener('click', (evt) => {
      evt.stopPropagation();
    });

    if (el.btnPrefsLang) {
      el.btnPrefsLang.addEventListener('click', (evt) => {
        evt.stopPropagation();
        showPrefsPane('lang');
      });
    }
    if (el.btnPrefsCurr) {
      el.btnPrefsCurr.addEventListener('click', (evt) => {
        evt.stopPropagation();
        showPrefsPane('curr');
      });
    }
    if (el.btnPrefsLangBack) {
      el.btnPrefsLangBack.addEventListener('click', (evt) => {
        evt.stopPropagation();
        showPrefsPane('root');
      });
    }
    if (el.btnPrefsCurrBack) {
      el.btnPrefsCurrBack.addEventListener('click', (evt) => {
        evt.stopPropagation();
        showPrefsPane('root');
      });
    }
    if (el.prefsLangList) {
      el.prefsLangList.addEventListener('click', (evt) => {
        evt.stopPropagation();
        const btn = evt.target.closest('[data-pick-lang]');
        if (!btn) return;
        applyLanguage(btn.dataset.pickLang);
      });
    }
    if (el.prefsCurrList) {
      el.prefsCurrList.addEventListener('click', (evt) => {
        evt.stopPropagation();
        const btn = evt.target.closest('[data-pick-curr]');
        if (!btn) return;
        setCurrency(btn.dataset.pickCurr);
      });
    }

    el.themeSeg.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-theme-pick]');
      if (!btn) return;
      applyTheme(btn.dataset.themePick);
    });

    // Sandbox vs Live Quorum
    el.modeSandbox.addEventListener('click', () => {
      enterSandboxMode();
    });
    el.modeLive.addEventListener('click', () => {
      enterLiveMode({ openClusterDrawer: true });
      closePopovers();
    });
    el.btnConnectCluster.addEventListener('click', () => handleConnectLiveCluster());

    if (el.btnRefreshSolverQuote) {
      el.btnRefreshSolverQuote.addEventListener('click', async () => {
        if (!activeLiveCheckout) return;
        const ck = activeLiveCheckout;
        el.btnRefreshSolverQuote.disabled = true;
        el.btnRefreshSolverQuote.textContent = 'Refreshing...';
        try {
          await fetchLiveExecutableQuoteNow(ck.quote.fromAsset, ck.quote.toAsset, ck.quote.amtIn, {
            wantActivateXah: ck.wantActivateXah,
          });
          const refreshed = computeRouteMatrix();
          if (refreshed.ok && refreshed.activeQuote?.isExecutableSolverQuote) {
            await openLiveL1Checkout(refreshed.activeQuote, ck.destAddr);
          } else {
            syncCheckoutQuoteLockUi(ck);
            showFeedback(el.swapFeedback, 'No fresh executable solver quote returned yet. Retry in a moment.', true);
          }
        } finally {
          el.btnRefreshSolverQuote.disabled = false;
          el.btnRefreshSolverQuote.textContent = 'Refresh Quote';
        }
      });
    }

    if (el.chkXahRemit) {
      el.chkXahRemit.addEventListener('change', () => renderSwapPanel());
    }
    if (el.btnToggleEvrEmbed && el.evrEmbedBox) {
      el.btnToggleEvrEmbed.addEventListener('click', () => {
        const opening = el.evrEmbedBox.classList.contains('hidden');
        el.evrEmbedBox.classList.toggle('hidden', !opening);
        el.btnToggleEvrEmbed.setAttribute('aria-expanded', opening ? 'true' : 'false');
      });
    }
    if (el.evrPresetsRow) {
      el.evrPresetsRow.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-evr-preset]');
        if (!btn) return;
        const spec = String(btn.dataset.evrPreset || '');
        const fromAsset = el.swapFromAsset.value;
        const fromPx = Number(getUsdPrice(fromAsset) || 0);
        const evrPx = Number(getUsdPrice('EVR') || 0.14);
        let targetUsd = 0;
        if (spec.startsWith('usd:')) targetUsd = Number(spec.slice(4));
        else if (spec.startsWith('evr:')) targetUsd = Number(spec.slice(4)) * (evrPx > 0 ? evrPx : 0.14);
        if (targetUsd > 0 && fromPx > 0) {
          const rawQty = targetUsd / fromPx;
          el.swapAmountIn.value = rawQty >= 100 ? rawQty.toFixed(2) : (rawQty >= 1 ? rawQty.toFixed(4) : rawQty.toFixed(6));
        } else if (targetUsd > 0) {
          el.swapAmountIn.value = '100';
        }
        for (const b of el.evrPresetsRow.querySelectorAll('.evr-preset-btn')) b.classList.remove('active');
        btn.classList.add('active');
        renderSwapPanel();
      });
    }
    if (el.evrInlineDestInput) {
      el.evrInlineDestInput.addEventListener('input', () => {
        const val = el.evrInlineDestInput.value.trim();
        el.depositDestAddr.value = val;
        el.depositDestAddr.dataset.userEdited = val ? '1' : '';
        el.depositDestAddr.dataset.chain = 'XAH';
        autoDetectXahauRecipientStatus(val);
        renderSwapPanel();
      });
    }
    if (el.btnConnectCrossmark) {
      el.btnConnectCrossmark.addEventListener('click', () => { connectXrplExtension(); });
    }
    if (el.btnGenerateXahWallet) {
      el.btnGenerateXahWallet.addEventListener('click', () => {
        try {
          createClientXahauWallet();
        } catch (err) {
          showFeedback(el.swapFeedback, err?.message || 'Failed to generate Xahau wallet', true);
        }
      });
    }
    if (el.btnCloseXahGen && el.xahGeneratedWalletCard) {
      el.btnCloseXahGen.addEventListener('click', () => {
        el.xahGeneratedWalletCard.classList.add('hidden');
      });
    }
    if (el.btnToggleXahSeed && el.xahGenSeed) {
      el.btnToggleXahSeed.addEventListener('click', () => {
        if (!generatedXahWallet) return;
        xahSeedRevealed = !xahSeedRevealed;
        el.xahGenSeed.textContent = xahSeedRevealed ? generatedXahWallet.seed : '•••••••••••••••••••••••••••••';
        el.btnToggleXahSeed.textContent = xahSeedRevealed ? 'Hide' : 'Reveal';
      });
    }
    if (el.btnCopyXahSeed) {
      el.btnCopyXahSeed.addEventListener('click', async () => {
        if (!generatedXahWallet?.seed) return;
        try {
          await navigator.clipboard.writeText(generatedXahWallet.seed);
          showToast('Family Seed copied to clipboard — store it offline.');
        } catch {
          showFeedback(el.swapFeedback, 'Copy failed — click Reveal and copy manually.', true);
        }
      });
    }
    if (el.btnDownloadXahWallet) {
      el.btnDownloadXahWallet.addEventListener('click', () => {
        if (!generatedXahWallet) return;
        const blob = new Blob([JSON.stringify({ xah: generatedXahWallet }, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `superdex-xahau-${generatedXahWallet.address.slice(0, 8)}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast('Downloaded Xahau wallet backup JSON.');
      });
    }
    if (el.btnApplyEvrTwap) {
      el.btnApplyEvrTwap.addEventListener('click', () => {
        setExecTab('stream');
        if (el.swapSlices) el.swapSlices.value = '6';
        renderSwapPanel();
        showToast('Switched to 6x Streaming TWAP to minimize EVR price impact.');
      });
    }
    if (el.btnXamanPay) {
      el.btnXamanPay.addEventListener('click', () => {
        if (!activeLiveCheckout) return;
        startXamanLedgerWatcher(activeLiveCheckout);
        showToast('Scan QR in Xaman — watching ledger for your payment.');
      });
    }
    if (el.btnCloseL1Checkout) {
      el.btnCloseL1Checkout.addEventListener('click', () => {
        stopLiveRfqPolling();
        el.liveL1Checkout.classList.add('hidden');
      });
    }
    if (el.l1WalletFile) {
      el.l1WalletFile.addEventListener('change', async (evt) => {
        const file = evt.target.files && evt.target.files[0];
        if (!file) return;
        try {
          const parsed = JSON.parse(await file.text());
          loadedLocalSigner = parsed;
          const parts = [];
          if (parsed?.xah?.address) parts.push(`XAH ${shortenAddr(parsed.xah.address, 6, 4)}`);
          if (parsed?.xrp?.address || parsed?.XRP?.address) parts.push(`XRP ${shortenAddr(parsed.xrp?.address || parsed.XRP?.address, 6, 4)}`);
          if (parsed?.sol?.address || parsed?.SOL?.address) parts.push(`SOL ${shortenAddr(parsed.sol?.address || parsed.SOL?.address, 6, 4)}`);
          if (parsed?.xmr?.address) parts.push(`XMR ${shortenAddr(parsed.xmr.address, 6, 4)}`);
          el.l1WalletFileStatus.textContent = `Signer loaded in RAM (${parts.join(' · ') || 'ready'})`;
          if (activeLiveCheckout) {
            if (activeLiveCheckout.executionMode === 'passthrough_upstream' && !activeLiveCheckout.passthroughAllocated && el.l1RefundAddrInput && !el.l1RefundAddrInput.value.trim()) {
              const autoRef = signerAddressForChain(parsed, activeLiveCheckout.fromMeta.chain);
              if (autoRef) el.l1RefundAddrInput.value = autoRef;
            }
            syncCheckoutQuoteLockUi(activeLiveCheckout);
          }
        } catch (err) {
          loadedLocalSigner = null;
          el.l1WalletFileStatus.textContent = `Invalid signer JSON: ${err.message}`;
          el.btnL1SignBroadcast.disabled = true;
        } finally {
          if (el.l1WalletFile) el.l1WalletFile.value = '';
        }
      });
    }
    if (el.btnL1SignBroadcast) {
      el.btnL1SignBroadcast.addEventListener('click', handleSignAndBroadcastLiveL1);
    }
    if (el.btnL1AllocatePassthrough) {
      el.btnL1AllocatePassthrough.addEventListener('click', async () => {
        if (!activeLiveCheckout) return;
        const refundVal = (el.l1RefundAddrInput?.value || '').trim();
        await allocateLivePassthroughCheckout(activeLiveCheckout, refundVal);
      });
    }
    if (el.btnL1QrUri) {
      el.btnL1QrUri.addEventListener('click', () => {
        l1CheckoutQrMode = 'uri';
        renderLiveCheckoutQr();
      });
    }
    if (el.btnL1QrAddr) {
      el.btnL1QrAddr.addEventListener('click', () => {
        l1CheckoutQrMode = 'addr';
        renderLiveCheckoutQr();
      });
    }
    if (el.btnToggleL1Qr && el.l1CheckoutQrPanel) {
      el.btnToggleL1Qr.addEventListener('click', () => {
        const willHide = !el.l1CheckoutQrPanel.classList.contains('hidden');
        el.l1CheckoutQrPanel.classList.toggle('hidden', willHide);
        el.btnToggleL1Qr.textContent = willHide ? 'Show QR' : 'Hide QR';
        el.btnToggleL1Qr.setAttribute('aria-expanded', willHide ? 'false' : 'true');
        if (!willHide) renderLiveCheckoutQr();
      });
    }
    if (el.btnToggleDepositQr && el.depositQrPanel) {
      el.btnToggleDepositQr.addEventListener('click', () => {
        const willShow = el.depositQrPanel.classList.contains('hidden');
        el.depositQrPanel.classList.toggle('hidden', !willShow);
        el.btnToggleDepositQr.textContent = willShow ? 'Hide QR' : 'QR Code';
        el.btnToggleDepositQr.setAttribute('aria-expanded', willShow ? 'true' : 'false');
        if (willShow) {
          const fromMeta = client.SUPERDEX_COMPLIANT_CATALOG[el.swapFromAsset.value];
          renderDepositDrawerQr(el.depositUriText.textContent.trim(), fromMeta?.chain);
        }
      });
    }

    // 1-Click Copy Ed25519 Key
    el.btnRotateKey.addEventListener('click', () => {
      if (navigator.clipboard) navigator.clipboard.writeText(traderIdentity.publicKeyHex).catch(() => {});
      showToast(`Copied Ed25519 pubkey: ${traderIdentity.publicKeyHex.slice(0, 18)}…`);
    });

    // Optional 0-Vault XMR Simulation Pill (if present)
    if (el.btnZeroVaultSim) {
      el.btnZeroVaultSim.addEventListener('click', () => toggleZeroVaultXmrSim());
    }

    // Mode Tabs (Swap / Limit / Stream / 0-Prefund)
    el.execModeTabs.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.uni-mode-tab');
      if (!btn) return;
      setExecTab(btn.dataset.execTab);
    });

    // Slide-Out Jumper Settlement Rails Companion Drawer
    el.btnToggleRails.addEventListener('click', () => setRailsDrawerOpen(!railsDrawerOpen));
    el.btnInlineCompare.addEventListener('click', () => setRailsDrawerOpen(!railsDrawerOpen));
    el.btnCloseRails.addEventListener('click', () => setRailsDrawerOpen(false));

    // Quote Ring Refresh Pulse
    el.btnRefreshQuote.addEventListener('click', () => {
      el.btnRefreshQuote.classList.add('spinning');
      el.quoteRingCircle.style.animation = 'none';
      void el.quoteRingCircle.offsetWidth;
      el.quoteRingCircle.style.animation = '';
      const fromAsset = el.swapFromAsset.value;
      const toAsset = el.swapToAsset.value;
      const rawAmt = el.swapAmountIn.value.trim();
      if (fromAsset && toAsset && fromAsset !== toAsset && rawAmt && /^\d+(\.\d+)?$/.test(rawAmt)) {
        const amtIn = toAtomic(rawAmt, fromAsset);
        if (amtIn > 0n) scheduleExecutableQuoteFetch(fromAsset, toAsset, amtIn, { immediate: true });
      } else {
        renderSwapPanel();
      }
      setTimeout(() => el.btnRefreshQuote.classList.remove('spinning'), 360);
    });

    // Settings Gear Popover
    el.btnSlippageToggle.addEventListener('click', (evt) => {
      evt.stopPropagation();
      const willOpen = el.settingsPopover.classList.contains('hidden');
      closePopovers();
      if (willOpen) {
        el.settingsPopover.classList.remove('hidden');
        el.btnSlippageToggle.classList.add('active');
        el.btnSlippageToggle.setAttribute('aria-expanded', 'true');
      }
    });

    // Close popovers on outside click
    document.addEventListener('click', (evt) => {
      if (
        !evt.target.closest('.prefs-anchor')
        && !evt.target.closest('.settings-anchor')
        && !evt.target.closest('.pair-picker-anchor')
        && !evt.target.closest('.exp-dropdown-anchor')
        && !evt.target.closest('.tok-more-anchor')
        && !evt.target.closest('.tok-dd-anchor')
      ) {
        closePopovers();
      }
    });

    // Slippage & Settlement Mode
    el.slippageGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.uni-seg-btn');
      if (!btn) return;
      el.slippageGroup.querySelectorAll('.uni-seg-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      slippageBps = Number(btn.dataset.bps);
      el.slippagePillVal.textContent = `${(slippageBps / 100).toFixed(1)}%`;
      el.slippagePillVal.classList.toggle('hidden', slippageBps === 100);
      renderSwapPanel();
    });

    el.settlementModeGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.uni-seg-btn');
      if (!btn) return;
      el.settlementModeGroup.querySelectorAll('.uni-seg-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      settlementMode = btn.dataset.mode === 'rfq' ? 'rfq' : 'auto';
      renderSwapPanel();
    });

    // Clicking Jumper Route Comparison Cards Switches Rail
    el.routeCardsStack.addEventListener('click', (evt) => {
      const card = evt.target.closest('[data-select-rail]');
      if (!card) return;
      const rail = card.dataset.selectRail;
      settlementMode = rail === 'rfq' ? 'rfq' : 'auto';
      if (rail === 'rfq' && activeExecTab !== 'rfq') setExecTab('rfq');
      else if (rail === 'auto' && activeExecTab === 'rfq') setExecTab('ultra');
      else renderSwapPanel();
    });

    // Uniswap Token Selector Modal Triggers & Keyboard Shortcuts (/ or Cmd+K)
    el.btnPickFrom.addEventListener('click', () => openTokenModal('from'));
    el.btnPickTo.addEventListener('click', () => openTokenModal('to'));
    el.btnOpenCmdk.addEventListener('click', () => openTokenModal('from'));
    el.btnCloseModal.addEventListener('click', closeTokenModal);
    el.tokenModal.addEventListener('click', (evt) => {
      if (evt.target === el.tokenModal) closeTokenModal();
    });

    el.btnModalNetToggle.addEventListener('click', () => {
      const open = el.wrapModalChains.classList.toggle('open');
      el.btnModalNetToggle.classList.toggle('active', open);
      el.btnModalNetToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });

    el.modalChainFilters.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-chain-filter]');
      if (!btn) return;
      modalChainFilter = btn.dataset.chainFilter;
      modalFocusIdx = 0;
      renderModalNetButton();
      renderModalChainFilters();
      renderModalTokenList();
    });

    el.tokenSearch.addEventListener('input', () => {
      modalFocusIdx = 0;
      renderModalTokenList();
    });

    el.tokenSearch.addEventListener('keydown', (evt) => {
      const list = getFilteredCatalog();
      if (evt.key === 'ArrowDown') {
        evt.preventDefault();
        modalFocusIdx = Math.min(list.length - 1, modalFocusIdx + 1);
        renderModalTokenList();
      } else if (evt.key === 'ArrowUp') {
        evt.preventDefault();
        modalFocusIdx = Math.max(0, modalFocusIdx - 1);
        renderModalTokenList();
      } else if (evt.key === 'Enter' && list[modalFocusIdx]) {
        evt.preventDefault();
        selectTokenFromModal(list[modalFocusIdx].symbol);
      }
    });

    const handleModalPick = (evt) => {
      const btn = evt.target.closest('[data-pick-symbol]');
      if (!btn) return;
      selectTokenFromModal(btn.dataset.pickSymbol);
    };
    el.modalPopular.addEventListener('click', handleModalPick);
    el.modalTokenList.addEventListener('click', handleModalPick);

    document.addEventListener('keydown', (evt) => {
      const inField = ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName);
      if ((evt.metaKey || evt.ctrlKey) && evt.key.toLowerCase() === 'k') {
        evt.preventDefault();
        if (el.tokenModal.classList.contains('hidden')) openTokenModal('from');
        else closeTokenModal();
      } else if (evt.key === '/' && !inField && el.tokenModal.classList.contains('hidden')) {
        evt.preventDefault();
        evt.stopPropagation();
        openTokenModal('from');
      } else if (evt.key === 'Escape') {
        closeTokenModal();
        closeMobileNavSheet();
        closePopovers();
      }
    });

    // Hover-Reveal Percentage Pills + Clickable Balance
    const applyBalancePct = (pct) => {
      const asset = el.swapFromAsset.value;
      const bal = orderbook.getBalance(engineState, traderIdentity.traderId, asset);
      const amt = (bal * BigInt(pct)) / 100n;
      el.swapAmountIn.value = amounts.formatAtomicToDecimal(amt, decOf(asset)).replace(/\.?0+$/, '') || '0';
      renderSwapPanel();
    };
    el.pctStrip.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-pct]');
      if (!btn) return;
      applyBalancePct(Number(btn.dataset.pct));
    });
    el.fromBalance.addEventListener('click', () => applyBalancePct(100));

    // Uniswap Rounded-Square Cutout Flip Button + Bidirectional Cross-Slide Animation
    el.btnFlipAssets.addEventListener('click', () => {
      flipRotationCount += 1;
      el.btnFlipAssets.classList.toggle('flipped', flipRotationCount % 2 === 1);
      const a = el.swapFromAsset.value;
      el.swapFromAsset.value = el.swapToAsset.value;
      el.swapToAsset.value = a;
      delete el.inlineLimitPrice.dataset.userEdited;

      el.cardFromMid.classList.remove('slide-down', 'slide-up');
      el.cardToMid.classList.remove('slide-down', 'slide-up');
      void el.cardFromMid.offsetWidth;
      el.cardFromMid.classList.add('slide-down');
      el.cardToMid.classList.add('slide-up');
      renderSwapPanel();
    });

    el.swapFromAsset.addEventListener('change', renderSwapPanel);
    el.swapToAsset.addEventListener('change', renderSwapPanel);
    el.swapAmountIn.addEventListener('input', renderSwapPanel);

    // Streaming Quick Slice Pills & Slider
    el.swapSlices.addEventListener('input', () => {
      const val = el.swapSlices.value;
      el.streamQuickSlices.querySelectorAll('.uni-small-pill').forEach((b) => {
        b.classList.toggle('active', b.dataset.slices === val);
      });
      renderSwapPanel();
    });
    el.streamQuickSlices.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-slices]');
      if (!btn) return;
      el.swapSlices.value = btn.dataset.slices;
      el.streamQuickSlices.querySelectorAll('.uni-small-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      renderSwapPanel();
    });

    // Inline Limit Offset Pills & TIF
    el.inlineLimitOffsets.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-offset]');
      if (!btn) return;
      el.inlineLimitOffsets.querySelectorAll('.uni-small-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const offsetBps = Number(btn.dataset.offset);
      const fromAsset = el.swapFromAsset.value;
      const toAsset = el.swapToAsset.value;
      const directPair = SANDBOX_CONFIG.pairs.find((p) => p === `${fromAsset}/${toAsset}` || p === `${toAsset}/${fromAsset}`);
      const { baseAsset, quoteAsset } = amounts.parsePair(directPair || selectedPair);
      const baseSpot = safeCrossSpot(baseAsset, quoteAsset);
      const px = baseSpot > 0 ? baseSpot * (1 + offsetBps / 10000) : 0;
      el.inlineLimitPrice.value = px > 0 ? (px >= 10 ? px.toFixed(2) : px.toFixed(5)) : '';
      el.inlineLimitPrice.dataset.userEdited = '1';
    });
    el.inlineLimitPrice.addEventListener('input', () => { el.inlineLimitPrice.dataset.userEdited = '1'; });
    el.inlineTifGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-tif]');
      if (!btn) return;
      el.inlineTifGroup.querySelectorAll('.uni-small-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      inlineTif = btn.dataset.tif;
      renderSwapPanel();
    });

    // Quick Multi-Hop Route Chips Beneath Widget
    el.presetStrip.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.quick-pair-chip');
      if (!btn) return;
      el.swapFromAsset.value = btn.dataset.from;
      el.swapToAsset.value = btn.dataset.to;
      el.swapAmountIn.value = btn.dataset.amount;
      el.wrapExecStepper.classList.remove('open');
      renderSwapPanel();
    });

    // Quote Accordion, Deposit Drawer, Execute CTA, Stepper Dismiss
    el.btnAccordionToggle.addEventListener('click', () => {
      const isOpen = el.quoteAccordion.classList.toggle('open');
      el.btnAccordionToggle.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    });
    el.btnToggleDeposit.addEventListener('click', () => {
      el.wrapDepositDrawer.classList.toggle('open');
      renderSwapPanel();
    });
    el.btnCloseDeposit.addEventListener('click', () => el.wrapDepositDrawer.classList.remove('open'));
    el.depositDestAddr.addEventListener('input', () => {
      el.depositDestAddr.dataset.userEdited = '1';
      if (el.swapToAsset.value === 'EVR') {
        probeXahauDestAccount(el.depositDestAddr.value.trim());
      }
      renderSwapPanel();
    });
    el.btnRegisterIntent.addEventListener('click', handleRegisterDepositIntent);
    el.btnExecuteSwap.addEventListener('click', handleExecuteSwap);
    el.btnDismissStepper.addEventListener('click', () => el.wrapExecStepper.classList.remove('open'));

    // Interactive Floating Coin Cloud Click Composer (Zero Empty-Space Parallax, Zero Background Lines)
    el.floatingOrbs.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-orb-sym]');
      if (!btn) return;
      const sym = btn.dataset.orbSym;
      const item = btn.closest('.float-orb-item');
      if (item) {
        item.classList.remove('is-bursting');
        void item.offsetWidth;
        item.classList.add('is-bursting');
        setTimeout(() => item.classList.remove('is-bursting'), 480);
      }
      const setBuySlot = evt.shiftKey || el.swapFromAsset.value === sym;
      if (setBuySlot) {
        if (el.swapFromAsset.value === sym) el.swapFromAsset.value = el.swapToAsset.value;
        el.swapToAsset.value = sym;
      } else {
        if (el.swapToAsset.value === sym) el.swapToAsset.value = el.swapFromAsset.value;
        el.swapFromAsset.value = sym;
      }
      delete el.inlineLimitPrice.dataset.userEdited;
      renderSwapPanel();
      showToast(`Routed ${tickerOf(el.swapFromAsset.value)} → ${tickerOf(el.swapToAsset.value)}`);
    });

    const scrollToTopSmooth = () => {
      window.scrollTo({ top: 0, behavior: 'smooth' });
      if (document.documentElement) document.documentElement.scrollTo({ top: 0, behavior: 'smooth' });
      if (document.body) document.body.scrollTo({ top: 0, behavior: 'smooth' });
    };

    document.body.addEventListener('click', (evt) => {
      const jumpTab = evt.target.closest('[data-jump-tab]');
      if (jumpTab) {
        setWorkspaceView('trade');
        setExecTab(jumpTab.dataset.jumpTab);
        scrollToTopSmooth();
        return;
      }
      const jump = evt.target.closest('[data-jump-view]');
      if (!jump) return;
      if (jump.dataset.jumpView === 'explore') {
        openExploreDirectory();
      } else {
        activeTokenPage = null;
        setWorkspaceView(jump.dataset.jumpView);
      }
      scrollToTopSmooth();
    });

    if (el.btnStatsTrade) {
      el.btnStatsTrade.addEventListener('click', () => {
        activeTokenPage = null;
        setWorkspaceView('trade');
        scrollToTopSmooth();
        setTimeout(() => el.swapAmountIn.focus(), 320);
      });
    }

    if (el.landingLiveMarkets) {
      el.landingLiveMarkets.addEventListener('click', (evt) => {
        const routeBtn = evt.target.closest('[data-open-route]');
        if (routeBtn) {
          const [fromSym, toSym] = routeBtn.dataset.openRoute.split(',');
          if (fromSym && toSym) {
            el.swapFromAsset.value = fromSym;
            el.swapToAsset.value = toSym;
            delete el.inlineLimitPrice.dataset.userEdited;
            setWorkspaceView('trade');
            renderSwapPanel();
            scrollToTopSmooth();
            showToast(`Loaded ${tickerOf(fromSym)} → ${tickerOf(toSym)} cross-chain route`);
            setTimeout(() => el.swapAmountIn.focus(), 320);
          }
          return;
        }
        const tokBtn = evt.target.closest('[data-open-token]');
        if (tokBtn) {
          openTokenPage(tokBtn.dataset.openToken);
          return;
        }
        const btn = evt.target.closest('[data-open-pair]');
        if (!btn) return;
        selectMarketPair(btn.dataset.openPair);
        setWorkspaceView('book');
        scrollToTopSmooth();
      });
    }

    // -----------------------------------------------------------------------
    // Explore Directory, Trending Carousel & 1:1 Single-Coin Live Page Events
    // -----------------------------------------------------------------------
    if (el.expTrendingTrack) {
      let dragDown = false;
      let dragStartX = 0;
      let dragStartScroll = 0;

      el.expTrendingTrack.addEventListener('pointerdown', (evt) => {
        if (evt.button !== 0) return;
        dragDown = true;
        expTrendDidDrag = false;
        dragStartX = evt.clientX;
        dragStartScroll = el.expTrendingTrack.scrollLeft;
      });
      window.addEventListener('pointermove', (evt) => {
        if (!dragDown) return;
        const dx = evt.clientX - dragStartX;
        if (Math.abs(dx) > 5) {
          expTrendDidDrag = true;
          el.expTrendingTrack.classList.add('is-dragging');
          el.expTrendingTrack.scrollLeft = dragStartScroll - dx;
        }
      });
      window.addEventListener('pointerup', () => {
        if (!dragDown) return;
        dragDown = false;
        el.expTrendingTrack.classList.remove('is-dragging');
      });
      el.expTrendingTrack.addEventListener('wheel', (evt) => {
        if (Math.abs(evt.deltaY) > Math.abs(evt.deltaX) && evt.shiftKey) {
          evt.preventDefault();
          el.expTrendingTrack.scrollLeft += evt.deltaY;
        }
      }, { passive: false });
      el.expTrendingTrack.addEventListener('click', (evt) => {
        if (expTrendDidDrag) {
          expTrendDidDrag = false;
          return;
        }
        const card = evt.target.closest('[data-trend-sym]');
        if (!card) return;
        openTokenPage(card.dataset.trendSym);
      });
    }

    if (el.btnExpViewAll) {
      el.btnExpViewAll.addEventListener('click', () => {
        exploreMainTab = 'tokens';
        exploreCategory = 'trending';
        exploreSortKey = 'trending';
        exploreSortAsc = false;
        renderExploreDirectory();
        if (el.expMainBar) el.expMainBar.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    }

    if (el.expMainTabs) {
      el.expMainTabs.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-exp-tab]');
        if (!btn) return;
        exploreMainTab = btn.dataset.expTab;
        closePopovers();
        renderExploreDirectory();
      });
    }

    if (el.expCatStrip) {
      el.expCatStrip.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-exp-cat]');
        if (!btn) return;
        exploreCategory = btn.dataset.expCat;
        exploreSortAsc = false;
        if (exploreCategory === 'trending') exploreSortKey = 'trending';
        else if (exploreCategory === 'gainers') exploreSortKey = '1d';
        else exploreSortKey = 'vol';
        renderExploreDirectory();
      });
    }

    if (el.btnExpVolTf) {
      el.btnExpVolTf.addEventListener('click', (evt) => {
        evt.stopPropagation();
        const willOpen = el.expVolPopover.classList.contains('hidden');
        closePopovers();
        if (willOpen) {
          el.expVolPopover.classList.remove('hidden');
          el.btnExpVolTf.classList.add('active');
          el.btnExpVolTf.setAttribute('aria-expanded', 'true');
        }
      });
    }
    if (el.expVolPopover) {
      el.expVolPopover.addEventListener('click', (evt) => {
        const item = evt.target.closest('[data-pick-vol-tf]');
        if (!item) return;
        exploreVolTf = item.dataset.pickVolTf;
        closePopovers();
        renderExploreDirectory();
      });
    }

    if (el.btnExpNet) {
      el.btnExpNet.addEventListener('click', (evt) => {
        evt.stopPropagation();
        const willOpen = el.expNetPopover.classList.contains('hidden');
        closePopovers();
        if (willOpen) {
          el.expNetPopover.classList.remove('hidden');
          el.btnExpNet.classList.add('active');
          el.btnExpNet.setAttribute('aria-expanded', 'true');
        }
      });
    }
    if (el.expNetPopover) {
      el.expNetPopover.addEventListener('click', (evt) => {
        const item = evt.target.closest('[data-pick-exp-chain]');
        if (!item) return;
        exploreChainFilter = item.dataset.pickExpChain;
        closePopovers();
        renderExploreDirectory();
      });
    }

    if (el.expPanelTokens) {
      el.expPanelTokens.addEventListener('click', (evt) => {
        const th = evt.target.closest('[data-exp-sort]');
        if (!th) return;
        const key = th.dataset.expSort;
        if (exploreSortKey === key) {
          exploreSortAsc = !exploreSortAsc;
        } else {
          exploreSortKey = key;
          exploreSortAsc = false;
        }
        renderExploreDirectory();
      });
    }

    if (el.expSearchInput) {
      el.expSearchInput.addEventListener('input', () => renderExploreDirectory());
    }
    if (el.expTokensBody) {
      el.expTokensBody.addEventListener('click', (evt) => {
        const row = evt.target.closest('[data-exp-open-token]');
        if (!row) return;
        openTokenPage(row.dataset.expOpenToken);
      });
    }
    if (el.expPoolsBody) {
      el.expPoolsBody.addEventListener('click', (evt) => {
        const row = evt.target.closest('[data-exp-pool]');
        if (!row) return;
        selectMarketPair(row.dataset.expPool);
        activeTokenPage = null;
        setWorkspaceView('book');
        scrollToTopSmooth();
      });
    }
    if (el.expTxBody) {
      el.expTxBody.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-exp-open-token]');
        if (!btn) return;
        openTokenPage(btn.dataset.expOpenToken);
      });
    }
    if (el.btnTokBack) {
      el.btnTokBack.addEventListener('click', () => openExploreDirectory());
    }

    const openPrimaryOrderbookForActiveToken = () => {
      if (!activeTokenPage) return;
      const pairs = getPairsForToken(activeTokenPage);
      if (pairs.length) selectMarketPair(pairs[0]);
      activeTokenPage = null;
      setWorkspaceView('book');
      scrollToTopSmooth();
    };
    if (el.btnTokMore && el.tokMorePopover) {
      el.btnTokMore.addEventListener('click', (evt) => {
        evt.stopPropagation();
        const willOpen = el.tokMorePopover.classList.contains('hidden');
        closePopovers();
        if (willOpen) {
          el.tokMorePopover.classList.remove('hidden');
          el.btnTokMore.setAttribute('aria-expanded', 'true');
        }
      });
    }
    if (el.btnTokOpenBook) {
      el.btnTokOpenBook.addEventListener('click', () => {
        closePopovers();
        openPrimaryOrderbookForActiveToken();
      });
    }
    if (el.btnTokVaults) {
      el.btnTokVaults.addEventListener('click', () => {
        closePopovers();
        const prof = activeTokenPage ? TOKEN_PROFILES[activeTokenPage] : null;
        if (prof?.explorerUrl) window.open(prof.explorerUrl, '_blank', 'noopener,noreferrer');
      });
    }
    if (el.btnTokWebsite) {
      el.btnTokWebsite.addEventListener('click', () => {
        closePopovers();
        const prof = activeTokenPage ? TOKEN_PROFILES[activeTokenPage] : null;
        if (prof?.siteUrl) window.open(prof.siteUrl, '_blank', 'noopener,noreferrer');
      });
    }
    if (el.tokAboutLinks) {
      el.tokAboutLinks.addEventListener('click', (evt) => {
        if (evt.target.closest('[data-tok-jump-book]')) openPrimaryOrderbookForActiveToken();
      });
    }
    if (el.btnBentoSignerSwap) {
      el.btnBentoSignerSwap.addEventListener('click', () => {
        activeTokenPage = null;
        setWorkspaceView('trade');
        scrollToTopSmooth();
        setTimeout(() => el.swapAmountIn.focus(), 320);
      });
    }
    if (el.btnTokShare) {
      el.btnTokShare.addEventListener('click', () => {
        closePopovers();
        const shareUrl = window.location.href;
        if (navigator.clipboard) navigator.clipboard.writeText(shareUrl).catch(() => {});
        showToast(`Copied link: ${window.location.hash || '#/explore'}`);
      });
    }
    if (el.btnTokMobileBuy) {
      el.btnTokMobileBuy.addEventListener('click', () => {
        const targetSym = activeTokenPage || 'SOL';
        if (el.swapFromAsset.value === targetSym) {
          el.swapFromAsset.value = targetSym === 'RLUSD' ? 'EVR' : 'RLUSD';
        }
        el.swapToAsset.value = targetSym;
        delete el.inlineLimitPrice.dataset.userEdited;
        activeTokenPage = null;
        setWorkspaceView('trade');
        renderSwapPanel();
        scrollToTopSmooth();
      });
    }

    const applyTokTf = (nextTf) => {
      if (!activeTokenPage) return;
      tokChartTf = nextTf;
      tokChartHoverIdx = null;
      if (el.tokTfGroup) {
        el.tokTfGroup.querySelectorAll('[data-tok-tf]').forEach((b) => b.classList.toggle('active', b.dataset.tokTf === nextTf));
      }
      syncTokMobileChartDropdowns();
      renderTokenDetailChart(activeTokenPage, null, false);
    };

    const applyTokMetric = (nextMetric) => {
      if (!activeTokenPage) return;
      tokChartMetric = nextMetric;
      tokChartHoverIdx = null;
      if (el.tokMetricGroup) {
        el.tokMetricGroup.querySelectorAll('[data-tok-metric]').forEach((b) => b.classList.toggle('active', b.dataset.tokMetric === nextMetric));
      }
      syncTokMobileChartDropdowns();
      renderTokenDetailChart(activeTokenPage, null, false);
    };

    if (el.tokTfGroup) {
      el.tokTfGroup.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-tok-tf]');
        if (!btn) return;
        applyTokTf(btn.dataset.tokTf);
      });
    }
    if (el.tokStyleGroup) {
      el.tokStyleGroup.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-tok-style]');
        if (!btn || !activeTokenPage) return;
        tokChartStyle = btn.dataset.tokStyle;
        tokChartHoverIdx = null;
        el.tokStyleGroup.querySelectorAll('[data-tok-style]').forEach((b) => b.classList.toggle('active', b === btn));
        renderTokenDetailChart(activeTokenPage, null, false);
      });
    }
    if (el.tokMetricGroup) {
      el.tokMetricGroup.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-tok-metric]');
        if (!btn) return;
        applyTokMetric(btn.dataset.tokMetric);
      });
    }
    if (el.btnTokMetricDd && el.tokMetricDdPop) {
      el.btnTokMetricDd.addEventListener('click', (evt) => {
        evt.stopPropagation();
        const willOpen = el.tokMetricDdPop.classList.contains('hidden');
        closePopovers();
        if (willOpen) {
          syncTokMobileChartDropdowns();
          el.tokMetricDdPop.classList.remove('hidden');
          el.btnTokMetricDd.setAttribute('aria-expanded', 'true');
        }
      });
      el.tokMetricDdPop.addEventListener('click', (evt) => {
        const item = evt.target.closest('[data-pick-tok-metric]');
        if (!item) return;
        closePopovers();
        applyTokMetric(item.dataset.pickTokMetric);
      });
    }
    if (el.btnTokTfDd && el.tokTfDdPop) {
      el.btnTokTfDd.addEventListener('click', (evt) => {
        evt.stopPropagation();
        const willOpen = el.tokTfDdPop.classList.contains('hidden');
        closePopovers();
        if (willOpen) {
          syncTokMobileChartDropdowns();
          el.tokTfDdPop.classList.remove('hidden');
          el.btnTokTfDd.setAttribute('aria-expanded', 'true');
        }
      });
      el.tokTfDdPop.addEventListener('click', (evt) => {
        const item = evt.target.closest('[data-pick-tok-tf]');
        if (!item) return;
        closePopovers();
        applyTokTf(item.dataset.pickTokTf);
      });
    }

    if (el.tokChartStage) {
      el.tokChartStage.addEventListener('mousemove', (evt) => {
        if (!lastTokChartSeries || !lastTokChartSeries.bars.length || !activeTokenPage) return;
        const rect = el.tokChartStage.getBoundingClientRect();
        const svgW = lastTokChartSeries.W || rect.width || 720;
        const padLFrac = (lastTokChartSeries.padL ?? 8) / svgW;
        const padRFrac = (lastTokChartSeries.padR ?? 84) / svgW;
        const relX = (evt.clientX - rect.left) / rect.width;
        const norm = Math.max(0, Math.min(1, (relX - padLFrac) / (1 - padLFrac - padRFrac)));
        const idx = Math.round(norm * (lastTokChartSeries.bars.length - 1));
        if (idx !== tokChartHoverIdx) {
          tokChartHoverIdx = idx;
          renderTokenDetailChart(activeTokenPage, idx, false);
        }
      });
      el.tokChartStage.addEventListener('mouseleave', () => {
        if (tokChartHoverIdx === null || !activeTokenPage) return;
        tokChartHoverIdx = null;
        renderTokenDetailChart(activeTokenPage, null, false);
      });
    }

    if (el.tokLowerTabs) {
      el.tokLowerTabs.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-tok-tab]');
        if (!btn) return;
        tokLowerTab = btn.dataset.tokTab;
        el.tokLowerTabs.querySelectorAll('[data-tok-tab]').forEach((b) => {
          const match = b === btn;
          b.classList.toggle('active', match);
          b.setAttribute('aria-selected', match ? 'true' : 'false');
        });
        el.tokPanelTx.classList.toggle('active', tokLowerTab === 'tx');
        el.tokPanelPools.classList.toggle('active', tokLowerTab === 'pools');
        el.tokTxFilter.classList.toggle('hidden', tokLowerTab !== 'tx');
      });
    }

    if (el.tokTxFilter) {
      el.tokTxFilter.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-tx-filter]');
        if (!btn || !activeTokenPage) return;
        tokTxFilterSide = btn.dataset.txFilter;
        el.tokTxFilter.querySelectorAll('[data-tx-filter]').forEach((b) => b.classList.toggle('active', b === btn));
        renderTokenTransactions(activeTokenPage);
      });
    }

    if (el.tokTxBody) {
      el.tokTxBody.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-jump-token]');
        if (!btn) return;
        openTokenPage(btn.dataset.jumpToken);
      });
    }

    if (el.tokPoolsBody) {
      el.tokPoolsBody.addEventListener('click', (evt) => {
        const row = evt.target.closest('[data-tok-open-pair]');
        if (!row) return;
        selectMarketPair(row.dataset.tokOpenPair);
        activeTokenPage = null;
        setWorkspaceView('book');
        scrollToTopSmooth();
      });
    }

    // Right-Hand Token-Scoped Swap Widget Events
    if (el.tokSwapTabs) {
      el.tokSwapTabs.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-tok-swap-tab]');
        if (!btn || !activeTokenPage) return;
        const mode = btn.dataset.tokSwapTab;
        if (mode === 'limit') {
          openPrimaryOrderbookForActiveToken();
          return;
        }
        tokSwapTab = mode;
        el.tokSwapTabs.querySelectorAll('[data-tok-swap-tab]').forEach((b) => b.classList.toggle('active', b === btn));
        if (mode === 'sell') {
          if (tokSwapSell !== activeTokenPage) {
            const prevSell = tokSwapSell;
            tokSwapSell = activeTokenPage;
            tokSwapBuy = prevSell && prevSell !== activeTokenPage ? prevSell : null;
          }
        } else if (mode === 'buy' || mode === 'swap') {
          if (tokSwapBuy !== activeTokenPage) {
            const prevBuy = tokSwapBuy;
            tokSwapBuy = activeTokenPage;
            tokSwapSell = prevBuy && prevBuy !== activeTokenPage ? prevBuy : null;
          }
        }
        renderTokenSwapWidget(activeTokenPage);
      });
    }

    if (el.btnTokSwapSettings) {
      el.btnTokSwapSettings.addEventListener('click', (evt) => {
        evt.stopPropagation();
        showToast(`Slippage guard: ${(slippageBps / 100).toFixed(1)}% · Zero-gas Ed25519 BFT`);
      });
    }

    if (el.btnTokPickSell) el.btnTokPickSell.addEventListener('click', () => openTokenModal('tok-sell'));
    if (el.btnTokPickBuy) el.btnTokPickBuy.addEventListener('click', () => openTokenModal('tok-buy'));
    if (el.btnTokFlip) {
      el.btnTokFlip.addEventListener('click', () => {
        const tmp = tokSwapSell;
        tokSwapSell = tokSwapBuy;
        tokSwapBuy = tmp;
        if (activeTokenPage) renderTokenSwapWidget(activeTokenPage);
      });
    }
    if (el.tokSwapIn) {
      el.tokSwapIn.addEventListener('input', () => {
        if (el.tokSwapFeedback) el.tokSwapFeedback.classList.add('hidden');
        if (activeTokenPage) renderTokenSwapWidget(activeTokenPage);
      });
    }
    const applyTokSellPct = (pct) => {
      if (!tokSwapSell || !activeTokenPage) return;
      const bal = orderbook.getBalance(engineState, traderIdentity.traderId, tokSwapSell);
      const amt = (bal * BigInt(pct)) / 100n;
      el.tokSwapIn.value = amounts.formatAtomicToDecimal(amt, decOf(tokSwapSell)).replace(/\.?0+$/, '') || '0';
      renderTokenSwapWidget(activeTokenPage);
    };
    if (el.tokSellPcts) {
      el.tokSellPcts.addEventListener('click', (evt) => {
        const btn = evt.target.closest('[data-tok-pct]');
        if (!btn) return;
        applyTokSellPct(Number(btn.dataset.tokPct));
      });
    }
    if (el.tokSellBal) el.tokSellBal.addEventListener('click', () => applyTokSellPct(100));
    if (el.btnTokSwapCta) el.btnTokSwapCta.addEventListener('click', handleTokenSwapExecute);

    if (el.btnBentoZeroVault) {
      el.btnBentoZeroVault.addEventListener('click', () => {
        el.swapFromAsset.value = 'EVR';
        el.swapToAsset.value = 'XMR';
        el.swapAmountIn.value = '5000';
        toggleZeroVaultXmrSim(true);
        scrollToTopSmooth();
      });
    }

    if (el.btnBentoStream) {
      el.btnBentoStream.addEventListener('click', () => {
        setWorkspaceView('trade');
        setExecTab('stream');
        scrollToTopSmooth();
      });
    }

    if (el.btnBentoQuorum) {
      el.btnBentoQuorum.addEventListener('click', () => {
        setWorkspaceView('trade');
        el.modeLive.click();
        scrollToTopSmooth();
      });
    }

    if (el.proRelatedStrip) {
      el.proRelatedStrip.addEventListener('click', (evt) => {
        const card = evt.target.closest('[data-rel-pair]');
        if (!card) return;
        selectMarketPair(card.dataset.relPair);
      });
    }

    // Pro Orderbook View Events
    const selectMarketPair = (pair) => {
      if (!pair || !SANDBOX_CONFIG.pairs.includes(pair)) return;
      selectedPair = pair;
      el.bookPairSelect.value = pair;
      activeChartHoverIdx = null;
      delete el.orderPrice.dataset.userEdited;
      delete el.orderAmount.dataset.userEdited;
      closePopovers();
      renderOrderbookPanel();
    };

    el.bookPairSelect.addEventListener('change', () => selectMarketPair(el.bookPairSelect.value));

    el.btnPairPicker.addEventListener('click', (evt) => {
      evt.stopPropagation();
      const willOpen = el.pairPickerPopover.classList.contains('hidden');
      closePopovers();
      if (willOpen) {
        el.pairPickerSearch.value = '';
        renderPairPickerList();
        el.pairPickerPopover.classList.remove('hidden');
        el.btnPairPicker.setAttribute('aria-expanded', 'true');
        requestAnimationFrame(() => el.pairPickerSearch.focus());
      }
    });

    el.pairPickerSearch.addEventListener('input', renderPairPickerList);
    el.pairPickerList.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-pick-pair]');
      if (!btn) return;
      selectMarketPair(btn.dataset.pickPair);
    });

    el.proQuickPairs.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-pair]');
      if (!btn) return;
      selectMarketPair(btn.dataset.pair);
    });

    // Interactive Chart Timeframe, Mode (Area / Candles / Depth) & Hover Crosshair
    el.chartTfGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-tf]');
      if (!btn) return;
      chartTimeframe = btn.dataset.tf;
      activeChartHoverIdx = null;
      el.chartTfGroup.querySelectorAll('.uni-seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderOrderbookPanel();
    });

    el.chartModeGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-chart-mode]');
      if (!btn) return;
      chartMode = btn.dataset.chartMode;
      activeChartHoverIdx = null;
      el.chartModeGroup.querySelectorAll('.uni-seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderOrderbookPanel();
    });

    el.proChartStage.addEventListener('mousemove', (evt) => {
      if (!lastChartSeries || !lastChartSeries.bars.length) return;
      if (chartMode === 'depth') return;
      const rect = el.proChartStage.getBoundingClientRect();
      const svgW = lastChartSeries.W || rect.width || 720;
      const padLFrac = (lastChartSeries.padL ?? 12) / svgW;
      const padRFrac = (lastChartSeries.padR ?? 86) / svgW;
      const relX = (evt.clientX - rect.left) / rect.width;
      const norm = Math.max(0, Math.min(1, (relX - padLFrac) / (1 - padLFrac - padRFrac)));
      const idx = Math.round(norm * (lastChartSeries.bars.length - 1));
      if (idx !== activeChartHoverIdx) {
        activeChartHoverIdx = idx;
        updateProHeroFromSeries(idx);
        if (chartMode === 'area') renderAreaProChart(lastChartSeries.bars, idx);
        else if (chartMode === 'candles') renderCandlesProChart(lastChartSeries.bars, idx);
      }
    });

    el.proChartStage.addEventListener('mouseleave', () => {
      if (activeChartHoverIdx === null) return;
      activeChartHoverIdx = null;
      if (!lastChartSeries) return;
      updateProHeroFromSeries(null);
      if (chartMode === 'area') renderAreaProChart(lastChartSeries.bars, null);
      else if (chartMode === 'candles') renderCandlesProChart(lastChartSeries.bars, null);
    });

    // Lower Tabs (Order Book | Recent Trades | All 28 Pools) + Split/Stacked Layout
    el.proLowerTabs.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-lower-tab]');
      if (!btn) return;
      lowerBookTab = btn.dataset.lowerTab;
      el.proLowerTabs.querySelectorAll('.pro-tab-btn').forEach((b) => {
        const match = b === btn;
        b.classList.toggle('active', match);
        b.setAttribute('aria-selected', match ? 'true' : 'false');
      });
      el.panelLowerBook.classList.toggle('active', lowerBookTab === 'book');
      el.panelLowerTrades.classList.toggle('active', lowerBookTab === 'trades');
      el.panelLowerPools.classList.toggle('active', lowerBookTab === 'pools');
      el.proObTools.classList.toggle('hidden', lowerBookTab !== 'book');
    });

    el.obLayoutGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-ob-layout]');
      if (!btn) return;
      obLayout = btn.dataset.obLayout;
      el.obLayoutGroup.querySelectorAll('.uni-seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderOrderbookPanel();
    });

    el.proPoolsBody.addEventListener('click', (evt) => {
      const row = evt.target.closest('[data-pool-pair]');
      if (!row) return;
      selectMarketPair(row.dataset.poolPair);
      showToast(`Switched Pro market to ${row.dataset.poolPair.replace(/_[A-Z]+/g, '')}`);
    });

    // Click any Order Book row to prefill & flash the tactile Limit Price input
    const handleBookRowClick = (evt) => {
      const row = evt.target.closest('.ob-row');
      if (!row || !row.dataset.price) return;
      el.orderPrice.value = row.dataset.price;
      el.orderPrice.dataset.userEdited = '1';
      el.proPricePresets.querySelectorAll('.pro-mini-pill').forEach((b) => b.classList.remove('active'));
      const priceMod = el.orderPrice.closest('.pro-ticket-module');
      if (priceMod) {
        priceMod.classList.remove('price-flash');
        void priceMod.offsetWidth;
        priceMod.classList.add('price-flash');
      }
      updateTicketSummary();
      showToast(`Prefilled limit price: ${row.dataset.price}`);
    };
    el.obAsks.addEventListener('click', handleBookRowClick);
    el.obBids.addEventListener('click', handleBookRowClick);

    // Limit Price Presets (Bid / Mid / Ask / +1%) & Amount % Chips
    el.proPricePresets.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-px-preset]');
      if (!btn) return;
      el.proPricePresets.querySelectorAll('.pro-mini-pill').forEach((b) => b.classList.toggle('active', b === btn));
      const preset = btn.dataset.pxPreset;
      const pair = selectedPair;
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const book = engineState.orderbooks[pair] || { bids: [], asks: [] };
      const pool = engineState.pools[pair];
      const spotNum = pool && BigInt(pool.baseReserve) > 0n
        ? priceScaledToNum((BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve), pair)
        : safeCrossSpot(baseAsset, quoteAsset);

      let targetPx = spotNum;
      if (preset === 'bid') targetPx = book.bids?.[0] ? priceScaledToNum(book.bids[0].priceScaled, pair) : spotNum * 0.9988;
      else if (preset === 'ask') targetPx = book.asks?.[0] ? priceScaledToNum(book.asks[0].priceScaled, pair) : spotNum * 1.0012;
      else if (preset === 'plus1') targetPx = spotNum * 1.01;

      el.orderPrice.value = targetPx > 0 ? fmtNumPrice(targetPx).replace(/,/g, '') : '';
      el.orderPrice.dataset.userEdited = '1';
      updateTicketSummary();
    });

    el.proAmtPcts.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-order-pct]');
      if (!btn) return;
      const pct = Number(btn.dataset.orderPct);
      const { baseAsset, quoteAsset } = amounts.parsePair(selectedPair);
      if (orderSide === 'buy') {
        const px = Number((el.orderPrice.value || '').replace(/,/g, ''));
        const qBal = Number(amounts.formatAtomicToDecimal(orderbook.getBalance(engineState, traderIdentity.traderId, quoteAsset), decOf(quoteAsset)));
        const baseAmt = px > 0 ? ((qBal * pct) / 100 / px) * 0.995 : 0;
        el.orderAmount.value = baseAmt > 0 ? baseAmt.toFixed(Math.min(6, decOf(baseAsset))).replace(/\.?0+$/, '') : '0';
      } else {
        const bBal = orderbook.getBalance(engineState, traderIdentity.traderId, baseAsset);
        const amt = (bBal * BigInt(pct)) / 100n;
        el.orderAmount.value = amounts.formatAtomicToDecimal(amt, decOf(baseAsset)).replace(/\.?0+$/, '') || '0';
      }
      el.orderAmount.dataset.userEdited = '1';
      updateTicketSummary();
    });

    el.orderPrice.addEventListener('input', () => {
      el.orderPrice.dataset.userEdited = '1';
      el.proPricePresets.querySelectorAll('.pro-mini-pill').forEach((b) => b.classList.remove('active'));
      updateTicketSummary();
    });
    el.orderAmount.addEventListener('input', () => {
      el.orderAmount.dataset.userEdited = '1';
      updateTicketSummary();
    });

    const setOrderSide = (side) => {
      orderSide = side;
      el.tabOrderBuy.classList.toggle('active', side === 'buy');
      el.tabOrderSell.classList.toggle('active', side === 'sell');
      updateTicketSummary();
    };
    el.tabOrderBuy.addEventListener('click', () => setOrderSide('buy'));
    el.tabOrderSell.addEventListener('click', () => setOrderSide('sell'));

    el.tifGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.uni-seg-btn');
      if (!btn) return;
      el.tifGroup.querySelectorAll('.uni-seg-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      orderTif = btn.dataset.tif;
      updateTicketSummary();
    });

    el.btnPlaceOrder.addEventListener('click', handlePlaceOrder);
    el.openOrdersList.addEventListener('click', (evt) => {
      const btn = evt.target.closest('[data-cancel-id]');
      if (!btn) return;
      handleCancelOrder(btn.dataset.cancelPair, btn.dataset.cancelId);
    });
    el.btnCancelAll.addEventListener('click', () => {
      const toCancel = [];
      for (const [pair, book] of Object.entries(engineState.orderbooks || {})) {
        for (const side of ['bids', 'asks']) {
          for (const o of book[side] || []) {
            if (o.owner === traderIdentity.traderId) toCancel.push({ pair, id: o.id });
          }
        }
      }
      if (toCancel.length === 0) return;
      let count = 0;
      for (const item of toCancel) {
        const res = orderbook.cancelOrder(engineState, { owner: traderIdentity.traderId, pair: item.pair, orderId: item.id });
        if (res.ok) count += 1;
      }
      if (count > 0) {
        engineState.lastRound += 1;
        recomputeVaultTotals(engineState);
        showToast(`Canceled ${count} open ${count === 1 ? 'order' : 'orders'} — collateral unlocked`);
        renderAll();
      }
    });

    // Click-to-copy helpers
    document.body.addEventListener('click', (evt) => {
      const copyBtn = evt.target.closest('[data-copy-target]');
      if (copyBtn) {
        const target = document.getElementById(copyBtn.dataset.copyTarget);
        if (target && navigator.clipboard) {
          navigator.clipboard.writeText(target.textContent || '').catch(() => {});
          const prev = copyBtn.textContent;
          copyBtn.textContent = 'Copied';
          showToast('Copied to clipboard');
          setTimeout(() => { copyBtn.textContent = prev; }, 1200);
        }
        return;
      }
      const vaultAddr = evt.target.closest('[data-copy]');
      if (vaultAddr && navigator.clipboard) {
        navigator.clipboard.writeText(vaultAddr.dataset.copy).catch(() => {});
        showToast(`Copied vault address: ${shortenAddr(vaultAddr.dataset.copy, 8, 6)}`);
      }
    });
  }

  // Boot Flagship Uniswap-First SuperDex Terminal
  initTheme();
  initLocalePreferences();
  hydrateQuickPairIcons();
  sandboxEngineState = initSandboxState();
  liveEngineState = initLiveClusterState();
  engineState = sandboxEngineState;
  deriveLiveUsdPrices(engineState);
  renderBentoVisuals();
  renderFloatingOrbs();
  populateSelectors();
  applyUrlDeepLinkParams();
  renderMainnetReceipts();
  wireEvents();
  renderAll();
  syncFromHash();
  startLiveTicker();
  startAgeTicker();
  startLiveMarketPricePolling();
  startExecutableQuoteTtlTicker();
  initScrollRevealAndCountUp();
  autoConnectFromHostedMeta();
})();
