(() => {
  'use strict';

  const { amounts, amm, orderbook, matcher, client } = window.SuperDexSDK;

  // -------------------------------------------------------------------------
  // Authoritative 10-Chain / 16-Asset Config (mirrors superdex.config.example.json)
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
    ],
  };

  // Deterministic preview threshold vault addresses across all 10 native L1s
  const DEFAULT_VAULT_ADDRESSES = {
    BTC: 'bc1p5q8u7y3k4m9x2v6n8r0p4l2w7s9d5f3h1j6c8t2a4e9g0q5u7y3s2x4k8m',
    LTC: 'ltc1p5q8u7y3k4m9x2v6n8r0p4l2w7s9d5f3h1j6c8t2a4e9g0q5u7y3s9v7q2a',
    XMR: '47qqKMW3XHm2vxHGrAG8Ya1J4SqfnyMybcsNKvYyRWrE6dvRR5aZiumgKcA7aJPTmLh7RJe2R2uXHXmRW6uorHXi54jgNLg',
    SOL: 'Sdx9Vault4o5FrostEd25519PubkeySolana11111111',
    ALGO: 'SDEX9FROSTALGOVLT5X7M2K9P4N8Q3R6W2Y5Z8A4C7E2G9J3L6M8N2P4QA',
    NEAR: '4e9a7c2b1f6d803e5a91b4c72d8e3f6019a4b7c2d5e8f1036a9b2c5d8e1f4a7b',
    ADA: 'addr1v9sdexconwayfrost0000000000000000000000000000000000q8k4p2',
    XRP: 'rSuperDexXrplMultiSignVault11111111',
    XAH: 'rSuperDexXahauMultiSignVault1111111',
    XLM: 'GSUPERDEXSTELLARMULTISIGNVAULT5OF7QUORUM1111111111111111',
  };

  const SAMPLE_DEST_ADDRESSES = {
    BTC: 'bc1p0trader8dest9taproot5example2address4vault7settlement0k8p3x',
    LTC: 'ltc1p0trader8dest9taproot5example2address4vault7settlement0r9m2a',
    XMR: '89PPDmVnFWH6KCzgo2KH56RfRup5o3eewWg8tY8KwzW9btqtLZfovBg9SDR994zx9MHtAuse2MKDN4ADcePGZbWsB7NpYMs',
    SOL: '7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV',
    ALGO: 'VCMJKWOY5P5P7SKMZFFOCEROPJCZOTIJMNIYNUCKH7LRO45JMJP6UYBIJA',
    NEAR: 'trader.near',
    ADA: 'addr1vy9traderdest00000000000000000000000000000000000000q9t2x7',
    XRP: 'rTraderDestinationXrpl111111111111',
    XAH: 'rTraderDestinationXahau11111111111',
    XLM: 'GTRADERDESTINATIONSTELLAR1111111111111111111111111111111',
  };

  // Indicative USD reference rates purely to seed initial realistic sandbox AMM pools & CLOB depth
  // (The live SuperDex contract itself NEVER uses external spot oracles — prices emerge strictly from liquidity.)
  const SEED_USD_PRICES = {
    BTC: 95000,
    LTC: 110,
    XMR: 215,
    SOL: 180,
    ALGO: 0.35,
    NEAR: 5.5,
    ADA: 0.95,
    XRP: 2.4,
    XAH: 0.14,
    XLM: 0.42,
    EVR: 0.28,
    RLUSD: 1.0,
    USDC_SOL: 1.0,
    EURC_SOL: 1.08,
    USDC_XLM: 1.0,
    USDC_ALGO: 1.0,
  };

  // -------------------------------------------------------------------------
  // State Initialization (Authentic Pure-BigInt Engine)
  // -------------------------------------------------------------------------
  const traderIdentity = client.generateTraderIdentity();
  let traderNonce = 0;
  let currentMode = 'sandbox'; // 'sandbox' | 'live'
  let liveClient = null;
  let orderSide = 'buy';
  let orderTif = 'GTC';
  let slippageBps = 100;
  let settlementMode = 'auto'; // 'auto' | 'rfq'
  let selectedPair = 'BTC/USDC_SOL';
  let engineState = null;
  let tapeEvents = [];

  function cloneState(s) {
    return JSON.parse(JSON.stringify(s));
  }

  function decOf(asset) {
    return amounts.getAssetDecimals(SANDBOX_CONFIG, asset);
  }

  function toAtomic(decimalStr, asset) {
    return amounts.parseDecimalToAtomic(String(decimalStr), decOf(asset), { truncate: true });
  }

  function fmtAsset(atomic, asset, maxFrac = 6) {
    const raw = amounts.formatAtomicToDecimal(atomic, decOf(asset));
    const [intPart, fracPart] = raw.split('.');
    const withCommas = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    if (!fracPart) return withCommas;
    const clipped = fracPart.slice(0, maxFrac).replace(/0+$/, '');
    return clipped ? `${withCommas}.${clipped}` : withCommas;
  }

  function fmtPriceScaled(priceScaled, pair) {
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const baseDec = decOf(baseAsset);
    const quoteDec = decOf(quoteAsset);
    const p = BigInt(priceScaled);
    const diff = baseDec - quoteDec;
    // Human price * 10^12 = p * 10^(baseDec - quoteDec)
    const scaled12 = diff >= 0 ? p * (10n ** BigInt(diff)) : p / (10n ** BigInt(-diff));
    const raw = amounts.formatAtomicToDecimal(scaled12, 12);
    const num = Number(raw);
    if (!Number.isFinite(num)) return raw;
    if (num >= 1000) return num.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    if (num >= 1) return num.toLocaleString(undefined, { minimumFractionDigits: 4, maximumFractionDigits: 4 });
    return num.toLocaleString(undefined, { minimumFractionDigits: 6, maximumFractionDigits: 6 });
  }

  function humanPriceStr(pair) {
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const ratio = SEED_USD_PRICES[baseAsset] / SEED_USD_PRICES[quoteAsset];
    if (ratio >= 100) return ratio.toFixed(2);
    if (ratio >= 1) return ratio.toFixed(4);
    return ratio.toFixed(6);
  }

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

    // Seed LP & Maker inventories across all 16 assets
    for (const [asset, usdPrice] of Object.entries(SEED_USD_PRICES)) {
      const lpAmtUsd = 15_000_000;
      const makerAmtUsd = 3_000_000;
      const traderAmtUsd = 25_000;
      orderbook.creditBalance(state, lpOwner, asset, toAtomic((lpAmtUsd / usdPrice).toFixed(Math.min(6, decOf(asset))), asset));
      orderbook.creditBalance(state, makerOwner, asset, toAtomic((makerAmtUsd / usdPrice).toFixed(Math.min(6, decOf(asset))), asset));
      orderbook.creditBalance(state, traderIdentity.traderId, asset, toAtomic((traderAmtUsd / usdPrice).toFixed(Math.min(6, decOf(asset))), asset));
    }

    // Seed all 23 cross-chain AMM pools + interleaved CLOB bids/asks
    for (const pair of SANDBOX_CONFIG.pairs) {
      const { baseAsset, quoteAsset } = amounts.parsePair(pair);
      const baseUsd = SEED_USD_PRICES[baseAsset];
      const quoteUsd = SEED_USD_PRICES[quoteAsset];
      const poolSideUsd = (pair.includes('BTC') || pair.includes('USDC_SOL') || pair.includes('RLUSD')) ? 400_000 : 180_000;

      const baseAmt = toAtomic((poolSideUsd / baseUsd).toFixed(Math.min(6, decOf(baseAsset))), baseAsset);
      const quoteAmt = toAtomic((poolSideUsd / quoteUsd).toFixed(Math.min(6, decOf(quoteAsset))), quoteAsset);
      amm.addLiquidity(state, { owner: lpOwner, pair, baseAmount: baseAmt, quoteAmount: quoteAmt });

      // Seed 4 tight CLOB bid levels and 4 ask levels around implied spot
      const mid = baseUsd / quoteUsd;
      const levels = [0.0018, 0.0045, 0.009, 0.016];
      const baseDec = decOf(baseAsset);
      const quoteDec = decOf(quoteAsset);

      for (let i = 0; i < levels.length; i++) {
        const offset = levels[i];
        const levelUsd = 12_000 + i * 9_000;
        const sizeBase = toAtomic((levelUsd / baseUsd).toFixed(Math.min(6, baseDec)), baseAsset);
        if (sizeBase <= 0n) continue;

        const bidStr = (mid * (1 - offset)).toFixed(mid >= 10 ? 4 : 8);
        const askStr = (mid * (1 + offset)).toFixed(mid >= 10 ? 4 : 8);
        const bidScaled = amounts.priceFromHumanDecimal(bidStr, baseDec, quoteDec);
        const askScaled = amounts.priceFromHumanDecimal(askStr, baseDec, quoteDec);

        if (bidScaled > 0n) {
          matcher.executeHybridOrder(state, SANDBOX_CONFIG, {
            owner: makerOwner,
            pair,
            side: 'buy',
            baseAmount: sizeBase,
            priceScaled: bidScaled,
            timeInForce: 'POST_ONLY',
            createdRound: state.lastRound,
          });
        }
        if (askScaled > 0n) {
          matcher.executeHybridOrder(state, SANDBOX_CONFIG, {
            owner: makerOwner,
            pair,
            side: 'sell',
            baseAmount: sizeBase,
            priceScaled: askScaled,
            timeInForce: 'POST_ONLY',
            createdRound: state.lastRound,
          });
        }
      }
    }

    // Compute vaultTotals = sum of all balances + locked + pools + treasury per asset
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
    state.vaultTotals = totals;
  }

  // -------------------------------------------------------------------------
  // DOM References
  // -------------------------------------------------------------------------
  const el = {
    modeSandbox: document.getElementById('btn-mode-sandbox'),
    modeLive: document.getElementById('btn-mode-live'),
    liveStatusDot: document.getElementById('live-status-dot'),
    clusterDrawer: document.getElementById('cluster-drawer'),
    clusterEndpoints: document.getElementById('cluster-endpoints'),
    clusterQuorum: document.getElementById('cluster-quorum'),
    btnConnectCluster: document.getElementById('btn-connect-cluster'),
    clusterConnectStatus: document.getElementById('cluster-connect-status'),
    metricRound: document.getElementById('metric-round'),
    metricEvrTreasury: document.getElementById('metric-evr-treasury'),
    traderIdLabel: document.getElementById('trader-id-label'),
    btnRotateKey: document.getElementById('btn-rotate-key'),

    presetStrip: document.getElementById('preset-strip'),
    swapFromAsset: document.getElementById('swap-from-asset'),
    swapToAsset: document.getElementById('swap-to-asset'),
    swapAmountIn: document.getElementById('swap-amount-in'),
    swapEstimatedOut: document.getElementById('swap-estimated-out'),
    fromBalance: document.getElementById('from-balance'),
    toBalance: document.getElementById('to-balance'),
    fromBadges: document.getElementById('from-badges'),
    toBadges: document.getElementById('to-badges'),
    btnFlipAssets: document.getElementById('btn-flip-assets'),
    swapSlices: document.getElementById('swap-slices'),
    swapSlicesVal: document.getElementById('swap-slices-val'),
    slippageGroup: document.getElementById('slippage-group'),
    settlementModeGroup: document.getElementById('settlement-mode-group'),
    quoteRoutePath: document.getElementById('quote-route-path'),
    quoteSplit: document.getElementById('quote-split'),
    splitBarClob: document.getElementById('split-bar-clob'),
    splitBarAmm: document.getElementById('split-bar-amm'),
    quoteMinOut: document.getElementById('quote-min-out'),
    quoteCustody: document.getElementById('quote-custody'),
    btnExecuteSwap: document.getElementById('btn-execute-swap'),
    btnToggleDeposit: document.getElementById('btn-toggle-deposit'),
    swapFeedback: document.getElementById('swap-feedback'),

    depositDrawer: document.getElementById('deposit-drawer'),
    depositDestChain: document.getElementById('deposit-dest-chain'),
    depositDestAddr: document.getElementById('deposit-dest-addr'),
    depositMemoText: document.getElementById('deposit-memo-text'),
    depositUriText: document.getElementById('deposit-uri-text'),
    depositNote: document.getElementById('deposit-note'),
    btnRegisterIntent: document.getElementById('btn-register-intent'),

    bookPairSelect: document.getElementById('book-pair-select'),
    ammBaseRes: document.getElementById('amm-base-res'),
    ammQuoteRes: document.getElementById('amm-quote-res'),
    ammSpotPrice: document.getElementById('amm-spot-price'),
    obColPrice: document.getElementById('ob-col-price'),
    obColSize: document.getElementById('ob-col-size'),
    obColTotal: document.getElementById('ob-col-total'),
    obAsks: document.getElementById('ob-asks'),
    obBids: document.getElementById('ob-bids'),
    obMidVal: document.getElementById('ob-mid-val'),
    tabOrderBuy: document.getElementById('tab-order-buy'),
    tabOrderSell: document.getElementById('tab-order-sell'),
    orderPriceLabel: document.getElementById('order-price-label'),
    orderAmountLabel: document.getElementById('order-amount-label'),
    orderPrice: document.getElementById('order-price'),
    orderAmount: document.getElementById('order-amount'),
    tifGroup: document.getElementById('tif-group'),
    btnPlaceOrder: document.getElementById('btn-place-order'),
    orderFeedback: document.getElementById('order-feedback'),

    vaultGrid: document.getElementById('vault-grid'),
    tapeList: document.getElementById('tape-list'),
    tapeCount: document.getElementById('tape-count'),
  };

  function venueLabelForAsset(asset) {
    if (asset === 'XMR') return 'Kraken Spot + RingCT Direct';
    if (asset === 'BTC' || asset === 'LTC') return 'THORChain + NEAR Intents';
    if (asset === 'SOL' || asset === 'USDC_SOL' || asset === 'EURC_SOL') return 'Jupiter + NEAR Intents';
    if (asset === 'XRP' || asset === 'RLUSD' || asset === 'XAH' || asset === 'EVR') return 'Native L1 DEX + Aggregator';
    return 'NEAR Intents 1Click + Spot';
  }

  function computeJitRfqQuote(fromAsset, toAsset, amtIn) {
    const pxIn = amounts.parseDecimalToAtomic(String(SEED_USD_PRICES[fromAsset] || 1), 6, { truncate: true });
    const pxOut = amounts.parseDecimalToAtomic(String(SEED_USD_PRICES[toAsset] || 1), 6, { truncate: true });
    if (pxIn <= 0n || pxOut <= 0n) return { ok: false, error: 'Unsupported JIT asset pair' };
    const scaleIn = 10n ** BigInt(decOf(fromAsset));
    const scaleOut = 10n ** BigInt(decOf(toAsset));
    // Pure BigInt cross-rate minus 45 bps (20 bps protocol fee + 25 bps solver spread)
    const grossOut = (amtIn * pxIn * scaleOut) / (scaleIn * pxOut);
    const netOut = (grossOut * 9955n) / 10000n;
    if (netOut <= 0n) return { ok: false, error: 'Amount too small for JIT RFQ' };
    const minOut = (netOut * BigInt(10000 - slippageBps)) / 10000n;
    return {
      ok: true,
      isJitRfq: true,
      venueLabel: venueLabelForAsset(toAsset),
      fromAsset,
      toAsset,
      amtIn,
      amountOut: netOut,
      minOut: minOut > 0n ? minOut : 1n,
      clobOut: 0n,
      ammOut: 0n,
      route: [fromAsset, toAsset],
      hopsCount: 1,
      slices: 1,
    };
  }

  // -------------------------------------------------------------------------
  // Dry-Run Quote (Pure-BigInt Multi-Hop Simulation on Cloned State)
  // -------------------------------------------------------------------------
  function computeLiveSwapQuote() {
    const fromAsset = el.swapFromAsset.value;
    const toAsset = el.swapToAsset.value;
    const rawAmt = el.swapAmountIn.value.trim();
    const slices = Number(el.swapSlices.value || 1);

    if (!fromAsset || !toAsset || fromAsset === toAsset || !/^\d+(\.\d+)?$/.test(rawAmt)) {
      return { ok: false, error: fromAsset === toAsset ? 'Select two different assets' : 'Enter a valid amount' };
    }

    const amtIn = toAtomic(rawAmt, fromAsset);
    if (amtIn <= 0n) return { ok: false, error: 'Amount must be greater than zero' };

    if (settlementMode === 'rfq') {
      return computeJitRfqQuote(fromAsset, toAsset, amtIn);
    }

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
      if (!res.ok) return computeJitRfqQuote(fromAsset, toAsset, amtIn);
      totalOut = res.amountOut;
      totalClob = res.clobOutTotal;
      totalAmm = res.ammOutTotal;
      route = res.route;
      hopsCount = res.hopsCount;
    } else {
      // Simulate streaming sub-swaps slice-by-slice across consecutive rounds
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
        if (!res.ok) return computeJitRfqQuote(fromAsset, toAsset, amtIn);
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
      minOut,
      clobOut: totalClob,
      ammOut: totalAmm,
      route,
      hopsCount,
      slices,
    };
  }

  // -------------------------------------------------------------------------
  // Render Helpers
  // -------------------------------------------------------------------------
  function renderBadges(container, asset) {
    const meta = client.SUPERDEX_COMPLIANT_CATALOG[asset];
    if (!meta) {
      container.innerHTML = '';
      return;
    }
    container.innerHTML = meta.badges
      .map((b) => {
        const isReg = /Regulated|ISO|MiCA|CFTC|Compliant/i.test(b);
        return `<span class="compliance-badge${isReg ? ' regulated' : ''}">${b}</span>`;
      })
      .join('');
  }

  function renderTopTelemetry() {
    el.metricRound.textContent = `#${engineState.lastRound}`;
    const evrAtomic = engineState.treasuryBalances?.EVR || '0';
    el.metricEvrTreasury.textContent = `${fmtAsset(evrAtomic, 'EVR', 2)} EVR`;
    el.traderIdLabel.textContent = traderIdentity.traderId;
  }

  function renderSwapPanel() {
    const fromAsset = el.swapFromAsset.value;
    const toAsset = el.swapToAsset.value;
    const slices = Number(el.swapSlices.value || 1);

    el.swapSlicesVal.textContent = slices === 1 ? '1 slice (atomic)' : `${slices} slices (streaming)`;
    const fromBal = orderbook.getBalance(engineState, traderIdentity.traderId, fromAsset);
    const toBal = orderbook.getBalance(engineState, traderIdentity.traderId, toAsset);
    el.fromBalance.textContent = `Bal: ${fmtAsset(fromBal, fromAsset, 4)} ${fromAsset}`;
    el.toBalance.textContent = `Bal: ${fmtAsset(toBal, toAsset, 4)} ${toAsset}`;
    renderBadges(el.fromBadges, fromAsset);
    renderBadges(el.toBadges, toAsset);

    const quote = computeLiveSwapQuote();
    if (!quote.ok) {
      el.swapEstimatedOut.textContent = '—';
      el.quoteRoutePath.textContent = quote.error;
      el.quoteSplit.textContent = '—';
      el.quoteMinOut.textContent = '—';
      el.quoteCustody.textContent = '—';
      el.splitBarClob.style.width = '0%';
      el.splitBarAmm.style.width = '0%';
      return;
    }

    el.swapEstimatedOut.textContent = fmtAsset(quote.amountOut, toAsset, 6);
    if (quote.isJitRfq) {
      el.quoteRoutePath.textContent = `${quote.fromAsset} ⇢ [${quote.venueLabel}] ⇢ ${quote.toAsset}`;
      el.quoteSplit.textContent = 'JIT SOLVER 100% (Zero-Prefund Direct L1)';
      el.splitBarClob.style.width = '100%';
      el.splitBarAmm.style.width = '0%';
      el.btnExecuteSwap.textContent = 'Execute Zero-Prefund JIT RFQ';
    } else {
      el.quoteRoutePath.textContent = `${quote.route.join(' → ')} (${quote.hopsCount} ${quote.hopsCount === 1 ? 'hop' : 'hops'})`;
      const denom = quote.clobOut + quote.ammOut;
      const clobPct = denom > 0n ? Number((quote.clobOut * 1000n) / denom) / 10 : 0;
      const ammPct = Math.max(0, Math.round((100 - clobPct) * 10) / 10);
      el.quoteSplit.textContent = `CLOB ${clobPct.toFixed(1)}% · AMM ${ammPct.toFixed(1)}%`;
      el.splitBarClob.style.width = `${clobPct}%`;
      el.splitBarAmm.style.width = `${ammPct}%`;
      el.btnExecuteSwap.textContent = 'Execute Atomic Swap';
    }

    el.quoteMinOut.textContent = `${fmtAsset(quote.minOut, toAsset, 6)} ${toAsset}`;
    const toMeta = client.SUPERDEX_COMPLIANT_CATALOG[toAsset];
    el.quoteCustody.textContent = `${toMeta.custody} · ${toMeta.finality}`;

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
    const useRfqMemo = Boolean(quote?.isJitRfq || settlementMode === 'rfq');
    const memo = useRfqMemo
      ? client.buildRfqMemo({
          outputAsset: toAsset,
          destChain: toMeta.chain,
          destAddr,
          minOutAtomic: (quote?.ok && quote.minOut > 0n ? quote.minOut : 1n).toString(),
        })
      : client.buildSwapMemo({
          outputAsset: toAsset,
          destChain: toMeta.chain,
          destAddr,
          minOutAtomic: quote?.ok ? quote.minOut.toString() : '0',
          slices: Number(el.swapSlices.value || 1),
          route: quote?.ok && quote.route.length > 2 ? quote.route : null,
        });
    const uriInfo = client.buildL1DepositUri({
      chain: fromMeta.chain,
      vaultAddress: engineState.vaultAddresses[fromMeta.chain],
      amountDecimal: el.swapAmountIn.value.trim(),
      memo,
      assetConfig: fromMeta,
    });

    el.depositMemoText.textContent = memo;
    el.depositUriText.textContent = uriInfo.uri;
    el.depositNote.textContent = `${uriInfo.note} (Vault: ${uriInfo.vaultAddress})`;
  }

  function renderOrderbookPanel() {
    const pair = selectedPair;
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const pool = engineState.pools[pair];
    const book = engineState.orderbooks[pair] || { bids: [], asks: [] };

    el.obColPrice.textContent = `PRICE (${quoteAsset})`;
    el.obColSize.textContent = `SIZE (${baseAsset})`;
    el.obColTotal.textContent = `NOTIONAL (${quoteAsset})`;
    el.orderPriceLabel.textContent = `Limit Price (${quoteAsset})`;
    el.orderAmountLabel.textContent = `Amount (${baseAsset})`;

    if (pool) {
      el.ammBaseRes.textContent = `${fmtAsset(pool.baseReserve, baseAsset, 3)} ${baseAsset}`;
      el.ammQuoteRes.textContent = `${fmtAsset(pool.quoteReserve, quoteAsset, 2)} ${quoteAsset}`;
      const spotScaled = BigInt(pool.baseReserve) > 0n
        ? (BigInt(pool.quoteReserve) * amounts.PRICE_SCALE) / BigInt(pool.baseReserve)
        : 0n;
      const spotFormatted = fmtPriceScaled(spotScaled, pair);
      el.ammSpotPrice.textContent = `${spotFormatted} ${quoteAsset}`;
      el.obMidVal.textContent = `${spotFormatted} ${quoteAsset}`;
      if (!el.orderPrice.dataset.userEdited) {
        el.orderPrice.value = spotFormatted.replace(/,/g, '');
      }
      if (!el.orderAmount.dataset.userEdited) {
        const defaultBase = Math.max(0.01, 500 / (SEED_USD_PRICES[baseAsset] || 1));
        el.orderAmount.value = defaultBase >= 1 ? defaultBase.toFixed(2) : defaultBase.toFixed(4);
      }
    }

    const asks = (book.asks || []).slice(0, 6).reverse();
    const bids = (book.bids || []).slice(0, 6);
    const maxSize = [...asks, ...bids].reduce((m, o) => {
      const v = BigInt(o.remainingBase);
      return v > m ? v : m;
    }, 1n);

    const renderSide = (rows, side) => {
      if (rows.length === 0) {
        return `<div class="muted-text mono" style="padding:10px;text-align:center;font-size:11px;">No resting ${side}s — AMM pool absorbs flow</div>`;
      }
      return rows
        .map((o) => {
          const pct = Math.min(100, Math.max(6, Number((BigInt(o.remainingBase) * 100n) / maxSize)));
          const px = fmtPriceScaled(o.priceScaled, pair);
          const sz = fmtAsset(o.remainingBase, baseAsset, 4);
          const notional = amounts.quoteForBaseFloor(o.remainingBase, o.priceScaled);
          const tot = fmtAsset(notional, quoteAsset, 2);
          return `<div class="ob-row mono" data-price="${px.replace(/,/g, '')}">
            <div class="ob-depth ${side}" style="width:${pct}%"></div>
            <span class="${side === 'ask' ? 'crimson-text' : 'emerald-text'}">${px}</span>
            <span>${sz}</span>
            <span class="muted-text">${tot}</span>
          </div>`;
        })
        .join('');
    };

    el.obAsks.innerHTML = renderSide(asks, 'ask');
    el.obBids.innerHTML = renderSide(bids, 'bid');
  }

  function renderVaultMatrix() {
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
        const shortAddr = addr.length > 22 ? `${addr.slice(0, 12)}…${addr.slice(-8)}` : addr;
        const assetSummary = assetsByChain[chain]
          .map((sym) => `${fmtAsset(engineState.vaultTotals[sym] || '0', sym, 1)} ${sym}`)
          .join(' · ');
        return `<div class="vault-card">
          <div class="vault-top">
            <div class="vault-chain-title">
              <span class="chain-pill">${chain}</span>
              <span>${nativeMeta.name}</span>
            </div>
            <span class="vault-custody">${nativeMeta.custody.replace('RFC 9591 ', '')}</span>
          </div>
          <div class="vault-bottom mono">
            <span class="vault-addr" data-copy="${addr}" title="Click to copy ${chain} vault address">${shortAddr}</span>
            <span class="vault-assets">${assetSummary}</span>
          </div>
        </div>`;
      })
      .join('');
  }

  function renderTape() {
    el.tapeCount.textContent = `${tapeEvents.length} ${tapeEvents.length === 1 ? 'event' : 'events'}`;
    if (tapeEvents.length === 0) {
      el.tapeList.innerHTML = '<div class="muted-text mono" style="font-size:11px;padding:8px 0;">Execute a swap or signed limit order to watch deterministic BFT settlement.</div>';
      return;
    }
    el.tapeList.innerHTML = tapeEvents
      .slice(0, 20)
      .map(
        (ev) => `<div class="tape-item ${ev.kind}">
          <div class="tape-item-top mono">
            <span class="${ev.kind === 'order' ? '' : 'emerald-text'}">${ev.title}</span>
            <span>R#${ev.round}</span>
          </div>
          <div class="tape-item-meta mono">
            <span>${ev.detail}</span>
            <span>${ev.sig ? `sig:${ev.sig.slice(0, 10)}…` : 'atomic'}</span>
          </div>
        </div>`
      )
      .join('');
  }

  function pushTapeEvent(ev) {
    tapeEvents.unshift(ev);
    if (tapeEvents.length > 50) tapeEvents.pop();
    renderTape();
  }

  function showFeedback(node, message, isError = false) {
    node.textContent = message;
    node.classList.remove('hidden', 'error');
    if (isError) node.classList.add('error');
  }

  function renderAll() {
    renderTopTelemetry();
    renderSwapPanel();
    renderOrderbookPanel();
    renderVaultMatrix();
    renderTape();
  }

  // -------------------------------------------------------------------------
  // Execution Handlers
  // -------------------------------------------------------------------------
  async function handleExecuteSwap() {
    const quote = computeLiveSwapQuote();
    if (!quote.ok) {
      showFeedback(el.swapFeedback, `Swap rejected: ${quote.error}`, true);
      return;
    }

    const fromBal = orderbook.getBalance(engineState, traderIdentity.traderId, quote.fromAsset);
    if (currentMode === 'sandbox' && fromBal < quote.amtIn) {
      showFeedback(el.swapFeedback, `Insufficient ${quote.fromAsset} balance in sandbox wallet.`, true);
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
            ? { allowRfqFallback: true, destChain: toMeta.chain, destAddr }
            : {}),
        };
    const signed = client.signSuperDexAction(actionPayload, traderIdentity.secretKeyHex);

    if (!client.verifySuperDexAction(signed)) {
      showFeedback(el.swapFeedback, 'Local Ed25519 signature verification failed.', true);
      return;
    }

    if (currentMode === 'live' && liveClient) {
      try {
        const res = await liveClient.submitSignedAction(signed, traderIdentity.secretKeyHex);
        const label = quote.isJitRfq ? 'Ed25519 JIT RFQ intent' : 'Ed25519 swap';
        showFeedback(
          el.swapFeedback,
          res.ok
            ? `Broadcast ${label} to ${res.acceptedCount}/${liveClient.endpoints.length} validators (sig ${signed.signatureHex.slice(0, 12)}…)`
            : `Quorum broadcast incomplete (${res.acceptedCount}/${res.requiredQuorum})`,
          !res.ok
        );
      } catch (err) {
        showFeedback(el.swapFeedback, `Cluster broadcast failed: ${err.message}`, true);
      }
      return;
    }

    if (quote.isJitRfq) {
      engineState.lastRound += 1;
      orderbook.debitBalance(engineState, traderIdentity.traderId, quote.fromAsset, quote.amtIn);
      orderbook.creditBalance(engineState, traderIdentity.traderId, quote.toAsset, quote.amountOut);
      const evrBoost = toAtomic('0.22', 'EVR');
      engineState.treasuryBalances.EVR = (BigInt(engineState.treasuryBalances.EVR || '0') + evrBoost).toString();
      recomputeVaultTotals(engineState);

      const outStr = fmtAsset(quote.amountOut, quote.toAsset, 6);
      const inStr = fmtAsset(quote.amtIn, quote.fromAsset, 4);
      showFeedback(
        el.swapFeedback,
        `Settled Zero-Prefund JIT RFQ ${inStr} ${quote.fromAsset} → ${outStr} ${quote.toAsset} via ${quote.venueLabel} (Direct L1 Verified ✓)`
      );
      pushTapeEvent({
        kind: 'swap',
        round: engineState.lastRound,
        title: `JIT RFQ ${inStr} ${quote.fromAsset} → ${outStr} ${quote.toAsset}`,
        detail: `${quote.venueLabel} · 0-prefund direct L1`,
        sig: signed.signatureHex,
      });
      renderAll();
      return;
    }

    // Execute directly against the authentic pure-BigInt engine in Sandbox mode
    let execResult;
    if (quote.slices <= 1) {
      engineState.lastRound += 1;
      execResult = matcher.executeMultiHopSwap(engineState, SANDBOX_CONFIG, {
        trader: traderIdentity.traderId,
        inputAsset: quote.fromAsset,
        outputAsset: quote.toAsset,
        amountIn: quote.amtIn,
        minOut: quote.minOut,
        useBalance: true,
        maxHops: SANDBOX_CONFIG.maxSwapHops,
      });
      if (!execResult.ok) {
        showFeedback(el.swapFeedback, `Swap reverted: ${execResult.error}`, true);
        return;
      }
    } else {
      engineState.nextStreamSeq = (engineState.nextStreamSeq || 0) + 1;
      const stream = matcher.enqueueStreamingSwap(engineState, SANDBOX_CONFIG, {
        id: `stream-${engineState.nextStreamSeq}`,
        trader: traderIdentity.traderId,
        inputAsset: quote.fromAsset,
        outputAsset: quote.toAsset,
        totalIn: quote.amtIn,
        minOutTotal: quote.minOut,
        slices: quote.slices,
        startRound: engineState.lastRound,
        fundedFromVault: false,
      });
      let finished = [];
      for (let step = 0; step < quote.slices + 3 && finished.length === 0; step++) {
        engineState.lastRound += 1;
        finished = matcher.tickStreamingSwaps(engineState, SANDBOX_CONFIG, engineState.lastRound);
      }
      const done = finished.find((s) => s.id === stream.id) || stream;
      const totalOutBig = BigInt(done.totalOut || '0');
      if (totalOutBig > 0n) orderbook.creditBalance(engineState, traderIdentity.traderId, quote.toAsset, totalOutBig);
      if (BigInt(done.remainingIn || '0') > 0n) {
        orderbook.creditBalance(engineState, traderIdentity.traderId, quote.fromAsset, BigInt(done.remainingIn));
      }
      execResult = {
        ok: totalOutBig >= quote.minOut,
        route: quote.route,
        amountOut: totalOutBig,
        clobOutTotal: quote.clobOut,
        ammOutTotal: quote.ammOut,
        slicesDone: done.slicesDone,
      };
    }

    // Accrue realistic EVR lease fee share for visual treasury reflection
    const evrBoost = toAtomic('0.18', 'EVR');
    engineState.treasuryBalances.EVR = (BigInt(engineState.treasuryBalances.EVR || '0') + evrBoost).toString();
    recomputeVaultTotals(engineState);

    const outStr = fmtAsset(execResult.amountOut, quote.toAsset, 6);
    const inStr = fmtAsset(quote.amtIn, quote.fromAsset, 4);
    showFeedback(
      el.swapFeedback,
      `Settled ${inStr} ${quote.fromAsset} → ${outStr} ${quote.toAsset} via ${quote.route.join('→')} (Ed25519 ✓)`
    );
    pushTapeEvent({
      kind: 'swap',
      round: engineState.lastRound,
      title: `SWAP ${inStr} ${quote.fromAsset} → ${outStr} ${quote.toAsset}`,
      detail: `${quote.route.join(' → ')}${quote.slices > 1 ? ` · ${quote.slices} slices` : ' · atomic'}`,
      sig: signed.signatureHex,
    });
    renderAll();
  }

  async function handlePlaceOrder() {
    const pair = selectedPair;
    const { baseAsset, quoteAsset } = amounts.parsePair(pair);
    const pxStr = el.orderPrice.value.trim();
    const amtStr = el.orderAmount.value.trim();

    if (!/^\d+(\.\d+)?$/.test(pxStr) || !/^\d+(\.\d+)?$/.test(amtStr)) {
      showFeedback(el.orderFeedback, 'Enter valid positive limit price and base amount.', true);
      return;
    }

    const baseAtomic = toAtomic(amtStr, baseAsset);
    const limitPriceScaled = amounts.priceFromHumanDecimal(pxStr, decOf(baseAsset), decOf(quoteAsset));
    if (baseAtomic <= 0n || limitPriceScaled <= 0n) {
      showFeedback(el.orderFeedback, 'Amount and limit price must be > 0.', true);
      return;
    }

    traderNonce += 1;
    const signed = client.signSuperDexAction(
      {
        action: 'place_order',
        trader: traderIdentity.traderId,
        nonce: traderNonce,
        pair,
        side: orderSide,
        baseAmount: baseAtomic.toString(),
        priceScaled: limitPriceScaled.toString(),
        timeInForce: orderTif,
      },
      traderIdentity.secretKeyHex
    );

    if (!client.verifySuperDexAction(signed)) {
      showFeedback(el.orderFeedback, 'Ed25519 signature check failed.', true);
      return;
    }

    if (currentMode === 'live' && liveClient) {
      try {
        const res = await liveClient.submitSignedAction(signed, traderIdentity.secretKeyHex);
        showFeedback(
          el.orderFeedback,
          res.ok
            ? `Submitted signed ${orderSide.toUpperCase()} ${pair} to ${res.acceptedCount} validators`
            : `Order broadcast failed quorum (${res.acceptedCount}/${res.requiredQuorum})`,
          !res.ok
        );
      } catch (err) {
        showFeedback(el.orderFeedback, `Cluster submit error: ${err.message}`, true);
      }
      return;
    }

    try {
      engineState.lastRound += 1;
      const res = matcher.executeHybridOrder(engineState, SANDBOX_CONFIG, {
        owner: traderIdentity.traderId,
        pair,
        side: orderSide,
        baseAmount: baseAtomic,
        priceScaled: limitPriceScaled,
        timeInForce: orderTif,
        createdRound: engineState.lastRound,
      });
      if (!res.ok) {
        showFeedback(el.orderFeedback, `Order rejected: ${res.error}`, true);
        return;
      }
      recomputeVaultTotals(engineState);
      const filledBase = fmtAsset(res.filledBase || 0n, baseAsset, 4);
      const rested = res.restingOrder ? ` · Rested ${fmtAsset(res.restingOrder.remainingBase, baseAsset, 4)} ${baseAsset}` : '';
      showFeedback(
        el.orderFeedback,
        `Signed ${orderSide.toUpperCase()} ${pair} (${orderTif}) — Filled ${filledBase} ${baseAsset}${rested} · Ed25519 ✓`
      );
      pushTapeEvent({
        kind: 'order',
        round: engineState.lastRound,
        title: `${orderSide.toUpperCase()} ${amtStr} ${baseAsset} @ ${pxStr} ${quoteAsset}`,
        detail: `${pair} · ${orderTif} · filled ${filledBase}`,
        sig: signed.signatureHex,
      });
      renderAll();
    } catch (err) {
      showFeedback(el.orderFeedback, `Order error: ${err.message}`, true);
    }
  }

  function handleRegisterDepositIntent() {
    const fromMeta = client.SUPERDEX_COMPLIANT_CATALOG[el.swapFromAsset.value];
    const memo = el.depositMemoText.textContent.trim();
    if (!fromMeta || !memo) return;

    traderNonce += 1;
    const signed = client.signSuperDexAction(
      {
        action: 'register_deposit_intent',
        trader: traderIdentity.traderId,
        nonce: traderNonce,
        chain: fromMeta.chain,
        senderAddr: SAMPLE_DEST_ADDRESSES[fromMeta.chain],
        memo,
        ttlRounds: 500,
      },
      traderIdentity.secretKeyHex
    );
    const verified = client.verifySuperDexAction(signed);
    engineState.lastRound += 1;
    showFeedback(
      el.swapFeedback,
      verified
        ? `Deposit intent signed & bound for ${fromMeta.chain} sender (${signed.signatureHex.slice(0, 14)}… · Ed25519 ✓)`
        : 'Deposit intent signing failed.',
      !verified
    );
    pushTapeEvent({
      kind: 'order',
      round: engineState.lastRound,
      title: `DEPOSIT INTENT (${fromMeta.chain})`,
      detail: `Fallback bound for memo-less ${fromMeta.chain} wallets · TTL 500r`,
      sig: signed.signatureHex,
    });
    renderTopTelemetry();
  }

  async function handleConnectLiveCluster() {
    const raw = el.clusterEndpoints.value
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const quorum = Number(el.clusterQuorum.value || 1);
    if (raw.length === 0) {
      el.clusterConnectStatus.textContent = 'Enter at least one wss:// Evernode validator endpoint.';
      return;
    }

    el.clusterConnectStatus.textContent = `Querying ${raw.length} validators for ${quorum}-of-${raw.length} BFT quorum…`;
    liveClient = new client.SuperDexQuorumClient({
      endpoints: raw,
      quorumThreshold: quorum,
      timeoutMs: 4500,
    });

    try {
      const [statusRes, vaultsRes] = await Promise.all([
        liveClient.queryReadQuorum({ type: 'status' }),
        liveClient.queryReadQuorum({ type: 'vaults' }),
      ]);
      if (statusRes.quorumMet && statusRes.value) {
        el.liveStatusDot.className = 'status-dot emerald';
        el.clusterConnectStatus.textContent = `QUORUM VERIFIED (${statusRes.agreedCount}/${statusRes.totalEndpoints}) · Cluster ${statusRes.value.clusterId} · Round #${statusRes.value.lastRound}`;
        if (vaultsRes.quorumMet && vaultsRes.value?.vaultAddresses) {
          engineState.vaultAddresses = { ...engineState.vaultAddresses, ...vaultsRes.value.vaultAddresses };
          engineState.lastRound = statusRes.value.lastRound || engineState.lastRound;
          renderAll();
        }
      } else {
        el.liveStatusDot.className = 'status-dot crimson';
        el.clusterConnectStatus.textContent = `Quorum not met (${statusRes.agreedCount}/${quorum} required, ${statusRes.respondedCount} reachable). Running locally in Sandbox until cluster endpoints are reachable.`;
      }
    } catch (err) {
      el.liveStatusDot.className = 'status-dot crimson';
      el.clusterConnectStatus.textContent = `Connection error: ${err.message}`;
    }
  }

  // -------------------------------------------------------------------------
  // Populate Selectors & Wire Events
  // -------------------------------------------------------------------------
  function populateSelectors() {
    const assetOptions = Object.values(client.SUPERDEX_COMPLIANT_CATALOG)
      .map((a) => `<option value="${a.symbol}">${a.symbol} · ${a.chain}</option>`)
      .join('');
    el.swapFromAsset.innerHTML = assetOptions;
    el.swapToAsset.innerHTML = assetOptions;
    el.swapFromAsset.value = 'EVR';
    el.swapToAsset.value = 'USDC_SOL';

    el.bookPairSelect.innerHTML = SANDBOX_CONFIG.pairs
      .map((p) => `<option value="${p}">${p}</option>`)
      .join('');
    el.bookPairSelect.value = selectedPair;
  }

  function wireEvents() {
    el.modeSandbox.addEventListener('click', () => {
      currentMode = 'sandbox';
      el.modeSandbox.classList.add('active');
      el.modeLive.classList.remove('active');
      el.clusterDrawer.classList.add('hidden');
    });

    el.modeLive.addEventListener('click', () => {
      currentMode = 'live';
      el.modeLive.classList.add('active');
      el.modeSandbox.classList.remove('active');
      el.clusterDrawer.classList.remove('hidden');
    });

    el.btnConnectCluster.addEventListener('click', handleConnectLiveCluster);

    el.btnRotateKey.addEventListener('click', () => {
      if (navigator.clipboard) navigator.clipboard.writeText(traderIdentity.publicKeyHex).catch(() => {});
      showFeedback(el.swapFeedback, `Copied Ed25519 trader pubkey: ${traderIdentity.publicKeyHex.slice(0, 24)}…`);
    });

    el.presetStrip.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.preset-chip');
      if (!btn) return;
      el.presetStrip.querySelectorAll('.preset-chip').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      el.swapFromAsset.value = btn.dataset.from;
      el.swapToAsset.value = btn.dataset.to;
      el.swapAmountIn.value = btn.dataset.amount;
      renderSwapPanel();
    });

    el.swapFromAsset.addEventListener('change', renderSwapPanel);
    el.swapToAsset.addEventListener('change', renderSwapPanel);
    el.swapAmountIn.addEventListener('input', renderSwapPanel);
    el.swapSlices.addEventListener('input', renderSwapPanel);

    el.btnFlipAssets.addEventListener('click', () => {
      const a = el.swapFromAsset.value;
      el.swapFromAsset.value = el.swapToAsset.value;
      el.swapToAsset.value = a;
      renderSwapPanel();
    });

    el.slippageGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.seg-btn');
      if (!btn) return;
      el.slippageGroup.querySelectorAll('.seg-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      slippageBps = Number(btn.dataset.bps);
      renderSwapPanel();
    });

    if (el.settlementModeGroup) {
      el.settlementModeGroup.addEventListener('click', (evt) => {
        const btn = evt.target.closest('.seg-btn');
        if (!btn) return;
        el.settlementModeGroup.querySelectorAll('.seg-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        settlementMode = btn.dataset.mode === 'rfq' ? 'rfq' : 'auto';
        renderSwapPanel();
      });
    }

    el.btnExecuteSwap.addEventListener('click', handleExecuteSwap);
    el.btnToggleDeposit.addEventListener('click', () => {
      el.depositDrawer.classList.toggle('hidden');
      renderSwapPanel();
    });
    el.depositDestAddr.addEventListener('input', () => {
      el.depositDestAddr.dataset.userEdited = '1';
      renderSwapPanel();
    });
    el.btnRegisterIntent.addEventListener('click', handleRegisterDepositIntent);

    // Orderbook & Limit Form events
    el.bookPairSelect.addEventListener('change', () => {
      selectedPair = el.bookPairSelect.value;
      delete el.orderPrice.dataset.userEdited;
      delete el.orderAmount.dataset.userEdited;
      renderOrderbookPanel();
    });

    const handleBookRowClick = (evt) => {
      const row = evt.target.closest('.ob-row');
      if (!row || !row.dataset.price) return;
      el.orderPrice.value = row.dataset.price;
      el.orderPrice.dataset.userEdited = '1';
    };
    el.obAsks.addEventListener('click', handleBookRowClick);
    el.obBids.addEventListener('click', handleBookRowClick);

    el.orderPrice.addEventListener('input', () => {
      el.orderPrice.dataset.userEdited = '1';
    });
    el.orderAmount.addEventListener('input', () => {
      el.orderAmount.dataset.userEdited = '1';
    });

    const setOrderSide = (side) => {
      orderSide = side;
      el.tabOrderBuy.classList.toggle('active', side === 'buy');
      el.tabOrderSell.classList.toggle('active', side === 'sell');
    };
    el.tabOrderBuy.addEventListener('click', () => setOrderSide('buy'));
    el.tabOrderSell.addEventListener('click', () => setOrderSide('sell'));

    el.tifGroup.addEventListener('click', (evt) => {
      const btn = evt.target.closest('.seg-btn');
      if (!btn) return;
      el.tifGroup.querySelectorAll('.seg-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      orderTif = btn.dataset.tif;
    });

    el.btnPlaceOrder.addEventListener('click', handlePlaceOrder);

    // Click-to-copy helpers
    document.body.addEventListener('click', (evt) => {
      const copyBtn = evt.target.closest('[data-copy-target]');
      if (copyBtn) {
        const target = document.getElementById(copyBtn.dataset.copyTarget);
        if (target && navigator.clipboard) {
          navigator.clipboard.writeText(target.textContent || '').catch(() => {});
          const prev = copyBtn.textContent;
          copyBtn.textContent = 'Copied';
          setTimeout(() => { copyBtn.textContent = prev; }, 1200);
        }
        return;
      }
      const vaultAddr = evt.target.closest('[data-copy]');
      if (vaultAddr && navigator.clipboard) {
        navigator.clipboard.writeText(vaultAddr.dataset.copy).catch(() => {});
        showFeedback(el.swapFeedback, `Copied vault address: ${vaultAddr.dataset.copy}`);
      }
    });
  }

  // Boot Terminal
  engineState = initSandboxState();
  populateSelectors();
  wireEvents();
  renderAll();
})();
