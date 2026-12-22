'use strict';

const {
  PRICE_SCALE,
  toBigInt,
  quoteForBaseFloor,
  baseForQuoteFloor,
  parsePair,
} = require('./amounts');
const {
  debitBalance,
  creditBalance,
  insertRestingOrder,
  peekBestOppositeOrder,
  fillRestingOrder,
} = require('./orderbook');
const {
  quoteAmmSwap,
  applyAmmSwap,
  getAmmMarginalPriceScaled,
  computeAmmInputToReachPrice,
} = require('./amm');
const { isValidChainAddress } = require('./vaults');

function chainForAsset(config, asset) {
  return String(config?.assets?.[asset]?.chain || asset || '').toUpperCase();
}

function cloneState(state) {
  return JSON.parse(JSON.stringify(state));
}

function replaceStateInPlace(target, source) {
  for (const k of Object.keys(target)) delete target[k];
  Object.assign(target, source);
}

function hasLiveMarketLiquidity(state, p) {
  const pool = state?.pools?.[p];
  const poolLive = Boolean(pool && BigInt(pool.baseReserve || '0') > 0n && BigInt(pool.quoteReserve || '0') > 0n);
  const book = state?.orderbooks?.[p];
  const bookLive = Boolean(book && ((book.bids?.length || 0) > 0 || (book.asks?.length || 0) > 0));
  return poolLive || bookLive;
}

/**
 * Resolves market direction from (inputAsset, outputAsset) across configured pairs.
 * Live funded markets ALWAYS take precedence over empty/zero-reserve entries so an
 * empty pool or empty orderbook can never shadow an active canonical market.
 * Returns { pair, baseAsset, quoteAsset, takerSide: 'sell' | 'buy' } or null.
 */
function resolveMarketForSwap(state, config, inputAsset, outputAsset) {
  const direct = `${inputAsset}/${outputAsset}`;
  const inverse = `${outputAsset}/${inputAsset}`;
  const configured = new Set(config?.pairs || []);

  if (hasLiveMarketLiquidity(state, direct)) {
    return { pair: direct, baseAsset: inputAsset, quoteAsset: outputAsset, takerSide: 'sell' };
  }
  if (hasLiveMarketLiquidity(state, inverse)) {
    return { pair: inverse, baseAsset: outputAsset, quoteAsset: inputAsset, takerSide: 'buy' };
  }
  if (configured.has(direct)) {
    return { pair: direct, baseAsset: inputAsset, quoteAsset: outputAsset, takerSide: 'sell' };
  }
  if (configured.has(inverse)) {
    return { pair: inverse, baseAsset: outputAsset, quoteAsset: inputAsset, takerSide: 'buy' };
  }
  return null;
}

/**
 * Enumerates all acyclic simple swap paths `[inputAsset, ..., outputAsset]` up to `maxHops`
 * across all configured and live pools/orderbooks, sorted deterministically by hop count then lexicographical path.
 */
function findCandidateSwapPaths(state, config, inputAsset, outputAsset, maxHops = 4) {
  if (!inputAsset || !outputAsset || inputAsset === outputAsset) return [];
  const capHops = Math.max(1, Math.min(6, Number(maxHops || 4)));
  const livePools = Object.keys(state?.pools || {}).filter((p) => {
    const pool = state.pools[p];
    return Boolean(pool && BigInt(pool.baseReserve || '0') > 0n && BigInt(pool.quoteReserve || '0') > 0n);
  });
  const liveBooks = Object.keys(state?.orderbooks || {}).filter((p) => {
    const book = state.orderbooks[p];
    return Boolean(book && ((book.bids?.length || 0) > 0 || (book.asks?.length || 0) > 0));
  });
  const allPairs = new Set([
    ...(Array.isArray(config?.pairs) ? config.pairs : []),
    ...livePools,
    ...liveBooks,
  ]);

  const adj = new Map();
  const addEdge = (a, b) => {
    if (!adj.has(a)) adj.set(a, new Set());
    adj.get(a).add(b);
  };
  for (const pair of allPairs) {
    if (typeof pair !== 'string' || !pair.includes('/')) continue;
    const [base, quote] = pair.split('/');
    if (!base || !quote || base === quote) continue;
    addEdge(base, quote);
    addEdge(quote, base);
  }
  if (!adj.has(inputAsset) || !adj.has(outputAsset)) return [];

  const paths = [];
  const visited = new Set([inputAsset]);
  const current = [inputAsset];

  function dfs(node) {
    if (current.length - 1 >= capHops) return;
    const neighbors = [...(adj.get(node) || [])].sort();
    for (const next of neighbors) {
      if (visited.has(next)) continue;
      if (next === outputAsset) {
        paths.push([...current, next]);
      } else if (current.length < capHops) {
        visited.add(next);
        current.push(next);
        dfs(next);
        current.pop();
        visited.delete(next);
      }
    }
  }
  dfs(inputAsset);

  paths.sort((a, b) => {
    if (a.length !== b.length) return a.length - b.length;
    const sa = a.join('>');
    const sb = b.join('>');
    return sa < sb ? -1 : sa > sb ? 1 : 0;
  });
  return paths;
}

/**
 * Atomic All-or-Nothing Multi-Hop Pathfinding Router (EVR -> BTC -> RLUSD, XRP -> ADA -> XLM).
 * Evaluates all candidate paths up to `maxHops` (or an explicit `route`) across the combined
 * Hybrid CLOB + slip-based AMM books in RAM inside ONE HotPocket round, commits strictly the
 * highest-output path, and reverts cleanly if total output < `minOut`.
 */
function executeMultiHopSwap(state, config, {
  trader,
  inputAsset,
  outputAsset,
  amountIn,
  minOut = 0n,
  route = null,
  useBalance = true,
  maxHops = null,
}) {
  const totalIn = toBigInt(amountIn, 'amountIn');
  const minOutBig = toBigInt(minOut, 'minOut');
  if (totalIn <= 0n) {
    return { ok: false, error: 'non_positive_amount', amountInUsed: 0n, amountOut: 0n, hops: [] };
  }

  let candidatePaths;
  if (Array.isArray(route) && route.length >= 1) {
    const normRoute = route[0] === inputAsset ? [...route] : [inputAsset, ...route];
    if (normRoute.length < 2 || normRoute[normRoute.length - 1] !== outputAsset) {
      return { ok: false, error: 'invalid_swap_route', amountInUsed: 0n, amountOut: 0n, hops: [] };
    }
    const seen = new Set();
    for (const a of normRoute) {
      if (seen.has(a)) return { ok: false, error: 'cyclic_swap_route', amountInUsed: 0n, amountOut: 0n, hops: [] };
      seen.add(a);
    }
    for (let i = 0; i < normRoute.length - 1; i++) {
      if (!resolveMarketForSwap(state, config, normRoute[i], normRoute[i + 1])) {
        return { ok: false, error: 'unsupported_pair', amountInUsed: 0n, amountOut: 0n, hops: [] };
      }
    }
    candidatePaths = [normRoute];
  } else {
    candidatePaths = findCandidateSwapPaths(
      state,
      config,
      inputAsset,
      outputAsset,
      Number(maxHops ?? config?.maxSwapHops ?? 4)
    );
    if (candidatePaths.length === 0) {
      return { ok: false, error: 'unsupported_pair', amountInUsed: 0n, amountOut: 0n, hops: [] };
    }
  }

  if (useBalance) {
    const balCheck = cloneState(state);
    try {
      debitBalance(balCheck, trader, inputAsset, totalIn);
    } catch (err) {
      return { ok: false, error: err.message, amountInUsed: 0n, amountOut: 0n, hops: [] };
    }
  }

  let best = null;
  let lastError = 'no_liquidity';

  for (const pathAssets of candidatePaths) {
    const working = cloneState(state);
    if (useBalance) {
      debitBalance(working, trader, inputAsset, totalIn);
    }

    let curIn = totalIn;
    let unconsumedInitial = 0n;
    let clobOutTotal = 0n;
    let ammOutTotal = 0n;
    let ammTreasuryFees = 0n;
    const hops = [];
    let failed = null;

    for (let h = 0; h < pathAssets.length - 1; h++) {
      const inA = pathAssets[h];
      const outA = pathAssets[h + 1];
      const m = resolveMarketForSwap(working, config, inA, outA);
      if (!m) {
        failed = 'unsupported_pair';
        break;
      }
      const hopRes = executeHybridSwap(working, config, {
        trader,
        pair: m.pair,
        takerSide: m.takerSide,
        amountIn: curIn,
        minOut: 0n,
        useBalance: false,
      });
      if (!hopRes.ok || hopRes.amountOut <= 0n) {
        failed = hopRes.error || 'no_liquidity';
        break;
      }
      if (h === 0) {
        unconsumedInitial = hopRes.amountInRemaining;
      } else if (hopRes.amountInRemaining > 0n) {
        // Never leave intermediate hop funds stranded mid-route
        failed = 'partial_intermediate_hop_liquidity';
        break;
      }
      hops.push({
        pair: m.pair,
        inputAsset: inA,
        outputAsset: outA,
        amountInUsed: hopRes.amountInUsed.toString(),
        amountOut: hopRes.amountOut.toString(),
        clobOut: hopRes.clobOutTotal.toString(),
        ammOut: hopRes.ammOutTotal.toString(),
      });
      clobOutTotal += hopRes.clobOutTotal;
      ammOutTotal += hopRes.ammOutTotal;
      ammTreasuryFees += hopRes.ammTreasuryFees;
      curIn = hopRes.amountOut;
    }

    if (failed) {
      lastError = failed;
      continue;
    }

    const amountInUsed = totalIn - unconsumedInitial;
    if (amountInUsed <= 0n || curIn <= 0n) continue;

    // `candidatePaths` is already sorted by shortest hops then lexicographical path,
    // so strictly `>` selects maximum net output with deterministic shortest-hop tie-breaking.
    if (!best || curIn > best.amountOut) {
      best = {
        path: pathAssets,
        working,
        amountInUsed,
        amountInRemaining: unconsumedInitial,
        amountOut: curIn,
        hops,
        clobOutTotal,
        ammOutTotal,
        ammTreasuryFees,
      };
    }
  }

  if (!best || best.amountOut < minOutBig || best.amountInUsed <= 0n) {
    return {
      ok: false,
      error: best && best.amountOut < minOutBig ? 'slippage_limit_exceeded' : lastError,
      amountInUsed: 0n,
      amountOut: 0n,
      amountInRefunded: totalIn,
      hops: [],
    };
  }

  if (useBalance) {
    if (best.amountInRemaining > 0n) {
      creditBalance(best.working, trader, inputAsset, best.amountInRemaining);
    }
    creditBalance(best.working, trader, outputAsset, best.amountOut);
  }

  replaceStateInPlace(state, best.working);
  return {
    ok: true,
    pair: best.hops.length === 1 ? best.hops[0].pair : best.path.join('->'),
    route: best.path,
    hopsCount: best.hops.length,
    hops: best.hops,
    inputAsset,
    outputAsset,
    amountInUsed: best.amountInUsed,
    amountInRemaining: best.amountInRemaining,
    amountOut: best.amountOut,
    clobOutTotal: best.clobOutTotal,
    ammOutTotal: best.ammOutTotal,
    ammTreasuryFees: best.ammTreasuryFees,
  };
}

/**
 * Core Interleaved Hybrid CLOB + Slip-Based AMM Execution Engine.
 *
 * Works strictly in `inputAsset` -> `outputAsset`:
 * - If `takerSide === 'sell'`: input is `baseAsset`, output is `quoteAsset`.
 * - If `takerSide === 'buy'`:  input is `quoteAsset`, output is `baseAsset`.
 *
 * Optional `limitPriceScaled` restricts fills to prices >= limit (for sell) or <= limit (for buy).
 * Optional `minOut` enforces atomic all-or-nothing slippage protection on total output!
 * Optional `useBalance` (default true) debits trader's `inputAsset` and credits `outputAsset`;
 * set `useBalance: false` for direct L1-deposit one-shot swaps where input came straight from vault!
 */
function executeHybridSwap(state, config, {
  trader,
  pair,
  takerSide,
  amountIn,
  minOut = 0n,
  maxOut = null,
  limitPriceScaled = null,
  useBalance = true,
  allowClob = true,
  allowAmm = true,
}) {
  const { baseAsset, quoteAsset } = parsePair(pair);
  const inputAsset = takerSide === 'sell' ? baseAsset : quoteAsset;
  const outputAsset = takerSide === 'sell' ? quoteAsset : baseAsset;
  const totalIn = toBigInt(amountIn, 'amountIn');
  const minOutBig = toBigInt(minOut, 'minOut');
  const maxOutBig = maxOut !== null && maxOut !== undefined ? toBigInt(maxOut, 'maxOut') : null;
  const limitPrice = limitPriceScaled !== null && limitPriceScaled !== undefined
    ? toBigInt(limitPriceScaled, 'limitPriceScaled')
    : null;

  if (totalIn <= 0n) {
    return { ok: false, error: 'non_positive_amount', amountInUsed: 0n, amountOut: 0n, fills: [] };
  }

  const working = cloneState(state);
  if (useBalance) {
    try {
      debitBalance(working, trader, inputAsset, totalIn);
    } catch (err) {
      return { ok: false, error: err.message, amountInUsed: 0n, amountOut: 0n, fills: [] };
    }
  }

  let remainingIn = totalIn;
  let totalOut = 0n;
  let clobInTotal = 0n;
  let clobOutTotal = 0n;
  let ammInTotal = 0n;
  let ammOutTotal = 0n;
  let ammTreasuryFees = 0n;
  const fills = [];

  for (let iter = 0; iter < 256 && remainingIn > 0n; iter++) {
    if (maxOutBig !== null && totalOut >= maxOutBig) break;
    const outCapLeft = maxOutBig !== null ? (maxOutBig - totalOut) : null;
    const restingRef = allowClob ? peekBestOppositeOrder(working, pair, takerSide, trader) : null;
    const pool = allowAmm ? working.pools[pair] : null;

    let clobPrice = restingRef ? BigInt(restingRef.order.priceScaled) : null;
    if (clobPrice !== null && limitPrice !== null) {
      if (takerSide === 'sell' && clobPrice < limitPrice) clobPrice = null;
      if (takerSide === 'buy' && clobPrice > limitPrice) clobPrice = null;
    }

    let ammMarginal = pool ? getAmmMarginalPriceScaled(pool, takerSide, config) : null;
    if (ammMarginal !== null && limitPrice !== null) {
      if (takerSide === 'sell' && ammMarginal < limitPrice) ammMarginal = null;
      if (takerSide === 'buy' && ammMarginal > limitPrice) ammMarginal = null;
    }

    if (clobPrice === null && ammMarginal === null) break;

    const clobBeatsAmm = clobPrice !== null && (
      ammMarginal === null ||
      (takerSide === 'sell' ? clobPrice >= ammMarginal : clobPrice <= ammMarginal)
    );

    if (clobBeatsAmm) {
      const order = restingRef.order;
      const orderRemBase = BigInt(order.remainingBase);
      let fillBase;
      let fillQuote;

      if (takerSide === 'sell') {
        // Selling base against resting bid
        fillBase = remainingIn < orderRemBase ? remainingIn : orderRemBase;
        fillQuote = quoteForBaseFloor(fillBase, clobPrice);
        if (fillBase <= 0n || fillQuote <= 0n) break;
        const fill = fillRestingOrder(working, restingRef, fillBase, fillQuote);
        remainingIn -= fillBase;
        totalOut += fillQuote;
        clobInTotal += fillBase;
        clobOutTotal += fillQuote;
        fills.push({ venue: 'CLOB', ...fill });
      } else {
        // Buying base with quote against resting ask
        const maxBaseAffordable = baseForQuoteFloor(remainingIn, clobPrice);
        fillBase = maxBaseAffordable < orderRemBase ? maxBaseAffordable : orderRemBase;
        if (outCapLeft !== null && fillBase > outCapLeft) fillBase = outCapLeft;
        if (fillBase <= 0n) break;
        fillQuote = quoteForBaseFloor(fillBase, clobPrice);
        if (fillQuote <= 0n) fillQuote = 1n;
        if (fillQuote > remainingIn) break;
        const fill = fillRestingOrder(working, restingRef, fillBase, fillQuote);
        remainingIn -= fillQuote;
        totalOut += fillBase;
        clobInTotal += fillQuote;
        clobOutTotal += fillBase;
        fills.push({ venue: 'CLOB', ...fill });
      }
      continue;
    }

    // AMM marginal price beats next CLOB level (or no resting CLOB level).
    // Compute exact AMM slice up to the tighter boundary: next CLOB level or user's limit price.
    let boundaryPrice = null;
    if (clobPrice !== null && limitPrice !== null) {
      boundaryPrice = takerSide === 'sell'
        ? (clobPrice > limitPrice ? clobPrice : limitPrice)
        : (clobPrice < limitPrice ? clobPrice : limitPrice);
    } else if (clobPrice !== null) {
      boundaryPrice = clobPrice;
    } else if (limitPrice !== null) {
      boundaryPrice = limitPrice;
    }

    let sliceIn;
    if (boundaryPrice !== null) {
      sliceIn = computeAmmInputToReachPrice(pool, takerSide, boundaryPrice, remainingIn, config);
      if (sliceIn <= 0n) {
        // AMM cannot beat the boundary price cleanly on even 1 unit — fall through to CLOB if available
        if (clobPrice !== null) {
          // Force CLOB fill on next iteration if CLOB exists by taking CLOB directly now
          const order = restingRef.order;
          const orderRemBase = BigInt(order.remainingBase);
          if (takerSide === 'sell') {
            const fillBase = remainingIn < orderRemBase ? remainingIn : orderRemBase;
            const fillQuote = quoteForBaseFloor(fillBase, clobPrice);
            if (fillBase <= 0n || fillQuote <= 0n) break;
            const fill = fillRestingOrder(working, restingRef, fillBase, fillQuote);
            remainingIn -= fillBase;
            totalOut += fillQuote;
            clobInTotal += fillBase;
            clobOutTotal += fillQuote;
            fills.push({ venue: 'CLOB', ...fill });
            continue;
          } else {
            const maxBase = baseForQuoteFloor(remainingIn, clobPrice);
            const fillBase = maxBase < orderRemBase ? maxBase : orderRemBase;
            if (fillBase <= 0n) break;
            const fillQuote = quoteForBaseFloor(fillBase, clobPrice) || 1n;
            if (fillQuote > remainingIn) break;
            const fill = fillRestingOrder(working, restingRef, fillBase, fillQuote);
            remainingIn -= fillQuote;
            totalOut += fillBase;
            clobInTotal += fillQuote;
            clobOutTotal += fillBase;
            fills.push({ venue: 'CLOB', ...fill });
            continue;
          }
        }
        break;
      }
    } else {
      sliceIn = remainingIn;
    }

    const q = quoteAmmSwap(pool, inputAsset, sliceIn, config);
    if (q.amountOut <= 0n) break;
    // If maxOut cap would be exceeded by this AMM slice, binary-search exact input hitting <= outCapLeft
    if (outCapLeft !== null && q.amountOut > outCapLeft) {
      let lo = 0n;
      let hi = sliceIn;
      while (lo < hi) {
        const mid = (lo + hi + 1n) / 2n;
        if (quoteAmmSwap(pool, inputAsset, mid, config).amountOut <= outCapLeft) lo = mid;
        else hi = mid - 1n;
      }
      if (lo <= 0n) break;
      sliceIn = lo;
    }
    const applied = applyAmmSwap(working, pair, inputAsset, sliceIn, config);
    remainingIn -= sliceIn;
    totalOut += applied.amountOut;
    ammInTotal += sliceIn;
    ammOutTotal += applied.amountOut;
    ammTreasuryFees += applied.treasuryFee;
    fills.push({
      venue: 'AMM',
      inputAsset,
      outputAsset,
      amountIn: sliceIn,
      amountOut: applied.amountOut,
      slipFee: applied.slipFee,
      baseFee: applied.baseFee,
      treasuryFee: applied.treasuryFee,
    });
  }

  const amountInUsed = totalIn - remainingIn;
  if (totalOut < minOutBig || amountInUsed <= 0n) {
    return {
      ok: false,
      error: totalOut < minOutBig ? 'slippage_limit_exceeded' : 'no_liquidity',
      amountInUsed: 0n,
      amountOut: 0n,
      amountInRefunded: totalIn,
      fills: [],
    };
  }

  if (useBalance) {
    if (remainingIn > 0n) creditBalance(working, trader, inputAsset, remainingIn);
    creditBalance(working, trader, outputAsset, totalOut);
  }

  replaceStateInPlace(state, working);
  return {
    ok: true,
    pair,
    takerSide,
    inputAsset,
    outputAsset,
    amountInUsed,
    amountInRemaining: remainingIn,
    amountOut: totalOut,
    clobInTotal,
    clobOutTotal,
    ammInTotal,
    ammOutTotal,
    ammTreasuryFees,
    fills,
  };
}

/**
 * Places a hybrid limit order:
 * - POST_ONLY: rejects if it would immediately cross either resting CLOB or AMM.
 * - IOC: executes hybrid fills up to limitPriceScaled and refunds unfilled remainder.
 * - GTC: executes hybrid fills up to limitPriceScaled and rests any unfilled base amount on CLOB.
 */
function executeHybridOrder(state, config, {
  owner,
  pair,
  side,
  priceScaled,
  baseAmount,
  timeInForce = 'GTC',
  createdRound = 0,
}) {
  const { baseAsset, quoteAsset } = parsePair(pair);
  if (baseAsset === quoteAsset) return { ok: false, error: 'identical_pair_assets' };
  if (config?.assets && (!config.assets[baseAsset] || !config.assets[quoteAsset])) {
    return { ok: false, error: `unsupported_pair_asset:${pair}` };
  }
  const inversePair = `${quoteAsset}/${baseAsset}`;
  if (hasLiveMarketLiquidity(state, inversePair)) {
    return { ok: false, error: `inverted_pair_use:${inversePair}` };
  }
  if (Array.isArray(config?.pairs) && config.pairs.length > 0 && config.pairs.includes(inversePair) && !config.pairs.includes(pair)) {
    return { ok: false, error: `inverted_pair_use:${inversePair}` };
  }
  const price = toBigInt(priceScaled, 'priceScaled');
  const baseAmt = toBigInt(baseAmount, 'baseAmount');
  if (price <= 0n || baseAmt <= 0n) return { ok: false, error: 'invalid_order_params' };

  if (timeInForce === 'POST_ONLY') {
    const opp = peekBestOppositeOrder(state, pair, side, owner);
    const pool = state.pools[pair];
    const ammMarg = pool ? getAmmMarginalPriceScaled(pool, side, config) : null;
    const crossesClob = opp && (side === 'buy'
      ? BigInt(opp.order.priceScaled) <= price
      : BigInt(opp.order.priceScaled) >= price);
    const crossesAmm = ammMarg !== null && (side === 'buy' ? ammMarg <= price : ammMarg >= price);
    if (crossesClob || crossesAmm) {
      return { ok: false, error: 'post_only_would_cross' };
    }
    const resting = insertRestingOrder(state, { owner, pair, side, priceScaled: price, baseAmount: baseAmt, createdRound });
    return { ok: true, filledBase: 0n, filledQuote: 0n, fills: [], restingOrder: resting };
  }

  // First execute crossing portion against CLOB + AMM within limitPriceScaled (capping buy output at baseAmt)
  const maxInput = side === 'sell' ? baseAmt : (baseAmt * price + PRICE_SCALE - 1n) / PRICE_SCALE;
  const exec = executeHybridSwap(state, config, {
    trader: owner,
    pair,
    takerSide: side,
    amountIn: maxInput,
    minOut: 0n,
    maxOut: side === 'buy' ? baseAmt : null,
    limitPriceScaled: price,
    useBalance: true,
  });

  const filledBase = exec.ok ? (side === 'sell' ? exec.amountInUsed : exec.amountOut) : 0n;
  const filledQuote = exec.ok ? (side === 'sell' ? exec.amountOut : exec.amountInUsed) : 0n;
  const remainingBase = baseAmt > filledBase ? baseAmt - filledBase : 0n;

  let restingOrder = null;
  if (timeInForce === 'GTC' && remainingBase > 0n) {
    restingOrder = insertRestingOrder(state, {
      owner,
      pair,
      side,
      priceScaled: price,
      baseAmount: remainingBase,
      createdRound,
    });
  }

  if (state.orderbooks?.[pair] && (state.orderbooks[pair].bids?.length || 0) === 0 && (state.orderbooks[pair].asks?.length || 0) === 0) {
    delete state.orderbooks[pair];
  }

  return {
    ok: true,
    pair,
    side,
    timeInForce,
    filledBase,
    filledQuote,
    fills: exec.ok ? exec.fills : [],
    restingOrder,
  };
}

// ---------------------------------------------------------------------------
// Streaming Sub-Swaps (THORChain-style whale slip minimization)
// ---------------------------------------------------------------------------
function enqueueStreamingSwap(state, config, {
  id,
  trader,
  inputAsset,
  outputAsset,
  totalIn,
  minOutTotal = 0n,
  route = null,
  slices,
  intervalRounds,
  startRound,
  destChain = null,
  destAddr = null,
  refundChain = null,
  refundAddr = null,
  fundedFromVault = false,
}) {
  const maxSlices = config.streamMaxSlices ?? 100;
  const nSlices = Math.max(2, Math.min(Number(slices), maxSlices));
  const totalBig = toBigInt(totalIn, 'totalIn');
  const minOutBig = toBigInt(minOutTotal, 'minOutTotal');
  if (totalBig < BigInt(nSlices)) {
    throw new Error('Streaming swap totalIn must be >= slice count');
  }
  if (config?.assets) {
    if (!config.assets[inputAsset] || !config.assets[outputAsset]) {
      throw new Error(`Unsupported streaming swap asset: ${inputAsset}->${outputAsset}`);
    }
  }
  let resolvedDestChain = destChain ? String(destChain).trim().toUpperCase() : null;
  let cleanDestAddr = destAddr !== null && destAddr !== undefined ? String(destAddr).trim() : null;
  if (cleanDestAddr === '') cleanDestAddr = null;
  if (cleanDestAddr) {
    const expectedOutChain = chainForAsset(config, outputAsset);
    const targetChain = resolvedDestChain || expectedOutChain;
    if (targetChain !== expectedOutChain) {
      throw new Error(`dest_chain_mismatch:${targetChain}:${expectedOutChain}`);
    }
    if (!isValidChainAddress(expectedOutChain, cleanDestAddr)) {
      throw new Error(`invalid_dest_address:${expectedOutChain}`);
    }
    resolvedDestChain = expectedOutChain;
  } else if (resolvedDestChain) {
    const expectedOutChain = chainForAsset(config, outputAsset);
    if (resolvedDestChain !== expectedOutChain) {
      throw new Error(`dest_chain_mismatch:${resolvedDestChain}:${expectedOutChain}`);
    }
  }
  let resolvedRefundChain = refundChain ? String(refundChain).trim().toUpperCase() : null;
  let cleanRefundAddr = refundAddr !== null && refundAddr !== undefined ? String(refundAddr).trim() : null;
  if (cleanRefundAddr === '') cleanRefundAddr = null;
  if (fundedFromVault && cleanRefundAddr) {
    const expectedRefChain = resolvedRefundChain || chainForAsset(config, inputAsset);
    if (!isValidChainAddress(expectedRefChain, cleanRefundAddr)) {
      cleanRefundAddr = null;
    } else {
      resolvedRefundChain = expectedRefChain;
    }
  }
  const directMarket = resolveMarketForSwap(state, config, inputAsset, outputAsset);
  const paths = Array.isArray(route) && route.length >= 1
    ? [route[0] === inputAsset ? [...route] : [inputAsset, ...route]]
    : findCandidateSwapPaths(state, config, inputAsset, outputAsset, Number(config?.maxSwapHops ?? 4));
  if (paths.length === 0) throw new Error(`No market available for ${inputAsset} -> ${outputAsset}`);

  if (!fundedFromVault) {
    debitBalance(state, trader, inputAsset, totalBig);
  }

  const stream = {
    id,
    trader,
    pair: directMarket ? directMarket.pair : `${inputAsset}->${outputAsset}`,
    takerSide: directMarket ? directMarket.takerSide : null,
    route: Array.isArray(route) && route.length >= 1 ? paths[0] : null,
    inputAsset,
    outputAsset,
    totalIn: totalBig.toString(),
    remainingIn: totalBig.toString(),
    minOutTotal: minOutBig.toString(),
    totalOut: '0',
    slicesTotal: nSlices,
    slicesDone: 0,
    consecutiveSkips: 0,
    intervalRounds: Math.max(1, Number(intervalRounds ?? config.streamIntervalRounds ?? 1)),
    nextRound: startRound,
    destChain: resolvedDestChain,
    destAddr: cleanDestAddr,
    refundChain: resolvedRefundChain,
    refundAddr: cleanRefundAddr,
    fundedFromVault,
    status: 'active',
  };
  state.streamingSwaps.push(stream);
  return stream;
}

function tickStreamingSwaps(state, config, currentRound) {
  const completed = [];
  const maxSkips = config.streamMaxConsecutiveSkips ?? 3;

  for (let i = 0; i < state.streamingSwaps.length; i++) {
    let s = state.streamingSwaps[i];
    if (s.status !== 'active' || currentRound < s.nextRound) continue;

    const slicesLeft = s.slicesTotal - s.slicesDone;
    const remIn = BigInt(s.remainingIn);
    if (slicesLeft <= 0 || remIn <= 0n) {
      s.status = 'completed';
      completed.push(s);
      continue;
    }

    const sliceIn = slicesLeft === 1 ? remIn : remIn / BigInt(slicesLeft);
    const minOutTotal = BigInt(s.minOutTotal);
    const minSliceOut = minOutTotal > 0n
      ? (minOutTotal * sliceIn) / BigInt(s.totalIn)
      : 0n;

    const res = executeMultiHopSwap(state, config, {
      trader: s.trader,
      inputAsset: s.inputAsset,
      outputAsset: s.outputAsset,
      route: s.route || null,
      amountIn: sliceIn,
      minOut: minSliceOut,
      useBalance: false,
    });

    // Re-fetch live stream reference after executeMultiHopSwap's replaceStateInPlace!
    s = state.streamingSwaps[i];
    if (res.ok) {
      s.remainingIn = (remIn - res.amountInUsed).toString();
      s.totalOut = (BigInt(s.totalOut) + res.amountOut).toString();
      s.slicesDone += 1;
      s.consecutiveSkips = 0;
      s.nextRound = currentRound + s.intervalRounds;
      if (s.slicesDone >= s.slicesTotal || BigInt(s.remainingIn) === 0n) {
        s.status = 'completed';
        completed.push(s);
      }
    } else {
      s.consecutiveSkips += 1;
      s.nextRound = currentRound + s.intervalRounds;
      if (s.consecutiveSkips >= maxSkips) {
        s.status = 'aborted_refund';
        completed.push(s);
      }
    }
  }

  // Keep only active streams in state; caller settles completed/aborted streams
  state.streamingSwaps = state.streamingSwaps.filter((s) => s.status === 'active');
  return completed;
}

module.exports = {
  resolveMarketForSwap,
  findCandidateSwapPaths,
  executeHybridSwap,
  executeMultiHopSwap,
  executeHybridOrder,
  enqueueStreamingSwap,
  tickStreamingSwaps,
};
