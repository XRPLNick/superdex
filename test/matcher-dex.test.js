'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const {
  parseDecimalToAtomic,
  formatAtomicToDecimal,
  priceFromHumanDecimal,
} = require('../src/core/amounts');
const { createInitialState } = require('../src/core/superdex');
const { creditBalance, cancelOrder, getBalance, getLockedBalance } = require('../src/core/orderbook');
const { addLiquidity, removeLiquidity, quoteAmmSwap } = require('../src/core/amm');
const {
  executeHybridSwap,
  executeHybridOrder,
  enqueueStreamingSwap,
  tickStreamingSwaps,
} = require('../src/core/matcher');
const { computeTotalLiabilities, adjustVaultTotal } = require('../src/core/vaults');

describe('Pure BigInt Hybrid CLOB + Slip-Based AMM + Streaming Sub-Swaps', () => {
  const config = {
    pairs: ['BTC/XRP'],
    ammBaseFeeBps: 15,
    protocolTreasuryShareBps: 2000,
    streamMaxSlices: 50,
    streamIntervalRounds: 1,
    streamMaxConsecutiveSkips: 3,
  };

  it('converts decimal amounts and prices strictly in BigInt with zero float rounding', () => {
    assert.equal(parseDecimalToAtomic('21000000.12345678', 8), 2_100_000_012_345_678n);
    assert.equal(formatAtomicToDecimal(2_100_000_012_345_678n, 8), '21000000.12345678');
    assert.throws(() => parseDecimalToAtomic('-1.5', 8));
    assert.throws(() => parseDecimalToAtomic('1e8', 8));
    assert.throws(() => parseDecimalToAtomic('1.123456789', 8));

    // 40,000 XRP (6 dec) per 1 BTC (8 dec) -> 400 drops/sat * 10^12
    const p = priceFromHumanDecimal('40000', 8, 6);
    assert.equal(p, 400n * (10n ** 12n));
  });

  it('enforces CLOB price-time FIFO, POST_ONLY rejection, IOC partial fill, and cancel unlock', () => {
    const state = createInitialState(config);
    creditBalance(state, 'makerA', 'BTC', 500_000_000n);
    creditBalance(state, 'makerB', 'BTC', 500_000_000n);
    creditBalance(state, 'taker', 'XRP', 500_000_000_000n);

    const p40k = priceFromHumanDecimal('40000', 8, 6);
    const p41k = priceFromHumanDecimal('41000', 8, 6);

    const o1 = executeHybridOrder(state, config, {
      owner: 'makerA', pair: 'BTC/XRP', side: 'sell', priceScaled: p40k, baseAmount: 100_000_000n, timeInForce: 'GTC',
    });
    const o2 = executeHybridOrder(state, config, {
      owner: 'makerB', pair: 'BTC/XRP', side: 'sell', priceScaled: p40k, baseAmount: 100_000_000n, timeInForce: 'GTC',
    });
    const o3 = executeHybridOrder(state, config, {
      owner: 'makerA', pair: 'BTC/XRP', side: 'sell', priceScaled: p41k, baseAmount: 100_000_000n, timeInForce: 'GTC',
    });
    assert.equal(o1.ok && o2.ok && o3.ok, true);

    // POST_ONLY buy at 40k must reject because it would cross resting 40k ask
    const postReject = executeHybridOrder(state, config, {
      owner: 'taker', pair: 'BTC/XRP', side: 'buy', priceScaled: p40k, baseAmount: 50_000_000n, timeInForce: 'POST_ONLY',
    });
    assert.equal(postReject.ok, false);
    assert.equal(postReject.error, 'post_only_would_cross');

    // Buy 1.5 BTC @ 40k IOC -> must fill makerA (1.0 BTC) FIRST, then 0.5 BTC of makerB (strict FIFO!)
    const ioc = executeHybridOrder(state, config, {
      owner: 'taker', pair: 'BTC/XRP', side: 'buy', priceScaled: p40k, baseAmount: 150_000_000n, timeInForce: 'IOC',
    });
    assert.equal(ioc.ok, true);
    assert.equal(ioc.filledBase, 150_000_000n);
    assert.equal(ioc.fills[0].maker, 'makerA');
    assert.equal(ioc.fills[0].fillBase, 100_000_000n);
    assert.equal(ioc.fills[1].maker, 'makerB');
    assert.equal(ioc.fills[1].fillBase, 50_000_000n);
    assert.equal(ioc.restingOrder, null);

    // Cancel remaining makerB order -> locked BTC unlocks completely
    const cancelRes = cancelOrder(state, { owner: 'makerB', pair: 'BTC/XRP', orderId: o2.restingOrder.id });
    assert.equal(cancelRes.ok, true);
    assert.equal(getLockedBalance(state, 'makerB', 'BTC'), 0n);
    assert.equal(getBalance(state, 'makerB', 'BTC'), 450_000_000n);
  });

  it('scales slip-based AMM fees quadratically with trade size and splits 80% LP / 20% EVR treasury', () => {
    const pool = {
      pair: 'BTC/XRP',
      baseAsset: 'BTC',
      quoteAsset: 'XRP',
      baseReserve: '1000000000',     // 10 BTC
      quoteReserve: '400000000000',  // 400,000 XRP
    };
    const small = quoteAmmSwap(pool, 'BTC', 10_000_000n, config);  // 0.1 BTC (1% of pool)
    const whale = quoteAmmSwap(pool, 'BTC', 200_000_000n, config); // 2.0 BTC (20% of pool)

    // Slip fee percentage for 20% pool swap must be vastly larger than for 1% pool swap
    const smallSlipBps = (small.slipFee * 10000n) / small.yRaw;
    const whaleSlipBps = (whale.slipFee * 10000n) / whale.yRaw;
    assert.ok(smallSlipBps < 110n, `Small trade slip should be ~99 bps, got ${smallSlipBps}`);
    assert.ok(whaleSlipBps > 1600n, `Whale trade slip should be ~1666 bps, got ${whaleSlipBps}`);
    assert.equal(whale.treasuryFee, (whale.totalFee * 2000n) / 10000n);
    assert.equal(whale.lpFee + whale.treasuryFee, whale.totalFee);
  });

  it('PROVES Hybrid Interleaved CLOB + AMM routing strictly beats BOTH CLOB-only AND AMM-only', () => {
    function buildBaseState() {
      const s = createInitialState(config);
      adjustVaultTotal(s, 'BTC', 15_000_000_000n);
      adjustVaultTotal(s, 'XRP', 800_000_000_000n);
      creditBalance(s, 'lp', 'BTC', 10_000_000_000n);
      creditBalance(s, 'lp', 'XRP', 400_000_000_000n);
      addLiquidity(s, { owner: 'lp', pair: 'BTC/XRP', baseAmount: 1_000_000_000n, quoteAmount: 400_000_000_000n }); // 10 BTC / 400k XRP (40,000)

      creditBalance(s, 'mm', 'XRP', 200_000_000_000n);
      executeHybridOrder(s, config, {
        owner: 'mm',
        pair: 'BTC/XRP',
        side: 'buy',
        priceScaled: priceFromHumanDecimal('39500', 8, 6), // Resting CLOB bid at 39,500 for 2 BTC
        baseAmount: 200_000_000n,
        timeInForce: 'GTC',
      });
      executeHybridOrder(s, config, {
        owner: 'mm',
        pair: 'BTC/XRP',
        side: 'buy',
        priceScaled: priceFromHumanDecimal('34000', 8, 6), // Deeper CLOB bid at 34,000 for 2 BTC
        baseAmount: 200_000_000n,
        timeInForce: 'GTC',
      });

      creditBalance(s, 'trader', 'BTC', 300_000_000n); // Trader sells 3.0 BTC
      return s;
    }

    const sHybrid = buildBaseState();
    const sClobOnly = buildBaseState();
    const sAmmOnly = buildBaseState();

    const rHybrid = executeHybridSwap(sHybrid, config, {
      trader: 'trader', pair: 'BTC/XRP', takerSide: 'sell', amountIn: 300_000_000n,
    });
    const rClob = executeHybridSwap(sClobOnly, config, {
      trader: 'trader', pair: 'BTC/XRP', takerSide: 'sell', amountIn: 300_000_000n, allowAmm: false,
    });
    const rAmm = executeHybridSwap(sAmmOnly, config, {
      trader: 'trader', pair: 'BTC/XRP', takerSide: 'sell', amountIn: 300_000_000n, allowClob: false,
    });

    assert.equal(rHybrid.ok, true);
    assert.ok(rHybrid.clobOutTotal > 0n && rHybrid.ammOutTotal > 0n, 'Hybrid execution must interleave BOTH CLOB and AMM');
    assert.ok(
      rHybrid.amountOut > rClob.amountOut,
      `Hybrid (${rHybrid.amountOut}) must strictly beat CLOB-only (${rClob.amountOut})`
    );
    assert.ok(
      rHybrid.amountOut > rAmm.amountOut,
      `Hybrid (${rHybrid.amountOut}) must strictly beat AMM-only (${rAmm.amountOut})`
    );

    // Verify exact conservation of funds across balances + locked + pools + treasury!
    assert.equal(computeTotalLiabilities(sHybrid, 'BTC'), 10_300_000_000n);
    assert.equal(computeTotalLiabilities(sHybrid, 'XRP'), 600_000_000_000n);
  });

  it('reverts cleanly on minOut slippage breach and executes multi-round streaming sub-swaps', () => {
    const state = createInitialState(config);
    creditBalance(state, 'lp', 'BTC', 1_000_000_000n);
    creditBalance(state, 'lp', 'XRP', 400_000_000_000n);
    addLiquidity(state, { owner: 'lp', pair: 'BTC/XRP', baseAmount: 1_000_000_000n, quoteAmount: 400_000_000_000n });
    creditBalance(state, 'whale', 'BTC', 400_000_000n);

    // Impossible minOut -> reverts without mutating pool or whale balance!
    const preReserve = state.pools['BTC/XRP'].baseReserve;
    const failRes = executeHybridSwap(state, config, {
      trader: 'whale',
      pair: 'BTC/XRP',
      takerSide: 'sell',
      amountIn: 200_000_000n,
      minOut: 999_000_000_000n,
    });
    assert.equal(failRes.ok, false);
    assert.equal(failRes.error, 'slippage_limit_exceeded');
    assert.equal(state.pools['BTC/XRP'].baseReserve, preReserve);
    assert.equal(getBalance(state, 'whale', 'BTC'), 400_000_000n);

    // 4-slice streaming swap across 4 rounds
    const stream = enqueueStreamingSwap(state, config, {
      id: 'stream-1',
      trader: 'whale',
      inputAsset: 'BTC',
      outputAsset: 'XRP',
      totalIn: 200_000_000n,
      minOutTotal: 40_000_000_000n,
      slices: 4,
      startRound: 1,
    });
    assert.equal(stream.slicesTotal, 4);
    let finished = [];
    for (let r = 1; r <= 4; r++) {
      finished.push(...tickStreamingSwaps(state, config, r));
    }
    assert.equal(finished.length, 1);
    assert.equal(finished[0].status, 'completed');
    assert.equal(finished[0].slicesDone, 4);
    assert.ok(BigInt(finished[0].totalOut) > 40_000_000_000n);

    // LP withdraws half of shares and receives accrued LP fees!
    const lpShares = BigInt(state.pools['BTC/XRP'].lpShares.lp);
    const rem = removeLiquidity(state, { owner: 'lp', pair: 'BTC/XRP', shares: lpShares / 2n });
    assert.ok(rem.baseOut > 0n && rem.quoteOut > 0n);
  });
});
