'use strict';

const {
  toBigInt,
  quoteForBaseFloor,
  quoteForBaseCeil,
  parsePair,
} = require('./amounts');

function ensureAccountMaps(state, account) {
  if (!state.balances[account]) state.balances[account] = {};
  if (!state.lockedBalances[account]) state.lockedBalances[account] = {};
}

function getBalance(state, account, asset) {
  return BigInt(state.balances[account]?.[asset] || '0');
}

function getLockedBalance(state, account, asset) {
  return BigInt(state.lockedBalances[account]?.[asset] || '0');
}

function creditBalance(state, account, asset, amount) {
  const amt = toBigInt(amount, 'credit');
  if (amt < 0n) throw new RangeError('Cannot credit negative amount');
  if (amt === 0n) return;
  ensureAccountMaps(state, account);
  state.balances[account][asset] = (getBalance(state, account, asset) + amt).toString();
}

function debitBalance(state, account, asset, amount) {
  const amt = toBigInt(amount, 'debit');
  if (amt < 0n) throw new RangeError('Cannot debit negative amount');
  if (amt === 0n) return;
  const cur = getBalance(state, account, asset);
  if (cur < amt) {
    throw new Error(`Insufficient ${asset} balance for ${account}: have ${cur}, need ${amt}`);
  }
  ensureAccountMaps(state, account);
  state.balances[account][asset] = (cur - amt).toString();
}

function lockBalance(state, account, asset, amount) {
  const amt = toBigInt(amount, 'lock');
  if (amt <= 0n) return;
  debitBalance(state, account, asset, amt);
  state.lockedBalances[account][asset] = (getLockedBalance(state, account, asset) + amt).toString();
}

function unlockBalance(state, account, asset, amount) {
  const amt = toBigInt(amount, 'unlock');
  if (amt <= 0n) return;
  const cur = getLockedBalance(state, account, asset);
  if (cur < amt) {
    throw new Error(`Insufficient locked ${asset} for ${account}: have ${cur}, need ${amt}`);
  }
  ensureAccountMaps(state, account);
  state.lockedBalances[account][asset] = (cur - amt).toString();
  state.balances[account][asset] = (getBalance(state, account, asset) + amt).toString();
}

function spendLockedBalance(state, account, asset, amount) {
  const amt = toBigInt(amount, 'spendLocked');
  if (amt <= 0n) return;
  const cur = getLockedBalance(state, account, asset);
  if (cur < amt) {
    throw new Error(`Insufficient locked ${asset} for ${account}: have ${cur}, need ${amt}`);
  }
  ensureAccountMaps(state, account);
  state.lockedBalances[account][asset] = (cur - amt).toString();
}

function ensureBook(state, pair) {
  if (!state.orderbooks[pair]) {
    state.orderbooks[pair] = { bids: [], asks: [] };
  }
  return state.orderbooks[pair];
}

function sortBookSide(orders, side) {
  orders.sort((a, b) => {
    const pa = BigInt(a.priceScaled);
    const pb = BigInt(b.priceScaled);
    if (pa !== pb) {
      return side === 'buy' ? (pa > pb ? -1 : 1) : (pa < pb ? -1 : 1);
    }
    return a.seq - b.seq;
  });
}

function insertRestingOrder(state, { owner, pair, side, priceScaled, baseAmount, createdRound = 0 }) {
  const { baseAsset, quoteAsset } = parsePair(pair);
  const price = toBigInt(priceScaled, 'priceScaled');
  const baseAmt = toBigInt(baseAmount, 'baseAmount');
  if (price <= 0n || baseAmt <= 0n) throw new Error('Order price and size must be positive');

  const lockedAsset = side === 'sell' ? baseAsset : quoteAsset;
  const lockedAmt = side === 'sell' ? baseAmt : quoteForBaseCeil(baseAmt, price);
  if (lockedAmt <= 0n) throw new Error('Order notional too small');

  lockBalance(state, owner, lockedAsset, lockedAmt);

  state.nextOrderSeq = (state.nextOrderSeq || 0) + 1;
  const seq = state.nextOrderSeq;
  const order = {
    id: `ord-${seq}`,
    seq,
    owner,
    pair,
    side,
    priceScaled: price.toString(),
    remainingBase: baseAmt.toString(),
    lockedAsset,
    lockedRemaining: lockedAmt.toString(),
    createdRound,
  };

  const book = ensureBook(state, pair);
  const arr = side === 'buy' ? book.bids : book.asks;
  arr.push(order);
  sortBookSide(arr, side);
  return order;
}

function cancelOrder(state, { owner, pair, orderId, force = false }) {
  const book = state.orderbooks[pair];
  if (!book) return { ok: false, error: 'book_not_found' };

  for (const sideKey of ['bids', 'asks']) {
    const arr = book[sideKey];
    const idx = arr.findIndex((o) => o.id === orderId);
    if (idx === -1) continue;
    const order = arr[idx];
    if (!force && order.owner !== owner) {
      return { ok: false, error: 'not_order_owner' };
    }
    arr.splice(idx, 1);
    const remLock = BigInt(order.lockedRemaining);
    if (remLock > 0n) unlockBalance(state, order.owner, order.lockedAsset, remLock);
    return { ok: true, cancelledOrder: order };
  }
  return { ok: false, error: 'order_not_found' };
}

function cancelAllOrders(state) {
  const cancelled = [];
  for (const [pair, book] of Object.entries(state.orderbooks)) {
    for (const sideKey of ['bids', 'asks']) {
      while (book[sideKey].length > 0) {
        const order = book[sideKey].pop();
        const remLock = BigInt(order.lockedRemaining);
        if (remLock > 0n) unlockBalance(state, order.owner, order.lockedAsset, remLock);
        cancelled.push({ pair, orderId: order.id, owner: order.owner });
      }
    }
  }
  return cancelled;
}

function peekBestOppositeOrder(state, pair, takerSide, takerOwner = null) {
  const book = state.orderbooks[pair];
  if (!book) return null;
  const arr = takerSide === 'buy' ? book.asks : book.bids;
  for (let i = 0; i < arr.length; i++) {
    const o = arr[i];
    if (BigInt(o.remainingBase) <= 0n) continue;
    if (takerOwner && o.owner === takerOwner) continue; // self-trade prevention
    return { order: o, index: i, array: arr };
  }
  return null;
}

/**
 * Consumes up to `fillBase` base units from a resting order, settling maker's
 * locked reserve cleanly with zero rounding dust leakage.
 */
function fillRestingOrder(state, restingRef, fillBase, fillQuote) {
  const { order, index, array } = restingRef;
  const { baseAsset, quoteAsset } = parsePair(order.pair);
  const remBase = BigInt(order.remainingBase);
  const remLock = BigInt(order.lockedRemaining);
  if (fillBase <= 0n || fillBase > remBase) {
    throw new Error(`Invalid fillBase ${fillBase} for remaining ${remBase}`);
  }

  const newRemBase = remBase - fillBase;
  if (order.side === 'sell') {
    // Maker locked baseAsset, receives quoteAsset
    spendLockedBalance(state, order.owner, baseAsset, fillBase);
    creditBalance(state, order.owner, quoteAsset, fillQuote);
    order.remainingBase = newRemBase.toString();
    order.lockedRemaining = (remLock - fillBase).toString();
  } else {
    // Maker locked quoteAsset, receives baseAsset
    const quoteToSpend = fillQuote > remLock ? remLock : fillQuote;
    spendLockedBalance(state, order.owner, quoteAsset, quoteToSpend);
    creditBalance(state, order.owner, baseAsset, fillBase);
    const newRemLock = remLock - quoteToSpend;
    order.remainingBase = newRemBase.toString();
    order.lockedRemaining = newRemLock.toString();
    if (newRemBase === 0n && newRemLock > 0n) {
      // Refund any ceil-rounding surplus back to maker immediately
      unlockBalance(state, order.owner, quoteAsset, newRemLock);
      order.lockedRemaining = '0';
    }
  }

  if (newRemBase === 0n) {
    array.splice(index, 1);
  }
  return {
    orderId: order.id,
    maker: order.owner,
    priceScaled: order.priceScaled,
    fillBase,
    fillQuote,
  };
}

module.exports = {
  getBalance,
  getLockedBalance,
  creditBalance,
  debitBalance,
  lockBalance,
  unlockBalance,
  spendLockedBalance,
  ensureBook,
  insertRestingOrder,
  cancelOrder,
  cancelAllOrders,
  peekBestOppositeOrder,
  fillRestingOrder,
};
