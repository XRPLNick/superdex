'use strict';

/**
 * Browser bundle entry point for SuperDex Web Trading Terminal (`web/superdex-browser.js`).
 * Exports the authentic pure-BigInt matching engine (`amounts`, `amm`, `orderbook`, `matcher`)
 * alongside the Zero-Backend Universal Client SDK (`superdex-client.js`) — 100% browser-native,
 * zero Node polyfills.
 */

const amounts = require('../src/core/amounts');
const amm = require('../src/core/amm');
const orderbook = require('../src/core/orderbook');
const matcher = require('../src/core/matcher');
const txCodecs = require('../src/chains/tx-codecs');
const monero = require('../src/chains/monero');
const client = require('./superdex-client');
const aggregator = require('./aggregator-browser');
const qr = require('./qrcode-svg');

module.exports = {
  amounts,
  amm,
  orderbook,
  matcher,
  txCodecs,
  monero,
  client,
  aggregator,
  qr,
};
