'use strict';

/**
 * Browser bundle entry point for SuperDex Web Trading Terminal (`web/superdex-browser.js`).
 * Exports the authentic pure-BigInt matching engine (`amounts`, `amm`, `orderbook`, `matcher`),
 * multi-chain non-custodial transaction codecs (`txCodecs`, `solana`, `algorand`, `cardano`,
 * `evm`, `cosmos`, `suiIota`, `zcashDash`, `monero`), and the Zero-Backend Universal Client SDK
 * (`superdex-client.js`) — 100% browser-native, zero Node polyfills.
 */

const amounts = require('../src/core/amounts');
const amm = require('../src/core/amm');
const orderbook = require('../src/core/orderbook');
const matcher = require('../src/core/matcher');
const txCodecsBase = require('../src/chains/tx-codecs');
const taproot = require('../src/chains/bitcoin-taproot');
const solana = require('../src/chains/solana');
const algorand = require('../src/chains/algorand');
const cardano = require('../src/chains/cardano');
const near = require('../src/chains/near');
const evm = require('../src/chains/evm');
const cosmos = require('../src/chains/cosmos');
const suiIota = require('../src/chains/sui-iota');
const zcashDash = require('../src/chains/zcash-dash');
const monero = require('../src/chains/monero');
const kaspa = require('../src/chains/kaspa');
const polkadot = require('../src/chains/polkadot');
const proton = require('../src/chains/proton');
const canton = require('../src/chains/canton');
const client = require('./superdex-client');
const aggregator = require('./aggregator-browser');
const qr = require('./qrcode-svg');

// Expose signSolanaWireTransaction on txCodecs as well for direct compatibility with web/app.js
const txCodecs = Object.freeze({
  ...txCodecsBase,
  signSolanaWireTransaction: solana.signSolanaWireTransaction,
});

module.exports = Object.freeze({
  amounts: Object.freeze(amounts),
  amm: Object.freeze(amm),
  orderbook: Object.freeze(orderbook),
  matcher: Object.freeze(matcher),
  txCodecs,
  taproot: Object.freeze(taproot),
  solana: Object.freeze(solana),
  algorand: Object.freeze(algorand),
  cardano: Object.freeze(cardano),
  near: Object.freeze(near),
  evm: Object.freeze(evm),
  cosmos: Object.freeze(cosmos),
  suiIota: Object.freeze(suiIota),
  zcashDash: Object.freeze(zcashDash),
  monero: Object.freeze(monero),
  kaspa: Object.freeze(kaspa),
  polkadot: Object.freeze(polkadot),
  proton: Object.freeze(proton),
  canton: Object.freeze(canton),
  client: Object.freeze(client),
  aggregator: Object.freeze(aggregator),
  qr: Object.freeze(qr),
});
