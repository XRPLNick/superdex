'use strict';

const amounts = require('./core/amounts');
const orderbook = require('./core/orderbook');
const amm = require('./core/amm');
const matcher = require('./core/matcher');
const vaults = require('./core/vaults');
const superdex = require('./core/superdex');
const frost = require('./crypto/frost');
const enclave = require('./crypto/enclave');
const bitcoinTaproot = require('./chains/bitcoin-taproot');
const monero = require('./chains/monero');
const txCodecs = require('./chains/tx-codecs');
const ilpStream = require('./chains/ilp-stream');
const nplVote = require('./bridge/npl-vote');
const nplBus = require('./bridge/npl-bus');
const quorumGuard = require('./bridge/quorum-guard');
const meshBridge = require('./bridge/mesh-bridge');
const rpcAdapters = require('./bridge/rpc-adapters');
const sovereignMeshProfile = require('./bridge/sovereign-mesh-profile');
const round = require('./round');
const hpRuntime = require('./hp-runtime');
const keeper = require('../sdk/keeper');

if (require.main === module) {
  hpRuntime.startHotPocketContract().catch((err) => {
    console.error('superdex fatal:', err);
    process.exit(1);
  });
}

module.exports = {
  amounts,
  orderbook,
  amm,
  matcher,
  vaults,
  superdex,
  frost,
  enclave,
  bitcoinTaproot,
  monero,
  txCodecs,
  ilpStream,
  nplVote,
  nplBus,
  quorumGuard,
  meshBridge,
  rpcAdapters,
  sovereignMeshProfile,
  round,
  hpRuntime,
  keeper,
};
