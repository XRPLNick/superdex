'use strict';

/**
 * Sovereign Mesh Local-Daemon RPC Profile for SuperDex.
 *
 * Matches the exact loopback daemon port layout of `evernode-sovereign-mesh`
 * (`container/daemons.mjs`) so every Evernode validator verifies all 9 L1 chains
 * strictly against its own co-located local nodes (`127.0.0.1` / `*.local`)
 * before signing threshold payouts — zero trusted third-party RPCs.
 */

const net = require('net');

const SOVEREIGN_MESH_DAEMON_PORTS = Object.freeze({
  BTC: Object.freeze({ daemon: 'bitcoind', host: '127.0.0.1', port: 38332, protocol: 'http', rpcUser: 'mesh' }),
  LTC: Object.freeze({ daemon: 'litecoind', host: '127.0.0.1', port: 19332, protocol: 'http', rpcUser: 'mesh' }),
  XMR: Object.freeze({ daemon: 'monerod', host: '127.0.0.1', port: 18081, protocol: 'http' }),
  XAH: Object.freeze({ daemon: 'xahaud', host: '127.0.0.1', port: 16005, protocol: 'http', safeEnclaveUrl: 'https://xahau.local' }),
  XRP: Object.freeze({ daemon: 'rippled', host: '127.0.0.1', port: 15005, protocol: 'http', safeEnclaveUrl: 'https://xrpl.local' }),
  ALGO: Object.freeze({ daemon: 'algod', host: '127.0.0.1', port: 18080, protocol: 'http' }),
  XLM: Object.freeze({ daemon: 'stellar-core', host: '127.0.0.1', port: 11626, horizonPort: 8000, protocol: 'http' }),
  ADA: Object.freeze({ daemon: 'cardano-node', host: '127.0.0.1', port: 3001, koiosPort: 8053, protocol: 'http' }),
  SOL: Object.freeze({ daemon: 'solana-validator', host: '127.0.0.1', port: 8899, protocol: 'http' }),
  NEAR: Object.freeze({ daemon: 'neard', host: '127.0.0.1', port: 3030, protocol: 'http' }),
});

const PUBLIC_FALLBACKS = Object.freeze({
  mainnet: {
    xah: ['https://xahau.network'],
    xrp: ['https://xrplcluster.com'],
    xlm: ['https://horizon.stellar.org'],
    ada: ['https://api.koios.rest/api/v1'],
    sol: ['https://api.mainnet-beta.solana.com'],
    algo: ['https://mainnet-api.algonode.cloud'],
    near: ['https://rpc.mainnet.near.org'],
    xmr: ['https://xmr-node.cakewallet.com:18081', 'http://node.sethforprivacy.com:18089'],
    stellarPassphrase: 'Public Global Stellar Network ; September 2015',
    xahNetworkId: 21337,
  },
  testnet: {
    xah: ['https://xahau-test.net'],
    xrp: ['https://s.altnet.rippletest.net:51234'],
    xlm: ['https://horizon-testnet.stellar.org'],
    ada: ['https://preprod.koios.rest/api/v1'],
    sol: ['https://api.devnet.solana.com'],
    algo: ['https://testnet-api.algonode.cloud'],
    near: ['https://rpc.testnet.near.org'],
    xmr: ['http://stagenet.xmr-tw.org:38081', 'http://node.monerodevs.org:38089'],
    stellarPassphrase: 'Test SDF Network ; September 2015',
    xahNetworkId: 21338,
  },
});

function buildSovereignMeshRpcConfig({
  network = 'mainnet',
  host = '127.0.0.1',
  includeSafeEnclaveLocal = true,
  includePublicFallbacks = false,
  btcRpcUser = SOVEREIGN_MESH_DAEMON_PORTS.BTC.rpcUser,
  btcRpcPass = '',
  ltcRpcUser = SOVEREIGN_MESH_DAEMON_PORTS.LTC.rpcUser,
  ltcRpcPass = '',
  algodToken = '',
  ports = {},
  overrides = {},
} = {}) {
  const netInfo = PUBLIC_FALLBACKS[network] || PUBLIC_FALLBACKS.mainnet;
  const p = (chain, fallbackPort) => Number(ports[chain] ?? ports[chain.toLowerCase()] ?? fallbackPort);

  const btcPort = p('BTC', SOVEREIGN_MESH_DAEMON_PORTS.BTC.port);
  const ltcPort = p('LTC', SOVEREIGN_MESH_DAEMON_PORTS.LTC.port);
  const xmrPort = p('XMR', SOVEREIGN_MESH_DAEMON_PORTS.XMR.port);
  const xahPort = p('XAH', SOVEREIGN_MESH_DAEMON_PORTS.XAH.port);
  const xrpPort = p('XRP', SOVEREIGN_MESH_DAEMON_PORTS.XRP.port);
  const algoPort = p('ALGO', SOVEREIGN_MESH_DAEMON_PORTS.ALGO.port);
  const xlmCorePort = p('XLM_CORE', SOVEREIGN_MESH_DAEMON_PORTS.XLM.port);
  const xlmHorizonPort = p('XLM', SOVEREIGN_MESH_DAEMON_PORTS.XLM.horizonPort);
  const adaNodePort = p('ADA_NODE', SOVEREIGN_MESH_DAEMON_PORTS.ADA.port);
  const adaKoiosPort = p('ADA', SOVEREIGN_MESH_DAEMON_PORTS.ADA.koiosPort);
  const solPort = p('SOL', SOVEREIGN_MESH_DAEMON_PORTS.SOL.port);
  const nearPort = p('NEAR', SOVEREIGN_MESH_DAEMON_PORTS.NEAR.port);

  const xahUrls = [`http://${host}:${xahPort}`];
  const xrpUrls = [`http://${host}:${xrpPort}`];
  if (includeSafeEnclaveLocal) {
    xahUrls.push(SOVEREIGN_MESH_DAEMON_PORTS.XAH.safeEnclaveUrl);
    xrpUrls.push(SOVEREIGN_MESH_DAEMON_PORTS.XRP.safeEnclaveUrl);
  }
  if (includePublicFallbacks) {
    xahUrls.push(...netInfo.xah);
    xrpUrls.push(...netInfo.xrp);
  }

  const rpc = {
    btc: {
      rpcUrl: `http://${host}:${btcPort}`,
      rpcUser: btcRpcUser,
      rpcPass: btcRpcPass,
      ...(overrides.btc || {}),
    },
    ltc: {
      rpcUrl: `http://${host}:${ltcPort}`,
      rpcUser: ltcRpcUser,
      rpcPass: ltcRpcPass,
      ...(overrides.ltc || {}),
    },
    xah: {
      rpcUrls: xahUrls,
      networkId: netInfo.xahNetworkId,
      ...(overrides.xah || {}),
    },
    xrp: {
      rpcUrls: xrpUrls,
      ...(overrides.xrp || {}),
    },
    algo: {
      algodUrls: [
        `http://${host}:${algoPort}`,
        ...(includePublicFallbacks ? netInfo.algo : []),
      ],
      ...(algodToken ? { apiToken: algodToken } : {}),
      ...(overrides.algo || {}),
    },
    xlm: {
      horizonUrls: [
        `http://${host}:${xlmHorizonPort}`,
        ...(includePublicFallbacks ? netInfo.xlm : []),
      ],
      stellarCoreUrl: `http://${host}:${xlmCorePort}`,
      networkPassphrase: netInfo.stellarPassphrase,
      ...(overrides.xlm || {}),
    },
    ada: {
      koiosUrls: [
        `http://${host}:${adaKoiosPort}/api/v1`,
        ...(includePublicFallbacks ? netInfo.ada : []),
      ],
      cardanoNodePort: adaNodePort,
      ...(overrides.ada || {}),
    },
    sol: {
      rpcUrls: [
        `http://${host}:${solPort}`,
        ...(includePublicFallbacks ? netInfo.sol : []),
      ],
      ...(overrides.sol || {}),
    },
    near: {
      rpcUrls: [
        `http://${host}:${nearPort}`,
        ...(includePublicFallbacks ? netInfo.near : []),
      ],
      ...(overrides.near || {}),
    },
    xmr: {
      rpcUrls: [
        `http://${host}:${xmrPort}`,
        ...(includePublicFallbacks ? netInfo.xmr : []),
      ],
      ...(overrides.xmr || {}),
    },
  };

  return rpc;
}

function tcpProbeLoopback(host, port, timeoutMs = 600) {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port: Number(port) });
    const done = (reachable) => {
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(reachable);
    };
    sock.setTimeout(timeoutMs, () => done(false));
    sock.on('connect', () => done(true));
    sock.on('error', () => done(false));
  });
}

async function probeLocalSovereignMeshDaemons({
  host = '127.0.0.1',
  ports = {},
  timeoutMs = 600,
} = {}) {
  const entries = Object.entries(SOVEREIGN_MESH_DAEMON_PORTS);
  const checks = await Promise.all(
    entries.map(async ([chain, spec]) => {
      const port = Number(ports[chain] ?? ports[chain.toLowerCase()] ?? spec.port);
      const reachable = await tcpProbeLoopback(host, port, timeoutMs);
      return [chain, { daemon: spec.daemon, host, port, reachable }];
    })
  );
  const daemons = Object.fromEntries(checks);
  const healthyCount = checks.filter(([, info]) => info.reachable).length;
  return {
    ok: healthyCount === entries.length,
    healthyCount,
    totalCount: entries.length,
    daemons,
  };
}

module.exports = {
  SOVEREIGN_MESH_DAEMON_PORTS,
  buildSovereignMeshRpcConfig,
  probeLocalSovereignMeshDaemons,
};
