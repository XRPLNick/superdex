#!/usr/bin/env node
'use strict';

/**
 * SuperDex Local Multi-Node Real `hpcore 0.6.4` Cluster Provisioner & Verifier
 *
 * Uses cached `docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20` via Podman/Docker
 * (zero image build time!) to launch N real HotPocket validator containers on `--network host`
 * running the sealed single-file Node-20 `dist/index.js` contract with hardened `hp.cfg.override`.
 *
 * Usage:
 *   node deploy/local/run-cluster.js [--nodes 5] [--roundtime 1500] [--keep-up] [--down]
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const { schnorr } = require('@noble/curves/secp256k1.js');

const { buildContract } = require('../../scripts/build-contract');
const { startLocalMockL1Suite } = require('./mock-l1-daemons');
const { verifyLiveHpcoreCluster } = require('./verify-live-hpcore');

const ROOT = path.resolve(__dirname, '..', '..');
const CLUSTER_DIR = path.join(ROOT, '.local-cluster');
const HPCORE_066_IMAGE = 'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20';
const SASHIMONO_FALLBACK_IMAGE = 'docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20';

function resolveLocalHpcoreImage() {
  if (process.env.SUPERDEX_SASHIMONO_IMAGE) return process.env.SUPERDEX_SASHIMONO_IMAGE;
  for (const bin of ['podman', 'docker']) {
    const chk = spawnSync(bin, ['image', 'exists', HPCORE_066_IMAGE], { stdio: 'ignore' });
    if (chk.status === 0) return HPCORE_066_IMAGE;
    const chkLegacy = spawnSync(bin, ['image', 'exists', SASHIMONO_FALLBACK_IMAGE], { stdio: 'ignore' });
    if (chkLegacy.status === 0) return SASHIMONO_FALLBACK_IMAGE;
  }
  return HPCORE_066_IMAGE;
}

const SASHIMONO_IMAGE = resolveLocalHpcoreImage();
const CONTAINER_PREFIX = 'superdex-local-';
const NET_NAME = 'superdex-local-net';
const BASE_USER_PORT = 26080;

function parseArgs(argv) {
  const opts = { nodes: 5, roundtime: 2000, keepUp: false, down: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--nodes' && argv[i + 1]) opts.nodes = Number(argv[++i]);
    else if (a === '--roundtime' && argv[i + 1]) opts.roundtime = Number(argv[++i]);
    else if (a === '--keep-up') opts.keepUp = true;
    else if (a === '--down') opts.down = true;
  }
  return opts;
}

function detectRuntime() {
  for (const bin of ['podman', 'docker']) {
    const r = spawnSync(bin, ['--version'], { encoding: 'utf8' });
    if (r.status === 0) return bin;
  }
  throw new Error('Neither podman nor docker found in PATH');
}

function stopAndRemoveContainers(runtime, maxNodes = 10) {
  for (let i = 1; i <= maxNodes; i++) {
    spawnSync(runtime, ['rm', '-f', `${CONTAINER_PREFIX}${i}`], { stdio: 'ignore' });
  }
  spawnSync(runtime, ['network', 'rm', '-f', NET_NAME], { stdio: 'ignore' });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const runtime = detectRuntime();

  if (opts.down) {
    stopAndRemoveContainers(runtime, 12);
    console.log(`Stopped & removed all ${CONTAINER_PREFIX}* containers.`);
    return;
  }

  const n = Math.max(3, opts.nodes);
  const quorumThreshold = Math.max(2, Math.ceil((2 * n) / 3));
  const thresholdPct = Math.floor((quorumThreshold * 100) / n);

  console.log('========================================================================');
  console.log(`  SUPERDEX — Real ${n}-Node hpcore 0.6.4 Cluster (${quorumThreshold}-of-${n}, ${runtime})`);
  console.log('========================================================================\n');

  // 1. Clean any prior cluster state, create bridge network & start local mock L1 HTTP daemons
  stopAndRemoveContainers(runtime, Math.max(12, n));
  fs.rmSync(CLUSTER_DIR, { recursive: true, force: true });
  fs.mkdirSync(CLUSTER_DIR, { recursive: true });
  execFileSync(runtime, ['network', 'create', NET_NAME], { stdio: 'ignore' });

  const containerHost = runtime === 'podman' ? 'host.containers.internal' : 'host.docker.internal';
  const l1 = await startLocalMockL1Suite({ bindHost: '0.0.0.0', containerHost });
  console.log(`[Setup 1/4] Local Mock L1 Daemons up: bitcoind=${l1.btc.url}, xahaud=${l1.xah.url}, rippled=${l1.xrp.url}, stellar=${l1.xlm.url}`);

  let keepRunning = false;
  try {
    // 2. Build sealed single-file Node-20 CJS dist/ bundle with container-reachable L1 RPC endpoints
    const recoveryPriv = crypto.randomBytes(32);
    const recoveryPubXHex = Buffer.from(schnorr.getPublicKey(recoveryPriv)).toString('hex');
    const built = buildContract({
      rootDir: ROOT,
      configOverrides: {
        clusterId: `superdex-local-${n}node`,
        quorumThreshold,
        quorumSize: n,
        maxHourlyOutflowBps: 5000,
        recoveryPubXHex,
        btcNetwork: 'mainnet',
        nplTimeoutMs: 4000,
        rpc: {
          btc: { rpcUrl: l1.btc.containerUrl, startHeight: 1 },
          xah: { rpcUrl: l1.xah.containerUrl },
          xrp: { rpcUrl: l1.xrp.containerUrl },
          xlm: { horizonUrl: l1.xlm.containerUrl },
        },
      },
    });
    console.log(`[Setup 2/4] Built sealed Node-20 CJS dist/index.js (${built.totalKb} KiB, sha256=${built.codeHash.slice(0, 16)}...)`);

    // 3. Initialize N real HotPocket node directories using `hpcore new`
    console.log(`[Setup 3/4] Initializing ${n} HotPocket validator directories via hpcore new...`);
    for (let i = 1; i <= n; i++) {
      execFileSync(
        runtime,
        [
          'run', '--rm', '--security-opt', 'label=disable',
          '--entrypoint', '/usr/local/bin/hotpocket/hpcore',
          '-v', `${CLUSTER_DIR}:/cluster-init`,
          SASHIMONO_IMAGE,
          'new', `/cluster-init/node-${i}`,
        ],
        { stdio: 'ignore' }
      );
    }

    // Collect node pubkeys and patch hardened hp.cfg identically across all N nodes
    const hpOverride = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'hp.cfg.override'), 'utf8'));
    const contractId = crypto.randomUUID();
    const nodeInfos = [];

    for (let i = 1; i <= n; i++) {
      const nodeDir = path.join(CLUSTER_DIR, `node-${i}`);
      const cfgPath = path.join(nodeDir, 'cfg', 'hp.cfg');
      const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
      nodeInfos.push({
        index: i,
        containerName: `${CONTAINER_PREFIX}${i}`,
        nodeDir,
        cfgPath,
        cfg,
        publicKey: cfg.node.public_key,
        userPort: BASE_USER_PORT + i,
        meshPort: 22860,
        wsUrl: `wss://127.0.0.1:${BASE_USER_PORT + i}`,
      });
    }

    const sortedUnl = nodeInfos.map((x) => x.publicKey).sort();
    const distIndexBytes = fs.readFileSync(path.join(built.outDir, 'index.js'));
    const distCfgBytes = fs.readFileSync(path.join(built.outDir, 'superdex.config.json'));

    for (const node of nodeInfos) {
      const cfg = node.cfg;
      const peers = nodeInfos
        .filter((other) => other.index !== node.index)
        .map((other) => `${other.containerName}:22860`);

      cfg.contract.id = contractId;
      cfg.contract.unl = sortedUnl;
      cfg.contract.bin_path = '/usr/bin/node';
      cfg.contract.bin_args = 'index.js';
      cfg.contract.environment = {
        SUPERDEX_KEY_DIR: '/contract/keys',
        SUPERDEX_CACHE_DIR: '/contract/cache',
      };
      cfg.contract.consensus = {
        ...cfg.contract.consensus,
        mode: hpOverride.contract.consensus.mode,
        roundtime: opts.roundtime,
        threshold: thresholdPct,
      };
      cfg.contract.npl = { mode: hpOverride.contract.npl.mode };
      cfg.contract.round_limits = {
        ...cfg.contract.round_limits,
        ...hpOverride.contract.round_limits,
      };

      // Apply exact hardened hp.cfg.override P2P & User limits (every container has its own IP on bridge net!)
      cfg.mesh = {
        ...cfg.mesh,
        ...hpOverride.mesh,
        port: 22860,
        listen: true,
        known_peers: peers,
        msg_forwarding: true,
      };
      cfg.user = {
        ...cfg.user,
        ...hpOverride.user,
        port: 8080,
        listen: true,
        max_in_connections_per_host: 64,
      };

      fs.writeFileSync(node.cfgPath, JSON.stringify(cfg, null, 2) + '\n');

      // Seed identical sealed contract bundle inside contract_fs/seed/state/ (hashed by BLAKE3 hpfs!)
      const seedState = path.join(node.nodeDir, 'contract_fs', 'seed', 'state');
      fs.mkdirSync(seedState, { recursive: true });
      fs.writeFileSync(path.join(seedState, 'index.js'), distIndexBytes);
      fs.writeFileSync(path.join(seedState, 'superdex.config.json'), distCfgBytes);

      // Prepare per-node outside-hpfs secret & cache directories (mode 0o700)
      fs.mkdirSync(path.join(node.nodeDir, 'keys'), { recursive: true, mode: 0o700 });
      fs.mkdirSync(path.join(node.nodeDir, 'cache'), { recursive: true, mode: 0o700 });
    }

    // 4. Launch all N real hpcore 0.6.4 containers on isolated Podman bridge network!
    console.log(`[Setup 4/4] Launching ${n} real hpcore 0.6.4 containers on ${NET_NAME} (user ports ${BASE_USER_PORT + 1}..${BASE_USER_PORT + n})...`);
    for (const node of nodeInfos) {
      execFileSync(
        runtime,
        [
          'run', '-d',
          '--name', node.containerName,
          '--network', NET_NAME,
          '-p', `127.0.0.1:${node.userPort}:8080`,
          '--device', '/dev/fuse',
          '--cap-add', 'SYS_ADMIN',
          '--security-opt', 'label=disable',
          '-v', `${node.nodeDir}:/contract`,
          '--entrypoint', '/usr/local/bin/hotpocket/hpcore',
          SASHIMONO_IMAGE,
          'run', '/contract',
        ],
        { stdio: 'ignore' }
      );
      await new Promise((r) => setTimeout(r, 350));
    }

    const clusterMeta = {
      contractId,
      runtime,
      quorumThreshold,
      quorumSize: n,
      codeHash: built.codeHash,
      rpc: {
        btc: { rpcUrl: l1.btc.url },
        xah: { rpcUrl: l1.xah.url },
        xrp: { rpcUrl: l1.xrp.url },
        xlm: { horizonUrl: l1.xlm.url },
      },
      nodes: nodeInfos.map((x) => ({
        index: x.index,
        containerName: x.containerName,
        publicKey: x.publicKey,
        wsUrl: x.wsUrl,
        userPort: x.userPort,
        meshPort: x.meshPort,
      })),
    };
    fs.writeFileSync(path.join(CLUSTER_DIR, 'cluster.json'), JSON.stringify(clusterMeta, null, 2) + '\n');

    // Run full live verification over real TLS wss:// + mock L1 daemons + hpcore BLAKE3 state hash check!
    await verifyLiveHpcoreCluster({
      runtime,
      clusterNodes: clusterMeta.nodes,
      expectedCodeHash: built.codeHash,
      l1,
      outDir: CLUSTER_DIR,
    });

    console.log('\n========================================================================');
    console.log(`  SUCCESS: Real ${n}-Node hpcore 0.6.4 SuperDex Cluster Verified E2E!`);
    console.log('========================================================================');

    if (opts.keepUp) {
      keepRunning = true;
      console.log(`\nCluster kept running (--keep-up). Endpoints: ${clusterMeta.nodes.map((x) => x.wsUrl).join(', ')}`);
      console.log('Run `npm run deploy:local:down` to stop containers.');
    }
  } catch (err) {
    console.error('\nLIVE HPCORE CLUSTER VERIFICATION FAILED:', err.message);
    for (let i = 1; i <= n; i++) {
      const r = spawnSync(runtime, ['logs', '--tail', '20', `${CONTAINER_PREFIX}${i}`], { encoding: 'utf8' });
      console.error(`\n--- ${CONTAINER_PREFIX}${i} logs ---\n${r.stdout || ''}${r.stderr || ''}`);
    }
    throw err;
  } finally {
    if (!keepRunning) {
      stopAndRemoveContainers(runtime, n);
      await l1.close();
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
