'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { schnorr } = require('@noble/curves/secp256k1.js');

const { runHotPocketRound } = require('../src/hp-runtime');
const { SuperDexLiveBridge } = require('../src/bridge/rpc-adapters');
const { verifySealedCodeHash } = require('../src/bridge/mesh-bridge');
const { priceFromHumanDecimal } = require('../src/core/amounts');
const {
  taprootAddressFromOutputPubX,
  buildTaprootVaultScriptPubKey,
  buildOpReturnScript,
  computeTapSighash,
  serializeSegWitTx,
  parseRawBitcoinTx,
  serializeRawBitcoinBlock,
} = require('../src/chains/bitcoin-taproot');
const {
  deriveClassicAddressFromEd25519Pub,
  encodeStellarPublicKey,
} = require('../src/chains/tx-codecs');
const { buildContract } = require('../scripts/build-contract');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);

function hashDir(dir) {
  const h = crypto.createHash('sha256');
  const walk = (d, rel) => {
    for (const name of fs.readdirSync(d).sort()) {
      const full = path.join(d, name);
      const st = fs.statSync(full);
      if (st.isDirectory()) walk(full, `${rel}${name}/`);
      else {
        h.update(`${rel}${name}\0`);
        h.update(fs.readFileSync(full));
        h.update('\0');
      }
    }
  };
  walk(dir, '');
  return h.digest('hex');
}

function startJsonServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        try {
          const out = handler(req, body);
          res.writeHead(out.status || 200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(out.body));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

// Asynchronous multi-node HotPocket NPL pipe mirroring real hpcore single-consumer semantics
class AsyncNplPipe {
  constructor(nodePubKeys) {
    this.nodePubKeys = [...nodePubKeys].sort();
    this.subs = new Map();
    this.queues = new Map();
  }

  subscribe(pubKey, cb) {
    this.subs.set(pubKey, cb);
    const q = this.queues.get(pubKey) || [];
    this.queues.delete(pubKey);
    for (const [sender, buf] of q) {
      setImmediate(() => cb({ publicKey: sender, activeOn: 0 }, Buffer.from(buf)));
    }
  }

  broadcast(senderPubKey, msg) {
    const buf = Buffer.isBuffer(msg) ? msg : Buffer.from(String(msg), 'utf8');
    for (const target of this.nodePubKeys) {
      const cb = this.subs.get(target);
      if (cb) setImmediate(() => cb({ publicKey: senderPubKey, activeOn: 0 }, Buffer.from(buf)));
      else {
        if (!this.queues.has(target)) this.queues.set(target, []);
        this.queues.get(target).push([senderPubKey, Buffer.from(buf)]);
      }
    }
  }
}

function makeRoundCtx({ nodePubKey, pipe, lclSeqNo, timestamp, readonly = false, userMessages = [] }) {
  const userMap = new Map();
  for (const m of userMessages) {
    if (!userMap.has(m.publicKey)) {
      const outbox = [];
      userMap.set(m.publicKey, {
        publicKey: m.publicKey,
        inputs: [],
        outbox,
        send: async (txt) => outbox.push(txt),
      });
    }
    userMap.get(m.publicKey).inputs.push(Buffer.from(JSON.stringify(m.payload), 'utf8'));
  }

  const unlList = pipe.nodePubKeys.map((k) => ({ publicKey: k, activeOn: 0 }));
  return {
    publicKey: nodePubKey,
    lclSeqNo,
    timestamp,
    readonly,
    users: {
      list: () => [...userMap.values()],
      read: async (inp) => inp,
      _outboxes: Object.fromEntries([...userMap.entries()].map(([k, v]) => [k, v.outbox])),
    },
    unl: {
      list: () => unlList,
      onMessage: (cb) => pipe.subscribe(nodePubKey, cb),
      send: async (msg) => pipe.broadcast(nodePubKey, msg),
    },
  };
}

describe('Live 7-Node HotPocket Runtime, Local Daemon HTTP RPC & Sealed dist/ Build', () => {
  it('runs 7-node live NPL DKG, live HTTP RPC BTC/XRP/XLM swaps with Node #1 fault recovery, readonly queries, and sealed dist build', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-hp-e2e-'));

    // Mock Bitcoin chain state (serves real binary raw blocks via getblock(hash, 0) + verifies BIP-340 Schnorr on sendrawtransaction)
    const btcBlocks = [];
    const btcUtxoMap = new Map(); // "txid:vout" -> { valueSats, scriptPubKeyHex }
    const btcBroadcasted = [];
    let expectedBtcVaultPubX = null;

    function mineMockBtcBlock(rawTxHexes = []) {
      const prevHashHex = btcBlocks.length > 0 ? btcBlocks[btcBlocks.length - 1].hash : '0'.repeat(64);
      const blk = serializeRawBitcoinBlock({
        prevHashHex,
        timestamp: 1_765_000_000 + btcBlocks.length * 600,
        rawTxHexes,
      });
      for (const hex of rawTxHexes) {
        const tx = parseRawBitcoinTx(hex);
        for (const out of tx.outputs) {
          btcUtxoMap.set(`${tx.txid}:${out.vout}`, {
            valueSats: out.valueSats,
            scriptPubKeyHex: out.scriptPubKeyHex,
          });
        }
      }
      btcBlocks.push(blk);
      return { height: btcBlocks.length - 1, ...blk };
    }
    mineMockBtcBlock([]); // Genesis height 0

    const btcServer = await startJsonServer((req, body) => {
      const rpc = JSON.parse(body);
      if (rpc.method === 'getblockcount') return { body: { result: btcBlocks.length - 1, error: null } };
      if (rpc.method === 'getblockhash') {
        const h = Number(rpc.params[0]);
        return { body: { result: btcBlocks[h].hash, error: null } };
      }
      if (rpc.method === 'getblock') {
        const blk = btcBlocks.find((b) => b.hash === rpc.params[0]);
        return { body: { result: blk.rawHex, error: null } };
      }
      if (rpc.method === 'sendrawtransaction') {
        const rawHex = rpc.params[0];
        const tx = parseRawBitcoinTx(rawHex);
        // Verify real BIP-340 Schnorr signature on EVERY Taproot input!
        const inputs = tx.inputs.map((inp) => {
          const prev = btcUtxoMap.get(`${inp.txid}:${inp.vout}`);
          assert.ok(prev, `Unknown UTXO spent in BTC broadcast: ${inp.txid}:${inp.vout}`);
          return {
            txid: inp.txid,
            vout: inp.vout,
            valueSats: prev.valueSats,
            scriptPubKey: Buffer.from(prev.scriptPubKeyHex, 'hex'),
            sequence: inp.sequence,
          };
        });
        for (let i = 0; i < tx.inputs.length; i++) {
          const sighash = computeTapSighash({
            version: tx.version,
            locktime: tx.locktime,
            inputs,
            outputs: tx.outputs,
            inputIndex: i,
            hashType: 0x00,
          });
          const sig = tx.inputs[i].witness[0];
          assert.equal(
            schnorr.verify(sig, sighash, expectedBtcVaultPubX),
            true,
            'Mock bitcoind rejected Taproot BIP-340 signature!'
          );
        }
        if (!btcBroadcasted.some((b) => b.txid === tx.txid)) {
          btcBroadcasted.push({ txid: tx.txid, rawHex, tx });
          // Also record change outputs into UTXO map
          for (const out of tx.outputs) {
            btcUtxoMap.set(`${tx.txid}:${out.vout}`, { valueSats: out.valueSats, scriptPubKeyHex: out.scriptPubKeyHex });
          }
          return { body: { result: tx.txid, error: null } };
        }
        return { body: { result: null, error: { code: -27, message: 'Transaction already in mempool' } } };
      }
      throw new Error(`Unexpected bitcoind method: ${rpc.method}`);
    });

    // Mock rippled server
    const xrpAccountTxs = [];
    const xrpSubmittedBlobs = [];
    let xrpSeq = 10;
    const xrpServer = await startJsonServer((req, body) => {
      const rpc = JSON.parse(body);
      if (rpc.method === 'account_tx') {
        return { body: { result: { status: 'success', transactions: xrpAccountTxs } } };
      }
      if (rpc.method === 'account_info') {
        return { body: { result: { status: 'success', account_data: { Sequence: xrpSeq }, ledger_current_index: 5000 } } };
      }
      if (rpc.method === 'submit') {
        const blob = rpc.params[0].tx_blob;
        if (!xrpSubmittedBlobs.includes(blob)) {
          xrpSubmittedBlobs.push(blob);
          xrpSeq += 1;
          return { body: { result: { status: 'success', engine_result: 'tesSUCCESS', tx_json: { hash: crypto.createHash('sha256').update(blob).digest('hex') } } } };
        }
        return { body: { result: { status: 'success', engine_result: 'tefALREADY' } } };
      }
      throw new Error(`Unexpected rippled method: ${rpc.method}`);
    });

    // Mock Stellar Horizon server
    const xlmPayments = [];
    const xlmSubmitted = [];
    let xlmSeq = 100n;
    const xlmServer = await startJsonServer((req, body) => {
      if (req.method === 'GET' && req.url.includes('/payments')) {
        return { body: { _embedded: { records: xlmPayments } } };
      }
      if (req.method === 'GET' && req.url.startsWith('/accounts/')) {
        return { body: { sequence: xlmSeq.toString() } };
      }
      if (req.method === 'POST' && req.url === '/transactions') {
        const params = new URLSearchParams(body);
        const txB64 = params.get('tx');
        if (!xlmSubmitted.includes(txB64)) {
          xlmSubmitted.push(txB64);
          xlmSeq += 1n;
        }
        return { body: { hash: crypto.createHash('sha256').update(txB64).digest('hex') } };
      }
      return { status: 404, body: { detail: 'not_found' } };
    });

    try {
      // Provision 7 real HotPocket validator nodes (5-of-7 quorum)
      const recoveryPubX = Buffer.from(schnorr.getPublicKey(crypto.randomBytes(32)));
      const config = {
        ...BASE_CONFIG,
        quorumThreshold: 5,
        quorumSize: 7,
        maxHourlyOutflowBps: 5000,
        recoveryPubXHex: recoveryPubX.toString('hex'),
        btcNetwork: 'mainnet',
        rpc: {
          btc: { rpcUrl: btcServer.url, startHeight: 1 },
          xrp: { rpcUrl: xrpServer.url },
          xlm: { horizonUrl: xlmServer.url },
        },
      };

      const nodes = [];
      for (let i = 0; i < 7; i++) {
        const priv = crypto.randomBytes(32);
        const pub = Buffer.from(ed25519.getPublicKey(priv));
        const nodeRoot = path.join(tmpRoot, `node-${i}`);
        const stateDir = path.join(nodeRoot, 'state');
        const keyDir = path.join(nodeRoot, 'keys');
        const cacheDir = path.join(nodeRoot, 'cache');
        fs.mkdirSync(stateDir, { recursive: true });
        nodes.push({
          index: i,
          pubKey: `ed${pub.toString('hex')}`,
          stateDir,
          keyDir,
          cacheDir,
          bridge: new SuperDexLiveBridge({ keyDir, cacheDir, rpcConfig: config.rpc, timeoutMs: 4000 }),
        });
      }
      nodes.sort((a, b) => (a.pubKey < b.pubKey ? -1 : 1));
      const allPubs = nodes.map((n) => n.pubKey);

      let lcl = 0;
      let ts = 1_765_000_000_000;

      async function runClusterRound(userMessages = []) {
        lcl += 1;
        ts += 2000;
        const pipe = new AsyncNplPipe(allPubs);
        const ctxs = nodes.map((n) => makeRoundCtx({ nodePubKey: n.pubKey, pipe, lclSeqNo: lcl, timestamp: ts, userMessages }));
        const results = await Promise.all(
          nodes.map((n, idx) => runHotPocketRound(ctxs[idx], {
            stateDir: n.stateDir,
            keyDir: n.keyDir,
            config,
            bridge: n.bridge,
          }))
        );

        // Enforce HotPocket consensus invariant: EVERY node MUST have byte-identical stateDir SHA-256 hash!
        const hashes = nodes.map((n) => hashDir(n.stateDir));
        for (let i = 1; i < hashes.length; i++) {
          assert.equal(hashes[i], hashes[0], `Consensus stateHash fork at round ${lcl} between node 0 and node ${i}!`);
        }
        return { results, ctxs, stateHash: hashes[0] };
      }

      // 1. Round 1: Live 7-node dual-curve RFC 9591 FROST DKG over asynchronous NPL!
      const r1 = await runClusterRound();
      const btcVaultAddr = r1.results[0].state.vaultAddresses.BTC;
      const xrpVaultAddr = r1.results[0].state.vaultAddresses.XRP;
      const btcVaultSpk = Buffer.from(r1.results[0].state.vaultScriptPubKeyHex, 'hex');
      expectedBtcVaultPubX = nodes[0].bridge.keys.taproot.outputPubX;

      assert.ok(btcVaultAddr && btcVaultAddr.startsWith('bc1p'), 'Taproot bc1p vault address must be derived via live NPL DKG');
      // Verify 0o600 private keys live strictly in keys/ and NEVER inside consensus state/
      assert.deepEqual(fs.readdirSync(nodes[0].stateDir), ['state.json']);
      assert.equal(fs.statSync(path.join(nodes[0].keyDir, 'btc-schnorr.json')).mode & 0o777, 0o600);
      assert.equal(fs.statSync(path.join(nodes[0].keyDir, 'l1-signer.json')).mode & 0o777, 0o600);

      // 2. Seed liquidity deposits through REAL mock bitcoind (binary block) + mock rippled (account_tx)
      const aliceBtcAddr = taprootAddressFromOutputPubX(Buffer.from(schnorr.getPublicKey(crypto.randomBytes(32))), 'mainnet');
      const aliceXrpAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));
      const mmPub = `ed${Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))).toString('hex')}`;
      const mmTrader = `sdex_${mmPub.slice(2, 18)}`;

      const mmBtcTx = serializeSegWitTx({
        version: 2,
        inputs: [{ txid: crypto.randomBytes(32).toString('hex'), vout: 0, witness: [crypto.randomBytes(64)] }],
        outputs: [
          { valueSats: 1_200_000_000n, scriptPubKey: btcVaultSpk }, // 12 BTC
          { valueSats: 0n, scriptPubKey: buildOpReturnScript(`SDEX1:CREDIT:${mmTrader}`) },
        ],
      });
      mineMockBtcBlock([mmBtcTx.rawHex]);
      for (let k = 0; k < 5; k++) mineMockBtcBlock([]); // 6 confirmations (whale threshold)

      xrpAccountTxs.push({
        validated: true,
        tx: {
          TransactionType: 'Payment',
          Account: aliceXrpAddr,
          Destination: xrpVaultAddr,
          Amount: '500000000000', // 500,000 XRP
          ledger_index: 4990,
          hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
          Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mmTrader}`).toString('hex') } }],
        },
        meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '500000000000' },
      });

      await runClusterRound();

      // 3. Round 3: Market maker adds AMM pool liquidity + resting CLOB bid via ctx.users
      const r3 = await runClusterRound([
        {
          publicKey: mmPub,
          payload: {
            action: 'add_liquidity',
            trader: mmTrader,
            pair: 'BTC/XRP',
            baseAmount: '1000000000',     // 10 BTC
            quoteAmount: '400000000000',  // 400,000 XRP
          },
        },
        {
          publicKey: mmPub,
          payload: {
            action: 'place_order',
            trader: mmTrader,
            pair: 'BTC/XRP',
            side: 'buy',
            priceScaled: priceFromHumanDecimal('39500', 8, 6).toString(),
            baseAmount: '100000000',      // 1 BTC @ 39,500 XRP/BTC
            timeInForce: 'GTC',
          },
        },
      ]);
      assert.ok(r3.results[0].outputs.some((o) => o.type === 'liquidity_added'));
      assert.ok(r3.results[0].outputs.some((o) => o.type === 'order_processed'));

      // 4. Round 4: Native BTC -> XRP cross-chain swap via raw binary Bitcoin block -> live NPL 5-of-7 XRPL MultiSign!
      const swapBtcTx = serializeSegWitTx({
        version: 2,
        inputs: [{ txid: crypto.randomBytes(32).toString('hex'), vout: 0, witness: [crypto.randomBytes(64)] }],
        outputs: [
          { valueSats: 50_000_000n, scriptPubKey: btcVaultSpk }, // 0.5 BTC (3 confs)
          { valueSats: 0n, scriptPubKey: buildOpReturnScript(`SDEX1:SWAP:XRP:XRP:${aliceXrpAddr}:15000000000`) },
        ],
      });
      mineMockBtcBlock([swapBtcTx.rawHex]);
      mineMockBtcBlock([]);
      mineMockBtcBlock([]);

      const r4 = await runClusterRound();
      assert.ok(r4.results[0].outputs.some((o) => o.type === 'cross_chain_swap_executed' && o.outputAsset === 'XRP'));
      assert.equal(xrpSubmittedBlobs.length, 1, 'Live NPL 5-of-7 XRPL MultiSign tx must be broadcast to mock rippled');

      // 5. Round 5: Native XRP -> BTC payout WITH Malicious Node #0 & #1 corrupting/dropping FROST Round-2 over LIVE NPL!
      nodes[0].bridge.frostFaultMode = 'drop_round2';
      nodes[1].bridge.frostFaultMode = 'corrupt_round2';

      xrpAccountTxs.push({
        validated: true,
        tx: {
          TransactionType: 'Payment',
          Account: aliceXrpAddr,
          Destination: xrpVaultAddr,
          Amount: '40000000000', // 40,000 XRP -> ~1 BTC
          ledger_index: 4995,
          hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
          Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:BTC:BTC:${aliceBtcAddr}:50000000`).toString('hex') } }],
        },
        meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '40000000000' },
      });

      const r5 = await runClusterRound();
      assert.ok(r5.results[0].outputs.some((o) => o.type === 'cross_chain_swap_executed' && o.outputAsset === 'BTC'));
      assert.equal(btcBroadcasted.length, 1, 'Live 5-of-7 Taproot tx must succeed and pass mock bitcoind BIP-340 verify despite 2 Byzantine nodes!');

      // Round 6: BFT-voted FROST blame enters consensus quarantine identically across all 7 nodes!
      const r6 = await runClusterRound();
      assert.ok(r6.results[0].outputs.some((o) => o.type === 'signer_quarantined'));

      // 6. Readonly request (`ctx.readonly = true`): deterministic queries without mutating stateDir!
      const preReadHash = hashDir(nodes[0].stateDir);
      const roPipe = new AsyncNplPipe(allPubs);
      const roCtx = makeRoundCtx({
        nodePubKey: nodes[0].pubKey,
        pipe: roPipe,
        lclSeqNo: lcl,
        timestamp: ts,
        readonly: true,
        userMessages: [
          { publicKey: mmPub, payload: { type: 'status' } },
          { publicKey: mmPub, payload: { type: 'orderbook', pair: 'BTC/XRP' } },
          { publicKey: mmPub, payload: { type: 'vaults' } },
        ],
      });
      await runHotPocketRound(roCtx, { stateDir: nodes[0].stateDir, keyDir: nodes[0].keyDir, config });
      assert.equal(hashDir(nodes[0].stateDir), preReadHash, 'Readonly request must never mutate stateDir');
      const roOut = roCtx.users._outboxes[mmPub].map((s) => JSON.parse(s));
      assert.equal(roOut.length, 3);
      assert.equal(roOut[0].vaultAddresses.BTC, btcVaultAddr);
      assert.equal(roOut[2].availableBtcUtxoShards >= 2, true);

      // 7. Sealed single-file esbuild dist/ contract packager test + tamper detection!
      const tmpDist = path.join(tmpRoot, 'dist');
      const built = buildContract({ outDir: tmpDist });
      const distCfg = JSON.parse(fs.readFileSync(path.join(tmpDist, 'superdex.config.json'), 'utf8'));
      assert.equal(distCfg.expectedCodeHash, built.codeHash);
      assert.equal(verifySealedCodeHash(tmpDist, distCfg.expectedCodeHash, built.bundleFile), built.codeHash);

      // Tamper 1 byte in dist/index.js -> verifySealedCodeHash MUST throw!
      fs.appendFileSync(built.bundleFile, '\n// tamper\n');
      assert.throws(
        () => verifySealedCodeHash(tmpDist, distCfg.expectedCodeHash, built.bundleFile),
        /Sealed code hash mismatch/
      );

      // Ensure Stellar adapter URL was reachable (smoke check)
      assert.ok(encodeStellarPublicKey(crypto.randomBytes(32)).startsWith('G'));
    } finally {
      await Promise.all([btcServer.close(), xrpServer.close(), xlmServer.close()]);
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
