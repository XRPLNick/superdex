'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');

const {
  blake2b256,
  cardanoEnterpriseAddressFromEd25519Pub,
  decodeCardanoBech32,
  rawAddressBytesFromCardanoBech32,
  encodeCbor,
  CborTag,
  RawCbor,
  CONWAY_SET_TAG,
  buildCardanoCip20AuxDataCbor,
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
  parseRawCardanoTx,
} = require('../src/chains/cardano');
const {
  parseRawBitcoinTx,
  serializeSegWitTx,
  serializeRawBitcoinBlock,
  taprootAddressFromOutputPubX,
  buildTaprootVaultScriptPubKey,
  buildOpReturnScript,
} = require('../src/chains/bitcoin-taproot');
const {
  deriveClassicAddressFromEd25519Pub,
  encodeStellarPublicKey,
  extractDeliveredAmount,
} = require('../src/chains/tx-codecs');
const { createInitialState, processRound } = require('../src/core/superdex');
const { creditBalance, getBalance } = require('../src/core/orderbook');
const { addLiquidity } = require('../src/core/amm');
const {
  findCandidateSwapPaths,
  executeMultiHopSwap,
  enqueueStreamingSwap,
  tickStreamingSwaps,
} = require('../src/core/matcher');
const { parseSuperDexMemo } = require('../src/core/vaults');
const {
  CardanoKoiosBinaryAdapter,
  SuperDexLiveBridge,
} = require('../src/bridge/rpc-adapters');
const { runHotPocketRound } = require('../src/hp-runtime');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);
const RLUSD_HEX = '524C555344000000000000000000000000000000';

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

function startRawServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const bodyBuf = Buffer.concat(chunks);
        try {
          const out = handler(req, bodyBuf);
          const status = out.status || 200;
          const headers = out.headers || { 'Content-Type': 'application/json' };
          res.writeHead(status, headers);
          if (Buffer.isBuffer(out.rawBody)) res.end(out.rawBody);
          else if (typeof out.textBody === 'string') res.end(out.textBody);
          else res.end(JSON.stringify(out.body));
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

function buildSignedCardanoTxForTest({ senderPriv, recipientAddrHex, amountLovelace, memo = null, isValid = true }) {
  const senderPub = Buffer.from(ed25519.getPublicKey(senderPriv));
  const aux = memo ? buildCardanoCip20AuxDataCbor(memo) : null;
  const built = buildCardanoTxBodyCbor({
    inputs: [{ txid: crypto.randomBytes(32).toString('hex'), vout: 0 }],
    outputs: [{ addressHex: recipientAddrHex, valueLovelace: BigInt(amountLovelace) }],
    feeLovelace: 175_000n,
    auxiliaryDataHashHex: aux ? aux.auxHashHex : null,
  });
  const sig = Buffer.from(ed25519.sign(built.txBodyHash, senderPriv));
  if (isValid) {
    return assembleSignedCardanoTx({
      txBodyCbor: built.txBodyCbor,
      witnesses: [{ pubKey: senderPub, signature: sig }],
      auxCbor: aux ? aux.auxCbor : null,
    });
  }
  // Construct a Phase-2 failed Cardano tx (isValid = false) to verify adapter rejects it
  const witMap = new Map([[0n, new CborTag(CONWAY_SET_TAG, [[senderPub, sig]])]]);
  const rawCbor = encodeCbor([
    new RawCbor(built.txBodyCbor),
    witMap,
    false,
    aux ? new RawCbor(aux.auxCbor) : null,
  ]);
  return {
    rawCbor,
    rawHex: rawCbor.toString('hex'),
    txid: built.txid,
    byteLength: rawCbor.length,
  };
}

describe('Multi-Hop Pathfinding, Native Cardano Conway FROST Vault & RLUSD Support', () => {
  it('verifies Cardano Conway CBOR/Bech32/CIP-20 codec and CardanoKoiosBinaryAdapter security guards', async () => {
    const vaultPriv = crypto.randomBytes(32);
    const vaultPub = Buffer.from(ed25519.getPublicKey(vaultPriv));
    const mainAddr = cardanoEnterpriseAddressFromEd25519Pub(vaultPub, 'mainnet');
    const preprodAddr = cardanoEnterpriseAddressFromEd25519Pub(vaultPub, 'preprod');

    assert.ok(mainAddr.address.startsWith('addr1v'));
    assert.ok(preprodAddr.address.startsWith('addr_test1v'));
    assert.equal(mainAddr.addressHex.slice(0, 2), '61');
    assert.equal(preprodAddr.addressHex.slice(0, 2), '60');
    assert.equal(rawAddressBytesFromCardanoBech32(mainAddr.address).toString('hex'), mainAddr.addressHex);
    assert.equal(decodeCardanoBech32(preprodAddr.address).hrp, 'addr_test');

    // Mutate checksum character deterministically to a different valid Bech32 char -> must reject
    const lastCh = mainAddr.address.slice(-1);
    const tamperedCh = lastCh === 'q' ? 'p' : 'q';
    assert.throws(() => decodeCardanoBech32(mainAddr.address.slice(0, -1) + tamperedCh), /checksum/i);

    // Long (> 64 bytes) CIP-20 multi-hop swap memo chunks cleanly & round-trips identically
    const longMemo = `SDEX1:SWAP:ADA>XRP>RLUSD:XRP:rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De:1000000`;
    assert.ok(Buffer.byteLength(longMemo, 'utf8') > 64);
    const senderPriv = crypto.randomBytes(32);
    const validTx = buildSignedCardanoTxForTest({
      senderPriv,
      recipientAddrHex: mainAddr.addressHex,
      amountLovelace: 25_000_000n,
      memo: longMemo,
      isValid: true,
    });
    const parsedValid = parseRawCardanoTx(validTx.rawHex);
    assert.equal(parsedValid.txid, validTx.txid);
    assert.equal(parsedValid.memo, longMemo);
    assert.equal(parsedValid.isValid, true);
    assert.equal(parsedValid.outputs[0].valueLovelace, 25_000_000n);
    assert.equal(parsedValid.outputs[0].addressHex, mainAddr.addressHex);

    // Build a Phase-2 failed (isValid=false) tx and a tx with spoofed tx_hash on mock Koios
    const invalidPhase2Tx = buildSignedCardanoTxForTest({
      senderPriv,
      recipientAddrHex: mainAddr.addressHex,
      amountLovelace: 99_000_000n,
      memo: 'SDEX1:CREDIT:attacker',
      isValid: false,
    });
    const spoofedHash = crypto.randomBytes(32).toString('hex');
    const submittedCbors = [];

    const mockKoios = await startRawServer((req, bodyBuf) => {
      if (req.method === 'GET' && req.url === '/tip') {
        return { body: [{ block_no: 14_340_010, abs_slot: 185_000_000 }] };
      }
      if (req.method === 'POST' && req.url === '/address_txs') {
        return {
          body: [
            { tx_hash: validTx.txid, block_height: 14_340_008 },
            { tx_hash: invalidPhase2Tx.txid, block_height: 14_340_009 },
            { tx_hash: spoofedHash, block_height: 14_340_009 },
          ],
        };
      }
      if (req.method === 'POST' && req.url === '/tx_cbor') {
        return {
          body: [
            { tx_hash: validTx.txid, block_height: 14_340_008, block_hash: 'aa'.repeat(32), cbor: validTx.rawHex },
            { tx_hash: invalidPhase2Tx.txid, block_height: 14_340_009, block_hash: 'bb'.repeat(32), cbor: invalidPhase2Tx.rawHex },
            // RPC lies: claims spoofedHash has validTx's CBOR (blake2b256(body) != spoofedHash!)
            { tx_hash: spoofedHash, block_height: 14_340_009, block_hash: 'cc'.repeat(32), cbor: validTx.rawHex },
          ],
        };
      }
      if (req.method === 'POST' && req.url === '/submittx') {
        assert.equal(req.headers['content-type'], 'application/cbor');
        const reparsed = parseRawCardanoTx(bodyBuf);
        submittedCbors.push({ rawHex: bodyBuf.toString('hex'), txid: reparsed.txid });
        return { status: 202, textBody: JSON.stringify(reparsed.txid) };
      }
      return { status: 404, body: { error: 'not_found' } };
    });

    try {
      const adapter = new CardanoKoiosBinaryAdapter({
        koiosUrls: [mockKoios.url],
        vaultAddress: mainAddr.address,
        vaultAddressHex: mainAddr.addressHex,
        startHeight: 14_340_005,
        timeoutMs: 4000,
      });

      const obs = await adapter.syncAndObserve();
      // Strictly ONLY the valid, Blake2b-verified tx is accepted (Phase-2 failed + tampered txid dropped!)
      assert.equal(obs.length, 1);
      assert.equal(obs[0].chain, 'ADA');
      assert.equal(obs[0].txid, validTx.txid);
      assert.equal(obs[0].amountAtomic, '25000000');
      assert.equal(obs[0].confirmations, 3);
      assert.equal(obs[0].memo, longMemo);

      const bc = await adapter.broadcastTx(validTx.rawCbor, validTx.txid);
      assert.equal(bc.ok, true);
      assert.equal(bc.txid, validTx.txid);
      assert.equal(submittedCbors.length, 1);
      assert.equal(submittedCbors[0].rawHex, validTx.rawHex);
    } finally {
      await mockKoios.close();
    }
  });

  it('executes atomic pure-BigInt multi-hop pathfinding (EVR->BTC->RLUSD), beats worse direct pools, reverts on minOut, and streams multi-hop', () => {
    // 1. Parse explicit multi-hop & Cardano memos
    const parsedMemo = parseSuperDexMemo('SDEX1:SWAP:EVR>BTC>RLUSD:XRP:rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De:5000000');
    assert.ok(parsedMemo);
    assert.equal(parsedMemo.outAsset, 'RLUSD');
    assert.deepEqual(parsedMemo.route, ['EVR', 'BTC', 'RLUSD']);
    assert.equal(parsedMemo.minOut, 5000000n);

    const adaMemo = parseSuperDexMemo('SDEX1:SWAP:XRP>ADA>XLM:ADA:addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzz2552f:1000000:4');
    assert.ok(adaMemo);
    assert.equal(adaMemo.destChain, 'ADA');
    assert.equal(adaMemo.slices, 4);

    // Also verify XRPL 40-char hex RLUSD decoding in extractDeliveredAmount
    const decodedRlusd = extractDeliveredAmount(
      { TransactionType: 'Payment', Amount: { currency: RLUSD_HEX, issuer: BASE_CONFIG.assets.RLUSD.issuer, value: '12.5' } },
      { TransactionResult: 'tesSUCCESS', delivered_amount: { currency: RLUSD_HEX, issuer: BASE_CONFIG.assets.RLUSD.issuer, value: '12.5' } },
      { nativeAsset: 'XRP', iouDecimals: 6 }
    );
    assert.equal(decodedRlusd.asset, 'RLUSD');
    assert.equal(decodedRlusd.atomic, 12_500_000n);

    // 2. Seed EVR/BTC, BTC/RLUSD, and an intentionally tiny/terrible direct EVR/RLUSD pool
    const cfg = {
      ...BASE_CONFIG,
      pairs: ['EVR/BTC', 'BTC/RLUSD', 'EVR/RLUSD'],
      maxSwapHops: 4,
    };
    const state = createInitialState(cfg);
    creditBalance(state, 'lp', 'EVR', 20_000_000_000n);     // 20,000 EVR
    creditBalance(state, 'lp', 'BTC', 400_000_000n);        // 4 BTC
    creditBalance(state, 'lp', 'RLUSD', 300_000_000_000n);  // 300,000 RLUSD
    creditBalance(state, 'trader', 'EVR', 500_000_000n);    // 500 EVR

    // Deep 2-hop liquidity: 10,000 EVR / 2 BTC -> 1 EVR ~ 0.0002 BTC; 2 BTC / 200,000 RLUSD -> 1 BTC ~ 100k RLUSD => 1 EVR ~ 20 RLUSD
    addLiquidity(state, { owner: 'lp', pair: 'EVR/BTC', baseAmount: 10_000_000_000n, quoteAmount: 200_000_000n });
    addLiquidity(state, { owner: 'lp', pair: 'BTC/RLUSD', baseAmount: 200_000_000n, quoteAmount: 200_000_000_000n });
    // Tiny direct EVR/RLUSD pool: 100 EVR / 50 RLUSD => 1 EVR ~ 0.5 RLUSD (40x worse!)
    addLiquidity(state, { owner: 'lp', pair: 'EVR/RLUSD', baseAmount: 100_000_000n, quoteAmount: 50_000_000n });

    const paths = findCandidateSwapPaths(state, cfg, 'EVR', 'RLUSD', 4);
    assert.deepEqual(paths, [
      ['EVR', 'RLUSD'],
      ['EVR', 'BTC', 'RLUSD'],
    ]);

    // Auto-pathfinding must strictly beat the worse direct pool and choose EVR -> BTC -> RLUSD!
    const bestRes = executeMultiHopSwap(state, cfg, {
      trader: 'trader',
      inputAsset: 'EVR',
      outputAsset: 'RLUSD',
      amountIn: 100_000_000n, // 100 EVR
      minOut: 1_000_000_000n, // > 1,000 RLUSD (direct pool holds only 50 RLUSD!)
      useBalance: true,
    });
    assert.equal(bestRes.ok, true);
    assert.deepEqual(bestRes.route, ['EVR', 'BTC', 'RLUSD']);
    assert.equal(bestRes.hopsCount, 2);
    assert.ok(bestRes.amountOut > 1_500_000_000n);
    assert.equal(getBalance(state, 'trader', 'EVR'), 400_000_000n);
    assert.equal(getBalance(state, 'trader', 'RLUSD'), bestRes.amountOut);

    // Atomic revert on impossible minOut: zero state mutation across ANY intermediate pool or balance!
    const snapshotBefore = JSON.stringify(state);
    const reverted = executeMultiHopSwap(state, cfg, {
      trader: 'trader',
      inputAsset: 'EVR',
      outputAsset: 'RLUSD',
      route: ['EVR', 'BTC', 'RLUSD'],
      amountIn: 100_000_000n,
      minOut: 999_999_999_999n,
      useBalance: true,
    });
    assert.equal(reverted.ok, false);
    assert.equal(reverted.error, 'slippage_limit_exceeded');
    assert.equal(JSON.stringify(state), snapshotBefore);

    // Multi-hop streaming sub-swap across 3 rounds
    const stream = enqueueStreamingSwap(state, cfg, {
      id: 'stream-multihop-1',
      trader: 'trader',
      inputAsset: 'EVR',
      outputAsset: 'RLUSD',
      route: ['EVR', 'BTC', 'RLUSD'],
      totalIn: 150_000_000n,
      minOutTotal: 1_500_000_000n,
      slices: 3,
      startRound: 10,
      fundedFromVault: false,
    });
    assert.deepEqual(stream.route, ['EVR', 'BTC', 'RLUSD']);
    let finished = [];
    for (let r = 10; r <= 13; r++) {
      finished.push(...tickStreamingSwaps(state, cfg, r));
    }
    assert.equal(finished.length, 1);
    assert.equal(finished[0].status, 'completed');
    assert.equal(finished[0].slicesDone, 3);
    assert.ok(BigInt(finished[0].totalOut) >= 1_500_000_000n);
  });

  it('proves live 5-node HotPocket runtime EVR->BTC->RLUSD, XRP->ADA->XLM, and ADA Conway ed25519_FROST payouts across all 5 chains', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-5chain-mh-'));

    // 1. Mock Bitcoin bitcoind JSON-RPC
    const btcBlocks = [];
    function mineBtcBlock(rawTxHexes = []) {
      const prevHashHex = btcBlocks.length > 0 ? btcBlocks[btcBlocks.length - 1].hash : '0'.repeat(64);
      const blk = serializeRawBitcoinBlock({
        prevHashHex,
        timestamp: 1_765_000_000 + btcBlocks.length * 600,
        rawTxHexes,
      });
      btcBlocks.push(blk);
      return { height: btcBlocks.length - 1, ...blk };
    }
    mineBtcBlock([]);
    const btcServer = await startRawServer((req, bodyBuf) => {
      const rpc = JSON.parse(bodyBuf.toString('utf8'));
      if (rpc.method === 'getblockcount') return { body: { result: btcBlocks.length - 1, error: null } };
      if (rpc.method === 'getblockhash') return { body: { result: btcBlocks[Number(rpc.params[0])].hash, error: null } };
      if (rpc.method === 'getblock') {
        const blk = btcBlocks.find((b) => b.hash === rpc.params[0]);
        return { body: { result: blk.rawHex, error: null } };
      }
      if (rpc.method === 'sendrawtransaction') {
        const tx = parseRawBitcoinTx(rpc.params[0]);
        return { body: { result: tx.txid, error: null } };
      }
      return { status: 400, body: { error: `unsupported ${rpc.method}` } };
    });

    // 2. Mock Xahau & XRPL JSON-RPC servers
    const xahTxs = [];
    const xrpTxs = [];
    const xahSubmitted = [];
    const xrpSubmitted = [];
    let xahSeq = 10;
    let xrpSeq = 20;

    function makeXrplServer(txList, submittedList, getSeq, incSeq) {
      return startRawServer((req, bodyBuf) => {
        const rpc = JSON.parse(bodyBuf.toString('utf8'));
        const p = rpc.params?.[0] || {};
        if (rpc.method === 'account_tx') {
          return { body: { result: { status: 'success', transactions: txList } } };
        }
        if (rpc.method === 'account_info') {
          return { body: { result: { status: 'success', account_data: { Sequence: getSeq() }, ledger_current_index: 500 } } };
        }
        if (rpc.method === 'submit') {
          const blob = String(p.tx_blob || '').toUpperCase();
          const already = submittedList.some((x) => x.txBlobHex === blob);
          if (!already) {
            submittedList.push({ txBlobHex: blob, seq: getSeq() });
            incSeq();
          }
          return { body: { result: { status: 'success', engine_result: already ? 'tefALREADY' : 'tesSUCCESS' } } };
        }
        return { status: 400, body: { result: { status: 'error', error: rpc.method } } };
      });
    }
    const xahServer = await makeXrplServer(xahTxs, xahSubmitted, () => xahSeq, () => { xahSeq += 1; });
    const xrpServer = await makeXrplServer(xrpTxs, xrpSubmitted, () => xrpSeq, () => { xrpSeq += 1; });

    // 3. Mock Stellar Horizon server
    const xlmPayments = [];
    const xlmSubmitted = [];
    let xlmSeq = 100n;
    const xlmServer = await startRawServer((req, bodyBuf) => {
      if (req.method === 'GET' && req.url.includes('/payments')) {
        return { body: { _embedded: { records: xlmPayments } } };
      }
      if (req.method === 'GET' && req.url.includes('/accounts/')) {
        return { body: { sequence: xlmSeq.toString() } };
      }
      if (req.method === 'POST' && req.url === '/transactions') {
        const params = new URLSearchParams(bodyBuf.toString('utf8'));
        const b64 = params.get('tx');
        const hash = crypto.createHash('sha256').update(b64).digest('hex');
        if (!xlmSubmitted.some((x) => x.b64 === b64)) {
          xlmSubmitted.push({ b64, hash });
          xlmSeq += 1n;
        }
        return { body: { hash, successful: true } };
      }
      return { status: 404, body: { detail: 'not_found' } };
    });

    // 4. Mock Cardano Koios server (raw Conway CBOR + cryptographic Ed25519 VKeyWitness check on /submittx!)
    const adaTxs = []; // [{ tx_hash, block_height, block_hash, cbor }]
    let adaTipHeight = 14_340_000;
    const adaSubmitted = [];
    let expectedAdaGroupPubKey = null;

    const adaServer = await startRawServer((req, bodyBuf) => {
      if (req.method === 'GET' && req.url === '/tip') {
        return { body: [{ block_no: adaTipHeight, abs_slot: 185_000_000 + adaTipHeight }] };
      }
      if (req.method === 'POST' && req.url === '/address_txs') {
        return { body: adaTxs.map((t) => ({ tx_hash: t.tx_hash, block_height: t.block_height })) };
      }
      if (req.method === 'POST' && req.url === '/tx_cbor') {
        const { _tx_hashes = [] } = JSON.parse(bodyBuf.toString('utf8'));
        const want = new Set(_tx_hashes.map((h) => String(h).toLowerCase()));
        return { body: adaTxs.filter((t) => want.has(t.tx_hash)) };
      }
      if (req.method === 'POST' && req.url === '/submittx') {
        assert.equal(req.headers['content-type'], 'application/cbor');
        const parsed = parseRawCardanoTx(bodyBuf);
        assert.equal(parsed.witnesses.length, 1);
        assert.equal(parsed.witnesses[0].pubKey.toString('hex'), expectedAdaGroupPubKey.toString('hex'));
        // Cryptographically verify 4-of-5 ed25519_FROST Conway VKeyWitness over Blake2b-256(txBody)!
        const txBodyHash = Buffer.from(parsed.txid, 'hex');
        const sigOk = ed25519.verify(
          Uint8Array.from(parsed.witnesses[0].signature),
          Uint8Array.from(txBodyHash),
          Uint8Array.from(parsed.witnesses[0].pubKey)
        );
        assert.equal(sigOk, true, 'Cardano 4-of-5 ed25519_FROST Conway VKeyWitness MUST verify');
        if (!adaSubmitted.some((x) => x.txid === parsed.txid)) {
          adaSubmitted.push({ txid: parsed.txid, parsed, rawHex: bodyBuf.toString('hex') });
        }
        return { status: 202, textBody: JSON.stringify(parsed.txid) };
      }
      return { status: 404, body: { error: 'not_found' } };
    });

    try {
      // Provision 5 HotPocket validator nodes (4-of-5 threshold)
      const nodes = Array.from({ length: 5 }, (_, i) => {
        const priv = crypto.randomBytes(32);
        const pub = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
        const nodeRoot = path.join(tmpRoot, `node-${i + 1}`);
        const stateDir = path.join(nodeRoot, 'contract_fs', 'state');
        const keyDir = path.join(nodeRoot, 'keys');
        const cacheDir = path.join(nodeRoot, 'cache');
        fs.mkdirSync(stateDir, { recursive: true });
        return { index: i, pub, stateDir, keyDir, cacheDir };
      }).sort((a, b) => (a.pub < b.pub ? -1 : 1));

      const config = {
        ...BASE_CONFIG,
        clusterId: 'superdex-5chain-multihop-test',
        quorumThreshold: 4,
        quorumSize: 5,
        btcNetwork: 'mainnet',
        adaNetwork: 'mainnet',
        maxHourlyOutflowBps: 8000,
        confirmations: {
          BTC: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
          XAH: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
          XRP: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
          XLM: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
          ADA: { standard: 2, whale: 2, whaleThresholdAtomic: '0' },
        },
        rpc: {
          pollEveryRounds: 1,
          btc: { rpcUrl: btcServer.url, startHeight: 1 },
          xah: { rpcUrl: xahServer.url, networkId: 21337 },
          xrp: { rpcUrl: xrpServer.url },
          xlm: { horizonUrl: xlmServer.url, networkPassphrase: 'Public Global Stellar Network ; September 2015' },
          ada: { koiosUrls: [adaServer.url], startHeight: 14_340_001 },
        },
      };

      const bridges = nodes.map(
        (n) => new SuperDexLiveBridge({ keyDir: n.keyDir, cacheDir: n.cacheDir, rpcConfig: config.rpc, timeoutMs: 3000 })
      );

      let lcl = 0;
      let ts = 1_765_500_000_000;
      async function runClusterRound(userMessages = []) {
        lcl += 1;
        ts += 2000;
        const pipe = new AsyncNplPipe(nodes.map((n) => n.pub));
        return Promise.all(
          nodes.map((n, idx) =>
            runHotPocketRound(
              makeRoundCtx({ nodePubKey: n.pub, pipe, lclSeqNo: lcl, timestamp: ts, userMessages }),
              { stateDir: n.stateDir, keyDir: n.keyDir, config, bridge: bridges[idx] }
            )
          )
        );
      }

      // Round 1: Live 4-of-5 dual-curve FROST DKG over NPL (BTC P2TR + ADA Conway ed25519_FROST!)
      const r1 = await runClusterRound();
      const vaults = r1[0].state.vaultAddresses;
      assert.ok(vaults.BTC.startsWith('bc1p'));
      assert.ok(vaults.ADA.startsWith('addr1v'));
      assert.ok(r1[0].state.vaultAdaAddressHex);
      expectedAdaGroupPubKey = bridges[0].keys.edPkg.groupPubKey;
      for (let i = 1; i < nodes.length; i++) {
        assert.deepEqual(r1[i].state.vaultAddresses, vaults);
        assert.equal(r1[i].state.vaultAdaAddressHex, r1[0].state.vaultAdaAddressHex);
      }

      // Create trader & MM wallets (authentic HotPocket Ed25519 user public key)
      const mmPub = `ed${Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))).toString('hex')}`;
      const aliceEdPub = Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32)));
      const bobEdPub = Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32)));
      const aliceXrp = deriveClassicAddressFromEd25519Pub(aliceEdPub);
      const aliceAda = cardanoEnterpriseAddressFromEd25519Pub(aliceEdPub, 'mainnet');
      const bobXlm = encodeStellarPublicKey(bobEdPub);

      // Seed MM liquidity across all 5 L1 chains:
      // 1) BTC raw block deposit (5 BTC)
      const btcDepTx = serializeSegWitTx({
        version: 2,
        inputs: [{ txid: crypto.randomBytes(32).toString('hex'), vout: 0, sequence: 0xfffffffd, witness: [crypto.randomBytes(64)] }],
        outputs: [
          { valueSats: 500_000_000n, scriptPubKey: buildTaprootVaultScriptPubKey(bridges[0].keys.taproot.outputPubX) },
          { valueSats: 0n, scriptPubKey: buildOpReturnScript(`SDEX1:CREDIT:${mmPub}`) },
        ],
      });
      mineBtcBlock([btcDepTx.rawHex]);

      // 2) Xahau EVR deposit (10,000 EVR)
      xahTxs.push({
        validated: true,
        tx: {
          TransactionType: 'Payment',
          Account: aliceXrp,
          Destination: vaults.XAH,
          Amount: { currency: 'EVR', issuer: config.assets.EVR.issuer, value: '10000' },
          hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
          ledger_index: 101,
          Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mmPub}`).toString('hex') } }],
        },
        meta: {
          TransactionResult: 'tesSUCCESS',
          DeliveredAmount: { currency: 'EVR', issuer: config.assets.EVR.issuer, value: '10000' },
        },
      });

      // 3) XRPL RLUSD deposit (using authentic 40-char hex currency code!) + XRP deposit
      xrpTxs.push(
        {
          validated: true,
          tx: {
            TransactionType: 'Payment',
            Account: aliceXrp,
            Destination: vaults.XRP,
            Amount: { currency: RLUSD_HEX, issuer: config.assets.RLUSD.issuer, value: '250000' },
            hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
            ledger_index: 201,
            Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mmPub}`).toString('hex') } }],
          },
          meta: {
            TransactionResult: 'tesSUCCESS',
            delivered_amount: { currency: RLUSD_HEX, issuer: config.assets.RLUSD.issuer, value: '250000' },
          },
        },
        {
          validated: true,
          tx: {
            TransactionType: 'Payment',
            Account: aliceXrp,
            Destination: vaults.XRP,
            Amount: '100000000000', // 100,000 XRP
            hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
            ledger_index: 202,
            Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mmPub}`).toString('hex') } }],
          },
          meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '100000000000' },
        }
      );

      // 4) Stellar XLM deposit (150,000 XLM)
      xlmPayments.push({
        paging_token: 'tok-1',
        transaction_successful: true,
        type: 'payment',
        asset_type: 'native',
        from: bobXlm,
        to: vaults.XLM,
        amount: '150000.0000000',
        transaction_hash: crypto.randomBytes(32).toString('hex'),
        memo: `SDEX1:CREDIT:${mmPub}`,
      });

      // 5) Cardano Conway CBOR deposit (100,000 ADA, 2 confirmations)
      const mmAdaTx = buildSignedCardanoTxForTest({
        senderPriv: crypto.randomBytes(32),
        recipientAddrHex: r1[0].state.vaultAdaAddressHex,
        amountLovelace: 100_000_000_000n,
        memo: `SDEX1:CREDIT:${mmPub}`,
      });
      adaTipHeight = 14_340_005;
      adaTxs.push({
        tx_hash: mmAdaTx.txid,
        block_height: 14_340_004, // confirmations = 2 -> meets ADA standard=2
        block_hash: '11'.repeat(32),
        cbor: mmAdaTx.rawHex,
      });

      // Round 2: Observe all 5 chain deposits via BFT NPL voting
      const r2 = await runClusterRound();
      assert.equal(r2[0].state.balances[mmPub].EVR, '10000000000');
      assert.equal(r2[0].state.balances[mmPub].BTC, '500000000');
      assert.equal(r2[0].state.balances[mmPub].RLUSD, '250000000000');
      assert.equal(r2[0].state.balances[mmPub].XRP, '100000000000');
      assert.equal(r2[0].state.balances[mmPub].XLM, '1500000000000');
      assert.equal(r2[0].state.balances[mmPub].ADA, '100000000000');

      // Round 3: Seed EVR/BTC, BTC/RLUSD, ADA/XRP, ADA/XLM AMM pools via hpws userInputs
      await runClusterRound([
        { publicKey: mmPub, payload: { action: 'add_liquidity', pair: 'EVR/BTC', baseAmount: '5000000000', quoteAmount: '100000000' } },
        { publicKey: mmPub, payload: { action: 'add_liquidity', pair: 'BTC/RLUSD', baseAmount: '200000000', quoteAmount: '200000000000' } },
        { publicKey: mmPub, payload: { action: 'add_liquidity', pair: 'ADA/XRP', baseAmount: '40000000000', quoteAmount: '20000000000' } },
        { publicKey: mmPub, payload: { action: 'add_liquidity', pair: 'ADA/XLM', baseAmount: '40000000000', quoteAmount: '1000000000000' } },
      ]);

      // Round 4: Submit 3 simultaneous cross-chain swaps across ALL 5 chains:
      //   A) EVR -> BTC -> RLUSD (explicit 2-hop -> 4-of-5 MultiSigned 20-byte RLUSD payout on XRPL!)
      //   B) XRP -> ADA -> XLM   (auto-routed 2-hop -> 4-of-5 MultiSigned XLM payout on Stellar!)
      //   C) XRP -> ADA          (direct -> 4-of-5 ed25519_FROST Conway CBOR VKeyWitness ADA payout on Cardano!)
      xahTxs.push({
        validated: true,
        tx: {
          TransactionType: 'Payment',
          Account: aliceXrp,
          Destination: vaults.XAH,
          Amount: { currency: 'EVR', issuer: config.assets.EVR.issuer, value: '200' },
          hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
          ledger_index: 105,
          Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:EVR>BTC>RLUSD:XRP:${aliceXrp}:1000000`).toString('hex') } }],
        },
        meta: {
          TransactionResult: 'tesSUCCESS',
          DeliveredAmount: { currency: 'EVR', issuer: config.assets.EVR.issuer, value: '200' },
        },
      });
      xrpTxs.push(
        {
          validated: true,
          tx: {
            TransactionType: 'Payment',
            Account: aliceXrp,
            Destination: vaults.XRP,
            Amount: '1000000000', // 1,000 XRP -> ADA -> XLM (auto-discovered multi-hop!)
            hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
            ledger_index: 205,
            Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:XLM:XLM:${bobXlm}:10000000`).toString('hex') } }],
          },
          meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '1000000000' },
        },
        {
          validated: true,
          tx: {
            TransactionType: 'Payment',
            Account: aliceXrp,
            Destination: vaults.XRP,
            Amount: '500000000', // 500 XRP -> native ADA
            hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
            ledger_index: 206,
            Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:ADA:ADA:${aliceAda.address}:1000000`).toString('hex') } }],
          },
          meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '500000000' },
        }
      );

      const r4 = await runClusterRound();
      const swaps = r4[0].outputs.filter((o) => o.type === 'cross_chain_swap_executed');
      assert.equal(swaps.length, 3);

      const evrRlusd = swaps.find((s) => s.inputAsset === 'EVR' && s.outputAsset === 'RLUSD');
      assert.ok(evrRlusd);
      assert.deepEqual(evrRlusd.route, ['EVR', 'BTC', 'RLUSD']);
      assert.equal(evrRlusd.hopsCount, 2);

      const xrpXlm = swaps.find((s) => s.inputAsset === 'XRP' && s.outputAsset === 'XLM');
      assert.ok(xrpXlm);
      assert.deepEqual(xrpXlm.route, ['XRP', 'ADA', 'XLM']);
      assert.equal(xrpXlm.hopsCount, 2);

      const xrpAda = swaps.find((s) => s.inputAsset === 'XRP' && s.outputAsset === 'ADA');
      assert.ok(xrpAda);
      assert.equal(xrpAda.hopsCount, 1);

      // Verify ALL 3 outbound settlements landed cryptographically verified on mock L1s:
      // 1) XRPL 20-byte RLUSD hex currency embedded in 4-of-5 MultiSigned tx_blob!
      assert.equal(xrpSubmitted.length, 1);
      assert.ok(xrpSubmitted[0].txBlobHex.includes(RLUSD_HEX), 'XRPL MultiSigned blob must contain 20-byte RLUSD currency code');
      // 2) Stellar 4-of-5 MultiSigned XDR envelope
      assert.equal(xlmSubmitted.length, 1);
      // 3) Cardano 4-of-5 ed25519_FROST Conway CBOR payout verified by mock Koios /submittx!
      assert.equal(adaSubmitted.length, 1);
      const adaOut = adaSubmitted[0].parsed.outputs.find((o) => o.addressHex === aliceAda.addressHex);
      assert.ok(adaOut);
      assert.equal(adaOut.valueLovelace.toString(), xrpAda.amountOut);

      // Verify readonly { type: 'vaults' } reports availableAdaUtxoShards >= 1 (change shards recorded!)
      const roPipe = new AsyncNplPipe(nodes.map((n) => n.pub));
      const roCtx = makeRoundCtx({
        nodePubKey: nodes[0].pub,
        pipe: roPipe,
        lclSeqNo: lcl,
        timestamp: ts,
        readonly: true,
        userMessages: [{ publicKey: 'observer', payload: { type: 'vaults' } }],
      });
      await runHotPocketRound(roCtx, { stateDir: nodes[0].stateDir, keyDir: nodes[0].keyDir, config });
      const vaultsResp = JSON.parse(roCtx.users._outboxes.observer[0].toString('utf8'));
      assert.equal(vaultsResp.ok, true);
      assert.ok(vaultsResp.availableAdaUtxoShards >= 1);

      // CRITICAL HotPocket BFT Consensus Invariant: ALL 5 nodes have BYTE-IDENTICAL state.json!
      const hashes = nodes.map((n) => hashDir(n.stateDir));
      for (let i = 1; i < hashes.length; i++) {
        assert.equal(hashes[i], hashes[0], `Node ${i + 1} consensus stateHash diverged from Node 1!`);
      }
    } finally {
      await Promise.all([
        btcServer.close(),
        xahServer.close(),
        xrpServer.close(),
        xlmServer.close(),
        adaServer.close(),
      ]);
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('ignores re-observed BTC and ADA vault self-change UTXOs after applyIntentResults', () => {
    const vaultPub32 = Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32)));
    const userPub32 = Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32)));
    const vaultAda = cardanoEnterpriseAddressFromEd25519Pub(vaultPub32, 'mainnet');
    const userAda = cardanoEnterpriseAddressFromEd25519Pub(userPub32, 'mainnet');
    const vaultBtcPubX = crypto.randomBytes(32);
    const userBtcPubX = crypto.randomBytes(32);
    const vaultBtcAddr = taprootAddressFromOutputPubX(vaultBtcPubX, 'mainnet');
    const userBtcAddr = taprootAddressFromOutputPubX(userBtcPubX, 'mainnet');
    const vaultBtcSpkHex = buildTaprootVaultScriptPubKey(vaultBtcPubX).toString('hex');

    const cfg = {
      ...BASE_CONFIG,
      maxHourlyOutflowBps: 8000,
      confirmations: {
        BTC: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
        ADA: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
      },
    };
    let state = createInitialState(cfg, {
      vaultAddresses: { BTC: vaultBtcAddr, ADA: vaultAda.address },
      vaultScriptPubKeyHex: vaultBtcSpkHex,
      vaultAdaAddressHex: vaultAda.addressHex,
    });

    // Round 1: Initial confirmed deposits (20,000 sats BTC + 12.0 ADA)
    const btcInTxid = crypto.randomBytes(32).toString('hex');
    const adaInTxid = crypto.randomBytes(32).toString('hex');
    const r1 = processRound(state, cfg, {
      lclSeqNo: 1,
      timestampMs: 1_765_000_000_000,
      observations: [
        { type: 'l1_deposit', chain: 'BTC', asset: 'BTC', txid: btcInTxid, vout: 0, amountAtomic: '20000', confirmations: 1, scriptPubKeyHex: vaultBtcSpkHex, memo: 'SDEX1:CREDIT:alice' },
        { type: 'l1_deposit', chain: 'ADA', asset: 'ADA', txid: adaInTxid, vout: 0, amountAtomic: '12000000', confirmations: 1, addressHex: vaultAda.addressHex, memo: 'SDEX1:CREDIT:alice' },
      ],
      userInputs: [],
    });
    state = r1.state;

    // Round 2: Withdraw partial BTC (2,000 sats) and ADA (3.0 ADA) -> creates vault self-change UTXOs!
    const r2 = processRound(state, cfg, {
      lclSeqNo: 2,
      timestampMs: 1_765_000_002_000,
      observations: [],
      userInputs: [
        { action: 'withdraw', trader: 'alice', asset: 'BTC', amount: '2000', destAddr: userBtcAddr },
        { action: 'withdraw', trader: 'alice', asset: 'ADA', amount: '3000000', destAddr: userAda.address },
      ],
    });
    const btcIntent = r2.intents.find((i) => i.type === 'btc_taproot_payout');
    const adaIntent = r2.intents.find((i) => i.type === 'ada_frost_payout');
    assert.ok(btcIntent && adaIntent);
    const btcPayoutTxid = crypto.randomBytes(32).toString('hex');
    const adaPayoutTxid = crypto.randomBytes(32).toString('hex');
    state = r2.applyIntentResults(r2.state, [
      { intentId: btcIntent.id, type: btcIntent.type, status: 'submitted', txid: btcPayoutTxid, inputs: btcIntent.inputs, outputs: btcIntent.outputs },
      { intentId: adaIntent.id, type: adaIntent.type, status: 'submitted', txid: adaPayoutTxid, inputs: adaIntent.inputs, outputs: adaIntent.outputs },
    ]);

    const btcChangeIdx = btcIntent.outputs.findIndex((o) => o.isChange);
    const adaChangeIdx = adaIntent.outputs.findIndex((o) => o.isChange);
    assert.ok(btcChangeIdx >= 1 && adaChangeIdx >= 1);

    const totalsBefore = { ...state.vaultTotals };
    const balancesBefore = JSON.stringify(state.balances);

    // Round 3: L1 block scanners later observe our own payout change outputs confirming on-chain!
    const r3 = processRound(state, cfg, {
      lclSeqNo: 3,
      timestampMs: 1_765_000_010_000,
      observations: [
        {
          type: 'l1_deposit',
          chain: 'BTC',
          asset: 'BTC',
          txid: btcPayoutTxid,
          vout: btcChangeIdx,
          amountAtomic: btcIntent.outputs[btcChangeIdx].valueSats,
          confirmations: 2,
          scriptPubKeyHex: vaultBtcSpkHex,
          memo: null,
        },
        {
          type: 'l1_deposit',
          chain: 'ADA',
          asset: 'ADA',
          txid: adaPayoutTxid,
          vout: adaChangeIdx,
          amountAtomic: adaIntent.outputs[adaChangeIdx].valueLovelace,
          confirmations: 2,
          addressHex: vaultAda.addressHex,
          memo: null,
        },
      ],
      userInputs: [],
    });

    // Self-change UTXOs MUST NEVER inflate vaultTotals or mint phantom l1:BTC:/l1:ADA: balances!
    assert.deepEqual(r3.state.vaultTotals, totalsBefore);
    assert.equal(JSON.stringify(r3.state.balances), balancesBefore);
    assert.equal(r3.outputs.filter((o) => o.type === 'deposit_credited').length, 0);
  });
});
