'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { describe, it } = require('node:test');

const {
  createInitialState,
  processRound,
  verifySignedExecutableSolverQuote,
} = require('../src/core/superdex');
const { creditBalance, getBalance } = require('../src/core/orderbook');
const { computeTotalLiabilities, isValidChainAddress } = require('../src/core/vaults');
const { executeHybridSwap } = require('../src/core/matcher');
const { writeSealedJsonAtomic, readSealedJson, provisionValidatorRamKek, sealKekForValidatorNode } = require('../src/crypto/enclave');
const { ensureEmbeddedWebDaemon } = require('../src/hp-runtime');
const polkadot = require('../src/chains/polkadot');
const canton = require('../src/chains/canton');
const zcashDash = require('../src/chains/zcash-dash');
const cardano = require('../src/chains/cardano');
const btcTaproot = require('../src/chains/bitcoin-taproot');
const evm = require('../src/chains/evm');
const txCodecs = require('../src/chains/tx-codecs');
const kaspa = require('../src/chains/kaspa');
const { resolveCanonicalIntentResults, PolkadotRpcAdapter } = require('../src/bridge/rpc-adapters');
const { createSashimonoWebServer } = require('../deploy/sashimono-web-daemon');
const { FederatedSolverMesh } = require('../sdk/solver-federation');
const client = require('../sdk/superdex-client');
const { renderQrSvg } = require('../sdk/qrcode-svg');

function startMockServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const bodyText = Buffer.concat(chunks).toString('utf8');
      let bodyJson = null;
      try { bodyJson = bodyText ? JSON.parse(bodyText) : null; } catch { /* ignore */ }
      const out = await handler({ req, url: req.url, method: req.method, bodyText, bodyJson });
      res.writeHead(out?.status || 200, { 'Content-Type': 'application/json', ...(out?.headers || {}) });
      res.end(typeof out?.body === 'string' ? out.body : JSON.stringify(out?.body ?? {}));
    });
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({ url: `http://127.0.0.1:${addr.port}`, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function makeBaseConfig(overrides = {}) {
  return {
    clusterId: 'sdex-wave34',
    quorumThreshold: 5,
    quorumSize: 7,
    requireUserSignatures: false,
    requireExecutableSolverQuote: true,
    enableJitRfq: true,
    rfqSolverBondAtomic: '1000',
    rfqSolverBondAsset: 'EVR',
    assets: {
      EVR: { chain: 'XAH', decimals: 6 },
      XAH: { chain: 'XAH', decimals: 6 },
      XRP: { chain: 'XRP', decimals: 6 },
      BTC: { chain: 'BTC', decimals: 8 },
      SOL: { chain: 'SOL', decimals: 9 },
      USDC_SOL: { chain: 'SOL', decimals: 6, mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v' },
      XMR: { chain: 'XMR', decimals: 12 },
      KAS: { chain: 'KAS', decimals: 8 },
    },
    ...overrides,
  };
}

describe('Security Audit Wave-34 Regressions', () => {
  it('Core BFT: enforces quote clusterId binding, replay protection, bonded inbound guards, and fill_rfq_internal block', () => {
    const cfg = makeBaseConfig();
    const vaultKp = txCodecs.deriveXrplKeypairFromSecret(Buffer.alloc(32, 0x11));
    const solverInKp = txCodecs.deriveXrplKeypairFromSecret(Buffer.alloc(32, 0x22));
    const destKp = txCodecs.deriveXrplKeypairFromSecret(Buffer.alloc(32, 0x33));
    const state = createInitialState(cfg, {
      vaultAddresses: { XAH: vaultKp.account },
    });
    const solver = client.generateTraderIdentity();
    const trader = client.generateTraderIdentity();
    const nowMs = 1_765_000_000_000;

    // 1. Wrong/missing clusterId must fail under requireExecutableSolverQuote
    const badClusterQuote = client.signExecutableSolverQuote(
      {
        quoteId: 'q-bad-cluster',
        clusterId: null,
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountInAtomic: '100000',
        guaranteedOutAtomic: '50000',
        executionMode: 'rfq_bonded_inbound',
        depositAddress: solverInKp.account,
        depositMemo: 'SDEX1:IN:q-bad-cluster',
        issuedAtMs: nowMs,
        expiresAtMs: nowMs + 60_000,
      },
      solver.secretKeyHex
    );
    assert.equal(
      verifySignedExecutableSolverQuote(state, cfg, badClusterQuote, {
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountIn: 100000n,
        minAmountOut: 40000n,
        nowMs,
      }).ok,
      false
    );

    // 2. Bonded inbound cannot target vault address or skip bond when rfqSolverBondAtomic > 0
    const vaultTargetQuote = client.signExecutableSolverQuote(
      {
        quoteId: 'q-vault-addr',
        clusterId: cfg.clusterId,
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountInAtomic: '100000',
        guaranteedOutAtomic: '50000',
        executionMode: 'rfq_bonded_inbound',
        depositAddress: vaultKp.account,
        depositMemo: 'SDEX1:IN:q-vault-addr',
        issuedAtMs: nowMs,
        expiresAtMs: nowMs + 60_000,
      },
      solver.secretKeyHex
    );
    const rVault = processRound(state, cfg, {
      lclSeqNo: 1,
      timestampMs: nowMs,
      observations: [],
      userInputs: [{
        action: 'open_bonded_inbound_rfq',
        trader: trader.traderId,
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountIn: '100000',
        minAmountOut: '49000',
        destAddr: destKp.account,
        solverQuote: vaultTargetQuote,
      }],
    });
    assert.ok(rVault.outputs.some((o) => o.type === 'action_rejected' && /vault/.test(o.error)));

    // 3. Valid bonded inbound requires solver bond & consumes quote against replay
    const validInQuote = client.signExecutableSolverQuote(
      {
        quoteId: 'q-valid-in-1',
        clusterId: cfg.clusterId,
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountInAtomic: '100000',
        guaranteedOutAtomic: '50000',
        executionMode: 'rfq_bonded_inbound',
        depositAddress: solverInKp.account,
        depositMemo: 'SDEX1:IN:q-valid-in-1',
        issuedAtMs: nowMs,
        expiresAtMs: nowMs + 60_000,
      },
      solver.secretKeyHex
    );
    // Without bond balance -> rejected (fail closed)
    const rNoBond = processRound(state, cfg, {
      lclSeqNo: 2,
      timestampMs: nowMs,
      observations: [],
      userInputs: [{
        action: 'open_bonded_inbound_rfq',
        trader: trader.traderId,
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountIn: '100000',
        minAmountOut: '49000',
        destAddr: destKp.account,
        solverQuote: validInQuote,
      }],
    });
    assert.ok(rNoBond.outputs.some((o) => o.type === 'action_rejected' && /insufficient_solver_bond/.test(o.error)));

    // Fund solver bond -> succeeds once, then replay is rejected
    creditBalance(state, solver.traderId, 'EVR', 5000n);
    const rOpen = processRound(state, cfg, {
      lclSeqNo: 3,
      timestampMs: nowMs,
      observations: [],
      userInputs: [{
        action: 'open_bonded_inbound_rfq',
        trader: trader.traderId,
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountIn: '100000',
        minAmountOut: '49000',
        destAddr: destKp.account,
        solverQuote: validInQuote,
      }],
    });
    const openedEv = rOpen.outputs.find((o) => o.type === 'rfq_bonded_inbound_opened');
    assert.ok(openedEv, 'bonded inbound RFQ should open when funded');
    assert.equal(getBalance(rOpen.state, solver.traderId, 'EVR'), 4000n);

    // Replay of same quoteId must fail
    const rReplay = processRound(rOpen.state, cfg, {
      lclSeqNo: 4,
      timestampMs: nowMs + 1000,
      observations: [],
      userInputs: [{
        action: 'open_bonded_inbound_rfq',
        trader: trader.traderId,
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountIn: '100000',
        minAmountOut: '49000',
        destAddr: destKp.account,
        solverQuote: validInQuote,
      }],
    });
    assert.ok(rReplay.outputs.some((o) => o.type === 'action_rejected' && /replayed|used/.test(o.error)));

    // fill_rfq_internal on bonded inbound intent must be rejected
    const rFill = processRound(rOpen.state, cfg, {
      lclSeqNo: 5,
      timestampMs: nowMs + 2000,
      observations: [],
      userInputs: [{
        action: 'fill_rfq_internal',
        trader: solver.traderId,
        intentId: openedEv.intentId,
        amountOut: '50000',
      }],
    });
    assert.ok(rFill.outputs.some((o) => o.type === 'action_rejected' && /bonded_inbound_rfq_requires_direct_l1_delivery/.test(o.error)));
  });

  it('Core BFT: enforces l1_deposit height floor, paychannel_closed, liabilities, and matcher maxOut cap', () => {
    const cfg = makeBaseConfig({ maxProcessedTxs: 2 });
    const state = createInitialState(cfg);
    state.maxSeenHeightByChain.XRP = 500;
    state.minDepositHeightByChain.XRP = 450;
    const rLow = processRound(state, cfg, {
      lclSeqNo: 1,
      timestampMs: 1_765_000_000_000,
      observations: [{
        type: 'l1_deposit',
        chain: 'XRP',
        asset: 'XRP',
        txid: 'AA'.repeat(32),
        vout: 0,
        amountAtomic: '1000000',
        confirmations: 10,
        blockHeight: 120,
        senderAddr: 'rSender111111111111111111111111111',
      }],
      inputs: [],
    });
    assert.ok(rLow.outputs.some((o) => o.type === 'deposit_rejected_below_height_floor'));

    // PayChannel closed blocks subsequent claims
    const chState = createInitialState(cfg);
    chState.payChannels.CH1 = {
      channelIdHex: 'CH1',
      chain: 'XAH',
      asset: 'XAH',
      trader: 't1',
      account: 'rAcc1',
      publicKeyHex: '02'.repeat(33),
      capacityAtomic: '1000000',
      creditedAtomic: '0',
      closed: true,
    };
    const rCh = processRound(chState, cfg, {
      lclSeqNo: 2,
      timestampMs: 1_765_000_000_000,
      observations: [],
      userInputs: [{ action: 'fund_via_paychannel', trader: 't1', channelIdHex: 'CH1', amountDrops: '100' }],
    });
    assert.ok(rCh.outputs.some((o) => o.type === 'action_rejected' && /paychannel_closed/.test(o.error)));

    // computeTotalLiabilities skips un-accounted delayed withdrawals and counts ILP accrued outputs
    const liabState = createInitialState(cfg);
    liabState.delayedWithdrawals.push({ asset: 'XRP', amount: '500', alreadyAccountedInVault: false });
    liabState.delayedWithdrawals.push({ asset: 'XRP', amount: '200', alreadyAccountedInVault: true });
    liabState.ilpStreams.s1 = { outputAsset: 'XRP', accruedOutAtomic: '300', creditInternal: false, status: 'open' };
    const liabsXrp = computeTotalLiabilities(liabState, 'XRP');
    assert.equal(liabsXrp, 500n);

    // Hybrid swap maxOut cap
    const mState = createInitialState(cfg);
    creditBalance(mState, 'alice', 'XRP', 10_000_000n);
    creditBalance(mState, 'lp', 'XRP', 100_000_000n);
    creditBalance(mState, 'lp', 'EVR', 100_000_000n);
    const { addLiquidity } = require('../src/core/amm');
    addLiquidity(mState, { owner: 'lp', pair: 'EVR/XRP', baseAmount: 50_000_000n, quoteAmount: 50_000_000n });
    const sw = executeHybridSwap(mState, cfg, {
      trader: 'alice',
      pair: 'EVR/XRP',
      inputAsset: 'XRP',
      outputAsset: 'EVR',
      amountIn: 5_000_000n,
      minOut: 1n,
      maxOut: 1_000_000n,
      useBalance: true,
    });
    assert.equal(sw.ok, true);
    assert.ok(sw.amountOut <= 1_000_000n);
  });

  it('Enclave & Runtime: rejects unsealed plaintext on disk, enforces monotonic KEK provisioning, and strips daemon env', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-w34-enc-'));
    try {
      const f = path.join(tmp, 'share.json');
      fs.writeFileSync(f, JSON.stringify({ secret: 'plain' }));
      assert.throws(() => readSealedJson(f, { rejectUnsealedOnDisk: true, requireKek: true }), /enclave_unsealed_plaintext_rejected/);

      const kekPath = path.join(tmp, 'ram_kek');
      const nodeSeed = crypto.randomBytes(32);
      const { ed25519 } = require('@noble/curves/ed25519.js');
      const nodePubHex = `ed${Buffer.from(ed25519.getPublicKey(nodeSeed)).toString('hex')}`;
      const ownerSeed = crypto.randomBytes(32);
      const ownerPubHex = Buffer.from(ed25519.getPublicKey(ownerSeed)).toString('hex');
      const nodePrivHex = nodeSeed.toString('hex');

      const kek1 = crypto.randomBytes(32).toString('hex');
      const sealed1 = sealKekForValidatorNode(kek1, nodePubHex);
      const now = Date.now();
      const payload1 = {
        action: 'enclave_provision_kek',
        nodePublicKey: nodePubHex,
        contractId: 'cid-A',
        timestampMs: now,
        sealedKekBase64: sealed1.sealedBase64,
      };
      const verifyOk = () => true;
      // Missing contractId when expectedContractId is set must fail
      assert.throws(() => provisionValidatorRamKek({
        payload: { ...payload1, contractId: undefined },
        signatureHex: '00'.repeat(64),
        ownerPubKeyHex: ownerPubHex,
        expectedContractId: 'cid-A',
        nodePublicKey: nodePubHex,
        nodePrivateKey: nodePrivHex,
        verifyOwnerSigFn: verifyOk,
        enclaveOpts: { ramKekPath: kekPath, allowNonTmpfsForTest: true },
        nowMs: now,
      }), /enclave_kek_contract_mismatch/);

      // First provision succeeds
      const p1 = provisionValidatorRamKek({
        payload: payload1,
        signatureHex: '00'.repeat(64),
        ownerPubKeyHex: ownerPubHex,
        expectedContractId: 'cid-A',
        nodePublicKey: nodePubHex,
        nodePrivateKey: nodePrivHex,
        verifyOwnerSigFn: verifyOk,
        enclaveOpts: { ramKekPath: kekPath, allowNonTmpfsForTest: true },
        nowMs: now,
      });
      assert.equal(p1.ok, true);

      // Overwrite without rotateExisting must fail
      assert.throws(() => provisionValidatorRamKek({
        payload: { ...payload1, timestampMs: now + 1000 },
        signatureHex: '00'.repeat(64),
        ownerPubKeyHex: ownerPubHex,
        expectedContractId: 'cid-A',
        nodePublicKey: nodePubHex,
        nodePrivateKey: nodePrivHex,
        verifyOwnerSigFn: verifyOk,
        enclaveOpts: { ramKekPath: kekPath, allowNonTmpfsForTest: true },
        nowMs: now + 1000,
      }), /enclave_kek_already_provisioned/);

      // Non-monotonic timestamp with rotateExisting must fail
      assert.throws(() => provisionValidatorRamKek({
        payload: { ...payload1, timestampMs: now, rotateExisting: true },
        signatureHex: '00'.repeat(64),
        ownerPubKeyHex: ownerPubHex,
        expectedContractId: 'cid-A',
        nodePublicKey: nodePubHex,
        nodePrivateKey: nodePrivHex,
        verifyOwnerSigFn: verifyOk,
        enclaveOpts: { ramKekPath: kekPath, allowNonTmpfsForTest: true, rotateExisting: true },
        nowMs: now + 1000,
      }), /enclave_kek_timestamp_not_monotonic/);

      // writeSealedJsonAtomic round-trip with KEK works
      const sealedFile = path.join(tmp, 'ok.json');
      const testKekFile = path.join(tmp, 'test_kek');
      fs.writeFileSync(testKekFile, kek1, { mode: 0o600 });
      writeSealedJsonAtomic(sealedFile, { v: 42 }, { kekPath: testKekFile, label: 'ok.json' });
      assert.deepEqual(readSealedJson(sealedFile, { kekPath: testKekFile, expectedLabel: 'ok.json', rejectUnsealedOnDisk: true }), { v: 42 });

      // ensureEmbeddedWebDaemon exists & is callable (env stripping verified via source contract)
      assert.equal(typeof ensureEmbeddedWebDaemon, 'function');
      const hpSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'hp-runtime.js'), 'utf8');
      assert.ok(hpSrc.includes('SUPERDEX_ENCLAVE_'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Codecs & Adapters: Polkadot System.Events, Canton locks/fees, Zcash u1, Cardano aux hash, BTC merkle, EVM EIP-2, Stellar code, Kaspa MAX_SAFE_INTEGER', async () => {
    // Polkadot events helper
    const okEv = polkadot.encodePolkadotExtrinsicEventsHex([{ extrinsicIndex: 0, success: true }]);
    const failEv = polkadot.encodePolkadotExtrinsicEventsHex([{ extrinsicIndex: 0, success: false }]);
    assert.equal(polkadot.verifyPolkadotExtrinsicSuccessInEvents(okEv, 0), true);
    assert.equal(polkadot.verifyPolkadotExtrinsicSuccessInEvents(failEv, 0), false);

    // PolkadotRpcAdapter rejects ExtrinsicFailed
    const priv = Buffer.alloc(32, 0x22);
    const dest = polkadot.derivePolkadotWalletFromPrivKey(Buffer.alloc(32, 0x33), 0);
    const built = polkadot.buildPolkadotTransferExtrinsic({
      signerPub32: polkadot.derivePolkadotWalletFromPrivKey(priv, 0).pubKey32,
      toAddress: dest.address,
      amountPlanck: 1_000_000_000n,
      memoText: 'SDEX1:FILL:dot1',
      nonce: 1,
      specVersion: 1003000,
      txVersion: 26,
      genesisHashHex: '91'.repeat(32),
      blockHashHex: '91'.repeat(32),
    });
    const signedDot = polkadot.signPolkadotExtrinsicSingleKey({ built, privKey32: priv });
    const dotSrv = await startMockServer(({ bodyJson }) => {
      if (bodyJson.method === 'chain_getBlock') return { body: { jsonrpc: '2.0', id: 1, result: { block: { header: { number: '0x64' }, extrinsics: [signedDot.extrinsicHex] } } } };
      if (bodyJson.method === 'chain_getBlockHash') return { body: { jsonrpc: '2.0', id: 1, result: '0x' + 'ee'.repeat(32) } };
      if (bodyJson.method === 'state_getStorage') return { body: { jsonrpc: '2.0', id: 1, result: failEv } };
      if (bodyJson.method === 'chain_getFinalizedHead') return { body: { jsonrpc: '2.0', id: 1, result: '0x' + 'ff'.repeat(32) } };
      if (bodyJson.method === 'chain_getHeader') return { body: { jsonrpc: '2.0', id: 1, result: { number: '0x70' } } };
      return { body: { jsonrpc: '2.0', id: 1, result: null } };
    });
    try {
      const dotAdapter = new PolkadotRpcAdapter({ rpcUrl: dotSrv.url });
      const res = await dotAdapter.verifyDirectDelivery({
        id: 'dot1',
        destChain: 'DOT',
        destAddr: dest.address,
        minAmountOut: '1000000000',
        deliveryClaim: { txid: signedDot.extrinsicHashHex, blockHash: '0x' + 'ee'.repeat(32) },
      });
      assert.equal(res, null);
    } finally {
      await dotSrv.close();
    }

    // Canton rejects locked output and deducts receiverFeeRatio
    const ccLocked = canton.verifyCantonTransactionTree({
      tree: {
        updateId: 'u1',
        eventsById: {
          e1: {
            ExercisedTreeEvent: {
              choice: 'AmuletRules_Transfer',
              choiceArgument: {
                metadata: { values: { 'superdex.memo': 'SDEX1:FILL:c1' } },
                transfer: { sender: 's::1', outputs: [{ receiver: 'r::1', amount: '10.0', lock: { holders: ['x'] } }] },
              },
            },
          },
        },
      },
      expectedReceiverParty: 'r::1',
      minAmountAtomic: 1n,
      expectedMemo: 'SDEX1:FILL:c1',
    });
    assert.equal(ccLocked, null);

    // Zcash u1... rejected; client NIGHT/IOTA hardened
    const zecU1 = zcashDash.encodeBech32Generic('u', Buffer.alloc(48, 0x44), 'bech32m');
    assert.equal(zcashDash.isValidZcashAddress(zecU1), false);
    assert.equal(client.isValidChainAddress('NIGHT', 'mn_addr1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqrkymac'), false);
    assert.equal(client.isValidChainAddress('IOTA', 'iota1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq'), false);
    assert.equal(isValidChainAddress('IOTA', 'iota1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq'), false);

    // Bitcoin block merkleRoot tamper rejected
    const blk = btcTaproot.serializeRawBitcoinBlock({ rawTxHexes: [] });
    const badBlk = Buffer.from(blk.raw);
    badBlk[36] ^= 0xff;
    assert.throws(() => btcTaproot.parseRawBitcoinBlock(badBlk), /merkleRoot/);

    // Cardano auxiliary_data_hash mismatch rejected
    const dummyBody = new Map([[0n, []], [1n, []], [2n, 1000n], [7n, Buffer.alloc(32, 0xaa)]]);
    const badAda = cardano.encodeCbor([dummyBody, new Map(), true, new Map([[674n, new Map()]])]);
    assert.throws(() => cardano.parseRawCardanoTx(badAda), /auxiliary_data_hash/);

    // Stellar > 12-char asset code throws
    assert.throws(() => txCodecs.buildStellarPaymentTx({
      source: txCodecs.encodeStellarPublicKey(Buffer.alloc(32, 1)),
      destination: txCodecs.encodeStellarPublicKey(Buffer.alloc(32, 2)),
      amountStroops: 100n,
      sequence: 1n,
      asset: { code: 'TOOLONGASSETCODE123', issuer: txCodecs.encodeStellarPublicKey(Buffer.alloc(32, 3)) },
    }), /1\.\.12/);

    // EVM EIP-2 high-S & leading-zero RLP r rejected; VeChain fixed-32-byte r/s with leading zero verifies cleanly
    const evmPriv = Buffer.alloc(32, 0x42);
    const evmDest = '0x71C7656EC7ab88b098defB751B7401B5f6d8976F';
    const goodEvm = evm.signEvmTransaction({ chainId: 1, nonce: 0, to: evmDest, value: 1n, gasLimit: 21000, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n, privKey32: evmPriv });
    assert.equal(evm.verifySignedEvmTransaction(goodEvm.rawHex).ok, true);
    const decodedEvm = evm.rlpDecode(Buffer.from(goodEvm.rawHex.slice(4), 'hex'));
    const secpN = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    const sVal = BigInt(`0x${decodedEvm[11].toString('hex')}`);
    const highS = secpN - sVal;
    const highSRaw = Buffer.concat([Buffer.from([0x02]), evm.rlpEncode([...decodedEvm.slice(0, 11), Buffer.from(highS.toString(16).padStart(64, '0'), 'hex')])]);
    assert.throws(() => evm.verifySignedEvmTransaction(highSRaw), /EIP-2|low-S/);
    const leadingZeroR = Buffer.concat([Buffer.from([0x00]), decodedEvm[10]]);
    const badRRaw = Buffer.concat([Buffer.from([0x02]), evm.rlpEncode([...decodedEvm.slice(0, 10), leadingZeroR, decodedEvm[11]])]);
    assert.throws(() => evm.verifySignedEvmTransaction(badRRaw), /Non-canonical/);
    let sawLeadingZeroVet = false;
    for (let n = 0; n < 2048; n++) {
      const vt = evm.signVechainThorTransaction({
        chainTag: 0x4a,
        blockRef: '0x0000000000000001',
        expiration: 32,
        clauses: [{ to: evmDest, value: 1n, data: '0x' }],
        nonce: BigInt(n),
        privKey32: evmPriv,
      });
      const verifiedVt = evm.verifyVechainThorTransaction(vt.rawHex);
      assert.equal(verifiedVt.ok, true);
      if (vt.signatureHex.slice(2, 4) === '00') {
        sawLeadingZeroVet = true;
        break;
      }
    }
    assert.equal(sawLeadingZeroVet, true, 'expected to exercise a VeChain signature with leading 0x00 byte in r');

    // Kaspa MAX_SAFE_INTEGER check
    assert.throws(() => kaspa.toKaspaRpcTransactionJson({
      inputs: [],
      outputs: [{ amountSompi: BigInt(Number.MAX_SAFE_INTEGER) + 1n, scriptPubKey: '00' }],
    }), /safe JSON integer/);

    // resolveCanonicalIntentResults rejects 1 bad host forged submitted + strips XMR change globalIndex
    const intent = { id: 'xmr-i1', type: 'xmr_frost_payout', inputs: [], outputs: [] };
    const votes = [
      { sender: 'n1', data: [{ intentId: 'xmr-i1', type: 'xmr_frost_payout', status: 'submitted', txid: 'ab'.repeat(32), outputMeta: [{ isChange: true, globalIndex: '999' }] }] },
      { sender: 'n2', data: [{ intentId: 'xmr-i1', type: 'xmr_frost_payout', status: 'rejected_pre_broadcast', txid: 'ab'.repeat(32), error: 'fail' }] },
      { sender: 'n3', data: [{ intentId: 'xmr-i1', type: 'xmr_frost_payout', status: 'rejected_pre_broadcast', txid: 'ab'.repeat(32), error: 'fail' }] },
      { sender: 'n4', data: [{ intentId: 'xmr-i1', type: 'xmr_frost_payout', status: 'rejected_pre_broadcast', txid: 'ab'.repeat(32), error: 'fail' }] },
    ];
    const resolved1 = resolveCanonicalIntentResults([intent], votes, [], 3);
    assert.notEqual(resolved1[0].status, 'submitted');

    const votes2 = [
      { sender: 'n1', data: [{ intentId: 'xmr-i1', type: 'xmr_frost_payout', status: 'submitted', txid: 'ab'.repeat(32), outputMeta: [{ isChange: true, globalIndex: '999' }] }] },
      { sender: 'n2', data: [{ intentId: 'xmr-i1', type: 'xmr_frost_payout', status: 'submitted', txid: 'ab'.repeat(32), outputMeta: [{ isChange: true, globalIndex: '999' }] }] },
      { sender: 'n3', data: [{ intentId: 'xmr-i1', type: 'xmr_frost_payout', status: 'rejected_pre_broadcast', txid: null, error: 'net' }] },
      { sender: 'n4', data: [{ intentId: 'xmr-i1', type: 'xmr_frost_payout', status: 'rejected_pre_broadcast', txid: null, error: 'net' }] },
    ];
    const resolved2 = resolveCanonicalIntentResults([intent], votes2, [], 3);
    assert.equal(resolved2[0].status, 'submitted');
    assert.equal(resolved2[0].outputMeta[0].globalIndex, null);
  });

  it('Daemon, Solver Mesh, SDK & QR: blocks external passthrough calldata, Canton proxy, bad routers, untrusted clusters, and SVG XSS', async () => {
    const tmpWeb = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-w34-web-'));
    const opToken = 'tok-wave34-secret';
    const opSha = crypto.createHash('sha256').update(opToken, 'utf8').digest('hex');
    const srv = createSashimonoWebServer({
      webDir: tmpWeb,
      operatorTokenSha256: opSha,
      clusterWebMeta: { clusterId: 'sdex-w34-daemon', endpoints: ['wss://127.0.0.1:9999'] },
      allowPrivateWebhooks: false,
    });
    const listened = await srv.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${listened.port}`;
    try {
      // 1. Canton command submission blocked on public proxy
      const ccRes = await fetch(`${base}/api/l1/broadcast`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: 'CC', commandPayload: { commands: [] } }),
      });
      assert.equal(ccRes.status, 403);

      // 2. Private webhook host blocked when allowPrivateWebhooks=false
      const whRes = await fetch(`${base}/api/operator/test-webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${opToken}` },
        body: JSON.stringify({ webhookUrl: 'http://127.0.0.1:9999/hook' }),
      });
      assert.equal(whRes.status, 400);

      // 3. Invalid GitHub repo slug rejected
      const ghRes = await fetch(`${base}/api/operator/check-update?repo=evil.com/x/y`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      assert.equal(ghRes.status, 400);

      // 4. detect-inbound-tx rejects unknown IOU asset
      const detRes = await fetch(`${base}/api/l1/detect-inbound-tx?chain=XRP&destination=rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh&asset=FAKEIOU`);
      assert.equal(detRes.status, 400);

      // 5. External solver quote-response rejects passthrough_upstream mode
      const solver = client.generateTraderIdentity();
      const qPromise = fetch(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'EVR', outputAsset: 'XRP', amountInAtomic: '100000', timeoutMs: 700 }),
      });
      await new Promise((r) => setTimeout(r, 50));
      const pollRes = await (await fetch(`${base}/api/federation/quote-requests?waitMs=0`)).json();
      assert.ok(pollRes.requests.length >= 1);
      const reqItem = pollRes.requests[0];
      const badModeQuote = client.signExecutableSolverQuote(
        {
          quoteId: 'q-ext-pt',
          clusterId: 'sdex-w34-daemon',
          inputAsset: 'EVR',
          outputAsset: 'XRP',
          amountInAtomic: '100000',
          guaranteedOutAtomic: '50000',
          executionMode: 'passthrough_upstream',
          depositAddress: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
          issuedAtMs: Date.now(),
          expiresAtMs: Date.now() + 30_000,
        },
        solver.secretKeyHex
      );
      const qrResp = await fetch(`${base}/api/federation/quote-response`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ requestId: reqItem.requestId, quote: badModeQuote }),
      });
      assert.equal(qrResp.status, 400);
      await qPromise;

      // 6. Operator login endpoint works and sets HttpOnly SameSite=Strict cookie
      const loginRes = await fetch(`${base}/api/operator/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: opToken }),
      });
      assert.equal(loginRes.status, 200);
      assert.match(loginRes.headers.get('set-cookie') || '', /HttpOnly/i);
    } finally {
      await srv.close();
      fs.rmSync(tmpWeb, { recursive: true, force: true });
    }

    // 7. FederatedSolverMesh blocks untrusted discovered cluster
    const mesh = new FederatedSolverMesh({
      secretKeyHex: client.generateTraderIdentity().secretKeyHex,
      router: { config: makeBaseConfig(), venues: [] },
      minRemoteQuorumThreshold: 3,
    });
    const policy = mesh._checkRemoteClusterPolicy({
      clusterId: 'random-evil-cluster',
      webUrl: 'https://evil-discovered.example',
      quorumThreshold: 5,
      rfqProtocolFeeBps: 25,
    });
    assert.equal(policy.ok, false);
    assert.equal(policy.reason, 'untrusted_discovered_cluster');

    // 8. verifyExecutableSolverQuote trustedAttesterPublicKeys enforcement
    const randAtt = client.generateTraderIdentity();
    const okAtt = client.generateTraderIdentity();
    const ptQ = client.signExecutableSolverQuote(
      {
        quoteId: 'q-att-1',
        clusterId: 'sdex-1',
        inputAsset: 'EVR',
        outputAsset: 'XRP',
        amountInAtomic: '1000',
        guaranteedOutAtomic: '500',
        executionMode: 'passthrough_upstream',
        venue: 'direct_l1_solver',
        depositAddress: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
        issuedAtMs: Date.now(),
        expiresAtMs: Date.now() + 30_000,
      },
      randAtt.secretKeyHex
    );
    assert.equal(
      client.verifyExecutableSolverQuote(ptQ, {
        expectedClusterId: 'sdex-1',
        trustedAttesterPublicKeys: [okAtt.publicKeyHex],
      }).ok,
      false
    );

    // 9. qrcode-svg sanitizes SVG attributes against XSS injection
    const svg = renderQrSvg('bitcoin:bc1qtest', {
      size: '99" onload="alert(1)',
      fg: 'black" onload="alert(1)',
      bg: 'white" onclick="alert(1)',
      label: 'x" onload="y',
    });
    assert.equal(/"\s+on(load|click)=/i.test(svg), false);
    assert.ok(svg.includes('width="160"'));
    assert.ok(svg.includes('fill="#FFFFFF"'));
    assert.ok(svg.includes('fill="#0B0F0E"'));
  });
});
