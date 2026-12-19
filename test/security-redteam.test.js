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
  createInitialState,
  processRound,
  canonicalStringify,
  doesPubKeyOwnTrader,
} = require('../src/core/superdex');
const { getBalance, creditBalance } = require('../src/core/orderbook');
const { addLiquidity } = require('../src/core/amm');
const { adjustVaultTotal } = require('../src/core/vaults');
const {
  extractDeliveredAmount,
  TF_PARTIAL_PAYMENT,
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  deriveClassicAddressFromEd25519Pub,
} = require('../src/chains/tx-codecs');
const { serializeSegWitTx, parseRawBitcoinTx, buildTaprootVaultScriptPubKey } = require('../src/chains/bitcoin-taproot');
const { assessQuorumTrust, extractSubnetPrefix } = require('../src/bridge/quorum-guard');
const { computeSrcCodeHash, verifySealedCodeHash } = require('../src/bridge/mesh-bridge');
const { generateTraderIdentity, signSuperDexAction } = require('../sdk/superdex-client');
const { retireMasterKey } = require('../deploy/local/retire-master');
const { retireOperatorXahauVault } = require('../deploy/mainnet/spinup-evernode');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);
const MAINNET_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
);

describe('Red-Team Cybersecurity Audit Regression Suite (All 10 Audit Vectors)', () => {
  it('Vector #1 (Oracle Poisoning Eliminated): swap pricing ignores external inputs and depends solely on committed liquidity', () => {
    const state = createInitialState(BASE_CONFIG);
    creditBalance(state, 'lp', 'BTC', 1_000_000_000n);
    creditBalance(state, 'lp', 'XRP', 400_000_000_000n);
    addLiquidity(state, { owner: 'lp', pair: 'BTC/XRP', baseAmount: 1_000_000_000n, quoteAmount: 400_000_000_000n });
    creditBalance(state, 'user', 'BTC', 10_000_000n);

    // Passing any external fake rate observation has ZERO effect on swap pricing
    const res = processRound(state, BASE_CONFIG, {
      lclSeqNo: 1,
      timestampMs: 1_765_000_000_000,
      observations: [{ type: 'external_rate', pair: 'BTC/XRP', rate: '999999999999' }],
      userInputs: [{ action: 'swap', trader: 'user', inputAsset: 'BTC', outputAsset: 'XRP', amountIn: '10000000' }],
    });
    const ev = res.outputs.find((o) => o.type === 'swap_executed');
    assert.ok(ev && ev.ok);
    // 0.1 BTC against 10 BTC / 400,000 XRP pool must yield ~3,914 XRP (NOT 999 billion!)
    const xrpOut = BigInt(ev.amountOut);
    assert.ok(xrpOut > 3_800_000_000n && xrpOut < 4_000_000_000n, `Unexpected manipulated output: ${xrpOut}`);
  });

  it('Vector #2 (FROST Blame Quarantine): blamed signer enters consensus quarantine automatically', () => {
    const state = createInitialState(BASE_CONFIG);
    const res = processRound(state, BASE_CONFIG, {
      lclSeqNo: 10,
      timestampMs: 1_765_000_000_000,
      frostBlamedNodes: [{ id: '0000000000000000000000000000000000000000000000000000000000000001', reason: 'invalid_share' }],
    });
    const q = res.outputs.find((o) => o.type === 'signer_quarantined');
    assert.ok(q);
    assert.equal(res.state.quarantinedUntilRound['0000000000000000000000000000000000000000000000000000000000000001'], 60);
  });

  it('Vector #3 (Zero HTTP Bootstrap / Signing Oracles + Sealed Code Hash): zero HTTP servers in src/ and tampered code rejected', () => {
    const srcDir = path.join(__dirname, '..', 'src');
    const jsFiles = [];
    function walk(dir) {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, ent.name);
        if (ent.isDirectory()) walk(p);
        else if (ent.name.endsWith('.js')) jsFiles.push(p);
      }
    }
    walk(srcDir);
    for (const file of jsFiles) {
      const content = fs.readFileSync(file, 'utf8');
      assert.equal(content.includes('http.createServer'), false, `Forbidden HTTP server in ${file}`);
      assert.equal(content.includes('net.createServer'), false, `Forbidden TCP listener in ${file}`);
      assert.equal(content.includes('/mesh/bootstrap'), false, `Forbidden bootstrap backdoor in ${file}`);
      assert.equal(content.includes('/mesh/sign-'), false, `Forbidden signing oracle in ${file}`);
    }

    const realHash = computeSrcCodeHash(srcDir);
    assert.equal(verifySealedCodeHash(srcDir, realHash), realHash);
    assert.throws(() => verifySealedCodeHash(srcDir, 'deadbeef'.repeat(8)), /Sealed code hash mismatch/);
  });

  it('Vector #4 (Bounded Replay Maps & Signed Nonce Replay Rejection): blocks replayed user nonces without unbounded RAM growth', () => {
    const cfg = { ...BASE_CONFIG, maxProcessedNonces: 3, requireUserSignatures: true };
    let state = createInitialState(cfg);
    const priv = crypto.randomBytes(32);
    const pubHex = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
    const aliceTrader = `sdex_${pubHex.slice(0, 16)}`;
    creditBalance(state, aliceTrader, 'XRP', 100_000_000n);

    function signAction(obj) {
      const unsigned = { ...obj, publicKeyHex: pubHex };
      const sig = Buffer.from(ed25519.sign(Buffer.from(canonicalStringify(unsigned), 'utf8'), priv)).toString('hex');
      return { ...unsigned, signatureHex: sig };
    }

    const action1 = signAction({ action: 'cancel_order', trader: aliceTrader, pair: 'BTC/XRP', orderId: 'ord-999', nonce: 1 });
    state = processRound(state, cfg, { lclSeqNo: 1, timestampMs: 1000, userInputs: [action1] }).state;

    // Replaying exact same signed nonce=1 MUST be rejected
    const replayRes = processRound(state, cfg, { lclSeqNo: 2, timestampMs: 2000, userInputs: [action1] });
    assert.equal(replayRes.outputs[0].type, 'action_rejected');
    assert.equal(replayRes.outputs[0].error, 'replayed_or_stale_nonce');

    // Submit 5 sequential nonces and verify processedNonces stays strictly bounded at maxProcessedNonces=3
    state = replayRes.state;
    for (let n = 2; n <= 6; n++) {
      const act = signAction({ action: 'cancel_order', trader: aliceTrader, pair: 'BTC/XRP', orderId: 'ord-999', nonce: n });
      state = processRound(state, cfg, { lclSeqNo: n + 1, timestampMs: n * 1000, userInputs: [act] }).state;
    }
    assert.equal(state.processedNonces.length, 3, 'Replay map must stay strictly bounded');
  });

  it('Vector #5 (BigInt Atomic Parsing > MAX_SAFE_INTEGER + Contract-Enforced BTC Confirmations & Post-Conf Pricing)', () => {
    // 100,000,000.00000001 coins = 10,000,000,000,000,001 atomic units > Number.MAX_SAFE_INTEGER (9,007,199,254,740,991)
    const hugeAmount = 10_000_000_000_000_001n;
    const spk = buildTaprootVaultScriptPubKey(crypto.randomBytes(32));
    const tx = serializeSegWitTx({
      version: 2,
      inputs: [{ txid: crypto.randomBytes(32).toString('hex'), vout: 0, witness: [crypto.randomBytes(64)] }],
      outputs: [{ valueSats: hugeAmount, scriptPubKey: spk }],
    });
    const parsed = parseRawBitcoinTx(tx.rawHex);
    assert.equal(parsed.outputs[0].valueSats, hugeAmount, 'Exact BigInt uint64LE precision preserved beyond 2^53');

    // Caller tries to spoof `minConfirmations: 1` on a 0.5 BTC deposit -> MUST be held until contract's 3 confirmations!
    let state = createInitialState(BASE_CONFIG, { vaultScriptPubKeyHex: spk.toString('hex') });
    const r1 = processRound(state, BASE_CONFIG, {
      lclSeqNo: 1,
      timestampMs: 1000,
      observations: [{
        type: 'l1_deposit',
        chain: 'BTC',
        asset: 'BTC',
        txid: parsed.txid,
        vout: 0,
        amountAtomic: '50000000',
        confirmations: 1,
        minConfirmations: 1, // malicious caller spoof — ignored!
        memo: 'SDEX1:CREDIT:alice',
        scriptPubKeyHex: spk.toString('hex'),
      }],
    });
    assert.equal(getBalance(r1.state, 'alice', 'BTC'), 0n, 'Must NOT credit 1-conf BTC deposit');
    assert.equal(r1.outputs[0].type, 'deposit_pending_confirmations');
    assert.equal(r1.outputs[0].requiredConfirmations, 3);

    // At 3 confirmations, deposit is accepted cleanly
    const r2 = processRound(r1.state, BASE_CONFIG, {
      lclSeqNo: 2,
      timestampMs: 2000,
      observations: [{
        type: 'l1_deposit',
        chain: 'BTC',
        asset: 'BTC',
        txid: parsed.txid,
        vout: 0,
        amountAtomic: '50000000',
        confirmations: 3,
        memo: 'SDEX1:CREDIT:alice',
        scriptPubKeyHex: spk.toString('hex'),
      }],
    });
    assert.equal(getBalance(r2.state, 'alice', 'BTC'), 50_000_000n);
  });

  it('Vector #6 (tfPartialPayment + PascalCase DeliveredAmount Spoofing Defense)', () => {
    const baseTx = {
      TransactionType: 'Payment',
      Flags: TF_PARTIAL_PAYMENT,
      Amount: '1000000000000', // Attacker claims 1,000,000 XAH in tx.Amount!
    };

    // Missing DeliveredAmount on tfPartialPayment -> MUST reject (null)!
    assert.equal(extractDeliveredAmount(baseTx, { TransactionResult: 'tesSUCCESS' }), null);

    // 'unavailable' DeliveredAmount -> MUST reject (null)!
    assert.equal(
      extractDeliveredAmount(baseTx, { TransactionResult: 'tesSUCCESS', delivered_amount: 'unavailable' }),
      null
    );

    // PascalCase `meta.DeliveredAmount` (binary-decoded XRPL metadata) -> MUST credit ONLY 1 drop, NOT 1,000,000 XAH!
    const exact = extractDeliveredAmount(baseTx, {
      TransactionResult: 'tesSUCCESS',
      DeliveredAmount: '1',
    });
    assert.ok(exact);
    assert.equal(exact.atomic, 1n);
    assert.equal(exact.isPartialPayment, true);
  });

  it('Vector #7 (maxVaultTvl Cap, 20%/hr Outflow Circuit Breaker, IPv4-Mapped IPv6 / ASN Quorum Guard & Hardened hp.cfg)', () => {
    // 7a. Hard maxVaultTvl auto-refund
    const cfg = {
      ...BASE_CONFIG,
      assets: {
        ...BASE_CONFIG.assets,
        XRP: { chain: 'XRP', decimals: 6, maxVaultTvl: '100000000', minFreeOutflowAtomic: '1000000' },
      },
      maxHourlyOutflowBps: 2000, // 20%/hr max outflow
    };
    let state = createInitialState(cfg);
    // Deposit 80 XRP (within 100 XRP cap)
    let res = processRound(state, cfg, {
      lclSeqNo: 1,
      timestampMs: 1_000_000,
      observations: [{
        type: 'l1_deposit', chain: 'XRP', asset: 'XRP', txid: 'TX1', vout: 0,
        amountAtomic: '80000000', confirmations: 1, senderAddr: 'rAlice', memo: 'SDEX1:CREDIT:alice',
      }],
    });
    state = res.state;
    assert.equal(getBalance(state, 'alice', 'XRP'), 80_000_000n);

    // Deposit 50 more XRP (pushes TVL to 130 > 100 XRP cap) -> auto-refunded!
    res = processRound(state, cfg, {
      lclSeqNo: 2,
      timestampMs: 1_002_000,
      observations: [{
        type: 'l1_deposit', chain: 'XRP', asset: 'XRP', txid: 'TX2', vout: 0,
        amountAtomic: '50000000', confirmations: 1, senderAddr: 'rBob', memo: 'SDEX1:CREDIT:bob',
      }],
    });
    state = res.state;
    assert.equal(getBalance(state, 'bob', 'XRP'), 0n);
    assert.equal(res.outputs[0].type, 'deposit_refunded');
    assert.equal(res.outputs[0].reason, 'max_vault_tvl_exceeded');
    assert.equal(res.intents[0].destAddr, 'rBob');

    // 7b. 20%/hr hourly outflow velocity circuit breaker (20% of 80 XRP = 16 XRP/hr max)
    // Attempt to withdraw 40 XRP immediately -> queued in delayedWithdrawals!
    res = processRound(state, cfg, {
      lclSeqNo: 3,
      timestampMs: 1_004_000,
      userInputs: [{ action: 'withdraw', trader: 'alice', asset: 'XRP', destChain: 'XRP', destAddr: 'rAlice', amount: '40000000' }],
    });
    assert.equal(res.intents.length, 0, '40 XRP drain (50% TVL) must be halted by 20%/hr circuit breaker');
    assert.equal(res.state.delayedWithdrawals.length, 1);
    assert.equal(res.outputs.some((o) => o.type === 'circuit_breaker_queued'), true);

    // 7c. Quorum Sybil Guard: IPv4-mapped IPv6 bypass, single-ASN concentration, and unsynced learner staging
    assert.equal(extractSubnetPrefix('::ffff:203.0.113.5'), 'v4:203.0/16');
    assert.equal(extractSubnetPrefix('::ffff:cb00:7105'), 'v4:203.0/16');

    const sybilPeers = [
      { pubKeyHex: 'p1', ip: '203.0.113.1', asn: 'AS13335', domain: 'a.host1.io', daemonSynced: true },
      { pubKeyHex: 'p2', ip: '::ffff:203.0.113.2', asn: 'AS13335', domain: 'b.host2.io', daemonSynced: true },
      { pubKeyHex: 'p3', ip: '::ffff:cb00:7103', asn: 'AS13335', domain: 'c.host3.io', daemonSynced: true }, // 3rd peer on SAME /16 + SAME ASN!
      { pubKeyHex: 'p4', ip: '198.51.100.4', asn: 'AS24940', domain: 'd.host4.io', daemonSynced: true },
      { pubKeyHex: 'p5', ip: '192.0.2.5', asn: 'AS16276', domain: 'e.host5.io', daemonSynced: true },
      { pubKeyHex: 'p6', ip: '2001:db8:1::1', asn: 'AS16509', domain: 'f.host6.io', daemonSynced: false }, // unsynced Nomad learner!
    ];
    const trust = assessQuorumTrust(sybilPeers, { quorumThreshold: 5, maxPerSubnet: 2, maxPerAsn: 2 });
    assert.equal(trust.trusted, false);
    assert.equal(trust.learners.length, 1);
    assert.equal(trust.learners[0].pubKeyHex, 'p6');
    assert.ok(trust.violations.some((v) => v.code === 'subnet_concentration'));
    assert.ok(trust.violations.some((v) => v.code === 'asn_concentration'));

    // 7d. Verify hp.cfg.override satisfies hpcore/src/conf.cpp invariants
    const hpCfg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'config', 'hp.cfg.override'), 'utf8'));
    assert.equal(hpCfg.contract.npl.mode, 'private');
    assert.equal(hpCfg.contract.consensus.mode, 'private');
    assert.equal(hpCfg.mesh.msg_forwarding, false);
    assert.equal(hpCfg.mesh.peer_discovery.enabled, false);
    assert.ok(hpCfg.mesh.max_connections > 0);
    assert.ok(hpCfg.mesh.max_known_connections > 0 && hpCfg.mesh.max_known_connections < hpCfg.mesh.max_connections);
    assert.ok(hpCfg.mesh.max_bad_msgsigs_per_min > 0);
  });

  it('Vector #8 (Cross-Trader Withdrawal & Impersonation Blocked): enforces publicKeyHex/HotPocket-to-trader cryptographic binding and mainnet requireUserSignatures', () => {
    assert.equal(MAINNET_CONFIG.requireUserSignatures, true, 'Mainnet config must enforce requireUserSignatures=true');

    const victim = generateTraderIdentity();
    const attacker = generateTraderIdentity();
    assert.equal(doesPubKeyOwnTrader(victim.publicKeyHex, victim.traderId), true);
    assert.equal(doesPubKeyOwnTrader(attacker.publicKeyHex, victim.traderId), false);

    let state = createInitialState(MAINNET_CONFIG);
    creditBalance(state, victim.traderId, 'EVR', 1_000_000_000n);
    adjustVaultTotal(state, 'EVR', 1_000_000_000n);

    // 8a. Attacker signs a valid Ed25519 withdrawal using attacker's keypair while claiming victim's traderId
    const crossTraderSignedWithdraw = signSuperDexAction(
      {
        action: 'withdraw',
        trader: victim.traderId,
        nonce: 1,
        asset: 'EVR',
        destChain: 'XAH',
        destAddr: 'rAttackerDest111111111111111111111',
        amount: '500000000',
      },
      attacker.secretKeyHex
    );
    const rCross = processRound(state, MAINNET_CONFIG, {
      lclSeqNo: 1,
      timestampMs: 1_765_000_001_000,
      userInputs: [crossTraderSignedWithdraw],
    });
    assert.equal(rCross.outputs[0].type, 'action_rejected');
    assert.equal(rCross.outputs[0].error, 'trader_pubkey_mismatch');
    assert.equal(rCross.intents.length, 0, 'Cross-trader withdrawal must emit zero payout intents');
    assert.equal(getBalance(rCross.state, victim.traderId, 'EVR'), 1_000_000_000n);

    // 8b. Unsigned withdrawal against MAINNET_CONFIG MUST be rejected
    const rUnsigned = processRound(rCross.state, MAINNET_CONFIG, {
      lclSeqNo: 2,
      timestampMs: 1_765_000_002_000,
      userInputs: [{
        action: 'withdraw',
        trader: victim.traderId,
        nonce: 1,
        asset: 'EVR',
        destChain: 'XAH',
        destAddr: 'rAttackerDest111111111111111111111',
        amount: '500000000',
      }],
    });
    assert.equal(rUnsigned.outputs[0].type, 'action_rejected');
    assert.equal(rUnsigned.outputs[0].error, 'missing_user_signature');
    assert.equal(rUnsigned.intents.length, 0);

    // 8c. Even with requireUserSignatures=false, a HotPocket transport-authenticated session CANNOT impersonate another trader
    const rHpSpoof = processRound(rUnsigned.state, { ...BASE_CONFIG, requireUserSignatures: false }, {
      lclSeqNo: 3,
      timestampMs: 1_765_000_003_000,
      userInputs: [{
        action: 'withdraw',
        trader: victim.traderId,
        asset: 'EVR',
        destChain: 'XAH',
        destAddr: 'rAttackerDest111111111111111111111',
        amount: '500000000',
        _hpAuthenticated: true,
        _hpUserPubKey: `ed${attacker.publicKeyHex}`,
      }],
    });
    assert.equal(rHpSpoof.outputs[0].type, 'action_rejected');
    assert.equal(rHpSpoof.outputs[0].error, 'trader_pubkey_mismatch');
    assert.equal(rHpSpoof.intents.length, 0);
    assert.equal(getBalance(rHpSpoof.state, victim.traderId, 'EVR'), 1_000_000_000n);

    // 8d. Victim's own validly signed withdrawal succeeds cleanly
    const victimWithdraw = signSuperDexAction(
      {
        action: 'withdraw',
        trader: victim.traderId,
        nonce: 1,
        asset: 'EVR',
        destChain: 'XAH',
        destAddr: 'rVictimDest11111111111111111111111',
        amount: '50000000',
      },
      victim.secretKeyHex
    );
    const rOwn = processRound(rHpSpoof.state, MAINNET_CONFIG, {
      lclSeqNo: 4,
      timestampMs: 1_765_000_004_000,
      userInputs: [victimWithdraw],
    });
    assert.equal(rOwn.outputs.some((o) => o.type === 'withdrawal_emitted'), true);
    assert.equal(rOwn.intents.length, 1);
    assert.equal(rOwn.intents[0].destAddr, 'rVictimDest11111111111111111111111');
    assert.equal(getBalance(rOwn.state, victim.traderId, 'EVR'), 950_000_000n);
  });

  it('Vector #9 (Nonce Griefing Blocked): verifies cryptographic auth BEFORE mutating userNonces or processedNonces', () => {
    const victim = generateTraderIdentity();
    const attacker = generateTraderIdentity();

    let state = createInitialState(MAINNET_CONFIG);
    creditBalance(state, victim.traderId, 'EVR', 200_000_000n);
    adjustVaultTotal(state, 'EVR', 200_000_000n);

    // Attacker sends 3 MAX_SAFE_INTEGER nonce griefing attempts (bad sig, missing sig, wrong-key valid sig)
    const griefInvalidSig = {
      action: 'withdraw',
      trader: victim.traderId,
      nonce: Number.MAX_SAFE_INTEGER,
      asset: 'EVR',
      destChain: 'XAH',
      destAddr: 'rAttackerDest111111111111111111111',
      amount: '1000000',
      publicKeyHex: victim.publicKeyHex,
      signatureHex: '00'.repeat(64),
    };
    const griefUnsigned = {
      action: 'cancel_order',
      trader: victim.traderId,
      nonce: Number.MAX_SAFE_INTEGER,
      pair: 'EVR/XAH',
      orderId: 'ord-1',
    };
    const griefWrongKey = signSuperDexAction(
      {
        action: 'cancel_order',
        trader: victim.traderId,
        nonce: Number.MAX_SAFE_INTEGER,
        pair: 'EVR/XAH',
        orderId: 'ord-1',
      },
      attacker.secretKeyHex
    );

    const rGrief = processRound(state, MAINNET_CONFIG, {
      lclSeqNo: 1,
      timestampMs: 1_765_000_010_000,
      userInputs: [griefInvalidSig, griefUnsigned, griefWrongKey],
    });
    assert.deepEqual(
      rGrief.outputs.map((o) => o.error),
      ['invalid_user_signature', 'missing_user_signature', 'trader_pubkey_mismatch']
    );
    assert.equal(rGrief.state.userNonces[victim.traderId], undefined, 'Failed auth MUST NOT mutate state.userNonces');
    assert.equal(rGrief.state.processedNonces.length, 0, 'Failed auth MUST NOT pollute state.processedNonces');

    // Victim's genuine signed action with nonce=1 MUST still succeed cleanly
    const legitAction = signSuperDexAction(
      {
        action: 'withdraw',
        trader: victim.traderId,
        nonce: 1,
        asset: 'EVR',
        destChain: 'XAH',
        destAddr: 'rVictimDest11111111111111111111111',
        amount: '10000000',
      },
      victim.secretKeyHex
    );
    const rLegit = processRound(rGrief.state, MAINNET_CONFIG, {
      lclSeqNo: 2,
      timestampMs: 1_765_000_012_000,
      userInputs: [legitAction],
    });
    assert.equal(rLegit.outputs.some((o) => o.type === 'withdrawal_emitted'), true);
    assert.equal(rLegit.state.userNonces[victim.traderId], 1);
    assert.equal(rLegit.state.processedNonces.length, 1);
  });

  it('Vector #10 (Mainnet Vault Master-Key Retirement): retireOperatorXahauVault passes valid retireMasterKey args, locks 7-of-10 SignerList + lsfDisableMaster, and fails closed', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-retire-xah-'));
    const vaultSeed = encodeXrplEd25519Seed(crypto.randomBytes(16));
    const vaultKp = deriveXrplKeypairFromSecret(vaultSeed);
    const signerAddrs = Array.from({ length: 10 }, () =>
      deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))))
    ).sort();
    const nodes = signerAddrs.map((_, idx) => ({ index: idx + 1, wsUrl: `wss://validator-${idx + 1}.test:26201` }));

    let seq = 100;
    let flags = 0;
    let signerLists = [];
    const submittedBlobs = [];

    const rpcServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}');
        const method = parsed.method;
        if (method === 'account_info') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            result: {
              status: 'success',
              account_data: {
                Account: vaultKp.account,
                Sequence: seq,
                Flags: flags,
              },
              signer_lists: signerLists,
            },
          }));
          return;
        }
        if (method === 'submit') {
          const blob = parsed.params?.[0]?.tx_blob;
          submittedBlobs.push(blob);
          if (submittedBlobs.length === 1) {
            // First tx: SignerListSet (7-of-10)
            signerLists = [{
              SignerQuorum: 7,
              SignerEntries: signerAddrs.map((a) => ({ SignerEntry: { Account: a, SignerWeight: 1 } })),
            }];
            seq += 1;
          } else {
            // Second tx: AccountSet asfDisableMaster -> sets lsfDisableMaster (0x00100000)
            flags |= 0x00100000;
            seq += 1;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            result: {
              status: 'success',
              engine_result: 'tesSUCCESS',
              tx_json: { hash: crypto.createHash('sha256').update(blob).digest('hex').toUpperCase() },
            },
          }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    await new Promise((resolve) => rpcServer.listen(0, '127.0.0.1', resolve));
    const rpcUrl = `http://127.0.0.1:${rpcServer.address().port}`;

    try {
      // 10a. Calling retireMasterKey with old broken keys (missing clusterNodes/masterSecret) MUST throw immediately
      await assert.rejects(
        () => retireMasterKey({
          chain: 'XAH',
          rpcUrl,
          networkId: 21337,
          vaultAddress: vaultKp.account,
          vaultSeed,
          signers: signerAddrs,
          quorum: 7,
        }),
        /clusterNodes/
      );

      // 10b. retireOperatorXahauVault wires exact retireMasterKey args, submits SignerListSet + asfDisableMaster, and writes proof JSON
      const mockQueryNodeStatus = async () => ({
        ok: true,
        vaultAddresses: { XAH: vaultKp.account },
        signerList: { quorum: 7, xrplSigners: signerAddrs },
      });

      const proof = await retireOperatorXahauVault({
        nodes,
        xahVaultAddr: vaultKp.account,
        vaultSeed,
        xahVaultFlags: 0,
        rpcUrl,
        networkId: 21337,
        outDir: tmpDir,
        pollIntervalMs: 10,
        queryNodeStatusFn: mockQueryNodeStatus,
        logger: () => {},
      });
      assert.equal(submittedBlobs.length, 2, 'Expected SignerListSet followed by asfDisableMaster');
      assert.equal(proof.lsfDisableMaster, true);
      assert.equal(proof.quorum, 7);
      assert.equal(proof.signers.length, 10);
      assert.equal(proof.liveNodesVerified, 10);
      assert.ok(fs.existsSync(path.join(tmpDir, 'retire-master.xah.proof.json')));

      // 10c. Fail-closed: if retireMasterKeyFn fails or does not verify lsfDisableMaster, retireOperatorXahauVault MUST reject
      await assert.rejects(
        () => retireOperatorXahauVault({
          nodes,
          xahVaultAddr: vaultKp.account,
          vaultSeed,
          xahVaultFlags: 0,
          rpcUrl,
          outDir: tmpDir,
          retireMasterKeyFn: async () => ({ lsfDisableMaster: false }),
          logger: () => {},
        }),
        /failed verification/
      );
    } finally {
      await new Promise((resolve) => rpcServer.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
