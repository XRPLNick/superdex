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
  encodeStellarPublicKey,
  buildXrplPayment,
  prepareXrplEd25519SingleSign,
  assembleXrplEd25519SingleSignedTx,
  verifyXrplSingleSig,
  buildStellarPaymentTx,
  computeStellarTxHash,
  attachStellarSignatures,
} = require('../src/chains/tx-codecs');
const { serializeSegWitTx, parseRawBitcoinTx, buildTaprootVaultScriptPubKey } = require('../src/chains/bitcoin-taproot');
const { assessQuorumTrust, extractSubnetPrefix } = require('../src/bridge/quorum-guard');
const { computeSrcCodeHash, verifySealedCodeHash } = require('../src/bridge/mesh-bridge');
const { ensureClusterFrostKeys } = require('../src/bridge/npl-bus');
const { runFrostDkg, runFrostSignSession } = require('../src/crypto/frost');
const { generateTraderIdentity, signSuperDexAction } = require('../sdk/superdex-client');
const { retireMasterKey, retireStellarMasterKey } = require('../deploy/local/retire-master');
const {
  retireOperatorXahauVault,
  retireAndVerifyAllApplicableVaults,
  rotateRetiredVaultBootstrapIfNeeded,
} = require('../deploy/mainnet/spinup-evernode');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);
const MAINNET_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
);

describe('Red-Team Cybersecurity Audit Regression Suite (All 11 Audit Vectors)', () => {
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
    const aliceAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x31))));
    const bobAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x32))));
    let state = createInitialState(cfg);
    // Deposit 80 XRP (within 100 XRP cap)
    let res = processRound(state, cfg, {
      lclSeqNo: 1,
      timestampMs: 1_000_000,
      observations: [{
        type: 'l1_deposit', chain: 'XRP', asset: 'XRP', txid: 'TX1', vout: 0,
        amountAtomic: '80000000', confirmations: 1, senderAddr: aliceAddr, memo: 'SDEX1:CREDIT:alice',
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
        amountAtomic: '50000000', confirmations: 1, senderAddr: bobAddr, memo: 'SDEX1:CREDIT:bob',
      }],
    });
    state = res.state;
    assert.equal(getBalance(state, 'bob', 'XRP'), 0n);
    assert.equal(res.outputs[0].type, 'deposit_refunded');
    assert.equal(res.outputs[0].reason, 'max_vault_tvl_exceeded');
    assert.equal(res.intents[0].destAddr, bobAddr);

    // 7b. 20%/hr hourly outflow velocity circuit breaker (20% of 80 XRP = 16 XRP/hr max)
    // Attempt to withdraw 40 XRP immediately -> queued in delayedWithdrawals!
    res = processRound(state, cfg, {
      lclSeqNo: 3,
      timestampMs: 1_004_000,
      userInputs: [{ action: 'withdraw', trader: 'alice', asset: 'XRP', destChain: 'XRP', destAddr: aliceAddr, amount: '40000000' }],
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
    const victimDestAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(victim.publicKeyHex, 'hex'));
    const attackerDestAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(attacker.publicKeyHex, 'hex'));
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
        destAddr: attackerDestAddr,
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
        destAddr: attackerDestAddr,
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
        destAddr: attackerDestAddr,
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
        destAddr: victimDestAddr,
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
    assert.equal(rOwn.intents[0].destAddr, victimDestAddr);
    assert.equal(getBalance(rOwn.state, victim.traderId, 'EVR'), 950_000_000n);
  });

  it('Vector #9 (Nonce Griefing Blocked): verifies cryptographic auth BEFORE mutating userNonces or processedNonces', () => {
    const victim = generateTraderIdentity();
    const attacker = generateTraderIdentity();
    const victimDestAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(victim.publicKeyHex, 'hex'));
    const attackerDestAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(attacker.publicKeyHex, 'hex'));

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
      destAddr: attackerDestAddr,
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
        destAddr: victimDestAddr,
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

  it('Vector #11 (Zero-Operator-Custody Across All 10 Vault Chains): enforces multi-chain master-key retirement, secret scrubbing, stale-SignerList rejection & born-masterless FROST XRP/XLM signing', async () => {
    // 11a. Mainnet config hard invariants
    assert.equal(MAINNET_CONFIG.zeroOperatorCustody, true, 'Mainnet config must enable zeroOperatorCustody');
    assert.equal(MAINNET_CONFIG.masterlessFrostVaults, true, 'Mainnet config must enable masterlessFrostVaults');
    assert.equal(MAINNET_CONFIG.recoveryPubXHex, null, 'Mainnet config must forbid single-key Taproot recoveryPubXHex');

    // 11b. Runtime ensureClusterFrostKeys MUST reject single-key recoveryPubXHex when zeroOperatorCustody=true
    await assert.rejects(
      () => ensureClusterFrostKeys({
        ctx: { lclSeqNo: 1 },
        broker: { members: ['a', 'b'] },
        keyDir: os.tmpdir(),
        config: {
          ...MAINNET_CONFIG,
          zeroOperatorCustody: true,
          recoveryPubXHex: '11'.repeat(32),
        },
      }),
      /zero_operator_custody_forbids_single_key_recovery_leaf/
    );

    // 11c. Real 7-of-10 ed25519_FROST DKG + born-masterless XRP & XLM threshold signing
    const dkg = runFrostDkg({ curve: 'ed25519', min: 7, max: 10 });
    const groupPubKey = Buffer.from(dkg.groupPubKey);
    const frostXrpAddr = deriveClassicAddressFromEd25519Pub(groupPubKey);
    const frostXlmAddr = encodeStellarPublicKey(groupPubKey);
    assert.match(frostXrpAddr, /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/);
    assert.match(frostXlmAddr, /^G[A-Z2-7]{55}$/);

    // Sign an XRPL Payment via 7-of-10 ed25519_FROST without any single master key
    const xrpTxFields = buildXrplPayment({
      account: frostXrpAddr,
      destination: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
      amount: '1500000',
      feeDrops: '50',
      sequence: 7,
      memoText: 'SDEX:FROST_XRP',
    });
    const xrpPrep = prepareXrplEd25519SingleSign(xrpTxFields, groupPubKey);
    const xrpFrostSig = runFrostSignSession({
      curve: 'ed25519',
      keyPackages: dkg.packages,
      message: xrpPrep.payload,
      lclSeqNo: 42,
    });
    assert.equal(xrpFrostSig.ok, true);
    const assembledXrp = assembleXrplEd25519SingleSignedTx(xrpTxFields, groupPubKey, xrpFrostSig.signature);
    assert.equal(verifyXrplSingleSig(assembledXrp.tx), true, 'Assembled 7-of-10 FROST XRPL tx must verify cleanly');
    assert.equal(assembledXrp.tx.SigningPubKey, `ED${groupPubKey.toString('hex').toUpperCase()}`);

    // Sign a Stellar Payment via 7-of-10 ed25519_FROST without any single master key
    const passphrase = 'Public Global Stellar Network ; September 2015';
    const xlmDest = encodeStellarPublicKey(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));
    const xlmTxXdr = buildStellarPaymentTx({
      source: frostXlmAddr,
      destination: xlmDest,
      amountStroops: 25_000_000n,
      feeStroops: 200,
      sequence: 12n,
      memoText: 'SDEX1',
    });
    const xlmTxHash = computeStellarTxHash(xlmTxXdr, passphrase);
    const xlmFrostSig = runFrostSignSession({
      curve: 'ed25519',
      keyPackages: dkg.packages,
      message: xlmTxHash,
      lclSeqNo: 43,
    });
    assert.equal(xlmFrostSig.ok, true);
    const xlmEnvelope = attachStellarSignatures(xlmTxXdr, [
      { hint: Buffer.from(groupPubKey.subarray(28, 32)), signature: xlmFrostSig.signature },
    ]);
    assert.ok(xlmEnvelope.length > xlmTxXdr.length + 64);
    assert.equal(ed25519.verify(xlmFrostSig.signature, xlmTxHash, groupPubKey), true, '7-of-10 FROST Stellar signature must verify cleanly');

    // 11d. Multi-chain retireAndVerifyAllApplicableVaults (Case A: XAH retired + $0 FROST XRP/XLM; Case B: XAH+XRP+XLM all retired; Case C: fail-closed tampering + stale SignerList)
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-vec11-'));
    const walletsPath = path.join(tmpDir, 'wallets.mainnet.json');

    const makeXrplKey = () => {
      const seed = encodeXrplEd25519Seed(crypto.randomBytes(16));
      const kp = deriveXrplKeypairFromSecret(seed);
      return { address: kp.account, seed, pubKeyHex: kp.signingPubKeyHex };
    };
    const makeStellarKey = () => {
      const priv = crypto.randomBytes(32);
      const pub = Buffer.from(ed25519.getPublicKey(priv));
      return { address: encodeStellarPublicKey(pub), privKeyHex: priv.toString('hex'), pubKeyHex: pub.toString('hex') };
    };

    const nodes = Array.from({ length: 10 }, (_, i) => ({ index: i + 1, wsUrl: `wss://validator-${i + 1}.example:30121` }));
    const xrplSigners = Array.from({ length: 10 }, () => deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))))).sort();
    const stellarSigners = Array.from({ length: 10 }, () => encodeStellarPublicKey(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))))).sort();
    const staleXrplSigners = Array.from({ length: 10 }, () => deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))))).sort();
    const staleStellarSigners = Array.from({ length: 10 }, () => encodeStellarPublicKey(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))))).sort();

    // Stateful mock XRPL/Xahau RPC server keyed by account
    const xrplAccounts = new Map();
    const xrplRpcServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}');
        const method = parsed.method;
        const p = parsed.params?.[0] || {};
        if (method === 'account_info') {
          const st = xrplAccounts.get(p.account) || { seq: 1, flags: 0, signerLists: [] };
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            result: {
              status: 'success',
              account_data: { Account: p.account, Sequence: st.seq, Flags: st.flags },
              signer_lists: st.signerLists,
            },
          }));
          return;
        }
        if (method === 'submit') {
          const blob = p.tx_blob || '';
          const acctKey = [...xrplAccounts.keys()].find((k) => xrplAccounts.get(k).pendingNext) || [...xrplAccounts.keys()][0];
          const st = xrplAccounts.get(acctKey);
          st.submits = (st.submits || 0) + 1;
          if (st.submits === 1) {
            st.signerLists = [{
              SignerQuorum: 7,
              SignerEntries: xrplSigners.map((a) => ({ SignerEntry: { Account: a, SignerWeight: 1 } })),
            }];
            st.seq += 1;
          } else {
            st.flags |= 0x00100000;
            st.seq += 1;
            st.pendingNext = false;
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

    // Stateful mock Stellar Horizon server keyed by account
    const stellarAccounts = new Map();
    const horizonServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        if (req.method === 'GET' && req.url.startsWith('/accounts/')) {
          const acctId = req.url.slice('/accounts/'.length).split('?')[0];
          const st = stellarAccounts.get(acctId);
          if (!st) {
            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ status: 404 }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(st));
          return;
        }
        if (req.method === 'POST' && req.url === '/transactions') {
          const acctId = [...stellarAccounts.keys()].find((k) => stellarAccounts.get(k)._pendingLock);
          const st = stellarAccounts.get(acctId);
          if (st) {
            st.sequence = (BigInt(st.sequence) + 1n).toString();
            st.thresholds = { low_threshold: 7, med_threshold: 7, high_threshold: 7 };
            st.signers = [
              { key: acctId, weight: 0 },
              ...stellarSigners.map((k) => ({ key: k, weight: 1 })),
            ];
            st._pendingLock = false;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ hash: crypto.createHash('sha256').update(body).digest('hex') }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
    });

    await new Promise((resolve) => xrplRpcServer.listen(0, '127.0.0.1', resolve));
    await new Promise((resolve) => horizonServer.listen(0, '127.0.0.1', resolve));
    const mockXrplUrl = `http://127.0.0.1:${xrplRpcServer.address().port}`;
    const mockHorizonUrl = `http://127.0.0.1:${horizonServer.address().port}`;

    try {
      const baseFrostVaults = {
        BTC: 'bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq23456',
        LTC: 'ltc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq23456',
        XMR: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
        ADA: 'addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzz3g9g5l9e',
        SOL: '11111111111111111111111111111111',
        ALGO: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ',
        NEAR: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      };

      // Case A: XAH funded MultiSign + $0 zero-prefund born-masterless FROST XRP & XLM
      const walletsA = {
        tenant: makeXrplKey(),
        trader: {
          XRP: makeXrplKey(),
          XLM: makeStellarKey(),
          BTC: { address: 'bc1poperator00000000000000000000000000000000000000000000000000', privKeyHex: '22'.repeat(32) },
        },
        vaultBootstrap: {
          XAH: makeXrplKey(),
          XRP: makeXrplKey(),
          XLM: makeStellarKey(),
        },
      };
      xrplAccounts.set(walletsA.vaultBootstrap.XAH.address, { seq: 1, flags: 0, signerLists: [], submits: 0, pendingNext: true });
      const vaultsA = {
        ...baseFrostVaults,
        XAH: walletsA.vaultBootstrap.XAH.address,
        XRP: frostXrpAddr,
        XLM: frostXlmAddr,
      };
      const statusesA = nodes.map(() => ({
        ok: true,
        vaultAddresses: vaultsA,
        signerList: { quorum: 7, xrplSigners, stellarSigners },
      }));

      const custodyA = await retireAndVerifyAllApplicableVaults({
        nodes,
        finalStatuses: statusesA,
        configuredVaultAccounts: { XAH: walletsA.vaultBootstrap.XAH.address },
        recoveryPubXHex: null,
        wallets: walletsA,
        walletsFilePath: walletsPath,
        xahRpcUrl: mockXrplUrl,
        xrpRpcUrl: mockXrplUrl,
        xlmHorizonUrl: mockHorizonUrl,
        xlmPassphrase: passphrase,
        targetClusterSize: 10,
        outDir: tmpDir,
        pollIntervalMs: 10,
        queryNodeStatusFn: async () => statusesA[0],
        logger: () => {},
      });
      assert.equal(custodyA.ok, true);
      assert.equal(custodyA.retiredProofs.XAH.lsfDisableMaster, true);
      assert.equal(custodyA.custodyModelByChain.XAH, 'multisig_master_retired');
      assert.equal(custodyA.custodyModelByChain.XRP, 'frost_dkg_masterless');
      assert.equal(custodyA.custodyModelByChain.XLM, 'frost_dkg_masterless');
      assert.equal(custodyA.custodyModelByChain.BTC, 'frost_dkg_masterless');
      assert.equal(walletsA.vaultBootstrap.XAH.seed, null, 'Retired XAH seed MUST be scrubbed in memory');
      assert.equal(walletsA.vaultBootstrap.XAH.masterKeyRetired, true);
      const persistedA = JSON.parse(fs.readFileSync(walletsPath, 'utf8'));
      assert.equal(persistedA.vaultBootstrap.XAH.seed, null, 'Retired XAH seed MUST be scrubbed on disk');

      // Rotating retired XAH bootstrap archives address (with zero secret) and generates fresh unretired wallet
      const rotA = rotateRetiredVaultBootstrapIfNeeded(walletsA, 'XAH', false, { walletsFilePath: walletsPath });
      assert.equal(rotA.rotated, true);
      assert.notEqual(walletsA.vaultBootstrap.XAH.address, rotA.previousAddress);
      assert.ok(walletsA.vaultBootstrap.XAH.seed);
      assert.equal(walletsA.archivedVaults[0].seed, undefined);

      // Case B: XAH + XRP + XLM all funded as MultiSign bootstrap vaults -> ALL THREE retired & scrubbed!
      const walletsB = {
        tenant: makeXrplKey(),
        trader: { XRP: makeXrplKey(), XLM: makeStellarKey() },
        vaultBootstrap: {
          XAH: makeXrplKey(),
          XRP: makeXrplKey(),
          XLM: makeStellarKey(),
        },
      };
      xrplAccounts.clear();
      xrplAccounts.set(walletsB.vaultBootstrap.XAH.address, { seq: 1, flags: 0, signerLists: [], submits: 0, pendingNext: true });
      xrplAccounts.set(walletsB.vaultBootstrap.XRP.address, { seq: 1, flags: 0, signerLists: [], submits: 0, pendingNext: true });
      stellarAccounts.set(walletsB.vaultBootstrap.XLM.address, {
        sequence: '100',
        thresholds: { low_threshold: 0, med_threshold: 0, high_threshold: 0 },
        signers: [{ key: walletsB.vaultBootstrap.XLM.address, weight: 1 }],
        _pendingLock: true,
      });

      const vaultsB = {
        ...baseFrostVaults,
        XAH: walletsB.vaultBootstrap.XAH.address,
        XRP: walletsB.vaultBootstrap.XRP.address,
        XLM: walletsB.vaultBootstrap.XLM.address,
      };
      const statusesB = nodes.map(() => ({
        ok: true,
        vaultAddresses: vaultsB,
        signerList: { quorum: 7, xrplSigners, stellarSigners },
      }));

      const custodyB = await retireAndVerifyAllApplicableVaults({
        nodes,
        finalStatuses: statusesB,
        configuredVaultAccounts: {
          XAH: walletsB.vaultBootstrap.XAH.address,
          XRP: walletsB.vaultBootstrap.XRP.address,
          XLM: walletsB.vaultBootstrap.XLM.address,
        },
        recoveryPubXHex: null,
        wallets: walletsB,
        walletsFilePath: walletsPath,
        xahRpcUrl: mockXrplUrl,
        xrpRpcUrl: mockXrplUrl,
        xlmHorizonUrl: mockHorizonUrl,
        xlmPassphrase: passphrase,
        targetClusterSize: 10,
        outDir: tmpDir,
        pollIntervalMs: 10,
        queryNodeStatusFn: async () => statusesB[0],
        logger: () => {},
      });
      assert.equal(custodyB.retiredProofs.XAH.lsfDisableMaster, true);
      assert.equal(custodyB.retiredProofs.XRP.lsfDisableMaster, true);
      assert.equal(custodyB.retiredProofs.XLM.masterWeightAfter, 0);
      assert.equal(walletsB.vaultBootstrap.XAH.seed, null);
      assert.equal(walletsB.vaultBootstrap.XRP.seed, null);
      assert.equal(walletsB.vaultBootstrap.XLM.privKeyHex, null);
      assert.ok(fs.existsSync(path.join(tmpDir, 'retire-master.xah.proof.json')));
      assert.ok(fs.existsSync(path.join(tmpDir, 'retire-master.xrp.proof.json')));
      assert.ok(fs.existsSync(path.join(tmpDir, 'retire-master.xlm.proof.json')));

      // Case C1: Non-null single-key Taproot recoveryPubXHex MUST be rejected fail-closed
      await assert.rejects(
        () => retireAndVerifyAllApplicableVaults({
          nodes,
          finalStatuses: statusesA,
          configuredVaultAccounts: {},
          recoveryPubXHex: 'aa'.repeat(32),
          wallets: walletsA,
          targetClusterSize: 10,
          logger: () => {},
        }),
        /Zero-operator-custody violation.*recoveryPubXHex/
      );

      // Case C2: Unretired single-key bootstrap address exposed in cluster vaultAddresses MUST be rejected fail-closed
      const unretiredBootstrapWallets = {
        tenant: makeXrplKey(),
        trader: { XRP: makeXrplKey(), XLM: makeStellarKey() },
        vaultBootstrap: { XAH: makeXrplKey(), XRP: makeXrplKey(), XLM: makeStellarKey() },
      };
      const leakedStatuses = nodes.map(() => ({
        ok: true,
        vaultAddresses: {
          ...baseFrostVaults,
          XAH: frostXrpAddr,
          XRP: unretiredBootstrapWallets.vaultBootstrap.XRP.address, // LEAKED unretired single-key address!
          XLM: frostXlmAddr,
        },
        signerList: { quorum: 7, xrplSigners, stellarSigners },
      }));
      await assert.rejects(
        () => retireAndVerifyAllApplicableVaults({
          nodes,
          finalStatuses: leakedStatuses,
          configuredVaultAccounts: {},
          recoveryPubXHex: null,
          wallets: unretiredBootstrapWallets,
          targetClusterSize: 10,
          logger: () => {},
        }),
        /Zero-operator-custody violation on XRP vault/
      );

      // Case C3: Stale SignerList on already-disabled XRP vault MUST throw in retireMasterKey (never silently return alreadyDisabled)
      const staleXrpVault = makeXrplKey();
      xrplAccounts.set(staleXrpVault.address, {
        seq: 5,
        flags: 0x00100000, // already disabled, but under STALE signers!
        signerLists: [{
          SignerQuorum: 7,
          SignerEntries: staleXrplSigners.map((a) => ({ SignerEntry: { Account: a, SignerWeight: 1 } })),
        }],
      });
      await assert.rejects(
        () => retireMasterKey({
          clusterNodes: nodes,
          chain: 'XRP',
          rpcUrl: mockXrplUrl,
          masterSecret: staleXrpVault.seed,
          expectedVaultAccount: staleXrpVault.address,
          pollIntervalMs: 10,
          queryNodeStatusFn: async () => ({
            ok: true,
            vaultAddresses: { XRP: staleXrpVault.address },
            signerList: { quorum: 7, xrplSigners },
          }),
          logger: () => {},
        }),
        /stale SignerList/
      );

      // Case C4: Stale signer set on already-disabled Stellar vault MUST throw in retireStellarMasterKey
      const staleXlmVault = makeStellarKey();
      stellarAccounts.set(staleXlmVault.address, {
        sequence: '200',
        thresholds: { low_threshold: 7, med_threshold: 7, high_threshold: 7 },
        signers: [
          { key: staleXlmVault.address, weight: 0 },
          ...staleStellarSigners.map((k) => ({ key: k, weight: 1 })),
        ],
      });
      await assert.rejects(
        () => retireStellarMasterKey({
          clusterNodes: nodes,
          horizonUrl: mockHorizonUrl,
          masterPrivKeyHex: staleXlmVault.privKeyHex,
          expectedVaultAccount: staleXlmVault.address,
          networkPassphrase: passphrase,
          pollIntervalMs: 10,
          queryNodeStatusFn: async () => ({
            ok: true,
            vaultAddresses: { XLM: staleXlmVault.address },
            signerList: { quorum: 7, stellarSigners },
          }),
          logger: () => {},
        }),
        /stale signer set/
      );

      // Case C5: tecINSUFFICIENT_RESERVE MUST fail immediately in retireMasterKey (never falsely succeed via open-ledger tx lookup)
      const lowReserveVault = makeXrplKey();
      const tecServer = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => {
          const parsed = JSON.parse(body || '{}');
          if (parsed.method === 'account_info') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              result: {
                status: 'success',
                account_data: { Account: lowReserveVault.address, Sequence: 1, Flags: 0 },
                signer_lists: [],
              },
            }));
            return;
          }
          if (parsed.method === 'submit') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              result: {
                status: 'success',
                engine_result: 'tecINSUFFICIENT_RESERVE',
                engine_result_message: 'Insufficient reserve to add signer list.',
                tx_json: { hash: 'AA'.repeat(32) },
              },
            }));
            return;
          }
          if (parsed.method === 'tx') {
            // Simulate open-ledger fee-claim tx appearing with Account set and validated=false
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              result: {
                status: 'success',
                Account: lowReserveVault.address,
                validated: false,
              },
            }));
            return;
          }
          res.writeHead(404);
          res.end('{}');
        });
      });
      await new Promise((resolve) => tecServer.listen(0, '127.0.0.1', resolve));
      const tecRpcUrl = `http://127.0.0.1:${tecServer.address().port}`;
      try {
        const t0 = Date.now();
        await assert.rejects(
          () => retireMasterKey({
            clusterNodes: nodes,
            chain: 'XAH',
            rpcUrl: tecRpcUrl,
            masterSecret: lowReserveVault.seed,
            expectedVaultAccount: lowReserveVault.address,
            networkId: 21337,
            pollIntervalMs: 10,
            queryNodeStatusFn: async () => ({
              ok: true,
              vaultAddresses: { XAH: lowReserveVault.address },
              signerList: { quorum: 7, xrplSigners },
            }),
            logger: () => {},
          }),
          /tecINSUFFICIENT_RESERVE/
        );
        assert.ok(Date.now() - t0 < 5000, 'tecINSUFFICIENT_RESERVE must fail immediately instead of timing out');
      } finally {
        await new Promise((resolve) => tecServer.close(resolve));
      }
    } finally {
      await new Promise((resolve) => xrplRpcServer.close(resolve));
      await new Promise((resolve) => horizonServer.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
