'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { schnorr } = require('@noble/curves/secp256k1.js');

const { SuperDexClusterSim } = require('../sim/cluster-sim');
const { priceFromHumanDecimal } = require('../src/core/amounts');
const { taprootAddressFromOutputPubX } = require('../src/chains/bitcoin-taproot');
const {
  deriveClassicAddressFromEd25519Pub,
  signPayChannelClaim,
  encodeStellarPublicKey,
} = require('../src/chains/tx-codecs');

function makeWallet(label) {
  const edPriv = crypto.randomBytes(32);
  const edPub = Buffer.from(ed25519.getPublicKey(edPriv));
  const btcPriv = crypto.randomBytes(32);
  const btcPubX = Buffer.from(schnorr.getPublicKey(btcPriv));
  return {
    label,
    edPriv,
    edPubHex: edPub.toString('hex'),
    xrplAddr: deriveClassicAddressFromEd25519Pub(edPub),
    xlmAddr: encodeStellarPublicKey(edPub),
    btcAddr: taprootAddressFromOutputPubX(btcPubX, 'mainnet'),
  };
}

describe('End-to-End 5-of-7 BFT SuperDex Cluster Lifecycle', () => {
  it('runs PayChannel funding, BTC<->XRP & XAH<->XLM native swaps, rejects 2/7 fake votes, renews EVR lease, and sweeps BTC UTXOs on Heir succession', () => {
    const cluster = new SuperDexClusterSim({ maxHourlyOutflowBps: 5000 });
    assert.equal(cluster.taprootScriptPathVerified, true);
    assert.equal(cluster.quorumAssessment.trusted, true);

    const mm = makeWallet('mm');
    const alice = makeWallet('alice');
    const carol = makeWallet('carol');
    const heir = makeWallet('heir-v2');

    // 1. Register PayChannel + deposit BTC, XRP, XLM, EVR
    const channelIdHex = crypto.randomBytes(32).toString('hex');
    cluster.queueObservation({
      type: 'paychannel_state',
      channelIdHex,
      chain: 'XAH',
      asset: 'XAH',
      trader: mm.label,
      account: mm.xrplAddr,
      publicKeyHex: mm.edPubHex,
      capacityAtomic: '100000000000',
    });

    cluster.submitBtcDeposit({
      amountSats: 1_200_000_000n, // 12 BTC
      memo: `SDEX1:CREDIT:${mm.label}`,
      senderAddr: mm.btcAddr,
      confirmationsToMine: 6,
    });
    cluster.submitXrplDeposit({
      chain: 'XRP',
      tx: {
        TransactionType: 'Payment',
        Account: mm.xrplAddr,
        Destination: cluster.xrpVaultAccount,
        Amount: '500000000000',
        hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
        Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mm.label}`).toString('hex') } }],
      },
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '500000000000' },
    });
    cluster.submitStellarDeposit({
      txHash: crypto.randomBytes(32).toString('hex'),
      sourceAccount: mm.xlmAddr,
      asset: 'XLM',
      amountStroops: 5_000_000_000_000n, // 500,000 XLM
      memo: `SDEX1:CREDIT:${mm.label}`,
    });
    cluster.submitXrplDeposit({
      chain: 'XAH',
      tx: {
        TransactionType: 'Payment',
        Account: mm.xrplAddr,
        Destination: cluster.xahVaultAccount,
        Amount: { value: '500.000000', currency: 'EVR', issuer: cluster.config.assets.EVR.issuer },
        hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
        Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mm.label}`).toString('hex') } }],
      },
      meta: {
        TransactionResult: 'tesSUCCESS',
        DeliveredAmount: { value: '500.000000', currency: 'EVR', issuer: cluster.config.assets.EVR.issuer },
      },
    });

    // Inject 2 Byzantine nodes voting a FAKE 999 BTC deposit (minority 2/7 MUST be rejected by BFT NPL tally!)
    cluster.injectByzantineObservations([5, 6], [{
      type: 'l1_deposit',
      chain: 'BTC',
      asset: 'BTC',
      txid: 'f'.repeat(64),
      vout: 0,
      amountAtomic: '99900000000',
      confirmations: 10,
      memo: 'SDEX1:CREDIT:attacker',
      scriptPubKeyHex: cluster.btcVaultScriptPubKeyHex,
    }]);

    const r1 = cluster.stepRound();
    assert.equal(r1.rejectedObservations.length, 1, '2/7 Byzantine fake deposit must be rejected');
    assert.equal(cluster.state.balances.attacker, undefined, 'Attacker must receive 0 balance');

    // 2. MM funds via PayChannel, adds liquidity on BTC/XRP, XAH/XLM, EVR/XAH, and places CLOB bid
    const claimSig = signPayChannelClaim(channelIdHex, 60_000_000_000n, mm.edPriv);
    const r2 = cluster.stepRound({
      userInputs: [
        {
          action: 'fund_via_paychannel',
          trader: mm.label,
          channelIdHex,
          amountDrops: '60000000000',
          claimSignatureHex: claimSig,
        },
        { action: 'add_liquidity', trader: mm.label, pair: 'BTC/XRP', baseAmount: '1000000000', quoteAmount: '400000000000' },
        { action: 'add_liquidity', trader: mm.label, pair: 'XAH/XLM', baseAmount: '20000000000', quoteAmount: '2000000000000' },
        { action: 'add_liquidity', trader: mm.label, pair: 'EVR/XAH', baseAmount: '500000000', quoteAmount: '20000000000' },
        {
          action: 'place_order',
          trader: mm.label,
          pair: 'BTC/XRP',
          side: 'buy',
          priceScaled: priceFromHumanDecimal('39500', 8, 6).toString(),
          baseAmount: '100000000',
          timeInForce: 'GTC',
        },
      ],
    });
    assert.ok(r2.outputs.some((o) => o.type === 'paychannel_funded'));
    assert.ok(cluster.xahVerifiedTxs.some((tx) => tx.type === 'xahau_paychannel_claim' && tx.verified));

    // 3. Cross-chain native BTC -> XRP swap (hybrid CLOB + AMM -> verified 5-of-7 XRPL MultiSign tx!)
    cluster.submitBtcDeposit({
      amountSats: 50_000_000n, // 0.5 BTC (standard 3 confs)
      memo: `SDEX1:SWAP:XRP:XRP:${alice.xrplAddr}:15000000000`,
      senderAddr: alice.btcAddr,
      confirmationsToMine: 3,
    });
    const r3 = cluster.stepRound();
    const btcToXrp = r3.outputs.find((o) => o.type === 'cross_chain_swap_executed');
    assert.ok(btcToXrp, 'BTC -> XRP cross-chain swap should execute at 3 confirmations');
    assert.equal(cluster.xrpVerifiedTxs.length, 1);
    assert.equal(cluster.xrpVerifiedTxs[0].verified, true);

    // 4. Cross-chain native XAH -> XLM swap (-> verified 5-of-7 Stellar XDR MultiSign tx!)
    cluster.submitXrplDeposit({
      chain: 'XAH',
      tx: {
        TransactionType: 'Payment',
        Account: carol.xrplAddr,
        Destination: cluster.xahVaultAccount,
        Amount: '1000000000', // 1,000 XAH
        hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
        Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:XLM:XLM:${carol.xlmAddr}:10000000000`).toString('hex') } }],
      },
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '1000000000' },
    });
    const r4 = cluster.stepRound();
    assert.ok(r4.outputs.some((o) => o.type === 'cross_chain_swap_executed' && o.outputAsset === 'XLM'));
    assert.equal(cluster.xlmVerifiedTxs.length, 1);
    assert.equal(cluster.xlmVerifiedTxs[0].verified, true);

    // 5. Native XRP -> BTC payout WITH Malicious Node #1 FROST Griefing (recovered via verifyShare blame + rotation!)
    cluster.setFrostFault(1, 'corrupt_round2');
    cluster.submitXrplDeposit({
      chain: 'XRP',
      tx: {
        TransactionType: 'Payment',
        Account: alice.xrplAddr,
        Destination: cluster.xrpVaultAccount,
        Amount: '40000000000', // 40,000 XRP -> ~1 BTC
        hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
        Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:BTC:BTC:${alice.btcAddr}:50000000`).toString('hex') } }],
      },
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '40000000000' },
    });
    const r5 = cluster.stepRound();
    assert.ok(r5.outputs.some((o) => o.type === 'cross_chain_swap_executed' && o.outputAsset === 'BTC'));
    assert.equal(cluster.btcVerifiedPayouts.length, 1);
    assert.equal(cluster.btcVerifiedPayouts[0].verified, true);
    // Change shard UTXO(s) were automatically added back to state!
    const availUtxos = Object.values(cluster.state.btcUtxos).filter((u) => u.status === 'available');
    assert.ok(availUtxos.length >= 2, 'Multi-shard change splitting must maintain independent BTC UTXOs');

    // Next round records Node #1 blame into consensus quarantine AND processes EVR lease renewal
    cluster.state.treasuryBalances.XAH = '2000000000';
    cluster.queueObservation({
      type: 'lease_status',
      nodeId: 'node-2',
      hostAccount: cluster.nodes[1].xrplAccount,
      leaseTokenId: 'LEASE-002',
      remainingLedgers: 3000,
    });
    const r6 = cluster.stepRound();
    assert.ok(r6.outputs.some((o) => o.type === 'signer_quarantined'));
    assert.ok(r6.outputs.some((o) => o.type === 'lease_renewal_emitted' && o.nodeId === 'node-2'));

    // 6. 7-Day Opt-Out Heir Succession -> Sweeps ALL remaining Bitcoin Taproot UTXOs + Account Vaults!
    cluster.queueObservation({
      type: 'propose_heir',
      heirClusterId: 'superdex-v2',
      heirPubKeyHex: heir.edPubHex,
      vaultAddresses: { BTC: heir.btcAddr, XAH: heir.xrplAddr, XRP: heir.xrplAddr, XLM: heir.xlmAddr },
    });
    const r7 = cluster.stepRound();
    assert.ok(r7.outputs.some((o) => o.type === 'heir_proposed'));

    // Before 7 days pass, heir does NOT execute yet
    const rEarly = cluster.stepRound({ advanceMs: 86_400_000 });
    assert.equal(cluster.state.heir.status, 'notice_period');
    assert.ok(!rEarly.outputs.some((o) => o.type === 'heir_succession_executed'));

    // After 7 full days pass, heir executes and cryptographically sweeps BTC Taproot UTXOs!
    const rFinal = cluster.stepRound({ advanceMs: 6 * 86_400_000 + 10_000 });
    assert.equal(cluster.state.heir.status, 'executed');
    assert.ok(rFinal.outputs.some((o) => o.type === 'heir_succession_executed'));
    const btcSweep = cluster.btcVerifiedPayouts.find((p) => p.type === 'btc_taproot_sweep');
    assert.ok(btcSweep && btcSweep.verified, 'Heir Bitcoin Taproot UTXO sweep must be BIP-340 verified');
    assert.equal(btcSweep.destAddr, heir.btcAddr);
  });
});
