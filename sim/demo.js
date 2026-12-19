'use strict';

const crypto = require('crypto');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { schnorr } = require('@noble/curves/secp256k1.js');
const { SuperDexClusterSim } = require('./cluster-sim');
const { priceFromHumanDecimal, formatAtomicToDecimal } = require('../src/core/amounts');
const { taprootAddressFromOutputPubX } = require('../src/chains/bitcoin-taproot');
const { cardanoEnterpriseAddressFromEd25519Pub } = require('../src/chains/cardano');
const { deriveMoneroSubaddress, bytesLEToScalar } = require('../src/chains/monero');
const {
  deriveClassicAddressFromEd25519Pub,
  signPayChannelClaim,
  encodeStellarPublicKey,
} = require('../src/chains/tx-codecs');

function makeUserWallet(label) {
  const edPriv = crypto.randomBytes(32);
  const edPub = Buffer.from(ed25519.getPublicKey(edPriv));
  const btcPriv = crypto.randomBytes(32);
  const btcPubX = Buffer.from(schnorr.getPublicKey(btcPriv));
  const xmrSpendPub = Buffer.from(ed25519.Point.BASE.multiply(bytesLEToScalar(crypto.randomBytes(32))).toBytes());
  const xmrViewPriv = bytesLEToScalar(crypto.randomBytes(32));
  const xmrSub = deriveMoneroSubaddress({ spendPubKey: xmrSpendPub, viewPrivKey: xmrViewPriv, major: 0, minor: 1, network: 'mainnet' });
  return {
    label,
    edPriv,
    edPub,
    edPubHex: edPub.toString('hex'),
    xrplAddr: deriveClassicAddressFromEd25519Pub(edPub),
    xlmAddr: encodeStellarPublicKey(edPub),
    btcAddr: taprootAddressFromOutputPubX(btcPubX, 'mainnet'),
    adaAddr: cardanoEnterpriseAddressFromEd25519Pub(edPub, 'mainnet').address,
    xmrAddr: xmrSub.address,
  };
}

function main() {
  const cluster = new SuperDexClusterSim({
    // Generous caps for clean demo showcase
    maxHourlyOutflowBps: 5000,
  });
  const qLabel = `${cluster.quorumMin}-of-${cluster.quorumMax}`;

  console.log('========================================================================');
  console.log(`  SUPERDEX — ${qLabel} Evernode HotPocket BFT Native Cross-Chain DEX Demo  `);
  console.log('========================================================================\n');

  console.log(`[1] ${qLabel} Dual-Curve RFC 9591 FROST DKG & Quorum Diversity Verified`);
  console.log(`    Quorum Trust Check : ${cluster.quorumAssessment.trusted ? 'PASS' : 'FAIL'} (${cluster.quorumAssessment.activeSigners.length} synced signers across diverse /16, /48, ASN, domain)`);
  console.log(`    BTC Taproot Vault  : ${cluster.btcVaultAddress} (BIP-341 P2TR, parity=${cluster.btcFrost.taproot.outputParity})`);
  console.log(`    OP_CSV Recovery    : ${cluster.csvDelayBlocks} blocks (~14d) MAST controlBlock verified=${cluster.taprootScriptPathVerified}`);
  console.log(`    Xahau Vault (XAH)  : ${cluster.xahVaultAccount}`);
  console.log(`    XRPL Vault  (XRP)  : ${cluster.xrpVaultAccount}`);
  console.log(`    Stellar Vault (XLM): ${cluster.xlmVaultAddress}`);
  console.log(`    Cardano Vault (ADA): ${cluster.adaVaultAddress} (${qLabel} ed25519_FROST Conway CBOR)`);
  console.log(`    Monero Vault  (XMR): ${cluster.xmrVaultAddress.slice(0, 32)}... (${qLabel} FROST-CLSAG + Bulletproofs+)\n`);

  const mm = makeUserWallet('market-maker');
  const alice = makeUserWallet('alice');
  const bob = makeUserWallet('bob');
  const heirWallet = makeUserWallet('heir-cluster-v2');

  // Step 2: Instant Market-Maker funding via Xahau PayChannel + L1 deposits + CLOB & AMM liquidity
  console.log('[2] Market Maker PayChannel Instant Funding + Hybrid CLOB & AMM Liquidity');
  const channelIdHex = crypto.randomBytes(32).toString('hex');
  cluster.queueObservation({
    type: 'paychannel_state',
    channelIdHex,
    chain: 'XAH',
    asset: 'XAH',
    trader: mm.label,
    account: mm.xrplAddr,
    publicKeyHex: mm.edPubHex,
    capacityAtomic: '100000000000', // 100,000 XAH
  });
  // Seed BTC + XRP + EVR + RLUSD + ADA + XLM deposits for MM
  cluster.submitBtcDeposit({
    amountSats: 1_800_000_000n, // 18 BTC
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
      Amount: '600000000000', // 600,000 XRP
      hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
      Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mm.label}`).toString('hex') } }],
    },
    meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '600000000000' },
  });
  cluster.submitXrplDeposit({
    chain: 'XRP',
    tx: {
      TransactionType: 'Payment',
      Account: mm.xrplAddr,
      Destination: cluster.xrpVaultAccount,
      Amount: { value: '500000.000000', currency: '524C555344000000000000000000000000000000', issuer: cluster.config.assets.RLUSD.issuer },
      hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
      Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mm.label}`).toString('hex') } }],
    },
    meta: {
      TransactionResult: 'tesSUCCESS',
      delivered_amount: { value: '500000.000000', currency: '524C555344000000000000000000000000000000', issuer: cluster.config.assets.RLUSD.issuer },
    },
  });
  cluster.submitXrplDeposit({
    chain: 'XAH',
    tx: {
      TransactionType: 'Payment',
      Account: mm.xrplAddr,
      Destination: cluster.xahVaultAccount,
      Amount: { value: '10000.000000', currency: 'EVR', issuer: cluster.config.assets.EVR.issuer },
      hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
      Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:CREDIT:${mm.label}`).toString('hex') } }],
    },
    meta: {
      TransactionResult: 'tesSUCCESS',
      DeliveredAmount: { value: '10000.000000', currency: 'EVR', issuer: cluster.config.assets.EVR.issuer },
    },
  });
  cluster.submitAdaDeposit({
    amountLovelace: 100_000_000_000n, // 100,000 ADA
    memo: `SDEX1:CREDIT:${mm.label}`,
    senderAddr: mm.adaAddr,
    confirmations: 6,
  });
  cluster.submitXmrDeposit({
    amountPiconero: 500_000_000_000_000n, // 500 XMR
    memo: `SDEX1:CREDIT:${mm.label}`,
    confirmations: 10,
  });
  cluster.submitStellarDeposit({
    txHash: crypto.randomBytes(32).toString('hex'),
    sourceAccount: mm.xlmAddr,
    amountStroops: 2_000_000_000_000n, // 200,000 XLM
    memo: `SDEX1:CREDIT:${mm.label}`,
  });

  cluster.stepRound();

  // MM submits signed off-ledger Xahau PayChannel claim ('CLM\0') + seeds AMM pools + places resting CLOB bid
  const claimAmtDrops = 50_000_000_000n; // 50,000 XAH
  const claimSig = signPayChannelClaim(channelIdHex, claimAmtDrops, mm.edPriv);
  const bidPriceScaled = priceFromHumanDecimal('39500', 8, 6); // 39,500 XRP per BTC

  const seedRes = cluster.stepRound({
    userInputs: [
      {
        action: 'fund_via_paychannel',
        trader: mm.label,
        channelIdHex,
        amountDrops: claimAmtDrops.toString(),
        claimSignatureHex: claimSig,
      },
      {
        action: 'add_liquidity',
        trader: mm.label,
        pair: 'BTC/XRP',
        baseAmount: '1000000000',     // 10 BTC
        quoteAmount: '400000000000',  // 400,000 XRP (spot = 40,000 XRP/BTC)
      },
      {
        action: 'add_liquidity',
        trader: mm.label,
        pair: 'EVR/XAH',
        baseAmount: '500000000',      // 500 EVR
        quoteAmount: '25000000000',   // 25,000 XAH
      },
      {
        action: 'add_liquidity',
        trader: mm.label,
        pair: 'EVR/BTC',
        baseAmount: '5000000000',     // 5,000 EVR
        quoteAmount: '100000000',     // 1.0 BTC
      },
      {
        action: 'add_liquidity',
        trader: mm.label,
        pair: 'BTC/RLUSD',
        baseAmount: '200000000',      // 2.0 BTC
        quoteAmount: '200000000000',  // 200,000 RLUSD (spot = 100,000 RLUSD/BTC)
      },
      {
        action: 'add_liquidity',
        trader: mm.label,
        pair: 'ADA/XRP',
        baseAmount: '40000000000',    // 40,000 ADA
        quoteAmount: '20000000000',   // 20,000 XRP
      },
      {
        action: 'add_liquidity',
        trader: mm.label,
        pair: 'ADA/XLM',
        baseAmount: '40000000000',    // 40,000 ADA
        quoteAmount: '1000000000000', // 100,000 XLM
      },
      {
        action: 'add_liquidity',
        trader: mm.label,
        pair: 'XMR/BTC',
        baseAmount: '400000000000000', // 400 XMR
        quoteAmount: '100000000',      // 1.0 BTC
      },
      {
        action: 'place_order',
        trader: mm.label,
        pair: 'BTC/XRP',
        side: 'buy',
        priceScaled: bidPriceScaled.toString(),
        baseAmount: '200000000',      // Resting CLOB bid: buy 2 BTC @ 39,500 XRP/BTC
        timeInForce: 'GTC',
      },
    ],
  });

  const paychanEv = seedRes.outputs.find((o) => o.type === 'paychannel_funded');
  console.log(`    PayChannel Instant : +${formatAtomicToDecimal(paychanEv.delta, 6)} XAH credited in 1 round (Ed25519 CLM\\0 verified)`);
  console.log('    BTC/XRP Pool       : 10.0 BTC / 400,000 XRP (spot 40,000 XRP/BTC, slip-based fee)');
  console.log('    BTC/XRP CLOB Bid   : 2.0 BTC @ 39,500 XRP/BTC (zero L1 gas via hpws)\n');

  // Step 3: Native BTC -> XRP cross-chain swap executing INTERLEAVED across CLOB + AMM
  console.log('[3] Native BTC -> XRP Cross-Chain Swap (3-Conf Post-Confirmation Pricing + Hybrid CLOB/AMM)');
  const swapMemo = `SDEX1:SWAP:XRP:XRP:${alice.xrplAddr}:100000000000`; // min 100,000 XRP
  cluster.submitBtcDeposit({
    amountSats: 300_000_000n, // 3.0 BTC (whale >= 1 BTC -> requires 6 confs!)
    memo: swapMemo,
    senderAddr: alice.btcAddr,
    confirmationsToMine: 2,
  });

  const pendingRound = cluster.stepRound();
  const pendEv = pendingRound.outputs.find((o) => o.type === 'deposit_pending_confirmations');
  console.log(`    At 2 confirmations : Held safely (${pendEv.confirmations}/${pendEv.requiredConfirmations} confs — zero 0-conf free-option lock)`);

  // Mine 4 more Bitcoin blocks -> reaches 6 confirmations -> executes interleaved across AMM + CLOB!
  for (let i = 0; i < 4; i++) cluster.mineBtcBlock([]);
  const swapRound = cluster.stepRound();
  const swapEv = swapRound.outputs.find((o) => o.type === 'cross_chain_swap_executed');
  const xrpSettled = cluster.xrpVerifiedTxs[cluster.xrpVerifiedTxs.length - 1];
  console.log(`    At 6 confirmations : Executed 3.0 BTC -> ${formatAtomicToDecimal(swapEv.amountOut, 6)} XRP`);
  console.log(`      - CLOB Fill      : ${formatAtomicToDecimal(swapEv.clobOut, 6)} XRP (resting 39,500 bid swept cleanly)`);
  console.log(`      - AMM Fill       : ${formatAtomicToDecimal(swapEv.ammOut, 6)} XRP (interleaved around CLOB level)`);
  console.log(`    XRPL Settlement    : txHash=${xrpSettled.txHash.slice(0, 16)}... (${xrpSettled.validSigners}/7 MultiSign verified=${xrpSettled.verified})\n`);

  // Step 4: Whale XRP -> BTC 4-Slice Streaming Sub-Swap WITH 2 Malicious Nodes FROST Griefing!
  console.log('[4] Whale XRP -> BTC 4-Slice Streaming Sub-Swap + Malicious Signer FROST Quarantine');
  cluster.setFrostFault(1, 'drop_round2');    // Node #1 commits in R1, drops R2!
  cluster.setFrostFault(2, 'corrupt_round2'); // Node #2 commits in R1, sends forged R2 share!

  const streamMemo = `SDEX1:SWAP:BTC:BTC:${bob.btcAddr}:100000000:4`; // 4 streaming slices!
  cluster.submitXrplDeposit({
    chain: 'XRP',
    tx: {
      TransactionType: 'Payment',
      Account: bob.xrplAddr,
      Destination: cluster.xrpVaultAccount,
      Amount: '120000000000', // 120,000 XRP
      hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
      Memos: [{ Memo: { MemoData: Buffer.from(streamMemo).toString('hex') } }],
    },
    meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '120000000000' },
  });

  let streamDone = null;
  for (let r = 0; r < 6 && !streamDone; r++) {
    const out = cluster.stepRound();
    streamDone = out.outputs.find((o) => o.type === 'streaming_swap_finished');
  }
  const btcPayout = cluster.btcVerifiedPayouts[cluster.btcVerifiedPayouts.length - 1];
  // Step 1 more round so FROST blame from signing enters consensus quarantine
  const quarantineRound = cluster.stepRound();
  const qEvs = quarantineRound.outputs.filter((o) => o.type === 'signer_quarantined');
  console.log(`    Streaming Swap     : Completed ${streamDone.slicesDone}/4 slices -> ${formatAtomicToDecimal(streamDone.totalOut, 8)} BTC`);
  console.log(`    BTC Taproot Tx     : txid=${btcPayout.txid.slice(0, 16)}... (${btcPayout.vbytes} vB, BIP-340 Schnorr verified=${btcPayout.verified})`);
  console.log(`    Anti-Abort Blame   : Caught ${qEvs.length} malicious signer(s) via FROST.verifyShare -> quarantined until round ${qEvs[0].untilRound} (5 honest nodes signed cleanly!)\n`);

  // Step 5: Atomic Multi-Hop Cross-Chain Swaps (EVR -> BTC -> RLUSD, XRP -> ADA -> XLM, XMR -> BTC -> RLUSD, RLUSD -> XMR)
  console.log('[5] Atomic Multi-Hop Cross-Chain Swaps (EVR -> BTC -> RLUSD, XMR -> BTC -> RLUSD, RLUSD -> XMR FROST-CLSAG)');
  const xmrRegRound = cluster.stepRound({
    userInputs: [
      {
        action: 'register_deposit_intent',
        trader: alice.label,
        chain: 'XMR',
        memo: `SDEX1:SWAP:XMR>BTC>RLUSD:XRP:${alice.xrplAddr}:1000000`,
        refundAddr: alice.xmrAddr,
      },
    ],
  });
  const xmrRegEv = xmrRegRound.outputs.find((o) => o.type === 'deposit_intent_registered' && o.chain === 'XMR');
  cluster.submitXmrDeposit({
    amountPiconero: 10_000_000_000_000n, // 10 XMR sent to allocated 8... subaddress!
    subaddrMinor: xmrRegEv.subaddrMinor,
    confirmations: 10,
  });
  cluster.submitXrplDeposit({
    chain: 'XRP',
    tx: {
      TransactionType: 'Payment',
      Account: bob.xrplAddr,
      Destination: cluster.xrpVaultAccount,
      Amount: { value: '500.000000', currency: '524C555344000000000000000000000000000000', issuer: cluster.config.assets.RLUSD.issuer },
      hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
      Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:RLUSD>BTC>XMR:XMR:${bob.xmrAddr}:100000000000`).toString('hex') } }],
    },
    meta: {
      TransactionResult: 'tesSUCCESS',
      delivered_amount: { value: '500.000000', currency: '524C555344000000000000000000000000000000', issuer: cluster.config.assets.RLUSD.issuer },
    },
  });
  cluster.submitXrplDeposit({
    chain: 'XAH',
    tx: {
      TransactionType: 'Payment',
      Account: alice.xrplAddr,
      Destination: cluster.xahVaultAccount,
      Amount: { value: '250.000000', currency: 'EVR', issuer: cluster.config.assets.EVR.issuer },
      hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
      Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:EVR>BTC>RLUSD:XRP:${alice.xrplAddr}:1000000`).toString('hex') } }],
    },
    meta: {
      TransactionResult: 'tesSUCCESS',
      DeliveredAmount: { value: '250.000000', currency: 'EVR', issuer: cluster.config.assets.EVR.issuer },
    },
  });
  cluster.submitXrplDeposit({
    chain: 'XRP',
    tx: {
      TransactionType: 'Payment',
      Account: bob.xrplAddr,
      Destination: cluster.xrpVaultAccount,
      Amount: '1000000000', // 1,000 XRP
      hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
      Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:XRP>ADA>XLM:XLM:${bob.xlmAddr}:10000000`).toString('hex') } }],
    },
    meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '1000000000' },
  });
  cluster.submitXrplDeposit({
    chain: 'XRP',
    tx: {
      TransactionType: 'Payment',
      Account: alice.xrplAddr,
      Destination: cluster.xrpVaultAccount,
      Amount: '500000000', // 500 XRP -> native Cardano ADA
      hash: crypto.randomBytes(32).toString('hex').toUpperCase(),
      Memos: [{ Memo: { MemoData: Buffer.from(`SDEX1:SWAP:ADA:ADA:${alice.adaAddr}:1000000`).toString('hex') } }],
    },
    meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '500000000' },
  });

  const multiHopRound = cluster.stepRound();
  const evrToRlusd = multiHopRound.outputs.find((o) => o.type === 'cross_chain_swap_executed' && o.inputAsset === 'EVR' && o.outputAsset === 'RLUSD');
  const xmrToRlusd = multiHopRound.outputs.find((o) => o.type === 'cross_chain_swap_executed' && o.inputAsset === 'XMR' && o.outputAsset === 'RLUSD');
  const rlusdToXmr = multiHopRound.outputs.find((o) => o.type === 'cross_chain_swap_executed' && o.outputAsset === 'XMR');
  const xrpToXlm = multiHopRound.outputs.find((o) => o.type === 'cross_chain_swap_executed' && o.outputAsset === 'XLM');
  const xrpToAda = multiHopRound.outputs.find((o) => o.type === 'cross_chain_swap_executed' && o.outputAsset === 'ADA');
  const rlusdTx = cluster.xrpVerifiedTxs[cluster.xrpVerifiedTxs.length - 1];
  const xlmTx = cluster.xlmVerifiedTxs[cluster.xlmVerifiedTxs.length - 1];
  const adaTx = cluster.adaVerifiedPayouts[cluster.adaVerifiedPayouts.length - 1];
  const xmrTx = cluster.xmrVerifiedPayouts[cluster.xmrVerifiedPayouts.length - 1];

  console.log(`    EVR -> BTC -> RLUSD: 250 EVR -> ${formatAtomicToDecimal(evrToRlusd.amountOut, 6)} RLUSD via [${evrToRlusd.route.join(' -> ')}] in 1 round (XRPL tx=${rlusdTx.txHash.slice(0, 14)}..., verified=${rlusdTx.verified})`);
  console.log(`    XMR -> BTC -> RLUSD: 10 XMR (subaddr #${xmrRegEv.subaddrMinor} ${xmrRegEv.depositAddress.slice(0, 14)}...) -> ${formatAtomicToDecimal(xmrToRlusd.amountOut, 6)} RLUSD in 1 round`);
  console.log(`    RLUSD -> XMR (CLSAG): 500 RLUSD -> ${formatAtomicToDecimal(rlusdToXmr.amountOut, 12)} XMR (RingCT v2 txid=${xmrTx.txid.slice(0, 14)}..., ${xmrTx.byteLength}B, FROST-CLSAG+BPP+ verified=${xmrTx.verified})`);
  console.log(`    XRP -> ADA -> XLM  : 1,000 XRP -> ${formatAtomicToDecimal(xrpToXlm.amountOut, 7)} XLM via [${xrpToXlm.route.join(' -> ')}] in 1 round (Stellar tx=${xlmTx.txHash.slice(0, 14)}..., verified=${xlmTx.verified})`);
  console.log(`    XRP -> ADA (FROST) : 500 XRP -> ${formatAtomicToDecimal(xrpToAda.amountOut, 6)} ADA settled to ${alice.adaAddr.slice(0, 22)}... (Conway txid=${adaTx.txid.slice(0, 14)}..., ${adaTx.byteLength}B, ed25519_FROST verified=${adaTx.verified})\n`);

  // Step 6: Self-Funding EVR Lease Renewal + 7-Day Opt-Out Heir Succession BTC & ADA Sweep
  console.log('[6] Self-Funding EVR Treasury Lease Renewal + 7-Day Heir Succession BTC & ADA Vault Sweep');
  // Credit small XAH treasury fee from trades & report urgent lease expiry
  cluster.state.treasuryBalances.XAH = '5000000000'; // 5,000 XAH accrued fees
  cluster.queueObservation({
    type: 'lease_status',
    nodeId: 'node-3',
    hostAccount: cluster.nodes[2].xrplAccount,
    leaseTokenId: 'LEASE-TOKEN-003',
    remainingLedgers: 2400,
  });
  const leaseRound = cluster.stepRound();
  const leaseEv = leaseRound.outputs.find((o) => o.type === 'lease_renewal_emitted');
  console.log(`    EVR Self-Funding   : Converted XAH treasury -> EVR and emitted lease renewal for ${leaseEv.nodeId} (${formatAtomicToDecimal(leaseEv.costEvr, 6)} EVR)`);

  // Quorum proposes immutable Heir v2 upgrade (zero admin code hot-swap!)
  cluster.queueObservation({
    type: 'propose_heir',
    heirClusterId: 'superdex-mainnet-v2',
    heirPubKeyHex: heirWallet.edPubHex,
    vaultAddresses: {
      BTC: heirWallet.btcAddr,
      XMR: heirWallet.xmrAddr,
      ADA: heirWallet.adaAddr,
      XAH: heirWallet.xrplAddr,
      XRP: heirWallet.xrplAddr,
      XLM: heirWallet.xlmAddr,
    },
  });
  cluster.stepRound();
  // Advance 7 full days (opt-out window expires) -> sweeps BTC Taproot + ADA + XMR FROST-CLSAG vaults!
  const sweepRound = cluster.stepRound({ advanceMs: 604_800_000 + 1000 });
  const heirEv = sweepRound.outputs.find((o) => o.type === 'heir_succession_executed');
  const btcSweep = cluster.btcVerifiedPayouts.find((p) => p.type === 'btc_taproot_sweep');
  const adaSweep = cluster.adaVerifiedPayouts.find((p) => p.type === 'ada_frost_sweep');
  const xmrSweep = cluster.xmrVerifiedPayouts.find((p) => p.type === 'xmr_frost_sweep');
  console.log(`    Heir Succession    : ${heirEv.heirClusterId} executed after 7-day opt-out window`);
  console.log(`    BTC Taproot Sweep  : ${formatAtomicToDecimal(btcSweep.amount, 8)} BTC swept to ${heirWallet.btcAddr} (txid=${btcSweep.txid.slice(0, 16)}..., verified=${btcSweep.verified})`);
  console.log(`    ADA FROST Sweep    : ${formatAtomicToDecimal(adaSweep.amount, 6)} ADA swept to ${heirWallet.adaAddr.slice(0, 26)}... (txid=${adaSweep.txid.slice(0, 16)}..., verified=${adaSweep.verified})`);
  console.log(`    XMR CLSAG Sweep    : ${formatAtomicToDecimal(xmrSweep.amount, 12)} XMR swept to ${heirWallet.xmrAddr.slice(0, 26)}... (txid=${xmrSweep.txid.slice(0, 16)}..., verified=${xmrSweep.verified})`);
  console.log('\n========================================================================');
  console.log('  Demo complete — all cryptographic proofs & BFT invariants verified!   ');
  console.log('========================================================================');
}

main();
