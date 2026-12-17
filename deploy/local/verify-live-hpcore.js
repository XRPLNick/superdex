'use strict';

const assert = require('node:assert/strict');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const path = require('path');
const HotPocket = require('hotpocket-js-client');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { schnorr } = require('@noble/curves/secp256k1.js');

const { priceFromHumanDecimal } = require('../../src/core/amounts');
const { decodeBech32m, taprootAddressFromOutputPubX } = require('../../src/chains/bitcoin-taproot');
const {
  deriveClassicAddressFromEd25519Pub,
  buildXrplPayment,
  signXrplSingleSig,
} = require('../../src/chains/tx-codecs');
const { XrplRpcAdapter } = require('../../src/bridge/rpc-adapters');
const { queryHpNodeStatus, retireMasterKey } = require('./retire-master');

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function unwrapJson(raw) {
  let val = raw;
  while (typeof val === 'string') val = JSON.parse(val);
  return val;
}

async function readQuery(wsUrl, payload, timeoutMs = 8000) {
  const keys = await HotPocket.generateKeys();
  const client = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: timeoutMs,
  });
  const ok = await client.connect();
  if (!ok) throw new Error(`Failed to connect read client to ${wsUrl}`);
  try {
    const raw = await client.submitContractReadRequest(JSON.stringify(payload));
    return unwrapJson(raw);
  } finally {
    await client.close().catch(() => {});
  }
}

async function submitInputsAndWait(wsUrls, payloads, timeoutMs = 25000) {
  const keys = await HotPocket.generateKeys();
  const client = await HotPocket.createClient(wsUrls, keys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: 10000,
  });
  const ok = await client.connect();
  if (!ok) throw new Error(`Failed to connect write client to ${wsUrls.join(', ')}`);
  try {
    const received = [];
    const outputPromise = new Promise((resolve) => {
      const timer = setTimeout(() => resolve(received), timeoutMs);
      client.on(HotPocket.events.contractOutput, (res) => {
        for (const out of res.outputs || []) {
          received.push(unwrapJson(out));
        }
        if (received.length > 0) {
          clearTimeout(timer);
          resolve(received);
        }
      });
    });

    for (const p of payloads) {
      const submission = await client.submitContractInput(JSON.stringify(p));
      const status = await submission.submissionStatus;
      if (status.status !== 'accepted') {
        throw new Error(`Contract input rejected by hpcore: ${JSON.stringify(status)}`);
      }
    }
    return await outputPromise;
  } finally {
    await client.close().catch(() => {});
  }
}

function parseHpcoreLedgersFromLogs(runtime, containerName) {
  const r = spawnSync(runtime, ['logs', containerName], { encoding: 'utf8' });
  const text = `${r.stdout || ''}\n${r.stderr || ''}`;
  const ledgers = new Map();
  const re = /\*\*\*\*Ledger created\*\*\*\* \(lcl:(\d+)-([0-9a-f]+) state:([0-9a-f]+)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    ledgers.set(Number(m[1]), { seq: Number(m[1]), lclHash: m[2], stateHash: m[3] });
  }
  return ledgers;
}

async function verifyLiveHpcoreCluster({
  runtime = 'podman',
  clusterNodes,
  expectedCodeHash,
  l1,
  outDir,
  logger = console.log,
}) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

  const n = clusterNodes.length;
  const primaryWs = clusterNodes[0].wsUrl;

  // 1. Wait for live C++ hpcore BFT consensus + live encrypted P2P NPL dual-curve FROST DKG across all N containers
  logger(`\n[Verify 1/5] Waiting for ${n}-node real hpcore BFT consensus & live NPL FROST DKG...`);
  await sleep(5000);
  let statuses = null;
  for (let attempt = 1; attempt <= 45; attempt++) {
    const polled = [];
    for (const node of clusterNodes) {
      polled.push(await queryHpNodeStatus(node.wsUrl, 6000).catch(() => null));
    }
    const ready = polled.filter(
      (s) => s && s.ok && s.vaultAddresses?.BTC && s.signerList?.xrplSigners?.length === n && s.lastRound >= 1
    );
    if (ready.length === n) {
      statuses = polled;
      break;
    }
    await sleep(1500);
  }
  assert.ok(statuses, `All ${n} hpcore nodes failed to complete live NPL FROST DKG within timeout`);

  const ref = statuses[0];
  for (let i = 1; i < n; i++) {
    assert.equal(statuses[i].vaultAddresses.BTC, ref.vaultAddresses.BTC, `Node ${i + 1} BTC vault mismatch`);
    assert.equal(statuses[i].vaultAddresses.XRP, ref.vaultAddresses.XRP, `Node ${i + 1} XRP vault mismatch`);
    assert.equal(statuses[i].vaultAddresses.XAH, ref.vaultAddresses.XAH, `Node ${i + 1} XAH vault mismatch`);
    assert.equal(statuses[i].vaultAddresses.XLM, ref.vaultAddresses.XLM, `Node ${i + 1} XLM vault mismatch`);
    assert.equal(statuses[i].codeHash, expectedCodeHash, `Node ${i + 1} sealed codeHash mismatch`);
    assert.deepEqual(statuses[i].signerList, ref.signerList, `Node ${i + 1} signerList mismatch`);
  }

  const btcVaultAddr = ref.vaultAddresses.BTC;
  const xahVaultAddr = ref.vaultAddresses.XAH;
  const xrpVaultAddr = ref.vaultAddresses.XRP;
  const btcVaultSpkHex = ref.vaultScriptPubKeyHex;
  const decodedTaproot = decodeBech32m(btcVaultAddr);
  l1.btc.setExpectedVaultPubX(decodedTaproot.program);

  logger(`  PASS: ${n}/${n} hpcore nodes agreed on sealed codeHash & vault addresses!`);
  logger(`    BTC Taproot Vault  : ${btcVaultAddr}`);
  logger(`    Xahau Vault (XAH)  : ${xahVaultAddr}`);
  logger(`    XRPL Vault  (XRP)  : ${xrpVaultAddr}`);
  logger(`    Stellar Vault (XLM): ${ref.vaultAddresses.XLM}`);
  logger(`    SignerList Quorum  : ${ref.signerList.quorum}-of-${ref.signerList.xrplSigners.length}`);

  // 2. Run retire-master.js on BOTH XAH and XRP vaults + verify tefMASTER_DISABLED
  logger('\n[Verify 2/5] Running retire-master.js (SignerListSet + irreversible asfDisableMaster)...');
  const tempMasterPriv = crypto.randomBytes(32);
  const xrpRetire = await retireMasterKey({
    clusterNodes,
    chain: 'XRP',
    rpcUrl: l1.xrp.url,
    masterPrivKeyHex: tempMasterPriv.toString('hex'),
    expectedVaultAccount: xrpVaultAddr,
    outFile: path.join(outDir, 'retire-master.xrp.proof.json'),
    logger: (m) => logger(`  ${m}`),
  });
  assert.equal(xrpRetire.lsfDisableMaster, true);

  const xahRetire = await retireMasterKey({
    clusterNodes,
    chain: 'XAH',
    rpcUrl: l1.xah.url,
    masterPrivKeyHex: tempMasterPriv.toString('hex'),
    expectedVaultAccount: xahVaultAddr,
    networkId: 21337,
    outFile: path.join(outDir, 'retire-master.xah.proof.json'),
    logger: (m) => logger(`  ${m}`),
  });
  assert.equal(xahRetire.lsfDisableMaster, true);

  // Confirm master key is permanently blocked (tefMASTER_DISABLED)
  const xrpRpc = new XrplRpcAdapter({ chain: 'XRP', rpcUrl: l1.xrp.url, vaultAccount: xrpVaultAddr });
  const roguePay = buildXrplPayment({
    account: xrpVaultAddr,
    destination: deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32)))),
    amount: '1000000',
    sequence: 99,
  });
  const rogueSigned = signXrplSingleSig(roguePay, tempMasterPriv);
  const rogueRes = await xrpRpc.submitMultiSigned(rogueSigned.txBlobHex);
  assert.equal(rogueRes.ok, false);
  assert.equal(rogueRes.engineResult, 'tefMASTER_DISABLED');
  logger('  PASS: Post-retirement master-key tx rejected with tefMASTER_DISABLED!');

  // 3. Seed liquidity via binary Bitcoin blocks + XRPL validated deposit, then submit CLOB/AMM via live hpws
  logger('\n[Verify 3/5] Funding marketmaker via local bitcoind/rippled & placing live CLOB + AMM liquidity via hpws...');
  const aliceXrpAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));
  const aliceBtcAddr = taprootAddressFromOutputPubX(Buffer.from(schnorr.getPublicKey(crypto.randomBytes(32))), 'mainnet');

  l1.btc.mineDeposit({
    vaultScriptPubKeyHex: btcVaultSpkHex,
    amountSats: 1_200_000_000n, // 12 BTC
    memo: 'SDEX1:CREDIT:marketmaker',
    confirmations: 6,
  });
  l1.xrp.addValidatedDeposit({
    fromAccount: aliceXrpAddr,
    destination: xrpVaultAddr,
    amountDrops: '500000000000', // 500,000 XRP
    memo: 'SDEX1:CREDIT:marketmaker',
  });

  // Poll until marketmaker balance is credited on hpcore
  let mmBal = null;
  for (let i = 0; i < 30; i++) {
    const b = await readQuery(primaryWs, { type: 'balance', trader: 'marketmaker' });
    if (BigInt(b.available?.BTC || '0') >= 1_200_000_000n && BigInt(b.available?.XRP || '0') >= 500_000_000_000n) {
      mmBal = b;
      break;
    }
    await sleep(1200);
  }
  assert.ok(mmBal, 'marketmaker BTC & XRP deposits were not credited by live hpcore cluster');

  await submitInputsAndWait(
    [primaryWs],
    [
      {
        action: 'add_liquidity',
        trader: 'marketmaker',
        pair: 'BTC/XRP',
        baseAmount: '1000000000',     // 10 BTC
        quoteAmount: '400000000000',  // 400,000 XRP
      },
      {
        action: 'place_order',
        trader: 'marketmaker',
        pair: 'BTC/XRP',
        side: 'buy',
        priceScaled: priceFromHumanDecimal('39500', 8, 6).toString(),
        baseAmount: '100000000',      // 1 BTC @ 39,500 XRP/BTC
        timeInForce: 'GTC',
      },
    ]
  );

  const poolState = await readQuery(primaryWs, { type: 'pool', pair: 'BTC/XRP' });
  const bookState = await readQuery(primaryWs, { type: 'orderbook', pair: 'BTC/XRP' });
  assert.equal(poolState.pool?.baseReserve, '1000000000');
  assert.equal(bookState.bids?.length, 1);
  logger('  PASS: Live hpws add_liquidity (10 BTC / 400,000 XRP) & CLOB bid (1 BTC @ 39,500) committed!');

  // 4. Execute live cross-chain BTC -> XRP (4-of-5 MultiSign) AND XRP -> BTC (4-of-5 FROST BIP-340 Taproot)!
  logger('\n[Verify 4/5] Executing live cross-chain BTC -> XRP (MultiSign) & XRP -> BTC (FROST Taproot)...');
  l1.btc.mineDeposit({
    vaultScriptPubKeyHex: btcVaultSpkHex,
    amountSats: 50_000_000n, // 0.5 BTC (3 confs)
    memo: `SDEX1:SWAP:XRP:XRP:${aliceXrpAddr}:15000000000`,
    confirmations: 3,
  });
  l1.xrp.addValidatedDeposit({
    fromAccount: aliceXrpAddr,
    destination: xrpVaultAddr,
    amountDrops: '40000000000', // 40,000 XRP -> ~1 BTC
    memo: `SDEX1:SWAP:BTC:BTC:${aliceBtcAddr}:50000000`,
  });

  let settledXrp = null;
  let settledBtc = null;
  for (let i = 0; i < 40; i++) {
    settledXrp = l1.xrp.submittedBlobs.find((s) => s.txType === 'Payment' && s.isMultiSigned);
    settledBtc = l1.btc.broadcasted[0] || null;
    if (settledXrp && settledBtc) break;
    await sleep(1500);
  }
  assert.ok(settledXrp, 'Live hpcore cluster did not settle multi-signed XRP payout after lsfDisableMaster');
  assert.ok(settledXrp.signersCount >= ref.signerList.quorum);
  assert.ok(settledBtc, 'Live hpcore cluster did not settle FROST Taproot BTC payout');
  assert.equal(settledBtc.verified, true, 'Mock bitcoind BIP-340 Schnorr verify must be true');

  const vaultsInfo = await readQuery(primaryWs, { type: 'vaults' });
  assert.ok(vaultsInfo.availableBtcUtxoShards >= 2, 'Multi-shard Taproot change outputs must be active');
  logger(`  PASS: XRPL MultiSign Payment settled (${settledXrp.signersCount}/${n} signers, post-lsfDisableMaster): ${settledXrp.txHash.slice(0, 16)}...`);
  logger(`  PASS: BTC FROST Taproot Payment settled (BIP-340 verified=true, shards=${vaultsInfo.availableBtcUtxoShards}): ${settledBtc.txid.slice(0, 16)}...`);

  // 5. Verify byte-identical real hpcore BLAKE3 consensus state hashes across ALL N containers!
  logger(`\n[Verify 5/5] Comparing real C++ hpcore BLAKE3 ledger & state hashes across all ${n} containers...`);
  await sleep(2000);
  const allLedgers = clusterNodes.map((node) => ({
    name: node.containerName,
    ledgers: parseHpcoreLedgersFromLogs(runtime, node.containerName),
  }));

  // Find the highest lcl seq present across all N nodes
  const commonSeqs = [...allLedgers[0].ledgers.keys()]
    .filter((seq) => allLedgers.every((entry) => entry.ledgers.has(seq)))
    .sort((a, b) => a - b);

  assert.ok(commonSeqs.length >= 3, `Expected >= 3 common hpcore ledgers across all ${n} containers, got ${commonSeqs.length}`);
  const latestCommon = commonSeqs[commonSeqs.length - 1];
  const refLedger = allLedgers[0].ledgers.get(latestCommon);

  for (const entry of allLedgers) {
    const l = entry.ledgers.get(latestCommon);
    logger(`    ${entry.name} -> lcl:${l.seq}-${l.lclHash} state:${l.stateHash}`);
    assert.equal(l.lclHash, refLedger.lclHash, `${entry.name} lclHash diverged at seq ${latestCommon}`);
    assert.equal(l.stateHash, refLedger.stateHash, `${entry.name} BLAKE3 stateHash diverged at seq ${latestCommon}`);
  }
  logger(`  PASS: ${n}/${n} real hpcore 0.6.4 containers converged on identical lcl:${latestCommon}-${refLedger.lclHash} state:${refLedger.stateHash}!`);

  return {
    vaultAddresses: ref.vaultAddresses,
    signerList: ref.signerList,
    xrpRetire,
    xahRetire,
    settledXrp,
    settledBtc,
    consensusLedger: refLedger,
  };
}

module.exports = {
  verifyLiveHpcoreCluster,
};
