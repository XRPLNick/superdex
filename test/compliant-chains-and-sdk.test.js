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

const { runFrostDkg, runFrostSignSession } = require('../src/crypto/frost');
const {
  litecoinTaprootAddressFromOutputPubX,
  taprootAddressFromOutputPubX,
  scriptPubKeyFromTaprootAddress,
  computeTapSighash,
  serializeSegWitTx,
  parseRawBitcoinTx,
} = require('../src/chains/bitcoin-taproot');
const {
  SPL_TOKEN_PROGRAM_ID,
  MEMO_PROGRAM_ID,
  encodeSolanaBase58,
  solanaAddressFromEd25519Pub,
  isValidSolanaAddress,
  findAssociatedTokenAddress,
  buildSolanaSolTransferMessage,
  buildSolanaSplTransferMessage,
  assembleSignedSolanaTx,
  parseSignedSolanaTx,
} = require('../src/chains/solana');
const {
  encodeAlgorandAddress,
  decodeAlgorandAddress,
  isValidAlgorandAddress,
  encodeAlgorandCanonicalMsgPack,
  buildAlgorandPayTx,
  buildAlgorandAssetTransferTx,
  assembleSignedAlgorandFrostTx,
} = require('../src/chains/algorand');
const {
  nearImplicitAccountFromEd25519Pub,
  isValidNearAccountId,
  buildNearTransferTx,
  buildNearFtTransferTx,
  assembleSignedNearTx,
} = require('../src/chains/near');
const {
  deriveClassicAddressFromEd25519Pub,
  encodeStellarPublicKey,
  buildStellarPaymentTx,
  buildStellarChangeTrustTx,
  signStellarTx,
  attachStellarSignatures,
  verifyStellarEnvelopeSignatures,
} = require('../src/chains/tx-codecs');
const {
  cardanoEnterpriseAddressFromEd25519Pub,
  parseRawCardanoTx,
} = require('../src/chains/cardano');
const { createInitialState, processRound } = require('../src/core/superdex');
const { creditBalance, getBalance } = require('../src/core/orderbook');
const { addLiquidity } = require('../src/core/amm');
const { executeMultiHopSwap } = require('../src/core/matcher');
const { parseSuperDexMemo, resolveConfiguredAsset } = require('../src/core/vaults');
const {
  jsonRpcCall,
  normalizeEndpointList,
  crossVerifyEndpoints,
  SuperDexLiveBridge,
} = require('../src/bridge/rpc-adapters');
const { runHotPocketRound } = require('../src/hp-runtime');
const sdk = require('../sdk/superdex-client');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);
const RLUSD_HEX = '524C555344000000000000000000000000000000';
const USDC_SOL_MINT = BASE_CONFIG.assets.USDC_SOL.mint;
const USDC_ALGO_ASA = BASE_CONFIG.assets.USDC_ALGO.asaId;
const USDC_XLM_ISSUER = BASE_CONFIG.assets.USDC_XLM.issuer;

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

  send(senderPubKey, msg) {
    const buf = Buffer.isBuffer(msg) ? msg : Buffer.from(String(msg), 'utf8');
    for (const target of this.nodePubKeys) {
      const cb = this.subs.get(target);
      if (cb) setImmediate(() => cb({ publicKey: senderPubKey, activeOn: 0 }, Buffer.from(buf)));
      else {
        const q = this.queues.get(target) || [];
        q.push([senderPubKey, Buffer.from(buf)]);
        this.queues.set(target, q);
      }
    }
  }
}

function makeRoundCtx({ nodePubKey, pipe, lclSeqNo, timestamp, userMessages = [] }) {
  const memberList = pipe.nodePubKeys.map((pk) => ({ publicKey: pk }));
  const replies = [];
  const users = userMessages.map((um) => ({
    publicKey: um.publicKey,
    inputs: [Buffer.from(JSON.stringify(um.payload), 'utf8')],
    send: async (buf) => {
      replies.push({ to: um.publicKey, data: JSON.parse(Buffer.from(buf).toString('utf8')) });
    },
  }));
  return {
    readonly: false,
    publicKey: nodePubKey,
    lclSeqNo,
    timestamp,
    unl: {
      list: () => memberList,
      send: async (msg) => pipe.send(nodePubKey, msg),
      onMessage: (cb) => pipe.subscribe(nodePubKey, cb),
    },
    users: {
      list: () => users,
      read: async (inp) => inp,
    },
    _replies: replies,
  };
}

describe('9 Native L1 Chains, 15 Compliant Assets & Zero-Backend Client SDK', () => {
  it('verifies Litecoin Taproot (ltc1p/tltc1p), 4-of-5 schnorr_FROST signing, ltcUtxos self-change defense & LTC->BTC->RLUSD', () => {
    const memberKeys = Array.from({ length: 5 }, (_, i) => `ltc-node-${i + 1}`);
    const dkg = runFrostDkg({
      curve: 'schnorr',
      min: 4,
      max: 5,
      memberPubKeys: memberKeys,
      merkleRoot: Buffer.alloc(32, 0x33),
      sessionId: 'ltc-taproot-test',
    });

    const outPubX = dkg.packages[0].taproot.outputPubX;
    const ltcMain = litecoinTaprootAddressFromOutputPubX(outPubX, 'ltc');
    const ltcTest = litecoinTaprootAddressFromOutputPubX(outPubX, 'tltc');
    assert.ok(ltcMain.startsWith('ltc1p'), `expected ltc1p…, got ${ltcMain}`);
    assert.ok(ltcTest.startsWith('tltc1p'), `expected tltc1p…, got ${ltcTest}`);

    const vaultSpk = scriptPubKeyFromTaprootAddress(ltcMain);
    assert.equal(vaultSpk.length, 34);
    assert.equal(vaultSpk[0], 0x51);
    assert.equal(vaultSpk[1], 0x20);
    assert.equal(vaultSpk.subarray(2).toString('hex'), outPubX.toString('hex'));

    // Build + 4-of-5 schnorr_FROST sign a real Litecoin BIP-341 Taproot payout
    const destPriv = crypto.randomBytes(32);
    const destPubX = Buffer.from(schnorr.getPublicKey(destPriv));
    const destAddr = litecoinTaprootAddressFromOutputPubX(destPubX, 'ltc');
    const destSpkHex = scriptPubKeyFromTaprootAddress(destAddr).toString('hex');
    const inputs = [{
      txid: 'a'.repeat(64),
      vout: 0,
      valueSats: 200_000_000,
      scriptPubKeyHex: vaultSpk.toString('hex'),
    }];
    const outputs = [
      { address: destAddr, valueSats: 50_000_000, scriptPubKeyHex: destSpkHex },
      { address: ltcMain, valueSats: 149_999_000, isChange: true, scriptPubKeyHex: vaultSpk.toString('hex') },
    ];
    const sighash = computeTapSighash({ inputs, outputs, inputIndex: 0 });
    const sigRes = runFrostSignSession({
      curve: 'schnorr',
      keyPackages: dkg.packages,
      message: sighash,
      lclSeqNo: 1,
    });
    assert.equal(sigRes.ok, true);
    assert.equal(schnorr.verify(sigRes.signature, sighash, outPubX), true);

    const built = serializeSegWitTx({
      inputs: inputs.map((inp) => ({ ...inp, witness: [sigRes.signature] })),
      outputs,
    });
    const parsed = parseRawBitcoinTx(built.raw);
    assert.equal(parsed.txid, built.txid);
    assert.equal(parsed.outputs.length, 2);
    assert.equal(parsed.outputs[0].valueSats, 50_000_000n);

    // State-level LTC->BTC->RLUSD atomic multi-hop + ltcUtxos self-change replay defense
    const state = createInitialState(BASE_CONFIG, {
      vaultAddresses: { BTC: taprootAddressFromOutputPubX(outPubX, 'mainnet'), LTC: ltcMain, XRP: 'rVaultXrp' },
      vaultScriptPubKeyHex: vaultSpk.toString('hex'),
      vaultLtcScriptPubKeyHex: vaultSpk.toString('hex'),
    });
    creditBalance(state, 'lp', 'LTC', 50_000_000_000n);
    creditBalance(state, 'lp', 'BTC', 100_000_000n);
    creditBalance(state, 'lp', 'RLUSD', 100_000_000_000n);
    addLiquidity(state, { owner: 'lp', pair: 'LTC/BTC', baseAmount: 50_000_000_000n, quoteAmount: 50_000_000n });
    addLiquidity(state, { owner: 'lp', pair: 'BTC/RLUSD', baseAmount: 50_000_000n, quoteAmount: 50_000_000_000n });

    creditBalance(state, 'alice', 'LTC', 500_000_000n);
    const swap = executeMultiHopSwap(state, BASE_CONFIG, {
      trader: 'alice',
      inputAsset: 'LTC',
      outputAsset: 'RLUSD',
      amountIn: 500_000_000n,
      minOut: 1n,
      useBalance: true,
    });
    assert.equal(swap.ok, true);
    assert.deepEqual(swap.route, ['LTC', 'BTC', 'RLUSD']);
    assert.ok(swap.amountOut > 0n);

    // Deposit LTC UTXO -> withdraw partial -> applyIntentResults -> re-observing change output MUST be ignored!
    const r1 = processRound(state, BASE_CONFIG, {
      lclSeqNo: 1,
      timestampMs: 1_765_000_000_000,
      observations: [{
        type: 'l1_deposit',
        chain: 'LTC',
        asset: 'LTC',
        txid: 'b'.repeat(64),
        vout: 0,
        amountAtomic: '200000000',
        confirmations: 6,
        memo: 'SDEX1:CREDIT:bob',
        scriptPubKeyHex: vaultSpk.toString('hex'),
      }],
    });
    assert.equal(getBalance(r1.state, 'bob', 'LTC'), 200_000_000n);

    const r2 = processRound(r1.state, BASE_CONFIG, {
      lclSeqNo: 2,
      timestampMs: 1_765_000_005_000,
      userInputs: [{ action: 'withdraw', trader: 'bob', asset: 'LTC', amount: '50000000', destAddr }],
    });
    const ltcPay = r2.intents.find((x) => x.type === 'ltc_taproot_payout');
    assert.ok(ltcPay);
    const postSubmit = r2.applyIntentResults(r2.state, [{
      intentId: ltcPay.id,
      type: ltcPay.type,
      status: 'submitted',
      txid: built.txid,
      inputs: ltcPay.inputs,
      outputs: ltcPay.outputs,
    }]);
    const changeVout = ltcPay.outputs.findIndex((o) => o.isChange);
    assert.ok(changeVout >= 0);

    // Re-observing the self-change output MUST NOT re-credit vaultTotals or balances!
    const vaultBefore = postSubmit.vaultTotals.LTC;
    const r3 = processRound(postSubmit, BASE_CONFIG, {
      lclSeqNo: 3,
      timestampMs: 1_765_000_010_000,
      observations: [{
        type: 'l1_deposit',
        chain: 'LTC',
        asset: 'LTC',
        txid: built.txid,
        vout: changeVout,
        amountAtomic: String(ltcPay.outputs[changeVout].valueSats),
        confirmations: 6,
        memo: 'SDEX1:CREDIT:attacker',
        scriptPubKeyHex: vaultSpk.toString('hex'),
      }],
    });
    assert.equal(getBalance(r3.state, 'attacker', 'LTC'), 0n);
    assert.equal(r3.state.vaultTotals.LTC, vaultBefore);
  });

  it('verifies Solana SOL + USDC_SOL ATA PDA, CreateIdempotent+TransferChecked+Memo, 4-of-5 ed25519_FROST & live Devnet sigVerify', async () => {
    const memberKeys = Array.from({ length: 5 }, (_, i) => `sol-node-${i + 1}`);
    const dkg = runFrostDkg({ curve: 'ed25519', min: 4, max: 5, memberPubKeys: memberKeys, sessionId: 'sol-frost-test' });
    const vaultPub32 = dkg.packages[0].groupPubKey;
    const vaultAddr = solanaAddressFromEd25519Pub(vaultPub32);
    assert.equal(isValidSolanaAddress(vaultAddr), true);

    const destPub32 = Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32)));
    const destAddr = solanaAddressFromEd25519Pub(destPub32);
    const ata = findAssociatedTokenAddress({
      ownerAddress: destAddr,
      mintAddress: USDC_SOL_MINT,
      tokenProgramId: SPL_TOKEN_PROGRAM_ID,
    });
    assert.equal(isValidSolanaAddress(ata.ataAddress), true);
    assert.ok(ata.bump >= 0 && ata.bump <= 255);

    const fakeBlockhash = encodeSolanaBase58(crypto.randomBytes(32));

    // 1. SPL USDC_SOL TransferChecked + CreateIdempotent + Memo
    const splMsg = buildSolanaSplTransferMessage({
      fromPub32: vaultPub32,
      toOwnerAddress: destAddr,
      mintAddress: USDC_SOL_MINT,
      amountAtomic: 25_500_000n,
      decimals: 6,
      recentBlockhash: fakeBlockhash,
      tokenProgramId: SPL_TOKEN_PROGRAM_ID,
      memoText: 'SDEX1:PAYOUT:USDC_SOL',
      createAtaIdempotent: true,
    });
    const splSig = runFrostSignSession({ curve: 'ed25519', keyPackages: dkg.packages, message: splMsg.messageBytes, lclSeqNo: 1 });
    assert.equal(splSig.ok, true);
    const splTx = assembleSignedSolanaTx({ messageBytes: splMsg.messageBytes, signature64: splSig.signature, signerPub32: vaultPub32 });
    const parsedSpl = parseSignedSolanaTx(splTx.wireBytes);
    assert.equal(parsedSpl.signatureValid, true);
    assert.equal(parsedSpl.instructions.length, 3);
    assert.equal(parsedSpl.instructions[2].programId, MEMO_PROGRAM_ID);
    assert.equal(parsedSpl.instructions[2].data.toString('utf8'), 'SDEX1:PAYOUT:USDC_SOL');

    // 2. Native SOL transfer + optional live Devnet `simulateTransaction({ sigVerify: true })`
    let liveBh = fakeBlockhash;
    let devnetReachable = false;
    try {
      const bhRes = await jsonRpcCall('https://api.devnet.solana.com', 'getLatestBlockhash', [{ commitment: 'finalized' }], { timeoutMs: 4000 });
      if (bhRes?.value?.blockhash) {
        liveBh = bhRes.value.blockhash;
        devnetReachable = true;
      }
    } catch {
      devnetReachable = false;
    }

    const solMsg = buildSolanaSolTransferMessage({
      fromPub32: vaultPub32,
      toAddress: destAddr,
      lamports: 1_000_000n,
      recentBlockhash: liveBh,
      memoText: 'SDEX1:SOL:LIVE',
    });
    const solSig = runFrostSignSession({ curve: 'ed25519', keyPackages: dkg.packages, message: solMsg.messageBytes, lclSeqNo: 2 });
    assert.equal(solSig.ok, true);
    const solTx = assembleSignedSolanaTx({ messageBytes: solMsg.messageBytes, signature64: solSig.signature, signerPub32: vaultPub32 });
    assert.equal(parseSignedSolanaTx(solTx.wireBytes).signatureValid, true);

    if (devnetReachable) {
      const sim = await jsonRpcCall(
        'https://api.devnet.solana.com',
        'simulateTransaction',
        [solTx.wireBase64, { encoding: 'base64', sigVerify: true }],
        { timeoutMs: 5000 }
      ).catch(() => null);
      if (sim?.value) {
        const errStr = JSON.stringify(sim.value.err || '');
        assert.ok(!errStr.includes('SignatureFailure'), `Devnet rejected FROST signature: ${errStr}`);
        assert.ok(!errStr.includes('SanitizeFailure'), `Devnet rejected wire message: ${errStr}`);
      }
    }
  });

  it('verifies Algorand 58-char checksum, canonical MsgPack pay/axfer/opt-in & 4-of-5 ed25519_FROST', () => {
    const memberKeys = Array.from({ length: 5 }, (_, i) => `algo-node-${i + 1}`);
    const dkg = runFrostDkg({ curve: 'ed25519', min: 4, max: 5, memberPubKeys: memberKeys, sessionId: 'algo-frost-test' });
    const vaultPub32 = dkg.packages[0].groupPubKey;
    const vaultAddr = encodeAlgorandAddress(vaultPub32);
    assert.equal(vaultAddr.length, 58);
    assert.equal(isValidAlgorandAddress(vaultAddr), true);
    assert.equal(decodeAlgorandAddress(vaultAddr).toString('hex'), vaultPub32.toString('hex'));

    const destAddr = encodeAlgorandAddress(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));
    const gh = crypto.randomBytes(32).toString('base64');

    // Canonical MsgPack omits empty values and sorts keys lexicographically
    const packed = encodeAlgorandCanonicalMsgPack({ z: 1, a: 2, emptyStr: '', zeroNum: 0 });
    assert.equal(packed[0], 0x82, 'canonical map must omit zero/empty fields and keep only 2 keys');

    // Native ALGO pay
    const pay = buildAlgorandPayTx({
      fromAddress: vaultAddr,
      toAddress: destAddr,
      amountMicroAlgos: 2_500_000n,
      firstValid: 42_000_000,
      lastValid: 42_001_000,
      genesisId: 'mainnet-v1.0',
      genesisHashBase64: gh,
      noteText: 'SDEX1:ALGO',
    });
    const paySig = runFrostSignSession({ curve: 'ed25519', keyPackages: dkg.packages, message: pay.signingBytes, lclSeqNo: 1 });
    assert.equal(paySig.ok, true);
    const payAssembled = assembleSignedAlgorandFrostTx({
      txnMsgpack: pay.txnMsgpack,
      signature64: paySig.signature,
      signerPub32: vaultPub32,
    });
    assert.equal(payAssembled.txid.length, 52);

    // Regulated USDC_ALGO (ASA #31566704) transfer AND 0-amount ASA self opt-in
    const axfer = buildAlgorandAssetTransferTx({
      fromAddress: vaultAddr,
      toAddress: destAddr,
      assetId: USDC_ALGO_ASA,
      amountAtomic: 100_000_000n,
      firstValid: 42_000_000,
      lastValid: 42_001_000,
      genesisId: 'mainnet-v1.0',
      genesisHashBase64: gh,
      noteText: 'SDEX1:USDC_ALGO',
    });
    const optIn = buildAlgorandAssetTransferTx({
      fromAddress: vaultAddr,
      toAddress: vaultAddr,
      assetId: USDC_ALGO_ASA,
      amountAtomic: 0n,
      firstValid: 42_000_000,
      lastValid: 42_001_000,
      genesisId: 'mainnet-v1.0',
      genesisHashBase64: gh,
    });
    const axSig = runFrostSignSession({ curve: 'ed25519', keyPackages: dkg.packages, message: axfer.signingBytes, lclSeqNo: 2 });
    const optSig = runFrostSignSession({ curve: 'ed25519', keyPackages: dkg.packages, message: optIn.signingBytes, lclSeqNo: 3 });
    assert.equal(axSig.ok, true);
    assert.equal(optSig.ok, true);
    assert.ok(assembleSignedAlgorandFrostTx({ txnMsgpack: axfer.txnMsgpack, signature64: axSig.signature, signerPub32: vaultPub32 }).txid);
    assert.ok(assembleSignedAlgorandFrostTx({ txnMsgpack: optIn.txnMsgpack, signature64: optSig.signature, signerPub32: vaultPub32 }).txid);
  });

  it('verifies NEAR implicit account, Borsh Transfer + NEP-141 ft_transfer & 4-of-5 ed25519_FROST', () => {
    const memberKeys = Array.from({ length: 5 }, (_, i) => `near-node-${i + 1}`);
    const dkg = runFrostDkg({ curve: 'ed25519', min: 4, max: 5, memberPubKeys: memberKeys, sessionId: 'near-frost-test' });
    const vaultPub32 = dkg.packages[0].groupPubKey;
    const implicitId = nearImplicitAccountFromEd25519Pub(vaultPub32);
    assert.equal(implicitId.length, 64);
    assert.equal(isValidNearAccountId(implicitId), true);
    assert.equal(isValidNearAccountId('alice.near'), true);
    assert.equal(isValidNearAccountId('INVALID_CAPS'), false);

    const blockHash = encodeSolanaBase58(crypto.randomBytes(32));
    const nativeTx = buildNearTransferTx({
      signerPub32: vaultPub32,
      receiverId: 'alice.near',
      amountYocto: 2n * 10n ** 24n,
      nonce: 42n,
      blockHash,
    });
    const sig1 = runFrostSignSession({ curve: 'ed25519', keyPackages: dkg.packages, message: nativeTx.txHash, lclSeqNo: 1 });
    assert.equal(sig1.ok, true);
    const assembled1 = assembleSignedNearTx({ borshTx: nativeTx.borshTx, signature64: sig1.signature, signerPub32: vaultPub32 });
    assert.equal(assembled1.txid, nativeTx.txid);

    const ftTx = buildNearFtTransferTx({
      signerPub32: vaultPub32,
      tokenContractId: '17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1',
      receiverId: 'bob.near',
      amountAtomic: 50_000_000n,
      memo: 'SDEX1:NEAR:FT',
      nonce: 43n,
      blockHash,
    });
    const sig2 = runFrostSignSession({ curve: 'ed25519', keyPackages: dkg.packages, message: ftTx.txHash, lclSeqNo: 2 });
    assert.equal(sig2.ok, true);
    const assembled2 = assembleSignedNearTx({ borshTx: ftTx.borshTx, signature64: sig2.signature, signerPub32: vaultPub32 });
    assert.equal(assembled2.txid, ftTx.txid);
    assert.ok(assembled2.signedBytes.includes(Buffer.from('SDEX1:NEAR:FT', 'utf8')));
  });

  it('verifies Stellar ChangeTrust + USDC_XLM MultiSign and multi-chain asset disambiguation + spoof rejection', () => {
    const signers = Array.from({ length: 5 }, () => {
      const priv = crypto.randomBytes(32);
      const pub = Buffer.from(ed25519.getPublicKey(priv));
      return { priv, pub, addr: encodeStellarPublicKey(pub) };
    });
    const vaultAddr = signers[0].addr;
    const destAddr = encodeStellarPublicKey(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));

    const netPass = 'Public Global Stellar Network ; September 2015';
    const authSet = new Set(signers.map((s) => s.pub.toString('hex')));
    const ctXdr = buildStellarChangeTrustTx({
      source: vaultAddr,
      asset: { code: 'USDC', issuer: USDC_XLM_ISSUER },
      sequence: 10n,
      memoText: 'SDEX1:CT',
    });
    const ctSigs = signers.slice(0, 4).map((s) => signStellarTx(ctXdr, s.priv, netPass));
    assert.ok(attachStellarSignatures(ctXdr, ctSigs).length > ctXdr.length);
    assert.equal(verifyStellarEnvelopeSignatures(ctXdr, ctSigs, netPass, authSet, 4).ok, true);

    const payXdr = buildStellarPaymentTx({
      source: vaultAddr,
      destination: destAddr,
      asset: { code: 'USDC', issuer: USDC_XLM_ISSUER },
      amountStroops: 100_000_000n,
      sequence: 11n,
      memoText: 'SDEX1:USDC_XLM',
    });
    const paySigs = signers.slice(0, 4).map((s) => signStellarTx(payXdr, s.priv, netPass));
    assert.ok(attachStellarSignatures(payXdr, paySigs).length > payXdr.length);
    assert.equal(verifyStellarEnvelopeSignatures(payXdr, paySigs, netPass, authSet, 4).ok, true);

    // Disambiguate multi-chain regulated stablecoins cleanly
    const cfgWithUsdcXrp = {
      ...BASE_CONFIG,
      assets: {
        ...BASE_CONFIG.assets,
        USDC_XRP: { chain: 'XRP', decimals: 6, onChainCode: 'USDC', issuer: 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE' },
      },
    };
    assert.equal(resolveConfiguredAsset(cfgWithUsdcXrp, 'SOL', USDC_SOL_MINT), 'USDC_SOL');
    assert.equal(resolveConfiguredAsset(cfgWithUsdcXrp, 'SOL', BASE_CONFIG.assets.EURC_SOL.mint), 'EURC_SOL');
    assert.equal(resolveConfiguredAsset(cfgWithUsdcXrp, 'XLM', 'USDC', USDC_XLM_ISSUER), 'USDC_XLM');
    assert.equal(resolveConfiguredAsset(cfgWithUsdcXrp, 'ALGO', String(USDC_ALGO_ASA)), 'USDC_ALGO');
    assert.equal(resolveConfiguredAsset(cfgWithUsdcXrp, 'XRP', 'USDC', 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE'), 'USDC_XRP');
    assert.equal(resolveConfiguredAsset(cfgWithUsdcXrp, 'XRP', 'RLUSD', BASE_CONFIG.assets.RLUSD.issuer), 'RLUSD');

    // Spoofed SPL mint / fake Algorand ASA / fake Stellar USDC issuer MUST be rejected in processRound!
    const state = createInitialState(BASE_CONFIG, { vaultAddresses: { SOL: 'VaultSol', ALGO: 'VaultAlgo', XLM: vaultAddr } });
    const spoofRound = processRound(state, BASE_CONFIG, {
      lclSeqNo: 1,
      timestampMs: 1_765_000_000_000,
      observations: [
        {
          type: 'l1_deposit', chain: 'SOL', asset: 'USDC_SOL',
          mint: 'FAKEmint11111111111111111111111111111111111', txid: 'spoof-sol', vout: 0,
          amountAtomic: '5000000', confirmations: 1, memo: 'SDEX1:CREDIT:hacker',
        },
        {
          type: 'l1_deposit', chain: 'ALGO', asset: 'USDC_ALGO',
          asaId: 99999999, txid: 'spoof-algo', vout: 0,
          amountAtomic: '5000000', confirmations: 1, memo: 'SDEX1:CREDIT:hacker',
        },
        {
          type: 'l1_deposit', chain: 'XLM', asset: 'USDC_XLM',
          issuer: 'GFAKEISSUER111111111111111111111111111111111111111111111', txid: 'spoof-xlm', vout: 0,
          amountAtomic: '5000000', confirmations: 1, memo: 'SDEX1:CREDIT:hacker',
        },
      ],
    });
    assert.equal(getBalance(spoofRound.state, 'hacker', 'USDC_SOL'), 0n);
    assert.equal(getBalance(spoofRound.state, 'hacker', 'USDC_ALGO'), 0n);
    assert.equal(getBalance(spoofRound.state, 'hacker', 'USDC_XLM'), 0n);
  });

  it('verifies local-first RPC quorum hardening, signed register_deposit_intent fallback & live 5-node HotPocket 9-chain swaps', async () => {
    // 1. Multi-provider / local-first endpoint prioritization & quorum cross-check
    const ordered = normalizeEndpointList(
      ['https://api.mainnet-beta.solana.com', 'http://127.0.0.1:8899', 'https://rpc.ankr.com/solana', 'http://localhost:8900'],
      null
    );
    assert.deepEqual(ordered.slice(0, 2), ['http://127.0.0.1:8899', 'http://localhost:8900']);

    const agreed = await crossVerifyEndpoints(
      ['u1', 'u2', 'u3'],
      async (u) => (u === 'u3' ? { blockhash: 'EVIL' } : { blockhash: 'GOOD' }),
      2
    );
    assert.deepEqual(agreed, { blockhash: 'GOOD' });
    await assert.rejects(
      () => crossVerifyEndpoints(['u1', 'u2'], async (u) => ({ blockhash: u }), 2),
      /failed quorum/
    );

    // 2. Signed `register_deposit_intent` one-time fallback + expiry pruning
    const trader = sdk.generateTraderIdentity();
    const intentState = createInitialState(BASE_CONFIG, { vaultAddresses: { NEAR: 'a'.repeat(64) } });
    const regPayload = sdk.signSuperDexAction({
      action: 'register_deposit_intent',
      trader: trader.traderId,
      nonce: 1,
      chain: 'NEAR',
      senderAddr: 'alice.near',
      memo: `SDEX1:CREDIT:${trader.traderId}`,
      ttlRounds: 10,
    }, trader.secretKeyHex);
    const regRound = processRound(intentState, { ...BASE_CONFIG, requireUserSignatures: true }, {
      lclSeqNo: 5,
      timestampMs: 1_765_000_000_000,
      userInputs: [regPayload],
    });
    assert.ok(regRound.outputs.some((o) => o.type === 'deposit_intent_registered'));

    // Memo-less NEAR deposit from `alice.near` automatically consumes registered intent ONCE
    const dep1 = processRound(regRound.state, BASE_CONFIG, {
      lclSeqNo: 6,
      timestampMs: 1_765_000_005_000,
      observations: [{
        type: 'l1_deposit', chain: 'NEAR', asset: 'NEAR',
        txid: 'near-dep-1', vout: 0, amountAtomic: '100000000', confirmations: 1,
        senderAddr: 'alice.near', memo: null,
      }],
    });
    assert.equal(getBalance(dep1.state, trader.traderId, 'NEAR'), 100_000_000n);
    assert.equal(dep1.state.depositIntents['NEAR:alice.near'], undefined, 'intent MUST be consumed one-time');

    // Second memo-less deposit from same sender falls back to crediting senderAddr (not consumed intent)
    const dep2 = processRound(dep1.state, BASE_CONFIG, {
      lclSeqNo: 7,
      timestampMs: 1_765_000_010_000,
      observations: [{
        type: 'l1_deposit', chain: 'NEAR', asset: 'NEAR',
        txid: 'near-dep-2', vout: 0, amountAtomic: '50000000', confirmations: 1,
        senderAddr: 'alice.near', memo: null,
      }],
    });
    assert.equal(getBalance(dep2.state, 'alice.near', 'NEAR'), 50_000_000n);

    // 3. Live 5-node HotPocket 9-Chain Runtime (EVR->BTC->USDC_SOL, XRP->SOL->ALGO, NEAR->USDC_SOL->RLUSD)
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-9chain-hp-'));
    const xahDeposits = [];
    const xrpDeposits = [];
    const nearActivity = [];
    const nearTxByHash = {};
    const solSubmitted = [];
    const algoSubmitted = [];
    const xrpSubmitted = [];
    const xahSubmitted = [];
    const nearSubmitted = [];
    let expectedEdGroupPubKey = null;

    const solBlockhash = encodeSolanaBase58(crypto.randomBytes(32));
    const algoGenesisHash = crypto.randomBytes(32).toString('base64');
    const nearBlockHash = encodeSolanaBase58(crypto.randomBytes(32));

    const xahServer = await startRawServer((req, bodyBuf) => {
      const rpc = JSON.parse(bodyBuf.toString('utf8'));
      if (rpc.method === 'account_tx') return { body: { result: { status: 'success', ledger_index_max: 500, transactions: xahDeposits } } };
      if (rpc.method === 'account_info') return { body: { result: { status: 'success', account_data: { Sequence: 10 } } } };
      if (rpc.method === 'submit') {
        xahSubmitted.push(rpc.params[0].tx_blob);
        return { body: { result: { engine_result: 'tesSUCCESS', tx_json: { hash: crypto.randomBytes(32).toString('hex').toUpperCase() } } } };
      }
      return { body: { result: { status: 'success' } } };
    });

    const xrpServer = await startRawServer((req, bodyBuf) => {
      const rpc = JSON.parse(bodyBuf.toString('utf8'));
      if (rpc.method === 'account_tx') return { body: { result: { status: 'success', ledger_index_max: 900, transactions: xrpDeposits } } };
      if (rpc.method === 'account_info') return { body: { result: { status: 'success', account_data: { Sequence: 20 } } } };
      if (rpc.method === 'submit') {
        const blob = rpc.params[0].tx_blob;
        if (!xrpSubmitted.includes(blob)) xrpSubmitted.push(blob);
        return { body: { result: { engine_result: 'tesSUCCESS', tx_json: { hash: crypto.randomBytes(32).toString('hex').toUpperCase() } } } };
      }
      return { body: { result: { status: 'success' } } };
    });

    const solServer = await startRawServer((req, bodyBuf) => {
      const rpc = JSON.parse(bodyBuf.toString('utf8'));
      if (rpc.method === 'getSignaturesForAddress') return { body: { jsonrpc: '2.0', id: rpc.id, result: [] } };
      if (rpc.method === 'getLatestBlockhash') {
        return { body: { jsonrpc: '2.0', id: rpc.id, result: { value: { blockhash: solBlockhash, lastValidBlockHeight: 999999 } } } };
      }
      if (rpc.method === 'sendTransaction') {
        const wireB64 = rpc.params[0];
        const parsed = parseSignedSolanaTx(Buffer.from(wireB64, 'base64'));
        assert.equal(parsed.signatureValid, true, '4-of-5 ed25519_FROST Solana payout MUST verify');
        if (!solSubmitted.some((x) => x.txid === parsed.txid)) {
          solSubmitted.push({ txid: parsed.txid, parsed });
        }
        return { body: { jsonrpc: '2.0', id: rpc.id, result: parsed.txid } };
      }
      return { body: { jsonrpc: '2.0', id: rpc.id, result: null } };
    });

    const algoServer = await startRawServer((req, bodyBuf) => {
      if (req.method === 'GET' && req.url === '/v2/transactions/params') {
        return {
          body: {
            'last-round': 45_000_000,
            'genesis-id': 'mainnet-v1.0',
            'genesis-hash': algoGenesisHash,
            'min-fee': 1000,
          },
        };
      }
      if (req.method === 'GET' && req.url.startsWith('/v2/accounts/')) {
        return { body: { transactions: [] } };
      }
      if (req.method === 'POST' && req.url === '/v2/transactions') {
        assert.equal(req.headers['content-type'], 'application/x-binary');
        // Extract 64-byte signature and canonical txn msgpack from { sig, txn } and verify Ed25519 FROST sig!
        const raw = bodyBuf;
        assert.equal(raw[0], 0x82);
        const sigOffset = 1 + 4 + 2; // fixmap(2) + fixstr("sig") + bin8(64)
        const sig64 = raw.subarray(sigOffset, sigOffset + 64);
        const txnOffset = sigOffset + 64 + 4; // + fixstr("txn")
        const txnBytes = raw.subarray(txnOffset);
        const signingBytes = Buffer.concat([Buffer.from('TX', 'ascii'), txnBytes]);
        assert.equal(
          ed25519.verify(Uint8Array.from(sig64), Uint8Array.from(signingBytes), Uint8Array.from(expectedEdGroupPubKey)),
          true,
          '4-of-5 ed25519_FROST Algorand payout MUST verify'
        );
        const txid = crypto.createHash('sha256').update(signingBytes).digest('hex');
        if (!algoSubmitted.includes(txid)) algoSubmitted.push(txid);
        return { status: 200, body: { txId: txid } };
      }
      return { status: 404, body: { error: 'not_found' } };
    });

    const nearServer = await startRawServer((req, bodyBuf) => {
      if (req.method === 'GET' && req.url.includes('/activity')) {
        return { body: nearActivity };
      }
      const rpc = JSON.parse(bodyBuf.toString('utf8'));
      if (rpc.method === 'query') {
        return { body: { jsonrpc: '2.0', id: rpc.id, result: { nonce: 7, block_hash: nearBlockHash } } };
      }
      if (rpc.method === 'EXPERIMENTAL_tx_status') {
        return { body: { jsonrpc: '2.0', id: rpc.id, result: nearTxByHash[rpc.params.tx_hash] || null } };
      }
      if (rpc.method === 'send_tx') {
        const raw = Buffer.from(rpc.params.signed_tx_base64, 'base64');
        const txBuf = raw.subarray(0, raw.length - 65);
        const sig64 = raw.subarray(raw.length - 64);
        const txHash = crypto.createHash('sha256').update(txBuf).digest();
        assert.equal(
          ed25519.verify(Uint8Array.from(sig64), Uint8Array.from(txHash), Uint8Array.from(expectedEdGroupPubKey)),
          true,
          '4-of-5 ed25519_FROST NEAR payout MUST verify'
        );
        const txid = encodeSolanaBase58(txHash);
        if (!nearSubmitted.includes(txid)) nearSubmitted.push(txid);
        return { body: { jsonrpc: '2.0', id: rpc.id, result: { transaction: { hash: txid } } } };
      }
      return { body: { jsonrpc: '2.0', id: rpc.id, result: null } };
    });

    try {
      const nodes = Array.from({ length: 5 }, (_, i) => {
        const priv = crypto.randomBytes(32);
        const pub = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
        const nodeRoot = path.join(tmpRoot, `node-${i + 1}`);
        const stateDir = path.join(nodeRoot, 'contract_fs', 'state');
        const keyDir = path.join(nodeRoot, 'keys');
        const cacheDir = path.join(nodeRoot, 'cache');
        fs.mkdirSync(stateDir, { recursive: true });
        return { pub, stateDir, keyDir, cacheDir };
      }).sort((a, b) => (a.pub < b.pub ? -1 : 1));

      const config = {
        ...BASE_CONFIG,
        clusterId: 'superdex-9chain-runtime-test',
        quorumThreshold: 4,
        quorumSize: 5,
        maxHourlyOutflowBps: 9000,
        rpc: {
          pollEveryRounds: 1,
          xah: { rpcUrls: [xahServer.url], networkId: 21337 },
          xrp: { rpcUrls: [xrpServer.url] },
          sol: { rpcUrls: [solServer.url] },
          algo: { algodUrls: [algoServer.url], indexerUrls: [algoServer.url] },
          near: { rpcUrls: [nearServer.url], activityUrl: nearServer.url },
        },
      };

      const bridges = nodes.map(
        (n) => new SuperDexLiveBridge({ keyDir: n.keyDir, cacheDir: n.cacheDir, rpcConfig: config.rpc, timeoutMs: 3000 })
      );

      let lcl = 0;
      let ts = 1_766_000_000_000;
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

      // Round 1: Live 4-of-5 dual-curve FROST DKG deriving all 9 native L1 vaults!
      const r1 = await runClusterRound();
      const vaults = r1[0].state.vaultAddresses;
      assert.ok(vaults.BTC.startsWith('bc1p'));
      assert.ok(vaults.LTC.startsWith('ltc1p'));
      assert.equal(isValidSolanaAddress(vaults.SOL), true);
      assert.equal(isValidAlgorandAddress(vaults.ALGO), true);
      assert.equal(isValidNearAccountId(vaults.NEAR), true);
      assert.ok(vaults.ADA.startsWith('addr1v'));
      assert.ok(vaults.XRP.startsWith('r'));
      assert.ok(vaults.XAH.startsWith('r'));
      assert.ok(vaults.XLM.startsWith('G'));
      expectedEdGroupPubKey = bridges[0].keys.edPkg.groupPubKey;
      for (let i = 1; i < nodes.length; i++) {
        assert.deepEqual(r1[i].state.vaultAddresses, vaults);
      }

      // Seed MM liquidity across EVR/BTC, BTC/USDC_SOL, XRP/SOL, SOL/USDC_SOL, ALGO/XRP, NEAR/USDC_SOL, RLUSD/USDC_SOL
      for (const n of nodes) {
        const sf = path.join(n.stateDir, 'state.json');
        const st = JSON.parse(fs.readFileSync(sf, 'utf8'));
        creditBalance(st, 'mm', 'EVR', 200_000_000_000n);
        creditBalance(st, 'mm', 'BTC', 500_000_000n);
        creditBalance(st, 'mm', 'USDC_SOL', 500_000_000_000n);
        creditBalance(st, 'mm', 'XRP', 200_000_000_000n);
        creditBalance(st, 'mm', 'SOL', 2_000_000_000_000n);
        creditBalance(st, 'mm', 'ALGO', 500_000_000_000n);
        creditBalance(st, 'mm', 'NEAR', 50_000_000_000n);
        creditBalance(st, 'mm', 'RLUSD', 500_000_000_000n);
        addLiquidity(st, { owner: 'mm', pair: 'EVR/BTC', baseAmount: 100_000_000_000n, quoteAmount: 100_000_000n });
        addLiquidity(st, { owner: 'mm', pair: 'BTC/USDC_SOL', baseAmount: 100_000_000n, quoteAmount: 100_000_000_000n });
        addLiquidity(st, { owner: 'mm', pair: 'SOL/XRP', baseAmount: 500_000_000_000n, quoteAmount: 40_000_000_000n });
        addLiquidity(st, { owner: 'mm', pair: 'ALGO/XRP', baseAmount: 200_000_000_000n, quoteAmount: 30_000_000_000n });
        addLiquidity(st, { owner: 'mm', pair: 'NEAR/USDC_SOL', baseAmount: 20_000_000_000n, quoteAmount: 110_000_000_000n });
        addLiquidity(st, { owner: 'mm', pair: 'RLUSD/USDC_SOL', baseAmount: 200_000_000_000n, quoteAmount: 200_000_000_000n });
        st.vaultTotals = {
          EVR: '200000000000',
          BTC: '500000000',
          USDC_SOL: '500000000000',
          XRP: '200000000000',
          SOL: '2000000000000',
          ALGO: '500000000000',
          NEAR: '50000000000',
          RLUSD: '500000000000',
        };
        fs.writeFileSync(sf, JSON.stringify(st, null, 2));
      }

      const aliceSol = solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));
      const bobAlgo = encodeAlgorandAddress(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));
      const carolXrp = deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));

      // A) EVR (Xahau) -> BTC -> USDC_SOL (Solana SPL TransferChecked + 4-of-5 ed25519_FROST!)
      const evrMemo = sdk.buildSwapMemo({
        outputAsset: 'USDC_SOL',
        destChain: 'SOL',
        destAddr: aliceSol,
        minOutAtomic: '1000',
        route: ['EVR', 'BTC', 'USDC_SOL'],
      });
      xahDeposits.push({
        validated: true,
        tx: {
          TransactionType: 'Payment',
          Account: deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32)))),
          Destination: vaults.XAH,
          hash: 'E1'.repeat(32),
          ledger_index: 499,
          Memos: [{ Memo: { MemoData: Buffer.from(evrMemo, 'utf8').toString('hex').toUpperCase() } }],
        },
        meta: {
          TransactionResult: 'tesSUCCESS',
          delivered_amount: { currency: 'EVR', issuer: BASE_CONFIG.assets.EVR.issuer, value: '1000' },
        },
      });

      // B) XRP -> ALGO (Algorand canonical MsgPack + 4-of-5 ed25519_FROST!)
      const xrpMemo = sdk.buildSwapMemo({
        outputAsset: 'ALGO',
        destChain: 'ALGO',
        destAddr: bobAlgo,
        minOutAtomic: '1000',
      });
      xrpDeposits.push({
        validated: true,
        tx: {
          TransactionType: 'Payment',
          Account: carolXrp,
          Destination: vaults.XRP,
          hash: 'A1'.repeat(32),
          ledger_index: 899,
          Memos: [{ Memo: { MemoData: Buffer.from(xrpMemo, 'utf8').toString('hex').toUpperCase() } }],
        },
        meta: {
          TransactionResult: 'tesSUCCESS',
          delivered_amount: '50000000', // 50 XRP
        },
      });

      // C) NEAR (yoctoNEAR 10^24 -> internal 10^8) -> USDC_SOL -> RLUSD (XRPL MultiSign!)
      const nearMemo = sdk.buildSwapMemo({
        outputAsset: 'RLUSD',
        destChain: 'XRP',
        destAddr: carolXrp,
        minOutAtomic: '1000',
        route: ['NEAR', 'USDC_SOL', 'RLUSD'],
      });
      const nearHash = encodeSolanaBase58(crypto.randomBytes(32));
      nearActivity.push({ hash: nearHash, signer_id: 'carol.near', memo: nearMemo });
      nearTxByHash[nearHash] = {
        status: { SuccessValue: '' },
        transaction: {
          signer_id: 'carol.near',
          receiver_id: vaults.NEAR,
          actions: [{ Transfer: { deposit: (10n * 10n ** 24n).toString() } }], // 10 NEAR in yoctoNEAR
        },
      };

      await runClusterRound();

      assert.equal(solSubmitted.length, 1, 'Expected 1 threshold-signed Solana USDC_SOL payout');
      assert.equal(solSubmitted[0].parsed.instructions.length, 3, 'SPL payout must include CreateIdempotent + TransferChecked + Memo');
      assert.equal(algoSubmitted.length, 1, 'Expected 1 threshold-signed Algorand ALGO payout');
      assert.equal(xrpSubmitted.length, 1, 'Expected 1 threshold-signed XRPL RLUSD payout');

      // Byte-identical HotPocket state.json across all 5 validator nodes!
      const h0 = hashDir(nodes[0].stateDir);
      for (let i = 1; i < nodes.length; i++) {
        assert.equal(hashDir(nodes[i].stateDir), h0, `Node ${i + 1} stateHash diverged!`);
      }
    } finally {
      await Promise.all([xahServer.close(), xrpServer.close(), solServer.close(), algoServer.close(), nearServer.close()]);
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('verifies Zero-Backend Client SDK signing compatibility, 9-chain URIs & BFT Quorum Client', async () => {
    const id = sdk.generateTraderIdentity();
    const derived = sdk.deriveTraderIdentity(id.secretKeyHex);
    assert.deepEqual(derived, id);

    // 1. Ed25519 signature MUST pass core contract `verifySignedUserAction` (`requireUserSignatures: true`)
    const state = createInitialState(BASE_CONFIG, {});
    creditBalance(state, id.traderId, 'USDC_SOL', 100_000_000_000n);
    const signedOrder = sdk.signSuperDexAction({
      action: 'place_order',
      trader: id.traderId,
      nonce: 1,
      pair: 'BTC/USDC_SOL',
      side: 'buy',
      baseAmount: '10000000',
      priceScaled: '950000000000000',
      timeInForce: 'GTC',
    }, id.secretKeyHex);
    assert.equal(sdk.verifySuperDexAction(signedOrder), true);

    const r = processRound(state, { ...BASE_CONFIG, requireUserSignatures: true }, {
      lclSeqNo: 1,
      timestampMs: 1_765_000_000_000,
      userInputs: [signedOrder],
    });
    assert.ok(r.outputs.some((o) => o.type === 'order_processed' && o.ok === true));

    // Tampering with signed payload MUST be rejected!
    const tampered = { ...signedOrder, nonce: 2, baseAmount: '20000000' };
    const rBad = processRound(r.state, { ...BASE_CONFIG, requireUserSignatures: true }, {
      lclSeqNo: 2,
      timestampMs: 1_765_000_005_000,
      userInputs: [tampered],
    });
    assert.ok(rBad.outputs.some((o) => o.type === 'action_rejected' && o.error === 'invalid_user_signature'));

    // 2. Memo builders round-trip cleanly through core `parseSuperDexMemo`
    const mSwap = sdk.buildSwapMemo({
      outputAsset: 'USDC_SOL',
      destChain: 'SOL',
      destAddr: '7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV',
      minOutAtomic: '500000',
      slices: 5,
      route: ['EVR', 'BTC', 'USDC_SOL'],
    });
    const parsedSwap = parseSuperDexMemo(mSwap);
    assert.equal(parsedSwap.action, 'SWAP');
    assert.equal(parsedSwap.outAsset, 'USDC_SOL');
    assert.deepEqual(parsedSwap.route, ['EVR', 'BTC', 'USDC_SOL']);
    assert.equal(parsedSwap.slices, 5);

    const mCred = sdk.buildCreditMemo(id.traderId);
    assert.deepEqual(parseSuperDexMemo(mCred), { action: 'CREDIT', trader: id.traderId });

    // 3. Native L1 wallet URIs across all 9 chains
    const sampleVaults = {
      BTC: 'bc1pexample',
      LTC: 'ltc1pexample',
      SOL: 'SolVault11111111111111111111111111111111111',
      ALGO: 'ALGOVLT11111111111111111111111111111111111111111111111111A',
      NEAR: 'a'.repeat(64),
      ADA: 'addr1vexample',
      XRP: 'rVaultXrp',
      XAH: 'rVaultXah',
      XLM: 'GVAULTXLM11111111111111111111111111111111111111111111111',
    };
    const uriBtc = sdk.buildL1DepositUri({ chain: 'BTC', vaultAddress: sampleVaults.BTC, amountDecimal: '0.1', memo: mSwap });
    const uriLtc = sdk.buildL1DepositUri({ chain: 'LTC', vaultAddress: sampleVaults.LTC, amountDecimal: '1.5', memo: mSwap });
    const uriSol = sdk.buildL1DepositUri({ chain: 'SOL', vaultAddress: sampleVaults.SOL, amountDecimal: '100', memo: mSwap, assetConfig: sdk.SUPERDEX_COMPLIANT_CATALOG.USDC_SOL });
    const uriAlgo = sdk.buildL1DepositUri({ chain: 'ALGO', vaultAddress: sampleVaults.ALGO, amountDecimal: '50', memo: mSwap, assetConfig: sdk.SUPERDEX_COMPLIANT_CATALOG.USDC_ALGO });
    const uriNear = sdk.buildL1DepositUri({ chain: 'NEAR', vaultAddress: sampleVaults.NEAR, amountDecimal: '10', memo: mSwap });
    const uriAda = sdk.buildL1DepositUri({ chain: 'ADA', vaultAddress: sampleVaults.ADA, amountDecimal: '250', memo: mSwap });
    const uriXrp = sdk.buildL1DepositUri({ chain: 'XRP', vaultAddress: sampleVaults.XRP, amountDecimal: '100', memo: mSwap, assetConfig: sdk.SUPERDEX_COMPLIANT_CATALOG.RLUSD });
    const uriXah = sdk.buildL1DepositUri({ chain: 'XAH', vaultAddress: sampleVaults.XAH, amountDecimal: '500', memo: mSwap, assetConfig: sdk.SUPERDEX_COMPLIANT_CATALOG.EVR });
    const uriXlm = sdk.buildL1DepositUri({ chain: 'XLM', vaultAddress: sampleVaults.XLM, amountDecimal: '100', memo: mSwap, assetConfig: sdk.SUPERDEX_COMPLIANT_CATALOG.USDC_XLM });

    assert.ok(uriBtc.uri.startsWith('bitcoin:bc1pexample'));
    assert.ok(uriLtc.uri.startsWith('litecoin:ltc1pexample'));
    assert.ok(uriSol.uri.startsWith('solana:') && uriSol.uri.includes(`spl-token=${USDC_SOL_MINT}`));
    assert.ok(uriAlgo.uri.startsWith('algorand://') && uriAlgo.uri.includes(`asset=${USDC_ALGO_ASA}`));
    assert.ok(uriNear.uri.startsWith('near://transfer/'));
    assert.ok(uriAda.uri.startsWith('web+cardano:') && uriAda.cip20Metadata[674].msg[0] === mSwap);
    assert.ok(uriXrp.uri.startsWith('https://xumm.app/detect/request:') && uriXrp.uri.includes('currency=RLUSD'));
    assert.ok(uriXah.uri.startsWith('https://xumm.app/detect/request:') && uriXah.uri.includes('currency=EVR'));
    assert.ok(uriXlm.uri.startsWith('web+stellar:pay?') && uriXlm.uri.includes('asset_code=USDC'));

    // 4. SuperDexQuorumClient BFT read quorum agreement (4-of-5 passes even with 1 Byzantine liar; 2-vs-2-vs-1 fails)
    const endpoints = ['wss://v1', 'wss://v2', 'wss://v3', 'wss://v4', 'wss://v5'];
    const goodClient = new sdk.SuperDexQuorumClient({
      endpoints,
      quorumThreshold: 4,
      transport: async (ep) => {
        if (ep === 'wss://v5') return { ok: true, type: 'status', clusterId: 'EVIL_FORK', lastRound: 999, nodePublicKey: ep };
        return { ok: true, type: 'status', clusterId: 'superdex-mainnet-v1', lastRound: 42, nodePublicKey: ep };
      },
    });
    const qGood = await goodClient.queryReadQuorum({ type: 'status' });
    assert.equal(qGood.quorumMet, true);
    assert.equal(qGood.agreedCount, 4);
    assert.equal(qGood.value.clusterId, 'superdex-mainnet-v1');
    assert.equal(qGood.disagreements.length, 1);

    const splitClient = new sdk.SuperDexQuorumClient({
      endpoints,
      quorumThreshold: 4,
      transport: async (ep) => ({
        ok: true,
        type: 'status',
        clusterId: ep === 'wss://v1' || ep === 'wss://v2' ? 'A' : ep === 'wss://v3' || ep === 'wss://v4' ? 'B' : 'C',
      }),
    });
    const qSplit = await splitClient.queryReadQuorum({ type: 'status' });
    assert.equal(qSplit.quorumMet, false);
    assert.equal(qSplit.value, null);
  });
});
