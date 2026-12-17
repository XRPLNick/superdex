'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const { ed25519 } = require('@noble/curves/ed25519.js');

const { createInitialState, processRound, canonicalStringify, getBalance } = require('../src/core/superdex');
const { PRICE_SCALE } = require('../src/core/amounts');
const { creditBalance } = require('../src/core/orderbook');
const { addLiquidity } = require('../src/core/amm');
const {
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  deriveClassicAddressFromEd25519Pub,
  signPayChannelClaimAny,
  verifyPayChannelClaim,
  signEverlinkChannelBind,
  verifyEverlinkChannelBind,
  encodeClassicAddress,
} = require('../src/chains/tx-codecs');
const {
  PEER_PROTOCOL_CONDITION,
  serializeIlpPrepare,
  serializeIlpFulfill,
  serializeIlpReject,
  deserializeIlpPacket,
  serializeIldcpResponse,
  deserializeIldcpResponse,
  deriveStreamFulfillment,
  encodeStreamReceipt,
  verifyStreamReceipt,
  buildSuperDexIlpDestination,
  parseSuperDexIlpDestination,
} = require('../src/chains/ilp-stream');
const {
  solanaAddressFromEd25519Pub,
  encodeSolanaBase58,
  parseSignedSolanaTx,
} = require('../src/chains/solana');
const {
  SOVEREIGN_MESH_DAEMON_PORTS,
  buildSovereignMeshRpcConfig,
  probeLocalSovereignMeshDaemons,
} = require('../src/bridge/sovereign-mesh-profile');
const { SuperDexLiveBridge } = require('../src/bridge/rpc-adapters');
const { runHotPocketRound, handleReadRequest } = require('../src/hp-runtime');
const {
  KNOWN_APPARMOR_PROFILE_HASHES,
  buildSafeEnclaveImageRef,
} = require('../src/crypto/enclave');
const { probeHostSafeEnclave, discoverEvernodeHosts } = require('../deploy/testnet/discover-hosts');
const { parseArgs } = require('../deploy/mainnet/run-mainnet');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.sovereign-mesh.json'), 'utf8')
);

// Official XRPL secp256k1 test family seed (s... prefix 0x21)
function generateSecp256k1Seed() {
  const entropy = crypto.randomBytes(16);
  const payload = Buffer.concat([Buffer.from([0x21]), entropy]);
  const chk = crypto.createHash('sha256').update(crypto.createHash('sha256').update(payload).digest()).digest().subarray(0, 4);
  const ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
  let num = 0n;
  for (const b of Buffer.concat([payload, chk])) num = (num << 8n) | BigInt(b);
  let out = '';
  while (num > 0n) {
    out = ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  return out;
}

class AsyncNplPipe {
  constructor(members) {
    this.members = [...members].sort();
    this.listeners = new Map();
    this.backlog = new Map();
    for (const m of this.members) this.backlog.set(m, []);
  }
  subscribe(pubKey, fn) {
    this.listeners.set(pubKey, fn);
    const queued = this.backlog.get(pubKey) || [];
    this.backlog.set(pubKey, []);
    for (const item of queued) setImmediate(() => fn({ publicKey: item.sender, activeOn: 0 }, Buffer.from(item.msg)));
  }
  send(senderPub, msg) {
    const raw = Buffer.isBuffer(msg) ? Buffer.from(msg) : Buffer.from(String(msg), 'utf8');
    for (const m of this.members) {
      const fn = this.listeners.get(m);
      if (fn) setImmediate(() => fn({ publicKey: senderPub, activeOn: 0 }, Buffer.from(raw)));
      else this.backlog.get(m).push({ sender: senderPub, msg: Buffer.from(raw) });
    }
  }
}

function makeRoundCtx({ nodePubKey, pipe, lclSeqNo, timestamp, userMessages = [], readonly = false }) {
  const replies = [];
  const usersArr = userMessages.map((u) => ({
    publicKey: u.publicKey,
    inputs: (Array.isArray(u.payloads) ? u.payloads : [u.payload]).map((p) =>
      Buffer.from(typeof p === 'string' ? p : JSON.stringify(p), 'utf8')
    ),
    send: async (buf) => {
      replies.push({ to: u.publicKey, data: JSON.parse(Buffer.from(buf).toString('utf8')) });
    },
  }));
  return {
    readonly,
    publicKey: nodePubKey,
    lclSeqNo,
    timestamp,
    users: {
      list: () => usersArr,
      read: async (inp) => inp,
    },
    unl: {
      list: () => pipe.members.map((pk) => ({ publicKey: pk })),
      onMessage: (fn) => pipe.subscribe(nodePubKey, fn),
      send: async (msg) => pipe.send(nodePubKey, msg),
    },
    _replies: replies,
  };
}

function hashDir(dir) {
  const h = crypto.createHash('sha256');
  const stPath = path.join(dir, 'state.json');
  h.update(fs.readFileSync(stPath));
  return h.digest('hex');
}

function startRawServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        try {
          const out = handler(req, Buffer.concat(chunks));
          res.statusCode = out.status || 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(typeof out.body === 'string' ? out.body : JSON.stringify(out.body));
        } catch (err) {
          res.statusCode = 500;
          res.end(JSON.stringify({ error: err.message }));
        }
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function signUserInput(inputObj, privKey32) {
  const pubHex = Buffer.from(ed25519.getPublicKey(privKey32)).toString('hex');
  const unsigned = { ...inputObj, publicKeyHex: pubHex };
  const msg = Buffer.from(canonicalStringify(unsigned), 'utf8');
  const signatureHex = Buffer.from(ed25519.sign(msg, privKey32)).toString('hex');
  return { ...unsigned, signatureHex };
}

function seedDeepMultiHopLiquidity(state) {
  creditBalance(state, 'mm', 'XAH', 500_000_000_000n);
  creditBalance(state, 'mm', 'EVR', 500_000_000_000n);
  creditBalance(state, 'mm', 'BTC', 500_000_000n);
  creditBalance(state, 'mm', 'USDC_SOL', 500_000_000_000n);
  creditBalance(state, 'mm', 'NEAR', 500_000_000_000n);

  addLiquidity(state, { owner: 'mm', pair: 'EVR/XAH', baseAmount: 100_000_000_000n, quoteAmount: 100_000_000_000n });
  addLiquidity(state, { owner: 'mm', pair: 'EVR/BTC', baseAmount: 100_000_000_000n, quoteAmount: 100_000_000n });
  addLiquidity(state, { owner: 'mm', pair: 'BTC/USDC_SOL', baseAmount: 100_000_000n, quoteAmount: 100_000_000_000n });
  addLiquidity(state, { owner: 'mm', pair: 'NEAR/USDC_SOL', baseAmount: 100_000_000_000n, quoteAmount: 100_000_000_000n });

  state.vaultTotals = {
    XAH: '500000000000',
    EVR: '500000000000',
    BTC: '500000000',
    USDC_SOL: '500000000000',
    NEAR: '500000000000',
  };
}

describe('Trilogy Integration: Everlink ILP/STREAM + Sovereign Mesh + Safe Enclave', () => {
  it('verifies byte-exact RFC-27/31/39 OER vectors and dual-curve EVLB + CLM\\0 PayChannel bindings', () => {
    // 1. Byte-exact IlpPrepare vector verified against `ilp-packet`
    const prepBuf = serializeIlpPrepare({
      amount: '1000000',
      executionCondition: Buffer.alloc(32, 0xaa),
      expiresAt: new Date('2026-12-17T20:30:00.000Z'),
      destination: 'g.superdex.swap.EVR.USDC_SOL',
      data: Buffer.from('hello', 'utf8'),
    });
    assert.equal(
      prepBuf.toString('hex'),
      '0c5c00000000000f42403230323631323137323033303030303030aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1c672e73757065726465782e737761702e4556522e555344435f534f4c0568656c6c6f'
    );
    const decPrep = deserializeIlpPacket(prepBuf);
    assert.equal(decPrep.type, 'prepare');
    assert.equal(decPrep.data.amount, '1000000');
    assert.equal(decPrep.data.expiresAt, '20261217203000000');
    assert.equal(decPrep.data.destination, 'g.superdex.swap.EVR.USDC_SOL');
    assert.equal(decPrep.data.data.toString('utf8'), 'hello');

    // 2. Byte-exact IlpFulfill vector verified against `ilp-packet`
    const fulBuf = serializeIlpFulfill({
      fulfillment: Buffer.alloc(32, 0xbb),
      data: Buffer.from('world', 'utf8'),
    });
    assert.equal(
      fulBuf.toString('hex'),
      '0d26bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb05776f726c64'
    );
    const decFul = deserializeIlpPacket(fulBuf);
    assert.equal(decFul.type, 'fulfill');
    assert.equal(decFul.data.fulfillment.toString('hex'), 'bb'.repeat(32));
    assert.equal(decFul.data.data.toString('utf8'), 'world');

    // 3. Byte-exact IlpReject vector verified against `ilp-packet`
    const rejBuf = serializeIlpReject({
      code: 'F08',
      triggeredBy: 'g.superdex',
      message: 'amount too large',
      data: Buffer.alloc(0),
    });
    assert.equal(
      rejBuf.toString('hex'),
      '0e204630380a672e737570657264657810616d6f756e7420746f6f206c6172676500'
    );
    const decRej = deserializeIlpPacket(rejBuf);
    assert.equal(decRej.type, 'reject');
    assert.equal(decRej.data.code, 'F08');
    assert.equal(decRej.data.triggeredBy, 'g.superdex');
    assert.equal(decRej.data.message, 'amount too large');

    // 4. Byte-exact RFC-31 ILDCP response verified against `ilp-protocol-ildcp`
    const ildcpBuf = serializeIldcpResponse({
      clientAddress: 'g.superdex.peer.alice',
      assetScale: 6,
      assetCode: 'XAH',
    });
    assert.equal(
      ildcpBuf.toString('hex'),
      '0d3c00000000000000000000000000000000000000000000000000000000000000001b15672e73757065726465782e706565722e616c6963650603584148'
    );
    const decIldcp = deserializeIldcpResponse(ildcpBuf);
    assert.deepEqual(decIldcp, { clientAddress: 'g.superdex.peer.alice', assetScale: 6, assetCode: 'XAH' });

    // 5. RFC-39 58-byte STREAM receipt encode/verify + tamper detection
    const seedHex = crypto.randomBytes(32).toString('hex');
    const nonceHex = crypto.randomBytes(16).toString('hex');
    const receipt = encodeStreamReceipt({ nonce: nonceHex, streamId: 1, totalReceived: '123456789', seed: seedHex });
    assert.equal(receipt.length, 58);
    const okRec = verifyStreamReceipt({ receipt, seed: seedHex });
    assert.equal(okRec.valid, true);
    assert.equal(okRec.totalReceived, '123456789');
    assert.equal(okRec.streamId, 1);
    const tampered = Buffer.from(receipt);
    tampered[25] ^= 0x01;
    assert.equal(verifyStreamReceipt({ receipt: tampered, seed: seedHex }).valid, false);

    // 6. NEAR named account dot <-> '~' ILP segment roundtrip
    const nearDest = buildSuperDexIlpDestination({
      mode: 'swap',
      inputAsset: 'XAH',
      outputAsset: 'NEAR',
      destChain: 'NEAR',
      destAddr: 'alice.near',
    });
    assert.equal(nearDest, 'g.superdex.swap.XAH.NEAR.NEAR.alice~near');
    const parsedNear = parseSuperDexIlpDestination(nearDest);
    assert.equal(parsedNear.destAddr, 'alice.near');

    // 7. Dual-curve (Ed25519 sEd... AND secp256k1 s...) PayChannel CLM\0 + EVLB binding
    const chId = crypto.randomBytes(32).toString('hex').toUpperCase();
    const peerPub = `ed${Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))).toString('hex')}`;
    const attackerPub = `ed${Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))).toString('hex')}`;

    const edSeed = encodeXrplEd25519Seed(crypto.randomBytes(16));
    const edKp = deriveXrplKeypairFromSecret(edSeed);
    const edClaimSig = signPayChannelClaimAny(chId, 2_500_000n, edSeed);
    const edBindSig = signEverlinkChannelBind(chId, peerPub, edSeed);
    assert.equal(verifyPayChannelClaim({ channelIdHex: chId, amountDrops: 2_500_000n, signatureHex: edClaimSig, publicKeyHex: edKp.signingPubKeyHex }), true);
    assert.equal(verifyEverlinkChannelBind({ channelIdHex: chId, peerHotPocketPubKey: peerPub, signatureHex: edBindSig, publicKeyHex: edKp.signingPubKeyHex }), true);
    assert.equal(verifyEverlinkChannelBind({ channelIdHex: chId, peerHotPocketPubKey: attackerPub, signatureHex: edBindSig, publicKeyHex: edKp.signingPubKeyHex }), false);

    const secpSeed = generateSecp256k1Seed();
    const secpKp = deriveXrplKeypairFromSecret(secpSeed);
    assert.equal(secpKp.keyType, 'secp256k1');
    const secpClaimSig = signPayChannelClaimAny(chId, 3_500_000n, secpSeed);
    const secpBindSig = signEverlinkChannelBind(chId, peerPub, secpSeed);
    assert.equal(verifyPayChannelClaim({ channelIdHex: chId, amountDrops: 3_500_000n, signatureHex: secpClaimSig, publicKeyHex: secpKp.signingPubKeyHex }), true);
    assert.equal(verifyEverlinkChannelBind({ channelIdHex: chId, peerHotPocketPubKey: peerPub, signatureHex: secpBindSig, publicKeyHex: secpKp.signingPubKeyHex }), true);
    assert.equal(verifyEverlinkChannelBind({ channelIdHex: chId, peerHotPocketPubKey: attackerPub, signatureHex: secpBindSig, publicKeyHex: secpKp.signingPubKeyHex }), false);
  });

  it('clears windowed Everlink ILP/STREAM micro-swaps across XAH->EVR->BTC->USDC_SOL with coalesced PayChannel sweeps, RFC-39 receipts & error codes', () => {
    const config = {
      ...BASE_CONFIG,
      payChannelSweepThresholdAtomic: '5000000',
      maxHourlyOutflowBps: 9000,
    };
    let state = createInitialState(config);
    seedDeepMultiHopLiquidity(state);

    const chId = crypto.randomBytes(32).toString('hex').toLowerCase();
    const secpSeed = generateSecp256k1Seed();
    const secpKp = deriveXrplKeypairFromSecret(secpSeed);
    const alicePeer = `ed${Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))).toString('hex')}`;
    const attackerPeer = `ed${Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))).toString('hex')}`;
    const aliceSol = solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));

    const nowMs = 1_767_500_000_000;

    // Round 1: Observe PayChannel on-ledger + Alice submits first EVLB-bound micro-claim (2 XAH < 5 XAH sweep threshold)
    const bindSig = signEverlinkChannelBind(chId, alicePeer, secpSeed);
    const claim1Sig = signPayChannelClaimAny(chId, 2_000_000n, secpSeed);
    const r1 = processRound(state, config, {
      lclSeqNo: 1,
      timestampMs: nowMs,
      observations: [
        {
          type: 'paychannel_state',
          channelIdHex: chId,
          chain: 'XAH',
          asset: 'XAH',
          trader: alicePeer,
          account: secpKp.account,
          publicKeyHex: secpKp.signingPubKeyHex,
          capacityAtomic: '50000000',
        },
      ],
      userInputs: [
        {
          action: 'everlink_claim',
          trader: alicePeer,
          _hpUserPubKey: alicePeer,
          ch: chId.toUpperCase(),
          amt: '2000000',
          sig: claim1Sig,
          bind: bindSig,
        },
      ],
    });
    state = r1.state;
    assert.equal(getBalance(state, alicePeer, 'XAH'), 2_000_000n);
    assert.equal(r1.intents.length, 0, '2 XAH micro-claim below 5 XAH sweep threshold must coalesce (0 L1 txs)');
    const ack1 = r1.outputs.find((o) => o.type === 'paychannel_funded');
    assert.equal(ack1.everlinkReply.t, 'claim_ack');
    assert.equal(ack1.everlinkReply.ok, true);
    assert.equal(ack1.everlinkReply.credited, '2000000');

    // Round 2: Attacker attempts to front-run/steal bound PayChannel -> rejected; Alice bumps claim to 10 XAH -> sweeps on-ledger!
    const claim2Sig = signPayChannelClaimAny(chId, 10_000_000n, secpSeed);
    const r2 = processRound(state, config, {
      lclSeqNo: 2,
      timestampMs: nowMs + 2000,
      userInputs: [
        {
          action: 'everlink_claim',
          trader: attackerPeer,
          _hpUserPubKey: attackerPeer,
          ch: chId,
          amt: '10000000',
          sig: claim2Sig,
        },
        {
          action: 'everlink_claim',
          trader: alicePeer,
          _hpUserPubKey: alicePeer,
          ch: chId,
          amt: '10000000',
          sig: claim2Sig,
        },
      ],
    });
    state = r2.state;
    const rejAttacker = r2.outputs.find((o) => o.type === 'action_rejected' && o.trader === attackerPeer);
    assert.equal(rejAttacker.error, 'channel_bound_to_other_peer');
    assert.equal(getBalance(state, alicePeer, 'XAH'), 10_000_000n);
    assert.equal(r2.intents.length, 1, '10 XAH >= 5 XAH threshold triggers single coalesced on-ledger PayChannelClaim');
    assert.equal(r2.intents[0].type, 'xahau_paychannel_claim');
    assert.equal(r2.intents[0].amountDrops, '10000000');

    // Round 3: RFC-31 ILDCP `peer.config` + open_ilp_stream (XAH -> EVR -> BTC -> USDC_SOL)
    const sharedSecretHex = crypto.randomBytes(32).toString('hex');
    const receiptSeedHex = crypto.randomBytes(32).toString('hex');
    const sessionId = 'everlink-sol-stream-1';
    const ildcpPrep = serializeIlpPrepare({
      amount: '0',
      expiresAt: nowMs + 30_000,
      executionCondition: PEER_PROTOCOL_CONDITION,
      destination: 'peer.config',
      data: Buffer.alloc(0),
    });
    const r3 = processRound(state, config, {
      lclSeqNo: 3,
      timestampMs: nowMs + 4000,
      userInputs: [
        { action: 'ilp_prepare', id: 'ildcp-1', trader: alicePeer, packetBase64: ildcpPrep.toString('base64') },
        {
          action: 'open_ilp_stream',
          trader: alicePeer,
          sessionId,
          inputAsset: 'XAH',
          outputAsset: 'USDC_SOL',
          destChain: 'SOL',
          destAddr: aliceSol,
          route: ['XAH', 'EVR', 'BTC', 'USDC_SOL'],
          sharedSecretHex,
          receiptSeedHex,
          maxPacketAtomic: '1000000',
          settleThresholdAtomic: '5000000', // auto-settle once 5 USDC_SOL accrued
          minRateScaled: (PRICE_SCALE / 10n).toString(),
        },
      ],
    });
    state = r3.state;
    const ildcpOut = r3.outputs.find((o) => o.type === 'ilp_packet_result' && o.id === 'ildcp-1');
    assert.equal(ildcpOut.outcome, 'fulfill');
    const ildcpDecoded = deserializeIldcpResponse(Buffer.from(ildcpOut.packetBase64, 'base64'));
    assert.equal(ildcpDecoded.assetCode, 'XAH');
    assert.equal(ildcpDecoded.assetScale, 6);
    assert.ok(ildcpDecoded.clientAddress.startsWith('g.superdex.peer.'));

    // Readonly `ilp_stream` query MUST NEVER leak sharedSecretHex or receiptSeedHex!
    const streamRead = handleReadRequest(state, config, { type: 'ilp_stream', sessionId });
    assert.equal(streamRead.ok, true);
    assert.equal(streamRead.stream.sharedSecretHex, undefined);
    assert.equal(streamRead.stream.receiptSeedHex, undefined);
    assert.equal(streamRead.stream.sessionId, sessionId);

    // Round 4: Pipelined 8 STREAM micro-packets (1 XAH each) + error-code suite (probe, F08, R00, F05)
    const dest = buildSuperDexIlpDestination({ mode: 'stream', sessionId });
    const inputs4 = [];
    // Zero-amount STREAM probe
    const probeData = Buffer.from('probe-0');
    const probeCond = deriveStreamFulfillment(sharedSecretHex, probeData).executionCondition;
    inputs4.push({
      action: 'ilp_prepare',
      id: 'probe',
      trader: alicePeer,
      packetBase64: serializeIlpPrepare({
        amount: '0',
        expiresAt: nowMs + 60_000,
        executionCondition: probeCond,
        destination: dest,
        data: probeData,
      }).toString('base64'),
    });
    // Oversize packet -> F08 with 16-byte [received, max]
    inputs4.push({
      action: 'ilp_prepare',
      id: 'err-f08',
      trader: alicePeer,
      packetBase64: serializeIlpPrepare({
        amount: '2500000',
        expiresAt: nowMs + 60_000,
        executionCondition: probeCond,
        destination: dest,
        data: probeData,
      }).toString('base64'),
    });
    // Expired packet -> R00
    inputs4.push({
      action: 'ilp_prepare',
      id: 'err-r00',
      trader: alicePeer,
      packetBase64: serializeIlpPrepare({
        amount: '100000',
        expiresAt: nowMs - 1000,
        executionCondition: probeCond,
        destination: dest,
        data: probeData,
      }).toString('base64'),
    });
    // Wrong condition -> F05
    inputs4.push({
      action: 'ilp_prepare',
      id: 'err-f05',
      trader: alicePeer,
      packetBase64: serializeIlpPrepare({
        amount: '100000',
        expiresAt: nowMs + 60_000,
        executionCondition: Buffer.alloc(32, 0x99),
        destination: dest,
        data: probeData,
      }).toString('base64'),
    });
    // 8 pipelined 1 XAH STREAM micro-packets
    for (let i = 1; i <= 8; i++) {
      const pData = Buffer.from(`stream-frame-${i}`);
      const { executionCondition } = deriveStreamFulfillment(sharedSecretHex, pData);
      inputs4.push({
        action: 'ilp_prepare',
        id: `pkt-${i}`,
        trader: alicePeer,
        packetBase64: serializeIlpPrepare({
          amount: '1000000',
          expiresAt: nowMs + 60_000,
          executionCondition,
          destination: dest,
          data: pData,
        }).toString('base64'),
      });
    }

    const r4 = processRound(state, config, {
      lclSeqNo: 4,
      timestampMs: nowMs + 6000,
      userInputs: inputs4,
    });
    state = r4.state;

    // Verify probe + F08 + R00 + F05 exact ILP reject codes & F08 16-byte payload
    assert.equal(r4.outputs.find((o) => o.id === 'probe').outcome, 'fulfill');
    const f08Pkt = deserializeIlpPacket(Buffer.from(r4.outputs.find((o) => o.id === 'err-f08').packetBase64, 'base64'));
    assert.equal(f08Pkt.type, 'reject');
    assert.equal(f08Pkt.data.code, 'F08');
    assert.equal(f08Pkt.data.data.length, 16);
    assert.equal(f08Pkt.data.data.readBigUInt64BE(0), 2_500_000n);
    assert.equal(f08Pkt.data.data.readBigUInt64BE(8), 1_000_000n);
    assert.equal(deserializeIlpPacket(Buffer.from(r4.outputs.find((o) => o.id === 'err-r00').packetBase64, 'base64')).data.code, 'R00');
    assert.equal(deserializeIlpPacket(Buffer.from(r4.outputs.find((o) => o.id === 'err-f05').packetBase64, 'base64')).data.code, 'F05');

    // Verify all 8 STREAM packets fulfilled with valid SHA-256 preimage & monotonically increasing 58-byte RFC-39 receipts!
    let prevCumulative = 0n;
    for (let i = 1; i <= 8; i++) {
      const ev = r4.outputs.find((o) => o.id === `pkt-${i}`);
      assert.equal(ev.outcome, 'fulfill');
      assert.deepEqual(ev.route, ['XAH', 'EVR', 'BTC', 'USDC_SOL']);
      const ful = deserializeIlpPacket(Buffer.from(ev.packetBase64, 'base64'));
      assert.equal(ful.type, 'fulfill');
      const recCheck = verifyStreamReceipt({ receipt: ful.data.data, seed: receiptSeedHex });
      assert.equal(recCheck.valid, true, `Packet #${i} RFC-39 STREAM receipt MUST verify`);
      const cum = BigInt(recCheck.totalReceived);
      assert.ok(cum > prevCumulative, 'RFC-39 receipt cumulative totalReceived must increase strictly');
      prevCumulative = cum;
    }

    // Threshold settlement (>= 5 USDC_SOL) should have triggered an aggregated Solana SPL payout automatically!
    assert.equal(r4.intents.length, 1, '8 micro-packets aggregated into 1 automatic threshold L1 payout');
    assert.equal(r4.intents[0].type, 'solana_payment');
    assert.equal(r4.intents[0].asset, 'USDC_SOL');
    assert.equal(r4.intents[0].destAddr, aliceSol);
    assert.ok(BigInt(r4.intents[0].amount) >= 5_000_000n);

    // Round 5: pkt #9 (1 XAH) -> stateless XAH->NEAR swap (`alice~near` -> `alice.near`, 1 XAH) ->
    // pkt #10 (0 XAH left -> T04 insufficient balance) -> close_ilp_stream settles remaining accrued USDC_SOL!
    const p9 = Buffer.from('stream-frame-9');
    const p10 = Buffer.from('over-balance-t04');
    const nearPreimage = crypto.randomBytes(32);
    const nearCondition = crypto.createHash('sha256').update(nearPreimage).digest();
    const statelessNearDest = buildSuperDexIlpDestination({
      mode: 'swap',
      inputAsset: 'XAH',
      outputAsset: 'NEAR',
      destChain: 'NEAR',
      destAddr: 'alice.near',
    });
    const r5 = processRound(state, config, {
      lclSeqNo: 5,
      timestampMs: nowMs + 8000,
      userInputs: [
        {
          action: 'ilp_prepare',
          id: 'pkt-9',
          trader: alicePeer,
          packetBase64: serializeIlpPrepare({
            amount: '1000000',
            expiresAt: nowMs + 60_000,
            executionCondition: deriveStreamFulfillment(sharedSecretHex, p9).executionCondition,
            destination: dest,
            data: p9,
          }).toString('base64'),
        },
        {
          action: 'ilp_prepare',
          id: 'stateless-near',
          trader: alicePeer,
          packetBase64: serializeIlpPrepare({
            amount: '1000000',
            expiresAt: nowMs + 60_000,
            executionCondition: nearCondition,
            destination: statelessNearDest,
            data: nearPreimage,
          }).toString('base64'),
        },
        {
          action: 'ilp_prepare',
          id: 'err-t04',
          trader: alicePeer,
          packetBase64: serializeIlpPrepare({
            amount: '1000000',
            expiresAt: nowMs + 60_000,
            executionCondition: deriveStreamFulfillment(sharedSecretHex, p10).executionCondition,
            destination: dest,
            data: p10,
          }).toString('base64'),
        },
        {
          action: 'close_ilp_stream',
          trader: alicePeer,
          sessionId,
        },
      ],
    });
    state = r5.state;
    assert.equal(r5.outputs.find((o) => o.id === 'pkt-9').outcome, 'fulfill');
    const nearOut = r5.outputs.find((o) => o.id === 'stateless-near');
    assert.equal(nearOut.outcome, 'fulfill');
    assert.equal(nearOut.destAddr, 'alice.near');
    assert.equal(
      deserializeIlpPacket(Buffer.from(r5.outputs.find((o) => o.id === 'err-t04').packetBase64, 'base64')).data.code,
      'T04',
      'Zero-balance STREAM packet MUST reject with ILP T04'
    );

    const closeEv = r5.outputs.find((o) => o.type === 'ilp_stream_closed');
    assert.equal(closeEv.status, 'closed');
    assert.ok(BigInt(closeEv.settledAmount) > 0n);
    const nearIntent = r5.intents.find((i) => i.type === 'near_payment');
    const solCloseIntent = r5.intents.find((i) => i.type === 'solana_payment');
    assert.equal(nearIntent.destAddr, 'alice.near');
    assert.equal(solCloseIntent.asset, 'USDC_SOL');

    // Verify exact conservation: total settled across both Solana intents === totalOutAtomic
    const totalSettled = BigInt(r4.intents[0].amount) + BigInt(solCloseIntent.amount);
    assert.equal(totalSettled.toString(), closeEv.totalOutAtomic);
  });

  it('runs live 5-node HotPocket full trilogy cluster (Everlink hpws + Sovereign Mesh 127.0.0.1 + Safe Enclave KEK -> 4-of-5 FROST USDC_SOL payout)', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-trilogy-5node-'));
    const xahSubmitted = [];
    const solSubmitted = [];
    const solBlockhash = encodeSolanaBase58(crypto.randomBytes(32));

    const xahServer = await startRawServer((req, bodyBuf) => {
      const rpc = JSON.parse(bodyBuf.toString('utf8'));
      if (rpc.method === 'account_tx') return { body: { result: { status: 'success', ledger_index_max: 500, transactions: [] } } };
      if (rpc.method === 'account_info') return { body: { result: { status: 'success', account_data: { Sequence: 15 } } } };
      if (rpc.method === 'submit') {
        const blob = rpc.params[0].tx_blob;
        if (!xahSubmitted.includes(blob)) xahSubmitted.push(blob);
        return { body: { result: { engine_result: 'tesSUCCESS', tx_json: { hash: crypto.randomBytes(32).toString('hex').toUpperCase() } } } };
      }
      return { body: { result: { status: 'success' } } };
    });

    const solServer = await startRawServer((req, bodyBuf) => {
      const rpc = JSON.parse(bodyBuf.toString('utf8'));
      if (rpc.method === 'getSignaturesForAddress') return { body: { jsonrpc: '2.0', id: rpc.id, result: [] } };
      if (rpc.method === 'getLatestBlockhash') {
        return { body: { jsonrpc: '2.0', id: rpc.id, result: { value: { blockhash: solBlockhash, lastValidBlockHeight: 888888 } } } };
      }
      if (rpc.method === 'sendTransaction') {
        const parsed = parseSignedSolanaTx(Buffer.from(rpc.params[0], 'base64'));
        assert.equal(parsed.signatureValid, true, '4-of-5 ed25519_FROST Solana USDC_SOL SPL payout MUST verify');
        if (!solSubmitted.some((s) => s.txid === parsed.txid)) {
          solSubmitted.push({ txid: parsed.txid, parsed });
        }
        return { body: { jsonrpc: '2.0', id: rpc.id, result: parsed.txid } };
      }
      return { body: { jsonrpc: '2.0', id: rpc.id, result: null } };
    });

    try {
      // 1. Verify Sovereign Mesh local-daemon profile & loopback probe
      const meshRpc = buildSovereignMeshRpcConfig({
        network: 'mainnet',
        includeSafeEnclaveLocal: false,
        ports: { XAH: xahServer.port, SOL: solServer.port },
      });
      assert.equal(SOVEREIGN_MESH_DAEMON_PORTS.BTC.port, 38332);
      assert.equal(SOVEREIGN_MESH_DAEMON_PORTS.XAH.port, 16005);
      assert.equal(meshRpc.xah.rpcUrls[0], `http://127.0.0.1:${xahServer.port}`);
      assert.equal(meshRpc.sol.rpcUrls[0], `http://127.0.0.1:${solServer.port}`);

      const probe = await probeLocalSovereignMeshDaemons({
        ports: { XAH: xahServer.port, SOL: solServer.port },
        timeoutMs: 300,
      });
      assert.equal(probe.daemons.XAH.reachable, true);
      assert.equal(probe.daemons.SOL.reachable, true);

      // 2. Spin up 5 independent HotPocket validators with distinct Safe Enclave KEKs + requireUserSignatures=true
      const nodes = Array.from({ length: 5 }, (_, i) => {
        const priv = crypto.randomBytes(32);
        const pub = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
        const nodeRoot = path.join(tmpRoot, `node-${i + 1}`);
        const stateDir = path.join(nodeRoot, 'contract_fs', 'state');
        const keyDir = path.join(nodeRoot, 'keys');
        const cacheDir = path.join(nodeRoot, 'cache');
        const kekFile = path.join(nodeRoot, 'superdex_kek');
        fs.mkdirSync(stateDir, { recursive: true });
        fs.writeFileSync(kekFile, crypto.randomBytes(32).toString('hex'), { mode: 0o400 });
        return { pub, stateDir, keyDir, cacheDir, kekFile };
      }).sort((a, b) => (a.pub < b.pub ? -1 : 1));

      const activeRpc = {
        pollEveryRounds: 1,
        xah: meshRpc.xah,
        sol: meshRpc.sol,
      };
      const bridges = nodes.map(
        (n) => new SuperDexLiveBridge({ keyDir: n.keyDir, cacheDir: n.cacheDir, rpcConfig: activeRpc, timeoutMs: 3000 })
      );

      let lcl = 0;
      let ts = 1_767_600_000_000;
      const runCluster = async ({ userMessages = [], readonly = false } = {}) => {
        lcl += 1;
        ts += 2000;
        const pipe = new AsyncNplPipe(nodes.map((n) => n.pub));
        return Promise.all(
          nodes.map((n, idx) => {
            const nodeConfig = {
              ...BASE_CONFIG,
              clusterId: 'superdex-trilogy-live',
              quorumThreshold: 4,
              quorumSize: 5,
              requireUserSignatures: true,
              maxHourlyOutflowBps: 9000,
              payChannelSweepThresholdAtomic: '5000000',
              safeEnclave: { requireKek: true, kekPath: n.kekFile },
              rpc: activeRpc,
            };
            const ctx = makeRoundCtx({
              nodePubKey: n.pub,
              pipe,
              lclSeqNo: lcl,
              timestamp: ts,
              userMessages,
              readonly,
            });
            return runHotPocketRound(ctx, {
              stateDir: n.stateDir,
              keyDir: n.keyDir,
              config: nodeConfig,
              bridge: bridges[idx],
            }).then((res) => ({ res, replies: ctx._replies }));
          })
        );
      };

      // Round 1: Live 4-of-5 dual-curve FROST DKG under distinct per-node Safe Enclave KEKs
      const r1 = await runCluster();
      assert.ok(r1[0].res.state.vaultAddresses.SOL);
      assert.ok(r1[0].res.state.vaultAddresses.XAH);

      // Seed multi-hop pools & an observed Xahau PayChannel deterministically on all 5 nodes
      const chId = crypto.randomBytes(32).toString('hex').toLowerCase();
      const alicePriv = crypto.randomBytes(32);
      const aliceHpPub = `ed${Buffer.from(ed25519.getPublicKey(alicePriv)).toString('hex')}`;
      const aliceXahSeed = encodeXrplEd25519Seed(crypto.randomBytes(16));
      const aliceXahKp = deriveXrplKeypairFromSecret(aliceXahSeed);
      const aliceSol = solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))));

      for (const n of nodes) {
        const sf = path.join(n.stateDir, 'state.json');
        const st = JSON.parse(fs.readFileSync(sf, 'utf8'));
        seedDeepMultiHopLiquidity(st);
        st.payChannels[chId] = {
          channelIdHex: chId,
          chain: 'XAH',
          asset: 'XAH',
          trader: aliceHpPub,
          account: aliceXahKp.account,
          publicKeyHex: aliceXahKp.signingPubKeyHex,
          capacityAtomic: '50000000',
          creditedAtomic: '0',
          sweptOnLedgerAtomic: '0',
          boundPeerKey: null,
        };
        fs.writeFileSync(sf, JSON.stringify(st, null, 2));
      }

      // Readonly Everlink `{"t":"info"}` + `ilp_quote`
      const infoRound = await runCluster({
        readonly: true,
        userMessages: [
          {
            publicKey: aliceHpPub,
            payloads: [
              { t: 'info' },
              { type: 'ilp_quote', inputAsset: 'XAH', outputAsset: 'USDC_SOL', amountIn: '2000000' },
            ],
          },
        ],
      });
      const infoReply = infoRound[0].replies.find((r) => r.data.t === 'info')?.data;
      assert.equal(infoReply.ok, true);
      assert.equal(infoReply.address, 'g.superdex');
      const quoteReply = infoRound[0].replies.find((r) => r.data.type === 'ilp_quote')?.data;
      assert.equal(quoteReply.ok, true);
      assert.ok(BigInt(quoteReply.amountOut) > 0n);

      // Round 2: Spoofed `_hpAuthenticated` on unsigned `open_ilp_stream` MUST be rejected, while properly signed `open_ilp_stream` succeeds!
      const sharedSecretHex = crypto.randomBytes(32).toString('hex');
      const receiptSeedHex = crypto.randomBytes(32).toString('hex');
      const sessionId = 'live-trilogy-stream';

      const spoofedUnsigned = {
        action: 'open_ilp_stream',
        trader: aliceHpPub,
        _hpAuthenticated: true,
        sessionId: 'spoofed-stream',
        inputAsset: 'XAH',
        outputAsset: 'USDC_SOL',
        destChain: 'SOL',
        destAddr: aliceSol,
        sharedSecretHex,
      };
      const signedOpen = signUserInput(
        {
          action: 'open_ilp_stream',
          trader: aliceHpPub,
          nonce: 1,
          sessionId,
          inputAsset: 'XAH',
          outputAsset: 'USDC_SOL',
          destChain: 'SOL',
          destAddr: aliceSol,
          route: ['XAH', 'EVR', 'BTC', 'USDC_SOL'],
          sharedSecretHex,
          receiptSeedHex,
          maxPacketAtomic: '3000000',
          settleThresholdAtomic: '4000000',
        },
        alicePriv
      );

      const r2 = await runCluster({
        userMessages: [{ publicKey: aliceHpPub, payloads: [spoofedUnsigned, signedOpen] }],
      });
      const r2Outs = r2[0].res.outputs;
      assert.equal(r2Outs.find((o) => o.type === 'action_rejected')?.error, 'missing_user_signature');
      assert.equal(r2Outs.find((o) => o.type === 'ilp_stream_opened')?.sessionId, sessionId);

      // Round 3: Native Everlink `hpws` wire frames (`{"t":"claim"}` + 3 pipelined `{"t":"ilp"}` packets) ->
      // clears XAH->EVR->BTC->USDC_SOL -> triggers 4-of-5 ed25519_FROST Solana USDC_SOL SPL TransferChecked broadcast!
      const bindSig = signEverlinkChannelBind(chId, aliceHpPub, aliceXahSeed);
      const claimSig = signPayChannelClaimAny(chId, 8_000_000n, aliceXahSeed);
      const dest = buildSuperDexIlpDestination({ mode: 'stream', sessionId });
      const wirePayloads = [
        { t: 'claim', ch: chId.toUpperCase(), amt: '8000000', sig: claimSig, bind: bindSig },
      ];
      for (let i = 1; i <= 3; i++) {
        const frame = Buffer.from(`live-pkt-${i}`);
        const { executionCondition } = deriveStreamFulfillment(sharedSecretHex, frame);
        const prepBuf = serializeIlpPrepare({
          amount: '2000000',
          expiresAt: ts + 60_000,
          executionCondition,
          destination: dest,
          data: frame,
        });
        wirePayloads.push({ t: 'ilp', id: `live-${i}`, p: prepBuf.toString('base64') });
      }

      const r3 = await runCluster({
        userMessages: [{ publicKey: aliceHpPub, payloads: wirePayloads }],
      });

      // Verify native Everlink wire replies (`claim_ack` + 3 `ilp` Fulfill packets with RFC-39 receipts!)
      const aliceReplies = r3[0].replies.map((r) => r.data);
      const claimAck = aliceReplies.find((m) => m.t === 'claim_ack');
      assert.equal(claimAck.ok, true);
      assert.equal(claimAck.credited, '8000000');

      const ilpReplies = aliceReplies.filter((m) => m.t === 'ilp');
      assert.equal(ilpReplies.length, 3);
      for (const m of ilpReplies) {
        const ful = deserializeIlpPacket(Buffer.from(m.p, 'base64'));
        assert.equal(ful.type, 'fulfill');
        assert.equal(verifyStreamReceipt({ receipt: ful.data.data, seed: receiptSeedHex }).valid, true);
      }

      // Verify real 4-of-5 ed25519_FROST Solana USDC_SOL SPL broadcast + Xahau PayChannelClaim broadcast!
      assert.equal(solSubmitted.length, 1, 'Expected 1 aggregated 4-of-5 FROST Solana USDC_SOL SPL payout');
      assert.equal(solSubmitted[0].parsed.signatureValid, true);
      assert.equal(xahSubmitted.length, 1, 'Expected 1 coalesced 4-of-5 MultiSigned Xahau PayChannelClaim sweep');

      // Verify 100% byte-identical state.json across all 5 nodes while key shares are AES-256-GCM sealed per-node!
      const refHash = hashDir(nodes[0].stateDir);
      for (let i = 0; i < nodes.length; i++) {
        assert.equal(hashDir(nodes[i].stateDir), refHash, `Node ${i + 1} state.json diverged`);
        const sealedEd = JSON.parse(fs.readFileSync(path.join(nodes[i].keyDir, 'ed25519.json'), 'utf8'));
        assert.equal(sealedEd.sealed, true);
      }
    } finally {
      await xahServer.close();
      await solServer.close();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('filters out unconfined stock Evernode hosts via --enclave-only attestation and defaults --autonomous to --seclevel--mid', async () => {
    // Generate RSA-2048 attestation keypair for valid Safe Enclave hosts
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' });

    function makeSignedAttestation(overrides = {}) {
      const payload = {
        timestamp: new Date().toISOString(),
        hostHardening: {
          apparmorEnabled: true,
          apiConfined: true,
          apiProfile: 'sashimono-evernode-api (enforce)',
          sshGuardLoaded: true,
          sshDaemonConfined: true,
          unconfinedAdminSessions: 0,
          ptraceScope: 3,
          ptraceLocked: true,
          apiProfileHash: KNOWN_APPARMOR_PROFILE_HASHES.api[0],
          sshProfileHash: KNOWN_APPARMOR_PROFILE_HASHES.ssh[0],
          teeType: 'sev-snp',
          ...overrides,
        },
      };
      const rawPayload = JSON.stringify(payload);
      const signature = crypto
        .sign('sha256', Buffer.from(rawPayload, 'utf8'), {
          key: privateKey,
          padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
        })
        .toString('base64');
      return { payload, rawPayload, signature, publicKeyPem: pubPem };
    }

    // Build 8 mock Evernode hosts: 3 cheaper/higher-rep unconfined stock hosts + 5 attested Safe Enclave hosts
    const hosts = [
      { domain: 'stock1.cheap.io', ip: '198.51.100.10', asn: 'AS2001', rep: 255, leaseEvr: 0.0001, enclave: 'unconfined' },
      { domain: 'stock2.budget.net', ip: '198.52.100.10', asn: 'AS2002', rep: 254, leaseEvr: 0.0002, enclave: 'missing' },
      { domain: 'stock3.tampered.org', ip: '198.53.100.10', asn: 'AS2003', rep: 253, leaseEvr: 0.0003, enclave: 'tampered' },
      { domain: 'enc1.alpha.cloud', ip: '203.10.1.5', asn: 'AS1001', rep: 200, leaseEvr: 0.01, enclave: 'verified' },
      { domain: 'enc2.beta.host', ip: '203.20.2.5', asn: 'AS1002', rep: 199, leaseEvr: 0.01, enclave: 'verified' },
      { domain: 'enc3.gamma.nodes', ip: '203.30.3.5', asn: 'AS1003', rep: 198, leaseEvr: 0.01, enclave: 'verified' },
      { domain: 'enc4.delta.infra', ip: '203.40.4.5', asn: 'AS1004', rep: 197, leaseEvr: 0.01, enclave: 'verified' },
      { domain: 'enc5.epsilon.run', ip: '203.50.5.5', asn: 'AS1005', rep: 196, leaseEvr: 0.01, enclave: 'verified' },
    ];

    const byAddr = new Map();
    const byDomain = new Map();
    const nsEntries = hosts.map((h) => {
      const acctId20 = crypto.randomBytes(20);
      const addr = encodeClassicAddress(acctId20);
      const keyBuf = Buffer.concat([Buffer.from('455652030000000000000000', 'hex'), acctId20]);
      const dataBuf = Buffer.alloc(143, 0);
      Buffer.from('US', 'ascii').copy(dataBuf, 32);
      dataBuf.writeUInt32LE(10, 84); // maxInstances
      dataBuf.writeUInt32LE(2, 88);  // activeInstances -> 8 freeSlots
      dataBuf.writeUInt8(0, 100);
      dataBuf.writeUInt8(8, 101);
      dataBuf.writeUInt8(0, 102);
      dataBuf.writeUInt8(h.rep, 125);
      // XFL encoding for leaseEvr ~ 0.001..0.01 (mantissa * 10^exp)
      const xfl = (1n << 62n) | (BigInt(97 - 4) << 54n) | BigInt(Math.round(h.leaseEvr * 10000));
      dataBuf.writeBigInt64LE(xfl, 135);
      const rec = { ...h, addr };
      byAddr.set(addr, rec);
      byDomain.set(h.domain, rec);
      return { HookStateKey: keyBuf.toString('hex').toUpperCase(), HookStateData: dataBuf.toString('hex').toUpperCase() };
    });

    const mockHttpReq = async (urlStr) => {
      const u = new URL(urlStr);
      const rec = byDomain.get(u.hostname);
      if (!rec || rec.enclave === 'missing') return { statusCode: 404, text: 'Not Found' };
      if (rec.enclave === 'unconfined') {
        return { statusCode: 200, text: JSON.stringify(makeSignedAttestation({ unconfinedAdminSessions: 1, ptraceScope: 1 })) };
      }
      if (rec.enclave === 'tampered') {
        const bad = makeSignedAttestation();
        bad.payload.hostHardening.teeType = 'tdx'; // mutating signed payload breaks RSA-PSS!
        bad.rawPayload = JSON.stringify(bad.payload);
        return { statusCode: 200, text: JSON.stringify(bad) };
      }
      return { statusCode: 200, text: JSON.stringify(makeSignedAttestation()) };
    };

    // Direct probeHostSafeEnclave checks
    const pGood = await probeHostSafeEnclave('enc1.alpha.cloud', { httpReq: mockHttpReq, requireTee: true });
    assert.equal(pGood.verified, true);
    assert.equal(pGood.teeType, 'sev-snp');
    assert.equal(pGood.signatureVerified, true);

    const pUnconfined = await probeHostSafeEnclave('stock1.cheap.io', { httpReq: mockHttpReq });
    assert.equal(pUnconfined.verified, false);
    const pTampered = await probeHostSafeEnclave('stock3.tampered.org', { httpReq: mockHttpReq });
    assert.equal(pTampered.verified, false);

    // Full discoverEvernodeHosts({ enclaveOnly: true }) drops all 3 cheaper stock hosts and selects ONLY the 5 attested hosts!
    const report = await discoverEvernodeHosts({
      network: 'mainnet',
      count: 5,
      probePorts: false,
      enclaveOnly: true,
      requireTee: true,
      logger: () => {},
      xahauRpcFn: async (_ep, method, params) => {
        if (method === 'account_namespace') return { namespace_entries: nsEntries };
        if (method === 'account_info') {
          const rec = byAddr.get(params.account);
          return { account_data: { Domain: Buffer.from(rec.domain, 'utf8').toString('hex').toUpperCase() } };
        }
        return {};
      },
      dnsLookupFn: async (dom) => ({ address: byDomain.get(dom).ip }),
      asnLookupFn: async (ip) => hosts.find((h) => h.ip === ip).asn,
      probeEnclaveFn: (dom, opts) => probeHostSafeEnclave(dom, { ...opts, httpReq: mockHttpReq }),
    });

    assert.equal(report.enclaveOnly, true);
    assert.equal(report.verifiedEnclaveCount, 5);
    assert.equal(report.selectedCount, 5);
    assert.equal(report.quorumTrust.trusted, true);
    for (const h of report.selectedHosts) {
      assert.equal(h.safeEnclave.verified, true);
      assert.ok(h.domain.startsWith('enc'), `Unconfined host ${h.domain} MUST NOT be selected under --enclave-only`);
    }

    // Verify `--safe-enclave --autonomous --enclave-only` defaults to `--seclevel--mid` (zero human unlock bottleneck)
    const autoOpts = parseArgs(['--stage', 'deploy', '--safe-enclave', '--autonomous', '--enclave-only']);
    assert.equal(autoOpts.safeEnclave, true);
    assert.equal(autoOpts.autonomous, true);
    assert.equal(autoOpts.enclaveOnly, true);
    assert.equal(autoOpts.secLevel, 'mid');

    const imgMid = buildSafeEnclaveImageRef({
      secLevel: autoOpts.secLevel,
      secrets: ['superdex_kek', 'superdex_rpc'],
      volumes: ['keys'],
      extend: 'all',
    });
    assert.ok(imgMid.includes('--seclevel--mid--extend--all--vol--keys--sec--superdex_kek--sec--superdex_rpc'));

    // Explicit --seclevel high still overrides --autonomous when operator wants manual unlock
    const manualOpts = parseArgs(['--stage', 'deploy', '--safe-enclave', '--autonomous', '--seclevel', 'high']);
    assert.equal(manualOpts.secLevel, 'high');
  });
});
