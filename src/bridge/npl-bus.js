'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');

const { canonicalStringify } = require('../core/superdex');
const {
  getSuite,
  generateEphemeralX25519KeyPair,
  encryptDkgShare,
  decryptDkgShare,
  applyTaprootTweak,
  saveKeyShareAtomic,
  loadKeyShare,
  selectRotatedQuorum,
} = require('../crypto/frost');
const { writeSealedJsonAtomic, readSealedJson } = require('../crypto/enclave');
const {
  buildCsvRecoveryScript,
  computeTapLeafHash,
  taprootAddressFromOutputPubX,
  litecoinTaprootAddressFromOutputPubX,
  buildTaprootVaultScriptPubKey,
} = require('../chains/bitcoin-taproot');
const {
  cardanoEnterpriseAddressFromEd25519Pub,
  rawAddressBytesFromCardanoBech32,
} = require('../chains/cardano');
const { solanaAddressFromEd25519Pub } = require('../chains/solana');
const { encodeAlgorandAddress } = require('../chains/algorand');
const { nearImplicitAccountFromEd25519Pub } = require('../chains/near');
const { kaspaAddressFromSchnorrPub32, kaspaScriptPubKeyFromAddress } = require('../chains/kaspa');
const { moveAddressFromEd25519Pub } = require('../chains/sui-iota');
const { encodePolkadotSs58 } = require('../chains/polkadot');
const {
  encodeMoneroAddress,
  deriveMoneroSubaddress,
  bytesLEToScalar,
  scalarToBytesLE,
  pointFromBytes,
  pointToBytes,
  isPrimeSubgroupPoint,
  computePartialKeyImageWithDleq,
  verifyPartialKeyImageDleq,
  aggregateThresholdKeyImage,
  createFrostClsagNonceCommit,
  prepareUnsignedMoneroRingCtTx,
  computeFrostClsagSignShare,
  verifyFrostClsagSignShare,
  finalizeMoneroFrostClsagTx,
  generateKeyDerivation,
  derivationToScalar,
  deriveSubaddressSecretScalar,
} = require('../chains/monero');
const {
  deriveClassicAddressFromEd25519Pub,
  encodeStellarPublicKey,
  signXrplMultiSign,
  assembleXrplMultiSignedTx,
  verifyXrplMultiSignedTx,
  signStellarTx,
  attachStellarSignatures,
  verifyStellarEnvelopeSignatures,
} = require('../chains/tx-codecs');

const toHex = (u8) => Buffer.from(u8).toString('hex');
const toU8 = (h) => new Uint8Array(Buffer.from(h, 'hex'));

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function membersDigest(members, config = null) {
  return sha256Hex(JSON.stringify({
    members: [...members].sort(),
    vaultAccounts: config?.vaultAccounts || null,
    btcNetwork: config?.btcNetwork || 'mainnet',
  }));
}

/**
 * Single-consumer HotPocket NPL multiplexer for one consensus round.
 * Enforces strict UNL membership and one-vote-per-sender per named election
 * to prevent ballot-stuffing across concurrent DKG, observation, and signing exchanges.
 */
class NplBroker {
  constructor(ctx) {
    this.ctx = ctx;
    this.myPubKey = ctx.publicKey;
    this.members = (ctx.unl ? ctx.unl.list() : [])
      .map((n) => n.publicKey)
      .sort();
    this.memberSet = new Set(this.members);
    this.elections = new Map(); // name -> { votesBySender: Map<pub, data>, waiters: Set<fn> }

    if (ctx.unl && !ctx.readonly) {
      ctx.unl.onMessage((node, msgBuf) => {
        const sender = node?.publicKey;
        if (!sender || !this.memberSet.has(sender)) return;
        let parsed;
        try {
          parsed = JSON.parse(Buffer.isBuffer(msgBuf) ? msgBuf.toString('utf8') : String(msgBuf));
        } catch {
          return;
        }
        if (!parsed || typeof parsed.e !== 'string') return;
        const el = this._ensureElection(parsed.e);
        if (el.votesBySender.has(sender)) return; // first vote per sender wins
        el.votesBySender.set(sender, parsed.d);
        for (const w of el.waiters) w();
      });
    }
  }

  _ensureElection(name) {
    if (!this.elections.has(name)) {
      this.elections.set(name, { votesBySender: new Map(), waiters: new Set() });
    }
    return this.elections.get(name);
  }

  async vote(
    name,
    data,
    {
      expected = this.members.length,
      timeoutMs = 4000,
      quorum = null,
      quorumGraceMs = 250,
      requireAll = false,
      canSettle = null,
    } = {}
  ) {
    const el = this._ensureElection(name);
    if (data !== undefined && this.ctx.unl && !this.ctx.readonly) {
      await this.ctx.unl.send(JSON.stringify({ e: name, d: data }));
    }

    const effQuorum = requireAll
      ? expected
      : Math.min(
          expected,
          Math.max(1, Number(quorum ?? (this.members.length >= 4 ? Math.ceil((2 * this.members.length) / 3) : expected)))
        );

    await new Promise((resolve) => {
      let settled = false;
      let graceTimer = null;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (graceTimer) clearTimeout(graceTimer);
        el.waiters.delete(check);
        resolve();
      };
      const check = () => {
        if (el.votesBySender.size >= expected) {
          done();
          return;
        }
        if (typeof canSettle === 'function' && canSettle(el.votesBySender)) {
          done();
          return;
        }
        if (!requireAll && !graceTimer && el.votesBySender.size >= effQuorum && effQuorum < expected) {
          const grace = Math.min(timeoutMs, Math.max(25, Number(quorumGraceMs ?? 250)));
          graceTimer = setTimeout(done, grace);
          if (graceTimer.unref) graceTimer.unref();
        }
      };
      const timer = setTimeout(done, timeoutMs);
      if (timer.unref) timer.unref();
      el.waiters.add(check);
      check();
    });

    return [...el.votesBySender.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([sender, d]) => ({ sender, data: d }));
  }
}

/**
 * Deterministic BFT supermajority agreement over NPL votes.
 * Ties broken strictly by canonical SHA-256 digest order so all honest nodes agree.
 */
function bftAgree(votes, threshold) {
  const tally = new Map();
  for (const v of votes || []) {
    if (!v || v.data === undefined) continue;
    const canon = canonicalStringify(v.data);
    const digest = sha256Hex(canon);
    const rec = tally.get(digest) || { count: 0, value: v.data };
    rec.count += 1;
    tally.set(digest, rec);
  }
  const ranked = [...tally.entries()].sort((a, b) => b[1].count - a[1].count || (a[0] < b[0] ? -1 : 1));
  if (ranked.length > 0 && ranked[0][1].count >= threshold) {
    return { agreed: true, value: ranked[0][1].value, count: ranked[0][1].count };
  }
  return { agreed: false, value: null, count: ranked.length > 0 ? ranked[0][1].count : 0 };
}

// ---------------------------------------------------------------------------
// Per-Node Local L1 MultiSign Ed25519 Key (0o600 outside consensus stateDir)
// ---------------------------------------------------------------------------
function ensureLocalL1Signer(keyDir, enclaveOpts = {}) {
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  const file = path.join(keyDir, 'l1-signer.json');
  const existing = readSealedJson(file, { ...enclaveOpts, expectedLabel: 'l1-signer.json' });
  if (existing) {
    return {
      ...existing,
      privKey: Buffer.from(existing.privKeyHex, 'hex'),
      pubKey: Buffer.from(existing.pubKeyHex, 'hex'),
    };
  }
  const privKey = crypto.randomBytes(32);
  const pubKey = Buffer.from(ed25519.getPublicKey(privKey));
  const record = {
    privKeyHex: privKey.toString('hex'),
    pubKeyHex: pubKey.toString('hex'),
    xrplAccount: deriveClassicAddressFromEd25519Pub(pubKey),
    stellarAddress: encodeStellarPublicKey(pubKey),
  };
  writeSealedJsonAtomic(file, record, { ...enclaveOpts, label: 'l1-signer.json' });
  return { ...record, privKey, pubKey };
}

// ---------------------------------------------------------------------------
// Live 3-Exchange RFC 9591 FROST DKG over HotPocket NPL
// ---------------------------------------------------------------------------
async function runLiveFrostDkgOverNpl({
  ctx,
  broker,
  curve,
  threshold,
  merkleRoot = null,
  sessionTag,
  timeoutMs = 5000,
}) {
  const { curve: normCurve, FROST } = getSuite(curve);
  const members = broker.members;
  const n = members.length;
  const myIndex = members.indexOf(ctx.publicKey);
  if (myIndex < 0) throw new Error('Current node is not in active UNL');
  const idByMember = new Map(members.map((pub, idx) => [pub, FROST.Identifier.fromNumber(idx + 1)]));
  const myId = idByMember.get(ctx.publicKey);

  const r1 = FROST.DKG.round1(myId, { min: threshold, max: n });
  const eph = generateEphemeralX25519KeyPair();
  const sessionId = `${normCurve}-${sessionTag}`;

  try {
    // Exchange 1: DKG Round-1 commitments + proof of knowledge + ephemeral X25519 pubkey
    const v1 = await broker.vote(
      `dkg1-${sessionId}`,
      {
        id: myId,
        commitmentHex: r1.public.commitment.map(toHex),
        pokHex: toHex(r1.public.proofOfKnowledge),
        x25519PubHex: toHex(eph.publicKey),
      },
      { expected: n, timeoutMs, requireAll: true }
    );

    const r1ByMember = new Map();
    for (const v of v1) {
      const expectedId = idByMember.get(v.sender);
      if (!expectedId || !v.data || v.data.id !== expectedId) continue;
      if (!Array.isArray(v.data.commitmentHex) || !v.data.pokHex || !v.data.x25519PubHex) continue;
      r1ByMember.set(v.sender, {
        id: expectedId,
        x25519Pub: toU8(v.data.x25519PubHex),
        publicPkg: {
          identifier: expectedId,
          commitment: v.data.commitmentHex.map(toU8),
          proofOfKnowledge: toU8(v.data.pokHex),
        },
      });
    }
    if (r1ByMember.size !== n) {
      throw new Error(`DKG round 1 incomplete for ${normCurve}: ${r1ByMember.size}/${n}`);
    }

    const others = members.filter((m) => m !== ctx.publicKey);
    const othersR1 = others.map((m) => r1ByMember.get(m).publicPkg);

    // Exchange 2: Pairwise X25519 + HKDF-SHA256 + AES-256-GCM encrypted Round-2 secret shares
    const r2Map = FROST.DKG.round2(r1.secret, othersR1);
    const encryptedShares = {};
    for (const peer of others) {
      const peerInfo = r1ByMember.get(peer);
      encryptedShares[peerInfo.id] = encryptDkgShare({
        senderId: myId,
        receiverId: peerInfo.id,
        senderX25519Priv: eph.secretKey,
        receiverX25519Pub: peerInfo.x25519Pub,
        shareBytes: r2Map[peerInfo.id].signingShare,
        sessionId,
      });
    }

    const v2 = await broker.vote(
      `dkg2-${sessionId}`,
      { id: myId, shares: encryptedShares },
      { expected: n, timeoutMs, requireAll: true }
    );

    const receivedR2 = [];
    for (const peer of others) {
      const peerInfo = r1ByMember.get(peer);
      const msg = v2.find((x) => x.sender === peer && x.data?.id === peerInfo.id);
      const env = msg?.data?.shares?.[myId];
      if (!env) throw new Error(`DKG round 2 missing share from ${peer.slice(0, 10)}`);
      const plainBytes = decryptDkgShare({
        envelope: env,
        receiverX25519Priv: eph.secretKey,
        senderX25519Pub: peerInfo.x25519Pub,
        sessionId,
      });
      receivedR2.push({ identifier: peerInfo.id, signingShare: plainBytes });
    }

    // Round 3: Finalize shares + optional BIP-341 TapTweak(internalPubX, merkleRoot)
    let finalized = FROST.DKG.round3(r1.secret, othersR1, receivedR2);
    let taproot = null;
    let groupPubKey;
    if (normCurve === 'schnorr') {
      const tweaked = applyTaprootTweak(finalized, merkleRoot);
      finalized = { secret: tweaked.secret, public: tweaked.public };
      taproot = tweaked.taproot;
      groupPubKey = tweaked.taproot.outputPubX;
    } else {
      groupPubKey = Buffer.from(finalized.public.commitments[0]);
    }

    // Exchange 3: Confirm every node derived the exact same group public key!
    const groupPubKeyHex = groupPubKey.toString('hex');
    const v3 = await broker.vote(
      `dkg3-${sessionId}`,
      { id: myId, groupPubKeyHex },
      { expected: n, timeoutMs, requireAll: true }
    );
    if (v3.length !== n || v3.some((x) => x.data?.groupPubKeyHex !== groupPubKeyHex)) {
      throw new Error(`DKG round 3 group key mismatch for ${normCurve}`);
    }

    return {
      curve: normCurve,
      id: myId,
      secret: finalized.secret,
      public: finalized.public,
      groupPubKey,
      taproot,
    };
  } finally {
    try {
      if (FROST.DKG.clean) FROST.DKG.clean(r1.secret);
    } catch {
      /* best effort secret zeroing */
    }
  }
}

/**
 * Ensures the cluster holds a UNL-private Monero view key `a` sealed strictly
 * inside `keyDir/xmr-view.json` (never stored in replicated `state.json` and
 * never derivable from public spend key `B`).
 */
async function ensureClusterXmrViewKey({
  ctx,
  broker,
  keyDir,
  membersHash,
  enclaveOpts = {},
  config = {},
  threshold = null,
  sealedXmrVaultAddress = null,
  timeoutMs = 5000,
}) {
  const Fn = ed25519.Point.Fn;
  const viewFile = path.join(keyDir, 'xmr-view.json');

  if (config?.vaultAccounts?.XMR_VIEW_KEY_HEX) {
    const aScalar = bytesLEToScalar(Buffer.from(config.vaultAccounts.XMR_VIEW_KEY_HEX, 'hex'));
    if (aScalar === 0n) throw new Error('Invalid zero XMR_VIEW_KEY_HEX');
    const aBytes = scalarToBytesLE(aScalar);
    const APt = ed25519.Point.BASE.multiply(aScalar);
    const rec = {
      membersHash,
      viewPrivHex: aBytes.toString('hex'),
      viewPubHex: pointToBytes(APt).toString('hex'),
    };
    writeSealedJsonAtomic(viewFile, rec, { ...enclaveOpts, label: 'xmr-view.json' });
    return rec;
  }

  const members = broker.members;
  const n = members.length;
  const effThreshold = Math.min(
    n,
    Math.max(1, Number(threshold ?? config?.quorumThreshold ?? Math.max(2, Math.ceil((2 * n) / 3))))
  );

  const existing = readSealedJson(viewFile, { ...enclaveOpts, expectedLabel: 'xmr-view.json' });
  const localHave = Boolean(existing && existing.membersHash === membersHash && existing.viewPrivHex && existing.viewPubHex);
  const vkCheck = await broker.vote(
    `xmr-vk-check-${ctx.lclSeqNo}`,
    { ready: localHave, viewPubHex: localHave ? existing.viewPubHex : null },
    { expected: n, quorum: effThreshold, timeoutMs }
  );
  const matchingVkCount = localHave
    ? vkCheck.filter((v) => v.data?.ready === true && v.data?.viewPubHex === existing.viewPubHex).length
    : 0;
  // Quorum-ready fast path: never require all n/n hosts when >= threshold hosts hold the sealed view key!
  if (localHave && matchingVkCount >= effThreshold) {
    return existing;
  }
  const anyPeerHasViewKey = vkCheck.some((v) => v.data?.ready === true && Boolean(v.data?.viewPubHex));
  if (localHave || Boolean(sealedXmrVaultAddress) || anyPeerHasViewKey) {
    // Anti-key-wipe seal: never regenerate a brand-new Monero view key once a cluster already sealed one
    if (localHave) return existing;
    throw new Error('local_xmr_view_key_missing_for_sealed_cluster');
  }

  const sessionId = `xmr-vk-${ctx.lclSeqNo}-${membersHash.slice(0, 8)}`;

  // Generate random non-zero local contribution a_i, commitment A_i = a_i * G, and Schnorr PoK
  let myShareScalar = 0n;
  while (myShareScalar === 0n) myShareScalar = bytesLEToScalar(crypto.randomBytes(32));
  const myShareBytes = scalarToBytesLE(myShareScalar);
  const myCommitBytes = pointToBytes(ed25519.Point.BASE.multiply(myShareScalar));
  const myCommitHex = myCommitBytes.toString('hex');
  let myPokNonce = 0n;
  while (myPokNonce === 0n) myPokNonce = bytesLEToScalar(crypto.randomBytes(32));
  const myPokRBytes = pointToBytes(ed25519.Point.BASE.multiply(myPokNonce));
  const pokChallenge = (senderPub, commitBuf, rBuf) => {
    const h = crypto.createHash('sha256')
      .update('SDEX_XMR_VK_POK:')
      .update(String(sessionId))
      .update(':')
      .update(String(senderPub))
      .update(commitBuf)
      .update(rBuf)
      .digest();
    const s = bytesLEToScalar(h);
    return s === 0n ? 1n : s;
  };
  const myPokC = pokChallenge(ctx.publicKey, myCommitBytes, myPokRBytes);
  const myPokS = Fn.add(myPokNonce, Fn.mul(myPokC, myShareScalar));
  const eph = generateEphemeralX25519KeyPair();

  const v1 = await broker.vote(
    `xmr-vk1-${sessionId}`,
    {
      commitHex: myCommitHex,
      x25519PubHex: toHex(eph.publicKey),
      pokRHex: myPokRBytes.toString('hex'),
      pokSHex: scalarToBytesLE(myPokS).toString('hex'),
    },
    { expected: n, timeoutMs, requireAll: true }
  );
  const r1ByMember = new Map();
  for (const v of v1) {
    if (!v.data?.commitHex || !v.data?.x25519PubHex || !v.data?.pokRHex || !v.data?.pokSHex) continue;
    const commitHex = String(v.data.commitHex).toLowerCase();
    const commitPt = pointFromBytes(commitHex);
    if (!isPrimeSubgroupPoint(commitPt)) {
      throw new Error(`XMR view-key commitment not in prime subgroup from ${v.sender.slice(0, 10)}`);
    }
    const rPt = pointFromBytes(String(v.data.pokRHex).toLowerCase());
    if (!isPrimeSubgroupPoint(rPt)) {
      throw new Error(`XMR view-key PoK R not in prime subgroup from ${v.sender.slice(0, 10)}`);
    }
    const c = pokChallenge(v.sender, Buffer.from(commitHex, 'hex'), Buffer.from(String(v.data.pokRHex).toLowerCase(), 'hex'));
    const s = bytesLEToScalar(Buffer.from(String(v.data.pokSHex).toLowerCase(), 'hex'));
    const lhs = ed25519.Point.BASE.multiply(s);
    const rhs = rPt.add(commitPt.multiply(c));
    if (!lhs.equals(rhs)) {
      throw new Error(`XMR view-key Schnorr PoK invalid from ${v.sender.slice(0, 10)}`);
    }
    r1ByMember.set(v.sender, {
      commitHex,
      x25519Pub: toU8(v.data.x25519PubHex),
    });
  }
  if (r1ByMember.size !== n) {
    throw new Error(`XMR view-key round 1 incomplete: ${r1ByMember.size}/${n}`);
  }

  const others = members.filter((m) => m !== ctx.publicKey);
  const encryptedShares = {};
  for (const peer of others) {
    const peerInfo = r1ByMember.get(peer);
    encryptedShares[peer] = encryptDkgShare({
      senderId: ctx.publicKey,
      receiverId: peer,
      senderX25519Priv: eph.secretKey,
      receiverX25519Pub: peerInfo.x25519Pub,
      shareBytes: myShareBytes,
      sessionId,
    });
  }

  const v2 = await broker.vote(
    `xmr-vk2-${sessionId}`,
    { shares: encryptedShares },
    { expected: n, timeoutMs, requireAll: true }
  );

  let sumScalar = myShareScalar;
  for (const peer of others) {
    const peerInfo = r1ByMember.get(peer);
    const msg = v2.find((x) => x.sender === peer);
    const env = msg?.data?.shares?.[ctx.publicKey];
    if (!env) throw new Error(`XMR view-key round 2 missing share from ${peer.slice(0, 10)}`);
    const plainBytes = decryptDkgShare({
      envelope: env,
      receiverX25519Priv: eph.secretKey,
      senderX25519Pub: peerInfo.x25519Pub,
      sessionId,
    });
    const peerScalar = bytesLEToScalar(plainBytes);
    const checkCommit = pointToBytes(ed25519.Point.BASE.multiply(peerScalar)).toString('hex');
    if (checkCommit !== peerInfo.commitHex) {
      throw new Error(`XMR view-key commitment mismatch from ${peer.slice(0, 10)}`);
    }
    sumScalar = Fn.add(sumScalar, peerScalar);
  }
  if (sumScalar === 0n) {
    throw new Error('xmr_view_key_sum_is_zero');
  }

  const viewPrivHex = scalarToBytesLE(sumScalar).toString('hex');
  const viewPubHex = pointToBytes(ed25519.Point.BASE.multiply(sumScalar)).toString('hex');
  const v3 = await broker.vote(
    `xmr-vk3-${sessionId}`,
    { viewPubHex },
    { expected: n, timeoutMs, requireAll: true }
  );
  if (v3.length !== n || v3.some((m) => String(m?.data?.viewPubHex || '').toLowerCase() !== viewPubHex)) {
    throw new Error('xmr_view_key_final_confirm_mismatch');
  }
  const rec = { membersHash, viewPrivHex, viewPubHex };
  writeSealedJsonAtomic(viewFile, rec, { ...enclaveOpts, label: 'xmr-view.json' });
  return rec;
}

function buildPublicXmrSubaddressPool({ spendPubKey, viewPrivHex, network = 'mainnet', count = 64 }) {
  const pool = {};
  const viewPriv = Buffer.from(viewPrivHex, 'hex');
  for (let minor = 1; minor <= count; minor++) {
    const sub = deriveMoneroSubaddress({ spendPubKey, viewPrivKey: viewPriv, major: 0, minor, network });
    pool[String(minor)] = sub.address;
  }
  return pool;
}

/**
 * Ensures the cluster holds matching 5-of-7 dual-curve FROST keys + per-node L1 MultiSign keys
 * in `keyDir` (strictly outside HotPocket's consensus `stateDir`).
 */
async function ensureClusterFrostKeys({ ctx, broker, keyDir, config, sealedVaultAddresses = null, timeoutMs = 5000 }) {
  if (config?.zeroOperatorCustody === true && config?.recoveryPubXHex) {
    throw new Error('zero_operator_custody_forbids_single_key_recovery_leaf');
  }
  const enclaveOpts = config?.safeEnclave && typeof config.safeEnclave === 'object' ? { ...config.safeEnclave } : {};
  const l1Signer = ensureLocalL1Signer(keyDir, enclaveOpts);
  const membersHash = membersDigest(broker.members, config);
  const rawThreshold = Number(config.quorumThreshold ?? Math.max(2, Math.ceil((2 * broker.members.length) / 3)));
  const threshold = Math.min(broker.members.length, Math.max(1, rawThreshold));
  const metaFile = path.join(keyDir, 'cluster-meta.json');

  let btcPkg = loadKeyShare(keyDir, 'btc-schnorr.json', enclaveOpts);
  let edPkg = loadKeyShare(keyDir, 'ed25519.json', enclaveOpts);
  let meta = readSealedJson(metaFile, { ...enclaveOpts, expectedLabel: 'cluster-meta.json' });
  const localReady = Boolean(btcPkg && edPkg && meta && meta.membersHash === membersHash);

  const statusVotes = await broker.vote(
    `key-status-${ctx.lclSeqNo}`,
    {
      ready: localReady,
      membersHash,
      btcVaultAddress: meta?.vaultAddresses?.BTC || null,
      l1Signer: {
        pubKeyHex: l1Signer.pubKeyHex,
        xrplAccount: l1Signer.xrplAccount,
        stellarAddress: l1Signer.stellarAddress,
      },
    },
    { expected: broker.members.length, quorum: threshold, timeoutMs }
  );

  const peerL1Signers = {};
  for (const v of statusVotes) {
    if (v.data?.l1Signer) peerL1Signers[v.sender] = v.data.l1Signer;
  }

  const sealedBtcVault = sealedVaultAddresses?.BTC || null;
  const expectedBtcVault = sealedBtcVault || meta?.vaultAddresses?.BTC || null;
  const localMatchesSealed = localReady && (!sealedBtcVault || meta?.vaultAddresses?.BTC === sealedBtcVault);
  const matchingReadyCount = statusVotes.filter(
    (v) =>
      v.data?.ready === true &&
      v.data?.membersHash === membersHash &&
      Boolean(v.data?.btcVaultAddress) &&
      (!expectedBtcVault || v.data?.btcVaultAddress === expectedBtcVault)
  ).length;
  // Quorum-ready: >= threshold honest hosts holding matching shares suffices even if 1..f minority hosts rebooted/dropped!
  const clusterReady = localMatchesSealed && matchingReadyCount >= threshold;

  const buildSignerList = (signersMap) => {
    const list = Object.values(signersMap || {});
    return {
      quorum: threshold,
      xrplSigners: list.map((s) => s.xrplAccount).sort(),
      stellarSigners: list.map((s) => s.stellarAddress).sort(),
    };
  };

  const adaNetwork = config.adaNetwork || (config.btcNetwork && config.btcNetwork !== 'mainnet' ? 'preprod' : 'mainnet');
  const ltcNetwork = config.ltcNetwork || (config.btcNetwork && config.btcNetwork !== 'mainnet' ? 'tltc' : 'ltc');
  const xmrNetwork = config.xmrNetwork || (config.btcNetwork && config.btcNetwork !== 'mainnet' ? 'stagenet' : 'mainnet');
  const subaddrCount = Math.max(8, Number(config.xmrSubaddressPoolSize ?? 64));

  if (clusterReady) {
    const mergedSigners = { ...(meta.peerL1Signers || {}), ...peerL1Signers };
    const xmrView = await ensureClusterXmrViewKey({
      ctx,
      broker,
      keyDir,
      membersHash,
      enclaveOpts,
      config,
      threshold,
      sealedXmrVaultAddress: sealedVaultAddresses?.XMR || meta?.vaultAddresses?.XMR || null,
      timeoutMs,
    });
    const xmrVaultAddress =
      meta.vaultAddresses?.XMR ||
      config.vaultAccounts?.XMR ||
      encodeMoneroAddress({
        network: xmrNetwork,
        spendPubKey: edPkg.groupPubKey,
        viewPubKey: Buffer.from(xmrView.viewPubHex, 'hex'),
        isSubaddress: false,
      });
    const xmrSubaddressPool = buildPublicXmrSubaddressPool({
      spendPubKey: edPkg.groupPubKey,
      viewPrivHex: xmrView.viewPrivHex,
      network: xmrNetwork,
      count: subaddrCount,
    });
    const adaDerived = cardanoEnterpriseAddressFromEd25519Pub(edPkg.groupPubKey, adaNetwork);
    const adaVaultAddress = meta.vaultAddresses?.ADA || config.vaultAccounts?.ADA || adaDerived.address;
    const adaAddressHex = meta.adaAddressHex || (
      config.vaultAccounts?.ADA
        ? rawAddressBytesFromCardanoBech32(config.vaultAccounts.ADA).toString('hex')
        : adaDerived.addressHex
    );
    const ltcVaultAddress =
      meta.vaultAddresses?.LTC ||
      config.vaultAccounts?.LTC ||
      litecoinTaprootAddressFromOutputPubX(btcPkg.taproot.outputPubX, ltcNetwork);
    const ltcScriptPubKeyHex = meta.ltcScriptPubKeyHex || meta.btcScriptPubKeyHex;
    const solVaultAddress = meta.vaultAddresses?.SOL || config.vaultAccounts?.SOL || solanaAddressFromEd25519Pub(edPkg.groupPubKey);
    const algoVaultAddress = meta.vaultAddresses?.ALGO || config.vaultAccounts?.ALGO || encodeAlgorandAddress(edPkg.groupPubKey);
    const nearVaultAddress = meta.vaultAddresses?.NEAR || config.vaultAccounts?.NEAR || nearImplicitAccountFromEd25519Pub(edPkg.groupPubKey);
    const masterlessXrplAddr = deriveClassicAddressFromEd25519Pub(edPkg.groupPubKey);
    const xahVaultAccount = meta.vaultAddresses?.XAH || config.vaultAccounts?.XAH || masterlessXrplAddr;
    const xrpVaultAccount =
      meta.vaultAddresses?.XRP ||
      config.vaultAccounts?.XRP ||
      (config.masterlessFrostVaults === true
        ? masterlessXrplAddr
        : deriveClassicAddressFromEd25519Pub(crypto.createHash('sha256').update(edPkg.groupPubKey).digest()));
    const xlmVaultAddress = meta.vaultAddresses?.XLM || config.vaultAccounts?.XLM || encodeStellarPublicKey(edPkg.groupPubKey);
    const kasPrefix = config.kasNetwork && config.kasNetwork !== 'mainnet' ? 'kaspatest' : 'kaspa';
    const kasVaultAddress = meta.vaultAddresses?.KAS || config.vaultAccounts?.KAS || kaspaAddressFromSchnorrPub32(btcPkg.taproot.outputPubX, kasPrefix);
    const kasScriptPubKeyHex = meta.kasScriptPubKeyHex || kaspaScriptPubKeyFromAddress(kasVaultAddress).toString('hex');
    const suiVaultAddress = meta.vaultAddresses?.SUI || config.vaultAccounts?.SUI || moveAddressFromEd25519Pub(edPkg.groupPubKey);
    const iotaVaultAddress = meta.vaultAddresses?.IOTA || config.vaultAccounts?.IOTA || moveAddressFromEd25519Pub(edPkg.groupPubKey);
    const dotVaultAddress = meta.vaultAddresses?.DOT || config.vaultAccounts?.DOT || encodePolkadotSs58(edPkg.groupPubKey, 0);
    const vaultAddresses = {
      ...meta.vaultAddresses,
      LTC: ltcVaultAddress,
      XMR: xmrVaultAddress,
      SOL: solVaultAddress,
      ALGO: algoVaultAddress,
      NEAR: nearVaultAddress,
      XAH: xahVaultAccount,
      XRP: xrpVaultAccount,
      XLM: xlmVaultAddress,
      ADA: adaVaultAddress,
      KAS: kasVaultAddress,
      SUI: suiVaultAddress,
      IOTA: iotaVaultAddress,
      DOT: dotVaultAddress,
    };
    return {
      ready: true,
      freshlyGenerated: false,
      btcPkg,
      edPkg,
      l1Signer,
      peerL1Signers: mergedSigners,
      signerList: buildSignerList(mergedSigners),
      vaultAddresses,
      btcScriptPubKeyHex: meta.btcScriptPubKeyHex,
      ltcScriptPubKeyHex,
      kasScriptPubKeyHex,
      adaAddressHex,
      xmrViewPrivHex: xmrView.viewPrivHex,
      xmrViewPubHex: xmrView.viewPubHex,
      xmrSubaddressPool,
      taproot: btcPkg.taproot,
    };
  }

  // HARD ANTI-KEY-WIPE SEAL: Once any vault has been sealed (in consensus state, local meta, or ANY peer's key-status),
  // NEVER re-run DKG or overwrite existing key shares — return ready=false safely instead!
  const anyPeerAlreadySealed = statusVotes.some((v) => v.data?.ready === true && Boolean(v.data?.btcVaultAddress));
  const clusterAlreadySealed = Boolean(sealedBtcVault) || localReady || anyPeerAlreadySealed;
  if (clusterAlreadySealed) {
    return {
      ready: false,
      error: localReady
        ? `quorum_below_threshold_${matchingReadyCount}_of_${threshold}`
        : 'local_key_share_missing_for_sealed_cluster',
      peerL1Signers,
    };
  }

  if (statusVotes.length < broker.members.length) {
    return { ready: false, error: 'waiting_for_all_unl_members_for_dkg', peerL1Signers };
  }

  // Derive optional OP_CSV TapLeaf merkleRoot from config.recoveryPubXHex (or null for pure BIP-341 key-path tweak)
  let merkleRoot = null;
  if (config.recoveryPubXHex) {
    const csvScript = buildCsvRecoveryScript(
      config.taprootCsvDelayBlocks ?? 2016,
      Buffer.from(config.recoveryPubXHex, 'hex')
    );
    merkleRoot = computeTapLeafHash(csvScript);
  }

  const sessionTag = `${ctx.lclSeqNo}-${membersHash.slice(0, 8)}`;
  btcPkg = await runLiveFrostDkgOverNpl({
    ctx,
    broker,
    curve: 'schnorr',
    threshold,
    merkleRoot,
    sessionTag,
    timeoutMs,
  });
  edPkg = await runLiveFrostDkgOverNpl({
    ctx,
    broker,
    curve: 'ed25519',
    threshold,
    merkleRoot: null,
    sessionTag,
    timeoutMs,
  });
  const xmrView = await ensureClusterXmrViewKey({
    ctx,
    broker,
    keyDir,
    membersHash,
    enclaveOpts,
    config,
    threshold,
    sealedXmrVaultAddress: sealedVaultAddresses?.XMR || null,
    timeoutMs,
  });

  const btcVaultAddress = taprootAddressFromOutputPubX(btcPkg.taproot.outputPubX, config.btcNetwork || 'mainnet');
  const btcScriptPubKeyHex = buildTaprootVaultScriptPubKey(btcPkg.taproot.outputPubX).toString('hex');
  const ltcVaultAddress =
    config.vaultAccounts?.LTC || litecoinTaprootAddressFromOutputPubX(btcPkg.taproot.outputPubX, ltcNetwork);
  const ltcScriptPubKeyHex = btcScriptPubKeyHex;
  const xmrVaultAddress =
    config.vaultAccounts?.XMR ||
    encodeMoneroAddress({
      network: xmrNetwork,
      spendPubKey: edPkg.groupPubKey,
      viewPubKey: Buffer.from(xmrView.viewPubHex, 'hex'),
      isSubaddress: false,
    });
  const xmrSubaddressPool = buildPublicXmrSubaddressPool({
    spendPubKey: edPkg.groupPubKey,
    viewPrivHex: xmrView.viewPrivHex,
    network: xmrNetwork,
    count: subaddrCount,
  });
  const xahVaultAccount = config.vaultAccounts?.XAH || deriveClassicAddressFromEd25519Pub(edPkg.groupPubKey);
  const xrpVaultAccount =
    config.vaultAccounts?.XRP ||
    (config.masterlessFrostVaults === true
      ? deriveClassicAddressFromEd25519Pub(edPkg.groupPubKey)
      : deriveClassicAddressFromEd25519Pub(crypto.createHash('sha256').update(edPkg.groupPubKey).digest()));
  const xlmVaultAddress = config.vaultAccounts?.XLM || encodeStellarPublicKey(edPkg.groupPubKey);
  const adaDerived = cardanoEnterpriseAddressFromEd25519Pub(edPkg.groupPubKey, adaNetwork);
  const adaVaultAddress = config.vaultAccounts?.ADA || adaDerived.address;
  const adaAddressHex = config.vaultAccounts?.ADA
    ? rawAddressBytesFromCardanoBech32(config.vaultAccounts.ADA).toString('hex')
    : adaDerived.addressHex;
  const solVaultAddress = config.vaultAccounts?.SOL || solanaAddressFromEd25519Pub(edPkg.groupPubKey);
  const algoVaultAddress = config.vaultAccounts?.ALGO || encodeAlgorandAddress(edPkg.groupPubKey);
  const nearVaultAddress = config.vaultAccounts?.NEAR || nearImplicitAccountFromEd25519Pub(edPkg.groupPubKey);
  const kasPrefix = config.kasNetwork && config.kasNetwork !== 'mainnet' ? 'kaspatest' : 'kaspa';
  const kasVaultAddress = config.vaultAccounts?.KAS || kaspaAddressFromSchnorrPub32(btcPkg.taproot.outputPubX, kasPrefix);
  const kasScriptPubKeyHex = kaspaScriptPubKeyFromAddress(kasVaultAddress).toString('hex');
  const suiVaultAddress = config.vaultAccounts?.SUI || moveAddressFromEd25519Pub(edPkg.groupPubKey);
  const iotaVaultAddress = config.vaultAccounts?.IOTA || moveAddressFromEd25519Pub(edPkg.groupPubKey);
  const dotVaultAddress = config.vaultAccounts?.DOT || encodePolkadotSs58(edPkg.groupPubKey, 0);

  const vaultAddresses = {
    BTC: btcVaultAddress,
    LTC: ltcVaultAddress,
    XMR: xmrVaultAddress,
    SOL: solVaultAddress,
    ALGO: algoVaultAddress,
    NEAR: nearVaultAddress,
    XAH: xahVaultAccount,
    XRP: xrpVaultAccount,
    XLM: xlmVaultAddress,
    ADA: adaVaultAddress,
    KAS: kasVaultAddress,
    SUI: suiVaultAddress,
    IOTA: iotaVaultAddress,
    DOT: dotVaultAddress,
  };

  const dkgConfirmPayload = {
    btcVaultAddress,
    edGroupPubHex: edPkg.groupPubKey.toString('hex'),
    xmrViewPubHex: xmrView.viewPubHex,
  };
  const dkgConfirmVotes = await broker.vote(
    `dkg-final-confirm-${sessionTag}`,
    dkgConfirmPayload,
    { expected: broker.members.length, timeoutMs, requireAll: true }
  );
  if (
    dkgConfirmVotes.length !== broker.members.length ||
    dkgConfirmVotes.some(
      (v) =>
        v?.data?.btcVaultAddress !== dkgConfirmPayload.btcVaultAddress ||
        v?.data?.edGroupPubHex !== dkgConfirmPayload.edGroupPubHex ||
        v?.data?.xmrViewPubHex !== dkgConfirmPayload.xmrViewPubHex
    )
  ) {
    throw new Error('dkg_final_confirm_mismatch');
  }

  saveKeyShareAtomic(keyDir, 'btc-schnorr.json', btcPkg, enclaveOpts);
  saveKeyShareAtomic(keyDir, 'ed25519.json', edPkg, enclaveOpts);
  const nextMeta = {
    membersHash,
    threshold,
    vaultAddresses,
    btcScriptPubKeyHex,
    ltcScriptPubKeyHex,
    kasScriptPubKeyHex,
    adaAddressHex,
    xmrViewPubHex: xmrView.viewPubHex,
    peerL1Signers,
  };
  writeSealedJsonAtomic(metaFile, nextMeta, { ...enclaveOpts, label: 'cluster-meta.json' });

  return {
    ready: true,
    freshlyGenerated: true,
    btcPkg,
    edPkg,
    l1Signer,
    peerL1Signers,
    signerList: buildSignerList(peerL1Signers),
    vaultAddresses,
    btcScriptPubKeyHex,
    ltcScriptPubKeyHex,
    kasScriptPubKeyHex,
    adaAddressHex,
    xmrViewPrivHex: xmrView.viewPrivHex,
    xmrViewPubHex: xmrView.viewPubHex,
    xmrSubaddressPool,
    taproot: btcPkg.taproot,
  };
}

// ---------------------------------------------------------------------------
// Live 2-Exchange Hardened NPL FROST Signing (Rotated Quorum + verifyShare Blame)
// ---------------------------------------------------------------------------
async function signFrostOverNpl({
  ctx,
  broker,
  curve,
  keyPkg,
  message,
  lclSeqNo,
  quarantinedIds = [],
  tag,
  timeoutMs = 4000,
  faultMode = null,
}) {
  const { FROST, verifySig } = getSuite(curve);
  const msgBytes = message instanceof Uint8Array ? message : new Uint8Array(Buffer.from(message));
  const members = broker.members;
  const n = members.length;
  const min = keyPkg.public.signers.min;
  const idByMember = new Map(members.map((pub, idx) => [pub, FROST.Identifier.fromNumber(idx + 1)]));
  const myId = keyPkg.secret.identifier;

  const localExcluded = new Set(quarantinedIds);
  const blamedSigners = [];

  for (let attempt = 0; attempt < n; attempt++) {
    // Exchange 1: Fresh in-RAM nonces (NEVER persisted to disk!)
    let myCommitObj = null;
    let payload1 = { id: myId, commit: null };
    if (!localExcluded.has(myId) && faultMode !== 'offline') {
      myCommitObj = FROST.commit(keyPkg.secret);
      payload1 = {
        id: myId,
        commit: {
          identifier: myId,
          hidingHex: toHex(myCommitObj.commitments.hiding),
          bindingHex: toHex(myCommitObj.commitments.binding),
        },
      };
    }

    const v1 = await broker.vote(`frost-s1-${tag}-${attempt}`, payload1, { expected: n, quorum: min, timeoutMs });
    const commitById = new Map();
    for (const v of v1) {
      const expectedId = idByMember.get(v.sender);
      if (!expectedId || localExcluded.has(expectedId)) continue;
      const c = v.data?.commit;
      if (!c || c.identifier !== expectedId || !c.hidingHex || !c.bindingHex) continue;
      commitById.set(expectedId, {
        identifier: expectedId,
        hiding: toU8(c.hidingHex),
        binding: toU8(c.bindingHex),
      });
    }

    const selectedIds = selectRotatedQuorum([...commitById.keys()], min, lclSeqNo, attempt, localExcluded);
    if (!selectedIds) {
      return { ok: false, error: 'insufficient_honest_signers', signature: null, blamedSigners };
    }

    const commitmentList = selectedIds.map((id) => commitById.get(id));

    // Exchange 1B: BFT agreement barrier over (selectedIds, commitmentList, msg) to prevent honest share equivocation
    const commitmentListDigest = crypto.createHash('sha256')
      .update(canonicalStringify(commitmentList.map((c) => [c.identifier, toHex(c.hiding), toHex(c.binding)])))
      .digest('hex');
    const msgDigest = crypto.createHash('sha256').update(msgBytes).digest('hex');
    const v1b = await broker.vote(
      `frost-s1b-${tag}-${attempt}`,
      { selectedIds, commitmentListDigest, msgDigest },
      { expected: n, quorum: min, timeoutMs }
    );
    const r1bAgree = (v1b || []).filter(
      (v) =>
        canonicalStringify(v?.data?.selectedIds) === canonicalStringify(selectedIds) &&
        v?.data?.commitmentListDigest === commitmentListDigest &&
        v?.data?.msgDigest === msgDigest
    ).length;
    if (r1bAgree < min) {
      return { ok: false, error: 'frost_round1b_disagreement', signature: null, blamedSigners };
    }

    // Exchange 2: Only selected signers emit partial signature shares; others send null so election resolves fast
    let payload2 = { id: myId, shareHex: null };
    if (selectedIds.includes(myId) && myCommitObj) {
      if (faultMode === 'drop_round2') {
        payload2 = { id: myId, shareHex: null };
      } else {
        let sigShare = FROST.signShare(keyPkg.secret, keyPkg.public, myCommitObj.nonces, commitmentList, msgBytes);
        if (faultMode === 'corrupt_round2') {
          const bad = new Uint8Array(sigShare);
          bad[0] ^= 0xff;
          sigShare = bad;
        }
        payload2 = { id: myId, shareHex: toHex(sigShare) };
      }
    }

    const selectedPubKeys = members.filter((pub) => selectedIds.includes(idByMember.get(pub)));
    const v2 = await broker.vote(`frost-s2-${tag}-${attempt}`, payload2, {
      expected: n,
      quorum: min,
      timeoutMs,
      canSettle: (votesMap) => selectedPubKeys.every((pub) => votesMap.has(pub)),
    });
    const shareById = new Map();
    for (const v of v2) {
      const expectedId = idByMember.get(v.sender);
      if (expectedId && v.data?.id === expectedId && typeof v.data.shareHex === 'string') {
        shareById.set(expectedId, toU8(v.data.shareHex));
      }
    }

    // Identifiable-Abort Verification: run FROST.verifyShare on EVERY selected signer!
    const validShares = {};
    const roundBlame = [];
    for (const id of selectedIds) {
      const sh = shareById.get(id);
      if (!sh) {
        roundBlame.push({ id, reason: 'missing_share', attempt });
        continue;
      }
      let ok = false;
      try {
        ok = FROST.verifyShare(keyPkg.public, commitmentList, msgBytes, id, sh);
      } catch {
        ok = false;
      }
      if (!ok) {
        roundBlame.push({ id, reason: 'invalid_share', attempt });
        continue;
      }
      validShares[id] = sh;
    }

    if (roundBlame.length > 0) {
      for (const b of roundBlame) {
        blamedSigners.push(b);
        localExcluded.add(b.id);
      }
      continue; // Retry immediately on next attempt with blamed nodes excluded!
    }

    const signature = FROST.aggregate(keyPkg.public, commitmentList, msgBytes, validShares);
    if (!verifySig(signature, msgBytes, keyPkg.groupPubKey)) {
      return { ok: false, error: 'aggregate_verification_failed', signature: null, blamedSigners };
    }
    return {
      ok: true,
      signature: Buffer.from(signature),
      selectedIds,
      blamedSigners,
    };
  }

  return { ok: false, error: 'max_attempts_exceeded', signature: null, blamedSigners };
}

// ---------------------------------------------------------------------------
// Live 2-Exchange Hardened Monero FROST-CLSAG Signing (DLEQ Key Images + Blame)
// ---------------------------------------------------------------------------
async function signMoneroFrostClsagOverNpl({
  ctx,
  broker,
  keyPkg,
  xmrViewPrivHex,
  intent,
  ringsByInputKey,
  network = 'mainnet',
  clusterId = 'superdex-v1',
  lclSeqNo,
  quarantinedIds = [],
  tag,
  timeoutMs = 5000,
  faultMode = null,
}) {
  const { FROST } = getSuite('ed25519');
  const members = broker.members;
  const n = members.length;
  const min = keyPkg.public.signers.min;
  const idByMember = new Map(members.map((pub, idx) => [pub, FROST.Identifier.fromNumber(idx + 1)]));
  const myId = keyPkg.secret.identifier;
  const viewPrivBuf = Buffer.from(xmrViewPrivHex, 'hex');

  const inputs = (intent.inputs || []).map((inp) => ({
    ...inp,
    ring: ringsByInputKey instanceof Map ? ringsByInputKey.get(inp.key) : ringsByInputKey[inp.key],
  }));
  if (inputs.length === 0 || inputs.some((i) => !Array.isArray(i.ring) || i.ring.length < 2)) {
    return { ok: false, error: 'invalid_monero_input_rings', blamedSigners: [] };
  }

  const localExcluded = new Set(quarantinedIds);
  const blamedSigners = [];

  for (let attempt = 0; attempt < n; attempt++) {
    // Exchange 1: DLEQ-verified partial key images + fresh in-RAM dual CLSAG nonces per input
    const myNoncesByKey = new Map();
    let payload1 = { id: myId, inputs: null };
    if (!localExcluded.has(myId) && faultMode !== 'offline') {
      const perInput = {};
      for (const inp of inputs) {
        const kiPart = computePartialKeyImageWithDleq({
          signingShareBytes: keyPkg.secret.signingShare,
          verifyingShareBytes: keyPkg.public.verifyingShares[myId],
          outputPubKey32: inp.outPubKeyHex,
          signerId: myId,
        });
        if (faultMode === 'bad_dleq') {
          // Corrupt partial key image while keeping proof to test DLEQ anti-cheat detection
          const badKi = Buffer.from(kiPart.partialKeyImage);
          badKi[0] ^= 0x01;
          kiPart.partialKeyImageHex = badKi.toString('hex');
        }
        const nonceObj = createFrostClsagNonceCommit({ outputPubKey32: inp.outPubKeyHex });
        myNoncesByKey.set(inp.key, nonceObj.nonces);
        perInput[inp.key] = {
          partialKeyImageHex: kiPart.partialKeyImageHex,
          dleqProof: kiPart.dleqProof,
          commit: nonceObj.commit,
        };
      }
      payload1 = { id: myId, inputs: perInput };
    }

    const v1 = await broker.vote(`xmr-s1-${tag}-${attempt}`, payload1, { expected: n, quorum: min, timeoutMs });
    const validR1ById = new Map();
    const r1Blame = [];

    for (const v of v1) {
      const expectedId = idByMember.get(v.sender);
      if (!expectedId || localExcluded.has(expectedId)) continue;
      if (!v.data || v.data.id !== expectedId || !v.data.inputs) continue;

      let allInputsOk = true;
      for (const inp of inputs) {
        const entry = v.data.inputs[inp.key];
        if (!entry || !entry.partialKeyImageHex || !entry.dleqProof || !entry.commit) {
          allInputsOk = false;
          break;
        }
        const dleqOk = verifyPartialKeyImageDleq({
          verifyingShareBytes: keyPkg.public.verifyingShares[expectedId],
          outputPubKey32: inp.outPubKeyHex,
          partialKeyImageBytes: entry.partialKeyImageHex,
          dleqProof: entry.dleqProof,
          signerId: expectedId,
        });
        if (!dleqOk) {
          allInputsOk = false;
          r1Blame.push({ id: expectedId, reason: 'invalid_xmr_key_image_dleq', attempt });
          break;
        }
        try {
          const pts = [
            pointFromBytes(entry.commit.hidingGHex),
            pointFromBytes(entry.commit.bindingGHex),
            pointFromBytes(entry.commit.hidingHpHex),
            pointFromBytes(entry.commit.bindingHpHex),
          ];
          if (pts.some((pt) => !isPrimeSubgroupPoint(pt))) {
            allInputsOk = false;
            r1Blame.push({ id: expectedId, reason: 'invalid_xmr_nonce_commit', attempt });
            break;
          }
        } catch {
          allInputsOk = false;
          r1Blame.push({ id: expectedId, reason: 'invalid_xmr_nonce_commit', attempt });
          break;
        }
      }
      if (allInputsOk) {
        validR1ById.set(expectedId, v.data.inputs);
      }
    }

    for (const b of r1Blame) {
      blamedSigners.push(b);
      localExcluded.add(b.id);
    }

    const selectedIds = selectRotatedQuorum([...validR1ById.keys()], min, lclSeqNo, attempt, localExcluded);
    if (!selectedIds) {
      return { ok: false, error: 'insufficient_honest_xmr_signers', blamedSigners };
    }

    // Aggregate threshold Key Images + prepare deterministic RingCT v2 + CLSAG ring challenges
    const keyImagesByInputKey = new Map();
    const commitsByInputKey = new Map();
    const partialKiByInputKey = new Map();

    for (const inp of inputs) {
      const partialKiMap = new Map();
      const commitMap = new Map();
      for (const id of selectedIds) {
        const e = validR1ById.get(id)[inp.key];
        partialKiMap.set(id, Buffer.from(e.partialKeyImageHex, 'hex'));
        commitMap.set(id, e.commit);
      }
      const deriv = generateKeyDerivation(inp.txPubKeyHex, viewPrivBuf);
      const hs = derivationToScalar(deriv, inp.vout);
      const subOff = deriveSubaddressSecretScalar(viewPrivBuf, inp.subaddrMajor || 0, inp.subaddrMinor || 0);
      const aggI = aggregateThresholdKeyImage({
        outputPubKey32: inp.outPubKeyHex,
        outputDerivationScalar: hs,
        subaddrOffsetScalar: subOff,
        selectedIds,
        partialKeyImagesById: partialKiMap,
      });
      keyImagesByInputKey.set(inp.key, aggI);
      commitsByInputKey.set(inp.key, commitMap);
      partialKiByInputKey.set(inp.key, partialKiMap);
    }

    const prepared = prepareUnsignedMoneroRingCtTx({
      inputs,
      outputs: (intent.outputs || []).map((o) => ({
        address: o.address,
        amountPiconero: BigInt(o.valuePiconero),
        isChange: Boolean(o.isChange),
      })),
      feePiconero: BigInt(intent.feePiconero),
      viewPrivKey: viewPrivBuf,
      spendPubKey: keyPkg.groupPubKey,
      network,
      prfKey32: viewPrivBuf,
      contextTag: `${clusterId}:${lclSeqNo}:${intent.id}:${attempt}`,
      keyImagesByInputKey,
      commitsByInputKey,
      selectedIds,
    });

    // Exchange 1B: BFT agreement barrier over selectedIds + commitments + keyImages before emitting Round-2 CLSAG shares
    const xmrCommitListDigest = crypto.createHash('sha256')
      .update(canonicalStringify(inputs.map((inp) => [
        inp.key,
        selectedIds.map((id) => [id, validR1ById.get(id)[inp.key].partialKeyImageHex, validR1ById.get(id)[inp.key].commit]),
      ])))
      .digest('hex');
    const xmrV1b = await broker.vote(
      `xmr-s1b-${tag}-${attempt}`,
      { selectedIds, commitmentListDigest: xmrCommitListDigest },
      { expected: n, quorum: min, timeoutMs }
    );
    const xmrR1bAgree = (xmrV1b || []).filter(
      (v) =>
        canonicalStringify(v?.data?.selectedIds) === canonicalStringify(selectedIds) &&
        v?.data?.commitmentListDigest === xmrCommitListDigest
    ).length;
    if (xmrR1bAgree < min) {
      return { ok: false, error: 'xmr_frost_round1b_disagreement', blamedSigners };
    }

    // Exchange 2: Partial FROST-CLSAG shares for each input
    let payload2 = { id: myId, shares: null };
    if (selectedIds.includes(myId) && myNoncesByKey.size === inputs.length) {
      if (faultMode === 'drop_round2') {
        payload2 = { id: myId, shares: null };
      } else {
        const sharesObj = {};
        for (const cCtx of prepared.clsagContexts) {
          let sh = computeFrostClsagSignShare({
            signingShareBytes: keyPkg.secret.signingShare,
            signerId: myId,
            selectedIds,
            nonces: myNoncesByKey.get(cCtx.inputKey),
            bindingRho: cCtx.rhosById.get(myId),
            cReal: cCtx.cReal,
            muP: cCtx.muP,
          });
          if (faultMode === 'corrupt_round2') {
            const bad = Buffer.from(sh);
            bad[0] ^= 0xff;
            sh = bad;
          }
          sharesObj[cCtx.inputKey] = sh.toString('hex');
        }
        payload2 = { id: myId, shares: sharesObj };
      }
    }

    // Wipe local nonces from memory immediately after producing Round-2 shares
    myNoncesByKey.clear();

    const selectedXmrPubKeys = members.filter((pub) => selectedIds.includes(idByMember.get(pub)));
    const v2 = await broker.vote(`xmr-s2-${tag}-${attempt}`, payload2, {
      expected: n,
      quorum: min,
      timeoutMs,
      canSettle: (votesMap) => selectedXmrPubKeys.every((pub) => votesMap.has(pub)),
    });
    const sharesBySenderId = new Map();
    for (const v of v2) {
      const expectedId = idByMember.get(v.sender);
      if (expectedId && v.data?.id === expectedId && v.data.shares && typeof v.data.shares === 'object') {
        sharesBySenderId.set(expectedId, v.data.shares);
      }
    }

    // Identifiable-abort share verification across BOTH G and H_p(P) for every selected signer
    const sharesByInputKey = new Map();
    for (const cCtx of prepared.clsagContexts) sharesByInputKey.set(cCtx.inputKey, new Map());

    const roundBlame = [];
    for (const id of selectedIds) {
      const sObj = sharesBySenderId.get(id);
      if (!sObj) {
        roundBlame.push({ id, reason: 'missing_xmr_clsag_share', attempt });
        continue;
      }
      let signerOk = true;
      for (const cCtx of prepared.clsagContexts) {
        const shHex = sObj[cCtx.inputKey];
        if (typeof shHex !== 'string' || !/^[0-9a-f]{64}$/i.test(shHex)) {
          signerOk = false;
          break;
        }
        const ok = verifyFrostClsagSignShare({
          verifyingShareBytes: keyPkg.public.verifyingShares[id],
          partialKeyImageBytes: partialKiByInputKey.get(cCtx.inputKey).get(id),
          outputPubKey32: cCtx.outputPubKeyHex,
          commit: commitsByInputKey.get(cCtx.inputKey).get(id),
          bindingRho: cCtx.rhosById.get(id),
          signerId: id,
          selectedIds,
          cReal: cCtx.cReal,
          muP: cCtx.muP,
          shareScalarBytes: Buffer.from(shHex, 'hex'),
        });
        if (!ok) {
          signerOk = false;
          break;
        }
        sharesByInputKey.get(cCtx.inputKey).set(id, Buffer.from(shHex, 'hex'));
      }
      if (!signerOk) {
        roundBlame.push({ id, reason: 'invalid_xmr_clsag_share', attempt });
      }
    }

    if (roundBlame.length > 0) {
      for (const b of roundBlame) {
        blamedSigners.push(b);
        localExcluded.add(b.id);
      }
      continue;
    }

    const finalized = finalizeMoneroFrostClsagTx({
      prepared,
      sharesByInputKey,
      selectedIds,
    });
    return {
      ok: true,
      txid: finalized.txid,
      rawHex: finalized.rawHex,
      keyImages: finalized.keyImages,
      outputMeta: finalized.outputMeta,
      selectedIds,
      blamedSigners,
    };
  }

  return { ok: false, error: 'max_xmr_signing_attempts_exceeded', blamedSigners };
}

// ---------------------------------------------------------------------------
// Live NPL MultiSign Collector (XRPL / Xahau SMT\0 & Stellar XDR Envelope)
// ---------------------------------------------------------------------------
async function collectMultiSignOverNpl({
  broker,
  chain,
  txFields = null,
  txXdrBytes = null,
  l1Signer,
  peerL1Signers,
  threshold,
  tag,
  networkPassphrase = 'Public Global Stellar Network ; September 2015',
  timeoutMs = 4000,
}) {
  const n = broker.members.length;

  if (chain === 'XAH' || chain === 'XRP') {
    const mySig = signXrplMultiSign(txFields, l1Signer.privKey);
    const votes = await broker.vote(
      `msig-${chain}-${tag}`,
      {
        account: mySig.account,
        signingPubKeyHex: mySig.signingPubKeyHex,
        txnSignatureHex: mySig.txnSignatureHex,
      },
      { expected: n, quorum: threshold, timeoutMs }
    );

    const authorizedAccounts = new Set(Object.values(peerL1Signers).map((s) => s.xrplAccount));
    authorizedAccounts.add(l1Signer.xrplAccount);

    const validSigs = [];
    const seen = new Set();
    for (const v of votes) {
      const s = v.data;
      if (!s || !s.account || seen.has(s.account) || !authorizedAccounts.has(s.account)) continue;
      const singleCheck = verifyXrplMultiSignedTx(txFields, [s], authorizedAccounts, 1);
      if (singleCheck.ok) {
        seen.add(s.account);
        validSigs.push(s);
      }
    }
    if (validSigs.length < threshold) {
      return { ok: false, error: `insufficient_multisig_${validSigs.length}_of_${threshold}` };
    }
    // Sort strictly ascending by account before taking `threshold` signers so ALL nodes build the exact same txBlob!
    validSigs.sort((a, b) => (a.account < b.account ? -1 : 1));
    const chosen = validSigs.slice(0, threshold);
    const assembled = assembleXrplMultiSignedTx(txFields, chosen);
    return { ok: true, txHash: assembled.txHash, txBlobHex: assembled.txBlobHex, signersCount: chosen.length };
  }

  if (chain === 'XLM') {
    const mySig = signStellarTx(txXdrBytes, l1Signer.privKey, networkPassphrase);
    const votes = await broker.vote(
      `msig-XLM-${tag}`,
      {
        publicKeyHex: mySig.publicKeyHex,
        hintHex: mySig.hint.toString('hex'),
        signatureHex: mySig.signature.toString('hex'),
      },
      { expected: n, quorum: threshold, timeoutMs }
    );

    const authorizedPubs = new Set(Object.values(peerL1Signers).map((s) => s.pubKeyHex));
    authorizedPubs.add(l1Signer.pubKeyHex);

    const validSigs = [];
    const seen = new Set();
    for (const v of votes) {
      const s = v.data;
      if (!s || !s.publicKeyHex || seen.has(s.publicKeyHex) || !authorizedPubs.has(s.publicKeyHex)) continue;
      const decoded = {
        publicKeyHex: s.publicKeyHex,
        hint: Buffer.from(s.hintHex, 'hex'),
        signature: Buffer.from(s.signatureHex, 'hex'),
      };
      const check = verifyStellarEnvelopeSignatures(txXdrBytes, [decoded], networkPassphrase, authorizedPubs, 1);
      if (check.ok) {
        seen.add(s.publicKeyHex);
        validSigs.push(decoded);
      }
    }
    if (validSigs.length < threshold) {
      return { ok: false, error: `insufficient_stellar_multisig_${validSigs.length}_of_${threshold}` };
    }
    validSigs.sort((a, b) => (a.publicKeyHex < b.publicKeyHex ? -1 : 1));
    const chosen = validSigs.slice(0, threshold);
    const envelope = attachStellarSignatures(txXdrBytes, chosen);
    const finalCheck = verifyStellarEnvelopeSignatures(txXdrBytes, chosen, networkPassphrase, authorizedPubs, threshold);
    return {
      ok: true,
      txHash: finalCheck.txHashHex,
      envelope,
      envelopeBase64: envelope.toString('base64'),
      signersCount: chosen.length,
    };
  }

  return { ok: false, error: `unsupported_multisig_chain_${chain}` };
}

module.exports = {
  NplBroker,
  bftAgree,
  ensureLocalL1Signer,
  runLiveFrostDkgOverNpl,
  ensureClusterXmrViewKey,
  ensureClusterFrostKeys,
  signFrostOverNpl,
  signMoneroFrostClsagOverNpl,
  collectMultiSignOverNpl,
};
