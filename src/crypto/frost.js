'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { secp256k1, schnorr, schnorr_FROST } = require('@noble/curves/secp256k1.js');
const { ed25519, ed25519_FROST, x25519 } = require('@noble/curves/ed25519.js');
const { computeTapTweak } = require('../chains/bitcoin-taproot');

function getSuite(curve) {
  if (curve === 'schnorr' || curve === 'secp256k1_schnorr' || curve === 'btc') {
    return { curve: 'schnorr', FROST: schnorr_FROST, verifySig: (sig, msg, pub) => schnorr.verify(sig, msg, pub) };
  }
  if (curve === 'ed25519') {
    return { curve: 'ed25519', FROST: ed25519_FROST, verifySig: (sig, msg, pub) => ed25519.verify(sig, msg, pub) };
  }
  throw new Error(`Unsupported FROST curve: ${curve}`);
}

function deriveMemberIds(unlPubKeysHex, curve) {
  const { FROST } = getSuite(curve);
  const sorted = [...unlPubKeysHex].sort();
  return sorted.map((pubKeyHex, idx) => ({
    pubKeyHex,
    rank: idx + 1,
    id: FROST.Identifier.fromNumber(idx + 1),
  }));
}

// ---------------------------------------------------------------------------
// Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM DKG Round-2 Share Encryption
// ---------------------------------------------------------------------------
function generateEphemeralX25519KeyPair() {
  const secretKey = crypto.randomBytes(32);
  const publicKey = x25519.getPublicKey(secretKey);
  return { secretKey: new Uint8Array(secretKey), publicKey: new Uint8Array(publicKey) };
}

function encryptDkgShare({ senderId, receiverId, senderX25519Priv, receiverX25519Pub, shareBytes, sessionId }) {
  const sharedSecret = x25519.getSharedSecret(senderX25519Priv, receiverX25519Pub);
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(`superdex-dkg-r2:${sessionId}:${senderId}:${receiverId}`, 'utf8');
  const key = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, aad, 32));
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(shareBytes)), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    senderId,
    receiverId,
    saltHex: salt.toString('hex'),
    ivHex: iv.toString('hex'),
    ciphertextHex: ciphertext.toString('hex'),
    authTagHex: authTag.toString('hex'),
  };
}

function decryptDkgShare({ envelope, receiverX25519Priv, senderX25519Pub, sessionId }) {
  const sharedSecret = x25519.getSharedSecret(receiverX25519Priv, senderX25519Pub);
  const salt = Buffer.from(envelope.saltHex, 'hex');
  const iv = Buffer.from(envelope.ivHex, 'hex');
  const ciphertext = Buffer.from(envelope.ciphertextHex, 'hex');
  const authTag = Buffer.from(envelope.authTagHex, 'hex');
  const aad = Buffer.from(`superdex-dkg-r2:${sessionId}:${envelope.senderId}:${envelope.receiverId}`, 'utf8');
  const key = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, aad, 32));
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return new Uint8Array(plaintext);
}

// ---------------------------------------------------------------------------
// Public-API BIP-341 TapTweak(internalPubX, merkleRoot) for schnorr_FROST
// ---------------------------------------------------------------------------
function applyTaprootTweak(dkgResult, merkleRoot) {
  const { secret, public: pub } = dkgResult;
  const Fn = secp256k1.Point.Fn;
  const internalComp = Buffer.from(pub.commitments[0]);
  if (internalComp.length !== 33 || (internalComp[0] !== 0x02 && internalComp[0] !== 0x03)) {
    throw new Error('Invalid compressed secp256k1 group commitment');
  }
  const negatePre = internalComp[0] === 0x03;
  const internalPubX = Buffer.from(internalComp.subarray(1));
  const internalXBig = BigInt(`0x${internalPubX.toString('hex')}`);
  if (internalXBig >= Fn.ORDER) {
    throw new Error('Internal public key X coordinate >= secp256k1 curve order; re-run DKG');
  }

  const merkleRootBuf = merkleRoot ? Buffer.from(merkleRoot) : null;
  const tweakBytes = computeTapTweak(internalPubX, merkleRootBuf);
  const tScalar = Fn.fromBytes(tweakBytes);
  const tPoint = secp256k1.Point.BASE.multiply(tScalar);

  // Lift internalPubX to BIP-341 even-Y internal point P_even = +-P_dkg
  const P_dkg = secp256k1.Point.fromBytes(internalComp);
  const P_even = negatePre ? P_dkg.negate() : P_dkg;
  const Q = P_even.add(tPoint);
  const qBytes = Q.toBytes(true);
  const outputParity = qBytes[0] === 0x03 ? 1 : 0;
  const negatePost = outputParity === 1;

  // Step 1: normalize DKG secret/points to P_even (negate if negatePre)
  // Step 2: add TapTweak t (to secret, verifyingShares, commitments[0])
  // Step 3: normalize output Q to BIP-340 even-Y (negate all if negatePost)
  let s = Fn.fromBytes(secret.signingShare);
  if (negatePre) s = Fn.neg(s);
  s = Fn.add(s, tScalar);
  if (negatePost) s = Fn.neg(s);

  const newVerifyingShares = {};
  for (const [id, vsBytes] of Object.entries(pub.verifyingShares)) {
    let V = secp256k1.Point.fromBytes(vsBytes);
    if (negatePre) V = V.negate();
    V = V.add(tPoint);
    if (negatePost) V = V.negate();
    newVerifyingShares[id] = new Uint8Array(V.toBytes(true));
  }

  const newCommitments = pub.commitments.map((c, idx) => {
    let C = secp256k1.Point.fromBytes(c);
    if (negatePre) C = C.negate();
    if (idx === 0) C = C.add(tPoint);
    if (negatePost) C = C.negate();
    return new Uint8Array(C.toBytes(true));
  });

  return {
    secret: {
      identifier: secret.identifier,
      signingShare: new Uint8Array(Fn.toBytes(s)),
    },
    public: {
      signers: { ...pub.signers },
      commitments: newCommitments,
      verifyingShares: newVerifyingShares,
    },
    taproot: {
      internalPubX,
      outputPubX: Buffer.from(qBytes).subarray(1),
      outputParity,
      merkleRoot: merkleRootBuf,
      tweakBytes,
    },
  };
}

// ---------------------------------------------------------------------------
// Atomic 0o600 Secret Key Persistence (Strictly Outside Consensus stateDir!)
// ---------------------------------------------------------------------------
function serializeKeyPackage(pkg) {
  const hex = (u) => (u ? Buffer.from(u).toString('hex') : null);
  return {
    curve: pkg.curve,
    secret: {
      identifier: pkg.secret.identifier,
      signingShareHex: hex(pkg.secret.signingShare),
    },
    public: {
      signers: pkg.public.signers,
      commitmentsHex: pkg.public.commitments.map(hex),
      verifyingSharesHex: Object.fromEntries(
        Object.entries(pkg.public.verifyingShares).map(([k, v]) => [k, hex(v)])
      ),
    },
    groupPubKeyHex: hex(pkg.groupPubKey),
    taproot: pkg.taproot
      ? {
          internalPubXHex: hex(pkg.taproot.internalPubX),
          outputPubXHex: hex(pkg.taproot.outputPubX),
          outputParity: pkg.taproot.outputParity,
          merkleRootHex: hex(pkg.taproot.merkleRoot),
          tweakBytesHex: hex(pkg.taproot.tweakBytes),
        }
      : null,
  };
}

function deserializeKeyPackage(raw) {
  const u8 = (h) => (h ? new Uint8Array(Buffer.from(h, 'hex')) : null);
  return {
    curve: raw.curve,
    secret: {
      identifier: raw.secret.identifier,
      signingShare: u8(raw.secret.signingShareHex),
    },
    public: {
      signers: raw.public.signers,
      commitments: raw.public.commitmentsHex.map(u8),
      verifyingShares: Object.fromEntries(
        Object.entries(raw.public.verifyingSharesHex).map(([k, v]) => [k, u8(v)])
      ),
    },
    groupPubKey: Buffer.from(raw.groupPubKeyHex, 'hex'),
    taproot: raw.taproot
      ? {
          internalPubX: Buffer.from(raw.taproot.internalPubXHex, 'hex'),
          outputPubX: Buffer.from(raw.taproot.outputPubXHex, 'hex'),
          outputParity: raw.taproot.outputParity,
          merkleRoot: raw.taproot.merkleRootHex ? Buffer.from(raw.taproot.merkleRootHex, 'hex') : null,
          tweakBytes: Buffer.from(raw.taproot.tweakBytesHex, 'hex'),
        }
      : null,
  };
}

function saveKeyShareAtomic(keyDir, filename, keyPackage) {
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  const target = path.join(keyDir, filename);
  const tmp = `${target}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const payload = JSON.stringify(serializeKeyPackage(keyPackage), null, 2);
  fs.writeFileSync(tmp, payload, { mode: 0o600 });
  fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, target);
  return target;
}

function loadKeyShare(keyDir, filename) {
  const target = path.join(keyDir, filename);
  if (!fs.existsSync(target)) return null;
  const raw = JSON.parse(fs.readFileSync(target, 'utf8'));
  return deserializeKeyPackage(raw);
}

// ---------------------------------------------------------------------------
// Rotated Quorum Selection + Identifiable-Abort Blame Detection (Bug #2 Fix)
// ---------------------------------------------------------------------------
function selectRotatedQuorum(committedIds, min, lclSeqNo = 0, attempt = 0, quarantinedSet = new Set()) {
  const eligible = [...new Set(committedIds)]
    .filter((id) => !quarantinedSet.has(id))
    .sort();
  if (eligible.length < min) return null;
  const start = Number((BigInt(lclSeqNo) + BigInt(attempt)) % BigInt(eligible.length));
  const picked = [];
  for (let i = 0; i < min; i++) {
    picked.push(eligible[(start + i) % eligible.length]);
  }
  return picked.sort();
}

// ---------------------------------------------------------------------------
// Full 3-Round DKG with Encrypted Round-2 Shares (In-Cluster / NPL Driver)
// ---------------------------------------------------------------------------
function runFrostDkg({ curve, min, max, unlPubKeysHex = null, merkleRoot = null, sessionId = 'dkg-0' }) {
  const { curve: normCurve, FROST } = getSuite(curve);
  const members = unlPubKeysHex
    ? deriveMemberIds(unlPubKeysHex, normCurve)
    : Array.from({ length: max }, (_, idx) => ({
        pubKeyHex: `member-${idx + 1}`,
        rank: idx + 1,
        id: FROST.Identifier.fromNumber(idx + 1),
      }));
  if (members.length !== max) throw new Error(`Expected ${max} UNL members, got ${members.length}`);

  const signers = { min, max };
  const ephKeys = members.map(() => generateEphemeralX25519KeyPair());

  // Round 1: commitments + ephemeral X25519 pubkey broadcast
  const r1 = members.map((m) => FROST.DKG.round1(m.id, signers));

  // Round 2: compute secret shares and encrypt pairwise over X25519 + HKDF + AES-256-GCM
  const encryptedPackages = [];
  for (let i = 0; i < members.length; i++) {
    const othersR1 = r1.filter((_, j) => j !== i).map((x) => x.public);
    const r2Map = FROST.DKG.round2(r1[i].secret, othersR1);
    const outForSender = {};
    for (let j = 0; j < members.length; j++) {
      if (j === i) continue;
      const receiverId = members[j].id;
      const shareObj = r2Map[receiverId];
      outForSender[receiverId] = encryptDkgShare({
        senderId: members[i].id,
        receiverId,
        senderX25519Priv: ephKeys[i].secretKey,
        receiverX25519Pub: ephKeys[j].publicKey,
        shareBytes: shareObj.signingShare,
        sessionId,
      });
    }
    encryptedPackages.push(outForSender);
  }

  // Round 3: decrypt received shares and finalize DKG (+ optional BIP-341 TapTweak)
  const packages = members.map((m, i) => {
    const othersR1 = r1.filter((_, j) => j !== i).map((x) => x.public);
    const decryptedForMe = [];
    for (let j = 0; j < members.length; j++) {
      if (j === i) continue;
      const env = encryptedPackages[j][m.id];
      const plainBytes = decryptDkgShare({
        envelope: env,
        receiverX25519Priv: ephKeys[i].secretKey,
        senderX25519Pub: ephKeys[j].publicKey,
        sessionId,
      });
      decryptedForMe.push({ identifier: members[j].id, signingShare: plainBytes });
    }
    let finalized = FROST.DKG.round3(r1[i].secret, othersR1, decryptedForMe);
    let taproot = null;
    let groupPubKey;
    if (normCurve === 'schnorr') {
      if (merkleRoot !== undefined && merkleRoot !== null) {
        const tweaked = applyTaprootTweak(finalized, merkleRoot);
        finalized = { secret: tweaked.secret, public: tweaked.public };
        taproot = tweaked.taproot;
        groupPubKey = tweaked.taproot.outputPubX;
      } else {
        groupPubKey = Buffer.from(finalized.public.commitments[0]).subarray(1);
      }
    } else {
      groupPubKey = Buffer.from(finalized.public.commitments[0]);
    }
    return {
      curve: normCurve,
      pubKeyHex: m.pubKeyHex,
      rank: m.rank,
      id: m.id,
      secret: finalized.secret,
      public: finalized.public,
      groupPubKey,
      taproot,
    };
  });

  return {
    curve: normCurve,
    min,
    max,
    groupPubKey: packages[0].groupPubKey,
    taproot: packages[0].taproot,
    packages,
    byId: Object.fromEntries(packages.map((p) => [p.id, p])),
  };
}

// ---------------------------------------------------------------------------
// Hardened Multi-Attempt FROST Signing with verifyShare Blame & Rotation
// ---------------------------------------------------------------------------
function runFrostSignSession({
  curve,
  keyPackages,
  message,
  lclSeqNo = 0,
  quarantinedIds = [],
  faultHooks = {},
}) {
  const { FROST, verifySig } = getSuite(curve);
  const msgBytes = message instanceof Uint8Array ? message : new Uint8Array(Buffer.from(message));
  const pkgById = new Map(keyPackages.map((p) => [p.secret.identifier, p]));
  const refPub = keyPackages[0].public;
  const min = refPub.signers.min;
  const groupPubKey = keyPackages[0].groupPubKey;

  const localExcluded = new Set(quarantinedIds);
  const blamedSigners = [];
  const attempts = [];

  for (let attempt = 0; attempt < keyPackages.length; attempt++) {
    // Round 1: collect commitments from non-excluded online nodes
    const noncesById = new Map();
    const commitById = new Map();
    for (const pkg of keyPackages) {
      const id = pkg.secret.identifier;
      if (localExcluded.has(id)) continue;
      if (faultHooks[id] === 'offline') continue;
      const { nonces, commitments } = FROST.commit(pkg.secret);
      noncesById.set(id, nonces);
      commitById.set(id, commitments);
    }

    const selectedIds = selectRotatedQuorum([...commitById.keys()], min, lclSeqNo, attempt, localExcluded);
    if (!selectedIds) {
      return {
        ok: false,
        error: 'insufficient_honest_signers',
        signature: null,
        blamedSigners,
        attempts,
      };
    }

    const commitmentList = selectedIds.map((id) => commitById.get(id));
    const validShares = {};
    const roundBlame = [];

    // Round 2: gather shares and verify EVERY share cryptographically via FROST.verifyShare
    for (const id of selectedIds) {
      const fault = faultHooks[id];
      if (fault === 'drop_round2') {
        roundBlame.push({ id, reason: 'missing_share', attempt });
        continue;
      }
      const pkg = pkgById.get(id);
      let sigShare = FROST.signShare(pkg.secret, pkg.public, noncesById.get(id), commitmentList, msgBytes);
      if (fault === 'corrupt_round2') {
        const corrupted = new Uint8Array(sigShare);
        corrupted[0] ^= 0xff;
        sigShare = corrupted;
      }

      let shareOk = false;
      try {
        shareOk = FROST.verifyShare(refPub, commitmentList, msgBytes, id, sigShare);
      } catch {
        shareOk = false;
      }
      if (!shareOk) {
        roundBlame.push({ id, reason: 'invalid_share', attempt });
        continue;
      }
      validShares[id] = sigShare;
    }

    attempts.push({ attempt, selectedIds, blamed: roundBlame });

    if (roundBlame.length > 0) {
      for (const b of roundBlame) {
        blamedSigners.push(b);
        localExcluded.add(b.id);
      }
      continue;
    }

    const signature = FROST.aggregate(refPub, commitmentList, msgBytes, validShares);
    const verified = verifySig(signature, msgBytes, groupPubKey);
    if (!verified) {
      return {
        ok: false,
        error: 'aggregate_verification_failed',
        signature: null,
        blamedSigners,
        attempts,
      };
    }
    return {
      ok: true,
      signature: Buffer.from(signature),
      selectedIds,
      blamedSigners,
      attempts,
    };
  }

  return {
    ok: false,
    error: 'max_attempts_exceeded',
    signature: null,
    blamedSigners,
    attempts,
  };
}

module.exports = {
  getSuite,
  deriveMemberIds,
  generateEphemeralX25519KeyPair,
  encryptDkgShare,
  decryptDkgShare,
  applyTaprootTweak,
  serializeKeyPackage,
  deserializeKeyPackage,
  saveKeyShareAtomic,
  loadKeyShare,
  selectRotatedQuorum,
  runFrostDkg,
  runFrostSignSession,
};
