'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { schnorr } = require('@noble/curves/secp256k1.js');
const { ed25519 } = require('@noble/curves/ed25519.js');

const {
  runFrostDkg,
  runFrostSignSession,
  saveKeyShareAtomic,
  loadKeyShare,
  selectRotatedQuorum,
} = require('../src/crypto/frost');
const {
  encodeBech32m,
  decodeBech32m,
  taprootAddressFromOutputPubX,
  buildTaprootVaultScriptPubKey,
  buildCsvRecoveryScript,
  computeTapLeafHash,
  buildTaprootControlBlock,
  verifyTaprootScriptPath,
  computeTapSighash,
  serializeSegWitTx,
  parseRawBitcoinTx,
} = require('../src/chains/bitcoin-taproot');

describe('Dual-Curve RFC 9591 FROST & BIP-341 Bitcoin Taproot Vaults', () => {
  it('completes 5-of-7 schnorr_FROST DKG with non-empty OP_CSV merkleRoot across BOTH parities (0 and 1)', () => {
    const seenParities = new Set();
    const recoveryPriv = crypto.randomBytes(32);
    const recoveryPubX = Buffer.from(schnorr.getPublicKey(recoveryPriv));

    for (let trial = 0; seenParities.size < 2 && trial < 40; trial++) {
      const delayBlocks = 2016 + trial;
      const csvScript = buildCsvRecoveryScript(delayBlocks, recoveryPubX);
      const leafHash = computeTapLeafHash(csvScript);

      const dkg = runFrostDkg({
        curve: 'schnorr',
        min: 5,
        max: 7,
        merkleRoot: leafHash,
        sessionId: `taproot-trial-${trial}`,
      });

      const parity = dkg.taproot.outputParity;
      if (seenParities.has(parity)) continue;
      seenParities.add(parity);

      // Verify Bech32m round-trip
      const addr = taprootAddressFromOutputPubX(dkg.taproot.outputPubX, 'mainnet');
      assert.ok(addr.startsWith('bc1p'));
      const decoded = decodeBech32m(addr);
      assert.equal(decoded.witnessVersion, 1);
      assert.ok(decoded.program.equals(dkg.taproot.outputPubX));

      // Verify BIP-341 OP_CSV MAST script-path control block commitment
      const controlBlock = buildTaprootControlBlock(dkg.taproot.internalPubX, parity);
      assert.equal(verifyTaprootScriptPath(dkg.taproot.outputPubX, csvScript, controlBlock), true);

      // Tampered script MUST fail script-path verification
      const badScript = buildCsvRecoveryScript(delayBlocks + 1, recoveryPubX);
      assert.equal(verifyTaprootScriptPath(dkg.taproot.outputPubX, badScript, controlBlock), false);

      // Build a real SegWit v1 Taproot key-path spend, compute BIP-341 tapSighash, and FROST-sign it
      const vaultSpk = buildTaprootVaultScriptPubKey(dkg.taproot.outputPubX);
      const inputs = [{
        txid: crypto.randomBytes(32).toString('hex'),
        vout: 0,
        valueSats: 250_000_000n,
        scriptPubKey: vaultSpk,
        sequence: 0xfffffffd,
        witness: [],
      }];
      const outputs = [{
        valueSats: 249_998_000n,
        scriptPubKey: buildTaprootVaultScriptPubKey(recoveryPubX),
      }];
      const sighash = computeTapSighash({ version: 2, locktime: 0, inputs, outputs, inputIndex: 0, hashType: 0x00 });

      const signRes = runFrostSignSession({
        curve: 'schnorr',
        keyPackages: dkg.packages,
        message: sighash,
        lclSeqNo: 10 + trial,
      });
      assert.equal(signRes.ok, true);
      assert.equal(signRes.signature.length, 64);
      assert.equal(schnorr.verify(signRes.signature, sighash, dkg.taproot.outputPubX), true);

      // Serialize and parse back raw SegWit transaction
      inputs[0].witness = [signRes.signature];
      const serialized = serializeSegWitTx({ version: 2, locktime: 0, inputs, outputs });
      const parsed = parseRawBitcoinTx(serialized.rawHex);
      assert.equal(parsed.txid, serialized.txid);
      assert.equal(parsed.outputs[0].valueSats, 249_998_000n);
      assert.equal(parsed.inputs[0].witness.length, 1);
      assert.ok(parsed.inputs[0].witness[0].equals(signRes.signature));

      // Also verify script-path BIP-341 sighash signing by recovery key (when 2016 CSV blocks elapse)
      const scriptSighash = computeTapSighash({
        version: 2,
        locktime: 0,
        inputs: [{ ...inputs[0], sequence: delayBlocks }],
        outputs,
        inputIndex: 0,
        hashType: 0x00,
        leafHash,
      });
      const recSig = Buffer.from(schnorr.sign(scriptSighash, recoveryPriv));
      assert.equal(schnorr.verify(recSig, scriptSighash, recoveryPubX), true);
    }

    assert.deepEqual([...seenParities].sort(), [0, 1], 'Expected to verify both even (0) and odd (1) Taproot output parities');
  });

  it('completes 5-of-7 ed25519_FROST DKG + signing + atomic 0o600 key persistence', () => {
    const dkg = runFrostDkg({ curve: 'ed25519', min: 5, max: 7, sessionId: 'ed-dkg-test' });
    const msg = Buffer.from('superdex-ed25519-frost-message', 'utf8');
    const signRes = runFrostSignSession({
      curve: 'ed25519',
      keyPackages: dkg.packages,
      message: msg,
      lclSeqNo: 42,
    });
    assert.equal(signRes.ok, true);
    assert.equal(ed25519.verify(signRes.signature, msg, dkg.groupPubKey), true);

    // Atomic 0o600 key storage outside consensus stateDir
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-keys-'));
    try {
      const savedPath = saveKeyShareAtomic(tmpDir, 'node1-ed.json', dkg.packages[0]);
      const stat = fs.statSync(savedPath);
      assert.equal(stat.mode & 0o777, 0o600);
      const reloaded = loadKeyShare(tmpDir, 'node1-ed.json');
      assert.equal(reloaded.secret.identifier, dkg.packages[0].secret.identifier);
      assert.ok(Buffer.from(reloaded.secret.signingShare).equals(Buffer.from(dkg.packages[0].secret.signingShare)));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('defeats malicious Node #1 Round-2 abort AND forged share via verifyShare blame + rotated quorum (Bug #2 Fix)', () => {
    const recoveryPubX = Buffer.from(schnorr.getPublicKey(crypto.randomBytes(32)));
    const leafHash = computeTapLeafHash(buildCsvRecoveryScript(2016, recoveryPubX));
    const dkg = runFrostDkg({ curve: 'schnorr', min: 5, max: 7, merkleRoot: leafHash, sessionId: 'abort-test' });
    const node1Id = dkg.packages[0].secret.identifier;
    const node2Id = dkg.packages[1].secret.identifier;
    const msg = crypto.randomBytes(32);

    // Case A: Node #1 commits in Round 1 then sends a CORRUPTED share in Round 2 (at lclSeqNo=0 where Node #1 is selected!)
    const resCorrupt = runFrostSignSession({
      curve: 'schnorr',
      keyPackages: dkg.packages,
      message: msg,
      lclSeqNo: 0,
      faultHooks: { [node1Id]: 'corrupt_round2' },
    });
    assert.equal(resCorrupt.ok, true, 'Signing must recover from 1 malicious signer');
    assert.equal(schnorr.verify(resCorrupt.signature, msg, dkg.groupPubKey), true);
    assert.equal(resCorrupt.blamedSigners.length, 1);
    assert.equal(resCorrupt.blamedSigners[0].id, node1Id);
    assert.equal(resCorrupt.blamedSigners[0].reason, 'invalid_share');
    assert.ok(!resCorrupt.selectedIds.includes(node1Id));

    // Case B: TWO Byzantine nodes (#1 drops Round 2, #2 corrupts Round 2) in 5-of-7 — still succeeds with the 5 honest nodes!
    const resTwoBad = runFrostSignSession({
      curve: 'schnorr',
      keyPackages: dkg.packages,
      message: msg,
      lclSeqNo: 0,
      faultHooks: {
        [node1Id]: 'drop_round2',
        [node2Id]: 'corrupt_round2',
      },
    });
    assert.equal(resTwoBad.ok, true, '5 honest nodes in 5-of-7 must still sign despite 2 malicious nodes');
    assert.equal(schnorr.verify(resTwoBad.signature, msg, dkg.groupPubKey), true);
    const blamedIds = new Set(resTwoBad.blamedSigners.map((b) => b.id));
    assert.ok(blamedIds.has(node1Id));
    assert.ok(blamedIds.has(node2Id));

    // Quorum rotation check across sequential rounds
    const allIds = dkg.packages.map((p) => p.secret.identifier);
    const q0 = selectRotatedQuorum(allIds, 5, 0, 0);
    const q1 = selectRotatedQuorum(allIds, 5, 1, 0);
    assert.notDeepEqual(q0, q1, 'Signer subset must rotate with lclSeqNo');

    // Bech32m invalid checksum must throw
    const encodedTaproot = encodeBech32m('bc', 1, recoveryPubX);
    const flippedChar = encodedTaproot.endsWith('a') ? 'q' : 'a';
    assert.throws(() => decodeBech32m(encodedTaproot.slice(0, -1) + flippedChar));
  });
});
