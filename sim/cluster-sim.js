'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { schnorr } = require('@noble/curves/secp256k1.js');

const { createInitialState, processRound } = require('../src/core/superdex');
const { formatAtomicToDecimal } = require('../src/core/amounts');
const { runFrostDkg, runFrostSignSession } = require('../src/crypto/frost');
const {
  buildCsvRecoveryScript,
  computeTapLeafHash,
  buildTaprootControlBlock,
  verifyTaprootScriptPath,
  taprootAddressFromOutputPubX,
  buildTaprootVaultScriptPubKey,
  computeTapSighash,
  buildOpReturnScript,
  serializeSegWitTx,
  parseRawBitcoinTx,
} = require('../src/chains/bitcoin-taproot');
const {
  cardanoEnterpriseAddressFromEd25519Pub,
  buildCardanoCip20AuxDataCbor,
  buildCardanoTxBodyCbor,
  assembleSignedCardanoTx,
  parseRawCardanoTx,
} = require('../src/chains/cardano');
const {
  XMR_DEFAULT_RING_SIZE,
  encodeMoneroAddress,
  deriveMoneroSubaddress,
  bytesLEToScalar,
  scalarToBytesLE,
  pointToBytes,
  pointFromBytes,
  hashToEc,
  generateKeyDerivation,
  derivationToScalar,
  deriveSubaddressSecretScalar,
  genCommitmentMask,
  pedersenCommit,
  computePartialKeyImageWithDleq,
  verifyPartialKeyImageDleq,
  aggregateThresholdKeyImage,
  createFrostClsagNonceCommit,
  prepareUnsignedMoneroRingCtTx,
  computeFrostClsagSignShare,
  verifyFrostClsagSignShare,
  finalizeMoneroFrostClsagTx,
  verifyMoneroRingCtTx,
} = require('../src/chains/monero');
const {
  deriveClassicAddressFromEd25519Pub,
  buildXrplPayment,
  buildXrplPayChannelClaim,
  signXrplMultiSign,
  assembleXrplMultiSignedTx,
  verifyXrplMultiSignedTx,
  encodeStellarPublicKey,
  buildStellarPaymentTx,
  signStellarTx,
  attachStellarSignatures,
  verifyStellarEnvelopeSignatures,
} = require('../src/chains/tx-codecs');
const { tallyObservations } = require('../src/bridge/npl-vote');
const { assessQuorumTrust } = require('../src/bridge/quorum-guard');
const {
  BitcoinVaultIndexer,
  parseXrplDepositObservation,
  parseStellarDepositObservation,
} = require('../src/bridge/mesh-bridge');

const DEFAULT_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);

/**
 * In-process 5-of-7 BFT SuperDex Cluster + Cryptographically Verifying Mock L1 Ledgers
 * (Bitcoin Taproot P2TR, Xahau MultiSign + PayChannels, XRPL MultiSign, Stellar XDR MultiSign).
 */
class SuperDexClusterSim {
  constructor(configOverrides = {}) {
    this.config = { ...DEFAULT_CONFIG, ...configOverrides };
    this.quorumMin = this.config.quorumThreshold ?? 7;
    this.quorumMax = this.config.quorumSize ?? 10;
    this.roundSeq = 0;
    this.timestampMs = 1_765_000_000_000;
    this.frostFaultHooks = {};
    this.pendingFrostBlame = [];
    this.byzantineNodeObs = new Map();

    // 1. Provision up to 15 geographically & ASN-diverse Evernode validator nodes
    const diverseNodes = [
      { ip: '198.51.100.11', asn: 'AS13335', domain: 'node1.everhost-alpha.io' },
      { ip: '203.0.113.22', asn: 'AS24940', domain: 'node2.nordic-mesh.net' },
      { ip: '192.0.2.33', asn: 'AS16276', domain: 'node3.parishost.org' },
      { ip: '104.18.4.44', asn: 'AS14061', domain: 'node4.nyc-ever.dev' },
      { ip: '45.33.5.55', asn: 'AS63949', domain: 'node5.tokyo-mesh.jp' },
      { ip: '2001:db8:100::1', asn: 'AS16509', domain: 'node6.sydney-node.au' },
      { ip: '2001:db8:200::1', asn: 'AS15169', domain: 'node7.zurich-vault.ch' },
      { ip: '198.18.8.88', asn: 'AS7018', domain: 'node8.dallas-enclave.us' },
      { ip: '198.19.9.99', asn: 'AS3356', domain: 'node9.frankfurt-bft.de' },
      { ip: '2001:db8:300::1', asn: 'AS1299', domain: 'node10.stockholm-quorum.se' },
      { ip: '2001:db8:400::1', asn: 'AS2914', domain: 'node11.osaka-vault.jp' },
      { ip: '2001:db8:500::1', asn: 'AS6453', domain: 'node12.singapore-enclave.sg' },
      { ip: '2001:db8:600::1', asn: 'AS174', domain: 'node13.toronto-mesh.ca' },
      { ip: '2001:db8:700::1', asn: 'AS3257', domain: 'node14.amsterdam-bft.nl' },
      { ip: '2001:db8:800::1', asn: 'AS6939', domain: 'node15.london-quorum.uk' },
    ];

    this.nodes = [];
    for (let i = 0; i < this.quorumMax; i++) {
      const privKey = crypto.randomBytes(32);
      const pubKey = Buffer.from(ed25519.getPublicKey(privKey));
      const meta = diverseNodes[i % diverseNodes.length];
      this.nodes.push({
        index: i,
        nodeId: `node-${i + 1}`,
        privKey,
        pubKey,
        pubKeyHex: pubKey.toString('hex'),
        xrplAccount: deriveClassicAddressFromEd25519Pub(pubKey),
        stellarAddress: encodeStellarPublicKey(pubKey),
        ip: meta.ip,
        asn: meta.asn,
        domain: meta.domain,
        daemonSynced: true,
      });
    }

    this.quorumAssessment = assessQuorumTrust(this.nodes, {
      quorumThreshold: this.quorumMin,
    });
    if (!this.quorumAssessment.trusted) {
      throw new Error(`Cluster failed quorum diversity check: ${JSON.stringify(this.quorumAssessment.violations)}`);
    }

    const unlPubKeysHex = this.nodes.map((n) => n.pubKeyHex);

    // 2. Run real 5-of-7 dual-curve RFC 9591 FROST DKG:
    //    - secp256k1 schnorr_FROST with 2016-block OP_CSV recovery TapLeaf tweak
    //    - ed25519_FROST for single-signature Ed25519 threshold ops
    this.recoveryPrivKey = crypto.randomBytes(32);
    this.recoveryPubX = Buffer.from(schnorr.getPublicKey(this.recoveryPrivKey));
    this.csvDelayBlocks = this.config.taprootCsvDelayBlocks ?? 2016;
    this.csvRecoveryScript = buildCsvRecoveryScript(this.csvDelayBlocks, this.recoveryPubX);
    this.tapLeafHash = computeTapLeafHash(this.csvRecoveryScript);

    this.btcFrost = runFrostDkg({
      curve: 'schnorr',
      min: this.quorumMin,
      max: this.quorumMax,
      unlPubKeysHex,
      merkleRoot: this.tapLeafHash,
      sessionId: 'superdex-btc-dkg',
    });

    this.edFrost = runFrostDkg({
      curve: 'ed25519',
      min: this.quorumMin,
      max: this.quorumMax,
      unlPubKeysHex,
      sessionId: 'superdex-ed-dkg',
    });

    this.taprootControlBlock = buildTaprootControlBlock(
      this.btcFrost.taproot.internalPubX,
      this.btcFrost.taproot.outputParity
    );
    this.taprootScriptPathVerified = verifyTaprootScriptPath(
      this.btcFrost.taproot.outputPubX,
      this.csvRecoveryScript,
      this.taprootControlBlock
    );

    // Derive native L1 vault addresses
    this.btcVaultAddress = taprootAddressFromOutputPubX(this.btcFrost.taproot.outputPubX, 'mainnet');
    this.btcVaultScriptPubKey = buildTaprootVaultScriptPubKey(this.btcFrost.taproot.outputPubX);
    this.btcVaultScriptPubKeyHex = this.btcVaultScriptPubKey.toString('hex');

    this.xahVaultAccount = deriveClassicAddressFromEd25519Pub(this.edFrost.groupPubKey);
    this.xrpVaultAccount = deriveClassicAddressFromEd25519Pub(
      crypto.createHash('sha256').update(this.edFrost.groupPubKey).digest()
    );
    this.xlmVaultAddress = encodeStellarPublicKey(this.edFrost.groupPubKey);
    this.adaVault = cardanoEnterpriseAddressFromEd25519Pub(this.edFrost.groupPubKey, 'mainnet');
    this.adaVaultAddress = this.adaVault.address;
    this.adaVaultAddressHex = this.adaVault.addressHex;

    // UNL-private Monero view key + primary `4...` vault + public `8...` subaddress pool
    let xmrViewScalar = 0n;
    while (xmrViewScalar === 0n) xmrViewScalar = bytesLEToScalar(crypto.randomBytes(32));
    this.xmrViewPrivKey = scalarToBytesLE(xmrViewScalar);
    this.xmrViewPubKey = pointToBytes(ed25519.Point.BASE.multiply(xmrViewScalar));
    this.xmrVaultAddress = encodeMoneroAddress({
      network: 'mainnet',
      spendPubKey: this.edFrost.groupPubKey,
      viewPubKey: this.xmrViewPubKey,
      isSubaddress: false,
    });
    this.xmrSubaddressPool = {};
    for (let minor = 1; minor <= 32; minor++) {
      this.xmrSubaddressPool[String(minor)] = deriveMoneroSubaddress({
        spendPubKey: this.edFrost.groupPubKey,
        viewPrivKey: this.xmrViewPrivKey,
        major: 0,
        minor,
        network: 'mainnet',
      }).address;
    }

    this.vaultAddresses = {
      BTC: this.btcVaultAddress,
      XMR: this.xmrVaultAddress,
      XAH: this.xahVaultAccount,
      XRP: this.xrpVaultAccount,
      XLM: this.xlmVaultAddress,
      ADA: this.adaVaultAddress,
    };

    // 3. Initialize mock L1 ledgers + per-node BitcoinVaultIndexer
    this.btcHeight = 880_000;
    this.btcLastBlockHash = crypto.randomBytes(32).toString('hex');
    this.adaHeight = 14_340_000;
    this.xmrHeight = 3_830_000;
    this.xmrNextGlobalIdx = 170_400_000n;
    this.btcVerifiedPayouts = [];
    this.adaVerifiedPayouts = [];
    this.xmrVerifiedPayouts = [];
    this.xahVerifiedTxs = [];
    this.xrpVerifiedTxs = [];
    this.xlmVerifiedTxs = [];
    this.xahSeq = 1;
    this.xrpSeq = 1;
    this.xlmSeq = 1n;

    this.btcIndexer = new BitcoinVaultIndexer({
      vaultScriptPubKeyHex: this.btcVaultScriptPubKeyHex,
    });
    this.pendingL1Observations = [];

    // 4. Initialize consensus state (identical across all 7 honest HotPocket nodes)
    this.state = createInitialState(this.config, {
      vaultAddresses: this.vaultAddresses,
      vaultScriptPubKeyHex: this.btcVaultScriptPubKeyHex,
      vaultAdaAddressHex: this.adaVaultAddressHex,
      xmrSubaddressPool: this.xmrSubaddressPool,
    });
  }

  getFrostSignerIdForRank(rank1Based) {
    return this.btcFrost.packages.find((p) => p.rank === rank1Based)?.id;
  }

  setFrostFault(rank1Based, mode) {
    const id = this.getFrostSignerIdForRank(rank1Based);
    if (!id) throw new Error(`Unknown signer rank: ${rank1Based}`);
    if (!mode) delete this.frostFaultHooks[id];
    else this.frostFaultHooks[id] = mode;
  }

  injectByzantineObservations(nodeIndices, observations) {
    for (const idx of nodeIndices) {
      this.byzantineNodeObs.set(idx, observations);
    }
  }

  /**
   * Simulates a real SegWit Bitcoin deposit to the cluster's Taproot `bc1p...` vault
   * with an OP_RETURN `SDEX1:...` memo, mines it into a block, and indexes it block-by-block.
   */
  submitBtcDeposit({ amountSats, memo = null, senderAddr = null, confirmationsToMine = 1 }) {
    const outputs = [
      {
        valueSats: BigInt(amountSats),
        scriptPubKey: this.btcVaultScriptPubKey,
      },
    ];
    if (memo) {
      outputs.push({
        valueSats: 0n,
        scriptPubKey: buildOpReturnScript(memo),
      });
    }
    const tx = serializeSegWitTx({
      version: 2,
      inputs: [{
        txid: crypto.randomBytes(32).toString('hex'),
        vout: 0,
        sequence: 0xfffffffd,
        witness: [crypto.randomBytes(64)],
      }],
      outputs,
    });

    this.mineBtcBlock([{ rawHex: tx.rawHex, senderAddr }]);
    for (let i = 1; i < confirmationsToMine; i++) {
      this.mineBtcBlock([]);
    }
    return { txid: tx.txid, rawHex: tx.rawHex, blockHeight: this.btcHeight - confirmationsToMine + 1 };
  }

  mineBtcBlock(rawTxs = []) {
    this.btcHeight += 1;
    const prevHash = this.btcLastBlockHash;
    const hash = crypto.createHash('sha256').update(`${this.btcHeight}:${prevHash}:${rawTxs.length}`).digest('hex');
    this.btcLastBlockHash = hash;
    this.btcIndexer.indexBlock({ height: this.btcHeight, hash, prevHash, rawTxs });
    return { height: this.btcHeight, hash };
  }

  submitXrplDeposit({ chain = 'XRP', tx, meta, validated = true }) {
    const vaultAccount = chain === 'XAH' ? this.xahVaultAccount : this.xrpVaultAccount;
    const obs = parseXrplDepositObservation({ chain, vaultAccount, tx, meta, validated });
    if (obs) this.pendingL1Observations.push(obs);
    return obs;
  }

  submitStellarDeposit({ txHash, sourceAccount, asset = 'XLM', amountStroops, memo = null, closed = true }) {
    const obs = parseStellarDepositObservation({
      vaultAccount: this.xlmVaultAddress,
      txHash,
      sourceAccount,
      destination: this.xlmVaultAddress,
      asset,
      amountStroops,
      memo,
      closed,
    });
    if (obs) this.pendingL1Observations.push(obs);
    return obs;
  }

  /**
   * Simulates a real Cardano Conway-era CBOR deposit to the cluster's `addr1v...` ed25519_FROST vault
   * with optional CIP-20 (label 674) metadata, verifies CBOR round-trip + Blake2b-256 txid, and queues obs.
   */
  submitAdaDeposit({ amountLovelace, memo = null, senderAddr = null, confirmations = 2 }) {
    this.adaHeight += 1;
    const senderPriv = crypto.randomBytes(32);
    const senderPub = Buffer.from(ed25519.getPublicKey(senderPriv));
    const aux = memo ? buildCardanoCip20AuxDataCbor(memo) : null;
    const built = buildCardanoTxBodyCbor({
      inputs: [{ txid: crypto.randomBytes(32).toString('hex'), vout: 0 }],
      outputs: [{ addressHex: this.adaVaultAddressHex, valueLovelace: BigInt(amountLovelace) }],
      feeLovelace: 180_000n,
      auxiliaryDataHashHex: aux ? aux.auxHashHex : null,
    });
    const sig = Buffer.from(ed25519.sign(built.txBodyHash, senderPriv));
    const assembled = assembleSignedCardanoTx({
      txBodyCbor: built.txBodyCbor,
      witnesses: [{ pubKey: senderPub, signature: sig }],
      auxCbor: aux ? aux.auxCbor : null,
    });
    const parsed = parseRawCardanoTx(assembled.rawCbor);
    if (parsed.txid !== assembled.txid) {
      throw new Error('Cardano deposit CBOR round-trip txid mismatch');
    }
    const obs = {
      type: 'l1_deposit',
      chain: 'ADA',
      asset: 'ADA',
      txid: parsed.txid,
      vout: 0,
      amountAtomic: BigInt(amountLovelace).toString(),
      confirmations,
      blockHeight: this.adaHeight,
      memo: parsed.memo,
      senderAddr,
      addressHex: this.adaVaultAddressHex,
    };
    this.pendingL1Observations.push(obs);
    return { txid: parsed.txid, rawHex: assembled.rawHex, blockHeight: this.adaHeight, obs };
  }

  /**
   * Simulates a real RingCT v2 stealth output sent to the cluster's primary (`4...`) or
   * allocated subaddress (`8...`, `subaddrMinor > 0`) Monero vault.
   */
  submitXmrDeposit({ amountPiconero, subaddrMajor = 0, subaddrMinor = 0, memo = null, confirmations = 10 }) {
    this.xmrHeight += 1;
    const sub = deriveMoneroSubaddress({
      spendPubKey: this.edFrost.groupPubKey,
      viewPrivKey: this.xmrViewPrivKey,
      major: subaddrMajor,
      minor: subaddrMinor,
      network: 'mainnet',
    });
    let rScalar = 0n;
    while (rScalar === 0n) rScalar = bytesLEToScalar(crypto.randomBytes(32));
    const txPubKey = sub.isSubaddress
      ? pointToBytes(pointFromBytes(sub.spendPubKey).multiply(rScalar))
      : pointToBytes(ed25519.Point.BASE.multiply(rScalar));
    const deriv = generateKeyDerivation(sub.viewPubKey, rScalar);
    const hs = derivationToScalar(deriv, 0);
    const outPubKey = pointToBytes(ed25519.Point.BASE.multiply(hs).add(pointFromBytes(sub.spendPubKey)));
    const mask = genCommitmentMask(scalarToBytesLE(hs));
    const commitment = pointToBytes(pedersenCommit(mask, BigInt(amountPiconero)));
    const txid = crypto.randomBytes(32).toString('hex');
    const globalIndex = (this.xmrNextGlobalIdx++).toString();

    this.pendingL1Observations.push({
      type: 'l1_deposit',
      chain: 'XMR',
      asset: 'XMR',
      txid,
      vout: 0,
      globalIndex,
      amountAtomic: BigInt(amountPiconero).toString(),
      confirmations,
      blockHeight: this.xmrHeight,
      memo,
      senderAddr: null,
      outPubKeyHex: outPubKey.toString('hex'),
      txPubKeyHex: txPubKey.toString('hex'),
      subaddrMajor,
      subaddrMinor,
      commitmentMaskHex: scalarToBytesLE(mask).toString('hex'),
      commitmentHex: commitment.toString('hex'),
    });
    return { txid, globalIndex, blockHeight: this.xmrHeight, depositAddress: sub.address };
  }

  queueObservation(obs) {
    this.pendingL1Observations.push(obs);
  }

  /**
   * Cryptographically signs and verifies every emitted L1 settlement intent:
   * - Bitcoin Taproot P2TR: 5-of-7 schnorr_FROST key-path witness + BIP-341 tapSighash + schnorr.verify
   * - Xahau / XRPL: 5-of-7 SMT\0 Ed25519 MultiSign + verifyXrplMultiSignedTx
   * - Stellar: 5-of-7 XDR TransactionEnvelope Ed25519 MultiSign + verifyStellarEnvelopeSignatures
   */
  signAndVerifyIntent(intent, state) {
    if (intent.type === 'btc_taproot_payout' || intent.type === 'btc_taproot_sweep') {
      const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
      const inputs = intent.inputs.map((inp) => ({
        txid: inp.txid,
        vout: inp.vout,
        valueSats: BigInt(inp.valueSats),
        scriptPubKey: Buffer.from(inp.scriptPubKeyHex, 'hex'),
        sequence: 0xfffffffd,
        witness: [],
      }));
      const outputs = intent.outputs.map((out) => ({
        valueSats: BigInt(out.valueSats),
        scriptPubKey: Buffer.from(out.scriptPubKeyHex, 'hex'),
      }));

      let totalBlamed = [];
      for (let i = 0; i < inputs.length; i++) {
        const sighash = computeTapSighash({
          version: 2,
          locktime: 0,
          inputs,
          outputs,
          inputIndex: i,
          hashType: 0x00,
        });

        const signRes = runFrostSignSession({
          curve: 'schnorr',
          keyPackages: this.btcFrost.packages,
          message: sighash,
          lclSeqNo: this.roundSeq + i,
          quarantinedIds,
          faultHooks: this.frostFaultHooks,
        });

        if (signRes.blamedSigners.length > 0) {
          totalBlamed.push(...signRes.blamedSigners);
          this.pendingFrostBlame.push(...signRes.blamedSigners);
        }
        if (!signRes.ok) {
          return {
            intentId: intent.id,
            type: intent.type,
            status: 'rejected_pre_broadcast',
            error: signRes.error,
            inputs: intent.inputs,
          };
        }

        // Mock Bitcoin consensus node verification: BIP-340 Schnorr verify on BIP-341 TapSighash!
        const verified = schnorr.verify(signRes.signature, sighash, this.btcFrost.taproot.outputPubX);
        if (!verified) {
          throw new Error(`Bitcoin Taproot BIP-340 verification failed for intent ${intent.id}`);
        }
        inputs[i].witness = [signRes.signature];
      }

      const serialized = serializeSegWitTx({ version: 2, locktime: 0, inputs, outputs });
      const reparsed = parseRawBitcoinTx(serialized.rawHex);
      if (reparsed.txid !== serialized.txid) {
        throw new Error('Serialized Bitcoin tx round-trip txid mismatch');
      }

      const record = {
        intentId: intent.id,
        type: intent.type,
        txid: serialized.txid,
        rawHex: serialized.rawHex,
        vbytes: serialized.vbytes,
        destAddr: intent.destAddr,
        amount: intent.amount,
        feeSats: intent.feeSats,
        blamedSigners: totalBlamed,
        verified: true,
      };
      this.btcVerifiedPayouts.push(record);
      return {
        intentId: intent.id,
        type: intent.type,
        status: 'confirmed',
        txid: serialized.txid,
        inputs: intent.inputs,
        outputs: intent.outputs,
        blockHeight: this.btcHeight,
        blamedSigners: totalBlamed,
      };
    }

    if (
      intent.type === 'xrpl_payment' ||
      intent.type === 'xahau_payment' ||
      intent.type === 'xahau_lease_extend' ||
      intent.type === 'xahau_paychannel_claim' ||
      intent.type === 'xrpl_paychannel_claim'
    ) {
      const isXah = intent.chain === 'XAH';
      const vaultAccount = isXah ? this.xahVaultAccount : this.xrpVaultAccount;
      const sequence = isXah ? this.xahSeq++ : this.xrpSeq++;
      const networkId = isXah ? 21337 : undefined;

      let txFields;
      if (intent.type.endsWith('paychannel_claim')) {
        txFields = buildXrplPayChannelClaim({
          account: vaultAccount,
          channelIdHex: intent.channelIdHex,
          balanceDrops: intent.balanceDrops,
          amountDrops: intent.amountDrops,
          signatureHex: intent.signatureHex,
          publicKeyHex: intent.publicKeyHex,
          sequence,
          networkId,
        });
      } else {
        const amountObj = intent.issuer
          ? {
              value: formatAtomicToDecimal(
                BigInt(intent.amount),
                Number(this.config?.assets?.[intent.asset]?.decimals ?? 6)
              ),
              currency: intent.asset,
              issuer: intent.issuer,
            }
          : intent.amount;
        txFields = buildXrplPayment({
          account: vaultAccount,
          destination: intent.destAddr || intent.hostAccount,
          amount: amountObj,
          sequence,
          networkId,
          memoText: intent.reason || intent.type,
        });
      }

      const signerNodes = this.nodes.slice(0, this.quorumMin);
      const sigs = signerNodes.map((n) => signXrplMultiSign(txFields, n.privKey));
      const assembled = assembleXrplMultiSignedTx(txFields, sigs);
      const authorizedSet = new Set(this.nodes.map((n) => n.xrplAccount));
      const verified = verifyXrplMultiSignedTx(txFields, sigs, authorizedSet, this.quorumMin);
      if (!verified.ok) {
        throw new Error(`XRPL/Xahau MultiSign verification failed for ${intent.id}`);
      }

      const record = {
        intentId: intent.id,
        type: intent.type,
        chain: intent.chain,
        txHash: assembled.txHash,
        txBlobHex: assembled.txBlobHex,
        amount: intent.amount || intent.amountDrops,
        destAddr: intent.destAddr || intent.hostAccount,
        validSigners: verified.validCount,
        verified: true,
      };
      if (isXah) this.xahVerifiedTxs.push(record);
      else this.xrpVerifiedTxs.push(record);

      return { intentId: intent.id, type: intent.type, status: 'confirmed', txid: assembled.txHash };
    }

    if (intent.type === 'stellar_payment') {
      const passphrase = 'Public Global Stellar Network ; September 2015';
      const txXdr = buildStellarPaymentTx({
        source: this.xlmVaultAddress,
        destination: intent.destAddr,
        amountStroops: BigInt(intent.amount),
        sequence: this.xlmSeq++,
        memoText: 'SDEX1',
      });
      const signerNodes = this.nodes.slice(0, this.quorumMin);
      const sigs = signerNodes.map((n) => signStellarTx(txXdr, n.privKey, passphrase));
      const envelope = attachStellarSignatures(txXdr, sigs);
      const authorized = new Set(this.nodes.map((n) => n.pubKeyHex));
      const verified = verifyStellarEnvelopeSignatures(txXdr, sigs, passphrase, authorized, this.quorumMin);
      if (!verified.ok) {
        throw new Error(`Stellar MultiSign XDR verification failed for ${intent.id}`);
      }
      this.xlmVerifiedTxs.push({
        intentId: intent.id,
        txHash: verified.txHashHex,
        envelopeHex: envelope.toString('hex'),
        amount: intent.amount,
        destAddr: intent.destAddr,
        validSigners: verified.validCount,
        verified: true,
      });
      return { intentId: intent.id, type: intent.type, status: 'confirmed', txid: verified.txHashHex };
    }

    if (intent.type === 'ada_frost_payout' || intent.type === 'ada_frost_sweep') {
      const quarantinedIds = Object.keys(state.quarantinedUntilRound || {});
      const built = buildCardanoTxBodyCbor({
        inputs: intent.inputs,
        outputs: intent.outputs,
        feeLovelace: BigInt(intent.feeLovelace),
      });
      const signRes = runFrostSignSession({
        curve: 'ed25519',
        keyPackages: this.edFrost.packages,
        message: built.txBodyHash,
        lclSeqNo: this.roundSeq,
        quarantinedIds,
        faultHooks: this.frostFaultHooks,
      });
      if (signRes.blamedSigners.length > 0) {
        this.pendingFrostBlame.push(...signRes.blamedSigners);
      }
      if (!signRes.ok) {
        return {
          intentId: intent.id,
          type: intent.type,
          status: 'rejected_pre_broadcast',
          error: signRes.error,
          inputs: intent.inputs,
        };
      }
      const assembled = assembleSignedCardanoTx({
        txBodyCbor: built.txBodyCbor,
        witnesses: [{ pubKey: this.edFrost.groupPubKey, signature: signRes.signature }],
      });
      const reparsed = parseRawCardanoTx(assembled.rawCbor);
      if (reparsed.txid !== assembled.txid) {
        throw new Error('Cardano Conway CBOR payout round-trip txid mismatch');
      }
      this.adaVerifiedPayouts.push({
        intentId: intent.id,
        type: intent.type,
        txid: assembled.txid,
        rawHex: assembled.rawHex,
        byteLength: assembled.byteLength,
        destAddr: intent.destAddr,
        amount: intent.amount,
        feeLovelace: intent.feeLovelace,
        verified: true,
      });
      return {
        intentId: intent.id,
        type: intent.type,
        status: 'confirmed',
        txid: assembled.txid,
        inputs: intent.inputs,
        outputs: intent.outputs,
        blockHeight: this.adaHeight,
      };
    }

    if (intent.type === 'xmr_frost_payout' || intent.type === 'xmr_frost_sweep') {
      const quarantinedIds = new Set(Object.keys(state.quarantinedUntilRound || {}));
      const activePkgs = this.edFrost.packages.filter((p) => !quarantinedIds.has(p.id));
      const chosenPkgs = activePkgs.slice(0, this.quorumMin);
      const selectedIds = chosenPkgs.map((p) => p.id);

      const prfSeed = crypto.createHmac('sha256', this.xmrViewPrivKey).update(`sim-ring:${intent.id}`).digest();
      const enrichedInputs = intent.inputs.map((inp) => {
        const realIdx = BigInt(inp.globalIndex);
        const ring = [{ globalIndex: realIdx.toString(), dest: inp.outPubKeyHex, mask: inp.commitmentHex }];
        for (let k = 1; k < XMR_DEFAULT_RING_SIZE; k++) {
          const gi = (realIdx - BigInt(k * 7)).toString();
          ring.push({
            globalIndex: gi,
            dest: pointToBytes(hashToEc(crypto.createHmac('sha256', prfSeed).update(`d:${inp.key}:${k}`).digest())).toString('hex'),
            mask: pointToBytes(hashToEc(crypto.createHmac('sha256', prfSeed).update(`m:${inp.key}:${k}`).digest())).toString('hex'),
          });
        }
        ring.sort((a, b) => (BigInt(a.globalIndex) < BigInt(b.globalIndex) ? -1 : 1));
        return { ...inp, ring };
      });

      const keyImagesByInputKey = new Map();
      const commitsByInputKey = new Map();
      const noncesByInputAndId = new Map();
      const partialKiByInputKey = new Map();

      for (const inp of enrichedInputs) {
        const pKiMap = new Map();
        const cMap = new Map();
        const nMap = new Map();
        for (const pkg of chosenPkgs) {
          const kiPart = computePartialKeyImageWithDleq({
            signingShareBytes: pkg.secret.signingShare,
            verifyingShareBytes: pkg.public.verifyingShares[pkg.id],
            outputPubKey32: inp.outPubKeyHex,
            signerId: pkg.id,
          });
          if (!verifyPartialKeyImageDleq({
            verifyingShareBytes: pkg.public.verifyingShares[pkg.id],
            outputPubKey32: inp.outPubKeyHex,
            partialKeyImageBytes: kiPart.partialKeyImage,
            dleqProof: kiPart.dleqProof,
            signerId: pkg.id,
          })) {
            throw new Error(`DLEQ failed for signer ${pkg.id}`);
          }
          pKiMap.set(pkg.id, kiPart.partialKeyImage);
          const nc = createFrostClsagNonceCommit({ outputPubKey32: inp.outPubKeyHex });
          cMap.set(pkg.id, nc.commit);
          nMap.set(pkg.id, nc.nonces);
        }
        const deriv = generateKeyDerivation(inp.txPubKeyHex, this.xmrViewPrivKey);
        const hs = derivationToScalar(deriv, inp.vout);
        const subOff = deriveSubaddressSecretScalar(this.xmrViewPrivKey, inp.subaddrMajor || 0, inp.subaddrMinor || 0);
        keyImagesByInputKey.set(inp.key, aggregateThresholdKeyImage({
          outputPubKey32: inp.outPubKeyHex,
          outputDerivationScalar: hs,
          subaddrOffsetScalar: subOff,
          selectedIds,
          partialKeyImagesById: pKiMap,
        }));
        commitsByInputKey.set(inp.key, cMap);
        noncesByInputAndId.set(inp.key, nMap);
        partialKiByInputKey.set(inp.key, pKiMap);
      }

      const prepared = prepareUnsignedMoneroRingCtTx({
        inputs: enrichedInputs,
        outputs: intent.outputs.map((o) => ({
          address: o.address,
          amountPiconero: BigInt(o.valuePiconero),
          isChange: Boolean(o.isChange),
        })),
        feePiconero: BigInt(intent.feePiconero),
        viewPrivKey: this.xmrViewPrivKey,
        spendPubKey: this.edFrost.groupPubKey,
        network: 'mainnet',
        prfKey32: this.xmrViewPrivKey,
        contextTag: `sim:${this.roundSeq}:${intent.id}`,
        keyImagesByInputKey,
        commitsByInputKey,
        selectedIds,
      });

      const sharesByInputKey = new Map();
      for (const cCtx of prepared.clsagContexts) {
        const sMap = new Map();
        for (const pkg of chosenPkgs) {
          const sh = computeFrostClsagSignShare({
            signingShareBytes: pkg.secret.signingShare,
            signerId: pkg.id,
            selectedIds,
            nonces: noncesByInputAndId.get(cCtx.inputKey).get(pkg.id),
            bindingRho: cCtx.rhosById.get(pkg.id),
            cReal: cCtx.cReal,
            muP: cCtx.muP,
          });
          if (!verifyFrostClsagSignShare({
            verifyingShareBytes: pkg.public.verifyingShares[pkg.id],
            partialKeyImageBytes: partialKiByInputKey.get(cCtx.inputKey).get(pkg.id),
            outputPubKey32: cCtx.outputPubKeyHex,
            commit: commitsByInputKey.get(cCtx.inputKey).get(pkg.id),
            bindingRho: cCtx.rhosById.get(pkg.id),
            signerId: pkg.id,
            selectedIds,
            cReal: cCtx.cReal,
            muP: cCtx.muP,
            shareScalarBytes: sh,
          })) {
            throw new Error(`FROST-CLSAG share verify failed for ${pkg.id}`);
          }
          sMap.set(pkg.id, sh);
        }
        sharesByInputKey.set(cCtx.inputKey, sMap);
      }

      const finalized = finalizeMoneroFrostClsagTx({ prepared, sharesByInputKey, selectedIds });
      const check = verifyMoneroRingCtTx({
        rawTxOrParsed: finalized.rawHex,
        inputRings: prepared.clsagContexts.map((c) => c.ring),
      });
      if (!check.ok) throw new Error(`Monero RingCT verify failed: ${check.error}`);

      const outputMetaWithIdx = finalized.outputMeta.map((m) => ({
        ...m,
        globalIndex: (this.xmrNextGlobalIdx++).toString(),
      }));
      this.xmrVerifiedPayouts.push({
        intentId: intent.id,
        type: intent.type,
        txid: finalized.txid,
        byteLength: finalized.rawBytes.length,
        destAddr: intent.destAddr,
        amount: intent.amount,
        feePiconero: intent.feePiconero,
        verified: true,
      });
      return {
        intentId: intent.id,
        type: intent.type,
        status: 'confirmed',
        txid: finalized.txid,
        inputs: intent.inputs,
        outputs: intent.outputs,
        outputMeta: outputMetaWithIdx,
        blockHeight: ++this.xmrHeight,
      };
    }

    return { intentId: intent.id, type: intent.type, status: 'confirmed', txid: `mock-${intent.id}` };
  }

  /**
   * Executes one full HotPocket BFT consensus round across the 7-node cluster:
   *   1. Each honest node observes Bitcoin indexer + Xahau/XRPL/Stellar ledgers; Byzantine nodes vote injected fake obs.
   *   2. Private NPL tally requires >= 5-of-7 identical votes (`tallyObservations`).
   *   3. Deterministic `processRound` transitions consensus state and emits intents.
   *   4. Cluster signs and verifies intents (feeding any FROST blame to the next round!).
   */
  stepRound({ userInputs = [], advanceMs = 2000 } = {}) {
    this.roundSeq += 1;
    this.timestampMs += advanceMs;

    const honestObs = [
      ...this.btcIndexer.getDepositObservations(this.btcHeight),
      ...this.pendingL1Observations,
    ];
    this.pendingL1Observations = [];

    const nplMessages = this.nodes.map((node) => ({
      senderPubKeyHex: node.pubKeyHex,
      observations: this.byzantineNodeObs.has(node.index)
        ? this.byzantineNodeObs.get(node.index)
        : honestObs,
    }));
    this.byzantineNodeObs.clear();

    const validUnl = new Set(this.nodes.map((n) => n.pubKeyHex));
    const { accepted, rejected } = tallyObservations(nplMessages, validUnl, this.quorumMin);

    const blamedThisRound = [...this.pendingFrostBlame];
    this.pendingFrostBlame = [];

    const res = processRound(this.state, this.config, {
      lclSeqNo: this.roundSeq,
      timestampMs: this.timestampMs,
      observations: accepted,
      userInputs,
      frostBlamedNodes: blamedThisRound,
    });

    const intentResults = res.intents.map((intent) => this.signAndVerifyIntent(intent, res.state));
    this.state = res.applyIntentResults(res.state, intentResults);

    return {
      roundSeq: this.roundSeq,
      timestampMs: this.timestampMs,
      outputs: res.outputs,
      intents: res.intents,
      intentResults,
      rejectedObservations: rejected,
    };
  }
}

module.exports = {
  SuperDexClusterSim,
  DEFAULT_CONFIG,
};
