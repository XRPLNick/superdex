'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const http = require('http');
const path = require('path');

const { ed25519 } = require('@noble/curves/ed25519.js');

const { DEFAULT_ASSETS } = require('../src/core/amounts');
const { SUPPORTED_CHAINS } = require('../src/core/vaults');
const evm = require('../src/chains/evm');
const cosmos = require('../src/chains/cosmos');
const move = require('../src/chains/sui-iota');
const txCodecs = require('../src/chains/tx-codecs');
const solana = require('../src/chains/solana');
const algorand = require('../src/chains/algorand');
const cardano = require('../src/chains/cardano');
const zcashDash = require('../src/chains/zcash-dash');

const {
  XrplNativeDexVenue,
  StellarNativeSdexVenue,
  EvmDexAggregatorVenue,
  LifiCrossChainVenue,
  SkipGoCosmosVenue,
  AlgorandVestigeDexVenue,
  CardanoMinswapDexVenue,
  ChainflipVenue,
  NearIntents1ClickVenue,
  SolverChainStateProvider,
  DirectL1DeliveryExecutor,
  LiquidityAggregatorRouter,
  signExecutableSolverQuote,
  verifyExecutableSolverQuote,
} = require('../sdk/keeper');
const { resolveMeshSolverWallets } = require('../sdk/solver-federation');
const { EXTERNAL_VENUES, findTopVenuePaths, quoteDeterministicMatrix } = require('../sdk/aggregator-browser');
const { deriveDeterministicRelayKeyHex } = require('../sdk/superdex-client');
const browserEntry = require('../sdk/browser-entry');
const {
  createSashimonoWebServer,
  findDaemonCandidatePaths,
  quoteMultiHopPassthroughFromDaemon,
} = require('../deploy/sashimono-web-daemon');

const MAINNET_CONFIG = require(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'));

function priv(byte) {
  return Buffer.alloc(32, byte);
}

function startMockServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const bodyText = Buffer.concat(chunks).toString('utf8');
      await handler(req, res, bodyText, Buffer.concat(chunks));
    });
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => srv.close(r)),
      });
    });
  });
}

describe('Step 1 — Pure-JS Multi-Chain Deterministic Codecs & Browser Entry', () => {
  it('signs & recovers EIP-1559 Type-2, EIP-155 Type-0 (XDC/HBAR), and VeChain Thor Clause txs', () => {
    const p = priv(0x21);
    const w = evm.deriveEvmWalletFromPrivKey(p);
    assert.match(w.address, /^0x[0-9a-fA-F]{40}$/);
    assert.equal(w.xdcAddress, `xdc${w.address.slice(2).toLowerCase()}`);

    const tx2 = evm.signEvmTransaction({
      chainId: 1,
      nonce: 9n,
      to: '0x4a220e6096b25eadb88358cb44068a3248254675',
      value: 0n,
      data: evm.encodeErc20Approve('0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45', 10n ** 20n),
      gasLimit: 80_000n,
      maxFeePerGas: 25_000_000_000n,
      maxPriorityFeePerGas: 1_000_000_000n,
      privKey32: p,
    });
    const v2 = evm.verifySignedEvmTransaction(tx2.rawHex);
    assert.equal(v2.ok, true);
    assert.equal(v2.type, 2);
    assert.equal(v2.chainId, 1);
    assert.equal(v2.nonce, 9n);
    assert.equal(v2.from, w.address);

    const tx0 = evm.signEvmTransaction({
      chainId: 50,
      nonce: 3n,
      to: w.xdcAddress,
      value: 5_000_000_000_000_000_000n,
      gasLimit: 21_000n,
      gasPrice: 12_500_000_000n,
      type: 0,
      privKey32: p,
    });
    const v0 = evm.verifySignedEvmTransaction(tx0.rawHex);
    assert.equal(v0.ok, true);
    assert.equal(v0.type, 0);
    assert.equal(v0.chainId, 50);
    assert.equal(v0.from, w.address);

    const vet = evm.signVechainThorTransaction({
      chainTag: 0x4a,
      blockRef: '0x0000123456789abc',
      clauses: [{ to: w.address, value: 10n ** 18n, data: '0x' }],
      gas: 21_000,
      nonce: 777n,
      privKey32: p,
    });
    const vVet = evm.verifyVechainThorTransaction(vet.rawHex);
    assert.equal(vVet.ok, true);
    assert.equal(vVet.from, w.address);
    assert.equal(vVet.txHash, vet.txHash);
  });

  it('encodes & signs Cosmos Bech32 prefix conversion, IBC MsgTransfer & TxRaw', () => {
    const p = priv(0x22);
    const cw = cosmos.deriveCosmosWalletFromPrivKey(p, 'cosmos');
    assert.ok(cosmos.isValidCosmosAddress(cw.address, 'cosmos'));
    const osmo = cosmos.convertCosmosAddressPrefix(cw.address, 'osmo');
    const noble = cosmos.convertCosmosAddressPrefix(cw.address, 'noble');
    assert.ok(osmo.startsWith('osmo1') && noble.startsWith('noble1'));
    assert.equal(cosmos.convertCosmosAddressPrefix(osmo, 'cosmos'), cw.address);

    const msg = cosmos.parseSkipGoCosmosMsg({
      msg_type_url: '/ibc.applications.transfer.v1.MsgTransfer',
      msg: JSON.stringify({
        source_port: 'transfer',
        source_channel: 'channel-141',
        token: { denom: 'uatom', amount: '5000000' },
        sender: cw.address,
        receiver: osmo,
        timeout_timestamp: '1900000000000000000',
        memo: '{"wasm":{"contract":"osmo1..."}}',
      }),
    });
    const signed = cosmos.buildAndSignCosmosTx({
      messages: [msg],
      chainId: 'cosmoshub-4',
      accountNumber: 42n,
      sequence: 7n,
      privKey32: p,
    });
    assert.equal(
      cosmos.verifyCosmosTxSignature({ signDocBytes: signed.signDocBytes, signature: signed.signature, pubKey33: signed.pubKey33 }),
      true
    );
  });

  it('signs & verifies Sui/IOTA Move txs, Stellar PathPaymentStrictSend, Dogecoin, Algorand groups, and Cardano NIGHT multi-assets', () => {
    const p = priv(0x23);

    // Move (SUI + IOTA)
    const sw = move.deriveMoveWalletFromPrivKey(p, 'SUI');
    const sSig = move.signMoveTransactionBytes({ txBytesBase64OrBuf: Buffer.from('move-ptb-bytes'), privKey32: p });
    const sVer = move.verifyMoveTransactionSignature({ txBytesBase64OrBuf: sSig.txBytesBase64, serializedSignatureBase64: sSig.serializedSignatureBase64 });
    assert.equal(sVer.ok, true);
    assert.equal(sVer.address, sw.address);

    // Stellar PathPaymentStrictSend
    const pub = Buffer.from(ed25519.getPublicKey(Uint8Array.from(p)));
    const stAddr = txCodecs.encodeStellarPublicKey(pub);
    const stTx = txCodecs.buildStellarPathPaymentStrictSendTx({
      source: stAddr,
      destination: stAddr,
      sendAsset: 'XLM',
      sendAmountStroops: 50_000_000n,
      destAsset: { code: 'SHX', issuer: MAINNET_CONFIG.assets.SHX.issuer },
      destMinStroops: 1_000_000n,
      path: [{ code: 'USDC', issuer: MAINNET_CONFIG.assets.USDC_XLM.issuer }],
      sequence: 10n,
    });
    const stSig = txCodecs.signStellarTx(stTx, p);
    const stVer = txCodecs.verifyStellarEnvelopeSignatures(stTx, [stSig], 'Public Global Stellar Network ; September 2015', new Set([stSig.publicKeyHex]), 1);
    assert.equal(stVer.ok, true);

    // Dogecoin
    const dw = zcashDash.deriveDogecoinSingleKeyWallet(p);
    assert.equal(zcashDash.isValidDogecoinAddress(dw.address), true);
    const dTx = zcashDash.signSingleKeyDogecoinTx({
      utxos: [{ txid: 'cc'.repeat(32), vout: 1 }],
      outputs: [{ valueSats: 200_000_000n, scriptPubKey: dw.scriptPubKeyHex }],
      privKey32: p,
    });
    assert.equal(dTx.txid.length, 64);

    // Algorand atomic group (including pre-signed logic-sig entry with signers: [])
    const aw = algorand.deriveAlgorandWalletFromPrivKey(p);
    const pay1 = algorand.buildAlgorandPayTx({
      fromAddress: aw.address,
      toAddress: aw.address,
      amountMicroAlgos: 500_000n,
      firstValid: 100n,
      lastValid: 1100n,
      genesisHashBase64: Buffer.alloc(32, 9).toString('base64'),
    });
    const grp = algorand.signAlgorandAtomicTxGroup({
      txns: [
        { txn: pay1.txnMsgpack.toString('base64') },
        { txn: Buffer.from([0x81, 0xa1, 0x61, 0x01]).toString('base64'), signers: [] },
      ],
      privKey32: p,
    });
    assert.equal(grp.txids.length, 1);
    assert.equal(grp.signedTxnsBase64.length, 2);

    // Cardano NIGHT multi-asset & Plutus witness preservation
    const cw = cardano.deriveCardanoWalletFromPrivKey(p);
    const policy = MAINNET_CONFIG.assets.NIGHT.policyId;
    const body = cardano.buildCardanoTxBodyCbor({
      inputs: [{ txid: 'dd'.repeat(32), vout: 0 }],
      outputs: [{
        address: cw.address,
        valueLovelace: 1_500_000n,
        multiAssets: [{ policyIdHex: policy, assetNameHex: '4e49474854', amount: 12_345_678n }],
      }],
      feeLovelace: 190_000n,
    });
    const unsigned = cardano.encodeCbor([new cardano.RawCbor(body.txBodyCbor), new Map([[6n, [Buffer.from('cafebabe', 'hex')]]]), true, null]);
    const signed = cardano.signUnsignedCardanoTxCbor({ unsignedTxHexOrBuf: unsigned, privKey32: p });
    const parsed = cardano.parseRawCardanoTx(signed.rawHex);
    assert.equal(parsed.txid, body.txid);
    assert.equal(parsed.outputs[0].multiAssets[0].amount, 12_345_678n);
    assert.equal(parsed.witnesses.length, 1);

    // Browser entry fixes missing txCodecs.signSolanaWireTransaction bug
    assert.equal(typeof browserEntry.txCodecs.signSolanaWireTransaction, 'function');
    assert.equal(typeof browserEntry.evm.signEvmTransaction, 'function');
    assert.equal(typeof browserEntry.cosmos.buildAndSignCosmosTx, 'function');
    assert.equal(typeof browserEntry.suiIota.signMoveTransactionBytes, 'function');
  });
});

describe('Step 2 — Native DEX, Aggregator, Cross-Chain Venues & 27-Chain Solver Execution', () => {
  it('removes phantom ALGO/USDC_ALGO from NEAR Intents 1Click & resolves all 27 chains in resolveMeshSolverWallets', () => {
    const near = new NearIntents1ClickVenue({ config: MAINNET_CONFIG });
    assert.equal(near.supportsPair('ALGO', 'BTC'), false);
    assert.equal(near.supportsPair('USDC_ALGO', 'ETH'), false);
    assert.equal(near.supportsPair('BTC', 'ETH'), true);

    const browserNear = EXTERNAL_VENUES.find((v) => v.id === 'near_intents_1click');
    assert.equal(browserNear.assets.includes('ALGO'), false);
    assert.equal(browserNear.assets.includes('USDC_ALGO'), false);

    const all27Wallets = Object.fromEntries(SUPPORTED_CHAINS.map((c) => [c, { address: `addr_${c}` }]));
    const resolved = resolveMeshSolverWallets(all27Wallets);
    assert.equal(Object.keys(resolved).length, 27);
    for (const c of SUPPORTED_CHAINS) assert.equal(resolved[c].address, `addr_${c}`);
  });

  it('executes StellarNativeSdexVenue, EvmDexAggregatorVenue (with auto ERC-20 approve), AlgorandVestige, CardanoMinswap, LifiCrossChain, SkipGo & Chainflip', async () => {
    const p = priv(0x44);
    const evmW = evm.deriveEvmWalletFromPrivKey(p);
    const algoW = algorand.deriveAlgorandWalletFromPrivKey(p);
    const cardW = cardano.deriveCardanoWalletFromPrivKey(p);
    const cosmosW = cosmos.deriveCosmosWalletFromPrivKey(p, 'cosmos');
    const stPub = Buffer.from(ed25519.getPublicKey(Uint8Array.from(p)));
    const stAddr = txCodecs.encodeStellarPublicKey(stPub);
    const solAddr = solana.solanaAddressFromEd25519Pub(stPub);
    const suiW = move.deriveMoveWalletFromPrivKey(p, 'SUI');

    // 1. Stellar SDEX
    let stellarPosted = null;
    const stellarVenue = new StellarNativeSdexVenue({
      config: MAINNET_CONFIG,
      httpTransport: async (url, opts) => {
        if (url.includes('/paths/strict-send')) {
          return { _embedded: { records: [{ destination_amount: '4200.5000000', path: [] }] } };
        }
        if (url.includes('/accounts/')) return { sequence: '100' };
        if (url.includes('/transactions')) {
          stellarPosted = opts.body;
          return { hash: 'ab'.repeat(32), ledger: 50000000 };
        }
        throw new Error(`Unexpected Stellar URL ${url}`);
      },
    });
    const stExec = await stellarVenue.executeSwap({
      inputAsset: 'XLM',
      outputAsset: 'SHX',
      amountInAtomic: 100_000_000n,
      minOutAtomic: 40_000_000_000n,
      wallet: { privKey32: p, address: stAddr },
    });
    assert.equal(stExec.ok, true);
    assert.ok(stellarPosted.startsWith('tx='));

    // 2. EvmDexAggregatorVenue: races Kyber vs Velora vs LI.FI vs OpenOcean, picks highest, auto-approves QNT ERC-20
    const broadcastEvmTxs = [];
    const evmDex = new EvmDexAggregatorVenue({
      config: MAINNET_CONFIG,
      httpTransport: async (url, opts) => {
        if (url.includes('kyberswap.com') && url.includes('/routes')) {
          return { data: { routeSummary: { amountOut: '520000000000000000' }, routerAddress: '0x6131B5fae19EA4f9D964eAc0408E4408b66337b5' } };
        }
        if (url.includes('kyberswap.com') && url.includes('/route/build')) {
          return { data: { routerAddress: '0x6131B5fae19EA4f9D964eAc0408E4408b66337b5', data: '0xdeadbeef01020304', gas: '280000', amountOut: '520000000000000000' } };
        }
        if (url.includes('paraswap.io')) {
          return { priceRoute: { destAmount: '510000000000000000' } };
        }
        if (url.includes('li.quest')) {
          return { tool: 'velora', estimate: { toAmount: '505000000000000000' } };
        }
        if (url.includes('openocean')) {
          return { data: { outAmount: '500000000000000000' } };
        }
        // JSON-RPC calls
        const rpc = opts.body;
        if (rpc.method === 'eth_getTransactionCount') return { result: '0x5' };
        if (rpc.method === 'eth_gasPrice') return { result: '0x4a817c800' };
        if (rpc.method === 'eth_call') return { result: '0x0000000000000000000000000000000000000000000000000000000000000000' }; // allowance = 0
        if (rpc.method === 'eth_sendRawTransaction') {
          broadcastEvmTxs.push(rpc.params[0]);
          return { result: evm.verifySignedEvmTransaction(rpc.params[0]).txHash };
        }
        throw new Error(`Unexpected EVM URL ${url}`);
      },
    });
    const evmExec = await evmDex.executeSwap({
      inputAsset: 'QNT',
      outputAsset: 'ETH',
      amountInAtomic: 10n * 10n ** 18n,
      minOutAtomic: 500_000_000_000_000_000n,
      wallet: { privKey32: p },
    });
    assert.equal(evmExec.ok, true);
    assert.equal(evmExec.subVenue, 'kyberswap');
    assert.equal(broadcastEvmTxs.length, 2, 'Expected ERC-20 approve tx followed by swap tx');
    assert.ok(evmExec.approveTxid);
    assert.equal(evm.verifySignedEvmTransaction(broadcastEvmTxs[0]).nonce, 5n);
    assert.equal(evm.verifySignedEvmTransaction(broadcastEvmTxs[1]).nonce, 6n);

    // 3. AlgorandVestigeDexVenue
    const payAlgo = algorand.buildAlgorandPayTx({
      fromAddress: algoW.address,
      toAddress: algoW.address,
      amountMicroAlgos: 10_000_000n,
      firstValid: 50n,
      lastValid: 1050n,
      genesisHashBase64: Buffer.alloc(32, 3).toString('base64'),
    });
    const vestige = new AlgorandVestigeDexVenue({
      config: MAINNET_CONFIG,
      httpTransport: async (url) => {
        if (url.includes('/swap/v4/transactions')) return [{ txn: payAlgo.txnMsgpack.toString('base64') }];
        return { amount_out: '1500000' };
      },
    });
    const algoExec = await vestige.executeSwap({
      inputAsset: 'ALGO',
      outputAsset: 'USDC_ALGO',
      amountInAtomic: 10_000_000n,
      minOutAtomic: 1_000_000n,
      wallet: { privKey32: p },
      broadcaster: async (signed) => ({ ok: true, txId: signed.primaryTxid }),
    });
    assert.equal(algoExec.ok, true);
    assert.equal(algoExec.txids.length, 1);

    // 4. CardanoMinswapDexVenue
    const minBody = cardano.buildCardanoTxBodyCbor({
      inputs: [{ txid: 'ee'.repeat(32), vout: 0 }],
      outputs: [{ address: cardW.address, valueLovelace: 2_000_000n }],
      feeLovelace: 180_000n,
    });
    const minUnsignedHex = cardano.encodeCbor([new cardano.RawCbor(minBody.txBodyCbor), new Map(), true, null]).toString('hex');
    const minswap = new CardanoMinswapDexVenue({
      config: MAINNET_CONFIG,
      httpTransport: async (url) => {
        if (url.includes('/aggregator/estimate')) {
          return { amount_in: '50000000', amount_out: '850000000', min_amount_out: '840000000', token_in: 'lovelace', token_out: '0691b2fecca1ac4f53cb6dfb00b7013e561d1f34403b957cbb5af1fa4e49474854', paths: [] };
        }
        return { cbor: minUnsignedHex };
      },
    });
    const adaExec = await minswap.executeSwap({
      inputAsset: 'ADA',
      outputAsset: 'NIGHT',
      amountInAtomic: 50_000_000n,
      minOutAtomic: 800_000_000n,
      wallet: { privKey32: p, address: cardW.address },
      broadcaster: async (s) => ({ ok: true, txid: s.txid }),
    });
    assert.equal(adaExec.ok, true);
    assert.equal(adaExec.txid, minBody.txid);

    // 5. LifiCrossChainVenue (EVM FLR->ETH + Sui SUI->ETH)
    const lifi = new LifiCrossChainVenue({
      config: MAINNET_CONFIG,
      httpTransport: async (url, opts) => {
        if (url.includes('/v1/quote') && url.includes('fromChain=14')) {
          return {
            tool: 'stargateV2',
            estimate: { toAmount: '15000000000000000' },
            transactionRequest: { chainId: 14, to: '0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE', value: '2000000000000000000000', data: '0xaabbccdd', gasLimit: '400000' },
          };
        }
        if (url.includes('/v1/quote') && url.includes('fromChain=9270000000000000')) {
          return {
            tool: 'mayan',
            estimate: { toAmount: '12000000000000000' },
            transactionRequest: { data: Buffer.from('sui-mayan-bytes').toString('base64') },
          };
        }
        if (url.includes('/v1/status')) return { status: 'DONE', receiving: { txHash: '0x' + '99'.repeat(32) } };
        if (opts?.body?.method === 'eth_getTransactionCount') return { result: '0x1' };
        if (opts?.body?.method === 'eth_gasPrice') return { result: '0x3b9aca00' };
        if (opts?.body?.method === 'eth_sendRawTransaction') return { result: evm.verifySignedEvmTransaction(opts.body.params[0]).txHash };
        if (opts?.body?.method === 'sui_executeTransactionBlock') return { result: { digest: 'SuiDigest123' } };
        throw new Error(`Unexpected LI.FI url ${url}`);
      },
    });
    const flrExec = await lifi.executeSwap({
      inputAsset: 'FLR',
      outputAsset: 'ETH',
      amountInAtomic: 2000n * 10n ** 18n,
      minOutAtomic: 10_000_000_000_000_000n,
      wallet: { privKey32: p },
      recipientAddress: evmW.address,
      pollSettlement: true,
      pollIntervalMs: 50,
    });
    assert.equal(flrExec.ok, true);
    assert.equal(flrExec.status, 'DONE');
    const suiExec = await lifi.executeSwap({
      inputAsset: 'SUI',
      outputAsset: 'ETH',
      amountInAtomic: 25_000_000_000n,
      minOutAtomic: 10_000_000_000_000_000n,
      wallet: { privKey32: p, address: suiW.address },
      recipientAddress: evmW.address,
    });
    assert.equal(suiExec.ok, true);

    // 6. SkipGoCosmosVenue (ATOM -> ETH)
    const skipGo = new SkipGoCosmosVenue({
      config: MAINNET_CONFIG,
      httpTransport: async (url) => {
        if (url.includes('/v2/fungible/route')) {
          return {
            source_asset_denom: 'uatom',
            source_asset_chain_id: 'cosmoshub-4',
            dest_asset_denom: 'ethereum-native',
            dest_asset_chain_id: '1',
            amount_in: '10000000',
            amount_out: '30000000000000000',
            required_chain_addresses: ['cosmoshub-4', 'osmosis-1', '1'],
            operations: [],
          };
        }
        if (url.includes('/v2/fungible/msgs')) {
          return {
            msgs: [{
              multi_chain_msg: {
                chain_id: 'cosmoshub-4',
                msg_type_url: '/ibc.applications.transfer.v1.MsgTransfer',
                msg: JSON.stringify({
                  source_port: 'transfer',
                  source_channel: 'channel-141',
                  token: { denom: 'uatom', amount: '10000000' },
                  sender: cosmosW.address,
                  receiver: cosmos.convertCosmosAddressPrefix(cosmosW.address, 'osmo'),
                  timeout_timestamp: '1900000000000000000',
                  memo: '{}',
                }),
              },
            }],
          };
        }
        if (url.includes('/cosmos/auth/')) return { account: { account_number: '7', sequence: '2' } };
        if (url.includes('/cosmos/tx/')) return { tx_response: { code: 0, txhash: 'ABC123' } };
        throw new Error(`Unexpected Skip url ${url}`);
      },
    });
    const atomExec = await skipGo.executeSwap({
      inputAsset: 'ATOM',
      outputAsset: 'ETH',
      amountInAtomic: 10_000_000n,
      minOutAtomic: 25_000_000_000_000_000n,
      wallet: { privKey32: p, address: cosmosW.address },
      recipientAddress: evmW.address,
    });
    assert.equal(atomExec.ok, true);
    assert.equal(atomExec.txid.length, 64);

    // 7. Chainflip camelCase MCP arguments + graceful halted failover & NEAR 1Click Stellar depositMode='MEMO'
    let cfCapturedArgs = null;
    const cf = new ChainflipVenue({
      config: MAINNET_CONFIG,
      httpReq: async (_url, opts) => {
        cfCapturedArgs = JSON.parse(opts.body)?.params?.arguments || null;
        return {
          statusCode: 200,
          text: JSON.stringify({ jsonrpc: '2.0', id: 1, result: { isError: true, content: [{ text: 'BaaS has temporarily halted new swaps' }] } }),
        };
      },
    });
    const cfQ = await cf.quoteAssetPair({ inputAsset: 'DOT', outputAsset: 'ETH', amountInAtomic: 10n * 10n ** 10n });
    assert.equal(cfQ.ok, false);
    assert.match(cfQ.reason, /halted/i);
    assert.deepEqual(cfCapturedArgs, { sourceAsset: 'dot.hub', destinationAsset: 'eth.eth', amount: '100000000000' });

    let nearCapturedBody = null;
    const nearXlm = new NearIntents1ClickVenue({
      config: MAINNET_CONFIG,
      httpTransport: async (_url, opts) => {
        nearCapturedBody = opts.body;
        return { quote: { amountOut: '50000000000000000' } };
      },
    });
    const nearXlmQ = await nearXlm.quoteAssetPair({ inputAsset: 'XLM', outputAsset: 'ETH', amountInAtomic: 5_000_000_000n, dry: true });
    assert.equal(nearXlmQ.ok, true);
    assert.equal(nearCapturedBody.depositMode, 'MEMO');
  });

  it('builds DirectL1DeliveryExecutor txs across HBAR (10^10 weibar scale), XDC, VET, DOGE, ATOM, NIGHT, ETH/QNT', () => {
    const p = priv(0x55);
    const evmW = evm.deriveEvmWalletFromPrivKey(p);
    const cosmosW = cosmos.deriveCosmosWalletFromPrivKey(p, 'cosmos');
    const dogeW = zcashDash.deriveDogecoinSingleKeyWallet(p);
    const cardW = cardano.deriveCardanoWalletFromPrivKey(p);

    const exec = new DirectL1DeliveryExecutor({
      config: MAINNET_CONFIG,
      wallets: {
        ETH: { privKey32: p, address: evmW.address },
        XDC: { privKey32: p, address: evmW.xdcAddress },
        HBAR: { privKey32: p, address: evmW.address },
        VET: { privKey32: p, address: evmW.address },
        DOGE: { privKey32: p, address: dogeW.address, scriptPubKeyHex: dogeW.scriptPubKeyHex },
        ATOM: { privKey32: p, address: cosmosW.address },
        NIGHT: { privKey32: p, address: cardW.address },
      },
    });

    // HBAR: 5 HBAR = 500_000_000 tinybars -> 5 * 10^18 weibars on Hashio EVM
    const hbarTx = exec.buildSignedL1TransferTx({ asset: 'HBAR', destAddr: evmW.address, amountAtomic: 500_000_000n, txParams: { nonce: 0n, gasPrice: 100_000_000_000n } });
    const vHbar = evm.verifySignedEvmTransaction(hbarTx.rawHex);
    assert.equal(vHbar.value, 5_000_000_000_000_000_000n);
    assert.equal(vHbar.chainId, 295);

    const qntTx = exec.buildSignedL1TransferTx({ asset: 'QNT', destAddr: evmW.address, amountAtomic: 10n ** 18n, txParams: { nonce: 1n } });
    assert.equal(evm.verifySignedEvmTransaction(qntTx.rawHex).to, evm.toChecksumEvmAddress(MAINNET_CONFIG.assets.QNT.tokenContract));

    const vetTx = exec.buildSignedL1TransferTx({ asset: 'VET', destAddr: evmW.address, amountAtomic: 10n ** 18n, txParams: { blockRef: '0x0000000100000002' } });
    assert.equal(evm.verifyVechainThorTransaction(vetTx.rawHex).ok, true);

    const dogeTx = exec.buildSignedL1TransferTx({ asset: 'DOGE', destAddr: dogeW.address, amountAtomic: 50_000_000n, txParams: { utxos: [{ txid: 'aa'.repeat(32), vout: 0, valueSats: 200_000_000n }] } });
    assert.equal(dogeTx.chain, 'DOGE');

    const atomTx = exec.buildSignedL1TransferTx({ asset: 'ATOM', destAddr: cosmosW.address, amountAtomic: 1_000_000n, txParams: { accountNumber: 1n, sequence: 2n } });
    assert.equal(atomTx.chain, 'ATOM');

    const nightTx = exec.buildSignedL1TransferTx({
      asset: 'NIGHT',
      destAddr: cardW.address,
      amountAtomic: 2_000_000n,
      txParams: {
        utxos: [{
          txid: 'bb'.repeat(32),
          vout: 0,
          valueLovelace: 5_000_000n,
          assetList: [{ policy_id: MAINNET_CONFIG.assets.NIGHT.policyId, quantity: '10000000' }],
        }],
      },
    });
    const parsedNight = cardano.parseRawCardanoTx(nightTx.rawHex);
    assert.equal(parsedNight.outputs[0].multiAssets[0].amount, 2_000_000n);
  });
});

describe('Step 3 & 4 — Sashimono Web Daemon Multi-Rail Competition & Non-Custodial L1 Endpoints', () => {
  it('races native DEXs, cross-chain rails, and Federated Solvers in /api/federation/quote and exposes all new /api/l1/* endpoints', async () => {
    const mockUpstream = await startMockServer((req, res, bodyText) => {
      const u = req.url;
      res.setHeader('Content-Type', 'application/json');
      if (u.includes('/ethereum/api/v1/routes')) {
        return res.end(JSON.stringify({ data: { routeSummary: { amountOut: '25000000000000000000' }, routerAddress: '0x6131B5fae19EA4f9D964eAc0408E4408b66337b5' } }));
      }
      if (u.includes('/ethereum/api/v1/route/build')) {
        return res.end(JSON.stringify({ data: { routerAddress: '0x6131B5fae19EA4f9D964eAc0408E4408b66337b5', data: '0xabcdef01', gas: '250000', amountOut: '25000000000000000000' } }));
      }
      if (u.includes('/prices/')) {
        return res.end(JSON.stringify({ priceRoute: { destAmount: '24500000000000000000', tokenTransferProxy: '0x216B4B4Ba9F3e719726886d34a177484278Bfcae' } }));
      }
      if (u.includes('/v4/1/quote')) {
        return res.end(JSON.stringify({ data: { outAmount: '24000000000000000000', to: '0x6352a56caadC4F1E25CD6c75970Fa768A3304e64' } }));
      }
      if (u.includes('/v1/quote')) {
        return res.end(JSON.stringify({
          tool: 'stargateV2',
          estimate: { toAmount: '24800000000000000000', approvalAddress: '0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE' },
          transactionRequest: { chainId: 1, to: '0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE', data: '0x11223344', value: '0' },
        }));
      }
      if (u.includes('/v1/status')) {
        return res.end(JSON.stringify({ status: 'DONE', receiving: { txHash: '0x' + 'aa'.repeat(32) } }));
      }
      if (u.includes('/v2/fungible/route')) {
        const p = JSON.parse(bodyText || '{}');
        if (p.dest_asset_denom !== 'ethereum-native') {
          res.statusCode = 404;
          return res.end(JSON.stringify({ error: 'no_route' }));
        }
        return res.end(JSON.stringify({ source_asset_denom: 'uatom', source_asset_chain_id: 'cosmoshub-4', dest_asset_denom: 'ethereum-native', dest_asset_chain_id: '1', amount_in: '10000000', amount_out: '31000000000000000', required_chain_addresses: ['cosmoshub-4', '1'], operations: [] }));
      }
      if (u.includes('/v2/fungible/msgs')) {
        return res.end(JSON.stringify({ msgs: [{ multi_chain_msg: { chain_id: 'cosmoshub-4', msg_type_url: '/ibc.applications.transfer.v1.MsgTransfer', msg: '{}' } }] }));
      }
      if (u.includes('/v2/tx/status')) {
        return res.end(JSON.stringify({ state: 'STATE_COMPLETED_SUCCESS', transfer_sequence: [{ ibc_transfer: { packet_txs: { receive_tx: { tx_hash: 'IBC_RX_1' } } } }] }));
      }
      if (u.includes('/swap/v4/transactions')) {
        return res.end(JSON.stringify([{ txn: Buffer.from('algotx').toString('base64') }]));
      }
      if (u.includes('/swap/v4')) {
        return res.end(JSON.stringify({ amount_out: '5000000' }));
      }
      if (u.includes('/aggregator/estimate')) {
        return res.end(JSON.stringify({ amount_in: '50000000', amount_out: '900000000', min_amount_out: '890000000', token_in: 'lovelace', token_out: '0691b2fecca1ac4f53cb6dfb00b7013e561d1f34403b957cbb5af1fa4e49474854', paths: [] }));
      }
      if (u.includes('/aggregator/build-tx')) {
        return res.end(JSON.stringify({ cbor: '84a0a0f5f6' }));
      }
      if (u.includes('/cosmos/auth/')) {
        return res.end(JSON.stringify({ account: { account_number: '9', sequence: '4' } }));
      }
      if (u.includes('/accounts/')) {
        return res.end(JSON.stringify({ sequence: '42', balances: [{ asset_type: 'native', balance: '100.0000000' }, { asset_code: 'SHX', asset_issuer: MAINNET_CONFIG.assets.SHX.issuer, balance: '5000.0000000' }] }));
      }
      if (bodyText.includes('eth_getTransactionCount')) return res.end(JSON.stringify({ result: '0x7' }));
      if (bodyText.includes('eth_getBalance')) return res.end(JSON.stringify({ result: '0xde0b6b3a7640000' }));
      if (bodyText.includes('eth_gasPrice')) return res.end(JSON.stringify({ result: '0x4a817c800' }));
      if (bodyText.includes('eth_call')) return res.end(JSON.stringify({ result: '0x0000000000000000000000000000000000000000000000000000000000000064' }));
      if (bodyText.includes('eth_sendRawTransaction')) return res.end(JSON.stringify({ result: '0x' + 'bb'.repeat(32) }));
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not_found' }));
    });

    const daemon = createSashimonoWebServer({
      webDir: path.join(__dirname, '..', 'web'),
      clusterWebMeta: { clusterId: 'test-cluster-39', quorumThreshold: 7, quorumSize: 10 },
      xrplRpcUrls: [mockUpstream.url],
      xahauRpcUrls: [mockUpstream.url],
      near1ClickBaseUrl: mockUpstream.url,
      thornodeBaseUrl: mockUpstream.url,
      jupiterBaseUrl: mockUpstream.url,
      chainflipMcpUrl: mockUpstream.url,
      kyberBaseUrl: mockUpstream.url,
      veloraBaseUrl: mockUpstream.url,
      openOceanBaseUrl: mockUpstream.url,
      lifiBaseUrl: mockUpstream.url,
      vestigeBaseUrl: mockUpstream.url,
      minswapBaseUrl: mockUpstream.url,
      skipGoBaseUrl: mockUpstream.url,
      stellarHorizonUrls: [mockUpstream.url],
      cosmosLcdUrls: [mockUpstream.url],
      evmRpcUrlsByChain: { 1: [mockUpstream.url] },
    });

    await new Promise((r) => daemon.httpServer.listen(0, '127.0.0.1', r));
    const baseUrl = `http://127.0.0.1:${daemon.httpServer.address().port}`;

    try {
      // 1. ETH -> QNT races Kyber (25), LI.FI (24.8), Velora (24.5), OpenOcean (24.0) -> signs ALL 4 candidates & picks Kyber!
      const qRes = await (await fetch(`${baseUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'ETH', outputAsset: 'QNT', amountInAtomic: '1000000000000000000', timeoutMs: 1200 }),
      })).json();
      assert.equal(qRes.ok, true);
      assert.equal(qRes.executable, true);
      assert.equal(qRes.bestSolverQuote.venue, 'evm_dex_aggregator');
      assert.equal(qRes.bestSolverQuote.subVenue, 'kyberswap');
      assert.equal(qRes.bestSolverQuote.guaranteedOutAtomic, '25000000000000000000');
      assert.equal(qRes.allSolverQuotes.length, 4, 'All 4 competing EVM DEX aggregator quotes must be signed and returned');
      for (const sq of qRes.allSolverQuotes) {
        const ver = verifyExecutableSolverQuote(sq, { expectedInputAsset: 'ETH', expectedOutputAsset: 'QNT' });
        assert.equal(ver.ok, true);
      }

      // 2. ATOM -> ETH via Skip Go returns verified executable quote with skipRoute
      const skipRes = await (await fetch(`${baseUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'ATOM', outputAsset: 'ETH', amountInAtomic: '10000000', timeoutMs: 1200 }),
      })).json();
      assert.equal(skipRes.executable, true);
      assert.equal(skipRes.bestSolverQuote.venue, 'skip_go');
      const skipVer = verifyExecutableSolverQuote(skipRes.bestSolverQuote, {
        expectedInputAsset: 'ATOM',
        expectedOutputAsset: 'ETH',
        requireDepositAddress: true,
      });
      assert.equal(skipVer.ok, true);

      // 3. Passthrough status for lifi_crosschain & skip_go
      const lifiSt = await (await fetch(`${baseUrl}/api/federation/passthrough-status?venue=lifi_crosschain&txid=0x1234&fromChain=14&toChain=1`)).json();
      assert.equal(lifiSt.ok, true);
      assert.equal(lifiSt.status, 'SUCCESS');
      const skipSt = await (await fetch(`${baseUrl}/api/federation/passthrough-status?venue=skip_go&txid=TX1&chainId=cosmoshub-4`)).json();
      assert.equal(skipSt.ok, true);
      assert.equal(skipSt.status, 'SUCCESS');
      assert.equal(skipSt.destinationTxHashes[0], 'IBC_RX_1');

      // 4. New non-custodial /api/l1/* endpoints
      const stPub = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv(0x66))));
      const stAddr = txCodecs.encodeStellarPublicKey(stPub);
      const stAcc = await (await fetch(`${baseUrl}/api/l1/stellar-account?address=${stAddr}`)).json();
      assert.equal(stAcc.ok, true);
      assert.equal(stAcc.hasShxTrustline, true);
      assert.equal(stAcc.nextSequence, '43');

      const evmAddr = evm.deriveEvmWalletFromPrivKey(priv(0x66)).address;
      const evmAcc = await (await fetch(`${baseUrl}/api/l1/evm-account?chainId=1&address=${evmAddr}&token=0x4a220e6096b25eadb88358cb44068a3248254675&spender=0x6131B5fae19EA4f9D964eAc0408E4408b66337b5`)).json();
      assert.equal(evmAcc.ok, true);
      assert.equal(evmAcc.nonce, '7');
      assert.equal(evmAcc.allowanceAtomic, '100');

      const builtEvm = await (await fetch(`${baseUrl}/api/l1/evm-build-dex-tx`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'kyberswap', chainId: 1, senderAddress: evmAddr, dexQuote: qRes.bestSolverQuote.dexQuote }),
      })).json();
      assert.equal(builtEvm.ok, true);
      assert.equal(builtEvm.data, '0xabcdef01');

      const algoW = algorand.deriveAlgorandWalletFromPrivKey(priv(0x66));
      const algoTx = await (await fetch(`${baseUrl}/api/l1/algorand-swap-tx`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ senderAddress: algoW.address, vestigeQuote: { amount_out: '5000000' } }),
      })).json();
      assert.equal(algoTx.ok, true);
      assert.equal(algoTx.txns.length, 1);

      const cardW = cardano.deriveCardanoWalletFromPrivKey(priv(0x66));
      const cardTx = await (await fetch(`${baseUrl}/api/l1/cardano-swap-tx`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ senderAddress: cardW.address, estimate: { amount_in: '50000000', amount_out: '900000000', token_in: 'lovelace', token_out: 'night', paths: [] } }),
      })).json();
      assert.equal(cardTx.ok, true);
      assert.equal(cardTx.cbor, '84a0a0f5f6');

      const cosmosW = cosmos.deriveCosmosWalletFromPrivKey(priv(0x66), 'cosmos');
      const cosmosTx = await (await fetch(`${baseUrl}/api/l1/cosmos-swap-tx`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ skipRoute: skipRes.bestSolverQuote.skipRoute, addressList: [cosmosW.address, evmAddr], cosmosAddress: cosmosW.address }),
      })).json();
      assert.equal(cosmosTx.ok, true);
      assert.equal(cosmosTx.accountNumber, '9');
      assert.equal(cosmosTx.sequence, '4');
    } finally {
      await new Promise((r) => daemon.httpServer.close(r));
      await mockUpstream.close();
    }
  });
});

describe('Step 5 — Universal 1..4-Hop Routing, Backward Chaining, Composite Solvers & Auto-Relay', () => {
  it('routes all 1,482 directed 39-asset pairs with maxHops=4 and 700+ decentralized $0-float pairs across 1..3 hops', () => {
    const syms = Object.keys(DEFAULT_ASSETS);
    assert.equal(syms.length, 39);

    let fullRouted = 0;
    let decRouted = 0;
    const decByHops = { 1: 0, 2: 0, 3: 0, 4: 0 };

    // Spot-check all 39x38 directed pairs via Bellman-Ford deterministic matrix
    const pricesUsd = {};
    for (const sym of syms) pricesUsd[sym] = sym.includes('USD') || sym === 'RLUSD' ? 1 : 2.5;
    pricesUsd.BTC = 65000;
    pricesUsd.ETH = 2500;
    pricesUsd.SOL = 120;
    pricesUsd.XRP = 0.6;
    pricesUsd.XLM = 0.15;
    pricesUsd.ADA = 0.45;
    pricesUsd.QNT = 80;
    pricesUsd.SHX = 0.01;
    pricesUsd.ZBCN = 0.002;
    pricesUsd.FLR = 0.02;
    pricesUsd.NIGHT = 0.05;
    pricesUsd.ATOM = 6;
    pricesUsd.XMR = 180;
    pricesUsd.EVR = 0.15;
    pricesUsd.XAH = 0.08;

    const getUsdPrice = (sym) => pricesUsd[sym] || 1;
    for (const a of syms) {
      for (const b of syms) {
        if (a === b) continue;
        const amtIn = 100n * (10n ** BigInt(DEFAULT_ASSETS[a].decimals));
        const fullQ = quoteDeterministicMatrix({ inputAsset: a, outputAsset: b, amountInAtomic: amtIn, getUsdPrice, maxHops: 4 });
        if (fullQ.ok) fullRouted += 1;
        const decQ = quoteDeterministicMatrix({ inputAsset: a, outputAsset: b, amountInAtomic: amtIn, getUsdPrice, maxHops: 4, excludeSpot: true });
        if (decQ.ok) {
          decRouted += 1;
          const h = decQ.best.hopCount || (decQ.best.route.length - 1);
          decByHops[h] = (decByHops[h] || 0) + 1;
        }
      }
    }

    assert.equal(fullRouted, 39 * 38, 'All 1,482 directed 39-asset pairs must be routable');
    assert.ok(decRouted >= 700, `Expected >= 700 decentralized $0-float directed pairs, got ${decRouted}`);
    assert.ok(decByHops[2] >= 200, `Expected >= 200 2-hop decentralized pairs, got ${decByHops[2]}`);
    assert.ok(decByHops[3] >= 40, `Expected >= 40 3-hop decentralized pairs, got ${decByHops[3]}`);

    // Explicitly check flagship 3-hop decentralized routes
    const shxQnt = quoteDeterministicMatrix({ inputAsset: 'SHX', outputAsset: 'QNT', amountInAtomic: 100_000n * 10n ** 7n, getUsdPrice, maxHops: 4, excludeSpot: true });
    assert.equal(shxQnt.ok, true);
    assert.equal(shxQnt.best.route[0], 'SHX');
    assert.ok(['XLM', 'USDC_XLM'].includes(shxQnt.best.route[1]), `Expected XLM or USDC_XLM pivot, got ${shxQnt.best.route[1]}`);
    assert.deepEqual(shxQnt.best.route.slice(2), ['ETH', 'QNT']);
    assert.equal(shxQnt.best.hopCount, 3);
    assert.equal(shxQnt.best.venue, 'stellar_sdex+near_intents_1click+evm_dex_aggregator');

    const rlusdZbcn = quoteDeterministicMatrix({ inputAsset: 'RLUSD', outputAsset: 'ZBCN', amountInAtomic: 500n * 10n ** 6n, getUsdPrice, maxHops: 4, excludeSpot: true });
    assert.equal(rlusdZbcn.ok, true);
    assert.deepEqual(rlusdZbcn.best.route, ['RLUSD', 'XRP', 'SOL', 'ZBCN']);
    assert.equal(rlusdZbcn.best.hopCount, 3);
    assert.equal(rlusdZbcn.best.legs[0].venue, 'xrpl_dex:XRP');
    assert.equal(rlusdZbcn.best.legs[2].venue, 'solana_jupiter');

    const nightFlr = quoteDeterministicMatrix({ inputAsset: 'NIGHT', outputAsset: 'FLR', amountInAtomic: 50_000n * 10n ** 6n, getUsdPrice, maxHops: 4, excludeSpot: true });
    assert.equal(nightFlr.ok, true);
    assert.deepEqual(nightFlr.best.route, ['NIGHT', 'ADA', 'ETH', 'FLR']);
    assert.equal(nightFlr.best.hopCount, 3);

    // Path topology helpers
    const topPaths = findTopVenuePaths('SHX', 'QNT', { maxHops: 4, excludeSpot: true });
    assert.ok(topPaths.some((p) => p.join('>') === 'SHX>XLM>ETH>QNT'));
    const daemonAtomPaths = findDaemonCandidatePaths('ATOM', 'XRP', { maxHops: 3 });
    assert.ok(daemonAtomPaths.some((p) => p.join('>') === 'ATOM>SOL>XRP'));
  });

  it('discovers and executes 3-hop cross-venue swaps end-to-end via LiquidityAggregatorRouter & enforces OpenOcean recipient guard', async () => {
    const executedLegs = [];
    const mkVenue = (name, edges, supportsSpot = false) => ({
      name,
      supportsSpot,
      supportsPair(a, b) {
        return Boolean(edges[`${a}->${b}`]);
      },
      async quoteAssetPair({ inputAsset, outputAsset, amountInAtomic }) {
        const mult = edges[`${inputAsset}->${outputAsset}`];
        if (!mult) return { ok: false, venue: name, reason: 'unsupported' };
        const out = (BigInt(amountInAtomic) * BigInt(mult.num)) / BigInt(mult.den);
        return { ok: true, venue: name, inputAsset, outputAsset, amountInAtomic: BigInt(amountInAtomic), amountOutAtomic: out };
      },
      async executeSwap({ inputAsset, outputAsset, amountInAtomic, recipientAddress }) {
        const mult = edges[`${inputAsset}->${outputAsset}`];
        const out = (BigInt(amountInAtomic) * BigInt(mult.num)) / BigInt(mult.den);
        executedLegs.push({ venue: name, inputAsset, outputAsset, amountInAtomic: BigInt(amountInAtomic), out, recipientAddress });
        return { ok: true, venue: name, txid: `tx_${name}_${inputAsset}_${outputAsset}`, filledOutAtomic: out };
      },
    });

    const vXah = mkVenue('xahau_dex', { 'EVR->XAH': { num: 2n, den: 1n } });
    const vBridge = mkVenue('near_intents_1click', {
      'XAH->XRP': { num: 1n, den: 4n },
      'XLM->ETH': { num: 1n, den: 10n },
    });
    const vXrpl = mkVenue('xrpl_dex', { 'XRP->RLUSD': { num: 3n, den: 5n } });
    const vStellar = mkVenue('stellar_sdex', { 'SHX->XLM': { num: 1n, den: 20n } });
    const vEvm = mkVenue('evm_dex_aggregator', { 'ETH->QNT': { num: 25n, den: 1n } });

    const router = new LiquidityAggregatorRouter({
      config: MAINNET_CONFIG,
      venues: [vXah, vBridge, vXrpl, vStellar, vEvm],
      maxHops: 4,
    });

    // 3-hop EVR -> XAH -> XRP -> RLUSD
    const q1 = await router.quoteBestRoute({ inputAsset: 'EVR', outputAsset: 'RLUSD', amountInAtomic: 1_000_000_000n, maxHops: 4 });
    assert.equal(q1.ok, true);
    assert.equal(q1.best.hopCount, 3);
    assert.deepEqual(q1.best.route, ['EVR', 'XAH', 'XRP', 'RLUSD']);
    assert.equal(q1.best.legs.length, 3);
    assert.equal(q1.best.venue, 'xahau_dex+near_intents_1click+xrpl_dex');

    const finalDest = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
    const exec1 = await router.executeRoute({
      quote: q1.best,
      finalRecipientAddress: finalDest,
      solverAddresses: { XAH: finalDest, XRP: finalDest },
      slippageBps: 50,
    });
    assert.equal(exec1.ok, true);
    assert.equal(exec1.legReceipts.length, 3);
    assert.equal(executedLegs[2].recipientAddress, finalDest, 'Final leg must deliver directly to finalRecipientAddress');

    // 3-hop SHX -> XLM -> ETH -> QNT
    executedLegs.length = 0;
    const q2 = await router.quoteBestRoute({ inputAsset: 'SHX', outputAsset: 'QNT', amountInAtomic: 1_000_000_000n, maxHops: 4 });
    assert.equal(q2.ok, true);
    assert.equal(q2.best.hopCount, 3);
    assert.deepEqual(q2.best.route, ['SHX', 'XLM', 'ETH', 'QNT']);
    const evmDest = evm.deriveEvmWalletFromPrivKey(priv(0x77)).address;
    const exec2 = await router.executeRoute({
      quote: q2.best,
      finalRecipientAddress: evmDest,
      solverAddresses: { XLM: 'GA2226DVH7XAGTRL7LELZ35V5QEAJDVQZLZOEKEIMXBGHB3CB5FCYYPH', ETH: evmDest },
      slippageBps: 50,
    });
    assert.equal(exec2.ok, true);
    assert.equal(executedLegs[2].recipientAddress, evmDest);

    // Verify EvmDexAggregatorVenue skips OpenOcean when recipientAddress !== senderAddress
    let openOceanHit = false;
    const senderEvm = evm.deriveEvmWalletFromPrivKey(priv(0x71)).address;
    const distinctEvm = evm.deriveEvmWalletFromPrivKey(priv(0x72)).address;
    const evmGuardVenue = new EvmDexAggregatorVenue({
      config: MAINNET_CONFIG,
      httpTransport: async (url) => {
        if (url.includes('/v4/1/quote')) {
          openOceanHit = true;
          return { data: { outAmount: '999999999999999999999' } };
        }
        if (url.includes('/ethereum/api/v1/routes')) {
          return { data: { routeSummary: { amountOut: '500000000000000000' }, routerAddress: '0x6131B5fae19EA4f9D964eAc0408E4408b66337b5' } };
        }
        throw new Error('skip');
      },
    });
    const evmDistinctQ = await evmGuardVenue.quoteAssetPair({
      inputAsset: 'QNT',
      outputAsset: 'ETH',
      amountInAtomic: 10n * 10n ** 18n,
      senderAddress: senderEvm,
      recipientAddress: distinctEvm,
    });
    assert.equal(evmDistinctQ.ok, true);
    assert.equal(evmDistinctQ.subVenue, 'kyberswap');
    assert.equal(openOceanHit, false, 'OpenOcean must be skipped whenever recipientAddress !== senderAddress');
  });

  it('daemon discovers, backward-allocates, signs & executes chained multi-hop (RLUSD->BTC, SHX->BTC, QNT->XRP, ATOM->XRP) & composite ETH->SOL->XMR', async () => {
    const p = priv(0x88);
    const xrpSeed = txCodecs.encodeXrplEd25519Seed(p.subarray(0, 16));
    const xrpKp = txCodecs.deriveXrplKeypairFromSecret(xrpSeed);
    const stPub = Buffer.from(ed25519.getPublicKey(Uint8Array.from(p)));
    const stAddr = txCodecs.encodeStellarPublicKey(stPub);
    const evmW = evm.deriveEvmWalletFromPrivKey(p);
    const solAddr = solana.solanaAddressFromEd25519Pub(stPub);

    const DEPOSIT_XRP = 'rDsbeomae4FXwgQTJp9Rs64Qg9vDiTCdBv';
    const DEPOSIT_XLM = txCodecs.encodeStellarPublicKey(Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv(0x89)))));
    const DEPOSIT_ETH = evm.deriveEvmWalletFromPrivKey(priv(0x8a)).address;
    const DEPOSIT_SOL = solana.solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv(0x8b)))));

    let openOceanCalledForChained = false;
    let kyberBuildRecipient = null;

    const mockUpstream = await startMockServer((req, res, bodyText) => {
      const u = req.url;
      res.setHeader('Content-Type', 'application/json');

      // XRPL RPC book_offers (RLUSD -> XRP: 1 RLUSD = 1.8 XRP)
      if (bodyText.includes('"method":"book_offers"')) {
        return res.end(JSON.stringify({
          result: {
            offers: [{
              TakerGets: '10000000000', // 10,000 XRP drops
              TakerPays: { currency: '524C555344000000000000000000000000000000', issuer: MAINNET_CONFIG.assets.RLUSD.issuer, value: '5000' },
            }],
          },
        }));
      }
      // Stellar SDEX /paths/strict-send (SHX -> XLM)
      if (u.includes('/paths/strict-send')) {
        return res.end(JSON.stringify({
          _embedded: { records: [{ destination_amount: '450.0000000', path: [] }] },
        }));
      }
      // EVM DEX aggregators (QNT -> ETH): OpenOcean returns HIGHER output to prove distinct-recipient guard excludes it!
      if (u.includes('/ethereum/api/v1/routes')) {
        return res.end(JSON.stringify({
          data: { routeSummary: { amountOut: '850000000000000000' }, routerAddress: '0x6131B5fae19EA4f9D964eAc0408E4408b66337b5' },
        }));
      }
      if (u.includes('/ethereum/api/v1/route/build')) {
        const parsed = JSON.parse(bodyText || '{}');
        kyberBuildRecipient = parsed.recipient;
        return res.end(JSON.stringify({
          data: { routerAddress: '0x6131B5fae19EA4f9D964eAc0408E4408b66337b5', data: '0xdeadbeef01', gas: '260000', amountOut: '850000000000000000' },
        }));
      }
      if (u.includes('/v4/1/quote')) {
        openOceanCalledForChained = true;
        return res.end(JSON.stringify({ data: { outAmount: '9999999999999999999', to: '0x6352a56caadC4F1E25CD6c75970Fa768A3304e64' } }));
      }
      // Skip Go Cosmos IBC (ATOM -> SOL or ATOM -> ETH)
      if (u.includes('/v2/fungible/route')) {
        const parsed = JSON.parse(bodyText || '{}');
        const toSol = parsed.dest_asset_chain_id === 'solana';
        return res.end(JSON.stringify({
          source_asset_denom: 'uatom',
          source_asset_chain_id: 'cosmoshub-4',
          dest_asset_denom: parsed.dest_asset_denom,
          dest_asset_chain_id: parsed.dest_asset_chain_id,
          amount_in: parsed.amount_in,
          amount_out: toSol ? '1200000000' : '40000000000000000',
          required_chain_addresses: toSol ? ['cosmoshub-4', 'solana'] : ['cosmoshub-4', '1'],
          operations: [],
        }));
      }
      // NEAR Intents 1Click /v0/quote
      if (u.includes('/v0/quote')) {
        const parsed = JSON.parse(bodyText || '{}');
        const orig = String(parsed.originAsset || '');
        const dest = String(parsed.destinationAsset || '');
        const isDry = Boolean(parsed.dry);
        if (orig.includes('xrp') && dest.includes('btc')) {
          return res.end(JSON.stringify({
            quote: {
              amountOut: '450000',
              ...(isDry ? {} : { depositAddress: DEPOSIT_XRP, depositMemo: '424242' }),
            },
          }));
        }
        if ((orig.includes('stellar') || orig.includes('1100_')) && dest.includes('btc')) {
          return res.end(JSON.stringify({
            quote: {
              amountOut: '220000',
              ...(isDry ? {} : { depositAddress: DEPOSIT_XLM, depositMemo: 'SDEXMEMO99' }),
            },
          }));
        }
        if (orig.includes('eth') && dest.includes('xrp')) {
          return res.end(JSON.stringify({
            quote: {
              amountOut: '3200000000',
              ...(isDry ? {} : { depositAddress: DEPOSIT_ETH }),
            },
          }));
        }
        if (orig.includes('sol') && dest.includes('xrp')) {
          return res.end(JSON.stringify({
            quote: {
              amountOut: '240000000',
              ...(isDry ? {} : { depositAddress: DEPOSIT_SOL }),
            },
          }));
        }
        if (orig.includes('eth') && dest.includes('sol')) {
          return res.end(JSON.stringify({
            quote: {
              amountOut: '18500000000',
              ...(isDry ? {} : { depositAddress: DEPOSIT_ETH }),
            },
          }));
        }
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not_found' }));
    });

    const daemon = createSashimonoWebServer({
      webDir: path.join(__dirname, '..', 'web'),
      clusterWebMeta: { clusterId: 'test-multihop-39', quorumThreshold: 7, quorumSize: 10 },
      xrplRpcUrls: [mockUpstream.url],
      xahauRpcUrls: [mockUpstream.url],
      stellarHorizonUrls: [mockUpstream.url],
      near1ClickBaseUrl: mockUpstream.url,
      thornodeBaseUrl: mockUpstream.url,
      jupiterBaseUrl: mockUpstream.url,
      lifiBaseUrl: mockUpstream.url,
      kyberBaseUrl: mockUpstream.url,
      veloraBaseUrl: mockUpstream.url,
      openOceanBaseUrl: mockUpstream.url,
      vestigeBaseUrl: mockUpstream.url,
      minswapBaseUrl: mockUpstream.url,
      skipGoBaseUrl: mockUpstream.url,
      chainflipMcpUrl: mockUpstream.url,
      cosmosLcdUrls: [mockUpstream.url],
      evmRpcUrlsByChain: { 1: [mockUpstream.url] },
    });

    await new Promise((r) => daemon.httpServer.listen(0, '127.0.0.1', r));
    const baseUrl = `http://127.0.0.1:${daemon.httpServer.address().port}`;

    try {
      // (a) RLUSD -> XRP -> BTC (dry=true discovery + dry=false backward allocation + XRPL SendMax Cross-Currency Payment Sign/Verify)
      const rlusdDry = await (await fetch(`${baseUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'RLUSD', outputAsset: 'BTC', amountInAtomic: '100000000', dry: true, timeoutMs: 2500 }),
      })).json();
      assert.equal(rlusdDry.executable, true);
      assert.equal(rlusdDry.bestSolverQuote.venue, 'xrpl_dex+near_intents_1click');
      assert.deepEqual(rlusdDry.bestSolverQuote.route, ['RLUSD', 'XRP', 'BTC']);
      assert.equal(rlusdDry.bestSolverQuote.hopCount, 2);
      assert.equal(rlusdDry.bestSolverQuote.chainedMultiHop, true);

      const btcDest = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh';
      const rlusdLive = await (await fetch(`${baseUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: 'RLUSD',
          outputAsset: 'BTC',
          amountInAtomic: '100000000',
          dry: false,
          destAddr: btcDest,
          refundAddr: xrpKp.account,
          timeoutMs: 2500,
        }),
      })).json();
      assert.equal(rlusdLive.executable, true);
      const rq = rlusdLive.bestSolverQuote;
      assert.equal(rq.chainedDestAddr, DEPOSIT_XRP);
      assert.equal(rq.depositMemo, '424242');
      assert.ok(rq.chainedXrplCrossCurrency && BigInt(rq.chainedXrplCrossCurrency.deliverAtomic) > 0n);
      assert.equal(rq.chainedXrplCrossCurrency.sendMaxAtomic, '100000000');
      assert.equal(verifyExecutableSolverQuote(rq, { expectedInputAsset: 'RLUSD', expectedOutputAsset: 'BTC', requireDepositAddress: true }).ok, true);

      // Build, sign, and cryptographically verify real single-tx XRPL Cross-Currency Payment (SendMax=RLUSD -> Amount=XRP drops -> Destination=DEPOSIT_XRP)
      const xrplChainedTx = txCodecs.buildXrplPayment({
        account: xrpKp.account,
        destination: rq.chainedDestAddr,
        destinationTag: Number(rq.depositMemo),
        amount: rq.chainedXrplCrossCurrency.deliverAtomic,
        sendMax: { currency: 'RLUSD', issuer: MAINNET_CONFIG.assets.RLUSD.issuer, value: '100' },
        deliverMin: String((BigInt(rq.chainedXrplCrossCurrency.deliverAtomic) * 99n) / 100n),
        flags: 0x00020000, // tfPartialPayment
        feeDrops: '25',
        sequence: 11,
      });
      const signedXrpl = txCodecs.signXrplSingleSigAny(xrplChainedTx, xrpSeed);
      assert.equal(txCodecs.verifyXrplSingleSig(signedXrpl.tx), true, 'XRPL Cross-Currency SendMax Payment must pass signature verification');
      assert.equal(signedXrpl.tx.DestinationTag, 424242);

      // (b) SHX -> XLM -> BTC (dry=false backward allocation + Stellar PathPaymentStrictSend with upstream Memo Sign/Verify)
      const shxLive = await (await fetch(`${baseUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: 'SHX',
          outputAsset: 'BTC',
          amountInAtomic: '500000000000',
          dry: false,
          destAddr: btcDest,
          refundAddr: stAddr,
          timeoutMs: 2500,
        }),
      })).json();
      assert.equal(shxLive.executable, true);
      const sq = shxLive.bestSolverQuote;
      assert.equal(sq.venue, 'stellar_sdex+near_intents_1click');
      assert.equal(sq.chainedStellarPathPayment, true);
      assert.equal(sq.chainedDestAddr, DEPOSIT_XLM);
      assert.equal(sq.depositMemo, 'SDEXMEMO99');
      assert.equal(verifyExecutableSolverQuote(sq, { expectedInputAsset: 'SHX', expectedOutputAsset: 'BTC', requireDepositAddress: true }).ok, true);

      const stTxXdr = txCodecs.buildStellarPathPaymentStrictSendTx({
        source: stAddr,
        destination: sq.chainedDestAddr,
        sendAsset: { code: 'SHX', issuer: MAINNET_CONFIG.assets.SHX.issuer },
        sendAmountStroops: 500_000_000_000n,
        destAsset: 'XLM',
        destMinStroops: 4_000_000_000n,
        path: sq.stellarPath || [],
        sequence: 7n,
        memoText: sq.depositMemo,
      });
      const stSig = txCodecs.signStellarTx(stTxXdr, p);
      const stVer = txCodecs.verifyStellarEnvelopeSignatures(stTxXdr, [stSig], 'Public Global Stellar Network ; September 2015', new Set([stSig.publicKeyHex]), 1);
      assert.equal(stVer.ok, true, 'Stellar chained PathPaymentStrictSend with 1Click Memo must verify');

      // (c) QNT -> ETH -> XRP (backward allocation + OpenOcean distinct-recipient guard + Kyber build to chainedDestAddr)
      openOceanCalledForChained = false;
      const qntLive = await (await fetch(`${baseUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: 'QNT',
          outputAsset: 'XRP',
          amountInAtomic: '25000000000000000000',
          dry: false,
          destAddr: xrpKp.account,
          refundAddr: evmW.address,
          timeoutMs: 2500,
        }),
      })).json();
      assert.equal(qntLive.executable, true);
      const qq = qntLive.bestSolverQuote;
      assert.equal(qq.venue, 'evm_dex_aggregator+near_intents_1click');
      assert.equal(qq.subVenue, 'kyberswap');
      assert.equal(qq.chainedDestAddr, DEPOSIT_ETH);
      assert.equal(openOceanCalledForChained, false, 'Daemon must skip OpenOcean for chained multi-hop EVM DEX leg');
      assert.equal(verifyExecutableSolverQuote(qq, { expectedInputAsset: 'QNT', expectedOutputAsset: 'XRP', requireDepositAddress: true }).ok, true);

      const ooReject = await (await fetch(`${baseUrl}/api/l1/evm-build-dex-tx`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'openocean', chainId: 1, senderAddress: evmW.address, recipientAddress: DEPOSIT_ETH, dexQuote: { inTokenAddress: '0x1', outTokenAddress: '0x2' } }),
      })).json();
      assert.equal(ooReject.ok, false);
      assert.match(ooReject.error, /distinct_recipient/i);

      const kyberBuilt = await (await fetch(`${baseUrl}/api/l1/evm-build-dex-tx`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'kyberswap', chainId: 1, senderAddress: evmW.address, recipientAddress: qq.chainedDestAddr, dexQuote: qq.dexQuote }),
      })).json();
      assert.equal(kyberBuilt.ok, true);
      assert.equal(kyberBuildRecipient.toLowerCase(), DEPOSIT_ETH.toLowerCase());

      // (d) ATOM -> SOL -> XRP (Skip Go IBC chained directly to 1Click SOL depositAddress)
      const atomLive = await (await fetch(`${baseUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: 'ATOM',
          outputAsset: 'XRP',
          amountInAtomic: '20000000',
          dry: false,
          destAddr: xrpKp.account,
          refundAddr: solAddr,
          timeoutMs: 2500,
        }),
      })).json();
      assert.equal(atomLive.executable, true);
      const aq = atomLive.bestSolverQuote;
      assert.equal(aq.venue, 'skip_go+near_intents_1click');
      assert.equal(aq.chainedMultiHop, true);
      assert.ok(aq.chainedDestAddr === DEPOSIT_SOL || aq.chainedDestAddr === DEPOSIT_ETH);
      assert.equal(verifyExecutableSolverQuote(aq, { expectedInputAsset: 'ATOM', expectedOutputAsset: 'XRP', requireDepositAddress: true }).ok, true);

      // (e) Composite Passthrough + Federated Solver Multi-Hop: ETH -> SOL (1Click) -> XMR (Federated Solver)
      const solverPriv = priv(0x91);
      const solverPubHex = Buffer.from(ed25519.getPublicKey(Uint8Array.from(solverPriv))).toString('hex');
      const solverId = 'solver-xmr-sol-1';
      await fetch(`${baseUrl}/api/federation/announce`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          solverId,
          pubkeyHex: solverPubHex,
          supportedAssets: ['SOL', 'XMR', 'XRP'],
          vaultAddresses: { SOL: solAddr },
        }),
      });

      // Background poll loop answering the daemon's internal SOL -> XMR sub-RFQ
      let stopSolver = false;
      const solverLoop = (async () => {
        while (!stopSolver) {
          const poll = await (await fetch(`${baseUrl}/api/federation/quote-requests?solverId=${solverId}&waitMs=400&assets=SOL,XMR,XRP`)).json();
          for (const reqItem of poll.requests || []) {
            if (reqItem.inputAsset === 'SOL' && reqItem.outputAsset === 'XMR') {
              const signedSub = signExecutableSolverQuote({
                solverId,
                clusterId: reqItem.clusterId,
                inputAsset: 'SOL',
                outputAsset: 'XMR',
                amountInAtomic: reqItem.amountInAtomic,
                guaranteedOutAtomic: '12345678900000',
                venue: 'federated_solver_xmr',
                route: ['SOL', 'XMR'],
                executionMode: 'rfq_vault',
                ttlMs: 45_000,
              }, solverPriv.toString('hex'));
              await fetch(`${baseUrl}/api/federation/quote-response`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ requestId: reqItem.requestId, quote: signedSub }),
              });
            }
          }
        }
      })();

      const compRes = await (await fetch(`${baseUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'ETH', outputAsset: 'XMR', amountInAtomic: '1000000000000000000', dry: true, timeoutMs: 2500 }),
      })).json();
      stopSolver = true;
      await solverLoop;

      assert.equal(compRes.executable, true, 'Composite ETH -> SOL -> XMR must produce an executable multihop_auto_relay quote');
      assert.equal(compRes.bestSolverQuote.executionMode, 'multihop_auto_relay');
      assert.deepEqual(compRes.bestSolverQuote.route, ['ETH', 'SOL', 'XMR']);
      assert.equal(compRes.bestSolverQuote.hopCount, 2);
      assert.equal(compRes.bestSolverQuote.guaranteedOutAtomic, '12345678900000');
      assert.equal(compRes.bestSolverQuote.legs[1].venue, 'rfq_vault');
      assert.equal(verifyExecutableSolverQuote(compRes.bestSolverQuote, { expectedInputAsset: 'ETH', expectedOutputAsset: 'XMR' }).ok, true);
    } finally {
      await new Promise((r) => daemon.httpServer.close(r));
      await mockUpstream.close();
    }
  });

  it('derives deterministic non-colliding per-chain relay keys in Node and browserEntry', () => {
    const master = 'ab'.repeat(32);
    const kEth1 = deriveDeterministicRelayKeyHex(master, 'ETH');
    const kEth2 = browserEntry.client.deriveDeterministicRelayKeyHex(master, 'eth');
    const kSol = deriveDeterministicRelayKeyHex(master, 'SOL');
    const kXrp = deriveDeterministicRelayKeyHex(master, 'XRP');
    const kXlm = deriveDeterministicRelayKeyHex(master, 'XLM');
    assert.equal(kEth1.length, 64);
    assert.equal(kEth1, kEth2, 'Relay key derivation must be deterministic and case-insensitive on chain');
    assert.equal(new Set([kEth1, kSol, kXrp, kXlm]).size, 4, 'Distinct chains must produce non-colliding relay private keys');
  });
});
