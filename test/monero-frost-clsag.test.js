'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');

const xmr = require('../src/chains/monero');
const sdk = require('../sdk/superdex-client');
const { runHotPocketRound } = require('../src/hp-runtime');
const { SuperDexLiveBridge } = require('../src/bridge/rpc-adapters');
const { deriveClassicAddressFromEd25519Pub } = require('../src/chains/tx-codecs');
const { NplBroker, ensureClusterFrostKeys, signMoneroFrostClsagOverNpl } = require('../src/bridge/npl-bus');
const { SOVEREIGN_MESH_DAEMON_PORTS, buildSovereignMeshRpcConfig } = require('../src/bridge/sovereign-mesh-profile');

// Real Monero Mainnet HF16 (RCTTypeBulletproofPlus = 6) confirmed transaction from Block #3830319
// along with its real 16-member on-chain decoy ring from monerod /get_outs.
const MAINNET_HF16_FIXTURE = {
  txHash: '56642c3a2dda01f10b024b537654902fd1f1d210f663cc693974bfb5f77122c3',
  blockHeight: 3830319,
  asHex:
    '020001020010fdb7d74fffc7449af337839b18cdf11281ae10cfc306cc5fa20fe78e039b0e9a2882b005a103831fdd01fefa2c5d0f682df95e26566a3680a432c4ee456c90eca6273953128e8efd74f5020003553a0248082df7573dcfc7b7c4320869b4f5b3a176f809c1264b19f6b8be98f34000036e31bfb3a468dab891efe1f3eb3dd076fb8eebce7683a8cdf3ccd23865481949bd2c01f923480db35bcf42fa9e2e19b6cbc712ae69def30b0e5485da5ed0e30c91d75f0209018abf2626ced371ec06808fce0ef86e91c6979d858177fc58f2146150ce391e0d0f84edeba2faeeafeca5f2d01b35a63ae3fdd2dab9c9eb6f8ba128489392992e5f4dc745288267fe3c6d36f359ad4676be92518ae495c1156273a03c7501ae3809a2ac40968a08e0966a601191f54a313e4f5a4861d9289582285ff9f082e2ba8370cce022b693bed049cce2bfeab6e20853d0aa348c010cf8115abcd278991da7f3276d057a1fe448e5d28be490aad1af8a4343d920f66a893d46a3086f4ffe47a5e25abe05200e127ddb24597f441fdeb6e729afda5c490c10b9a00404881f628ce7f5735b5a16c03991fb22ffec4cc2236690d498cf07dc9e6c2e170478fa2af82ca484295b9fd1850003dc65c9e56d15c79c115d71ca5cf8d9baa00b07aae163c93ae4088391ccae7874463151a6119f48168aa836dd56c24127ae56d487fd1d93dccde519b6213cd469c21df5817ef339d05e7bdc72231ae28a263694d83b176cdda94a0aec63a8645a1f3a6a5d749e370c38e24a1ba30d64e6a7c069b6412df6cbceb8afc63d0fc077c1d569453884a6e106c26d443b51bbe985beeee966345bacdf76f24cccb5caeb5747fe0f14dfeedd3fff7de7cd7e3bf14aa3320049f6dddb8d4206a3c6659b28ad57f37fe6e3c4beb553a1de834c66bb477601405b7ab7d8ab801d40e628169ed0dbde12bf085bdd18dafa88aeb8e308f7033107c5f855b7f62434193bed517adcecf85ba07ad0b64da8c5d2f856d585a828c6d0397e55621eabf697004231300260fd9302a33088081f4448a4ede4e7a94ef60515e644881972e0be8b8783585d094633d3ffd2d5a8a0a0847f798ea729e366b34e5f93c999072d1e8d40576801b37bf55c0142528d2308134a197e54583ee3cfdbddadead13a26ba2274596274867413d4d6130499babd495f3b2b0bde02530038a65e3ea09a8156aa0cac924aaad3b613b95308ac1af96805f097563d31272513857ac37ed0ae3f71d4d92e1cbc901f77ab189a4aa2f160c8a1ab0ea1100d4f7e16b0d430a281629c58f233547bddac38f51ae8eb7e82b61cf80318c7d0780938e0debc3dac8c5b3d141f859b35ae8b23d85134a1d17efe05e38f0dc9b61d0a87b39b21d3dbf4ec593b4cfb059a47ee5fe65fb00dcb1a48b5b6fad45e89ac0498f34e1988a57b5c7bbc15514d176f4f50ca5487cc77615a757eec76a2286f02151bb7acc119f52c5379bea6ca9d3cef51f42e1fe315dbf122917401ce410a00526688c77b0bbd96041b1ca3e63ccde117c6a5a7d22061b720f23ef2d4736a0b9e12c52765f34f24ac28ed5744e0894ff1bea9e0ef54b8029ef3e53e51c5ed0696d8172c0a8d37696dc4be8bb86fed99b2865b202e49fa5d5af7206fb78f78071eb2b9aff26388c80c99b392c7ba9e14f2206318fc09167f6ee39aee76c4b20c7befc0c56eac3ab5356a88fe945391bd58403bef536dd2d7f97c3b1c7a1f8702af09b77d805f56272f3a70a29894aadc60db1e7dc6024fc186bbbb0294e9e50d43a5d5093ef2d11ce3115174d71f8425190d879d6e8c763718abe96780a778012333d2f3d32a1557a1904e8a3401fa5cda5de8ea65007007bd40508cc9f13b0a5afd3ba0cf6ab5a27aa037ca7ca8afd415e54a6b3084f14ba20cd83182e7f50ff267d083ecef2cc48a80d3d2adb4e38d9691fe5d89bc88b2d4768b8e49df7e0b42a50abed2dc1d0242049d8caacc4e8c94ca2a12bf2ac4a188714491240a070dbfeecc72742fb694f539f62ce7216a8101c6857809b95d920853f922885aac050001313af6498c4b175dfe84039d5a39b0553ae5e60e8f221cae44c1cf2c9ccd1e3479bfc9042e4c4cc5becb944163311a78daf07a4f6f1b0f0d61e0514383c4',
  rings: [[
    { globalIndex: '167107581', dest: '038e73b254e12b976857b7374457a851faad83226ebb48c958c0619cfbe26d9d', mask: 'b44fe4602c05db6270b65f216447e7a7cfd45d52f2874f4f6d64d29e44d85aba' },
    { globalIndex: '168230908', dest: '403516a775cb38d0c08c3ed94d21b97f6faefc94ad89eafc821ea88b08aafc57', mask: 'd78cca977cf640acab5f5bb644d820424bbd463988a0989f80c6aae928ab9223' },
    { globalIndex: '169146774', dest: 'd889768561cbf6315200b1e03a511bbe961a19bb8fce8caa64b0a2da0bdfca12', mask: 'd64fd825f01ec83993d49612deda57456fd6280ed69073017bafe1100bfd55dc' },
    { globalIndex: '169543449', dest: '5554d70a042db25e77c48cb159c082dd315ae8976b3a8e3179038d15d1be3140', mask: '054b7777cb7a661f340e0a8e4d04b8d960bfe59240d78712fc6667407d747e8e' },
    { globalIndex: '169852902', dest: '9b80dd73a70d8cb33f87dadf3570143e5f2e91928def47ca560c41039f242833', mask: 'dee0500a7f7c8a7c28e42e9fbd1eaf6776e1bc10c7ca0e2b6c969e4e90d96ddf' },
    { globalIndex: '170120935', dest: 'd4498742a2a20a87e52328ebcfdad92d8b613f31e8c493c9b5d0bcfee3cdcf08', mask: 'a64acc3f4b65c8eb1c2f6a89270fc0e11d0a5e8ec94e4d1b8079e330332da569' },
    { globalIndex: '170227894', dest: '40de3b3eae8f031fdc561c1068c02c4ce2893a58df56334b28b3a239bb4dd8d3', mask: '64940c5e34acfe88b4acaf3446ce41540f64c44166eab9db37f393041e8b5c54' },
    { globalIndex: '170240130', dest: '4ebe3173c6642105c148049d7cf5d9a7b65388dc637320a7c5cd9c077d5a4b0c', mask: '817bab7dde88243e43515a2c727e957235aebe36e1d830db7d48e97b3b482b0e' },
    { globalIndex: '170242084', dest: '0959a99423783c81faeae3db21aaef901cb02943021a0aa0aea45f45f6bdee51', mask: 'c5e27cd1c8c359e6b11049ed34abd76d45ae47a609ad558b466f41fbe3e595fc' },
    { globalIndex: '170293131', dest: '4caeb04f482ebd3295f89cbc5072ae9a3298cdbe616b845ea341fb7118d99258', mask: '7b07816a06a1ea898b86bbab62071e21916b21f0203db3a5b07fe58abb4e09ac' },
    { globalIndex: '170294950', dest: 'a5203d6641586af03ede7eacc94a5879905dcf1f8ef6762c9228208ac1a57d05', mask: '7afc85bf63a8033de11999a0e40c3cecea1ee371f763e3b38dd9a8a15b043efd' },
    { globalIndex: '170300096', dest: 'b98fec7a34f13b429d35d84458ce974b8e005ad014b02c834b5b29d6404b9fcc', mask: 'd7e00e2a6da488fb795659ef45f08efd69122f51aedc7fd47b8efe06019a5c19' },
    { globalIndex: '170388162', dest: 'da4e9f5f308436c96f1adebd3f3762c073869e7b3e92122f14c136b6e8d6a9b5', mask: '8b2bd28ed920fb85b69de77b74ba44ad31e92fdbf38b1cce052a34c20e7053b8' },
    { globalIndex: '170388579', dest: '89ba983e8bce156ab52c2eb5fa16bb8657eebb19ea854915dd391650d3f8ef00', mask: '988acab2da802e4ab24a49f9f5c4f14f1fc5b8869dbacb3eb24f0657f1c01912' },
    { globalIndex: '170392550', dest: '3c4b7aefaa78b3eb17c61e5bbee6f6451112cce4fe1c5ef695c3b126571112cd', mask: '80069afdad2d4204f016e40c1ba2788b56d59459470cd67a81e8429b3dfdbb6f' },
    { globalIndex: '170392771', dest: 'f894fc0b830998cb2d0bcf8cbfad0118f8b0b3105e23bdf7919541e47a8daead', mask: '74919b3ec3d4f6ff0895e1d097ba33a04dbbed38008d9dc8af588ed1e5671ded' },
  ]],
};

// Official monero-project/monero/tests/crypto/tests.txt `generate_key_image` test vectors
const OFFICIAL_KEY_IMAGE_VECTORS = [
  {
    pub: 'e46b60ebfe610b8ba761032018471e5719bb77ea1cd945475c4a4abe7224bfd0',
    sec: '981d477fb18897fa1f784c89721a9d600bf283f06b89cb018a077f41dcefef0f',
    ki: 'a637203ec41eab772532d30420eac80612fce8e44f1758bc7e2cb1bdda815887',
  },
  {
    pub: '8661153f5f856b46f83e9e225777656cd95584ab16396fa03749ec64e957283b',
    sec: '156d7f2e20899371404b87d612c3587ffe9fba294bafbbc99bb1695e3275230e',
    ki: '03ec63d7f1b722f551840b2725c76620fa457c805cbbf2ee941a6bf4cfb6d06c',
  },
  {
    pub: '30216ae687676a89d84bf2a333feeceb101707193a9ee7bcbb47d54268e6cc83',
    sec: '1b425ba4b8ead10f7f7c0c923ec2e6847e77aa9c7e9a880e89980178cb02fa0c',
    ki: '4f675ce3a8dfd806b7c4287c19d741f51141d3fce3e3a3d1be8f3f449c22dd19',
  },
];

function createInMemoryNplCluster(nodePubs) {
  const sorted = [...nodePubs].sort();
  const listeners = new Map(); // pub -> fn
  return sorted.map((myPub) => ({
    publicKey: myPub,
    readonly: false,
    lclSeqNo: 1,
    timestamp: 1_768_000_000_000,
    unl: {
      list: () => sorted.map((p) => ({ publicKey: p })),
      onMessage: (fn) => listeners.set(myPub, fn),
      send: async (msg) => {
        const buf = Buffer.from(msg, 'utf8');
        setImmediate(() => {
          for (const [, fn] of listeners.entries()) {
            fn({ publicKey: myPub }, buf);
          }
        });
      },
    },
    users: { list: () => [], read: async () => Buffer.alloc(0) },
  }));
}

function buildMockDepositMoneroTx({ destAddress, amountPiconero, feePiconero = 32_000_000n, memoText = null }) {
  const dec = xmr.decodeMoneroAddress(destAddress);
  const r = xmr.hashToScalar(crypto.randomBytes(32));
  const txPub = dec.isSubaddress
    ? xmr.pointToBytes(xmr.pointFromBytes(dec.spendPubKey).multiply(r))
    : xmr.pointToBytes(ed25519.Point.BASE.multiply(r));
  const deriv0 = xmr.generateKeyDerivation(dec.viewPubKey, r);
  const hs0 = xmr.derivationToScalar(deriv0, 0);
  const hs0Bytes = xmr.scalarToBytesLE(hs0);
  const outKey0 = xmr.pointToBytes(ed25519.Point.BASE.multiply(hs0).add(xmr.pointFromBytes(dec.spendPubKey)));
  const vt0 = xmr.deriveViewTag(deriv0, 0);
  const mask0 = xmr.genCommitmentMask(hs0Bytes);
  const commit0 = xmr.pointToBytes(xmr.pedersenCommit(mask0, BigInt(amountPiconero)));
  const ecdh0 = xmr.ecdhEncodeAmountV2(BigInt(amountPiconero), hs0Bytes);

  // Dummy second output (to random non-vault destination)
  const randPub = xmr.pointToBytes(ed25519.Point.BASE.multiply(xmr.hashToScalar(crypto.randomBytes(32))));
  const mask1 = xmr.hashToScalar(crypto.randomBytes(32));
  const commit1 = xmr.pointToBytes(xmr.pedersenCommit(mask1, 0n));
  const ecdh1 = Buffer.alloc(8, 0);

  const extraParts = [Buffer.from([0x01]), txPub];
  if (memoText) {
    const mBuf = Buffer.from(memoText, 'utf8');
    extraParts.push(Buffer.from([0x02]), xmr.encodeVarint(mBuf.length), mBuf);
  }
  const extra = Buffer.concat(extraParts);

  const prefixBytes = xmr.serializeTxPrefix({
    version: 2,
    unlockTime: 0n,
    vin: [{ amount: 0n, keyOffsets: [100n, 1n], keyImage: xmr.pointToBytes(xmr.hashToEc(crypto.randomBytes(32))) }],
    vout: [
      { amount: 0n, key: outKey0, viewTag: vt0 },
      { amount: 0n, key: randPub, viewTag: 0x00 },
    ],
    extra,
  });
  const rctBaseBytes = xmr.serializeRctSigBase({
    type: xmr.RCT_TYPE_BULLETPROOF_PLUS,
    txnFee: feePiconero,
    ecdhInfo: [ecdh0, ecdh1],
    outPk: [commit0, commit1],
  });
  const bpp = xmr.bulletproofPlusProve([BigInt(amountPiconero), 0n], [mask0, mask1]);
  const dummyClsag = {
    s: [Buffer.alloc(32, 1), Buffer.alloc(32, 2)],
    c1: Buffer.alloc(32, 3),
    D: xmr.pointToBytes(xmr.hashToEc(crypto.randomBytes(32))),
  };
  const pseudoOut = xmr.pointToBytes(xmr.pedersenCommit(ed25519.Point.Fn.add(mask0, mask1), BigInt(amountPiconero) + feePiconero));
  const rctPrunableBytes = xmr.serializeRctSigPrunable({
    bulletproofsPlus: [bpp],
    clsags: [dummyClsag],
    pseudoOuts: [pseudoOut],
  });
  const rawBytes = Buffer.concat([prefixBytes, rctBaseBytes, rctPrunableBytes]);
  const parsed = xmr.parseRawMoneroTx(rawBytes);
  return { rawHex: rawBytes.toString('hex'), txid: parsed.txid, parsed };
}

function startMockMonerodServer() {
  const blocks = []; // [{ height, hash, prevHash, txs: [{ txid, rawHex, outputIndices }] }]
  const globalOutputs = new Map(); // index -> { key, mask, height }
  let nextGlobalIdx = 0;
  const submittedTxs = [];

  // Pre-seed 64 realistic decoy outputs on-chain
  for (let i = 0; i < 64; i++) {
    const idx = nextGlobalIdx++;
    globalOutputs.set(idx, {
      key: xmr.pointToBytes(xmr.hashToEc(Buffer.from(`mock-decoy-dest-${i}`.padEnd(32, '0')))).toString('hex'),
      mask: xmr.pointToBytes(xmr.hashToEc(Buffer.from(`mock-decoy-mask-${i}`.padEnd(32, '0')))).toString('hex'),
      height: 1,
    });
  }

  const addBlock = (txEntries = []) => {
    const height = blocks.length;
    const prevHash = height > 0 ? blocks[height - 1].hash : '00'.repeat(32);
    const hash = crypto.createHash('sha256').update(`xmr-blk:${height}:${prevHash}:${txEntries.length}`).digest('hex');
    const storedTxs = txEntries.map((t) => {
      const parsed = xmr.parseRawMoneroTx(t.rawHex);
      const outputIndices = parsed.vout.map((out, idx) => {
        const gi = nextGlobalIdx++;
        globalOutputs.set(gi, {
          key: out.keyHex,
          mask: parsed.rct.outPkHex[idx],
          height,
        });
        return gi;
      });
      return { txid: parsed.txid, rawHex: t.rawHex, outputIndices };
    });
    blocks.push({ height, hash, prevHash, txs: storedTxs });
    return { height, hash, txs: storedTxs };
  };

  addBlock([]); // genesis height 0

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      res.setHeader('Content-Type', 'application/json');

      if (req.url === '/json_rpc') {
        const { id = '0', method, params = {} } = body;
        if (method === 'get_info') {
          res.end(JSON.stringify({ jsonrpc: '2.0', id, result: { height: blocks.length, status: 'OK' } }));
          return;
        }
        if (method === 'get_block') {
          const blk = blocks[Number(params.height)];
          if (!blk) {
            res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -1, message: 'block not found' } }));
            return;
          }
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              block_header: { height: blk.height, hash: blk.hash, prev_hash: blk.prevHash },
              tx_hashes: blk.txs.map((t) => t.txid),
              json: JSON.stringify({ tx_hashes: blk.txs.map((t) => t.txid) }),
              status: 'OK',
            },
          }));
          return;
        }
        if (method === 'get_output_histogram') {
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              histogram: [{ amount: 0, total_instances: nextGlobalIdx, unlocked_instances: nextGlobalIdx }],
              status: 'OK',
            },
          }));
          return;
        }
      }

      if (req.url === '/get_transactions') {
        const wanted = new Set((body.txs_hashes || []).map((h) => String(h).toLowerCase()));
        const txs = [];
        for (const blk of blocks) {
          for (const t of blk.txs) {
            if (wanted.has(t.txid)) {
              txs.push({
                tx_hash: t.txid,
                as_hex: t.rawHex,
                block_height: blk.height,
                in_pool: false,
                double_spend_seen: false,
                output_indices: t.outputIndices,
              });
            }
          }
        }
        res.end(JSON.stringify({ status: 'OK', txs }));
        return;
      }

      if (req.url === '/get_outs') {
        const outs = (body.outputs || []).map((o) => {
          const rec = globalOutputs.get(Number(o.index)) || {
            key: xmr.pointToBytes(xmr.hashToEc(Buffer.from(`pad-k-${o.index}`.padEnd(32, '0')))).toString('hex'),
            mask: xmr.pointToBytes(xmr.hashToEc(Buffer.from(`pad-m-${o.index}`.padEnd(32, '0')))).toString('hex'),
            height: 1,
          };
          return { key: rec.key, mask: rec.mask, height: rec.height, unlocked: true, txid: '' };
        });
        res.end(JSON.stringify({ status: 'OK', outs }));
        return;
      }

      if (req.url === '/send_raw_transaction') {
        const rawHex = String(body.tx_as_hex || '');
        const parsed = xmr.parseRawMoneroTx(rawHex);
        // Fetch input rings from globalOutputs and cryptographically verify Bulletproofs+ & CLSAG on broadcast!
        const inputRings = parsed.vin.map((inp) =>
          inp.globalIndices.map((gi) => {
            const rec = globalOutputs.get(Number(gi));
            if (!rec) throw new Error(`Unknown ring member globalIndex ${gi}`);
            return { globalIndex: gi.toString(), dest: rec.key, mask: rec.mask };
          })
        );
        const check = xmr.verifyMoneroRingCtTx({ rawTxOrParsed: parsed, inputRings });
        if (!check.ok) {
          res.end(JSON.stringify({ status: 'Failed', reason: check.error, invalid_input: true }));
          return;
        }
        if (!submittedTxs.some((s) => s.txid === parsed.txid)) {
          submittedTxs.push({ txid: parsed.txid, rawHex, parsed, inputRings, verified: true });
        }
        res.end(JSON.stringify({ status: 'OK', double_spend: false, invalid_input: false, invalid_output: false, fee_too_low: false, not_rct: false }));
        return;
      }

      res.statusCode = 404;
      res.end(JSON.stringify({ status: 'Not Found' }));
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        port,
        blocks,
        globalOutputs,
        submittedTxs,
        addBlock,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

describe('Monero (#XMR) Native RingCT v2, Bulletproofs+, DLEQ & 2-Round FROST-CLSAG', () => {
  it('verifies official Monero key-image vectors, CryptoNote Base58, subaddresses, stealth scanner & browser SDK', () => {
    // 1. Official Monero tests/crypto/tests.txt `generate_key_image` vectors (all 3)
    for (const vec of OFFICIAL_KEY_IMAGE_VECTORS) {
      const hp = xmr.hashToEc(Buffer.from(vec.pub, 'hex'));
      const ki = xmr.pointToBytes(hp.multiply(xmr.bytesLEToScalar(Buffer.from(vec.sec, 'hex')))).toString('hex');
      assert.equal(ki, vec.ki);
    }

    // 2. Mainnet (`4...`/`8...`), Stagenet (`5...`/`7...`), Testnet (`9...`/`B...`) + integrated addresses
    const spendPriv = xmr.hashToScalar(Buffer.from('test-xmr-spend-priv'));
    const viewPriv = xmr.hashToScalar(Buffer.from('test-xmr-view-priv'));
    const spendPub = xmr.pointToBytes(ed25519.Point.BASE.multiply(spendPriv));
    const viewPub = xmr.pointToBytes(ed25519.Point.BASE.multiply(viewPriv));

    const mainStd = xmr.encodeMoneroAddress({ network: 'mainnet', spendPubKey: spendPub, viewPubKey: viewPub });
    const mainSub = xmr.deriveMoneroSubaddress({ spendPubKey: spendPub, viewPrivKey: viewPriv, major: 0, minor: 7, network: 'mainnet' });
    const stageStd = xmr.encodeMoneroAddress({ network: 'stagenet', spendPubKey: spendPub, viewPubKey: viewPub });
    const stageSub = xmr.deriveMoneroSubaddress({ spendPubKey: spendPub, viewPrivKey: viewPriv, major: 0, minor: 3, network: 'stagenet' });
    const integ = xmr.encodeMoneroAddress({
      network: 'mainnet',
      spendPubKey: spendPub,
      viewPubKey: viewPub,
      paymentId8: Buffer.from('0123456789abcdef', 'hex'),
    });

    assert.ok(mainStd.startsWith('4'));
    assert.ok(mainSub.address.startsWith('8'));
    assert.ok(stageStd.startsWith('5'));
    assert.ok(stageSub.address.startsWith('7'));
    assert.equal(xmr.decodeMoneroAddress(mainStd).isSubaddress, false);
    assert.equal(xmr.decodeMoneroAddress(mainSub.address).isSubaddress, true);
    assert.equal(xmr.decodeMoneroAddress(integ).paymentId8Hex, '0123456789abcdef');

    // Browser-safe SDK validator & monero: deposit URI
    assert.equal(sdk.isValidMoneroAddress(mainStd), true);
    assert.equal(sdk.isValidMoneroAddress(mainSub.address), true);
    assert.equal(sdk.isValidMoneroAddress(stageSub.address), true);
    assert.equal(sdk.isValidMoneroAddress(integ), true);
    // Tamper last char -> checksum failure
    const tampered = mainSub.address.slice(0, -1) + (mainSub.address.endsWith('1') ? '2' : '1');
    assert.equal(sdk.isValidMoneroAddress(tampered), false);
    assert.throws(() => xmr.decodeMoneroAddress(tampered), /checksum/i);

    const uriXmr = sdk.buildL1DepositUri({ chain: 'XMR', vaultAddress: mainSub.address, amountDecimal: '2.5', memo: 'SDEX1:SWAP:RLUSD:XRP:rDest:1' });
    assert.ok(uriXmr.uri.startsWith(`monero:${mainSub.address}?`));
    assert.ok(uriXmr.uri.includes('tx_amount=2.5'));
    assert.equal(uriXmr.intentRecommended, true);

    // 3. View-key stealth output + view_tag + 8B ecdhInfo scanning + Pedersen commitment check
    const depTx = buildMockDepositMoneroTx({
      destAddress: mainSub.address,
      amountPiconero: 3_141_592_653_589n,
      memoText: 'SDEX1:CREDIT:alice',
    });
    const found = xmr.scanMoneroTransactionOutputs({
      rawTxOrParsed: depTx.rawHex,
      viewPrivKey: viewPriv,
      spendPubKey: spendPub,
      maxSubaddrMinor: 16,
    });
    assert.equal(found.length, 1);
    assert.equal(found[0].amountPiconero, 3_141_592_653_589n);
    assert.equal(found[0].subaddrMinor, 7);
    assert.equal(found[0].memo, 'SDEX1:CREDIT:alice');

    // Tamper outPk commitment -> scanner must reject output cryptographically!
    const tamperedParsed = xmr.parseRawMoneroTx(depTx.rawHex);
    tamperedParsed.rct.outPk[0] = xmr.pointToBytes(xmr.pedersenCommit(123n, 999n));
    const foundTampered = xmr.scanMoneroTransactionOutputs({
      rawTxOrParsed: tamperedParsed,
      viewPrivKey: viewPriv,
      spendPubKey: spendPub,
      maxSubaddrMinor: 16,
    });
    assert.equal(foundTampered.length, 0);
  });

  it('proves & verifies Bulletproofs+ (1, 2, 3 outputs) and cryptographically validates real Monero Mainnet HF16 tx', () => {
    // 1. Self-generated Bulletproofs+ proofs across 1, 2, 3 outputs
    for (const amounts of [[42n], [1_250_000_000_000n, 749_968_000_000n], [100n, 200n, 300n]]) {
      const masks = amounts.map((_, i) => xmr.hashToScalar(Buffer.from(`bpp-mask-${amounts.length}-${i}`)));
      const proof = xmr.bulletproofPlusProve(amounts, masks);
      assert.equal(xmr.bulletproofPlusVerify(proof), true);

      // Tamper scalar r1 -> MUST fail verification
      const bad = { ...proof, r1: Buffer.from(proof.r1) };
      bad.r1[0] ^= 0x01;
      assert.equal(xmr.bulletproofPlusVerify(bad), false);
    }

    // 2. Real Monero Mainnet HF16 Block #3830319 RingCT v2 transaction verification!
    const parsed = xmr.parseRawMoneroTx(MAINNET_HF16_FIXTURE.asHex);
    assert.equal(parsed.txid, MAINNET_HF16_FIXTURE.txHash);
    assert.equal(parsed.version, 2);
    assert.equal(parsed.rct.type, xmr.RCT_TYPE_BULLETPROOF_PLUS);
    assert.equal(xmr.bulletproofPlusVerify(parsed.rct.bulletproofsPlus), true);

    const fullCheck = xmr.verifyMoneroRingCtTx({
      rawTxOrParsed: parsed,
      inputRings: MAINNET_HF16_FIXTURE.rings,
    });
    assert.equal(fullCheck.ok, true);
    assert.equal(fullCheck.txid, MAINNET_HF16_FIXTURE.txHash);

    // Tamper one CLSAG response scalar -> MUST fail CLSAG verification!
    const badTx = xmr.parseRawMoneroTx(MAINNET_HF16_FIXTURE.asHex);
    badTx.rct.clsags[0].s[0][0] ^= 0x01;
    const badCheck = xmr.verifyMoneroRingCtTx({
      rawTxOrParsed: badTx,
      inputRings: MAINNET_HF16_FIXTURE.rings,
    });
    assert.equal(badCheck.ok, false);
    assert.match(badCheck.error, /invalid_clsag/);
  });

  it('catches malicious DLEQ key image & corrupt Round-2 FROST-CLSAG shares over live 5-node NPL and recovers via rotated quorum', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-xmr-npl-'));
    try {
      const nodes = Array.from({ length: 5 }, (_, i) => {
        const priv = crypto.randomBytes(32);
        const pub = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
        const keyDir = path.join(tmpRoot, `node-${i + 1}`, 'keys');
        fs.mkdirSync(keyDir, { recursive: true });
        return { pub, keyDir };
      }).sort((a, b) => (a.pub < b.pub ? -1 : 1));

      const ctxs = createInMemoryNplCluster(nodes.map((n) => n.pub));
      const brokers = ctxs.map((c) => new NplBroker(c));
      const cfg = { clusterId: 'xmr-blame-test', quorumThreshold: 4, quorumSize: 5, xmrNetwork: 'mainnet' };

      const keysList = await Promise.all(
        nodes.map((n, i) => ensureClusterFrostKeys({ ctx: ctxs[i], broker: brokers[i], keyDir: n.keyDir, config: cfg }))
      );
      assert.equal(keysList.every((k) => k.ready && k.vaultAddresses.XMR.startsWith('4')), true);
      // Every node derived the exact same UNL-private Monero view key & primary vault address
      assert.equal(new Set(keysList.map((k) => k.xmrViewPrivHex)).size, 1);
      assert.equal(new Set(keysList.map((k) => k.vaultAddresses.XMR)).size, 1);

      // Build an owned enote sent to subaddress #2
      const sub2Addr = keysList[0].xmrSubaddressPool['2'];
      assert.ok(sub2Addr.startsWith('8'));
      const dep = buildMockDepositMoneroTx({ destAddress: sub2Addr, amountPiconero: 5_000_000_000_000n });
      const owned = xmr.scanMoneroTransactionOutputs({
        rawTxOrParsed: dep.rawHex,
        viewPrivKey: Buffer.from(keysList[0].xmrViewPrivHex, 'hex'),
        spendPubKey: keysList[0].edPkg.groupPubKey,
      })[0];

      // Build 16-member ring around globalIndex 100500
      const realIdx = 100500n;
      const ring = [{ globalIndex: realIdx.toString(), dest: owned.outPubKeyHex, mask: owned.commitmentHex }];
      for (let k = 1; k < 16; k++) {
        ring.push({
          globalIndex: (realIdx - BigInt(k * 5)).toString(),
          dest: xmr.pointToBytes(xmr.hashToEc(Buffer.from(`r-dest-${k}`.padEnd(32, '0')))).toString('hex'),
          mask: xmr.pointToBytes(xmr.hashToEc(Buffer.from(`r-mask-${k}`.padEnd(32, '0')))).toString('hex'),
        });
      }
      ring.sort((a, b) => (BigInt(a.globalIndex) < BigInt(b.globalIndex) ? -1 : 1));

      const recipientSub = xmr.deriveMoneroSubaddress({
        spendPubKey: xmr.pointToBytes(ed25519.Point.BASE.multiply(xmr.hashToScalar(Buffer.from('recip-spend')))),
        viewPrivKey: xmr.hashToScalar(Buffer.from('recip-view')),
        major: 0,
        minor: 1,
        network: 'mainnet',
      });
      const fee = xmr.estimateMoneroFeePiconero(1, 2);
      const sendAmt = 2_000_000_000_000n;
      const changeAmt = 5_000_000_000_000n - sendAmt - fee;
      const inputKey = `${owned.txid}:0`;
      const intent = {
        id: 'xmr-blame-intent-1',
        inputs: [{
          key: inputKey,
          txid: owned.txid,
          vout: 0,
          globalIndex: realIdx.toString(),
          amountPiconero: owned.amountPiconero.toString(),
          outPubKeyHex: owned.outPubKeyHex,
          txPubKeyHex: owned.txPubKeyHex,
          subaddrMajor: owned.subaddrMajor,
          subaddrMinor: owned.subaddrMinor,
          commitmentMaskHex: owned.commitmentMaskHex,
          commitmentHex: owned.commitmentHex,
        }],
        outputs: [
          { address: recipientSub.address, valuePiconero: sendAmt.toString(), isChange: false },
          { address: keysList[0].vaultAddresses.XMR, valuePiconero: changeAmt.toString(), isChange: true },
        ],
        feePiconero: fee.toString(),
      };

      // Case A: Node #0 injects a forged DLEQ partial key image (`bad_dleq`) -> MUST be caught & excluded; remaining 4 sign cleanly!
      const badDleqResults = await Promise.all(
        nodes.map((_, i) =>
          signMoneroFrostClsagOverNpl({
            ctx: ctxs[i],
            broker: brokers[i],
            keyPkg: keysList[i].edPkg,
            xmrViewPrivHex: keysList[i].xmrViewPrivHex,
            intent,
            ringsByInputKey: { [inputKey]: ring },
            network: 'mainnet',
            clusterId: cfg.clusterId,
            lclSeqNo: 10,
            tag: 'dleq-test',
            faultMode: i === 0 ? 'bad_dleq' : null,
          })
        )
      );
      for (const r of badDleqResults) {
        assert.equal(r.ok, true);
        assert.equal(r.blamedSigners.some((b) => b.id === keysList[0].edPkg.secret.identifier && b.reason === 'invalid_xmr_key_image_dleq'), true);
      }
      assert.equal(new Set(badDleqResults.map((r) => r.txid)).size, 1);

      // Case B: Node #0 submits a corrupt Round-2 FROST-CLSAG share (`corrupt_round2`) -> caught via G & Hp check, rotated quorum recovers!
      const corruptR2Results = await Promise.all(
        nodes.map((_, i) =>
          signMoneroFrostClsagOverNpl({
            ctx: ctxs[i],
            broker: brokers[i],
            keyPkg: keysList[i].edPkg,
            xmrViewPrivHex: keysList[i].xmrViewPrivHex,
            intent,
            ringsByInputKey: { [inputKey]: ring },
            network: 'mainnet',
            clusterId: cfg.clusterId,
            lclSeqNo: 0, // ensures rank-1 node (index 0) is inside attempt-0 rotated quorum
            tag: 'corrupt-r2-test',
            faultMode: i === 0 ? 'corrupt_round2' : null,
          })
        )
      );
      for (const r of corruptR2Results) {
        assert.equal(r.ok, true);
        assert.equal(r.blamedSigners.some((b) => b.id === keysList[0].edPkg.secret.identifier && b.reason === 'invalid_xmr_clsag_share'), true);
      }
      const check = xmr.verifyMoneroRingCtTx({ rawTxOrParsed: corruptR2Results[0].rawHex, inputRings: [ring] });
      assert.equal(check.ok, true);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('runs live 5-node HotPocket BFT + Safe Enclave + mock monerod: 8... subaddress swap, 10-conf maturity, 4-of-5 FROST-CLSAG payout & Heir sweep', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-xmr-hp-'));
    const monerod = await startMockMonerodServer();

    try {
      // Confirm Sovereign Mesh loopback profile includes monerod :18081
      assert.equal(SOVEREIGN_MESH_DAEMON_PORTS.XMR.daemon, 'monerod');
      assert.equal(SOVEREIGN_MESH_DAEMON_PORTS.XMR.port, 18081);
      const meshRpc = buildSovereignMeshRpcConfig({ network: 'mainnet', ports: { XMR: monerod.port } });
      assert.equal(meshRpc.xmr.rpcUrls[0], `http://127.0.0.1:${monerod.port}`);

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

      const baseConfig = {
        clusterId: 'superdex-xmr-live-test',
        quorumThreshold: 4,
        quorumSize: 5,
        btcNetwork: 'mainnet',
        xmrNetwork: 'mainnet',
        requireUserSignatures: true,
        maxSwapHops: 4,
        ammBaseFeeBps: 15,
        protocolTreasuryShareBps: 2000,
        maxHourlyOutflowBps: 5000,
        xmrTargetOutputShards: 4,
        xmrMinShardPiconero: '100000000000',
        assets: {
          XMR: { chain: 'XMR', decimals: 12, maxVaultTvl: '1000000000000000', minFreeOutflowAtomic: '10000000000000' },
          BTC: { chain: 'BTC', decimals: 8, maxVaultTvl: '10000000000', minFreeOutflowAtomic: '100000000' },
          RLUSD: { chain: 'XRP', decimals: 6, issuer: 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De', maxVaultTvl: '1000000000000', minFreeOutflowAtomic: '10000000000' },
        },
        confirmations: {
          XMR: { standard: 10, whale: 10, whaleThresholdAtomic: '0' },
          BTC: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
          XRP: { standard: 1, whale: 1, whaleThresholdAtomic: '0' },
        },
        pairs: ['XMR/BTC', 'BTC/RLUSD'],
      };

      const bridges = nodes.map(
        (n) =>
          new SuperDexLiveBridge({
            keyDir: n.keyDir,
            cacheDir: n.cacheDir,
            rpcConfig: {
              pollEveryRounds: 1,
              xmr: { rpcUrls: [monerod.url], startHeight: 1 },
            },
            timeoutMs: 4000,
          })
      );

      let lcl = 0;
      let ts = 1_768_000_000_000;
      const runCluster = async ({ userMessages = [], readonly = false, advanceMs = 2000 } = {}) => {
        if (!readonly) {
          lcl += 1;
          ts += advanceMs;
        }
        const listeners = new Map();
        const replies = [];
        const ctxs = nodes.map((n) => ({
          publicKey: n.pub,
          readonly,
          lclSeqNo: lcl,
          timestamp: ts,
          unl: {
            list: () => nodes.map((m) => ({ publicKey: m.pub })),
            onMessage: (fn) => listeners.set(n.pub, fn),
            send: async (msg) => {
              const buf = Buffer.from(msg, 'utf8');
              setImmediate(() => {
                for (const [, fn] of listeners.entries()) fn({ publicKey: n.pub }, buf);
              });
            },
          },
          users: {
            list: () =>
              userMessages.map((u) => ({
                publicKey: u.pubKey,
                inputs: u.messages.map((m) => Buffer.from(JSON.stringify(m), 'utf8')),
                send: async (buf) => {
                  if (n.pub === nodes[0].pub) replies.push(JSON.parse(buf.toString('utf8')));
                },
              })),
            read: async (inp) => inp,
          },
        }));

        const results = await Promise.all(
          nodes.map((n, i) =>
            runHotPocketRound(ctxs[i], {
              stateDir: n.stateDir,
              keyDir: n.keyDir,
              srcDir: path.join(__dirname, '..', 'src'),
              bundleFile: null,
              config: { ...baseConfig, safeEnclave: { requireKek: true, kekPath: n.kekFile } },
              bridge: bridges[i],
            })
          )
        );
        return { results, replies };
      };

      // Round 1: Genesis Dual-Curve FROST DKG + Sealed UNL-Private XMR View Key (`xmr-view.json`)
      const r1 = await runCluster();
      const state1 = r1.results[0].state;
      assert.ok(state1.vaultAddresses.XMR.startsWith('4'));
      assert.equal(Object.keys(state1.xmrSubaddressPool).length, 64);

      // CRITICAL SECURITY ASSERTION: private Monero view key MUST NEVER appear in state.json or readonly queries!
      const rawStateJson = fs.readFileSync(path.join(nodes[0].stateDir, 'state.json'), 'utf8');
      const sealedViewKeyHex = bridges[0].keys.xmrViewPrivHex;
      assert.equal(rawStateJson.includes(sealedViewKeyHex), false);
      const roCheck = await runCluster({
        readonly: true,
        userMessages: [{ pubKey: 'reader', messages: [{ type: 'status' }, { type: 'vaults' }] }],
      });
      assert.equal(JSON.stringify(roCheck.replies).includes(sealedViewKeyHex), false);
      assert.equal(roCheck.replies[1].availableXmrSubaddresses, 64);

      // Seed AMM liquidity (XMR/BTC + BTC/RLUSD) using a real RingCT v2 XMR deposit mined to primary vault + 10 confs
      const lp = sdk.generateTraderIdentity();
      const trader = sdk.generateTraderIdentity();
      const traderXmrWallet = xmr.deriveMoneroSubaddress({
        spendPubKey: xmr.pointToBytes(ed25519.Point.BASE.multiply(xmr.hashToScalar(Buffer.from('trader-xmr-spend')))),
        viewPrivKey: xmr.hashToScalar(Buffer.from('trader-xmr-view')),
        major: 0,
        minor: 1,
        network: 'mainnet',
      });

      const lpXmrTx = buildMockDepositMoneroTx({
        destAddress: state1.vaultAddresses.XMR,
        amountPiconero: 50_000_000_000_000n, // 50 XMR
        memoText: `SDEX1:CREDIT:${lp.traderId}`,
      });
      monerod.addBlock([{ rawHex: lpXmrTx.rawHex }]);
      // Mine 9 more blocks -> 10 confirmations total
      for (let b = 0; b < 9; b++) monerod.addBlock([]);

      // Also inject confirmed BTC + RLUSD LP inventory in state before seeding pools (or via signed credit on XMR + direct state seed for BTC/RLUSD)
      await runCluster();
      // Verify all 5 nodes credited LP 50 XMR identically & tracked the enote shard
      for (const n of nodes) {
        const st = JSON.parse(fs.readFileSync(path.join(n.stateDir, 'state.json'), 'utf8'));
        assert.equal(st.balances[lp.traderId].XMR, '50000000000000');
        assert.equal(st.vaultTotals.XMR, '50000000000000');
        // Seed LP's BTC + RLUSD reserves cleanly across all 5 identical states for multi-hop test
        st.balances[lp.traderId].BTC = '200000000'; // 2 BTC
        st.balances[lp.traderId].RLUSD = '200000000000'; // 200,000 RLUSD
        st.vaultTotals.BTC = '200000000';
        st.vaultTotals.RLUSD = '200000000000';
        fs.writeFileSync(path.join(n.stateDir, 'state.json'), JSON.stringify(st, null, 2));
      }

      // LP adds liquidity to XMR/BTC (20 XMR / 0.1 BTC) and BTC/RLUSD (1 BTC / 100,000 RLUSD)
      let lpNonce = 1;
      await runCluster({
        userMessages: [{
          pubKey: lp.publicKeyHex,
          messages: [
            sdk.signSuperDexAction({ action: 'add_liquidity', pair: 'XMR/BTC', baseAmount: '20000000000000', quoteAmount: '10000000', nonce: lpNonce++ }, lp.secretKeyHex),
            sdk.signSuperDexAction({ action: 'add_liquidity', pair: 'BTC/RLUSD', baseAmount: '100000000', quoteAmount: '100000000000', nonce: lpNonce++ }, lp.secretKeyHex),
          ],
        }],
      });

      // Step A: Trader registers a signed Monero subaddress swap intent (`XMR -> BTC -> RLUSD`)
      const traderXrplAddr = deriveClassicAddressFromEd25519Pub(Buffer.from(trader.publicKeyHex, 'hex'));
      let traderNonce = 1;
      const regRes = await runCluster({
        userMessages: [{
          pubKey: trader.publicKeyHex,
          messages: [
            sdk.signSuperDexAction({
              action: 'register_deposit_intent',
              chain: 'XMR',
              memo: `SDEX1:SWAP:XMR>BTC>RLUSD:XRP:${traderXrplAddr}:1000000`,
              refundAddr: traderXmrWallet.address,
              nonce: traderNonce++,
            }, trader.secretKeyHex),
          ],
        }],
      });
      const regEv = regRes.results[0].outputs.find((o) => o.type === 'deposit_intent_registered' && o.chain === 'XMR');
      assert.ok(regEv);
      assert.equal(regEv.subaddrMinor, 1);
      assert.ok(regEv.depositAddress.startsWith('8'));

      // Step B: Trader sends 2.0 XMR to their allocated 8... subaddress with ZERO memo in tx_extra!
      const userXmrTx = buildMockDepositMoneroTx({
        destAddress: regEv.depositAddress,
        amountPiconero: 2_000_000_000_000n,
      });
      monerod.addBlock([{ rawHex: userXmrTx.rawHex }]);
      // Mine 4 more blocks -> 5 confirmations (< 10 required -> MUST be held safely!)
      for (let b = 0; b < 4; b++) monerod.addBlock([]);

      const holdRes = await runCluster();
      const pendEv = holdRes.results[0].outputs.find((o) => o.type === 'deposit_pending_confirmations');
      assert.ok(pendEv);
      assert.equal(pendEv.confirmations, 5);
      assert.equal(pendEv.requiredConfirmations, 10);

      // Mine 5 more blocks -> 10 confirmations -> executes atomic XMR -> BTC -> RLUSD!
      for (let b = 0; b < 5; b++) monerod.addBlock([]);
      const execRes = await runCluster();
      const swapEv = execRes.results[0].outputs.find((o) => o.type === 'cross_chain_swap_executed' && o.inputAsset === 'XMR');
      assert.ok(swapEv);
      assert.deepEqual(swapEv.route, ['XMR', 'BTC', 'RLUSD']);
      assert.ok(BigInt(swapEv.amountOut) > 0n);

      // Step C: Outbound 4-of-5 FROST-CLSAG + Bulletproofs+ XMR withdrawal to trader's 8... subaddress
      const preVaultTotalXmr = BigInt(execRes.results[0].state.vaultTotals.XMR);
      const withdrawRes = await runCluster({
        userMessages: [{
          pubKey: lp.publicKeyHex,
          messages: [
            sdk.signSuperDexAction({
              action: 'withdraw',
              asset: 'XMR',
              destChain: 'XMR',
              destAddr: traderXmrWallet.address,
              amount: '3000000000000', // 3.0 XMR
              nonce: lpNonce++,
            }, lp.secretKeyHex),
          ],
        }],
      });
      const xmrIntentRes = withdrawRes.results[0].intentResults.find((r) => r.type === 'xmr_frost_payout');
      assert.ok(xmrIntentRes);
      assert.equal(xmrIntentRes.status, 'submitted');
      assert.equal(monerod.submittedTxs.length, 1);
      assert.equal(monerod.submittedTxs[0].txid, xmrIntentRes.txid);
      assert.equal(monerod.submittedTxs[0].verified, true);

      // Confirm vault self-change enote(s) recorded as `awaiting_maturity` (multi-shard split into 2 change shards!)
      const postWithdrawState = withdrawRes.results[0].state;
      const awaiting = Object.values(postWithdrawState.xmrOutputs).filter((u) => u.status === 'awaiting_maturity');
      assert.ok(awaiting.length >= 1);
      const vaultTotalAfterWithdraw = BigInt(postWithdrawState.vaultTotals.XMR);
      assert.ok(vaultTotalAfterWithdraw < preVaultTotalXmr);

      // Mine the broadcast FROST-CLSAG tx + 9 more blocks -> 10 confs -> self-change enotes mature to `available` WITHOUT double-crediting vaultTotals.XMR!
      monerod.addBlock([{ rawHex: monerod.submittedTxs[0].rawHex }]);
      for (let b = 0; b < 9; b++) monerod.addBlock([]);

      const matRes = await runCluster();
      const matEvs = matRes.results[0].outputs.filter((o) => o.type === 'xmr_change_matured');
      assert.equal(matEvs.length, awaiting.length);
      assert.equal(BigInt(matRes.results[0].state.vaultTotals.XMR), vaultTotalAfterWithdraw);
      for (const m of awaiting) {
        assert.equal(matRes.results[0].state.xmrOutputs[m.key].status, 'available');
        assert.ok(matRes.results[0].state.xmrOutputs[m.key].globalIndex !== null);
      }

      // Confirm all 5 validators ended with byte-identical consensus state!
      const hashes = new Set(nodes.map((n) => fs.readFileSync(path.join(n.stateDir, 'state.json'), 'utf8')));
      assert.equal(hashes.size, 1);

      // Step D: Heir succession `xmr_frost_sweep` sweeps all unlocked enote shards to heir's Monero address
      const heirXmrSub = xmr.deriveMoneroSubaddress({
        spendPubKey: xmr.pointToBytes(ed25519.Point.BASE.multiply(xmr.hashToScalar(Buffer.from('heir-xmr-spend')))),
        viewPrivKey: xmr.hashToScalar(Buffer.from('heir-xmr-view')),
        major: 0,
        minor: 1,
        network: 'mainnet',
      });
      for (const n of nodes) {
        const st = JSON.parse(fs.readFileSync(path.join(n.stateDir, 'state.json'), 'utf8'));
        st.heir = {
          heirClusterId: 'superdex-xmr-v2',
          heirPubKeyHex: trader.publicKeyHex,
          vaultAddresses: { XMR: heirXmrSub.address },
          proposedAtMs: ts,
          effectiveAtMs: ts + 604_800_000,
          status: 'notice_period',
        };
        fs.writeFileSync(path.join(n.stateDir, 'state.json'), JSON.stringify(st, null, 2));
      }
      const sweepRes = await runCluster({ advanceMs: 604_800_000 + 5000 });
      const sweepIntentRes = sweepRes.results[0].intentResults.find((r) => r.type === 'xmr_frost_sweep');
      assert.ok(sweepIntentRes);
      assert.equal(sweepIntentRes.status, 'submitted');
      assert.equal(monerod.submittedTxs.length, 2);
      assert.equal(monerod.submittedTxs[1].txid, sweepIntentRes.txid);
      assert.equal(monerod.submittedTxs[1].verified, true);
      assert.equal(sweepRes.results[0].state.vaultTotals.XMR, '0');
    } finally {
      await monerod.close();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('generates a standard 4... Monero wallet and signs a batched 2-subaddress + change RingCT v2 tx', () => {
    const traderWallet = xmr.generateMoneroStandardWallet({
      seed32: Buffer.alloc(32, 0x42),
      network: 'mainnet',
    });
    assert.ok(traderWallet.address.startsWith('4'));
    assert.equal(sdk.isValidMoneroAddress(traderWallet.address), true);
    const decTrader = xmr.decodeMoneroAddress(traderWallet.address);
    assert.equal(decTrader.network, 'mainnet');
    assert.equal(decTrader.isSubaddress, false);
    assert.equal(decTrader.spendPubKey.toString('hex'), traderWallet.spendPubHex);
    assert.equal(decTrader.viewPubKey.toString('hex'), traderWallet.viewPubHex);

    // Target cluster primary + two 8... subaddresses (subaddrMinor 1 = LP, subaddrMinor 2 = SWAP)
    const clusterWallet = xmr.generateMoneroStandardWallet({
      seed32: Buffer.alloc(32, 0x77),
      network: 'mainnet',
    });
    const sub1 = xmr.deriveMoneroSubaddress({
      spendPubKey: Buffer.from(clusterWallet.spendPubHex, 'hex'),
      viewPrivKey: Buffer.from(clusterWallet.viewPrivHex, 'hex'),
      major: 0,
      minor: 1,
      network: 'mainnet',
    });
    const sub2 = xmr.deriveMoneroSubaddress({
      spendPubKey: Buffer.from(clusterWallet.spendPubHex, 'hex'),
      viewPrivKey: Buffer.from(clusterWallet.viewPrivHex, 'hex'),
      major: 0,
      minor: 2,
      network: 'mainnet',
    });
    assert.ok(sub1.address.startsWith('8'));
    assert.ok(sub2.address.startsWith('8'));

    // Build a synthetic confirmed input owned by traderWallet (4... primary)
    const inputAmt = 10_000_000_000n; // 0.01 XMR
    const rFunding = xmr.hashToScalar(Buffer.from('funding-tx-key-r'));
    const RFunding = xmr.pointToBytes(ed25519.Point.BASE.multiply(rFunding));
    const derivIn = xmr.generateKeyDerivation(Buffer.from(traderWallet.viewPubHex, 'hex'), rFunding);
    const hsIn = xmr.derivationToScalar(derivIn, 0);
    const outPubIn = xmr.pointToBytes(
      ed25519.Point.BASE.multiply(hsIn).add(xmr.pointFromBytes(Buffer.from(traderWallet.spendPubHex, 'hex')))
    );
    const maskIn = xmr.genCommitmentMask(xmr.scalarToBytesLE(hsIn));
    const commitIn = xmr.pointToBytes(xmr.pedersenCommit(maskIn, inputAmt));

    // Build a 16-member ring containing the real input + 15 valid decoys
    const realGlobalIndex = 170_350_000n;
    const ring = [];
    for (let i = 0; i < 15; i++) {
      const decoyKey = xmr.pointToBytes(xmr.hashToEc(Buffer.from(`decoy-k-${i}`.padEnd(32, '0'))));
      const decoyMask = xmr.pointToBytes(xmr.hashToEc(Buffer.from(`decoy-m-${i}`.padEnd(32, '0'))));
      ring.push({ globalIndex: (100_000_000n + BigInt(i) * 1000n).toString(), dest: decoyKey.toString('hex'), mask: decoyMask.toString('hex') });
    }
    ring.push({
      globalIndex: realGlobalIndex.toString(),
      dest: outPubIn.toString('hex'),
      mask: commitIn.toString('hex'),
    });
    ring.sort((a, b) => (BigInt(a.globalIndex) < BigInt(b.globalIndex) ? -1 : 1));

    const lpAmt = 5_500_000_000n;
    const swapAmt = 2_500_000_000n;
    const feeAmt = xmr.estimateMoneroFeePiconero(1, 3, { feePerBytePiconero: 20_000n, quantizationMask: 10_000n });
    const changeAmt = inputAmt - lpAmt - swapAmt - feeAmt;
    assert.ok(changeAmt > 0n);

    const signed = xmr.signSingleKeyMoneroRingCtTx({
      inputs: [{
        key: 'fundtx:0',
        txid: '11'.repeat(32),
        vout: 0,
        globalIndex: realGlobalIndex.toString(),
        amountPiconero: inputAmt,
        outPubKeyHex: outPubIn.toString('hex'),
        txPubKeyHex: RFunding.toString('hex'),
        subaddrMajor: 0,
        subaddrMinor: 0,
        commitmentMaskHex: xmr.scalarToBytesLE(maskIn).toString('hex'),
        commitmentHex: commitIn.toString('hex'),
        ring,
      }],
      outputs: [
        { address: sub1.address, amountPiconero: lpAmt, isChange: false },
        { address: sub2.address, amountPiconero: swapAmt, isChange: false },
        { address: traderWallet.address, amountPiconero: changeAmt, isChange: true },
      ],
      feePiconero: feeAmt,
      spendPrivKey: traderWallet.spendPrivHex,
      viewPrivKey: traderWallet.viewPrivHex,
      network: 'mainnet',
      contextTag: 'test-batched-2sub-change',
    });

    const parsed = xmr.parseRawMoneroTx(signed.rawHex);
    assert.equal(parsed.txid, signed.txid);
    assert.equal(parsed.vout.length, 3);
    assert.equal(parsed.extraParsed.additionalTxPubKeys.length, 3);

    const verify = xmr.verifyMoneroRingCtTx({ rawTxOrParsed: parsed, inputRings: [ring] });
    assert.equal(verify.ok, true, verify.error);

    // Cluster view key scans BOTH 8... subaddresses with exact amounts & Pedersen commitments
    const clusterFound = xmr.scanMoneroTransactionOutputs({
      rawTxOrParsed: parsed,
      viewPrivKey: Buffer.from(clusterWallet.viewPrivHex, 'hex'),
      spendPubKey: Buffer.from(clusterWallet.spendPubHex, 'hex'),
      maxSubaddrMinor: 10,
    });
    assert.equal(clusterFound.length, 2);
    const lpFound = clusterFound.find((o) => o.subaddrMinor === 1);
    const swapFound = clusterFound.find((o) => o.subaddrMinor === 2);
    assert.ok(lpFound && swapFound);
    assert.equal(lpFound.amountPiconero, lpAmt);
    assert.equal(swapFound.amountPiconero, swapAmt);

    // Trader view key scans ONLY its 4... change output (subaddrMinor 0)
    const traderFound = xmr.scanMoneroTransactionOutputs({
      rawTxOrParsed: parsed,
      viewPrivKey: Buffer.from(traderWallet.viewPrivHex, 'hex'),
      spendPubKey: Buffer.from(traderWallet.spendPubHex, 'hex'),
      maxSubaddrMinor: 4,
    });
    assert.equal(traderFound.length, 1);
    assert.equal(traderFound[0].subaddrMinor, 0);
    assert.equal(traderFound[0].amountPiconero, changeAmt);
  });
});
