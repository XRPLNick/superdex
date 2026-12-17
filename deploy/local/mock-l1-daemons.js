'use strict';

const crypto = require('crypto');
const http = require('http');
const { schnorr } = require('@noble/curves/secp256k1.js');

const {
  computeTapSighash,
  buildOpReturnScript,
  serializeSegWitTx,
  parseRawBitcoinTx,
  serializeRawBitcoinBlock,
} = require('../../src/chains/bitcoin-taproot');
const { encodeClassicAddress } = require('../../src/chains/tx-codecs');

const LSF_DISABLE_MASTER = 0x00100000;
const ASF_DISABLE_MASTER = 4;

function startHttpJsonServer(bindHost, containerHost, handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        try {
          const out = handler(req, body);
          res.writeHead(out.status || 200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(out.body));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
      });
    });
    server.listen(0, bindHost, () => {
      const { port } = server.address();
      resolve({
        port,
        url: `http://127.0.0.1:${port}`,
        containerUrl: `http://${containerHost}:${port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

/**
 * Minimal canonical XRPL binary decoder for `submit({ tx_blob })` verification in local dev mock.
 * Extracts TransactionType, Account, Sequence, SetFlag, SignerQuorum, SigningPubKey, SignerEntries, Signers.
 */
function decodeXrplVlLen(buf, offset) {
  const b1 = buf[offset];
  if (b1 <= 192) return { len: b1, size: 1 };
  if (b1 <= 240) return { len: 193 + ((b1 - 193) << 8) + buf[offset + 1], size: 2 };
  return { len: 12481 + ((b1 - 241) << 16) + (buf[offset + 1] << 8) + buf[offset + 2], size: 3 };
}

function decodeXrplBlob(txBlobHex) {
  const buf = Buffer.from(txBlobHex, 'hex');
  const out = {
    TransactionType: null,
    Account: null,
    Sequence: null,
    SetFlag: null,
    SignerQuorum: null,
    SigningPubKey: '',
    SignerEntries: [],
    Signers: [],
  };

  const TX_NAMES = { 0: 'Payment', 3: 'AccountSet', 7: 'OfferCreate', 8: 'OfferCancel', 12: 'SignerListSet', 15: 'PaymentChannelClaim' };

  function walkObj(offset, target, isNested = false) {
    while (offset < buf.length) {
      const first = buf[offset];
      if (first === 0xe1 && isNested) return offset + 1; // End of STObject
      if (first === 0xf1 && isNested) return offset + 1; // End of STArray
      offset += 1;

      let typeCode = first >>> 4;
      let fieldCode = first & 0x0f;
      if (typeCode === 0) typeCode = buf[offset++];
      if (fieldCode === 0) fieldCode = buf[offset++];

      if (typeCode === 1) {
        const v = buf.readUInt16BE(offset);
        offset += 2;
        if (fieldCode === 2 && !isNested) target.TransactionType = TX_NAMES[v] || v;
        if (fieldCode === 3) target.SignerWeight = v;
      } else if (typeCode === 2) {
        const v = buf.readUInt32BE(offset);
        offset += 4;
        if (fieldCode === 4 && !isNested) target.Sequence = v;
        if (fieldCode === 33 && !isNested) target.SetFlag = v;
        if (fieldCode === 35 && !isNested) target.SignerQuorum = v;
      } else if (typeCode === 5) {
        offset += 32; // Hash256
      } else if (typeCode === 6) {
        const isIou = (buf[offset] & 0x80) !== 0;
        offset += isIou ? 48 : 8; // STAmount
      } else if (typeCode === 7) {
        const vl = decodeXrplVlLen(buf, offset);
        offset += vl.size;
        const data = buf.subarray(offset, offset + vl.len);
        offset += vl.len;
        if (fieldCode === 3) target.SigningPubKey = data.toString('hex').toUpperCase();
      } else if (typeCode === 8) {
        const vl = decodeXrplVlLen(buf, offset);
        offset += vl.size;
        const id20 = buf.subarray(offset, offset + vl.len);
        offset += vl.len;
        if (fieldCode === 1) target.Account = encodeClassicAddress(id20);
      } else if (typeCode === 14) {
        const sub = {};
        offset = walkObj(offset, sub, true);
        if (fieldCode === 11) out.SignerEntries.push({ SignerEntry: { Account: sub.Account, SignerWeight: sub.SignerWeight ?? 1 } });
        if (fieldCode === 16) out.Signers.push({ Signer: { Account: sub.Account, SigningPubKey: sub.SigningPubKey } });
      } else if (typeCode === 15) {
        while (offset < buf.length && buf[offset] !== 0xf1) {
          offset = walkObj(offset, {}, true);
        }
        if (buf[offset] === 0xf1) offset += 1;
      } else {
        throw new Error(`Unsupported XRPL binary typeCode=${typeCode} fieldCode=${fieldCode} at ${offset}`);
      }
    }
    return offset;
  }

  walkObj(0, out, false);
  return out;
}

/**
 * Starts real local HTTP mock L1 daemons (`bitcoind`, `xahaud`, `rippled`, `stellar` Horizon)
 * on `127.0.0.1` so a real local Podman 5-node `hpcore` cluster can perform genuine end-to-end
 * binary block indexing, BIP-340 Taproot verification, `retire-master` lockdown, and MultiSign settlement.
 */
async function startLocalMockL1Suite({ bindHost = '0.0.0.0', containerHost = 'host.containers.internal' } = {}) {
  // 1. Mock bitcoind
  const btcBlocks = [];
  const btcUtxos = new Map();
  const btcBroadcasted = [];
  let btcExpectedVaultPubX = null;

  function mineBtcBlock(rawTxHexes = []) {
    const prevHashHex = btcBlocks.length > 0 ? btcBlocks[btcBlocks.length - 1].hash : '0'.repeat(64);
    const blk = serializeRawBitcoinBlock({
      prevHashHex,
      timestamp: 1_765_000_000 + btcBlocks.length * 600,
      rawTxHexes,
    });
    for (const hex of rawTxHexes) {
      const tx = parseRawBitcoinTx(hex);
      for (const out of tx.outputs) {
        btcUtxos.set(`${tx.txid}:${out.vout}`, { valueSats: out.valueSats, scriptPubKeyHex: out.scriptPubKeyHex });
      }
    }
    btcBlocks.push(blk);
    return { height: btcBlocks.length - 1, ...blk };
  }
  mineBtcBlock([]); // Genesis block 0

  function mineBtcDeposit({ vaultScriptPubKeyHex, amountSats, memo = null, confirmations = 3 }) {
    const outputs = [{ valueSats: BigInt(amountSats), scriptPubKey: Buffer.from(vaultScriptPubKeyHex, 'hex') }];
    if (memo) outputs.push({ valueSats: 0n, scriptPubKey: buildOpReturnScript(memo) });
    const tx = serializeSegWitTx({
      version: 2,
      inputs: [{ txid: crypto.randomBytes(32).toString('hex'), vout: 0, witness: [crypto.randomBytes(64)] }],
      outputs,
    });
    mineBtcBlock([tx.rawHex]);
    for (let i = 1; i < confirmations; i++) mineBtcBlock([]);
    return { txid: tx.txid, height: btcBlocks.length - 1 };
  }

  const btcServer = await startHttpJsonServer(bindHost, containerHost, (req, body) => {
    const rpc = JSON.parse(body);
    if (rpc.method === 'getblockcount') return { body: { result: btcBlocks.length - 1, error: null } };
    if (rpc.method === 'getblockhash') return { body: { result: btcBlocks[Number(rpc.params[0])].hash, error: null } };
    if (rpc.method === 'getblock') {
      const blk = btcBlocks.find((b) => b.hash === rpc.params[0]);
      return { body: { result: blk.rawHex, error: null } };
    }
    if (rpc.method === 'sendrawtransaction') {
      const rawHex = rpc.params[0];
      const tx = parseRawBitcoinTx(rawHex);
      if (btcBroadcasted.some((b) => b.txid === tx.txid)) {
        return { body: { result: null, error: { code: -27, message: 'Transaction already in mempool' } } };
      }
      const inputs = tx.inputs.map((inp) => {
        const prev = btcUtxos.get(`${inp.txid}:${inp.vout}`);
        if (!prev) throw new Error(`Unknown UTXO spent: ${inp.txid}:${inp.vout}`);
        return {
          txid: inp.txid,
          vout: inp.vout,
          valueSats: prev.valueSats,
          scriptPubKey: Buffer.from(prev.scriptPubKeyHex, 'hex'),
          sequence: inp.sequence,
        };
      });
      if (btcExpectedVaultPubX) {
        for (let i = 0; i < tx.inputs.length; i++) {
          const sighash = computeTapSighash({
            version: tx.version,
            locktime: tx.locktime,
            inputs,
            outputs: tx.outputs,
            inputIndex: i,
            hashType: 0x00,
          });
          if (!schnorr.verify(tx.inputs[i].witness[0], sighash, btcExpectedVaultPubX)) {
            return { body: { result: null, error: { code: -26, message: 'mandatory-script-verify-flag-failed (Invalid Schnorr signature)' } } };
          }
        }
      }
      btcBroadcasted.push({ txid: tx.txid, rawHex, tx, verified: Boolean(btcExpectedVaultPubX) });
      for (const out of tx.outputs) {
        btcUtxos.set(`${tx.txid}:${out.vout}`, { valueSats: out.valueSats, scriptPubKeyHex: out.scriptPubKeyHex });
      }
      return { body: { result: tx.txid, error: null } };
    }
    throw new Error(`Unsupported bitcoind RPC: ${rpc.method}`);
  });

  // 2. Stateful XRPL / Xahau Mock Factory (enforces SignerListSet + irreversible lsfDisableMaster!)
  async function createMockXrplNode(chainName) {
    const accounts = new Map();
    const accountTxs = [];
    const submittedBlobs = [];
    let ledgerIndex = 5000;

    function ensureAccount(addr) {
      if (!accounts.has(addr)) {
        accounts.set(addr, {
          Account: addr,
          Balance: '100000000000',
          Sequence: 1,
          Flags: 0,
          OwnerCount: 0,
          signerLists: [],
        });
      }
      return accounts.get(addr);
    }

    const server = await startHttpJsonServer(bindHost, containerHost, (req, body) => {
      const rpc = JSON.parse(body);
      const params = (rpc.params && rpc.params[0]) || {};

      if (rpc.method === 'account_info') {
        const acct = ensureAccount(params.account);
        return {
          body: {
            result: {
              status: 'success',
              account_data: {
                Account: acct.Account,
                Balance: acct.Balance,
                Sequence: acct.Sequence,
                Flags: acct.Flags,
                OwnerCount: acct.OwnerCount,
                ...(params.signer_lists ? { signer_lists: acct.signerLists } : {}),
              },
              ...(params.signer_lists ? { signer_lists: acct.signerLists } : {}),
              ledger_current_index: ledgerIndex,
              ledger_index: ledgerIndex,
            },
          },
        };
      }

      if (rpc.method === 'account_objects') {
        const acct = ensureAccount(params.account);
        return { body: { result: { status: 'success', account_objects: acct.signerLists } } };
      }

      if (rpc.method === 'account_tx') {
        const filtered = accountTxs.filter((e) => e.tx.Destination === params.account || e.tx.Account === params.account);
        return { body: { result: { status: 'success', transactions: filtered } } };
      }

      if (rpc.method === 'submit') {
        const blob = params.tx_blob;
        if (submittedBlobs.some((s) => s.txBlobHex === blob)) {
          return { body: { result: { status: 'success', engine_result: 'tefALREADY', tx_json: { hash: crypto.createHash('sha256').update(blob).digest('hex').toUpperCase() } } } };
        }
        const decoded = decodeXrplBlob(blob);
        const acct = ensureAccount(decoded.Account);
        const isMasterSigned = decoded.SigningPubKey && decoded.SigningPubKey.length > 0 && decoded.Signers.length === 0;
        const isMultiSigned = decoded.Signers.length > 0;

        // Enforce lsfDisableMaster on ledger!
        if (isMasterSigned && (acct.Flags & LSF_DISABLE_MASTER) !== 0) {
          return {
            body: {
              result: {
                status: 'success',
                engine_result: 'tefMASTER_DISABLED',
                engine_result_message: 'Master key is disabled.',
              },
            },
          };
        }

        // Enforce SignerQuorum on multi-signed transactions if SignerList is installed!
        if (isMultiSigned && acct.signerLists.length > 0) {
          const sl = acct.signerLists[0];
          const allowed = new Set(sl.SignerEntries.map((e) => e.SignerEntry.Account));
          const validSigners = decoded.Signers.filter((s) => allowed.has(s.Signer.Account));
          if (validSigners.length < sl.SignerQuorum) {
            return {
              body: {
                result: {
                  status: 'success',
                  engine_result: 'tefBAD_QUORUM',
                  engine_result_message: `MultiSign quorum not met (${validSigners.length}/${sl.SignerQuorum})`,
                },
              },
            };
          }
        }

        if (decoded.TransactionType === 'SignerListSet') {
          acct.signerLists = [{
            LedgerEntryType: 'SignerList',
            SignerQuorum: decoded.SignerQuorum,
            SignerEntries: decoded.SignerEntries,
          }];
          acct.OwnerCount = Math.max(acct.OwnerCount, 1);
        } else if (decoded.TransactionType === 'AccountSet' && decoded.SetFlag === ASF_DISABLE_MASTER) {
          acct.Flags |= LSF_DISABLE_MASTER;
        }

        acct.Sequence += 1;
        ledgerIndex += 1;
        const txHash = crypto.createHash('sha256').update(blob).digest('hex').toUpperCase();
        submittedBlobs.push({
          chain: chainName,
          txHash,
          txBlobHex: blob,
          txType: decoded.TransactionType,
          account: decoded.Account,
          signersCount: decoded.Signers.length,
          isMultiSigned,
        });
        return {
          body: {
            result: {
              status: 'success',
              engine_result: 'tesSUCCESS',
              tx_json: { hash: txHash, TransactionType: decoded.TransactionType },
              ledger_index: ledgerIndex,
            },
          },
        };
      }

      throw new Error(`Unsupported ${chainName} RPC: ${rpc.method}`);
    });

    function addValidatedDeposit({ fromAccount, destination, amountDrops, memo }) {
      ledgerIndex += 1;
      const hash = crypto.randomBytes(32).toString('hex').toUpperCase();
      accountTxs.push({
        validated: true,
        tx: {
          TransactionType: 'Payment',
          Account: fromAccount,
          Destination: destination,
          Amount: String(amountDrops),
          ledger_index: ledgerIndex,
          hash,
          Memos: memo ? [{ Memo: { MemoData: Buffer.from(memo, 'utf8').toString('hex').toUpperCase() } }] : [],
        },
        meta: { TransactionResult: 'tesSUCCESS', delivered_amount: String(amountDrops) },
      });
      return { hash, ledgerIndex };
    }

    return { server, accounts, accountTxs, submittedBlobs, ensureAccount, addValidatedDeposit };
  }

  const xah = await createMockXrplNode('XAH');
  const xrp = await createMockXrplNode('XRP');

  // 3. Mock Stellar Horizon
  const xlmPayments = [];
  const xlmSubmitted = [];
  let xlmSeq = 100n;
  const xlmServer = await startHttpJsonServer(bindHost, containerHost, (req, body) => {
    if (req.method === 'GET' && req.url.includes('/payments')) {
      return { body: { _embedded: { records: xlmPayments } } };
    }
    if (req.method === 'GET' && req.url.startsWith('/accounts/')) {
      return { body: { sequence: xlmSeq.toString() } };
    }
    if (req.method === 'POST' && req.url === '/transactions') {
      const txB64 = new URLSearchParams(body).get('tx');
      if (!xlmSubmitted.includes(txB64)) {
        xlmSubmitted.push(txB64);
        xlmSeq += 1n;
      }
      return { body: { hash: crypto.createHash('sha256').update(txB64).digest('hex') } };
    }
    return { status: 404, body: { detail: 'not_found' } };
  });

  return {
    btc: {
      url: btcServer.url,
      containerUrl: btcServer.containerUrl,
      blocks: btcBlocks,
      broadcasted: btcBroadcasted,
      mineBlock: mineBtcBlock,
      mineDeposit: mineBtcDeposit,
      setExpectedVaultPubX: (pubX) => { btcExpectedVaultPubX = Buffer.from(pubX); },
    },
    xah: { url: xah.server.url, containerUrl: xah.server.containerUrl, ...xah },
    xrp: { url: xrp.server.url, containerUrl: xrp.server.containerUrl, ...xrp },
    xlm: { url: xlmServer.url, containerUrl: xlmServer.containerUrl, payments: xlmPayments, submitted: xlmSubmitted },
    close: () => Promise.all([btcServer.close(), xah.server.close(), xrp.server.close(), xlmServer.close()]),
  };
}

module.exports = {
  LSF_DISABLE_MASTER,
  decodeXrplBlob,
  startLocalMockL1Suite,
};
