'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { parseRawBitcoinTx } = require('../chains/bitcoin-taproot');
const { extractDeliveredAmount } = require('../chains/tx-codecs');
const { resolveConfiguredAsset } = require('../core/vaults');

/**
 * Computes a deterministic SHA-256 seal over either:
 * - all `.js` files under `src/` in multi-file dev mode, OR
 * - the single compiled `dist/index.js` bundle file in production HotPocket containers.
 * Replaces any mutable hot-swap/bootstrap mechanism (Fixes Sovereign Mesh Bug #3).
 */
function computeSrcCodeHash(srcDir, bundleFile = null) {
  const isMultiFileSrc = srcDir && fs.existsSync(path.join(srcDir, 'core', 'superdex.js'));
  if (!isMultiFileSrc) {
    const target = bundleFile || path.join(srcDir, 'index.js');
    const hash = crypto.createHash('sha256');
    hash.update('index.js');
    hash.update('\0');
    hash.update(fs.readFileSync(target));
    hash.update('\0');
    return hash.digest('hex');
  }

  const files = [];
  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile() && ent.name.endsWith('.js')) files.push(full);
    }
  }
  walk(srcDir);

  const hash = crypto.createHash('sha256');
  for (const file of files) {
    const rel = path.relative(srcDir, file).split(path.sep).join('/');
    hash.update(rel);
    hash.update('\0');
    hash.update(fs.readFileSync(file));
    hash.update('\0');
  }
  return hash.digest('hex');
}

function verifySealedCodeHash(srcDir, expectedCodeHash, bundleFile = null) {
  const actualHash = computeSrcCodeHash(srcDir, bundleFile);
  if (expectedCodeHash && actualHash !== expectedCodeHash) {
    throw new Error(`Sealed code hash mismatch! expected=${expectedCodeHash}, actual=${actualHash}`);
  }
  return actualHash;
}

/**
 * Persistent Block-by-Block Bitcoin Vault-UTXO Indexer.
 * Scans each block sequentially BEFORE `bitcoind -prune=550` discards old block files,
 * stores every output matching `vaultScriptPubKeyHex` using pure BigInt satoshis,
 * and handles shallow chain reorgs cleanly via a rolling 12-block hash journal.
 */
class BitcoinVaultIndexer {
  constructor({ vaultScriptPubKeyHex, indexFilePath = null, maxReorgDepth = 12, chain = 'BTC', asset = 'BTC' }) {
    this.vaultScriptPubKeyHex = String(vaultScriptPubKeyHex).toLowerCase();
    this.indexFilePath = indexFilePath;
    this.maxReorgDepth = maxReorgDepth;
    this.chain = chain;
    this.asset = asset;
    this.state = {
      lastHeight: -1,
      blockJournal: [], // [{ height, hash, prevHash, addedUtxoKeys, spentUtxoKeys, addedDeposits }]
      utxos: {},        // { "txid:vout": { txid, vout, valueSats, scriptPubKeyHex, blockHeight, spent } }
      deposits: [],     // [{ txid, vout, valueSats, blockHeight, memo, senderAddr, scriptPubKeyHex }]
    };
    if (this.indexFilePath && fs.existsSync(this.indexFilePath)) {
      this.state = JSON.parse(fs.readFileSync(this.indexFilePath, 'utf8'));
    }
  }

  saveAtomic() {
    if (!this.indexFilePath) return;
    fs.mkdirSync(path.dirname(this.indexFilePath), { recursive: true });
    const tmp = `${this.indexFilePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.indexFilePath);
  }

  rollbackLastBlock() {
    const tip = this.state.blockJournal.pop();
    if (!tip) return false;
    for (const key of tip.addedUtxoKeys) delete this.state.utxos[key];
    for (const key of tip.spentUtxoKeys) {
      if (this.state.utxos[key]) this.state.utxos[key].spent = false;
    }
    const depSet = new Set(tip.addedDepositKeys);
    this.state.deposits = this.state.deposits.filter((d) => !depSet.has(`${d.txid}:${d.vout}`));
    this.state.lastHeight = tip.height - 1;
    this.saveAtomic();
    return true;
  }

  indexBlock({ height, hash, prevHash = null, rawTxs = [] }) {
    // Handle shallow reorg if prevHash conflicts with tip
    const lastEntry = this.state.blockJournal[this.state.blockJournal.length - 1];
    if (lastEntry && height === lastEntry.height + 1 && prevHash && prevHash !== lastEntry.hash) {
      this.rollbackLastBlock();
      return { reorgRolledBack: true, rolledBackHeight: lastEntry.height };
    }
    if (height <= this.state.lastHeight) {
      return { skipped: true, reason: 'already_indexed' };
    }

    const addedUtxoKeys = [];
    const spentUtxoKeys = [];
    const addedDepositKeys = [];

    for (const txItem of rawTxs) {
      const rawHex = typeof txItem === 'string' || Buffer.isBuffer(txItem) ? txItem : txItem.rawHex;
      const senderAddr = typeof txItem === 'object' && !Buffer.isBuffer(txItem) ? txItem.senderAddr || null : null;
      const parsed = parseRawBitcoinTx(rawHex);

      // Mark any spent vault UTXOs
      for (const inp of parsed.inputs) {
        const key = `${inp.txid}:${inp.vout}`;
        if (this.state.utxos[key] && !this.state.utxos[key].spent) {
          this.state.utxos[key].spent = true;
          spentUtxoKeys.push(key);
        }
      }

      const memo = parsed.opReturns.length > 0 ? parsed.opReturns[0].toString('utf8') : null;

      // Credit every output paying strictly to our exact vault scriptPubKeyHex
      for (const out of parsed.outputs) {
        if (out.scriptPubKeyHex.toLowerCase() !== this.vaultScriptPubKeyHex) continue;
        const key = `${parsed.txid}:${out.vout}`;
        if (!this.state.utxos[key]) {
          this.state.utxos[key] = {
            txid: parsed.txid,
            vout: out.vout,
            valueSats: out.valueSats.toString(), // pure BigInt decimal string
            scriptPubKeyHex: out.scriptPubKeyHex.toLowerCase(),
            blockHeight: height,
            spent: false,
          };
          addedUtxoKeys.push(key);
          this.state.deposits.push({
            txid: parsed.txid,
            vout: out.vout,
            amountAtomic: out.valueSats.toString(),
            blockHeight: height,
            memo,
            senderAddr,
            scriptPubKeyHex: out.scriptPubKeyHex.toLowerCase(),
          });
          addedDepositKeys.push(key);
        }
      }
    }

    this.state.lastHeight = height;
    this.state.blockJournal.push({ height, hash, prevHash, addedUtxoKeys, spentUtxoKeys, addedDepositKeys });
    while (this.state.blockJournal.length > this.maxReorgDepth) {
      this.state.blockJournal.shift();
    }
    this.saveAtomic();
    return { indexedHeight: height, addedDeposits: addedDepositKeys.length };
  }

  getDepositObservations(currentTipHeight, { processedSet = null, pruneFinalized = false, maxBatch = 80 } = {}) {
    if (pruneFinalized && processedSet && processedSet.size > 0) {
      const safeDepth = Math.max(this.maxReorgDepth * 2, 12);
      const beforeLen = this.state.deposits.length;
      this.state.deposits = this.state.deposits.filter((d) => {
        const key = `${this.chain}:${String(d.txid || '').toLowerCase()}:${d.vout}`;
        const confs = Math.max(0, currentTipHeight - d.blockHeight + 1);
        return !(confs >= safeDepth && processedSet.has(key));
      });
      if (this.state.deposits.length !== beforeLen) {
        this.saveAtomic();
      }
    }
    const list = [];
    for (const d of this.state.deposits) {
      const key = `${this.chain}:${String(d.txid || '').toLowerCase()}:${d.vout}`;
      if (processedSet && processedSet.has(key)) continue;
      list.push({
        type: 'l1_deposit',
        chain: this.chain,
        asset: this.asset,
        txid: d.txid,
        vout: d.vout,
        amountAtomic: d.amountAtomic,
        confirmations: Math.max(0, currentTipHeight - d.blockHeight + 1),
        blockHeight: d.blockHeight,
        memo: d.memo,
        senderAddr: d.senderAddr,
        scriptPubKeyHex: d.scriptPubKeyHex,
      });
      if (maxBatch > 0 && list.length >= maxBatch) break;
    }
    return list;
  }
}

/**
 * Safely parses validated Xahau / XRPL payment transactions into consensus observations,
 * strictly enforcing `validated === true` and `extractDeliveredAmount` (rejecting tfPartialPayment spoofs).
 */
function parseXrplDepositObservation({ chain = 'XAH', vaultAccount, tx, meta, validated = true, iouDecimals = 6, config = null }) {
  if (!validated) return null;
  if (!tx || tx.Destination !== vaultAccount) return null;
  const nativeAsset = chain === 'XRP' ? 'XRP' : 'XAH';
  const delivered = extractDeliveredAmount(tx, meta, { nativeAsset, iouDecimals });
  if (!delivered) return null;

  const resolvedAsset = config
    ? resolveConfiguredAsset(config, chain, delivered.currency, delivered.issuer)
    : delivered.asset;
  if (!resolvedAsset) return null;

  let memo = null;
  const firstMemo = tx.Memos?.[0]?.Memo?.MemoData;
  if (typeof firstMemo === 'string' && /^[0-9a-fA-F]+$/.test(firstMemo)) {
    memo = Buffer.from(firstMemo, 'hex').toString('utf8');
  }

  return {
    type: 'l1_deposit',
    chain,
    asset: resolvedAsset,
    issuer: delivered.issuer,
    txid: tx.hash || tx.txid,
    vout: 0,
    amountAtomic: delivered.atomic.toString(),
    confirmations: 1,
    senderAddr: tx.Account,
    memo,
  };
}

/**
 * Safely parses validated Xahau / XRPL `PaymentChannelCreate` or `PaymentChannelFund`
 * transactions targeting `vaultAccount` into deterministic BFT `paychannel_state` observations.
 */
function parseXrplPayChannelObservation({
  chain = 'XAH',
  vaultAccount,
  tx,
  meta,
  validated = true,
  requireSettleDelay = false,
  minSettleDelaySec = 3600,
  nowUnixSec = null,
  minRemainingSec = 3600,
}) {
  if (!validated || !tx || !meta) return null;
  if (meta.TransactionResult !== 'tesSUCCESS') return null;
  const txType = tx.TransactionType;

  // Detect PayChannel closure / deletion on ledger so closed channels cannot be credited off-chain
  if (txType === 'PaymentChannelClaim') {
    for (const entry of meta.AffectedNodes || []) {
      const del = entry.DeletedNode;
      if (del && del.LedgerEntryType === 'PayChannel') {
        const df = del.FinalFields || {};
        if (df.Destination === vaultAccount) {
          const chId = String(del.LedgerIndex || tx.Channel || '').trim().toUpperCase();
          if (/^[0-9A-F]{64}$/.test(chId)) {
            return { type: 'paychannel_closed', channelIdHex: chId, chain };
          }
        }
      }
    }
    return null;
  }

  if (txType !== 'PaymentChannelCreate' && txType !== 'PaymentChannelFund') return null;

  let chNode = null;
  for (const entry of meta.AffectedNodes || []) {
    const cand = entry.CreatedNode || entry.ModifiedNode;
    if (cand && cand.LedgerEntryType === 'PayChannel') {
      chNode = cand;
      break;
    }
  }
  if (!chNode) return null;

  const fields = chNode.NewFields || chNode.FinalFields || {};
  const dest = fields.Destination || tx.Destination;
  if (dest !== vaultAccount) return null;

  const channelIdHex = String(chNode.LedgerIndex || tx.Channel || '').trim().toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(channelIdHex)) return null;

  const account = fields.Account || tx.Account;
  const publicKeyHex = String(fields.PublicKey || tx.PublicKey || '').trim().toUpperCase();
  if (!account || !publicKeyHex) return null;

  const rawSettleDelay = fields.SettleDelay ?? tx.SettleDelay;
  if (txType === 'PaymentChannelCreate') {
    if (rawSettleDelay !== undefined && rawSettleDelay !== null) {
      if (Number(rawSettleDelay) < Number(minSettleDelaySec ?? 3600)) return null;
    } else if (requireSettleDelay) {
      return null;
    }
  }

  const expCands = [fields.Expiration, fields.CancelAfter, tx.CancelAfter]
    .filter((x) => x !== undefined && x !== null)
    .map((x) => Number(x) + 946684800)
    .filter((x) => Number.isFinite(x));
  const minExpUnixSec = expCands.length > 0 ? Math.min(...expCands) : null;
  if (minExpUnixSec !== null && nowUnixSec !== null && minExpUnixSec <= Number(nowUnixSec) + Number(minRemainingSec ?? 3600)) {
    return null;
  }

  const rawAmt = fields.Amount ?? tx.Amount;
  if (typeof rawAmt !== 'string' && typeof rawAmt !== 'number' && typeof rawAmt !== 'bigint') return null;
  let capacity;
  try {
    capacity = BigInt(String(rawAmt));
  } catch {
    return null;
  }
  if (capacity <= 0n) return null;

  let trader = account;
  const firstMemo = tx.Memos?.[0]?.Memo?.MemoData;
  if (typeof firstMemo === 'string' && /^[0-9a-fA-F]+$/.test(firstMemo)) {
    const memoStr = Buffer.from(firstMemo, 'hex').toString('utf8').trim();
    const m = /^SDE?X1:CREDIT:([^\s:]{2,128})$/.exec(memoStr);
    if (m) trader = m[1];
  }

  const obs = {
    type: 'paychannel_state',
    channelIdHex,
    chain,
    asset: chain === 'XRP' ? 'XRP' : 'XAH',
    trader,
    account,
    publicKeyHex,
    capacityAtomic: capacity.toString(),
  };
  if (minExpUnixSec !== null) obs.expirationMs = minExpUnixSec * 1000;
  if (fields.Balance !== undefined && fields.Balance !== null) {
    try {
      const bal = BigInt(String(fields.Balance));
      if (bal > 0n) obs.alreadyClaimedAtomic = bal.toString();
    } catch {
      // ignore unparseable balance
    }
  }
  return obs;
}

/**
 * Safely parses closed Stellar payment transactions into consensus observations using pure BigInt stroops.
 */
function parseStellarDepositObservation({
  vaultAccount,
  txHash,
  sourceAccount,
  destination,
  asset = 'XLM',
  issuer = null,
  amountStroops,
  memo = null,
  closed = true,
}) {
  if (!closed) return null;
  if (destination !== vaultAccount) return null;
  const amt = typeof amountStroops === 'bigint' ? amountStroops : BigInt(String(amountStroops));
  if (amt <= 0n) return null;
  return {
    type: 'l1_deposit',
    chain: 'XLM',
    asset,
    ...(issuer ? { issuer } : {}),
    txid: txHash,
    vout: 0,
    amountAtomic: amt.toString(),
    confirmations: 1,
    senderAddr: sourceAccount,
    memo,
  };
}

module.exports = {
  computeSrcCodeHash,
  verifySealedCodeHash,
  BitcoinVaultIndexer,
  parseXrplDepositObservation,
  parseXrplPayChannelObservation,
  parseStellarDepositObservation,
};
