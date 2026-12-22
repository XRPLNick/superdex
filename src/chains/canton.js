'use strict';

/**
 * Pure-JS Canton Network (CC) Splice / Daml HTTP JSON Ledger API Codec & Verifier.
 *
 * Canton Coin (CC) runs on permissioned Canton Participant Nodes exposing the Splice /
 * Daml Ledger JSON API v2 (CIP-0056 `Splice.Amulet` transfers). This module provides
 * deterministic party validation, transfer command construction, and transaction-tree
 * delivery verification with zero external dependencies.
 */

const { sha256 } = require('@noble/hashes/sha2.js');

const CANTON_DEFAULT_DECIMALS = 10;

function isValidCantonPartyId(partyId) {
  const s = String(partyId || '').trim();
  return /^[a-zA-Z0-9._-]{1,64}::[0-9a-fA-F]{64,72}$/.test(s);
}

function formatCantonDecimal(amountAtomic, decimals = CANTON_DEFAULT_DECIMALS) {
  const amt = typeof amountAtomic === 'bigint' ? amountAtomic : BigInt(amountAtomic);
  const d = Number(decimals);
  const scale = 10n ** BigInt(d);
  const whole = amt / scale;
  const frac = (amt % scale).toString().padStart(d, '0').replace(/0+$/, '');
  return frac ? `${whole.toString()}.${frac}` : whole.toString();
}

function parseCantonDecimalToAtomic(decimalStr, decimals = CANTON_DEFAULT_DECIMALS) {
  const s = String(decimalStr || '').trim();
  if (!/^\d+(?:\.\d+)?$/.test(s)) return null;
  const [whole, frac = ''] = s.split('.');
  const d = Number(decimals);
  if (frac.length > d) {
    return BigInt(whole) * (10n ** BigInt(d)) + BigInt(frac.slice(0, d));
  }
  return BigInt(whole) * (10n ** BigInt(d)) + BigInt(frac.padEnd(d, '0') || '0');
}

function buildCantonTransferCommand({
  senderParty,
  receiverParty,
  amountAtomic,
  decimals = CANTON_DEFAULT_DECIMALS,
  amuletContractIds = [],
  amuletRulesContractId = null,
  memoText = '',
  commandId = null,
  applicationId = 'superdex',
  templateId = '#splice-amulet:Splice.AmuletRules:AmuletRules',
}) {
  if (!isValidCantonPartyId(senderParty)) {
    throw new Error(`Invalid Canton sender PartyId: ${senderParty}`);
  }
  if (!isValidCantonPartyId(receiverParty)) {
    throw new Error(`Invalid Canton receiver PartyId: ${receiverParty}`);
  }
  const amt = typeof amountAtomic === 'bigint' ? amountAtomic : BigInt(amountAtomic);
  if (amt <= 0n) throw new Error('Canton CC transfer amountAtomic must be > 0');

  const amountDecimal = formatCantonDecimal(amt, decimals);
  const resolvedCommandId = commandId || `sdex-cc-${Buffer.from(
    sha256(Uint8Array.from(Buffer.from(`${senderParty}|${receiverParty}|${amt.toString()}|${memoText}`, 'utf8')))
  ).subarray(0, 12).toString('hex')}`;

  return {
    commandId: resolvedCommandId,
    applicationId,
    actAs: [senderParty],
    readAs: [senderParty],
    commands: [
      {
        ExerciseCommand: {
          templateId,
          contractId: amuletRulesContractId || 'amulet-rules-singleton',
          choice: 'AmuletRules_Transfer',
          choiceArgument: {
            transfer: {
              sender: senderParty,
              provider: senderParty,
              inputs: (Array.isArray(amuletContractIds) ? amuletContractIds : []).map((cid) => ({
                tag: 'InputAmulet',
                value: String(cid),
              })),
              outputs: [
                {
                  receiver: receiverParty,
                  receiverFeeRatio: '0.0',
                  amount: amountDecimal,
                  lock: null,
                },
              ],
            },
            metadata: memoText ? { values: { 'superdex.memo': String(memoText) } } : null,
          },
        },
      },
    ],
  };
}

function verifyCantonTransactionTree({
  tree,
  expectedReceiverParty,
  minAmountAtomic,
  decimals = CANTON_DEFAULT_DECIMALS,
  expectedMemo = null,
  expectedSenderParty = null,
}) {
  if (!tree || typeof tree !== 'object') return null;
  const minAmt = typeof minAmountAtomic === 'bigint' ? minAmountAtomic : BigInt(minAmountAtomic || 0);
  const txid = String(tree.updateId || tree.transactionId || tree.commandId || '').trim();
  if (!txid) return null;

  const eventsMap = tree.eventsById || tree.events || {};
  const events = Array.isArray(eventsMap) ? eventsMap : Object.values(eventsMap);

  let matchedMemo = !expectedMemo;
  if (expectedMemo) {
    const cmdId = String(tree.commandId || '').trim();
    if (cmdId === String(expectedMemo).trim()) matchedMemo = true;
  }

  let totalDelivered = 0n;
  const ALLOWED_CHOICES = new Set(['AmuletRules_Transfer', 'Transfer', 'TransferFactory_Transfer']);
  for (const ev of events) {
    const exercised = ev?.ExercisedTreeEvent || ev?.exercised || null;
    if (exercised) {
      const choice = String(exercised.choice || '').trim();
      if (choice && !ALLOWED_CHOICES.has(choice)) continue;
      const arg = exercised.choiceArgument || exercised.argument || {};
      const memoVal = arg?.metadata?.values?.['superdex.memo'] || arg?.memo || arg?.reason || '';
      if (expectedMemo && String(memoVal).trim() === String(expectedMemo).trim()) {
        matchedMemo = true;
      }
      const outputs = arg?.transfer?.outputs;
      const sender = arg?.transfer?.sender || null;
      const feeRatioRaw = arg?.transfer?.outputs ? Number(arg?.receiverFeeRatio ?? 0) : 0;
      if (Array.isArray(outputs) && (!expectedSenderParty || sender === expectedSenderParty)) {
        for (const out of outputs) {
          if (out?.receiver !== expectedReceiverParty) continue;
          if (out?.lock !== undefined && out?.lock !== null) continue;
          const parsed = parseCantonDecimalToAtomic(out.amount, decimals);
          if (parsed !== null && parsed > 0n) {
            const effRatio = Number(out.receiverFeeRatio ?? feeRatioRaw ?? 0);
            const feeBps = Number.isFinite(effRatio) && effRatio > 0 && effRatio <= 1 ? BigInt(Math.round(effRatio * 10000)) : 0n;
            const net = parsed - (parsed * feeBps) / 10000n;
            if (net > 0n) totalDelivered += net;
          }
        }
      }
    }
    const created = ev?.CreatedTreeEvent || ev?.created || null;
    if (created && totalDelivered === 0n) {
      const tpl = String(created.templateId || '');
      const payload = created.createArgument || created.payload || {};
      if (tpl.includes(':Splice.Amulet:Amulet') && payload.owner === expectedReceiverParty && !payload.lock) {
        const amtStr = payload?.amount?.initialAmount ?? payload?.amount ?? null;
        const parsed = amtStr !== null ? parseCantonDecimalToAtomic(amtStr, decimals) : null;
        if (parsed !== null && parsed > 0n) totalDelivered += parsed;
      }
    }
  }

  if (!matchedMemo) return null;
  if (totalDelivered < minAmt) return null;
  return {
    verified: true,
    txid,
    vout: 0,
    amountAtomic: totalDelivered.toString(),
  };
}

module.exports = {
  CANTON_DEFAULT_DECIMALS,
  isValidCantonPartyId,
  formatCantonDecimal,
  parseCantonDecimalToAtomic,
  buildCantonTransferCommand,
  verifyCantonTransactionTree,
};
