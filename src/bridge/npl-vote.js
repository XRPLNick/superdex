'use strict';

const { canonicalStringify } = require('../core/superdex');

/**
 * BFT observation vote tally over HotPocket's private NPL channel.
 * Requires >= `threshold` distinct UNL peers voting byte-identical canonical
 * observations before any L1 deposit, confirmation height, or lease state
 * enters deterministic consensus state.
 */
function tallyObservations(nplMessages, validUnlPubKeys, threshold) {
  const validSet = validUnlPubKeys instanceof Set ? validUnlPubKeys : new Set(validUnlPubKeys);
  const votersByCanon = new Map();
  const valueByCanon = new Map();

  for (const msg of nplMessages || []) {
    if (!msg || !validSet.has(msg.senderPubKeyHex)) continue;
    const seenInMsg = new Set();
    for (const obs of msg.observations || []) {
      const canon = canonicalStringify(obs);
      if (seenInMsg.has(canon)) continue;
      seenInMsg.add(canon);
      if (!votersByCanon.has(canon)) {
        votersByCanon.set(canon, new Set());
        valueByCanon.set(canon, obs);
      }
      votersByCanon.get(canon).add(msg.senderPubKeyHex);
    }
  }

  const accepted = [];
  const rejected = [];
  const sortedKeys = [...votersByCanon.keys()].sort();
  for (const canon of sortedKeys) {
    const count = votersByCanon.get(canon).size;
    const obs = valueByCanon.get(canon);
    if (count >= threshold) {
      accepted.push(obs);
    } else {
      rejected.push({ obs, votes: count, threshold });
    }
  }

  return { accepted, rejected };
}

module.exports = {
  tallyObservations,
};
