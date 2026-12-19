'use strict';

const fs = require('fs');
const path = require('path');
const { createInitialState, processRound } = require('./core/superdex');
const { tallyObservations } = require('./bridge/npl-vote');
const { verifySealedCodeHash } = require('./bridge/mesh-bridge');

function writeJsonAtomic(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, filePath);
}

function loadStateOrInit(stateFile, config, initOpts) {
  if (stateFile && fs.existsSync(stateFile)) {
    return JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  }
  return createInitialState(config, initOpts);
}

/**
 * Crash-safe two-phase HotPocket round runner:
 *   1. Verify sealed app code hash (if configured).
 *   2. Load persisted consensus state + replay any uncommitted intents if crashed mid-round.
 *   3. Observe local L1 daemons & BFT-vote over private NPL (`tallyObservations`).
 *   4. Run pure deterministic `processRound(state, config, round)`.
 *   5. Persist post-round state + pending intents atomically BEFORE external signing/broadcast.
 *   6. Submit signed intents via bridge (FROST Taproot / MultiSign).
 *   7. Apply intent results (`applyIntentResults`) and persist finalized state atomically.
 */
async function executeRound({
  stateFile = null,
  pendingIntentsFile = null,
  srcDir = __dirname,
  bundleFile = null,
  config,
  initOpts = {},
  lclSeqNo,
  timestampMs,
  userInputs = [],
  nplObservationMessages = [],
  validUnlPubKeys = [],
  frostBlamedNodes = [],
  submitIntents = async () => [],
}) {
  verifySealedCodeHash(srcDir, config.expectedCodeHash || null, bundleFile);

  let state = loadStateOrInit(stateFile, config, initOpts);

  // Crash recovery: if a previous round crashed after saving state but before applying intent results
  if (pendingIntentsFile && fs.existsSync(pendingIntentsFile)) {
    const pending = JSON.parse(fs.readFileSync(pendingIntentsFile, 'utf8'));
    if (Array.isArray(pending.intents) && pending.intents.length > 0) {
      const recoveredResults = await submitIntents(pending.intents, state);
      const { applyIntentResults } = processRound(state, config, {
        lclSeqNo: state.lastRound,
        timestampMs: state.lastTimestampMs,
        observations: [],
        userInputs: [],
      });
      state = applyIntentResults(state, recoveredResults);
      if (stateFile) writeJsonAtomic(stateFile, state);
    }
    fs.unlinkSync(pendingIntentsFile);
  }

  const threshold = Number(config.quorumThreshold ?? 7);
  const { accepted: observations, rejected: rejectedObservations } = validUnlPubKeys.length > 0
    ? tallyObservations(nplObservationMessages, validUnlPubKeys, threshold)
    : { accepted: nplObservationMessages.flatMap((m) => m.observations || []), rejected: [] };

  const roundResult = processRound(state, config, {
    lclSeqNo,
    timestampMs,
    observations,
    userInputs,
    frostBlamedNodes,
  });

  // Phase 1 atomic commit: save state + pending intents BEFORE touching external chains
  if (stateFile) writeJsonAtomic(stateFile, roundResult.state);
  if (pendingIntentsFile && roundResult.intents.length > 0) {
    writeJsonAtomic(pendingIntentsFile, { lclSeqNo, intents: roundResult.intents });
  }

  // Phase 2: sign & submit outbound intents
  let intentResults = [];
  let finalState = roundResult.state;
  if (roundResult.intents.length > 0) {
    intentResults = await submitIntents(roundResult.intents, roundResult.state);
    finalState = roundResult.applyIntentResults(roundResult.state, intentResults);
    if (stateFile) writeJsonAtomic(stateFile, finalState);
    if (pendingIntentsFile && fs.existsSync(pendingIntentsFile)) {
      fs.unlinkSync(pendingIntentsFile);
    }
  }

  return {
    state: finalState,
    outputs: roundResult.outputs,
    intents: roundResult.intents,
    intentResults,
    rejectedObservations,
  };
}

module.exports = {
  writeJsonAtomic,
  loadStateOrInit,
  executeRound,
};
