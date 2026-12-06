const fs = require("fs");
const path = require("path");
const snarkjs = require("snarkjs");

const ROOT = path.resolve(__dirname, "../..");
const BUILD_DIR = path.join(ROOT, "circuits", "build");
const vkeyCache = new Map();

function loadVKey(depth = 16) {
  if (!vkeyCache.has(depth)) {
    const vkeyPath = path.join(BUILD_DIR, `medauth_${depth}_vkey.json`);
    if (!fs.existsSync(vkeyPath)) {
      throw new Error(`Missing verification key: ${vkeyPath}. Run 'npm run circuits:all'.`);
    }
    vkeyCache.set(depth, JSON.parse(fs.readFileSync(vkeyPath, "utf8")));
  }
  return vkeyCache.get(depth);
}

function parsePublicSignals(publicSignals) {
  if (!Array.isArray(publicSignals) || publicSignals.length !== 9) {
    throw new Error("Expected 9 publicSignals [P_e, T, activeRoot, fwRoot, e, d, n, a, fwCheckEnabled]");
  }
  return {
    P_e: String(publicSignals[0]),
    T: String(publicSignals[1]),
    activeRoot: String(publicSignals[2]),
    fwRoot: String(publicSignals[3]),
    e: String(publicSignals[4]),
    d: String(publicSignals[5]),
    n: String(publicSignals[6]),
    a: String(publicSignals[7]),
    fwCheckEnabled: String(publicSignals[8])
  };
}

/**
 * Verifies a ZK-MedAuth Groth16 submission + protocol invariants:
 * - Off-chain Groth16 verification against vkey.json
 * - Challenge nonce freshness & single-use binding
 * - Gateway domain binding
 * - Action policy authorization
 * - Epoch window tolerance
 * - On-chain R_active and R_fw root equality
 * - Session tag T anti-replay
 * - Epoch-scoped pseudonym P_e rate limiting
 */
async function verifyMedAuthSubmission({
  proof,
  publicSignals,
  challenge,
  onChainRoots,
  policy,
  antiReplayStore,
  rateLimiter,
  gatewayDomain,
  currentEpoch,
  epochTolerance = 1,
  depth = 16
}) {
  if (!proof || typeof proof !== "object") {
    return { ok: false, code: "INVALID_PROOF_FORMAT", reason: "Missing Groth16 proof object." };
  }

  let signals;
  try {
    signals = parsePublicSignals(publicSignals);
  } catch (err) {
    return { ok: false, code: "INVALID_PUBLIC_SIGNALS", reason: err.message };
  }

  // 1. Fresh challenge nonce check
  if (!challenge || signals.n !== String(challenge.nonce)) {
    return { ok: false, code: "NONCE_MISMATCH", reason: "Proof nonce does not match active gateway challenge." };
  }

  // 2. Domain check
  if (signals.d !== String(gatewayDomain)) {
    return { ok: false, code: "WRONG_DOMAIN", reason: `Proof domain (${signals.d}) does not match gateway domain (${gatewayDomain}).` };
  }

  // 3. Action check & policy authorization
  if (signals.a !== String(challenge.action) || BigInt(signals.a) === 0n) {
    return { ok: false, code: "ACTION_MISMATCH", reason: "Proof action does not match challenged action." };
  }
  if (!policy || !policy.allowed) {
    return { ok: false, code: "POLICY_DENIED", reason: `Action ${signals.a} is not permitted by on-chain policy.` };
  }

  // 4. Epoch freshness check (stale/expired proof rejection)
  const proofEpoch = Number(signals.e);
  if (!Number.isFinite(proofEpoch) || Math.abs(proofEpoch - Number(currentEpoch)) > epochTolerance) {
    return {
      ok: false,
      code: "EPOCH_EXPIRED",
      reason: `Proof epoch ${signals.e} outside allowed window [${currentEpoch - epochTolerance}, ${currentEpoch + epochTolerance}].`
    };
  }

  // 5. On-chain active Merkle root check (revocation enforcement)
  if (BigInt(signals.activeRoot) !== BigInt(onChainRoots.activeRoot)) {
    return {
      ok: false,
      code: "REVOKED_OR_STALE_ROOT",
      reason: "Proof activeRoot does not match latest on-chain R_active (device revoked or witness stale)."
    };
  }

  // 6. Firmware compliance root check
  if (policy.requireFirmware) {
    if (signals.fwCheckEnabled !== "1") {
      return { ok: false, code: "FW_CHECK_DISABLED", reason: "Policy requires firmware compliance proof." };
    }
    if (BigInt(signals.fwRoot) !== BigInt(onChainRoots.firmwareRoot)) {
      return { ok: false, code: "UNAPPROVED_FIRMWARE_ROOT", reason: "Proof fwRoot does not match on-chain R_fw." };
    }
  }

  // 7. Anti-replay session tag T check
  if (antiReplayStore.has(signals.T)) {
    return { ok: false, code: "REPLAY_DETECTED", reason: "Session tag T has already been used." };
  }

  // 8. Groth16 cryptographic verification
  const vkey = loadVKey(depth);
  const t0 = performance.now();
  let grothValid = false;
  try {
    grothValid = await snarkjs.groth16.verify(vkey, publicSignals, proof);
  } catch (err) {
    return { ok: false, code: "VERIFIER_ERROR", reason: err.message };
  }
  const verifyMs = Number((performance.now() - t0).toFixed(2));
  if (!grothValid) {
    return { ok: false, code: "INVALID_ZKP", reason: "Groth16 proof verification failed.", verifyMs };
  }

  // 9. Per-epoch pseudonym rate limit via P_e
  const rateKey = `${signals.e}:${signals.P_e}`;
  const currentCount = rateLimiter.get(rateKey) || 0;
  if (currentCount >= policy.maxRatePerEpoch) {
    return {
      ok: false,
      code: "RATE_LIMIT_EXCEEDED",
      reason: `Pseudonym P_e exceeded maxRatePerEpoch (${policy.maxRatePerEpoch}) in epoch ${signals.e}.`,
      verifyMs
    };
  }

  // Commit anti-replay tag T and increment P_e epoch usage
  antiReplayStore.add(signals.T, proofEpoch);
  rateLimiter.set(rateKey, currentCount + 1);

  return {
    ok: true,
    verifyMs,
    ...signals,
    rateCount: currentCount + 1,
    maxRatePerEpoch: policy.maxRatePerEpoch
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const proofFile = args[0];
  const depth = Number(args[1] || 16);
  if (!proofFile) {
    console.error("Usage: node gateway/scripts/verify_proof.js <proof-bundle.json> [depth]");
    process.exit(1);
  }
  const bundle = JSON.parse(fs.readFileSync(proofFile, "utf8"));
  const vkey = loadVKey(depth);
  const t0 = performance.now();
  snarkjs.groth16
    .verify(vkey, bundle.publicSignals, bundle.proof)
    .then((valid) => {
      const verifyMs = Number((performance.now() - t0).toFixed(2));
      console.log(JSON.stringify({ valid, verifyMs, signals: parsePublicSignals(bundle.publicSignals) }, null, 2));
      process.exit(valid ? 0 : 1);
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}

module.exports = {
  loadVKey,
  parsePublicSignals,
  verifyMedAuthSubmission
};
