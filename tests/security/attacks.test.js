const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const {
  packCapability,
  computeLeaf,
  computePseudonym,
  PoseidonMerkleTree
} = require("../../device/lib/merkle");
const { generateMedAuthProof } = require("../../device/scripts/generate_proof");
const { verifyMedAuthSubmission } = require("../../gateway/scripts/verify_proof");
const { ChainRegistryClient } = require("../../gateway/lib/chain");
const {
  generateEphemeralKeyPair,
  deriveSessionKey,
  computeKeyConfirmation,
  encryptTelemetry,
  decryptTelemetry
} = require("../../gateway/lib/session_crypto");

const DEPTH = 10; // Fast depth for full cryptographic attack suite; depths 10/16/20 also benchmarked

async function setupFixture() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zk-medauth-test-"));
  const chain = new ChainRegistryClient({ stateFile: path.join(tmpDir, "chain.json") });

  const s = 9876543210123456789n;
  const deviceType = 1n; // ECG Wearable
  const currentEpoch = 1000;
  const capability = packCapability(0b0111, currentEpoch + 50); // bits 0,1,2 allowed; expires at epoch 1050
  const issuer = 77n;
  const fwHash = 555555555555n;

  const activeTree = await PoseidonMerkleTree.create(DEPTH);
  const leaf = await computeLeaf(s, deviceType, capability, issuer);
  const leafIdx = activeTree.insert(leaf);
  // Insert a second unrelated device so tree has multiple leaves
  await activeTree.insert(await computeLeaf(111111n, 2n, packCapability(0b0001, 2000), 77n));

  const fwTree = await PoseidonMerkleTree.create(8);
  const fwIdx = fwTree.insert(fwHash);

  await chain.syncLocalRoots({
    authRoot: activeTree.root.toString(),
    activeRoot: activeTree.root.toString(),
    firmwareRoot: fwTree.root.toString(),
    event: "TestSetup"
  });

  const seenTags = new Map();
  const antiReplayStore = {
    has: (t) => seenTags.has(String(t)),
    add: (t, ep) => seenTags.set(String(t), ep)
  };
  const rateLimiter = new Map();

  function buildInput({
    secret = s,
    cap = capability,
    epoch = currentEpoch,
    domain = "1001",
    nonce = BigInt("0x" + crypto.randomBytes(16).toString("hex")).toString(),
    action = "1",
    activeWitness = activeTree.getProof(leafIdx),
    activeRootOverride,
    fwHashVal = fwHash,
    fwWitness = fwTree.getProof(fwIdx),
    fwRootOverride,
    fwCheckEnabled = "1"
  } = {}) {
    return {
      s: secret.toString(),
      device_type: deviceType.toString(),
      capability: cap.toString(),
      issuer: issuer.toString(),
      pathElements: activeWitness.pathElements,
      pathIndices: activeWitness.pathIndices,
      fwHash: fwHashVal.toString(),
      fwPathElements: fwWitness.pathElements,
      fwPathIndices: fwWitness.pathIndices,
      activeRoot: activeRootOverride ?? activeWitness.root,
      fwRoot: fwRootOverride ?? fwWitness.root,
      e: String(epoch),
      d: String(domain),
      n: String(nonce),
      a: String(action),
      fwCheckEnabled
    };
  }

  return {
    tmpDir,
    chain,
    s,
    deviceType,
    currentEpoch,
    capability,
    issuer,
    fwHash,
    activeTree,
    leafIdx,
    fwTree,
    fwIdx,
    antiReplayStore,
    rateLimiter,
    buildInput
  };
}

test("Positive 7-step end-to-end flow + ECDH + AES-256-GCM telemetry + cross-epoch/domain unlinkability", async () => {
  const f = await setupFixture();
  const nonce = "123456789012345";
  const input = f.buildInput({ nonce, epoch: f.currentEpoch, domain: "1001", action: "1" });
  const { proof, publicSignals, parsed } = await generateMedAuthProof(input, DEPTH);

  const onChainRoots = await f.chain.getLatestRoots();
  const policy = await f.chain.getPolicy("1");
  const res = await verifyMedAuthSubmission({
    proof,
    publicSignals,
    challenge: { nonce, action: "1" },
    onChainRoots,
    policy,
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "1001",
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });

  assert.equal(res.ok, true);

  // Step 7: ECDH session bound to T and nonce
  const gwEph = generateEphemeralKeyPair();
  const devEph = generateEphemeralKeyPair();
  const gwKey = deriveSessionKey(gwEph.privateKey, devEph.publicKeyDerBase64, {
    T: parsed.T, n: nonce, d: "1001", a: "1"
  });
  const devKey = deriveSessionKey(devEph.privateKey, gwEph.publicKeyDerBase64, {
    T: parsed.T, n: nonce, d: "1001", a: "1"
  });
  assert.equal(
    computeKeyConfirmation(gwKey, parsed.T, nonce),
    computeKeyConfirmation(devKey, parsed.T, nonce)
  );
  const aad = `${parsed.T}:1001:1`;
  const enc = encryptTelemetry(devKey, { bpm: 72, spo2: 99 }, aad);
  const dec = decryptTelemetry(gwKey, enc, aad);
  assert.equal(dec.bpm, 72);

  // Unlinkability: pseudonym changes across epochs and across domains
  const pEpochNext = await computePseudonym(f.s, f.currentEpoch + 1, 1001n);
  const pDomainOther = await computePseudonym(f.s, f.currentEpoch, 2002n);
  assert.notEqual(parsed.P_e, pEpochNext.toString());
  assert.notEqual(parsed.P_e, pDomainOther.toString());
});

test("Attack 1: Wrong secret s' is rejected in-circuit", async () => {
  const f = await setupFixture();
  const badInput = f.buildInput({ secret: 999999999n });
  await assert.rejects(() => generateMedAuthProof(badInput, DEPTH));
});

test("Attack 2: Fake Merkle path is rejected in-circuit", async () => {
  const f = await setupFixture();
  const witness = f.activeTree.getProof(f.leafIdx);
  witness.pathElements[0] = "1234567890123"; // Tampered sibling
  const badInput = f.buildInput({ activeWitness: witness });
  await assert.rejects(() => generateMedAuthProof(badInput, DEPTH));
});

test("Attack 3: Revoked device is rejected via on-chain R_active mismatch", async () => {
  const f = await setupFixture();
  // Device generates proof using stale pre-revocation witness
  const staleInput = f.buildInput({ nonce: "555001" });
  const { proof, publicSignals } = await generateMedAuthProof(staleInput, DEPTH);

  // Authority revokes device in tree and updates on-chain R_active
  f.activeTree.revoke(f.leafIdx);
  await f.chain.syncLocalRoots({
    activeRoot: f.activeTree.root.toString(),
    event: "DeviceRevoked"
  });

  const res = await verifyMedAuthSubmission({
    proof,
    publicSignals,
    challenge: { nonce: "555001", action: "1" },
    onChainRoots: await f.chain.getLatestRoots(),
    policy: await f.chain.getPolicy("1"),
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "1001",
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });

  assert.equal(res.ok, false);
  assert.equal(res.code, "REVOKED_OR_STALE_ROOT");
});

test("Attack 4: Expired credentials rejected (in-circuit expiry & gateway stale epoch)", async () => {
  const f = await setupFixture();
  // 4a: In-circuit expiry (validUntilEpoch = 1050, try epoch = 1051)
  const expiredCredInput = f.buildInput({ epoch: 1051 });
  await assert.rejects(() => generateMedAuthProof(expiredCredInput, DEPTH));

  // 4b: Stale proof epoch outside gateway tolerance window
  const oldEpochInput = f.buildInput({ epoch: f.currentEpoch - 5, nonce: "555002" });
  const { proof, publicSignals } = await generateMedAuthProof(oldEpochInput, DEPTH);
  const res = await verifyMedAuthSubmission({
    proof,
    publicSignals,
    challenge: { nonce: "555002", action: "1" },
    onChainRoots: await f.chain.getLatestRoots(),
    policy: await f.chain.getPolicy("1"),
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "1001",
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "EPOCH_EXPIRED");
});

test("Attack 5: Replayed proof (duplicate session tag T) is rejected", async () => {
  const f = await setupFixture();
  const nonce = "555003";
  const input = f.buildInput({ nonce });
  const { proof, publicSignals } = await generateMedAuthProof(input, DEPTH);
  const onChainRoots = await f.chain.getLatestRoots();
  const policy = await f.chain.getPolicy("1");

  const first = await verifyMedAuthSubmission({
    proof, publicSignals,
    challenge: { nonce, action: "1" },
    onChainRoots, policy,
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "1001",
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });
  assert.equal(first.ok, true);

  const replay = await verifyMedAuthSubmission({
    proof, publicSignals,
    challenge: { nonce, action: "1" },
    onChainRoots, policy,
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "1001",
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });
  assert.equal(replay.ok, false);
  assert.equal(replay.code, "REPLAY_DETECTED");
});

test("Attack 6: Modified nonce/action & unauthorized capability bit are rejected", async () => {
  const f = await setupFixture();
  // 6a: Unauthorized capability bit (device has 0b0111, tries action 0b1000 = 8)
  const badCapInput = f.buildInput({ action: "8" });
  await assert.rejects(() => generateMedAuthProof(badCapInput, DEPTH));

  // 6b: Tampered public signal nonce after proving
  const input = f.buildInput({ nonce: "555004", action: "1" });
  const { proof, publicSignals } = await generateMedAuthProof(input, DEPTH);
  const tamperedSignals = [...publicSignals];
  tamperedSignals[6] = "999999"; // tamper n
  const resNonce = await verifyMedAuthSubmission({
    proof,
    publicSignals: tamperedSignals,
    challenge: { nonce: "999999", action: "1" },
    onChainRoots: await f.chain.getLatestRoots(),
    policy: await f.chain.getPolicy("1"),
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "1001",
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });
  assert.equal(resNonce.ok, false);
  assert.equal(resNonce.code, "INVALID_ZKP");

  // 6c: Proof bound to action=1 submitted to challenge expecting action=2
  const resAction = await verifyMedAuthSubmission({
    proof,
    publicSignals,
    challenge: { nonce: "555004", action: "2" },
    onChainRoots: await f.chain.getLatestRoots(),
    policy: await f.chain.getPolicy("2"),
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "1001",
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });
  assert.equal(resAction.ok, false);
  assert.equal(resAction.code, "ACTION_MISMATCH");
});

test("Attack 7: Wrong domain proof is rejected", async () => {
  const f = await setupFixture();
  const input = f.buildInput({ nonce: "555005", domain: "1001" });
  const { proof, publicSignals } = await generateMedAuthProof(input, DEPTH);

  const res = await verifyMedAuthSubmission({
    proof,
    publicSignals,
    challenge: { nonce: "555005", action: "1" },
    onChainRoots: await f.chain.getLatestRoots(),
    policy: await f.chain.getPolicy("1"),
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "2002", // Different hospital domain
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "WRONG_DOMAIN");
});

test("Attack 8: Unapproved firmware is rejected (in-circuit & gateway R_fw check)", async () => {
  const f = await setupFixture();
  // 8a: Unapproved firmware hash fails in-circuit Merkle inclusion against R_fw
  const badFwInput = f.buildInput({ fwHashVal: 666666666666n });
  await assert.rejects(() => generateMedAuthProof(badFwInput, DEPTH));

  // 8b: Firmware proof disabled while policy.requireFirmware == true
  const disabledFwInput = f.buildInput({ nonce: "555006", fwCheckEnabled: "0" });
  const { proof, publicSignals } = await generateMedAuthProof(disabledFwInput, DEPTH);
  const res = await verifyMedAuthSubmission({
    proof,
    publicSignals,
    challenge: { nonce: "555006", action: "1" },
    onChainRoots: await f.chain.getLatestRoots(),
    policy: await f.chain.getPolicy("1"),
    antiReplayStore: f.antiReplayStore,
    rateLimiter: f.rateLimiter,
    gatewayDomain: "1001",
    currentEpoch: f.currentEpoch,
    epochTolerance: 1,
    depth: DEPTH
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "FW_CHECK_DISABLED");
});

test("Epoch accountability: P_e rate limit blocks excess authentications within one epoch", async () => {
  const f = await setupFixture();
  const onChainRoots = await f.chain.getLatestRoots();
  // Policy with maxRatePerEpoch = 2
  const tightPolicy = { allowed: true, maxRatePerEpoch: 2, requireFirmware: true };

  for (let i = 1; i <= 3; i++) {
    const nonce = String(777000 + i);
    const input = f.buildInput({ nonce });
    const { proof, publicSignals } = await generateMedAuthProof(input, DEPTH);
    const res = await verifyMedAuthSubmission({
      proof,
      publicSignals,
      challenge: { nonce, action: "1" },
      onChainRoots,
      policy: tightPolicy,
      antiReplayStore: f.antiReplayStore,
      rateLimiter: f.rateLimiter,
      gatewayDomain: "1001",
      currentEpoch: f.currentEpoch,
      epochTolerance: 1,
      depth: DEPTH
    });
    if (i <= 2) assert.equal(res.ok, true);
    else {
      assert.equal(res.ok, false);
      assert.equal(res.code, "RATE_LIMIT_EXCEEDED");
    }
  }
});

test.after(async () => {
  if (globalThis.curve_bn128) {
    await globalThis.curve_bn128.terminate();
  }
});
