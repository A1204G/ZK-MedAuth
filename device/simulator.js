const crypto = require("crypto");
const {
  packCapability,
  computeLeaf,
  PoseidonMerkleTree
} = require("./lib/merkle");
const { generateMedAuthProof } = require("./scripts/generate_proof");
const {
  generateEphemeralKeyPair,
  deriveSessionKey,
  computeKeyConfirmation,
  encryptTelemetry
} = require("../gateway/lib/session_crypto");

async function runSimulation({
  gatewayUrl = "http://127.0.0.1:3000",
  authorityToken = process.env.AUTHORITY_API_TOKEN || "change-me-local-authority-token",
  depth = 16,
  action = "1"
} = {}) {
  // Step 1: Device initialization & Merkle tree provisioning
  const s = BigInt("0x" + crypto.randomBytes(16).toString("hex"));
  const deviceType = 1n; // 1 = ECG Wearable
  const currentEpoch = Math.floor(Date.now() / 60000);
  const capability = packCapability(0b111, currentEpoch + 1000);
  const issuer = 42n;
  const fwHash = BigInt("0x" + crypto.createHash("sha256").update("ecg-fw-v2.1.0").digest("hex").slice(0, 30));

  const leaf = await computeLeaf(s, deviceType, capability, issuer);
  const activeTree = await PoseidonMerkleTree.create(depth);
  const leafIndex = activeTree.insert(leaf);

  const fwTree = await PoseidonMerkleTree.create(8);
  const fwIndex = fwTree.insert(fwHash);

  // Sync authority roots to gateway mirror (or on-chain Besu/Hardhat)
  const syncResp = await fetch(`${gatewayUrl}/api/authority/roots`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${authorityToken}`
    },
    body: JSON.stringify({
      authRoot: activeTree.root.toString(),
      activeRoot: activeTree.root.toString(),
      firmwareRoot: fwTree.root.toString(),
      event: "SimulatorEnroll"
    })
  });
  if (!syncResp.ok) throw new Error(`Root sync failed: ${syncResp.status}`);

  // Step 2: Request gateway challenge
  const chResp = await fetch(`${gatewayUrl}/api/challenge`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action })
  });
  const chData = await chResp.json();
  if (!chData.ok) throw new Error("Challenge failed: " + JSON.stringify(chData));
  const ch = chData.challenge;

  // Step 3: Generate Groth16 proof + ephemeral X25519 keypair
  const activeWitness = activeTree.getProof(leafIndex);
  const fwWitness = fwTree.getProof(fwIndex);
  const devEph = generateEphemeralKeyPair();

  const circuitInput = {
    s: s.toString(),
    device_type: deviceType.toString(),
    capability: capability.toString(),
    issuer: issuer.toString(),
    pathElements: activeWitness.pathElements,
    pathIndices: activeWitness.pathIndices,
    fwHash: fwHash.toString(),
    fwPathElements: fwWitness.pathElements,
    fwPathIndices: fwWitness.pathIndices,
    activeRoot: ch.activeRoot,
    fwRoot: ch.firmwareRoot,
    e: ch.epoch,
    d: ch.domain,
    n: ch.nonce,
    a: ch.action,
    fwCheckEnabled: ch.requireFirmware ? "1" : "0"
  };

  const { proof, publicSignals, proveMs, parsed } = await generateMedAuthProof(circuitInput, depth);
  console.log(`[device] Groth16 proof generated in ${proveMs} ms (P_e=${parsed.P_e.slice(0, 14)}...)`);

  // Steps 4-6: Submit proof to gateway
  const authResp = await fetch(`${gatewayUrl}/api/authenticate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      nonce: ch.nonce,
      proof,
      publicSignals,
      devEphPub: devEph.publicKeyDerBase64,
      depth
    })
  });
  const authData = await authResp.json();
  if (!authData.ok) throw new Error("Authentication rejected: " + JSON.stringify(authData));

  // Verify gateway key confirmation bound to T and nonce
  const sessionKey = deriveSessionKey(devEph.privateKey, ch.gwEphPub, {
    T: parsed.T,
    n: ch.nonce,
    d: ch.domain,
    a: ch.action
  });
  const expectedConfirm = computeKeyConfirmation(sessionKey, parsed.T, ch.nonce);
  if (authData.keyConfirm !== expectedConfirm) {
    throw new Error("Key confirmation mismatch (MITM detected)!");
  }

  // Step 7: Transmit AES-256-GCM encrypted telemetry
  const aad = `${parsed.T}:${ch.domain}:${ch.action}`;
  const frame = encryptTelemetry(sessionKey, {
    deviceType: "ECG-Wearable",
    bpm: 74,
    spo2: 98,
    ts: Date.now()
  }, aad);

  const telResp = await fetch(`${gatewayUrl}/api/telemetry`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sessionId: authData.sessionId, frame })
  });
  const telData = await telResp.json();
  console.log(`[device] Encrypted telemetry acknowledged (verifyMs=${authData.verifyMs} ms, rate=${authData.rateCount}/${authData.maxRatePerEpoch}):`, telData.telemetry);
}

if (require.main === module) {
  runSimulation()
    .then(() => process.exit(0))
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}

module.exports = { runSimulation };
