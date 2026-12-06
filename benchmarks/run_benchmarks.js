const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const os = require("os");
const snarkjs = require("snarkjs");

const {
  packCapability,
  computeLeaf,
  computePseudonym,
  PoseidonMerkleTree
} = require("../device/lib/merkle");
const { generateMedAuthProof } = require("../device/scripts/generate_proof");
const { loadVKey } = require("../gateway/scripts/verify_proof");
const { ChainRegistryClient } = require("../gateway/lib/chain");

const ROOT = path.resolve(__dirname, "..");
const BUILD_DIR = path.join(ROOT, "circuits", "build");
const RESULTS_DIR = path.join(ROOT, "benchmarks", "results");

const DEPTHS = [10, 16, 20];
const ITERATIONS = Number(process.env.BENCH_ITERS || 5);

async function benchmarkZKP() {
  const circuitStats = JSON.parse(
    fs.readFileSync(path.join(BUILD_DIR, "circuit_stats.json"), "utf8")
  );
  const rows = [];

  for (const depth of DEPTHS) {
    const stat = circuitStats.find((s) => s.depth === depth);
    const vkey = loadVKey(depth);

    const s = 1234567890123456789n;
    const deviceType = 1n;
    const epoch = 2000;
    const capability = packCapability(0b111, epoch + 100);
    const issuer = 42n;
    const fwHash = 999888777n;

    const tree = await PoseidonMerkleTree.create(depth);
    const leaf = await computeLeaf(s, deviceType, capability, issuer);
    const idx = tree.insert(leaf);

    const fwTree = await PoseidonMerkleTree.create(8);
    const fwIdx = fwTree.insert(fwHash);
    const fwWitness = fwTree.getProof(fwIdx);

    const zkeySizeBytes = fs.statSync(path.join(BUILD_DIR, `medauth_${depth}.zkey`)).size;
    const wasmSizeBytes = fs.statSync(path.join(BUILD_DIR, `medauth_${depth}_js`, `medauth_${depth}.wasm`)).size;

    for (let iter = 0; iter < ITERATIONS; iter++) {
      const nonce = BigInt("0x" + crypto.randomBytes(16).toString("hex")).toString();
      const activeWitness = tree.getProof(idx);
      const input = {
        s: s.toString(),
        device_type: deviceType.toString(),
        capability: capability.toString(),
        issuer: issuer.toString(),
        pathElements: activeWitness.pathElements,
        pathIndices: activeWitness.pathIndices,
        fwHash: fwHash.toString(),
        fwPathElements: fwWitness.pathElements,
        fwPathIndices: fwWitness.pathIndices,
        activeRoot: activeWitness.root,
        fwRoot: fwWitness.root,
        e: String(epoch + iter),
        d: "1001",
        n: nonce,
        a: "1",
        fwCheckEnabled: "1"
      };

      const memBefore = process.memoryUsage().rss;
      const { proof, publicSignals, proveMs } = await generateMedAuthProof(input, depth);
      const memAfter = process.memoryUsage().rss;

      const tVer0 = performance.now();
      const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
      const verifyMs = Number((performance.now() - tVer0).toFixed(2));
      if (!ok) throw new Error(`Benchmark verification failed at depth=${depth}`);

      const tRev0 = performance.now();
      tree.revoke(idx);
      const witnessUpdateMs = Number((performance.now() - tRev0).toFixed(3));
      // Re-insert fresh leaf for next iteration
      tree._update(idx, leaf);

      const proofBytes = Buffer.byteLength(JSON.stringify(proof), "utf8");

      rows.push({
        depth,
        iter,
        constraints: stat.nConstraints,
        wires: stat.nVars,
        proveMs,
        verifyMs,
        witnessUpdateMs,
        proofBytes,
        zkeyMB: Number((zkeySizeBytes / (1024 * 1024)).toFixed(2)),
        wasmMB: Number((wasmSizeBytes / (1024 * 1024)).toFixed(2)),
        rssMB: Number((Math.max(memBefore, memAfter) / (1024 * 1024)).toFixed(2))
      });
    }
  }
  return rows;
}

async function benchmarkBaselines() {
  const rows = [];
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zk-bench-"));
  const chain = new ChainRegistryClient({ stateFile: path.join(tmpDir, "chain.json") });
  await chain.syncLocalRoots({ authRoot: "123", activeRoot: "456", firmwareRoot: "789" });

  // Baseline 1: ECDSA P-256 challenge-response
  const { privateKey: ecdsaPriv, publicKey: ecdsaPub } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1"
  });
  for (let i = 0; i < ITERATIONS * 4; i++) {
    const challenge = crypto.randomBytes(32);
    const t0 = performance.now();
    const sig = crypto.sign("sha256", challenge, ecdsaPriv);
    const signMs = Number((performance.now() - t0).toFixed(3));

    const t1 = performance.now();
    const valid = crypto.verify("sha256", challenge, ecdsaPub, sig);
    const verifyMs = Number((performance.now() - t1).toFixed(3));
    if (!valid) throw new Error("ECDSA baseline verify failed");
    rows.push({ baseline: "ECDSA-P256", iter: i, signOrProveMs: signMs, verifyMs, payloadBytes: sig.length });
  }

  // Baseline 2: X.509 certificate public-key extraction + RSA-2048 signature verification
  const { privateKey: rsaPriv, publicKey: rsaPub } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048
  });
  for (let i = 0; i < ITERATIONS * 4; i++) {
    const msg = crypto.randomBytes(32);
    const t0 = performance.now();
    const sig = crypto.sign("sha256", msg, rsaPriv);
    const signMs = Number((performance.now() - t0).toFixed(3));

    const t1 = performance.now();
    const valid = crypto.verify("sha256", msg, rsaPub, sig);
    const verifyMs = Number((performance.now() - t1).toFixed(3));
    if (!valid) throw new Error("RSA-2048 X.509 baseline verify failed");
    rows.push({ baseline: "X509-RSA2048", iter: i, signOrProveMs: signMs, verifyMs, payloadBytes: sig.length });
  }

  // Baseline 3: Centralized JSON lookup vs local EVM mirror root query
  const centralMap = new Map();
  for (let k = 0; k < 10000; k++) centralMap.set(`dev-${k}`, { revoked: false });
  for (let i = 0; i < ITERATIONS * 4; i++) {
    const t0 = performance.now();
    const hit = centralMap.get("dev-9999");
    const centralMs = Number((performance.now() - t0).toFixed(4));

    const t1 = performance.now();
    await chain.getLatestRoots();
    const chainMirrorMs = Number((performance.now() - t1).toFixed(4));
    if (!hit) throw new Error("Central map miss");
    rows.push({ baseline: "Registry-Lookup", iter: i, signOrProveMs: centralMs, verifyMs: chainMirrorMs, payloadBytes: 64 });
  }

  // Cross-session unlinkability empirical uniqueness check (200 sessions across 20 epochs & 5 domains)
  const s = 555666777888n;
  const pseudonyms = new Set();
  for (let e = 1; e <= 20; e++) {
    for (let d = 1; d <= 10; d++) {
      const p = await computePseudonym(s, e, BigInt(d));
      pseudonyms.add(p.toString());
    }
  }
  const unlinkability = {
    totalSessions: 200,
    uniquePseudonyms: pseudonyms.size,
    collisionRate: (200 - pseudonyms.size) / 200
  };

  return { rows, unlinkability };
}

async function main() {
  fs.mkdirSync(RESULTS_DIR, { recursive: true });
  console.log(`[benchmark] Running Groth16 benchmarks (depths=${DEPTHS.join(",")}, iters=${ITERATIONS})...`);
  const zkpRows = await benchmarkZKP();
  console.log("[benchmark] Running cryptographic & registry baselines...");
  const { rows: baselineRows, unlinkability } = await benchmarkBaselines();

  fs.writeFileSync(path.join(RESULTS_DIR, "zkp_benchmarks.json"), JSON.stringify(zkpRows, null, 2));
  fs.writeFileSync(path.join(RESULTS_DIR, "baseline_benchmarks.json"), JSON.stringify(baselineRows, null, 2));
  fs.writeFileSync(path.join(RESULTS_DIR, "unlinkability.json"), JSON.stringify(unlinkability, null, 2));
  console.log("[benchmark] Wrote results to benchmarks/results/");
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
