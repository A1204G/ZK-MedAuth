const fs = require("fs");
const path = require("path");
const snarkjs = require("snarkjs");

const ROOT = path.resolve(__dirname, "../..");
const BUILD_DIR = path.join(ROOT, "circuits", "build");

function getCircuitArtifacts(depth = 16) {
  const name = `medauth_${depth}`;
  const wasmPath = path.join(BUILD_DIR, `${name}_js`, `${name}.wasm`);
  const zkeyPath = path.join(BUILD_DIR, `${name}.zkey`);
  const vkeyPath = path.join(BUILD_DIR, `${name}_vkey.json`);
  if (!fs.existsSync(wasmPath) || !fs.existsSync(zkeyPath)) {
    throw new Error(
      `Missing compiled artifacts for depth=${depth}. Run 'npm run circuits:all' first.`
    );
  }
  return { wasmPath, zkeyPath, vkeyPath };
}

/**
 * Generates a Groth16 proof for ZK-MedAuth.
 * Public signal order in Circom 2.1.6:
 *   [0]: P_e (output)
 *   [1]: T   (output)
 *   [2]: activeRoot
 *   [3]: fwRoot
 *   [4]: e
 *   [5]: d
 *   [6]: n
 *   [7]: a
 *   [8]: fwCheckEnabled
 */
async function generateMedAuthProof(input, depth = 16) {
  const { wasmPath, zkeyPath } = getCircuitArtifacts(depth);
  const t0 = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    input,
    wasmPath,
    zkeyPath
  );
  const proveMs = Number((performance.now() - t0).toFixed(2));
  return {
    proof,
    publicSignals,
    proveMs,
    parsed: {
      P_e: publicSignals[0],
      T: publicSignals[1],
      activeRoot: publicSignals[2],
      fwRoot: publicSignals[3],
      e: publicSignals[4],
      d: publicSignals[5],
      n: publicSignals[6],
      a: publicSignals[7],
      fwCheckEnabled: publicSignals[8]
    }
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const inputFile = args[0];
  const depth = Number(args[1] || 16);
  const outFile = args[2];
  if (!inputFile) {
    console.error("Usage: node device/scripts/generate_proof.js <input.json> [depth] [out.json]");
    process.exit(1);
  }
  const input = JSON.parse(fs.readFileSync(inputFile, "utf8"));
  generateMedAuthProof(input, depth)
    .then((res) => {
      const payload = JSON.stringify({ proof: res.proof, publicSignals: res.publicSignals, proveMs: res.proveMs }, null, 2);
      if (outFile) fs.writeFileSync(outFile, payload);
      else console.log(payload);
      process.exit(0);
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}

module.exports = {
  getCircuitArtifacts,
  generateMedAuthProof
};
