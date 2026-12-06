const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const snarkjs = require("snarkjs");

const ROOT = path.resolve(__dirname, "..");
const CIRCUITS_DIR = path.join(ROOT, "circuits");
const BUILD_DIR = path.join(CIRCUITS_DIR, "build");
const DEPTHS = [10, 16, 20];

async function main() {
  fs.mkdirSync(BUILD_DIR, { recursive: true });

  const results = [];
  for (const depth of DEPTHS) {
    const name = `medauth_${depth}`;
    const src = path.join(CIRCUITS_DIR, `${name}.circom`);
    console.log(`[build_circuits] Compiling ${name}.circom ...`);
    const t0 = performance.now();
    execFileSync(
      "circom",
      [src, "--r1cs", "--wasm", "--sym", "-o", BUILD_DIR],
      { stdio: "inherit" }
    );
    const compileMs = Number((performance.now() - t0).toFixed(2));

    const r1csPath = path.join(BUILD_DIR, `${name}.r1cs`);
    const info = await snarkjs.r1cs.info(r1csPath);
    console.log(
      `[build_circuits] ${name}: constraints=${info.nConstraints}, wires=${info.nVars}, pubInputs=${info.nPubInputs}, pubOutputs=${info.nOutputs}, compileMs=${compileMs}`
    );
    results.push({
      depth,
      name,
      nConstraints: info.nConstraints,
      nVars: info.nVars,
      nPubInputs: info.nPubInputs,
      nOutputs: info.nOutputs,
      nPrvInputs: info.nPrvInputs,
      compileMs
    });
  }

  fs.writeFileSync(
    path.join(BUILD_DIR, "circuit_stats.json"),
    JSON.stringify(results, null, 2)
  );
  console.log("[build_circuits] Done.");
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
