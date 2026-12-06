const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const snarkjs = require("snarkjs");

const ROOT = path.resolve(__dirname, "..");
const BUILD_DIR = path.join(ROOT, "circuits", "build");
const DEPTHS = [10, 16, 20];
const PTAU_POWER = 15; // 2^15 = 32,768 constraints max (medauth_20 has 16,793)

async function main() {
  fs.mkdirSync(BUILD_DIR, { recursive: true });

  const statsPath = path.join(BUILD_DIR, "circuit_stats.json");
  if (!fs.existsSync(statsPath)) {
    throw new Error("Run scripts/build_circuits.js before scripts/setup_zkp.js");
  }
  const stats = JSON.parse(fs.readFileSync(statsPath, "utf8"));
  const maxConstraints = Math.max(...stats.map((s) => s.nConstraints));
  const maxAllowed = 1 << PTAU_POWER;
  if (maxConstraints >= maxAllowed) {
    throw new Error(
      `Max circuit constraints (${maxConstraints}) exceeds PTAU 2^${PTAU_POWER} (${maxAllowed}). Increase PTAU_POWER.`
    );
  }

  const ptau0 = path.join(BUILD_DIR, `pot${PTAU_POWER}_0000.ptau`);
  const ptau1 = path.join(BUILD_DIR, `pot${PTAU_POWER}_0001.ptau`);
  const ptauFinal = path.join(BUILD_DIR, `pot${PTAU_POWER}_final.ptau`);

  if (!fs.existsSync(ptauFinal)) {
    console.log(`[setup_zkp] Generating Powers of Tau (bn128, power=${PTAU_POWER}, maxConstraints=${maxAllowed})...`);
    const curve = await snarkjs.curves.getCurveFromName("bn128");
    await snarkjs.powersOfTau.newAccumulator(
      curve,
      PTAU_POWER,
      ptau0
    );
    const ptauEntropy = crypto.randomBytes(32).toString("hex");
    await snarkjs.powersOfTau.contribute(
      ptau0,
      ptau1,
      "ZK-MedAuth Research Contributor 1",
      ptauEntropy
    );
    await snarkjs.powersOfTau.preparePhase2(ptau1, ptauFinal);
    fs.rmSync(ptau0, { force: true });
    fs.rmSync(ptau1, { force: true });
  } else {
    console.log(`[setup_zkp] Reusing existing ${path.basename(ptauFinal)}`);
  }

  for (const depth of DEPTHS) {
    const name = `medauth_${depth}`;
    const r1csPath = path.join(BUILD_DIR, `${name}.r1cs`);
    const zkey0 = path.join(BUILD_DIR, `${name}_0000.zkey`);
    const zkeyFinal = path.join(BUILD_DIR, `${name}.zkey`);
    const vkeyPath = path.join(BUILD_DIR, `${name}_vkey.json`);

    console.log(`[setup_zkp] Phase-2 Groth16 setup for ${name} ...`);
    await snarkjs.zKey.newZKey(r1csPath, ptauFinal, zkey0);
    const phase2Entropy = crypto.randomBytes(32).toString("hex");
    await snarkjs.zKey.contribute(
      zkey0,
      zkeyFinal,
      `ZK-MedAuth Phase2 (${name})`,
      phase2Entropy
    );
    fs.rmSync(zkey0, { force: true });

    const vkey = await snarkjs.zKey.exportVerificationKey(zkeyFinal);
    fs.writeFileSync(vkeyPath, JSON.stringify(vkey, null, 2));
    console.log(`[setup_zkp] Exported ${path.basename(zkeyFinal)} and ${path.basename(vkeyPath)}`);
  }

  fs.writeFileSync(
    path.join(BUILD_DIR, "SETUP_NOTES.md"),
    [
      "# Groth16 Trusted Setup Notes",
      "",
      `- Curve: BN128 (alt_bn128)`,
      `- Powers of Tau size: 2^${PTAU_POWER} = ${maxAllowed} constraints (max circuit constraints: ${maxConstraints})`,
      "- Ceremony type: **Single-contributor local research setup** using OS CSPRNG entropy (`crypto.randomBytes(32)`).",
      "- Production deployment requires an audited multi-party ceremony (e.g., Perpetual Powers of Tau + multi-party Phase-2)."
    ].join("\n")
  );
  console.log("[setup_zkp] Done.");
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
