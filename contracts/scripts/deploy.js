import { network } from "hardhat";
import fs from "fs";
import path from "path";

async function main() {
  const { ethers } = await network.create();
  const signers = await ethers.getSigners();
  const [admin, issuer, revoker, firmwareAuthority, policyAdmin] =
    signers.length >= 5
      ? signers
      : [signers[0], signers[0], signers[0], signers[0], signers[0]];

  const Registry = await ethers.getContractFactory("MedAuthRegistry");
  const registry = await Registry.deploy(
    admin.address,
    issuer.address,
    revoker.address,
    firmwareAuthority.address,
    policyAdmin.address
  );
  await registry.waitForDeployment();
  const address = await registry.getAddress();

  const deployment = {
    address,
    admin: admin.address,
    issuer: issuer.address,
    revoker: revoker.address,
    firmwareAuthority: firmwareAuthority.address,
    policyAdmin: policyAdmin.address,
    deployedAt: new Date().toISOString()
  };

  const outPath = path.resolve("deployment.json");
  fs.writeFileSync(outPath, JSON.stringify(deployment, null, 2));
  console.log("MedAuthRegistry deployed:", deployment);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
