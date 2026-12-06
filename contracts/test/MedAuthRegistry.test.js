import { expect } from "chai";
import { network } from "hardhat";

describe("MedAuthRegistry", function () {
  async function deployFixture() {
    const { ethers } = await network.create();
    const [admin, issuer, revoker, fwAuth, policyAdmin, attacker] =
      await ethers.getSigners();
    const Factory = await ethers.getContractFactory("MedAuthRegistry");
    const registry = await Factory.deploy(
      admin.address,
      issuer.address,
      revoker.address,
      fwAuth.address,
      policyAdmin.address
    );
    await registry.waitForDeployment();
    return { ethers, registry, admin, issuer, revoker, fwAuth, policyAdmin, attacker };
  }

  it("enforces strict role separation on R_auth, R_active, R_fw, and policies", async function () {
    const { ethers, registry, issuer, revoker, fwAuth, policyAdmin, attacker } =
      await deployFixture();

    const rAuth1 = ethers.keccak256(ethers.toUtf8Bytes("auth-root-1"));
    const rActive1 = ethers.keccak256(ethers.toUtf8Bytes("active-root-1"));
    const rFw1 = ethers.keccak256(ethers.toUtf8Bytes("fw-root-1"));
    const reason = ethers.keccak256(ethers.toUtf8Bytes("compromised-key"));

    // Issuer cannot update R_active (prevents un-revocation bypass)
    await expect(
      registry.connect(issuer).updateActiveRoot(rActive1, reason)
    ).to.be.revert(ethers);

    // Revoker cannot update R_auth
    await expect(
      registry.connect(revoker).updateAuthRoot(rAuth1, "ipfs://auth-1")
    ).to.be.revert(ethers);

    // Attacker cannot update any root or policy
    await expect(
      registry.connect(attacker).updateFirmwareRoot(rFw1, "v1.0.0")
    ).to.be.revert(ethers);
    await expect(
      registry.connect(attacker).setActionPolicy(1, true, 10, true)
    ).to.be.revert(ethers);

    // Authorized actors succeed and emit auditable events
    await expect(registry.connect(issuer).updateAuthRoot(rAuth1, "ipfs://auth-1"))
      .to.emit(registry, "AuthRootUpdated");
    await expect(registry.connect(revoker).updateActiveRoot(rActive1, reason))
      .to.emit(registry, "ActiveRootUpdated");
    await expect(registry.connect(fwAuth).updateFirmwareRoot(rFw1, "v1.0.0"))
      .to.emit(registry, "FirmwareRootUpdated");
    await expect(registry.connect(policyAdmin).setActionPolicy(1, true, 20, true))
      .to.emit(registry, "PolicyUpdated");

    const [a, act, fw, va, vact, vfw] = await registry.getLatestRoots();
    expect(a).to.equal(rAuth1);
    expect(act).to.equal(rActive1);
    expect(fw).to.equal(rFw1);
    expect(va).to.equal(1n);
    expect(vact).to.equal(1n);
    expect(vfw).to.equal(1n);

    const [ca, cact, cfw] = await registry.getHistoryCounts();
    expect(ca).to.equal(1n);
    expect(cact).to.equal(1n);
    expect(cfw).to.equal(1n);
  });

  it("rejects zero roots and invalid policy bounds", async function () {
    const { ethers, registry, issuer, revoker, fwAuth, policyAdmin } =
      await deployFixture();
    const zero = ethers.ZeroHash;

    await expect(registry.connect(issuer).updateAuthRoot(zero, "bad")).to.be.revertedWith("zero root");
    await expect(registry.connect(revoker).updateActiveRoot(zero, zero)).to.be.revertedWith("zero root");
    await expect(registry.connect(fwAuth).updateFirmwareRoot(zero, "bad")).to.be.revertedWith("zero root");
    await expect(registry.connect(policyAdmin).setActionPolicy(0, true, 5, true)).to.be.revertedWith("invalid actionMask");
    await expect(registry.connect(policyAdmin).setEpochConfig(5, 1)).to.be.revertedWith("epoch too short");
  });
});
