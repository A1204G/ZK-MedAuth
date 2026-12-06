const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");

const REGISTRY_ABI = [
  "function getLatestRoots() view returns (bytes32 rAuth, bytes32 rActive, bytes32 rFw, uint256 vAuth, uint256 vActive, uint256 vFw)",
  "function actionPolicies(uint256 actionMask) view returns (bool allowed, uint256 maxRatePerEpoch, bool requireFirmware, uint256 updatedAt)",
  "function epochDurationSeconds() view returns (uint256)",
  "function epochTolerance() view returns (uint256)",
  "function updateAuthRoot(bytes32 newAuthRoot, string metadataURI)",
  "function updateActiveRoot(bytes32 newActiveRoot, bytes32 reasonHash)",
  "function updateFirmwareRoot(bytes32 newFirmwareRoot, string releaseTag)",
  "function setActionPolicy(uint256 actionMask, bool allowed, uint256 maxRatePerEpoch, bool requireFirmware)"
];

function toBytes32Field(val) {
  const hex = BigInt(val).toString(16).padStart(64, "0");
  return "0x" + hex;
}

function fromBytes32Field(b32) {
  return BigInt(b32).toString();
}

/**
 * ChainRegistryClient abstracts RPC calls to MedAuthRegistry.sol on Hyperledger Besu / Hardhat
 * and provides an auditable local state fallback when no external EVM RPC node is running.
 */
class ChainRegistryClient {
  constructor({ rpcUrl, contractAddress, stateFile }) {
    this.rpcUrl = rpcUrl || "";
    this.contractAddress = contractAddress || "";
    this.stateFile = stateFile || path.join(__dirname, "..", "data", "chain_state.json");
    this.provider = null;
    this.contract = null;
    this.mode = "local-audit-mirror";

    if (this.rpcUrl && this.contractAddress) {
      this.provider = new ethers.JsonRpcProvider(this.rpcUrl);
      this.contract = new ethers.Contract(this.contractAddress, REGISTRY_ABI, this.provider);
      this.mode = "evm-rpc";
    }
    this._ensureLocalState();
  }

  _ensureLocalState() {
    fs.mkdirSync(path.dirname(this.stateFile), { recursive: true });
    if (!fs.existsSync(this.stateFile)) {
      const init = {
        authRoot: "0",
        activeRoot: "0",
        firmwareRoot: "0",
        authRootVersion: 0,
        activeRootVersion: 0,
        firmwareRootVersion: 0,
        epochDurationSeconds: 60,
        epochTolerance: 1,
        policies: {
          "1": { allowed: true, maxRatePerEpoch: 10, requireFirmware: true },
          "2": { allowed: true, maxRatePerEpoch: 10, requireFirmware: true },
          "4": { allowed: true, maxRatePerEpoch: 5, requireFirmware: true }
        },
        history: []
      };
      fs.writeFileSync(this.stateFile, JSON.stringify(init, null, 2));
    }
  }

  _readLocal() {
    return JSON.parse(fs.readFileSync(this.stateFile, "utf8"));
  }

  _writeLocal(st) {
    fs.writeFileSync(this.stateFile, JSON.stringify(st, null, 2));
  }

  async getLatestRoots() {
    if (this.contract) {
      try {
        const [rAuth, rActive, rFw, vAuth, vActive, vFw] = await this.contract.getLatestRoots();
        return {
          mode: "evm-rpc",
          authRoot: fromBytes32Field(rAuth),
          activeRoot: fromBytes32Field(rActive),
          firmwareRoot: fromBytes32Field(rFw),
          authRootVersion: Number(vAuth),
          activeRootVersion: Number(vActive),
          firmwareRootVersion: Number(vFw)
        };
      } catch {
        // Fall through to local audit mirror if RPC is unreachable
      }
    }
    const st = this._readLocal();
    return {
      mode: "local-audit-mirror",
      authRoot: st.authRoot,
      activeRoot: st.activeRoot,
      firmwareRoot: st.firmwareRoot,
      authRootVersion: st.authRootVersion,
      activeRootVersion: st.activeRootVersion,
      firmwareRootVersion: st.firmwareRootVersion
    };
  }

  async getPolicy(actionMask) {
    if (this.contract) {
      try {
        const [allowed, maxRatePerEpoch, requireFirmware] = await this.contract.actionPolicies(BigInt(actionMask));
        const epochDurationSeconds = await this.contract.epochDurationSeconds();
        const epochTolerance = await this.contract.epochTolerance();
        return {
          allowed,
          maxRatePerEpoch: Number(maxRatePerEpoch),
          requireFirmware,
          epochDurationSeconds: Number(epochDurationSeconds),
          epochTolerance: Number(epochTolerance)
        };
      } catch {
        // Fallback
      }
    }
    const st = this._readLocal();
    const p = st.policies[String(actionMask)] || { allowed: false, maxRatePerEpoch: 0, requireFirmware: true };
    return {
      ...p,
      epochDurationSeconds: st.epochDurationSeconds,
      epochTolerance: st.epochTolerance
    };
  }

  async syncLocalRoots({ authRoot, activeRoot, firmwareRoot, event, actor = "local-authority" }) {
    const st = this._readLocal();
    if (authRoot !== undefined) {
      st.authRoot = String(authRoot);
      st.authRootVersion += 1;
    }
    if (activeRoot !== undefined) {
      st.activeRoot = String(activeRoot);
      st.activeRootVersion += 1;
    }
    if (firmwareRoot !== undefined) {
      st.firmwareRoot = String(firmwareRoot);
      st.firmwareRootVersion += 1;
    }
    st.history.unshift({
      time: new Date().toISOString(),
      event: event || "RootUpdated",
      actor,
      authRoot: st.authRoot,
      activeRoot: st.activeRoot,
      firmwareRoot: st.firmwareRoot
    });
    st.history = st.history.slice(0, 200);
    this._writeLocal(st);
    return st;
  }
}

module.exports = {
  REGISTRY_ABI,
  toBytes32Field,
  fromBytes32Field,
  ChainRegistryClient
};
