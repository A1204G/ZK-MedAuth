# ZK-MedAuth v2 — Epoch-Unlinkable Zero-Knowledge Authentication & Revocation for Healthcare-IoT

An end-to-end implementation of **ZK-MedAuth**: an epoch-unlinkable Groth16 authentication, capability-enforced authorization, and privacy-preserving Merkle-revocation protocol for Healthcare-IoT devices.

## Cryptographic Specification
All in-circuit hashes use **Poseidon** over BN254 (`circomlib`):
- **Device Leaf:** `L = Poseidon(s, device_type, capability, issuer)` (`capability` packs 16-bit capability bitmask + 32-bit `validUntilEpoch`)
- **Epoch Pseudonym:** `P_e = Poseidon(s, e, d)` — allows per-epoch rate limiting (`P_e`) in one epoch/domain while remaining unlinkable across epochs `e` or gateway domains `d`.
- **Session Tag:** `T = Poseidon(s, n, d, a)` — binds the proof to fresh gateway nonce `n`, domain `d`, and action `a`, preventing replay and MITM.

## Architecture (Hybrid Host Prover + ESP32 P-256 Hardware Companion)
1. **ZKP Circuits (`circuits/`):** Circom 2.1.6 (`medauth_10.circom`, `medauth_16.circom`, `medauth_20.circom`) verifying knowledge of `s`, active Merkle inclusion (`R_active`), firmware Merkle inclusion (`R_fw`), capability bitmask `a`, credential expiration `e <= validUntilEpoch`, `P_e`, and `T`.
2. **Permissioned Blockchain (`contracts/`, `besu/`):** Hardhat 3 + `MedAuthRegistry.sol` storing `R_auth`, `R_active`, `R_fw`, and action/epoch policies with strict role separation (`ISSUER_ROLE`, `REVOCATION_ROLE`, `FIRMWARE_ROLE`, `POLICY_ADMIN_ROLE`) + Hyperledger Besu QBFT network config.
3. **Device Prover & Gateway Verifier (`device/`, `gateway/`):**
   - `device/simulator.js` + `device/scripts/generate_proof.js` synthesize Groth16 proofs (`snarkjs`), execute proof-bound X25519 ECDH + HKDF-SHA256 key confirmation, and stream AES-256-GCM encrypted telemetry.
   - `gateway/server.js` + `gateway/scripts/verify_proof.js` verify Groth16 proofs off-chain, check on-chain `R_active` / `R_fw` roots, enforce persistent `T` anti-replay and per-epoch `P_e` rate limiting, and decrypt authenticated telemetry.
   - `esp32/ZKMedAuth/ZKMedAuth.ino` provides real NIST P-256 ECDSA (`mbedtls`) key storage (NVS flash) and hardware attestation/telemetry signing over USB serial. (BN254 Groth16 proving is executed on the companion host because 11k–17k-constraint BN254 proving keys exceed ESP32 SRAM.)
4. **Security & Performance (`tests/`, `formal/`, `benchmarks/`):**
   - Automated 8-case adversarial test suite (`tests/security/attacks.test.js`) + HTTP integration test (`tests/integration/gateway.test.js`).
   - ProVerif (`formal/zk_medauth.pv`) and Tamarin (`formal/zk_medauth.spthy`) formal models.
   - Reproducible Node + Python (Pandas/SciPy) benchmarks across depths 10/16/20 and ECDSA / X.509 / centralized baselines.

## Quickstart

### Prerequisites
- Node.js 18+ (tested on Node 24)
- `circom` 2.1+ on PATH
- Python 3.10+ with `pandas` and `scipy`

### 1. Install dependencies & build circuits + Groth16 keys
```powershell
npm install
npm --prefix contracts install
npm --prefix gateway install
npm run circuits:all
```

### 2. Run smart-contract, security attack, and integration tests
```powershell
npm run test:all
```

### 3. Run benchmarks & statistical analysis
```powershell
npm run benchmark
```

### 4. Start the Gateway & Run the Device Simulator
```powershell
Copy-Item gateway\.env.example gateway\.env
npm run gateway:start
# In a second terminal:
npm run device:sim
```

Dashboard URL: `http://localhost:3000`.

### 5. Optional: Hyperledger Besu Permissioned Network
See [besu/README.md](besu/README.md) and [contracts/README.md](contracts/README.md).
