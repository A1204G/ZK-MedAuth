# Architecture & Objective Traceability

| Objective / Stage | Implementation | Location |
|---|---|---|
| O1. Anonymous authentication | BN254 Groth16 ZKP (`MedAuth(depth, 8)`) | `circuits/templates/medauth_core.circom` |
| O2. Epoch unlinkability & rate limit | `P_e = Poseidon(s, e, d)` + gateway `(e, P_e)` counter | `circuits/templates/medauth_core.circom`, `gateway/scripts/verify_proof.js` |
| O3. Privacy-preserving revocation | Active Merkle tree `R_active` + on-chain root check | `device/lib/merkle.js`, `contracts/contracts/MedAuthRegistry.sol` |
| O4. Session freshness & binding | `T = Poseidon(s, n, d, a)` + persistent `T` anti-replay | `gateway/scripts/verify_proof.js`, `gateway/server.js` |
| O5. Auditable registry | `MedAuthRegistry.sol` (`R_auth`, `R_active`, `R_fw`, events) + Besu | `contracts/contracts/MedAuthRegistry.sol`, `besu/` |
| O6. Academic benchmarking | Empirical Node + Python (Pandas/SciPy) depth 10/16/20 & baselines | `benchmarks/run_benchmarks.js`, `benchmarks/analyze_benchmarks.py` |
| Step 7. Encrypted session | X25519 ECDH + HKDF-SHA256 bound to `(T, n, d, a)` + AES-256-GCM | `gateway/lib/session_crypto.js`, `gateway/server.js` |
| ESP32 Companion | NIST P-256 ECDSA (`mbedtls`) key in NVS flash + signed telemetry | `esp32/ZKMedAuth/ZKMedAuth.ino` |
