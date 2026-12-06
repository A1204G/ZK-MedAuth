# ZK-MedAuth Protocol Specification

## 7-Step Pipeline
1. **Device Initialization:** Device provisions private secret `s`, `device_type`, `capability = capMask | (validUntilEpoch << 16)`, `issuer`, and firmware hash `fwHash`. Leaf `L = Poseidon(s, device_type, capability, issuer)` is inserted into the active Merkle tree (`R_active`) and `fwHash` into the firmware tree (`R_fw`).
2. **Gateway Challenge (`POST /api/challenge`):** Gateway returns fresh 128-bit nonce `n`, current epoch `e`, gateway `domain` `d`, requested `action` `a`, current roots `(R_active, R_fw)`, and ephemeral X25519 public key `gwEphPub`.
3. **ZK Proof Generation (`device/scripts/generate_proof.js`):** Device computes Groth16 proof `pi` and public outputs `(P_e, T)` proving `L in R_active`, `fwHash in R_fw`, `(a & capMask) == a`, `e <= validUntilEpoch`, `P_e = Poseidon(s, e, d)`, and `T = Poseidon(s, n, d, a)`, plus ephemeral X25519 public key `devEphPub`.
4. **Off-chain Groth16 Verification (`gateway/scripts/verify_proof.js`):** Gateway verifies `pi` against `medauth_<depth>_vkey.json`.
5. **On-chain Registry Verification (`gateway/lib/chain.js`):** Gateway verifies `activeRoot == R_active` and (if required by policy) `fwRoot == R_fw` from `MedAuthRegistry.sol`.
6. **Authorization & Rate Limiting:** Gateway verifies `d == GATEWAY_DOMAIN`, `|e - currentEpoch| <= epochTolerance`, `T` unseen in persistent anti-replay store, and `(e, P_e)` count < `policy.maxRatePerEpoch`.
7. **Secure Session (`POST /api/telemetry`):** Both sides derive `sessionKey = HKDF-SHA256(X25519, salt=T:n, info=zk-medauth-v2:d:a)`, confirm via HMAC-SHA256, and exchange AES-256-GCM telemetry frames (optionally forwarded to MQTT/MQTTS).

## ESP32 Serial Companion Protocol (115200 baud)
- `PING` -> `PUBKEY <65B uncompressed P-256 hex>`
- `SIGN <32B sha256 hex>` -> `SIG <DER ECDSA sig hex>`
- `TELEMETRY <nonce hex>` -> `DATA <json> <DER ECDSA sig hex>`
