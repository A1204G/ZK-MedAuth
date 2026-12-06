# Test Plan

## Automated Test Suites
1. **Smart Contract RBAC & Policy Tests (`npm run contracts:test`):**
   Verifies strict separation between `ISSUER_ROLE`, `REVOCATION_ROLE`, `FIRMWARE_ROLE`, and `POLICY_ADMIN_ROLE`, root-history counters, event emission, and input bounds in `contracts/test/MedAuthRegistry.test.js`.
2. **8-Case Cryptographic Attack Suite (`npm run test:security`):**
   Executes `tests/security/attacks.test.js` covering:
   - Positive 7-step flow + ECDH + AES-256-GCM + cross-epoch/domain unlinkability
   - Attack 1: Wrong secret `s'`
   - Attack 2: Fake Merkle path
   - Attack 3: Revoked device (`R_active` mismatch)
   - Attack 4: Expired credential (in-circuit `e > validUntilEpoch` & stale epoch tolerance)
   - Attack 5: Replayed proof (duplicate `T`)
   - Attack 6: Modified nonce/action & unauthorized capability bit
   - Attack 7: Wrong domain `d`
   - Attack 8: Unapproved firmware (`R_fw` mismatch / disabled firmware check)
   - Epoch accountability: `P_e` rate-limit enforcement
3. **HTTP End-to-End Gateway Integration (`npm run test:integration`):**
   Exercises `createGatewayApp` + `device/simulator.js` over live local HTTP (`tests/integration/gateway.test.js`).

## Formal Verification Specs
- ProVerif model: `formal/zk_medauth.pv` (`proverif formal/zk_medauth.pv`)
- Tamarin model: `formal/zk_medauth.spthy` (`tamarin-prover --prove formal/zk_medauth.spthy`)
