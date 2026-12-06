# Wireshark Traffic Inspection Guide

To verify protocol privacy and encrypted telemetry on the wire:

1. Start Wireshark on the loopback (`Npcap Loopback Adapter`) or LAN interface carrying gateway traffic (`PORT=3000`) and optional MQTTS broker (`PORT=8883` / `1883`).
2. Apply display filter:
   - Gateway HTTP + encrypted telemetry: `tcp.port == 3000 && http`
   - MQTT telemetry channel: `tcp.port == 1883 || tcp.port == 8883`
3. Run `npm run gateway:start` and `npm run device:sim`.
4. Verify in captured packets:
   - `/api/authenticate` payload contains only Groth16 proof `(pi_a, pi_b, pi_c)`, public signals `(P_e, T, R_active, R_fw, e, d, n, a, fwCheckEnabled)`, and ephemeral X25519 public key — **no static device ID, MAC address, serial number, or secret `s`**.
   - `/api/telemetry` payload contains only `{ sessionId, frame: { alg: "AES-256-GCM", iv, tag, ciphertext } }` — **no plaintext BPM/SpO2 or patient telemetry**.
   - Across two runs in different epochs `e1 != e2`, `P_e` values in the JSON bodies are computationally indistinguishable and unlinkable.
