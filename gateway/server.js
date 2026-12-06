require("dotenv").config();
const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const mqtt = require("mqtt");
const { SerialPort } = require("serialport");
const { ReadlineParser } = require("@serialport/parser-readline");
const { verifyMedAuthSubmission } = require("./scripts/verify_proof");
const { ChainRegistryClient } = require("./lib/chain");
const {
  generateEphemeralKeyPair,
  deriveSessionKey,
  computeKeyConfirmation,
  decryptTelemetry
} = require("./lib/session_crypto");

function createGatewayApp(options = {}) {
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  app.use(express.static(path.join(__dirname, "public")));

  const GATEWAY_DOMAIN = String(options.gatewayDomain || process.env.GATEWAY_DOMAIN || "1001");
  const DEFAULT_DEPTH = Number(options.depth || process.env.CIRCUIT_DEPTH || 16);
  const AUTHORITY_TOKEN = options.authorityToken || process.env.AUTHORITY_API_TOKEN || "change-me-local-authority-token";
  const STATE_DIR = options.stateDir || path.join(__dirname, "data");
  fs.mkdirSync(STATE_DIR, { recursive: true });

  const chainClient = options.chainClient || new ChainRegistryClient({
    rpcUrl: options.rpcUrl ?? process.env.CHAIN_RPC_URL,
    contractAddress: options.contractAddress ?? process.env.REGISTRY_ADDRESS,
    stateFile: path.join(STATE_DIR, "chain_state.json")
  });

  // Persistent anti-replay cache for session tags T (pruned only for expired epochs)
  const replayFile = path.join(STATE_DIR, "replay_tags.json");
  const seenTags = new Map();
  if (fs.existsSync(replayFile)) {
    try {
      const saved = JSON.parse(fs.readFileSync(replayFile, "utf8"));
      for (const [tag, ep] of Object.entries(saved)) seenTags.set(tag, ep);
    } catch {
      // Ignore corrupt cache on startup
    }
  }
  const antiReplayStore = {
    has: (tag) => seenTags.has(String(tag)),
    add: (tag, epoch) => {
      seenTags.set(String(tag), Number(epoch));
      fs.writeFileSync(replayFile, JSON.stringify(Object.fromEntries(seenTags), null, 2));
    },
    size: () => seenTags.size
  };

  // Per-epoch pseudonym rate limiter keyed by `${epoch}:${P_e}`
  const rateLimiter = new Map();
  // Active single-use challenges keyed by nonce
  const challenges = new Map();
  // Active authenticated encrypted sessions keyed by sessionId
  const sessions = new Map();

  let logs = [];
  let lastAuth = { status: "NOT TESTED", message: "Issue a challenge and submit a Groth16 proof." };

  function log(event, details = "") {
    logs.unshift({ time: new Date().toISOString(), event, details });
    logs = logs.slice(0, 150);
  }

  // Optional ESP32 hardware companion (P-256 ECDSA over USB UART)
  const SERIAL_PORT = process.env.SERIAL_PORT || "COM13";
  const BAUD_RATE = Number(process.env.BAUD_RATE || 115200);
  let serialReady = false;
  let serialError = null;
  let esp32PubKey = null;

  if (!options.disableSerial && process.env.DISABLE_SERIAL !== "1") {
    try {
      const serial = new SerialPort({ path: SERIAL_PORT, baudRate: BAUD_RATE, autoOpen: false });
      const parser = serial.pipe(new ReadlineParser({ delimiter: "\n" }));
      parser.on("data", (line) => {
        line = line.trim();
        if (line.startsWith("READY")) {
          serialReady = true;
          log("ESP32 companion ready", line);
          serial.write("PING\n");
        } else if (line.startsWith("PUBKEY ")) {
          esp32PubKey = line.slice(7).trim();
          log("ESP32 P-256 key loaded", esp32PubKey.slice(0, 20) + "...");
        }
      });
      serial.open((err) => {
        if (err) {
          serialError = err.message;
          log("ESP32 serial offline", serialError);
        } else {
          serialReady = true;
          log("ESP32 serial opened", SERIAL_PORT);
        }
      });
    } catch (e) {
      serialError = e.message;
    }
  }

  const mqttClient = !options.disableMqtt && process.env.MQTT_URL
    ? mqtt.connect(process.env.MQTT_URL, { reconnectPeriod: 0 })
    : null;
  if (mqttClient) {
    mqttClient.on("connect", () => log("MQTT connected", process.env.MQTT_URL));
    mqttClient.on("error", (e) => log("MQTT error", e.message));
  }

  function requireAuthority(req, res, next) {
    const auth = req.headers.authorization || "";
    if (auth !== `Bearer ${AUTHORITY_TOKEN}`) {
      return res.status(401).json({ ok: false, error: "Unauthorized authority request." });
    }
    next();
  }

  // Step 2: Gateway Challenge
  app.post("/api/challenge", async (req, res) => {
    try {
      const action = String(req.body?.action ?? "1");
      const policy = await chainClient.getPolicy(action);
      const roots = await chainClient.getLatestRoots();
      const epochDurationMs = (policy.epochDurationSeconds || 60) * 1000;
      const epoch = String(
        options.epochOverride !== undefined
          ? options.epochOverride
          : Math.floor(Date.now() / epochDurationMs)
      );
      // 128-bit positive BN254 field nonce
      const nonce = BigInt("0x" + crypto.randomBytes(16).toString("hex")).toString();
      const gwEph = generateEphemeralKeyPair();

      challenges.set(nonce, {
        nonce,
        epoch,
        domain: GATEWAY_DOMAIN,
        action,
        gwEphPriv: gwEph.privateKey,
        gwEphPub: gwEph.publicKeyDerBase64,
        createdAt: Date.now(),
        used: false
      });

      // Prune expired challenges (> 2 min old)
      for (const [k, c] of challenges.entries()) {
        if (Date.now() - c.createdAt > 120000) challenges.delete(k);
      }

      log("Challenge issued", `epoch=${epoch} domain=${GATEWAY_DOMAIN} action=${action}`);
      res.json({
        ok: true,
        challenge: {
          nonce,
          epoch,
          domain: GATEWAY_DOMAIN,
          action,
          activeRoot: roots.activeRoot,
          firmwareRoot: roots.firmwareRoot,
          requireFirmware: policy.requireFirmware,
          gwEphPub: gwEph.publicKeyDerBase64
        }
      });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Steps 4-6: Off-chain Groth16 verify + on-chain root check + anti-replay T + P_e rate limit + ECDH KEX
  app.post("/api/authenticate", async (req, res) => {
    try {
      const { nonce, proof, publicSignals, devEphPub, depth } = req.body || {};
      const ch = challenges.get(String(nonce || ""));
      if (!ch || ch.used) {
        lastAuth = { status: "DENIED", message: "Unknown or already-consumed challenge nonce.", time: new Date().toISOString() };
        log("Auth denied", "Unknown or used nonce");
        return res.status(401).json({ ok: false, code: "INVALID_CHALLENGE", error: lastAuth.message });
      }
      ch.used = true;

      const onChainRoots = await chainClient.getLatestRoots();
      const policy = await chainClient.getPolicy(ch.action);
      const epochDurationMs = (policy.epochDurationSeconds || 60) * 1000;
      const currentEpoch = options.epochOverride !== undefined
        ? Number(options.epochOverride)
        : Math.floor(Date.now() / epochDurationMs);

      const result = await verifyMedAuthSubmission({
        proof,
        publicSignals,
        challenge: ch,
        onChainRoots,
        policy,
        antiReplayStore,
        rateLimiter,
        gatewayDomain: GATEWAY_DOMAIN,
        currentEpoch,
        epochTolerance: policy.epochTolerance ?? 1,
        depth: Number(depth || DEFAULT_DEPTH)
      });

      if (!result.ok) {
        lastAuth = {
          status: "DENIED",
          code: result.code,
          message: result.reason,
          verifyMs: result.verifyMs,
          time: new Date().toISOString()
        };
        log("Auth denied", `${result.code}: ${result.reason}`);
        return res.status(401).json({ ok: false, ...result });
      }

      if (!devEphPub || typeof devEphPub !== "string") {
        return res.status(400).json({ ok: false, code: "MISSING_ECDH_KEY", error: "Device ephemeral X25519 public key required." });
      }

      const sessionKey = deriveSessionKey(ch.gwEphPriv, devEphPub, {
        T: result.T,
        n: result.n,
        d: result.d,
        a: result.a
      });
      const keyConfirm = computeKeyConfirmation(sessionKey, result.T, result.n);
      const sessionId = crypto.randomBytes(16).toString("hex");
      sessions.set(sessionId, {
        sessionKey,
        P_e: result.P_e,
        T: result.T,
        epoch: result.e,
        domain: result.d,
        action: result.a,
        createdAt: Date.now()
      });

      lastAuth = {
        status: "AUTHENTICATED",
        message: "Groth16 proof, on-chain roots, anti-replay T, and P_e rate limit passed.",
        verifyMs: result.verifyMs,
        P_e: result.P_e,
        T: result.T,
        epoch: result.e,
        domain: result.d,
        action: result.a,
        rateCount: result.rateCount,
        maxRatePerEpoch: result.maxRatePerEpoch,
        sessionId,
        time: new Date().toISOString()
      };
      log("AUTHENTICATED", `P_e=${result.P_e.slice(0, 14)}... verifyMs=${result.verifyMs} rate=${result.rateCount}/${result.maxRatePerEpoch}`);

      res.json({
        ok: true,
        sessionId,
        keyConfirm,
        verifyMs: result.verifyMs,
        P_e: result.P_e,
        T: result.T,
        rateCount: result.rateCount,
        maxRatePerEpoch: result.maxRatePerEpoch
      });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Step 7: Proof-bound AES-256-GCM encrypted telemetry ingestion
  app.post("/api/telemetry", (req, res) => {
    try {
      const { sessionId, frame } = req.body || {};
      const sess = sessions.get(String(sessionId || ""));
      if (!sess) {
        return res.status(401).json({ ok: false, error: "Invalid or expired encrypted session." });
      }
      const aad = `${sess.T}:${sess.domain}:${sess.action}`;
      const telemetry = decryptTelemetry(sess.sessionKey, frame, aad);
      log("Encrypted telemetry accepted", `P_e=${sess.P_e.slice(0, 14)}... payloadKeys=${Object.keys(telemetry).join(",")}`);

      if (mqttClient && mqttClient.connected) {
        mqttClient.publish(
          `zkmedauth/telemetry/${sess.P_e.slice(0, 20)}`,
          JSON.stringify({ epoch: sess.epoch, frame })
        );
      }
      res.json({ ok: true, accepted: true, P_e: sess.P_e, telemetry });
    } catch (err) {
      res.status(400).json({ ok: false, error: "Telemetry decryption/authentication failed: " + err.message });
    }
  });

  // Authority endpoint to mirror/sync local Merkle roots when testing without external Besu RPC
  app.post("/api/authority/roots", requireAuthority, async (req, res) => {
    try {
      const { authRoot, activeRoot, firmwareRoot, event } = req.body || {};
      const st = await chainClient.syncLocalRoots({ authRoot, activeRoot, firmwareRoot, event });
      log("Registry roots updated", `vActive=${st.activeRootVersion} vFw=${st.firmwareRootVersion}`);
      res.json({ ok: true, state: st });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.get("/api/status", async (req, res) => {
    const roots = await chainClient.getLatestRoots();
    res.json({
      gatewayDomain: GATEWAY_DOMAIN,
      defaultDepth: DEFAULT_DEPTH,
      chainMode: roots.mode,
      roots,
      antiReplayCount: antiReplayStore.size(),
      activeSessions: sessions.size,
      esp32Companion: { serialPort: SERIAL_PORT, serialReady, serialError, pubKey: esp32PubKey },
      mqttConnected: !!(mqttClient && mqttClient.connected),
      lastAuth
    });
  });

  app.get("/api/logs", (req, res) => res.json(logs));

  return { app, chainClient, antiReplayStore, rateLimiter, sessions };
}

if (require.main === module) {
  const PORT = Number(process.env.PORT || 3000);
  const { app } = createGatewayApp();
  app.listen(PORT, () => console.log(`ZK-MedAuth v2 gateway listening on http://localhost:${PORT}`));
}

module.exports = { createGatewayApp };
