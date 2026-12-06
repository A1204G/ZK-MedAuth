const crypto = require("crypto");

function generateEphemeralKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const publicKeyDerBase64 = publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64");
  return { privateKey, publicKeyDerBase64 };
}

function deriveSessionKey(privateKey, peerPublicKeyDerBase64, { T, n, d, a }) {
  const peerKey = crypto.createPublicKey({
    key: Buffer.from(peerPublicKeyDerBase64, "base64"),
    format: "der",
    type: "spki"
  });
  const sharedSecret = crypto.diffieHellman({
    privateKey,
    publicKey: peerKey
  });
  const salt = Buffer.from(`${T}:${n}`, "utf8");
  const info = Buffer.from(`zk-medauth-v2:${d}:${a}`, "utf8");
  const rawKey = crypto.hkdfSync("sha256", sharedSecret, salt, info, 32);
  return Buffer.from(rawKey);
}

function computeKeyConfirmation(sessionKey, T, n) {
  return crypto
    .createHmac("sha256", sessionKey)
    .update(`confirm:${T}:${n}`)
    .digest("hex");
}

function encryptTelemetry(sessionKey, payloadObj, aad = "zk-medauth-telemetry") {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", sessionKey, iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const plaintext = Buffer.from(JSON.stringify(payloadObj), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    alg: "AES-256-GCM",
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64")
  };
}

function decryptTelemetry(sessionKey, frame, aad = "zk-medauth-telemetry") {
  const iv = Buffer.from(frame.iv, "base64");
  const tag = Buffer.from(frame.tag, "base64");
  const ciphertext = Buffer.from(frame.ciphertext, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", sessionKey, iv);
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString("utf8"));
}

module.exports = {
  generateEphemeralKeyPair,
  deriveSessionKey,
  computeKeyConfirmation,
  encryptTelemetry,
  decryptTelemetry
};
