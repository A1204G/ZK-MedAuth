#include <Arduino.h>
#include <Preferences.h>
#include <esp_system.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>

// ============================================================================
// ZK-MedAuth Hybrid Hardware Companion Firmware (ESP32-WROOM-32 / ESP32-C3)
// ============================================================================
// Compatible with ESP32 Arduino Core 3.x (mbedTLS 3.x public keypair APIs).
//
// Architecture:
//   - Heavy BN254 Groth16 proofs (depth 10/16/20 Poseidon Merkle tree) run on the
//     host/edge companion (`device/simulator.js` + `generate_proof.js`).
//   - This ESP32 firmware provides real NIST P-256 (secp256r1) ECDSA hardware
//     key generation (stored in NVS flash, never hardcoded), attestation signing
//     bound to the Groth16 session tag T & nonce, and signed telemetry frames.
//
// Serial UART Protocol (115200 baud, newline-delimited):
//   PING                   -> PUBKEY <65-byte-uncompressed-hex>
//   SIGN <32-byte-hex>     -> SIG <der-ecdsa-sig-hex>
//   TELEMETRY <nonce-hex>  -> DATA <json-payload> <der-ecdsa-sig-hex>
// ============================================================================

static mbedtls_ecdsa_context ecdsaCtx;
static mbedtls_entropy_context entropyCtx;
static mbedtls_ctr_drbg_context ctrDrbgCtx;
static Preferences prefs;
static bool keyReady = false;

static void bytesToHex(const uint8_t *buf, size_t len, char *out) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2] = hex[(buf[i] >> 4) & 0x0f];
    out[i * 2 + 1] = hex[buf[i] & 0x0f];
  }
  out[len * 2] = '\0';
}

static bool hexToBytes(const String &hexStr, uint8_t *out, size_t expectedLen) {
  if (hexStr.length() != expectedLen * 2) return false;
  for (size_t i = 0; i < expectedLen; i++) {
    char hi = hexStr[i * 2];
    char lo = hexStr[i * 2 + 1];
    auto nibble = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    int h = nibble(hi), l = nibble(lo);
    if (h < 0 || l < 0) return false;
    out[i] = (uint8_t)((h << 4) | l);
  }
  return true;
}

static bool initOrLoadP256Key() {
  mbedtls_ecdsa_init(&ecdsaCtx);
  mbedtls_entropy_init(&entropyCtx);
  mbedtls_ctr_drbg_init(&ctrDrbgCtx);

  const char *pers = "zk_medauth_esp32_p256";
  if (mbedtls_ctr_drbg_seed(&ctrDrbgCtx, mbedtls_entropy_func, &entropyCtx,
                            (const unsigned char *)pers, strlen(pers)) != 0) {
    return false;
  }

  prefs.begin("zkmedauth", false);
  uint8_t privBytes[32];
  size_t storedLen = prefs.getBytesLength("p256_d");

  if (storedLen == 32 && prefs.getBytes("p256_d", privBytes, 32) == 32) {
    if (mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &ecdsaCtx, privBytes, 32) == 0 &&
        mbedtls_ecp_keypair_calc_public(&ecdsaCtx, mbedtls_ctr_drbg_random, &ctrDrbgCtx) == 0) {
      prefs.end();
      return true;
    }
  }

  // Generate fresh hardware-seeded P-256 keypair and persist in NVS
  if (mbedtls_ecdsa_genkey(&ecdsaCtx, MBEDTLS_ECP_DP_SECP256R1,
                           mbedtls_ctr_drbg_random, &ctrDrbgCtx) != 0) {
    prefs.end();
    return false;
  }
  size_t keyLen = 0;
  if (mbedtls_ecp_write_key_ext(&ecdsaCtx, &keyLen, privBytes, sizeof(privBytes)) == 0 &&
      keyLen == 32) {
    prefs.putBytes("p256_d", privBytes, 32);
  }
  prefs.end();
  return true;
}

static void printPubKey() {
  uint8_t pub[65];
  size_t olen = 0;
  if (mbedtls_ecp_write_public_key(&ecdsaCtx, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                   &olen, pub, sizeof(pub)) != 0) {
    Serial.println("ERROR PUBKEY_EXPORT");
    return;
  }
  char hexOut[131];
  bytesToHex(pub, olen, hexOut);
  Serial.printf("PUBKEY %s\n", hexOut);
}

static void signDigestAndPrint(const char *prefix, const uint8_t *digest32, const String *extraPayload = nullptr) {
  uint8_t sig[MBEDTLS_ECDSA_MAX_LEN];
  size_t slen = 0;

  int rc = mbedtls_ecdsa_write_signature(&ecdsaCtx, MBEDTLS_MD_SHA256,
                                         digest32, 32,
                                         sig, sizeof(sig), &slen,
                                         mbedtls_ctr_drbg_random, &ctrDrbgCtx);
  if (rc != 0 || slen == 0) {
    Serial.println("ERROR ECDSA_SIGN_FAILED");
    return;
  }

  char sigHex[MBEDTLS_ECDSA_MAX_LEN * 2 + 1];
  bytesToHex(sig, slen, sigHex);

  if (extraPayload) {
    Serial.printf("%s %s %s\n", prefix, extraPayload->c_str(), sigHex);
  } else {
    Serial.printf("%s %s\n", prefix, sigHex);
  }
}

static void handleLine(String line) {
  line.trim();
  if (!keyReady) {
    Serial.println("ERROR KEY_NOT_READY");
    return;
  }

  if (line == "PING") {
    printPubKey();
  } else if (line.startsWith("SIGN ")) {
    String digestHex = line.substring(5);
    digestHex.trim();
    uint8_t digest[32];
    if (!hexToBytes(digestHex, digest, 32)) {
      Serial.println("ERROR INVALID_DIGEST_HEX");
      return;
    }
    signDigestAndPrint("SIG", digest);
  } else if (line.startsWith("TELEMETRY ")) {
    String nonceHex = line.substring(10);
    nonceHex.trim();
    if (nonceHex.length() == 0 || nonceHex.length() > 128) {
      Serial.println("ERROR INVALID_NONCE");
      return;
    }
    uint32_t rnd = esp_random();
    int bpm = 68 + (int)(rnd % 24);
    int spo2 = 96 + (int)((rnd >> 8) % 4);
    String payload = "{\"bpm\":" + String(bpm) + ",\"spo2\":" + String(spo2) + ",\"nonce\":\"" + nonceHex + "\"}";

    uint8_t digest[32];
    mbedtls_sha256((const unsigned char *)payload.c_str(), payload.length(), digest, 0);
    signDigestAndPrint("DATA", digest, &payload);
  } else {
    Serial.println("ERROR UNKNOWN_COMMAND");
  }
}

void setup() {
  Serial.begin(115200);
  delay(800);
  keyReady = initOrLoadP256Key();
  Serial.println();
  Serial.println("========================================");
  Serial.println(" ESP32 ZK-MedAuth P-256 Companion Ready");
  Serial.println("========================================");
  if (keyReady) {
    Serial.println("READY ZKMEDAUTH_P256");
  } else {
    Serial.println("ERROR KEY_INIT_FAILED");
  }
}

void loop() {
  if (Serial.available()) {
    String line = Serial.readStringUntil('\n');
    handleLine(line);
  }
  delay(5);
}
