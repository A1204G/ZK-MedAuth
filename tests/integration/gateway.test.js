const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { createGatewayApp } = require("../../gateway/server");
const { runSimulation } = require("../../device/simulator");

test("HTTP end-to-end 7-step flow through Express gateway (depth=16)", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zk-medauth-gw-"));
  const { app } = createGatewayApp({
    stateDir: tmpDir,
    gatewayDomain: "1001",
    depth: 16,
    authorityToken: "test-token",
    disableSerial: true,
    disableMqtt: true
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    await runSimulation({
      gatewayUrl: baseUrl,
      authorityToken: "test-token",
      depth: 16,
      action: "1"
    });

    const statusResp = await fetch(`${baseUrl}/api/status`);
    const status = await statusResp.json();
    assert.equal(status.lastAuth.status, "AUTHENTICATED");
    assert.equal(status.antiReplayCount, 1);
    assert.equal(status.activeSessions, 1);

    // Unauthenticated authority route must fail
    const unauthResp = await fetch(`${baseUrl}/api/authority/roots`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ activeRoot: "123" })
    });
    assert.equal(unauthResp.status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test.after(async () => {
  if (globalThis.curve_bn128) {
    await globalThis.curve_bn128.terminate();
  }
});
