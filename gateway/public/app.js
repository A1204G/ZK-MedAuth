const $ = (id) => document.getElementById(id);
async function api(url) {
  const r = await fetch(url);
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d;
}
function setText(id, v) { $(id).textContent = (v === undefined || v === null || v === "") ? "—" : String(v); }
function shortHex(v) { const s = String(v || "0"); return s.length > 22 ? s.slice(0, 12) + "…" + s.slice(-8) : s; }
function dateFmt(v) { if (!v) return "—"; const d = new Date(v); return Number.isNaN(d.getTime()) ? String(v) : d.toLocaleTimeString(); }

async function refresh() {
  try {
    const [s, logs] = await Promise.all([api("/api/status"), api("/api/logs")]);
    setText("chainMode", s.chainMode || "local");
    const r = s.roots || {};
    setText("rootVersions", `vAuth=${r.authRootVersion || 0} · vActive=${r.activeRootVersion || 0} · vFw=${r.firmwareRootVersion || 0}`);
    setText("domainChip", `Domain ${s.gatewayDomain}`);
    setText("rAuth", r.authRoot);
    setText("rActive", r.activeRoot);
    setText("rFw", r.firmwareRoot);
    setText("replayCount", s.antiReplayCount ?? 0);

    const esp = s.esp32Companion || {};
    setText("serialValue", esp.serialReady ? "CONNECTED" : "OFFLINE");
    setText("serialSub", `${esp.serialPort || "N/A"}${esp.serialError ? " · " + esp.serialError : ""}`);

    const a = s.lastAuth || {};
    const status = a.status || "NOT TESTED";
    const good = status === "AUTHENTICATED";
    const bad = status === "DENIED";
    $("authBadge").className = "badge " + (good ? "good" : bad ? "bad" : "neutral");
    setText("authBadge", status);
    $("resultBox").classList.toggle("good", good);
    $("resultBox").classList.toggle("bad", bad);
    $("resultSymbol").textContent = good ? "✓" : bad ? "!" : "?";
    $("resultHeadline").textContent = good ? "Device Authenticated (Unlinkable)" : bad ? "Authentication Rejected" : "Waiting for Groth16 submission";
    setText("resultMessage", a.message);
    setText("authValue", status);
    setText("authSub", a.time ? "Last check " + dateFmt(a.time) : "Awaiting Groth16 proof");
    setText("verifyMs", a.verifyMs !== undefined ? `${a.verifyMs} ms` : "—");
    setText("epochDomain", a.epoch ? `e=${a.epoch} / d=${a.domain}` : "—");
    setText("rateInfo", a.rateCount !== undefined ? `${a.rateCount} / ${a.maxRatePerEpoch}` : "—");
    setText("pseudoValue", a.P_e ? shortHex(a.P_e) : "—");
    setText("tagValue", a.T ? shortHex(a.T) : "—");
    setText("actionValue", a.action || "—");

    const rows = $("logRows");
    rows.replaceChildren();
    if (!logs.length) {
      rows.innerHTML = '<tr><td colspan="3" class="empty">No events recorded yet.</td></tr>';
    } else {
      logs.slice(0, 20).forEach((item) => {
        const tr = document.createElement("tr");
        [dateFmt(item.time), item.event, item.details].forEach((val) => {
          const td = document.createElement("td");
          td.textContent = val || "—";
          tr.appendChild(td);
        });
        rows.appendChild(tr);
      });
    }
    setText("updated", "Updated " + new Date().toLocaleTimeString());
  } catch (err) {
    setText("updated", "Gateway unreachable: " + err.message);
  }
}
refresh();
setInterval(refresh, 3000);
