(() => {
  "use strict";

  const SAMPLES = {
    "msg-phish": {
      sender: "bank-alerts@gmail.com",
      message:
        "URGENT FINAL WARNING!! Your bank account will be suspended within 24 hours due to unauthorized login. Verify your account and share your OTP immediately at http://paypa1-secure-verify.xyz/login.",
    },
    "msg-prize": {
      sender: "",
      message:
        "Congratulations! You have won $5,000 free cash prize in our lucky draw! Click here to claim your reward now: https://bit.ly/claim-prize-now !!!",
    },
    "msg-safe": {
      sender: "",
      message:
        "Hey! Are we still meeting at the coffee shop around 4 PM today to go over the project slides?",
    },
    "url-fake": "http://paypa1-account-verify-login.xyz/webscr/confirm",
    "url-ip": "http://198.51.100.42:8080/bank/login.php",
    "url-safe": "https://www.wikipedia.org/wiki/Phishing",
  };

  let historyCache = [];
  let lastResults = [];
  let showFakeBanner = true;

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    const toast = $("#toast");
    toast.textContent = msg;
    toast.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => toast.classList.add("hidden"), 2500);
  }

  function riskMeta(level) {
    switch (level) {
      case "High Risk":
        return { cls: "badge-high", color: "#ef4444" };
      case "Low Risk":
        return { cls: "badge-low", color: "#38bdf8" };
      default:
        return { cls: "badge-safe", color: "#10b981" };
    }
  }

  function updateStats(stats) {
    if (!stats) return;
    $("#stat-total").textContent = stats.total ?? 0;
    $("#stat-high").textContent = stats.high_risk ?? 0;
    $("#stat-safe").textContent = stats.safe ?? 0;
  }

  function switchTab(tabName) {
    $$(".tab").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });

    const isHistory = tabName === "history";
    $("#scanner-workspace").classList.toggle("hidden", isHistory);
    $("#history-workspace").classList.toggle("hidden", !isHistory);

    if (isHistory) {
      loadHistory();
    } else {
      $$(".tab-panel").forEach((panel) => {
        panel.classList.toggle("active", panel.id === `panel-${tabName}`);
      });
    }
  }

  function setResultState(state, message = "") {
    $("#result-placeholder").classList.toggle("hidden", state !== "empty");
    $("#result-loading").classList.toggle("hidden", state !== "loading");
    $("#result-content").classList.toggle("hidden", state !== "content");
    const err = $("#result-error");
    err.classList.toggle("hidden", state !== "error");
    if (state === "error") err.textContent = message;
  }

  function formatMetadataLabel(key) {
    return key.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function renderMetadata(metadata) {
    if (!metadata || typeof metadata !== "object") return "";
    const entries = Object.entries(metadata).filter(([k, v]) => {
      if (v === null || v === undefined || v === "") return false;
      if (k === "live_check" || k === "embedded_urls") return false;
      if (Array.isArray(v) && v.length === 0) return false;
      return true;
    });

    let html = "";
    if (entries.length) {
      html += `<h4 class="section-heading">Scan Details</h4><div class="meta-grid">`;
      for (const [key, val] of entries) {
        const display = Array.isArray(val) ? val.join(", ") : String(val);
        html += `<div class="meta-item"><span class="meta-key">${escapeHtml(formatMetadataLabel(key))}</span><span class="meta-val">${escapeHtml(display)}</span></div>`;
      }
      html += `</div>`;
    }

    if (Array.isArray(metadata.embedded_urls) && metadata.embedded_urls.length) {
      html += `<h4 class="section-heading">Embedded URLs Checked</h4><div class="findings-list">`;
      for (const u of metadata.embedded_urls) {
        const rm = riskMeta(u.risk_level);
        html += `<div class="finding-item"><div class="finding-top"><span class="finding-title" style="word-break:break-all;font-family:monospace;">${escapeHtml(u.url)}</span><span class="badge ${rm.cls}">${escapeHtml(u.score)}/100</span></div></div>`;
      }
      html += `</div>`;
    }

    if (metadata.live_check) {
      const lc = metadata.live_check;
      const sslText =
        lc.ssl_valid === true
          ? `Valid (${lc.ssl_issuer || "Trusted CA"})`
          : lc.ssl_valid === false
          ? "Invalid Certificate"
          : "Not checked";
      html += `<h4 class="section-heading">Live Network Check</h4><div class="meta-grid">
        <div class="meta-item"><span class="meta-key">DNS Resolved</span><span class="meta-val">${lc.dns_resolved ? "Yes" : "No"}</span></div>
        <div class="meta-item"><span class="meta-key">IP Address(es)</span><span class="meta-val">${escapeHtml((lc.ip_addresses || []).join(", ") || "N/A")}</span></div>
        <div class="meta-item"><span class="meta-key">SSL/TLS</span><span class="meta-val">${escapeHtml(sslText)}</span></div>
        <div class="meta-item"><span class="meta-key">Cert Expiry</span><span class="meta-val">${escapeHtml(lc.ssl_expires || "N/A")}</span></div>
      </div>`;
    }

    return html;
  }

  function fakeMeta(result) {
    const score = Number(result.score) || 0;
    const noun = result.scan_type === "url" ? "URL" : "MESSAGE";
    const status = result.fake_status || (score >= 40 ? "FAKE" : "NOT FAKE");
    const label =
      result.fake_label ||
      (status === "FAKE" ? `FAKE ${noun}` : `NOT FAKE (${noun} LOOKS SAFE)`);

    if (status === "FAKE") {
      return {
        status,
        label,
        bannerCls: "is-fake",
        badgeCls: "badge-high",
        icon: "✕",
        sub: `This ${noun.toLowerCase()} shows strong scam or spoofing indicators.`,
      };
    }
    return {
      status,
      label,
      bannerCls: "is-safe",
      badgeCls: "badge-safe",
      icon: "✓",
      sub: `No major fake or scam signs detected in this ${noun.toLowerCase()}.`,
    };
  }

  function renderSingleResult(result, index) {
    const score = Math.max(0, Math.min(100, Number(result.score) || 0));
    const rm = riskMeta(result.risk_level);
    const fm = fakeMeta(result);
    const radius = 44;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference - (score / 100) * circumference;

    const fakeBannerHtml = showFakeBanner
      ? `
        <div class="fake-banner ${fm.bannerCls}" role="status" aria-label="Fake check verdict: ${escapeHtml(fm.label)}">
          <div class="fake-banner-left">
            <span class="fake-icon" aria-hidden="true">${fm.icon}</span>
            <div>
              <p class="fake-title">${escapeHtml(fm.label)}</p>
              <p class="fake-sub">${escapeHtml(fm.sub)}</p>
            </div>
          </div>
          <span class="fake-pill">${escapeHtml(fm.status)}</span>
        </div>`
      : "";

    const findingsHtml = (result.findings || [])
      .map((f) => {
        const ptsText = f.points > 0 ? `+${f.points} risk` : "info";
        return `
          <div class="finding-item sev-${escapeHtml(f.severity || "info")}">
            <div class="finding-top">
              <span class="finding-title">${escapeHtml(f.title)}</span>
              <span class="finding-pts">${escapeHtml(ptsText)}</span>
            </div>
            <p class="finding-detail">${escapeHtml(f.detail)}</p>
          </div>`;
      })
      .join("");

    const recsHtml = (result.recommendations || [])
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");

    return `
      <article class="result-card">
        ${fakeBannerHtml}
        <div class="result-header">
          <div class="gauge-wrap" aria-label="Risk score ${score} out of 100">
            <svg viewBox="0 0 108 108">
              <circle class="gauge-track" cx="54" cy="54" r="${radius}"></circle>
              <circle
                class="gauge-progress"
                cx="54" cy="54" r="${radius}"
                stroke="${rm.color}"
                stroke-dasharray="${circumference}"
                stroke-dashoffset="${offset}"
              ></circle>
            </svg>
            <div class="gauge-center">
              <span class="gauge-score" style="color:${rm.color}">${score}</span>
              <span class="gauge-max">/ 100</span>
            </div>
          </div>

          <div class="result-summary">
            <div class="result-badges">
              <span class="badge badge-type">${escapeHtml(result.scan_type)}</span>
              <span class="badge ${rm.cls}">${escapeHtml(result.risk_level)}</span>
            </div>
            <p class="result-verdict">${escapeHtml(result.verdict)}</p>
            <p class="result-target">${escapeHtml(result.target)}</p>
          </div>
        </div>

        <div class="result-actions">
          <button type="button" class="btn btn-secondary btn-sm" data-copy-idx="${index}">Copy Summary</button>
          <button type="button" class="btn btn-ghost btn-sm" data-export-idx="${index}">Download JSON Report</button>
        </div>

        <h4 class="section-heading">Findings Breakdown (${(result.findings || []).length})</h4>
        <div class="findings-list">${findingsHtml}</div>

        ${renderMetadata(result.metadata)}

        ${
          recsHtml
            ? `<h4 class="section-heading">Safety Recommendations</h4><ul class="rec-list">${recsHtml}</ul>`
            : ""
        }
      </article>
    `;
  }

  function displayResults(results) {
    lastResults = Array.isArray(results) ? results : [results];
    const container = $("#result-content");
    container.innerHTML = lastResults.map((r, i) => renderSingleResult(r, i)).join("");
    setResultState("content");

    container.querySelectorAll("[data-copy-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const res = lastResults[Number(btn.dataset.copyIdx)];
        if (!res) return;
        const fm = fakeMeta(res);
        const lines = [
          `ScamShield ${res.scan_type.toUpperCase()} Scan`,
          `Verdict: ${fm.label} (${fm.status})`,
          `Target: ${res.target}`,
          `Risk Score: ${res.score}/100 (${res.risk_level})`,
          `Details: ${res.verdict}`,
          `Findings:`,
          ...(res.findings || []).map((f) => `- [${f.severity.toUpperCase()}] ${f.title}: ${f.detail}`),
        ];
        navigator.clipboard?.writeText(lines.join("\n")).then(
          () => showToast("Scan summary copied to clipboard."),
          () => showToast("Could not access clipboard.")
        );
      });
    });

    container.querySelectorAll("[data-export-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const res = lastResults[Number(btn.dataset.exportIdx)];
        if (!res) return;
        const blob = new Blob([JSON.stringify(res, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `scamshield-${res.scan_type}-report.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast("JSON report downloaded.");
      });
    });
  }

  async function postScan(endpoint, payload) {
    setResultState("loading");
    try {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setResultState("error", data.error || "Scan request failed.");
        return;
      }
      updateStats(data.stats);
      if (data.results) {
        displayResults(data.results);
      } else if (data.result) {
        displayResults([data.result]);
      }
    } catch {
      setResultState("error", "Could not reach the ScamShield server. Make sure app.py is running.");
    }
  }

  async function loadStats() {
    try {
      const resp = await fetch("/api/stats");
      if (!resp.ok) return;
      const data = await resp.json();
      updateStats(data.stats);
    } catch {
      // Ignore initial load errors silently
    }
  }

  async function loadHistory() {
    const typeFilter = $("#history-filter").value;
    const query = typeFilter ? `?type=${encodeURIComponent(typeFilter)}&limit=100` : "?limit=100";
    try {
      const resp = await fetch(`/api/history${query}`);
      if (!resp.ok) return;
      const data = await resp.json();
      historyCache = data.items || [];
      updateStats(data.stats);
      renderHistoryTable();
    } catch {
      showToast("Failed to load scan history.");
    }
  }

  function renderHistoryTable() {
    const term = $("#history-search").value.trim().toLowerCase();
    const filtered = historyCache.filter((item) => {
      if (!term) return true;
      return (
        item.target.toLowerCase().includes(term) ||
        item.risk_level.toLowerCase().includes(term) ||
        item.scan_type.toLowerCase().includes(term)
      );
    });

    const tbody = $("#history-tbody");
    const empty = $("#history-empty");
    if (!filtered.length) {
      tbody.innerHTML = "";
      empty.classList.remove("hidden");
      return;
    }

    empty.classList.add("hidden");
    tbody.innerHTML = filtered
      .map((item) => {
        const rm = riskMeta(item.risk_level);
        const fm = fakeMeta(item);
        const dt = (item.scanned_at || "").replace("T", " ").replace("+00:00", "");
        return `
          <tr>
            <td><span class="badge badge-type">${escapeHtml(item.scan_type)}</span></td>
            <td class="history-target" title="${escapeHtml(item.target)}">${escapeHtml(item.target)}</td>
            <td><span class="badge ${fm.badgeCls}">${escapeHtml(fm.status)}</span></td>
            <td><strong>${escapeHtml(item.score)}</strong>/100</td>
            <td><span class="badge ${rm.cls}">${escapeHtml(item.risk_level)}</span></td>
            <td>${escapeHtml(dt)}</td>
            <td>
              <div class="row-actions">
                <button type="button" class="btn btn-secondary btn-sm" data-view-id="${item.id}">View</button>
                <button type="button" class="btn btn-danger-outline btn-sm" data-delete-id="${item.id}">Delete</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("[data-view-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = Number(btn.dataset.viewId);
        const record = historyCache.find((x) => x.id === id);
        if (!record) return;
        switchTab(record.scan_type);
        displayResults([record]);
      });
    });

    tbody.querySelectorAll("[data-delete-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.deleteId);
        const resp = await fetch(`/api/history/${id}`, { method: "DELETE" });
        if (resp.ok) {
          showToast("Scan deleted.");
          loadHistory();
        }
      });
    });
  }

  // Event bindings
  $$(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $$("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.dataset.sample;
      if (key.startsWith("msg-")) {
        $("#msg-sender").value = SAMPLES[key].sender;
        $("#msg-text").value = SAMPLES[key].message;
      } else if (key.startsWith("url-")) {
        $("#url-input").value = SAMPLES[key];
      }
    });
  });

  $$("[data-clear]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const form = document.getElementById(btn.dataset.clear);
      if (form) form.reset();
      setResultState("empty");
    });
  });

  $("#form-message").addEventListener("submit", (e) => {
    e.preventDefault();
    showFakeBanner = $("#msg-show-verdict").checked;
    postScan("/api/scan/message", {
      message: $("#msg-text").value,
      sender: $("#msg-sender").value,
    });
  });

  $("#form-url").addEventListener("submit", (e) => {
    e.preventDefault();
    showFakeBanner = $("#url-show-verdict").checked;
    postScan("/api/scan/url", {
      url: $("#url-input").value,
      check_live: $("#url-live-check").checked,
    });
  });

  $("#form-all").addEventListener("submit", (e) => {
    e.preventDefault();
    showFakeBanner = $("#all-show-verdict").checked;
    postScan("/api/scan/all", {
      message: $("#all-message").value,
      url: $("#all-url").value,
      check_live: $("#all-live-check").checked,
    });
  });

  $("#history-filter").addEventListener("change", loadHistory);
  $("#history-search").addEventListener("input", renderHistoryTable);
  $("#btn-clear-history").addEventListener("click", async () => {
    if (!historyCache.length) return;
    if (!confirm("Delete all saved scan history records?")) return;
    const resp = await fetch("/api/history", { method: "DELETE" });
    if (resp.ok) {
      showToast("All scan history cleared.");
      loadHistory();
    }
  });

  loadStats();
})();
