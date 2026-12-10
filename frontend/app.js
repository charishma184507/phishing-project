/**
 * PhishGuard AI - Frontend Controller & Dashboard Logic
 */

let radarChart = null;
const RECENT_SCANS_KEY = "phishguard_recent_scans";

document.addEventListener("DOMContentLoaded", () => {
  // Initialize Lucide icons
  if (window.lucide) {
    window.lucide.createIcons();
  }

  setupNavigation();
  setupTabs();
  setupScanForm();
  setupSampleButtons();
  setupBatchForm();
  loadRecentScans();
});

// View Navigation (Single vs Batch)
function setupNavigation() {
  const singleBtn = document.getElementById("navSingleBtn");
  const batchBtn = document.getElementById("navBatchBtn");
  const singleSec = document.getElementById("singleScanSection");
  const batchSec = document.getElementById("batchScanSection");

  singleBtn.addEventListener("click", () => {
    singleSec.classList.remove("hidden");
    batchSec.classList.add("hidden");
    singleBtn.className = "px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 text-black shadow-md shadow-cyan-500/20";
    batchBtn.className = "px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-800 transition";
  });

  batchBtn.addEventListener("click", () => {
    singleSec.classList.add("hidden");
    batchSec.classList.remove("hidden");
    batchBtn.className = "px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 text-black shadow-md shadow-cyan-500/20";
    singleBtn.className = "px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-800 transition";
  });
}

// Deep Dive Tabs
function setupTabs() {
  const tabBtns = document.querySelectorAll(".tab-btn");
  tabBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      tabBtns.forEach(b => {
        b.classList.remove("border-cyan-400", "text-cyan-400");
        b.classList.add("border-transparent", "text-slate-400");
      });
      btn.classList.add("border-cyan-400", "text-cyan-400");
      btn.classList.remove("border-transparent", "text-slate-400");

      const targetId = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-content").forEach(tc => tc.classList.add("hidden"));
      const targetContent = document.getElementById(targetId);
      if (targetContent) {
        targetContent.classList.remove("hidden");
      }
    });
  });
}

// Quick Sample Buttons
function setupSampleButtons() {
  document.querySelectorAll(".sample-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const url = btn.getAttribute("data-url");
      const input = document.getElementById("urlInput");
      input.value = url;
      triggerScan(url);
    });
  });
}

// Setup Form Submission
function setupScanForm() {
  const form = document.getElementById("scanForm");
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const url = document.getElementById("urlInput").value.trim();
    if (url) {
      triggerScan(url);
    }
  });
}

// Execute Scan via API
async function triggerScan(url) {
  const loading = document.getElementById("scanLoading");
  const results = document.getElementById("resultsSection");
  const submitBtn = document.getElementById("scanSubmitBtn");
  const deepScan = document.getElementById("deepScanCheckbox").checked;

  loading.classList.remove("hidden");
  results.classList.add("hidden");
  submitBtn.disabled = true;

  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url, deep_scan: deepScan })
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: Failed to analyze target.`);
    }

    const data = await response.json();
    renderScanResults(data);
    saveToHistory(data);
  } catch (err) {
    alert(`Scan Error: ${err.message}`);
  } finally {
    loading.classList.add("hidden");
    results.classList.remove("hidden");
    submitBtn.disabled = false;
    results.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

// Render Results to UI
function renderScanResults(data) {
  const verdictCard = document.getElementById("verdictCard");
  const verdictText = document.getElementById("verdictText");
  const riskScoreValue = document.getElementById("riskScoreValue");
  const riskLevelBadge = document.getElementById("riskLevelBadge");
  const threatMeterBar = document.getElementById("threatMeterBar");
  const scanTimeValue = document.getElementById("scanTimeValue");
  const confidenceValue = document.getElementById("confidenceValue");
  const targetUrlDisplay = document.getElementById("targetUrlDisplay");

  // Reset glow classes
  verdictCard.classList.remove("glow-danger", "glow-safe", "glow-warning");

  const verdict = data.verdict;
  const score = data.risk_score;

  verdictText.textContent = verdict;
  riskScoreValue.textContent = `${score}%`;
  threatMeterBar.style.width = `${Math.min(100, Math.max(5, score))}%`;
  scanTimeValue.textContent = `${data.execution_time_ms} ms`;
  confidenceValue.textContent = `${data.confidence}%`;
  targetUrlDisplay.textContent = data.url.length > 45 ? data.url.substring(0, 42) + "..." : data.url;

  if (verdict === "PHISHING") {
    verdictCard.classList.add("glow-danger");
    verdictText.className = "text-3xl font-black tracking-tight text-red-500";
    riskScoreValue.className = "mt-2 text-5xl font-black text-red-400";
    riskLevelBadge.className = "px-2.5 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider bg-red-950 text-red-400 border border-red-800";
    riskLevelBadge.textContent = "CRITICAL THREAT";
    threatMeterBar.className = "h-full rounded-full transition-all duration-700 bg-gradient-to-r from-red-600 to-rose-500";
  } else if (verdict === "SUSPICIOUS") {
    verdictCard.classList.add("glow-warning");
    verdictText.className = "text-3xl font-black tracking-tight text-amber-400";
    riskScoreValue.className = "mt-2 text-5xl font-black text-amber-300";
    riskLevelBadge.className = "px-2.5 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider bg-amber-950 text-amber-400 border border-amber-800";
    riskLevelBadge.textContent = "SUSPICIOUS";
    threatMeterBar.className = "h-full rounded-full transition-all duration-700 bg-gradient-to-r from-amber-500 to-orange-500";
  } else {
    verdictCard.classList.add("glow-safe");
    verdictText.className = "text-3xl font-black tracking-tight text-emerald-400";
    riskScoreValue.className = "mt-2 text-5xl font-black text-emerald-300";
    riskLevelBadge.className = "px-2.5 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider bg-emerald-950 text-emerald-400 border border-emerald-800";
    riskLevelBadge.textContent = "LEGITIMATE / SAFE";
    threatMeterBar.className = "h-full rounded-full transition-all duration-700 bg-gradient-to-r from-emerald-500 to-teal-400";
  }

  // Sub-scores
  const b = data.breakdown || {};
  document.getElementById("metricLexical").textContent = `${b.lexical_risk || 0}`;
  document.getElementById("metricBrand").textContent = `${b.brand_risk || 0}`;
  document.getElementById("metricNetwork").textContent = `${b.network_security || 0}`;
  document.getElementById("metricContent").textContent = `${b.content_risk || 0}`;

  // Update Radar Chart
  renderRadarChart(b);

  // Render Risk Factors
  renderRiskFactors(data.risk_factors || []);

  // Populate Tabs
  renderLexicalTab(data.lexical_features || {});
  renderBrandTab(data.brand_intelligence || {});
  renderNetworkTab(data.network_intelligence || {});
  renderContentTab(data.content_intelligence || {});
  renderAuditTab(data.audit_log || []);

  if (window.lucide) {
    window.lucide.createIcons();
  }
}

// Chart.js Radar
function renderRadarChart(breakdown) {
  const ctx = document.getElementById("riskRadarChart").getContext("2d");
  const dataValues = [
    breakdown.lexical_risk || 0,
    breakdown.brand_risk || 0,
    breakdown.network_security || 0,
    breakdown.content_risk || 0
  ];

  if (radarChart) {
    radarChart.destroy();
  }

  radarChart = new Chart(ctx, {
    type: "radar",
    data: {
      labels: ["Lexical Risk", "Brand Impersonation", "Network/SSL", "DOM/Forms"],
      datasets: [{
        label: "Threat Vector Profile",
        data: dataValues,
        backgroundColor: "rgba(0, 242, 254, 0.2)",
        borderColor: "#00f2fe",
        pointBackgroundColor: "#00f2fe",
        pointBorderColor: "#fff",
        pointHoverBackgroundColor: "#fff",
        pointHoverBorderColor: "#00f2fe",
        borderWidth: 2
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        r: {
          angleLines: { color: "rgba(255, 255, 255, 0.1)" },
          grid: { color: "rgba(255, 255, 255, 0.1)" },
          pointLabels: {
            color: "#94a3b8",
            font: { size: 10, family: "'Plus Jakarta Sans', sans-serif" }
          },
          ticks: { display: false, min: 0, max: 100 }
        }
      },
      plugins: {
        legend: { display: false }
      }
    }
  });
}

// Explainable Risk Factors
function renderRiskFactors(factors) {
  const container = document.getElementById("riskFactorsContainer");
  const badge = document.getElementById("riskFactorCountBadge");
  container.innerHTML = "";

  badge.textContent = `${factors.length} Triggers`;

  if (factors.length === 0) {
    container.innerHTML = `
      <div class="col-span-2 p-4 rounded-xl border border-emerald-900/40 bg-emerald-950/20 text-emerald-400 text-xs flex items-center space-x-2">
        <i data-lucide="check-circle" class="w-4 h-4"></i>
        <span>No malicious patterns or deceptive triggers were detected for this URL.</span>
      </div>
    `;
    return;
  }

  factors.forEach(f => {
    let borderCls = "border-slate-800 bg-cyber-900/60";
    let badgeCls = "bg-slate-800 text-slate-300";

    if (f.severity === "CRITICAL") {
      borderCls = "border-red-900/60 bg-red-950/20";
      badgeCls = "bg-red-950 text-red-400 border border-red-800/80";
    } else if (f.severity === "HIGH") {
      borderCls = "border-orange-900/60 bg-orange-950/20";
      badgeCls = "bg-orange-950 text-orange-400 border border-orange-800/80";
    } else if (f.severity === "MEDIUM") {
      borderCls = "border-amber-900/60 bg-amber-950/20";
      badgeCls = "bg-amber-950 text-amber-400 border border-amber-800/80";
    }

    const card = document.createElement("div");
    card.className = `p-4 rounded-xl border ${borderCls} flex flex-col justify-between space-y-2`;
    card.innerHTML = `
      <div class="flex items-start justify-between gap-2">
        <span class="font-bold text-xs text-white">${escapeHtml(f.title)}</span>
        <span class="text-[10px] font-bold uppercase px-2 py-0.5 rounded ${badgeCls}">${f.severity}</span>
      </div>
      <p class="text-xs text-slate-400">${escapeHtml(f.description)}</p>
      <div class="text-[10px] text-cyan-400/80 uppercase font-mono">${escapeHtml(f.category)}</div>
    `;
    container.appendChild(card);
  });
}

// Lexical Features Tab
function renderLexicalTab(features) {
  const grid = document.getElementById("lexicalGrid");
  grid.innerHTML = "";

  const featureItems = [
    { label: "URL Length", val: features.url_length },
    { label: "Domain Length", val: features.domain_length },
    { label: "Subdomains", val: features.num_subdomains },
    { label: "Dot (.) Count", val: features.num_dots },
    { label: "Hyphen (-) Count", val: features.num_hyphens },
    { label: "Digit Ratio", val: `${((features.digit_ratio || 0) * 100).toFixed(1)}%` },
    { label: "Domain Entropy", val: features.domain_entropy },
    { label: "Top Level Domain", val: `.${features.tld}` },
    { label: "Is Raw IP Host", val: features.is_ip_address ? "YES" : "No", alert: features.is_ip_address },
    { label: "Suspicious TLD", val: features.is_suspicious_tld ? "YES" : "No", alert: features.is_suspicious_tld },
    { label: "HTTPS Scheme", val: features.is_https ? "Yes" : "NO", alert: !features.is_https },
    { label: "HTTPS in Domain", val: features.has_https_in_domain ? "YES" : "No", alert: features.has_https_in_domain },
    { label: "URL Shortener", val: features.is_shortened ? "YES" : "No", alert: features.is_shortened },
    { label: "Non-standard Port", val: features.has_non_standard_port ? "YES" : "No", alert: features.has_non_standard_port },
    { label: "Auth Keywords", val: (features.matched_keywords || []).join(", ") || "None" },
    { label: "Longest Token", val: `${features.longest_token_length} chars` }
  ];

  featureItems.forEach(item => {
    const card = document.createElement("div");
    const valClass = item.alert ? "text-red-400 font-bold" : "text-slate-200 font-medium";
    card.className = "p-3 rounded-lg border border-slate-800/80 bg-cyber-900/60";
    card.innerHTML = `
      <div class="text-[10px] text-slate-400 uppercase tracking-wide">${escapeHtml(item.label)}</div>
      <div class="text-xs ${valClass} mt-1 truncate font-mono">${escapeHtml(String(item.val ?? "N/A"))}</div>
    `;
    grid.appendChild(card);
  });
}

// Brand Tab
function renderBrandTab(brand) {
  const box = document.getElementById("brandDetailBox");
  if (brand.is_spoofing) {
    box.innerHTML = `
      <div class="flex items-start space-x-3 text-red-400">
        <i data-lucide="shield-alert" class="w-6 h-6 mt-1 flex-shrink-0"></i>
        <div class="space-y-2">
          <h4 class="font-bold text-sm text-white">Brand Impersonation Detected</h4>
          <p class="text-xs text-slate-300">${escapeHtml(brand.details)}</p>
          <div class="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 text-xs font-mono">
            <div class="p-2 rounded bg-slate-900/80 border border-slate-800">
              <span class="text-slate-500 block text-[10px]">TARGET BRAND</span>
              <strong class="text-white">${escapeHtml((brand.target_brand || "").toUpperCase())}</strong>
            </div>
            <div class="p-2 rounded bg-slate-900/80 border border-slate-800">
              <span class="text-slate-500 block text-[10px]">SPOOF STRATEGY</span>
              <strong class="text-amber-400">${escapeHtml(brand.spoof_type)}</strong>
            </div>
            <div class="p-2 rounded bg-slate-900/80 border border-slate-800">
              <span class="text-slate-500 block text-[10px]">SIMILARITY INDEX</span>
              <strong class="text-red-400">${((brand.similarity_score || 0) * 100).toFixed(0)}%</strong>
            </div>
          </div>
        </div>
      </div>
    `;
  } else if (brand.spoof_type === "legitimate_match") {
    box.innerHTML = `
      <div class="flex items-start space-x-3 text-emerald-400">
        <i data-lucide="badge-check" class="w-6 h-6 mt-1 flex-shrink-0"></i>
        <div>
          <h4 class="font-bold text-sm text-white">Verified Authentic Brand Portal</h4>
          <p class="text-xs text-slate-300 mt-1">${escapeHtml(brand.details)}</p>
        </div>
      </div>
    `;
  } else {
    box.innerHTML = `
      <div class="flex items-center space-x-3 text-slate-400">
        <i data-lucide="info" class="w-5 h-5 flex-shrink-0"></i>
        <span class="text-xs">No brand typosquatting or homoglyph substitutions identified.</span>
      </div>
    `;
  }
}

// Network / DNS / SSL Tab
function renderNetworkTab(network) {
  const box = document.getElementById("networkDetailBox");
  if (!network || (!network.dns && !network.ssl)) {
    box.innerHTML = `<div class="text-xs text-slate-500">Live network probe was skipped (Deep scan disabled).</div>`;
    return;
  }

  const dns = network.dns || {};
  const ssl = network.ssl || {};

  box.innerHTML = `
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div class="p-4 rounded-xl border border-slate-800 bg-cyber-900/60 space-y-2">
        <h4 class="font-bold text-xs uppercase text-slate-400 flex items-center space-x-1.5">
          <i data-lucide="server" class="w-4 h-4 text-cyan-400"></i>
          <span>DNS Resolution Status</span>
        </h4>
        <div class="text-xs space-y-1">
          <p class="flex justify-between">
            <span class="text-slate-400">Resolves:</span>
            <strong class="${dns.resolves ? 'text-emerald-400' : 'text-red-400'}">${dns.resolves ? 'YES' : 'NO'}</strong>
          </p>
          <p class="flex justify-between">
            <span class="text-slate-400">Primary IP:</span>
            <strong class="font-mono text-white">${escapeHtml(dns.primary_ip || 'None')}</strong>
          </p>
          <p class="flex justify-between">
            <span class="text-slate-400">Resolved A-Records:</span>
            <span class="font-mono text-slate-300">${(dns.ips || []).join(', ') || 'None'}</span>
          </p>
          ${dns.error ? `<p class="text-red-400 text-[11px] pt-1">${escapeHtml(dns.error)}</p>` : ''}
        </div>
      </div>

      <div class="p-4 rounded-xl border border-slate-800 bg-cyber-900/60 space-y-2">
        <h4 class="font-bold text-xs uppercase text-slate-400 flex items-center space-x-1.5">
          <i data-lucide="lock" class="w-4 h-4 text-cyan-400"></i>
          <span>SSL / TLS Certificate</span>
        </h4>
        <div class="text-xs space-y-1">
          <p class="flex justify-between">
            <span class="text-slate-400">Has SSL:</span>
            <strong class="${ssl.has_ssl ? 'text-emerald-400' : 'text-red-400'}">${ssl.has_ssl ? 'YES' : 'NO'}</strong>
          </p>
          <p class="flex justify-between">
            <span class="text-slate-400">Issuer:</span>
            <span class="font-mono text-white">${escapeHtml(ssl.issuer || 'Unknown')}</span>
          </p>
          <p class="flex justify-between">
            <span class="text-slate-400">Self-Signed:</span>
            <strong class="${ssl.is_self_signed ? 'text-red-400' : 'text-slate-300'}">${ssl.is_self_signed ? 'YES (High Risk)' : 'No'}</strong>
          </p>
          <p class="flex justify-between">
            <span class="text-slate-400">Days Remaining:</span>
            <span class="font-mono text-white">${ssl.days_until_expiration !== null ? ssl.days_until_expiration + ' days' : 'N/A'}</span>
          </p>
          ${ssl.verification_error ? `<p class="text-red-400 text-[11px] pt-1">${escapeHtml(ssl.verification_error)}</p>` : ''}
        </div>
      </div>
    </div>
  `;
}

// Content / DOM Tab
function renderContentTab(content) {
  const box = document.getElementById("contentDetailBox");
  if (!content) {
    box.innerHTML = `<div class="text-xs text-slate-500">Live webpage DOM analysis was skipped (Deep scan disabled).</div>`;
    return;
  }

  if (!content.fetched) {
    box.innerHTML = `
      <div class="p-4 rounded-xl border border-slate-800 bg-cyber-900/60 text-xs text-slate-400">
        <div class="text-amber-400 font-semibold mb-1">Webpage Fetch Unsuccessful</div>
        <p>${escapeHtml(content.error || 'Server did not respond to HTTP probe.')}</p>
      </div>
    `;
    return;
  }

  box.innerHTML = `
    <div class="p-4 rounded-xl border border-slate-800 bg-cyber-900/60 space-y-3">
      <div class="flex items-center justify-between border-b border-slate-800 pb-2">
        <span class="text-xs text-slate-400">Document Title:</span>
        <strong class="text-xs text-white">${escapeHtml(content.page_title || 'Untitled Document')}</strong>
      </div>
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
        <div class="p-2 rounded bg-slate-900/80 border border-slate-800">
          <span class="text-slate-500 block text-[10px]">PASSWORD FORM</span>
          <strong class="${content.has_password_input ? 'text-amber-400' : 'text-slate-300'}">${content.has_password_input ? 'Present' : 'None'}</strong>
        </div>
        <div class="p-2 rounded bg-slate-900/80 border border-slate-800">
          <span class="text-slate-500 block text-[10px]">INSECURE ACTION (HTTP)</span>
          <strong class="${content.has_insecure_form_action ? 'text-red-400 font-bold' : 'text-slate-300'}">${content.has_insecure_form_action ? 'DETECTED' : 'Clean'}</strong>
        </div>
        <div class="p-2 rounded bg-slate-900/80 border border-slate-800">
          <span class="text-slate-500 block text-[10px]">EXTERNAL FORM TARGET</span>
          <strong class="${content.has_external_form_action ? 'text-red-400 font-bold' : 'text-slate-300'}">${content.has_external_form_action ? 'DETECTED' : 'Clean'}</strong>
        </div>
        <div class="p-2 rounded bg-slate-900/80 border border-slate-800">
          <span class="text-slate-500 block text-[10px]">HIDDEN IFRAME</span>
          <strong class="${content.has_hidden_iframe ? 'text-red-400' : 'text-slate-300'}">${content.has_hidden_iframe ? 'Present' : 'None'}</strong>
        </div>
      </div>
    </div>
  `;
}

// Audit Tab
function renderAuditTab(audit) {
  const container = document.getElementById("auditTimelineContainer");
  container.innerHTML = "";

  if (!audit || audit.length === 0) {
    container.innerHTML = `<div class="text-xs text-slate-500">No audit steps recorded.</div>`;
    return;
  }

  audit.forEach((step, idx) => {
    const item = document.createElement("div");
    item.className = "flex items-start space-x-3 text-xs";
    item.innerHTML = `
      <div class="w-5 h-5 rounded-full bg-cyan-950 border border-cyan-500/50 flex items-center justify-center text-[10px] text-cyan-400 font-bold mt-0.5">
        ${idx + 1}
      </div>
      <div>
        <div class="font-bold text-white">${escapeHtml(step.step)}</div>
        <div class="text-slate-400 text-[11px]">${escapeHtml(step.detail)}</div>
      </div>
    `;
    container.appendChild(item);
  });
}

// Batch Scanner Logic
function setupBatchForm() {
  const form = document.getElementById("batchForm");
  const sampleBtn = document.getElementById("loadSampleBatchBtn");
  const textarea = document.getElementById("batchInput");
  const exportBtn = document.getElementById("exportBatchJsonBtn");

  let lastBatchResults = [];

  sampleBtn.addEventListener("click", () => {
    textarea.value = [
      "https://www.google.com",
      "https://github.com/torvalds/linux",
      "http://paypal.com.account-update.secureserver.xyz/webscr/login.php",
      "http://www.paypa1.com/login",
      "http://192.168.1.100/secure-banking/login.php",
      "http://appleid-apple-support.icu/auth/login",
      "http://https-chase-banking-secure.top/auth/verify"
    ].join("\n");
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = textarea.value.trim();
    if (!raw) return;

    const urls = raw.split("\n").map(l => l.trim()).filter(l => l.length > 0);
    const submitBtn = document.getElementById("batchSubmitBtn");
    submitBtn.disabled = true;

    try {
      const resp = await fetch("/api/batch-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls: urls })
      });

      const data = await resp.json();
      lastBatchResults = data.results || [];
      renderBatchResults(lastBatchResults);
    } catch (err) {
      alert(`Batch Scan Error: ${err.message}`);
    } finally {
      submitBtn.disabled = false;
    }
  });

  exportBtn.addEventListener("click", () => {
    if (!lastBatchResults.length) return;
    const blob = new Blob([JSON.stringify(lastBatchResults, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phishguard_batch_results_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
}

function renderBatchResults(results) {
  const card = document.getElementById("batchResultsCard");
  const tbody = document.getElementById("batchTableBody");
  const stats = document.getElementById("batchSummaryStats");

  tbody.innerHTML = "";
  card.classList.remove("hidden");

  let phishingCount = 0;
  let safeCount = 0;

  results.forEach(r => {
    const tr = document.createElement("tr");
    tr.className = "hover:bg-slate-800/40 transition";

    let verdictCls = "text-emerald-400";
    if (r.verdict === "PHISHING") {
      verdictCls = "text-red-400 font-bold";
      phishingCount++;
    } else if (r.verdict === "SUSPICIOUS") {
      verdictCls = "text-amber-400 font-bold";
    } else {
      safeCount++;
    }

    const topFactor = (r.risk_factors && r.risk_factors[0]) ? r.risk_factors[0].title : "Clean";

    tr.innerHTML = `
      <td class="py-2.5 px-3 ${verdictCls}">${r.verdict}</td>
      <td class="py-2.5 px-3 text-white">${r.risk_score}%</td>
      <td class="py-2.5 px-3 text-slate-300 max-w-xs truncate" title="${escapeHtml(r.url)}">${escapeHtml(r.url)}</td>
      <td class="py-2.5 px-3 text-slate-400 truncate max-w-xs">${escapeHtml(topFactor)}</td>
      <td class="py-2.5 px-3 text-right">
        <button class="text-cyan-400 hover:underline inspect-btn text-[11px]" data-url="${escapeHtml(r.url)}">
          Inspect
        </button>
      </td>
    `;
    tbody.appendChild(tr);
  });

  stats.textContent = `${results.length} URLs Scanned (${phishingCount} Phishing, ${safeCount} Safe)`;

  document.querySelectorAll(".inspect-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const url = btn.getAttribute("data-url");
      document.getElementById("navSingleBtn").click();
      document.getElementById("urlInput").value = url;
      triggerScan(url);
    });
  });
}

// Local Storage History
function saveToHistory(scanData) {
  try {
    let list = JSON.parse(localStorage.getItem(RECENT_SCANS_KEY) || "[]");
    list = [scanData, ...list.filter(x => x.url !== scanData.url)].slice(0, 10);
    localStorage.setItem(RECENT_SCANS_KEY, JSON.stringify(list));
    loadRecentScans();
  } catch (e) {}
}

function loadRecentScans() {
  const container = document.getElementById("recentScansContainer");
  const clearBtn = document.getElementById("clearHistoryBtn");

  try {
    const list = JSON.parse(localStorage.getItem(RECENT_SCANS_KEY) || "[]");
    if (!list.length) {
      container.innerHTML = `<div class="text-slate-500 py-2 text-center">No recent scans recorded yet.</div>`;
      return;
    }

    container.innerHTML = "";
    list.forEach(item => {
      const row = document.createElement("div");
      row.className = "py-2 flex items-center justify-between hover:bg-slate-800/30 px-2 rounded cursor-pointer transition";

      let badgeCls = item.verdict === "PHISHING" ? "text-red-400" : (item.verdict === "SUSPICIOUS" ? "text-amber-400" : "text-emerald-400");

      row.innerHTML = `
        <div class="flex items-center space-x-3 truncate">
          <span class="font-bold text-[10px] uppercase ${badgeCls}">${item.verdict}</span>
          <span class="font-mono text-slate-300 truncate max-w-md">${escapeHtml(item.url)}</span>
        </div>
        <div class="text-[11px] text-slate-500 flex items-center space-x-2">
          <span>${item.risk_score}% Risk</span>
          <span class="text-cyan-400 hover:underline">Re-scan</span>
        </div>
      `;

      row.addEventListener("click", () => {
        document.getElementById("navSingleBtn").click();
        document.getElementById("urlInput").value = item.url;
        triggerScan(item.url);
      });

      container.appendChild(row);
    });

    clearBtn.onclick = () => {
      localStorage.removeItem(RECENT_SCANS_KEY);
      loadRecentScans();
    };
  } catch (e) {}
}

function escapeHtml(str) {
  if (!str) return "";
  return str.replace(/[&<>'"]/g, tag => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    "'": '&#39;',
    '"': '&quot;'
  }[tag] || tag));
}
