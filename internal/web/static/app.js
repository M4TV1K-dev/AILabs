// State
let currentTask = null;
let pollingInterval = null;
let selectedProfile = "aggressive";

document.addEventListener("DOMContentLoaded", () => {
  initApp();
  setupEventListeners();
});

async function initApp() {
  await loadProfiles();
  await loadConfig();
  await loadTasks();
  checkLLMStatus();
  setInterval(checkLLMStatus, 8000);
}

function setupEventListeners() {
  // Target Input Validation
  const targetInput = document.getElementById("target-input");
  targetInput.addEventListener("input", (e) => {
    validateTargetLive(e.target.value);
  });

  // Start Scan
  document.getElementById("btn-start-scan").addEventListener("click", () => {
    startScan();
  });

  // Settings Modal
  document.getElementById("btn-open-settings").addEventListener("click", () => {
    openSettingsModal();
  });
  document.getElementById("btn-close-settings").addEventListener("click", () => {
    closeSettingsModal();
  });
  document.getElementById("btn-save-settings").addEventListener("click", saveSettings);
  document.getElementById("btn-test-llm").addEventListener("click", testLLMConnection);

  // Tabs switching
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));

      btn.classList.add("active");
      const targetId = btn.getAttribute("data-tab");
      document.getElementById(targetId).classList.add("active");
    });
  });

  // Report actions
  document.getElementById("btn-download-md").addEventListener("click", downloadReport);
  document.getElementById("btn-reanalyze").addEventListener("click", reanalyzeTask);
  document.getElementById("btn-print").addEventListener("click", () => window.print());
  document.getElementById("btn-copy-json").addEventListener("click", copyJSONManifest);

  const btnCopyDataset = document.getElementById("btn-copy-dataset");
  if (btnCopyDataset) btnCopyDataset.addEventListener("click", copyLLMDataset);

  // Debug & verification actions
  const btnCopyRawAI = document.getElementById("btn-copy-raw-ai");
  if (btnCopyRawAI) btnCopyRawAI.addEventListener("click", copyRawAI);

  const btnCopyReasoning = document.getElementById("btn-copy-ai-reasoning");
  if (btnCopyReasoning) btnCopyReasoning.addEventListener("click", copyAIReasoning);

  const btnCopyXML = document.getElementById("btn-copy-xml");
  if (btnCopyXML) btnCopyXML.addEventListener("click", copyRawXML);

  const btnDownloadTech = document.getElementById("btn-download-tech");
  if (btnDownloadTech) btnDownloadTech.addEventListener("click", downloadTechReport);
}

// Load available profiles from Go backend
async function loadProfiles() {
  try {
    const res = await fetch("/api/profiles");
    const profiles = await res.json();
    const container = document.getElementById("profiles-container");
    container.innerHTML = "";

    profiles.forEach((p) => {
      const card = document.createElement("div");
      card.className = `profile-card ${p.id === selectedProfile ? "active" : ""}`;
      card.onclick = () => selectProfile(p.id);
      card.innerHTML = `
        <div class="profile-card-header">
          <span>${p.name}</span>
          <span class="profile-badge">${p.id}</span>
        </div>
        <div class="profile-desc">${p.description}</div>
      `;
      container.appendChild(card);
    });
  } catch (err) {
    console.error("Failed to load profiles:", err);
  }
}

function selectProfile(profileId) {
  selectedProfile = profileId;
  document.querySelectorAll(".profile-card").forEach((c) => {
    if (c.innerHTML.includes(profileId)) {
      c.classList.add("active");
    } else {
      c.classList.remove("active");
    }
  });
}

function validateTargetLive(val) {
  const feedback = document.getElementById("target-feedback");
  val = val.trim();
  if (!val) {
    feedback.innerText = "Укажите IP (192.168.1.1), CIDR (192.168.1.0/24) или домен";
    feedback.style.color = "var(--text-dim)";
    return false;
  }
  // Basic validation check
  const ipPattern = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/;
  const domainPattern = /^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
  if (ipPattern.test(val) || domainPattern.test(val) || val === "localhost") {
    feedback.innerText = "✓ Корректный формат цели";
    feedback.style.color = "var(--risk-green)";
    return true;
  } else {
    feedback.innerText = "⚠ Проверьте формат цели (IP/домен)";
    feedback.style.color = "var(--risk-yellow)";
    return false;
  }
}

// Start Audit Task
async function startScan() {
  const target = document.getElementById("target-input").value.trim();

  if (!target) {
    alert("Пожалуйста, укажите цель сканирования!");
    return;
  }

  const isExpress = document.getElementById("mode-express") && document.getElementById("mode-express").checked;

  const payload = {
    target: target,
    profile_id: selectedProfile,
    is_demo: false,
    no_llm: isExpress,
  };

  try {
    const res = await fetch("/api/tasks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const errData = await res.json();
      alert("Ошибка запуска аудита: " + (errData.error || res.statusText));
      return;
    }

    const task = await res.json();
    currentTask = task;
    switchViewToTask(task);
    startPolling(task.id);
    loadTasks();
  } catch (err) {
    alert("Ошибка соединения с бэкендом: " + err.message);
  }
}

function startPolling(taskId) {
  if (pollingInterval) clearInterval(pollingInterval);
  pollingInterval = setInterval(async () => {
    try {
      const res = await fetch(`/api/tasks/${taskId}`);
      if (!res.ok) return;
      const task = await res.json();
      currentTask = task;
      updateTaskUI(task);

      if (task.status === "completed" || task.status === "failed") {
        clearInterval(pollingInterval);
        pollingInterval = null;
        loadTasks();
      }
    } catch (e) {
      console.error("Polling error:", e);
    }
  }, 900);
}

function updateTaskUI(task) {
  // Update Stepper
  updateStepper(task.status);

  // Update Logs Terminal
  const terminal = document.getElementById("terminal-logs");
  if (task.logs && task.logs.length) {
    terminal.innerText = task.logs.join("\n");
    terminal.scrollTop = terminal.scrollHeight;
  }

  // If currently analyzing in LLM, show live progress
  if (task.status === "analyzing_llm") {
    const reportElem = document.getElementById("report-content");
    reportElem.innerHTML = `
      <div style="text-align:center; padding: 2.5rem 1rem; color: var(--accent-blue);">
        <div style="font-size: 2.5rem; margin-bottom: 0.75rem; animation: pulse 1.5s infinite;">🧠</div>
        <h3 style="color:#fff;">Локальная нейросеть анализирует скан...</h3>
        <p style="color: var(--text-muted); font-size: 0.85rem; margin-top: 0.5rem; max-width: 500px; margin-left: auto; margin-right: auto;">
          Модель изучает порты, версии и CVE, формируя отчет для директора. Генерация на локальном железе занимает 1–2 минуты, дождитесь завершения.
        </p>
      </div>
    `;
  }

  // If completed, update metrics and content tabs
  if (task.status === "completed" && task.manifest) {
    document.getElementById("metric-target").innerText = task.manifest.target_metadata.ip || task.target;
    document.getElementById("metric-os").innerText = task.manifest.target_metadata.os_detected || "Не определена";
    document.getElementById("metric-ports").innerText = task.manifest.open_services.length;

    let cveCount = 0;
    task.manifest.open_services.forEach((s) => {
      if (s.reported_cves) cveCount += s.reported_cves.length;
    });
    document.getElementById("metric-cves").innerText = cveCount;
    document.getElementById("metric-duration").innerText = task.duration || "-";

    // 1. Render AI Markdown Report (Primary View)
    const reportElem = document.getElementById("report-content");
    reportElem.innerHTML = renderAIReport(task.llm_report || "Отчет формируется...");

    // 2. Render Raw AI Debug View
    const rawAIElem = document.getElementById("raw-ai-content");
    const rawReasoningElem = document.getElementById("raw-ai-reasoning");
    const rawAIChars = document.getElementById("raw-ai-chars");
    const rawReasoningChars = document.getElementById("raw-ai-reasoning-chars");

    const rawResponse = task.ai_response || "(Сырой ответ модели не сохранен)";
    if (rawAIElem) rawAIElem.innerText = rawResponse;
    if (rawAIChars) rawAIChars.innerText = `${rawResponse.length} симв.`;

    const rawReasoning = task.ai_reasoning || "(Мыслительные токены / reasoning_content не зафиксированы)";
    if (rawReasoningElem) rawReasoningElem.innerText = rawReasoning;
    if (rawReasoningChars) rawReasoningChars.innerText = `${rawReasoning.length} симв.`;

    const modelBadge = document.getElementById("raw-ai-model-badge");
    if (modelBadge) {
      modelBadge.innerText = `🤖 LLM: ${task.profile ? task.profile.name : "Аналитик"}`;
    }

    // 3. Render Technical Verification Report (Сверка)
    const techReportElem = document.getElementById("tech-report-content");
    if (techReportElem) {
      techReportElem.innerHTML = renderMarkdown(task.tech_report || "Технический отчет не сформирован.");
    }

    // 4. Render Services Table
    renderServicesTable(task.manifest.open_services);

    // 5. Render LLM Dataset & Full JSON Manifest
    const datasetElem = document.getElementById("json-llm-dataset");
    if (datasetElem) {
      datasetElem.innerText = task.llm_dataset
        ? JSON.stringify(task.llm_dataset, null, 2)
        : "// Датасет не сформирован";
    }
    document.getElementById("json-manifest").innerText = JSON.stringify(task.manifest, null, 2);

    // 6. Render Raw XML
    document.getElementById("raw-xml-content").innerText = task.raw_xml || "(Сырой XML не сохранен)";
  }
}

function updateStepper(status) {
  const steps = ["step-scan", "step-norm", "step-llm", "step-report"];
  steps.forEach((s) => {
    const el = document.getElementById(s);
    el.classList.remove("active", "done");
  });

  if (status === "scanning") {
    document.getElementById("step-scan").classList.add("active");
  } else if (status === "normalizing") {
    document.getElementById("step-scan").classList.add("done");
    document.getElementById("step-norm").classList.add("active");
  } else if (status === "analyzing_llm") {
    document.getElementById("step-scan").classList.add("done");
    document.getElementById("step-norm").classList.add("done");
    document.getElementById("step-llm").classList.add("active");
  } else if (status === "completed") {
    steps.forEach((s) => document.getElementById(s).classList.add("done"));
  }
}

function renderServicesTable(services) {
  const tbody = document.getElementById("services-tbody");
  tbody.innerHTML = "";

  if (!services || !services.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color:var(--text-dim);">Открытых портов не обнаружено</td></tr>`;
    return;
  }

  services.forEach((s) => {
    let cveBadges = "";
    if (s.reported_cves && s.reported_cves.length > 0) {
      const items = s.reported_cves
        .map((c) => {
          const cls = c.cvss >= 7.5 ? "critical" : "high";
          const bdu = c.bdu_id ? ` · ${escapeHtml(c.bdu_id)}` : "";
          return `<span class="cve-badge ${cls}" title="${escapeHtml(c.type || "")}">${escapeHtml(c.id)}${bdu} (CVSS ${c.cvss})</span>`;
        })
        .join("");
      cveBadges = `<div class="cve-badge-list">${items}</div>`;
    } else {
      cveBadges = `<span style="color:var(--text-dim); font-size:0.75rem;">Уязвимостей не выявлено</span>`;
    }

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${s.port}</strong>/${s.protocol}</td>
      <td><code>${s.service}</code></td>
      <td>${s.product || "-"}</td>
      <td>${s.version || "-"}</td>
      <td>${cveBadges}</td>
    `;
    tbody.appendChild(tr);
  });
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatReportInline(text) {
  const codeSpans = [];
  let out = escapeHtml(text);

  // Protect inline code spans first, converting `CVE-...`, `BDU:...`, and `CVSS ...` directly into pills
  out = out.replace(/`([^`]+)`/g, (_, inner) => {
    const trimmed = inner.trim();
    if (/^CVE-\d{4}-\d+$/i.test(trimmed)) {
      const idx = codeSpans.length;
      codeSpans.push(`<span class="cve-pill">${trimmed.toUpperCase()}</span>`);
      return `\u0000CODE${idx}\u0000`;
    }
    if (/^BDU:\d{4}-\d+$/i.test(trimmed)) {
      const idx = codeSpans.length;
      codeSpans.push(`<span class="bdu-pill">${trimmed.toUpperCase()}</span>`);
      return `\u0000CODE${idx}\u0000`;
    }
    if (/^CVSS\s*:?\s*\d+(?:\.\d+)?$/i.test(trimmed)) {
      const idx = codeSpans.length;
      codeSpans.push(`<span class="cvss-pill">${trimmed}</span>`);
      return `\u0000CODE${idx}\u0000`;
    }
    if (/\b(?:CVE|BDU)[:\-]\d{4}-\d+\b/i.test(trimmed)) {
      const formatted = trimmed
        .replace(/\b(CVE-\d{4}-\d+)\b/gi, '<span class="cve-pill">$1</span>')
        .replace(/\b(BDU:\d{4}-\d+)\b/gi, '<span class="bdu-pill">$1</span>')
        .replace(/\b(CVSS\s*:?\s*\d+(?:\.\d+)?)\b/gi, '<span class="cvss-pill">$1</span>');
      const idx = codeSpans.length;
      codeSpans.push(formatted);
      return `\u0000CODE${idx}\u0000`;
    }
    const idx = codeSpans.length;
    codeSpans.push(`<code>${inner}</code>`);
    return `\u0000CODE${idx}\u0000`;
  });

  // Bold & Italic (clean up redundant double colons like **Порт:** : -> **Порт:**)
  out = out.replace(/\*\*([^*]+?):\*\*\s*:/g, "<strong>$1:</strong>");
  out = out.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  out = out.replace(/(^|[^*])\*([^*]+)\*/g, "$1<em>$2</em>");

  // Inline CVE, BDU & CVSS Pills
  out = out.replace(/\b(CVE-\d{4}-\d+)\b/gi, (m) => `<span class="cve-pill">${m.toUpperCase()}</span>`);
  out = out.replace(/\b(BDU:\d{4}-\d+)\b/gi, (m) => `<span class="bdu-pill">${m.toUpperCase()}</span>`);
  out = out.replace(/\b(CVSS\s*(?:Рейтинг\s*)?:?\s*\d+(?:\.\d+)?)\b/gi, '<span class="cvss-pill">$1</span>');

  // Restore protected code spans
  out = out.replace(/\u0000CODE(\d+)\u0000/g, (_, idx) => codeSpans[Number(idx)]);
  return out;
}

function detectOverallSeverity(md) {
  const lines = md.split(/\r?\n/);

  // 1. Check explicit risk line or header first ("- **Уровень риска:** 🔴 Критический" or "## 🚨 Уровень критичности...")
  const riskLine =
    lines.find((l) => /^[-*]?\s*\*?\*?Уровень риска\*?\*?:/i.test(l.trim())) ||
    lines.find((l) => /^##\s*(?:🚨|Уровень критичности|Ценность инцидента)/i.test(l.trim())) ||
    "";

  if (riskLine) {
    if (riskLine.includes("🔴") || /КРИТИЧЕСК/i.test(riskLine)) return "critical";
    if (riskLine.includes("🟡") || /СРЕДН|ПОВЫШЕН/i.test(riskLine)) return "warning";
    if (riskLine.includes("🟢") || /НИЗК|ШТАТН/i.test(riskLine)) return "safe";
  }

  // 2. Check service risk markers across lines (ignore negated mentions of "критических ... не выявлено")
  const hasCriticalService = lines.some((l) => /^([-*]|###)\s*(\*\*|\[)?\s*(🔴|⛔)/.test(l.trim()));
  if (hasCriticalService) return "critical";

  const hasWarningService = lines.some((l) => /^([-*]|###)\s*(\*\*|\[)?\s*(🟡|⚠️)/.test(l.trim()));
  if (hasWarningService) return "warning";

  const hasSafeService = lines.some((l) => /^([-*]|###)\s*(\*\*|\[)?\s*(🟢|✅)/.test(l.trim()));
  if (hasSafeService) return "safe";

  // 3. Fallback text check excluding negations
  const cleaned = md.replace(/(?:критических|уязвимостей)[^.\n]{0,40}не\s+(?:выявлено|обнаружено|найдено|зафиксировано)/gi, "");
  if (cleaned.includes("🔴") || /КРИТИЧЕСК/i.test(cleaned)) return "critical";
  if (cleaned.includes("🟡") || /СРЕДН|ПОВЫШЕН/i.test(cleaned)) return "warning";
  if (cleaned.includes("🟢") || /НИЗК|ШТАТН/i.test(cleaned)) return "safe";
  return "";
}

function renderServiceBulletCard(icon, rawTitle, rawBody) {
  let cardClass = "threat-safe";
  let normalizedIcon = "🟢";
  if (icon === "🔴" || icon === "⛔") {
    cardClass = "threat-critical";
    normalizedIcon = "🔴";
  } else if (icon === "🟡" || icon === "⚠️") {
    cardClass = "threat-warning";
    normalizedIcon = "🟡";
  }

  const cleanTitle = rawTitle.replace(/:+$/, "").trim();
  const body = rawBody.trim();
  if (!body) {
    return `<div class="service-incident-card ${cardClass}"><div class="service-card-title">${normalizedIcon} ${formatReportInline(cleanTitle)}</div></div>`;
  }

  // Split pipe-delimited segments (e.g. "описание | **CVE:** ... | **Действие:** ...")
  const segments = body
    .split(/\s*\|\s*/)
    .map((s) => s.trim())
    .filter(Boolean);

  let bodyHtml = "";
  if (segments.length > 1) {
    const rows = segments
      .map((seg) => {
        if (/^\*\*Действие:?\*\*/i.test(seg)) {
          return `<div class="service-meta-row action">${formatReportInline(seg)}</div>`;
        }
        if (/^\*\*CVE:?\*\*/i.test(seg)) {
          return `<div class="service-meta-row cve">${formatReportInline(seg)}</div>`;
        }
        return `<div class="service-meta-row">${formatReportInline(seg)}</div>`;
      })
      .join("");
    bodyHtml = `<div class="service-card-body">${rows}</div>`;
  } else {
    bodyHtml = `<div class="service-card-body"><div class="service-meta-row">${formatReportInline(body)}</div></div>`;
  }

  return `<div class="service-incident-card ${cardClass}"><div class="service-card-title">${normalizedIcon} ${formatReportInline(cleanTitle)}</div>${bodyHtml}</div>`;
}

// Smart AI report renderer that parses structured markdown line-by-line,
// ensures service cards never nest or overlap, and formats CVE items cleanly.
function renderAIReport(md) {
  if (!md) return "<em>Отчет формируется...</em>";

  const severity = detectOverallSeverity(md);
  let bannerHtml = "";
  if (severity === "critical") {
    bannerHtml = `
      <div class="incident-banner critical">
        <div class="banner-left">
          <div class="banner-icon">🚨</div>
          <div>
            <div class="banner-title">КРИТИЧЕСКИЙ УРОВЕНЬ УГРОЗЫ • Ценность инцидента: Высокая (Критическая)</div>
            <div class="banner-desc">Выявлены критические уязвимости высокого приоритета. Высокая вероятность компрометации узла.</div>
          </div>
        </div>
        <div class="banner-badge red">НЕМЕДЛЕННАЯ РЕАКЦИЯ</div>
      </div>
    `;
  } else if (severity === "warning") {
    bannerHtml = `
      <div class="incident-banner warning">
        <div class="banner-left">
          <div class="banner-icon">⚠️</div>
          <div>
            <div class="banner-title">ПОВЫШЕННЫЙ УРОВЕНЬ РИСКА • Ценность инцидента: Средняя</div>
            <div class="banner-desc">Зафиксированы открытые административные сервисы и компоненты, требующие внимания ИТ-службы.</div>
          </div>
        </div>
        <div class="banner-badge yellow">ТРЕБУЕТ ВНИМАНИЯ</div>
      </div>
    `;
  } else if (severity === "safe") {
    bannerHtml = `
      <div class="incident-banner safe">
        <div class="banner-left">
          <div class="banner-icon">✅</div>
          <div>
            <div class="banner-title">НИЗКИЙ УРОВЕНЬ УГРОЗЫ • Ценность инцидента: Низкая</div>
            <div class="banner-desc">Сетевой узел функционирует в штатном режиме, критических брешей не обнаружено.</div>
          </div>
        </div>
        <div class="banner-badge green">ШТАТНЫЙ РЕЖИМ</div>
      </div>
    `;
  }

  const lines = md.replace(/\r\n/g, "\n").split("\n");
  const out = [];

  let inSectionCard = false;
  let inServiceCard = false;
  let inUl = false;
  let inCodeBlock = false;
  let codeBuffer = [];
  let tableBuffer = [];

  const closeUl = () => {
    if (inUl) {
      out.push("</ul>");
      inUl = false;
    }
  };

  const closeServiceCard = () => {
    closeUl();
    if (inServiceCard) {
      out.push("</div>");
      inServiceCard = false;
    }
  };

  const closeSectionCard = () => {
    closeServiceCard();
    if (inSectionCard) {
      out.push("</div>");
      inSectionCard = false;
    }
  };

  const flushTable = () => {
    if (!tableBuffer.length) return;
    if (tableBuffer.length >= 2 && /^\|[\s:|-]+\|$/.test(tableBuffer[1].trim())) {
      const parseCells = (row) =>
        row
          .trim()
          .replace(/^\|/, "")
          .replace(/\|$/, "")
          .split("|")
          .map((c) => c.trim());
      const headers = parseCells(tableBuffer[0]);
      const bodyRows = tableBuffer.slice(2);
      const ths = headers.map((h) => `<th>${formatReportInline(h)}</th>`).join("");
      const trs = bodyRows
        .map((r) => {
          const tds = parseCells(r).map((c) => `<td>${formatReportInline(c)}</td>`).join("");
          return `<tr>${tds}</tr>`;
        })
        .join("");
      out.push(`<div class="report-table-wrap"><table class="report-table"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table></div>`);
    } else {
      tableBuffer.forEach((r) => out.push(`<p>${formatReportInline(r)}</p>`));
    }
    tableBuffer = [];
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    // Fenced code blocks
    if (trimmed.startsWith("```")) {
      flushTable();
      closeUl();
      if (!inCodeBlock) {
        inCodeBlock = true;
        codeBuffer = [];
      } else {
        out.push(`<pre><code>${escapeHtml(codeBuffer.join("\n"))}</code></pre>`);
        inCodeBlock = false;
        codeBuffer = [];
      }
      continue;
    }
    if (inCodeBlock) {
      codeBuffer.push(rawLine);
      continue;
    }

    // Markdown tables
    if (trimmed.startsWith("|") && trimmed.endsWith("|")) {
      closeUl();
      tableBuffer.push(trimmed);
      continue;
    } else if (tableBuffer.length > 0) {
      flushTable();
    }

    // Blank line
    if (!trimmed) {
      closeUl();
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,})$/.test(trimmed)) {
      closeUl();
      out.push('<hr class="report-divider" />');
      continue;
    }

    // H1
    if (/^#\s+/.test(trimmed)) {
      closeSectionCard();
      const title = trimmed.replace(/^#\s+/, "");
      out.push(`<h1 class="report-h1">${formatReportInline(title)}</h1>`);
      continue;
    }

    // H2
    if (/^##\s+/.test(trimmed)) {
      closeSectionCard();
      const title = trimmed.replace(/^##\s+/, "");

      if (/^(?:💼|Экспертное|Резюме)/i.test(title)) {
        out.push(`<div class="ai-section-card exec-summary"><h2 class="report-section-title blue">💼 ${formatReportInline(title.replace(/^💼\s*/, ""))}</h2>`);
        inSectionCard = true;
      } else if (/^(?:🎯|Сценарий)/i.test(title)) {
        out.push(`<div class="ai-section-card attack-chain"><h2 class="report-section-title yellow">🎯 ${formatReportInline(title.replace(/^🎯\s*/, ""))}</h2>`);
        inSectionCard = true;
      } else if (/^(?:🛠️|Первоочередные|Меры|План)/i.test(title)) {
        out.push(`<div class="ai-section-card action-plan"><h2 class="report-section-title green">🛠️ ${formatReportInline(title.replace(/^🛠️\s*/, ""))}</h2>`);
        inSectionCard = true;
      } else if (/^(?:🔍|Обнаруженные|Детальный|Анализ)/i.test(title)) {
        out.push(`<h2 class="report-h2">🔍 ${formatReportInline(title.replace(/^🔍\s*/, ""))}</h2>`);
      } else if (/^(?:🚨|Уровень|Ценность)/i.test(title)) {
        out.push(`<h2 class="report-h2 severity-h2">${formatReportInline(title)}</h2>`);
      } else {
        out.push(`<h2 class="report-h2">${formatReportInline(title)}</h2>`);
      }
      continue;
    }

    // H3 (Legacy Service Incident Cards) — strictly match ### without matching ####
    if (/^###(?!#)\s*/.test(trimmed)) {
      closeServiceCard();
      let title = trimmed.replace(/^###\s*/, "");
      let cardClass = "threat-safe";

      const markerMatch = title.match(/^\[?(🔴|⛔|🟡|⚠️|🟢|✅)\]?\s*(.*)$/);
      if (markerMatch) {
        const icon = markerMatch[1];
        const rest = markerMatch[2];
        if (icon === "🔴" || icon === "⛔") {
          cardClass = "threat-critical";
          title = `🔴 ${rest}`;
        } else if (icon === "🟡" || icon === "⚠️") {
          cardClass = "threat-warning";
          title = `🟡 ${rest}`;
        } else {
          cardClass = "threat-safe";
          title = `🟢 ${rest}`;
        }
      }

      out.push(`<div class="service-incident-card ${cardClass}"><div class="service-card-title">${formatReportInline(title)}</div>`);
      inServiceCard = true;
      continue;
    }

    // H4
    if (/^####\s+/.test(trimmed)) {
      closeUl();
      const title = trimmed.replace(/^####\s+/, "");
      out.push(`<h4 class="report-h4">${formatReportInline(title)}</h4>`);
      continue;
    }

    // Blockquote
    if (/^>\s?/.test(trimmed)) {
      closeUl();
      const quoteText = trimmed.replace(/^>\s?/, "");
      out.push(`<blockquote>${formatReportInline(quoteText)}</blockquote>`);
      continue;
    }

    // Numbered Action Steps (strip trailing ':' from label to prevent "::")
    const numBoldMatch = trimmed.match(/^(\d+)\.\s*\*\*(.*?)\*\*\s*:?\s*(.*)$/);
    if (numBoldMatch) {
      closeUl();
      const [, num, rawLabel, rest] = numBoldMatch;
      const cleanLabel = rawLabel.replace(/:+$/, "").trim();
      const sep = rest ? ": " : "";
      out.push(`<div class="action-step"><span class="action-step-num">${num}</span><div><strong>${formatReportInline(cleanLabel)}</strong>${sep}${formatReportInline(rest)}</div></div>`);
      continue;
    }
    const numMatch = trimmed.match(/^(\d+)\.\s+(.*)$/);
    if (numMatch) {
      closeUl();
      const [, num, rest] = numMatch;
      out.push(`<div class="action-step"><span class="action-step-num">${num}</span><div>${formatReportInline(rest)}</div></div>`);
      continue;
    }

    // Compact service cards from bullet format:
    // - **🔴 Порт 80/tcp — Apache:** ... | **CVE:** ... | **Действие:** ...
    const svcBoldBullet = trimmed.match(/^[-*]\s+\*\*(🔴|⛔|🟡|⚠️|🟢|✅)\s*(.+?)\*\*\s*:?\s*(.*)$/);
    if (svcBoldBullet) {
      closeServiceCard();
      out.push(renderServiceBulletCard(svcBoldBullet[1], svcBoldBullet[2], svcBoldBullet[3]));
      continue;
    }
    const svcPlainBullet = trimmed.match(/^[-*]\s+(🔴|⛔|🟡|⚠️|🟢|✅)\s+([^:]+):\s*(.*)$/);
    if (svcPlainBullet) {
      closeServiceCard();
      out.push(renderServiceBulletCard(svcPlainBullet[1], svcPlainBullet[2], svcPlainBullet[3]));
      continue;
    }

    // Bullet list items (- or *)
    const bulletMatch = rawLine.match(/^(\s*)[-*]\s+(.*)$/);
    if (bulletMatch) {
      const indent = bulletMatch[1].length;
      const itemText = bulletMatch[2].trim();
      const isNestedCve =
        /^(?:\*\*)?CVE-\d{4}-\d+/i.test(itemText) ||
        (indent >= 2 && /\bCVE-\d{4}-\d+\b/i.test(itemText));

      if (!inUl) {
        out.push('<ul class="report-ul">');
        inUl = true;
      }
      if (isNestedCve) {
        out.push(`<li class="cve-list-item">${formatReportInline(itemText)}</li>`);
      } else {
        out.push(`<li class="report-li">${formatReportInline(itemText)}</li>`);
      }
      continue;
    }

    // Regular paragraph
    closeUl();
    out.push(`<p class="report-p">${formatReportInline(trimmed)}</p>`);
  }

  // Close any open code block / table / lists / cards
  if (inCodeBlock && codeBuffer.length) {
    out.push(`<pre><code>${escapeHtml(codeBuffer.join("\n"))}</code></pre>`);
  }
  flushTable();
  closeSectionCard();

  return bannerHtml + out.join("\n");
}

// Simple fast markdown parser to render headings, bold, bullet lists, badges
function renderMarkdown(md) {
  if (!md) return "";
  let html = md
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

  // Code blocks
  html = html.replace(/```([\s\S]*?)```/g, "<pre><code>$1</code></pre>");

  // Headings
  html = html.replace(/^#### (.*$)/gim, "<h4 style='color:#e2e8f0; margin-top:1rem; font-size:0.95rem;'>$1</h4>");
  html = html.replace(/^### (.*$)/gim, "<h3 style='color:#38bdf8; margin-top:1.25rem; font-size:1.1rem; border-bottom:1px solid var(--border-color); padding-bottom:0.3rem;'>$1</h3>");
  html = html.replace(/^## (.*$)/gim, "<h2 style='color:#fff; margin-top:1.5rem; font-size:1.25rem;'>$1</h2>");
  html = html.replace(/^# (.*$)/gim, "<h1 style='color:#fff; font-size:1.45rem; border-bottom:2px solid var(--accent-blue); padding-bottom:0.5rem;'>$1</h1>");

  // Blockquotes (styled callout box)
  html = html.replace(/^\> (.*$)/gim, "<blockquote>$1</blockquote>");

  // Restore details and summary tags
  html = html.replace(/&lt;details&gt;/g, "<details style='margin-top:1.5rem; background:rgba(0,0,0,0.25); border:1px dashed var(--border-color); border-radius:6px; padding:0.75rem;'>");
  html = html.replace(/&lt;\/details&gt;/g, "</details>");
  html = html.replace(/&lt;summary&gt;(.*?)&lt;\/summary&gt;/g, "<summary style='cursor:pointer; font-weight:600; color:var(--text-muted); outline:none;'>$1</summary>");

  // Tables
  html = html.replace(/\n\|(.+)\|\n\|[-:| ]+\|\n((?:\|.*\|\n?)+)/g, (match, header, rows) => {
    const ths = header.split('|').filter(c => c.trim()).map(c => `<th style="padding:0.6rem 0.8rem; border-bottom:1px solid var(--border-color); text-align:left; background:var(--bg-card); font-size:0.8rem;">${c.trim()}</th>`).join('');
    const trs = rows.trim().split('\n').map(row => {
      const tds = row.split('|').filter(c => c.trim()).map(c => `<td style="padding:0.5rem 0.8rem; border-bottom:1px solid var(--border-color); font-size:0.85rem;">${c.trim()}</td>`).join('');
      return `<tr>${tds}</tr>`;
    }).join('');
    return `<div style="overflow-x:auto; margin:1rem 0;"><table style="width:100%; border-collapse:collapse; border:1px solid var(--border-color); border-radius:6px; overflow:hidden;"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table></div>`;
  });

  // Bold & Italic
  html = html.replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/\*(.*?)\*/g, "<em>$1</em>");
  html = html.replace(/`([^`]+)`/g, "<code>$1</code>");

  // Horizontal rules
  html = html.replace(/^---$/gim, "<hr style='border:0; border-top:1px solid var(--border-color); margin:1.25rem 0;' />");

  // Lists
  html = html.replace(/^\- (.*$)/gim, "<li>$1</li>");
  html = html.replace(/(<li>.*<\/li>)/s, "<ul>$1</ul>");

  // Line breaks
  html = html.replace(/\n\n/g, "<br/>");

  return html;
}

// Load Task History
async function loadTasks() {
  try {
    const res = await fetch("/api/tasks");
    const tasks = await res.json();
    const list = document.getElementById("tasks-history-list");
    list.innerHTML = "";

    if (!tasks.length) {
      list.innerHTML = `<div style="padding:0.5rem; color:var(--text-dim); font-size:0.75rem;">История сканирований пуста</div>`;
      return;
    }

    tasks.forEach((t) => {
      const item = document.createElement("div");
      item.className = `task-item ${currentTask && currentTask.id === t.id ? "active" : ""}`;
      item.onclick = () => {
        currentTask = t;
        switchViewToTask(t);
        updateTaskUI(t);
        if (t.status !== "completed" && t.status !== "failed") {
          startPolling(t.id);
        }
      };

      let badgeColor = "var(--text-dim)";
      if (t.status === "completed") badgeColor = "var(--risk-green)";
      else if (t.status === "failed") badgeColor = "var(--risk-red)";
      else badgeColor = "var(--accent-blue)";

      item.innerHTML = `
        <div>
          <div><strong>${t.target}</strong> ${t.is_demo ? "<em>(демо)</em>" : ""}</div>
          <div style="font-size:0.7rem; color:var(--text-dim);">${new Date(t.created_at).toLocaleTimeString()}</div>
        </div>
        <div style="color:${badgeColor}; font-weight:600; font-size:0.75rem;">${t.status}</div>
      `;
      list.appendChild(item);
    });

    // Auto-select latest task on page load if none selected
    if (!currentTask && tasks.length > 0) {
      currentTask = tasks[0];
      switchViewToTask(currentTask);
      updateTaskUI(currentTask);
      if (currentTask.status !== "completed" && currentTask.status !== "failed") {
        startPolling(currentTask.id);
      }
    }
  } catch (err) {
    console.error("Tasks load failed:", err);
  }
}

function switchViewToTask(task) {
  updateTaskUI(task);
}

// Download markdown report
function downloadReport() {
  if (!currentTask) return;
  window.location.href = `/api/tasks/${currentTask.id}/download`;
}

// Reanalyze existing task with LLM
async function reanalyzeTask() {
  if (!currentTask) return;
  try {
    const res = await fetch(`/api/tasks/${currentTask.id}/reanalyze`, { method: "POST" });
    if (res.ok) {
      startPolling(currentTask.id);
    }
  } catch (err) {
    alert("Ошибка запуска анализа: " + err.message);
  }
}

function copyLLMDataset() {
  const elem = document.getElementById("json-llm-dataset");
  if (!elem) return;
  navigator.clipboard.writeText(elem.innerText).then(() => {
    alert("LLM-датасет успешно скопирован в буфер обмена!");
  });
}

function copyJSONManifest() {
  const jsonText = document.getElementById("json-manifest").innerText;
  navigator.clipboard.writeText(jsonText).then(() => {
    alert("JSON-манифест успешно скопирован в буфер обмена!");
  });
}

function copyRawAI() {
  const text = document.getElementById("raw-ai-content").innerText;
  if (!text || text.startsWith("//")) {
    alert("Ответ ИИ еще не сформирован.");
    return;
  }
  navigator.clipboard.writeText(text).then(() => {
    alert("Сырой ответ ИИ успешно скопирован в буфер обмена!");
  });
}

function copyAIReasoning() {
  const text = document.getElementById("raw-ai-reasoning").innerText;
  if (!text || text.startsWith("//")) {
    alert("Лог рассуждений модели отсутствует.");
    return;
  }
  navigator.clipboard.writeText(text).then(() => {
    alert("Лог мыслей модели (Reasoning) скопирован в буфер обмена!");
  });
}

function copyRawXML() {
  const text = document.getElementById("raw-xml-content").innerText;
  navigator.clipboard.writeText(text).then(() => {
    alert("Сырой XML Nmap успешно скопирован в буфер обмена!");
  });
}

function downloadTechReport() {
  if (!currentTask) return;
  window.location.href = `/api/tasks/${currentTask.id}/download?type=tech`;
}

// Config & Settings
async function loadConfig() {
  try {
    const res = await fetch("/api/config");
    const cfg = await res.json();
    document.getElementById("cfg-provider").value = cfg.llm.provider || "openai";
    document.getElementById("cfg-endpoint").value = cfg.llm.endpoint || "http://127.0.0.1:5000/v1";
    document.getElementById("cfg-model").value = cfg.llm.model || "qwen2.5";
    document.getElementById("cfg-temp").value = cfg.llm.temperature || 0.2;
    document.getElementById("cfg-nmap-path").value = cfg.nmap_path || "nmap";

    document.getElementById("status-llm-label").innerText = `LLM: ${cfg.llm.model}`;
  } catch (e) {
    console.error("Config load error:", e);
  }
}

function openSettingsModal() {
  document.getElementById("settings-modal").classList.add("active");
}

function closeSettingsModal() {
  document.getElementById("settings-modal").classList.remove("active");
}

async function saveSettings() {
  const payload = {
    server_port: ":8080",
    nmap_path: document.getElementById("cfg-nmap-path").value.trim(),
    llm: {
      provider: document.getElementById("cfg-provider").value,
      endpoint: document.getElementById("cfg-endpoint").value.trim(),
      model: document.getElementById("cfg-model").value.trim(),
      temperature: parseFloat(document.getElementById("cfg-temp").value) || 0.2,
      max_tokens: 4096,
      api_key: document.getElementById("cfg-key").value.trim(),
    },
  };

  try {
    const res = await fetch("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      closeSettingsModal();
      checkLLMStatus();
      loadConfig();
      alert("Настройки успешно сохранены!");
    } else {
      alert("Ошибка сохранения настроек");
    }
  } catch (e) {
    alert("Ошибка: " + e.message);
  }
}

async function testLLMConnection() {
  const feedback = document.getElementById("test-feedback");
  feedback.innerText = "Проверка соединения...";
  feedback.style.color = "var(--accent-blue)";

  try {
    const res = await fetch("/api/llm/test", { method: "POST" });
    const data = await res.json();
    if (res.ok) {
      feedback.innerText = "✓ Подключение к TextGen/LLM успешно!";
      feedback.style.color = "var(--risk-green)";
    } else {
      feedback.innerText = "✗ " + (data.error || "Ошибка подключения");
      feedback.style.color = "var(--risk-red)";
    }
  } catch (e) {
    feedback.innerText = "✗ Ошибка сети: " + e.message;
    feedback.style.color = "var(--risk-red)";
  }
}

async function checkLLMStatus() {
  const dot = document.getElementById("dot-llm");
  try {
    const res = await fetch("/api/llm/test", { method: "POST" });
    if (res.ok) {
      dot.className = "dot online";
    } else {
      dot.className = "dot warn";
    }
  } catch (e) {
    dot.className = "dot warn";
  }
}
