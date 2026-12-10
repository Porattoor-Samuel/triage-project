const historyNode = document.getElementById("history");
const statusNode = document.getElementById("status");
const SUPPORTED_MAIL_HOSTS = new Set([
  "mail.google.com",
  "outlook.live.com",
  "outlook.office.com",
  "outlook.office365.com",
  "outlook.cloud.microsoft",
]);

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

function labelClass(threat) {
  if (threat === "Suspicious") return "risky";
  if (threat === "Needs caution") return "caution";
  return "safe";
}

async function render() {
  const { history = [] } = await chrome.storage.local.get("history");
  historyNode.classList.remove("detail-open");
  const riskyCount = history.filter((email) => !email.userMarkedSafe && email.threat !== "No warning signs found").length;
  const highCount = history.filter((email) => email.priority === "High").length;
  document.getElementById("count").textContent = history.length;
  document.getElementById("risky").textContent = riskyCount;
  document.getElementById("high").textContent = highCount;

  if (!history.length) {
    historyNode.innerHTML = '<div class="empty">No emails checked yet.<br>Open Gmail or Outlook and select a message.</div>';
    return;
  }

  historyNode.innerHTML = history.map((email, index) => `
    <button class="email-card" type="button" data-email-index="${index}" aria-label="View analysis for ${escapeHtml(email.subject || "email")}">
      <span class="card-title">${escapeHtml(email.subject || "(No subject)")}</span>
      <span class="card-meta">${escapeHtml(email.sender || "Sender not detected")} · ${escapeHtml(email.topic)}</span>
      <span class="card-badges">
        ${email.userMarkedSafe
          ? `<span class="badge user-safe">Marked safe by you</span><span class="review-note">Automated result: ${escapeHtml(email.threat)}</span>`
          : `<span class="badge ${labelClass(email.threat)}">${escapeHtml(email.threat)}</span>`}
        <span class="badge priority-${escapeHtml(String(email.priority ?? "Normal").toLowerCase())}">${escapeHtml(email.priority ?? "Normal")} priority</span>
        <span class="badge">Rule score ${Number(email.threatScore) || 0}</span>
      </span>
    </button>
  `).join("");
}

function renderDetail(email) {
  historyNode.classList.add("detail-open");
  const threatEvidence = Array.isArray(email.threatEvidence) ? email.threatEvidence : [];
  const priorityEvidence = Array.isArray(email.priorityEvidence) ? email.priorityEvidence : [];
  const links = Array.isArray(email.links) ? email.links : [];
  const priority = email.priority ?? "Normal";
  const analyzedAt = email.analyzedAt ? new Date(email.analyzedAt).toLocaleString() : "Unknown";
  const evidenceList = (evidence) => evidence.length
    ? `<ul class="evidence-list">${evidence.map((item) => `
        <li>
          <strong>${escapeHtml(item.rule)} (${Number(item.weight) > 0 ? "+" : ""}${Number(item.weight) || 0})</strong>
          ${item.detail ? `<p>${escapeHtml(item.detail)}</p>` : ""}
        </li>`).join("")}</ul>`
    : '<p class="muted">No matching rules.</p>';

  historyNode.innerHTML = `
    <section class="detail-view" aria-label="Selected email analysis">
      <button class="back-button" type="button" data-action="back">‹ Recent emails</button>
      <h3>${escapeHtml(email.subject || "(No subject)")}</h3>
      <p class="detail-sender">${escapeHtml(email.sender || "Sender not detected")}</p>
      <p class="muted">Analyzed ${escapeHtml(analyzedAt)}</p>
      ${email.userMarkedSafe
        ? `<p class="review-note">You marked this message as safe. The automated result remains ${escapeHtml(email.threat)}.</p>`
        : ""}
      <section class="detail-section">
        <h4>Threat assessment</h4>
        <p><span class="badge ${labelClass(email.threat)}">${escapeHtml(email.threat)}</span>
          <span class="badge">Score ${Number(email.threatScore) || 0}</span></p>
        ${evidenceList(threatEvidence)}
      </section>
      <section class="detail-section">
        <h4>Priority</h4>
        <p><span class="badge priority-${escapeHtml(String(priority).toLowerCase())}">${escapeHtml(priority)}</span>
          <span class="badge">Score ${Number(email.priorityScore) || 0}</span></p>
        ${evidenceList(priorityEvidence)}
      </section>
      <section class="detail-section">
        <h4>Topic</h4>
        <p>${escapeHtml(email.topic || "Other")}</p>
      </section>
      ${links.length ? `<section class="detail-section"><h4>Links found</h4><ul class="link-list">${links.map((link) => `<li>${escapeHtml(link)}</li>`).join("")}</ul></section>` : ""}
      ${email.body ? `<details class="message-text"><summary>Show message text</summary><pre>${escapeHtml(email.body)}</pre></details>` : ""}
      <p class="muted">These are rule-based signals, not proof that a message is malicious or safe. Check the sender and destination before acting.</p>
    </section>`;
}

historyNode.addEventListener("click", async (event) => {
  const target = event.target instanceof Element ? event.target : null;
  if (!target) return;

  if (target.closest("[data-action='back']")) {
    try {
      await render();
    } catch (error) {
      console.error("TRIAGE could not reload local analysis history.", error);
      statusNode.textContent = "Could not reload local analysis history.";
      statusNode.classList.add("error");
    }
    return;
  }

  const card = target.closest("[data-email-index]");
  if (!card) return;
  try {
    const { history = [] } = await chrome.storage.local.get("history");
    const selected = history[Number(card.dataset.emailIndex)];
    if (!selected) {
      await render();
      statusNode.textContent = "That email is no longer in local history.";
      return;
    }
    renderDetail(selected);
  } catch (error) {
    console.error("TRIAGE could not open the selected analysis.", error);
    statusNode.textContent = "Could not open this email's analysis.";
    statusNode.classList.add("error");
  }
});

function sendToActiveTab(tabId) {
  return new Promise((resolve, reject) => {
    chrome.tabs.sendMessage(tabId, { type: "TRIAGE_ANALYZE_CURRENT_EMAIL" }, (response) => {
      const error = chrome.runtime.lastError;
      if (error) reject(new Error(error.message));
      else resolve(response);
    });
  });
}

async function analyzeOpenEmail() {
  statusNode.textContent = "Checking the open email…";
  statusNode.classList.remove("error");
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const activeUrl = tab?.url ? new URL(tab.url) : null;
    if (!tab?.id || !activeUrl || activeUrl.protocol !== "https:" || !SUPPORTED_MAIL_HOSTS.has(activeUrl.hostname)) {
      statusNode.textContent = "Open Gmail or Outlook on the web and select an email to analyze it.";
      return;
    }
    const response = await sendToActiveTab(tab.id);
    if (!response?.ok) {
      statusNode.textContent = response?.reason ?? "No open email was detected. Open a message and try again.";
      statusNode.classList.add("error");
      return;
    }
    statusNode.textContent = "Open email analyzed locally. The overlay is shown on the mail page.";
    await render();
  } catch (error) {
    statusNode.textContent = "TRIAGE is not active in this tab. Refresh Gmail/Outlook, reopen an email, then open TRIAGE again.";
    statusNode.classList.add("error");
    console.warn("TRIAGE could not contact its content script.", error);
  }
}

document.getElementById("clear").addEventListener("click", async () => {
  await chrome.storage.local.remove("history");
  await render();
});

Promise.all([render(), analyzeOpenEmail()]).catch((error) => {
  console.error("TRIAGE could not initialize its dashboard.", error);
  historyNode.textContent = "Could not load local analysis history.";
  statusNode.textContent = "Could not initialize TRIAGE.";
  statusNode.classList.add("error");
});
