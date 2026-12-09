const emailForm = document.querySelector("#email-form");
const errorBox = document.querySelector("#form-error");
const emptyAssessment = document.querySelector("#assessment-empty");
const assessmentResult = document.querySelector("#assessment-result");
const activityList = document.querySelector("#activity-list");

function startAnalysisTimer() {
  const status = document.querySelector("#analysis-status");
  const statusText = document.querySelector("#analysis-status-text");
  const countdown = document.querySelector("#analysis-countdown");
  const progress = document.querySelector("#analysis-progress");
  const progressBar = progress?.parentElement;
  const durationMs = 5000 + Math.floor(Math.random() * 5001);
  const startedAt = Date.now();
  let timeoutId;
  const minimumWait = new Promise((resolve) => {
    timeoutId = window.setTimeout(resolve, durationMs);
  });

  if (!status || !statusText || !countdown || !progress || !progressBar) {
    return { minimumWait, stop: () => window.clearTimeout(timeoutId) };
  }

  status.hidden = false;
  status.classList.remove("hidden");
  status.setAttribute("aria-hidden", "false");
  const update = () => {
    const elapsed = Date.now() - startedAt;
    const remaining = Math.max(0, durationMs - elapsed);
    const percent = Math.min(100, Math.round((elapsed / durationMs) * 100));
    statusText.textContent = remaining > 0 ? "Running model checks" : "Preparing your result";
    countdown.textContent = remaining > 0
      ? `Result in ${Math.ceil(remaining / 1000)}s`
      : "Almost ready";
    progress.style.width = `${percent}%`;
    progressBar.setAttribute("aria-valuenow", String(percent));
  };
  update();
  const intervalId = window.setInterval(update, 200);

  return {
    minimumWait,
    stop: () => {
      window.clearTimeout(timeoutId);
      window.clearInterval(intervalId);
      status.hidden = true;
      status.classList.add("hidden");
      status.setAttribute("aria-hidden", "true");
      progress.style.width = "0";
      progressBar.setAttribute("aria-valuenow", "0");
    },
  };
}

function showError(message) {
  if (!errorBox) return;
  errorBox.textContent = message;
  errorBox.hidden = false;
}

function updateStats(stats) {
  document.querySelector("#stat-analyzed").textContent = String(stats.analyzed).padStart(2, "0");
  document.querySelector("#stat-phishing").textContent = String(stats.phishing).padStart(2, "0");
  document.querySelector("#stat-safe").textContent = String(stats.safe).padStart(2, "0");
}

function renderHistory(entries) {
  if (!activityList) return;
  activityList.replaceChildren();
  if (!entries.length) {
    const empty = document.createElement("div");
    empty.className = "empty-activity";
    const icon = document.createElement("span");
    icon.textContent = "◷";
    const message = document.createElement("p");
    message.textContent = "No analyses yet. Use an analyzer above to start.";
    empty.append(icon, message);
    activityList.append(empty);
    return;
  }

  for (const entry of entries) {
    const row = document.createElement("div");
    row.className = "activity-row";
    const icon = document.createElement("span");
    icon.className = "activity-kind-icon";
    icon.textContent = entry.kind === "URL" ? "↗" : "✉";
    const kind = document.createElement("span");
    kind.className = "activity-kind";
    kind.textContent = `${entry.kind} analysis`;
    const time = document.createElement("span");
    time.className = "activity-time";
    time.textContent = entry.time;
    const result = document.createElement("span");
    result.className = `activity-result ${entry.is_phishing ? "flagged" : "clean"}`;
    result.textContent = entry.label;
    row.append(icon, kind, time, result);
    activityList.append(row);
  }
}

function renderResult(result) {
  emptyAssessment?.classList.add("hidden");
  assessmentResult?.classList.remove("hidden");
  if (!assessmentResult) return;

  assessmentResult.classList.toggle("flagged", result.is_phishing);
  document.querySelector("#result-symbol").textContent = result.is_phishing ? "!" : "✓";
  document.querySelector("#result-kicker").textContent = `${result.kind.toUpperCase()} ANALYSIS RESULT`;
  document.querySelector("#result-title").textContent = result.label;
  const checkedInput = result.checks.length > 1
    ? "email or its website link"
    : result.checks[0]?.model === "Website link model"
      ? "website link"
      : "email";
  document.querySelector("#result-description").textContent = result.is_phishing
    ? `The model flagged this ${checkedInput} as potentially phishing. Do not follow links or share credentials.`
    : `The model did not flag this ${checkedInput}. This result is not a guarantee that it is safe.`;

  const checks = document.querySelector("#model-checks");
  checks.replaceChildren();
  for (const check of result.checks) {
    const item = document.createElement("span");
    item.className = `model-check ${check.is_phishing ? "flagged" : ""}`;
    item.textContent = `${check.model}: ${check.label}`;
    checks.append(item);
  }
  document.querySelector("#context-summary").textContent =
    `Sender ${result.sender_provided ? "provided" : "not provided"} · Recipient ${result.recipient_provided ? "provided" : "not provided"} · Sender and recipient are context only.`;

  const features = document.querySelector("#feature-list");
  features.replaceChildren();
  for (const [name, value] of Object.entries(result.features)) {
    const chip = document.createElement("span");
    chip.className = "feature-chip";
    const label = document.createElement("strong");
    label.textContent = `${name}: `;
    chip.append(label, document.createTextNode(String(value)));
    features.append(chip);
  }
}

async function submitAnalysis(form, endpoint, payload) {
  errorBox.hidden = true;
  const button = form.querySelector('button[type="submit"]');
  const originalText = button.textContent;
  const hadPreviousResult = !assessmentResult.classList.contains("hidden");
  const timer = startAnalysisTimer();
  let succeeded = false;
  emptyAssessment?.classList.add("hidden");
  assessmentResult.classList.add("hidden");
  button.disabled = true;
  button.textContent = "Analyzing...";
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) {
      showError(data.error || "The analysis could not be completed.");
      return;
    }
    await timer.minimumWait;
    renderResult(data.result);
    updateStats(data.stats);
    renderHistory(data.history);
    form.reset();
    succeeded = true;
  } catch {
    showError("Could not reach the analysis server. Please try again.");
  } finally {
    timer.stop();
    document.querySelector("#analysis-status")?.classList.add("hidden");
    if (!succeeded) {
      assessmentResult.classList.toggle("hidden", !hadPreviousResult);
      emptyAssessment?.classList.toggle("hidden", hadPreviousResult);
    }
    button.disabled = false;
    button.textContent = originalText;
  }
}

emailForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  const formData = new FormData(emailForm);
  const sender = String(formData.get("sender") || "");
  const recipient = String(formData.get("recipient") || "");
  const subject = String(formData.get("subject") || "");
  const body = String(formData.get("body") || "");
  const websiteLink = String(formData.get("website_link") || "");
  if (!subject.trim() && !body.trim() && !websiteLink.trim()) {
    showError("Enter email content or a website link to analyze.");
    return;
  }
  submitAnalysis(emailForm, "/api/predict/email", {
    sender,
    recipient,
    subject,
    body,
    website_link: websiteLink,
  });
});

document.querySelector("#clear-activity")?.addEventListener("click", async () => {
  try {
    const response = await fetch("/api/activity/clear", { method: "POST" });
    if (!response.ok) throw new Error("Could not clear activity.");
    const data = await response.json();
    updateStats(data.stats);
    renderHistory(data.history);
    emptyAssessment?.classList.remove("hidden");
    assessmentResult?.classList.add("hidden");
  } catch {
    showError("Could not clear the session activity. Please try again.");
  }
});
