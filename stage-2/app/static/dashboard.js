/* Self-contained Stage-2 Exposure Operations Dashboard client controller. */
(function () {
  "use strict";

  const authForm = document.getElementById("auth-form");
  const tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  const openBtn = document.querySelector('[data-testid="dashboard-open"]');
  const refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  const ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  const errorBox = document.querySelector('[data-testid="dashboard-error"]');
  const welcomePanel = document.getElementById("welcome-panel");
  const fleetSection = document.getElementById("fleet-section");
  const exposuresBody = document.querySelector('[data-testid="exposures"]');
  const emptyState = document.getElementById("empty-state");
  const statusMeta = document.getElementById("status-meta");
  const exposuresCaption = document.getElementById("exposures-caption");
  const cardOverdue = document.getElementById("card-overdue");
  const cardExploited = document.getElementById("card-exploited");

  const summaryFields = {
    day: document.querySelector('[data-testid="summary-day"]'),
    open_exposures: document.querySelector('[data-testid="summary-open-exposures"]'),
    overdue: document.querySelector('[data-testid="summary-overdue"]'),
    exploited_open: document.querySelector('[data-testid="summary-exploited-open"]'),
    risk: document.querySelector('[data-testid="summary-risk"]'),
  };

  let activeToken = "";
  let isOpened = false;
  let requestSeq = 0;

  function setHidden(el, hidden) {
    if (!el) return;
    if (hidden) {
      el.classList.add("is-hidden");
      el.setAttribute("hidden", "");
    } else {
      el.classList.remove("is-hidden");
      el.removeAttribute("hidden");
    }
  }

  function clearExposures() {
    while (exposuresBody.firstChild) {
      exposuresBody.removeChild(exposuresBody.firstChild);
    }
  }

  function showError(message) {
    isOpened = false;
    setHidden(fleetSection, true);
    setHidden(emptyState, true);
    clearExposures();
    setHidden(welcomePanel, false);
    errorBox.textContent = message;
    setHidden(errorBox, false);
  }

  function hideError() {
    errorBox.textContent = "";
    setHidden(errorBox, true);
  }

  function setBusy(busy) {
    openBtn.disabled = busy;
    refreshBtn.disabled = busy;
  }

  function formatErrorMessage(status, payload) {
    if (payload && payload.error && typeof payload.error.message === "string" && payload.error.message) {
      if (status === 403) {
        return "Access denied: an operations token is required (" + payload.error.message + ").";
      }
      if (status === 401) {
        return "Authentication failed: " + payload.error.message + ".";
      }
      return payload.error.message;
    }
    if (status === 403) {
      return "Access denied: an operations token is required.";
    }
    if (status === 401) {
      return "Authentication failed: invalid or expired token.";
    }
    return "Request failed (HTTP " + status + ").";
  }

  function renderSummary(data) {
    summaryFields.day.textContent = String(data.day);
    summaryFields.open_exposures.textContent = String(data.open_exposures);
    summaryFields.overdue.textContent = String(data.overdue);
    summaryFields.exploited_open.textContent = String(data.exploited_open);
    summaryFields.risk.textContent = String(data.risk);

    cardOverdue.classList.toggle("kpi-card-warn", Number(data.overdue) > 0);
    cardExploited.classList.toggle("kpi-card-danger", Number(data.exploited_open) > 0);
  }

  function renderExposures(list, hasMore, ecoFilter) {
    clearExposures();
    const rows = Array.isArray(list) ? list.slice(0, 50) : [];
    const frag = document.createDocumentFragment();

    for (let i = 0; i < rows.length; i++) {
      const exp = rows[i];
      const rowId = exp.deployment_id + "/" + exp.advisory_id;
      const stateText = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");

      const tr = document.createElement("tr");
      tr.setAttribute("data-testid", "exposure-" + rowId);

      const idTd = document.createElement("td");
      idTd.className = "id-cell";
      const depSpan = document.createElement("span");
      depSpan.className = "dep-part";
      depSpan.textContent = exp.deployment_id;
      const sepSpan = document.createElement("span");
      sepSpan.className = "sep-part";
      sepSpan.textContent = "/";
      const advSpan = document.createElement("span");
      advSpan.className = "adv-part";
      advSpan.textContent = exp.advisory_id;
      idTd.appendChild(depSpan);
      idTd.appendChild(sepSpan);
      idTd.appendChild(advSpan);

      const pkgTd = document.createElement("td");
      pkgTd.className = "pkg-cell eco-" + exp.ecosystem;
      pkgTd.setAttribute("data-testid", "exposure-" + rowId + "-package");
      pkgTd.textContent = exp.ecosystem + " " + exp.package;

      const verTd = document.createElement("td");
      verTd.className = "ver-cell";
      verTd.setAttribute("data-testid", "exposure-" + rowId + "-version");
      verTd.textContent = exp.version;

      const dueTd = document.createElement("td");
      dueTd.className = "due-cell";
      dueTd.setAttribute("data-testid", "exposure-" + rowId + "-due");
      dueTd.textContent = String(exp.fix_by);

      const stateTd = document.createElement("td");
      const stateBadge = document.createElement("span");
      stateBadge.className = "state-pill state-" + stateText;
      stateBadge.setAttribute("data-testid", "exposure-" + rowId + "-state");
      stateBadge.textContent = stateText;
      stateTd.appendChild(stateBadge);

      tr.appendChild(idTd);
      tr.appendChild(pkgTd);
      tr.appendChild(verTd);
      tr.appendChild(dueTd);
      tr.appendChild(stateTd);
      frag.appendChild(tr);
    }

    exposuresBody.appendChild(frag);
    setHidden(emptyState, rows.length > 0);

    const scopeLabel = ecoFilter ? "ecosystem: " + ecoFilter : "all ecosystems";
    if (rows.length === 0) {
      exposuresCaption.textContent = "0 rows (" + scopeLabel + ")";
    } else if (hasMore) {
      exposuresCaption.textContent = "Showing first " + rows.length + " rows (" + scopeLabel + ", more available)";
    } else {
      exposuresCaption.textContent = "Showing " + rows.length + " row" + (rows.length === 1 ? "" : "s") + " (" + scopeLabel + ")";
    }
  }

  async function loadFleet(token) {
    const seq = ++requestSeq;
    const trimmed = typeof token === "string" ? token.trim() : "";
    if (!trimmed) {
      showError("Please enter an operations token.");
      return;
    }

    setBusy(true);
    const headers = { Authorization: "Bearer " + trimmed };
    const eco = ecoSelect.value;
    const exposuresUrl = eco
      ? "/exposures?limit=50&ecosystem=" + encodeURIComponent(eco)
      : "/exposures?limit=50";

    try {
      const results = await Promise.all([
        fetch("/summary", { headers: headers, cache: "no-store" }),
        fetch(exposuresUrl, { headers: headers, cache: "no-store" }),
      ]);
      if (seq !== requestSeq) return;

      const sumRes = results[0];
      const expRes = results[1];

      if (!sumRes.ok || !expRes.ok) {
        const failed = !sumRes.ok ? sumRes : expRes;
        let payload = null;
        try {
          payload = await failed.json();
        } catch (_err) {
          payload = null;
        }
        if (seq !== requestSeq) return;
        showError(formatErrorMessage(failed.status, payload));
        return;
      }

      const parsed = await Promise.all([sumRes.json(), expRes.json()]);
      if (seq !== requestSeq) return;

      const sumData = parsed[0];
      const expData = parsed[1];

      hideError();
      renderSummary(sumData);
      renderExposures(expData.exposures, Boolean(expData.has_more), eco);
      setHidden(welcomePanel, true);
      setHidden(fleetSection, false);
      statusMeta.textContent = "Fleet state as of day " + String(sumData.day);
      activeToken = trimmed;
      isOpened = true;
    } catch (_err) {
      if (seq !== requestSeq) return;
      showError("Unable to reach the Exposure service. Check connectivity and try again.");
    } finally {
      if (seq === requestSeq) {
        setBusy(false);
      }
    }
  }

  authForm.addEventListener("submit", function (event) {
    event.preventDefault();
    loadFleet(tokenInput.value);
  });

  refreshBtn.addEventListener("click", function () {
    loadFleet(isOpened ? activeToken : tokenInput.value);
  });

  ecoSelect.addEventListener("change", function () {
    if (isOpened) {
      loadFleet(activeToken);
    }
  });
})();
