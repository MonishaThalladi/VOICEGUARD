/* VOICEGUARD Shared Frontend Client Utilities */

const VG = (() => {
  const ROLE_STORAGE_KEY = "vg_demo_role";

  function getRoleConfig() {
    const saved = localStorage.getItem(ROLE_STORAGE_KEY) || "admin";
    const meta = window.VG_DEMO_TOKENS || {};
    if (saved === "admin") {
      return { role: "admin", label: "Demo Compliance Admin", token: meta.admin || "" };
    }
    if (saved === "reviewer") {
      return { role: "reviewer", label: "Demo Safety Reviewer", token: meta.reviewer || "" };
    }
    return { role: "viewer", label: "Viewer (Read-Only)", token: "" };
  }

  function setRole(role) {
    localStorage.setItem(ROLE_STORAGE_KEY, role);
    updateProfileLabel();
    toast(`Switched demonstration role to ${getRoleConfig().label}`, "success");
  }

  function updateProfileLabel() {
    const el = document.getElementById("current-role-label");
    if (el) el.textContent = getRoleConfig().label;
    document.querySelectorAll("[data-role-option]").forEach((btn) => {
      btn.style.fontWeight = btn.dataset.roleOption === getRoleConfig().role ? "700" : "400";
    });
  }

  async function apiFetch(url, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body && !(options.body instanceof FormData)) {
      headers.set("Content-Type", "application/json");
    }
    const roleCfg = getRoleConfig();
    if (roleCfg.token) {
      headers.set("Authorization", `Bearer ${roleCfg.token}`);
    }
    const resp = await fetch(url, { ...options, headers });
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!resp.ok) {
      const msg = (data.error && data.error.message) || data.detail || `Request failed (${resp.status})`;
      const err = new Error(msg);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function toast(message, type = "success") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function badge(value, extraClass = "") {
    const safe = escapeHtml(value);
    return `<span class="badge badge-${safe} ${extraClass}">${safe}</span>`;
  }

  function formatDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return escapeHtml(iso);
    return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function confirmAction(title, bodyText) {
    return new Promise((resolve) => {
      const backdrop = document.getElementById("confirm-modal");
      document.getElementById("confirm-title").textContent = title;
      document.getElementById("confirm-body").textContent = bodyText;
      backdrop.classList.add("open");

      const okBtn = document.getElementById("confirm-ok-btn");
      const cancelBtn = document.getElementById("confirm-cancel-btn");

      function cleanup(result) {
        backdrop.classList.remove("open");
        okBtn.removeEventListener("click", onOk);
        cancelBtn.removeEventListener("click", onCancel);
        resolve(result);
      }
      function onOk() { cleanup(true); }
      function onCancel() { cleanup(false); }

      okBtn.addEventListener("click", onOk);
      cancelBtn.addEventListener("click", onCancel);
    });
  }

  async function loadTopbarStatus() {
    const pill = document.getElementById("system-health-pill");
    const healthText = document.getElementById("system-health-text");
    try {
      const health = await apiFetch("/api/v1/health");
      if (pill && healthText) {
        pill.classList.toggle("degraded", health.status !== "healthy");
        const mode = health.database?.journal_mode ? `WAL` : health.database?.dialect || "DB";
        healthText.textContent = `${health.status === "healthy" ? "Healthy" : "Degraded"} · ${mode} · v${health.active_policy_version}`;
      }
    } catch {
      if (pill && healthText) {
        pill.classList.add("degraded");
        healthText.textContent = "Health Check Failed";
      }
    }

    try {
      const overview = await apiFetch("/api/v1/analytics/overview?days=30");
      const badgeEl = document.getElementById("notif-count");
      const listEl = document.getElementById("notif-list");
      const pending = overview.kpis?.pending_reviews || 0;
      if (badgeEl) {
        badgeEl.textContent = pending;
        badgeEl.style.display = pending > 0 ? "grid" : "none";
      }
      if (listEl) {
        const recent = overview.recent_critical || [];
        if (!recent.length) {
          listEl.innerHTML = `<div class="dropdown-item" style="color:var(--text-secondary)">No critical incidents pending.</div>`;
        } else {
          listEl.innerHTML = recent
            .map(
              (item) => `
              <a class="dropdown-item" href="/calls/${encodeURIComponent(item.call_id)}">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                  <strong>${escapeHtml(item.call_id)}</strong>
                  ${badge(item.severity)}
                </div>
                <div style="font-size:11.5px;color:var(--text-secondary);margin-top:2px;">
                  ${escapeHtml(item.agent_id)} · Risk ${escapeHtml(item.risk_score)} · ${escapeHtml(item.review_status)}
                </div>
              </a>`
            )
            .join("");
        }
      }
    } catch {
      // Non-fatal for topbar
    }
  }

  function initShell() {
    updateProfileLabel();
    loadTopbarStatus();

    const menuBtn = document.getElementById("mobile-menu-btn");
    const sidebar = document.getElementById("sidebar");
    if (menuBtn && sidebar) {
      menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
    }

    // Dropdown toggles
    document.querySelectorAll("[data-dropdown-toggle]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const targetId = btn.dataset.dropdownToggle;
        document.querySelectorAll(".dropdown-menu").forEach((m) => {
          if (m.id !== targetId) m.classList.remove("open");
        });
        document.getElementById(targetId)?.classList.toggle("open");
      });
    });

    document.addEventListener("click", () => {
      document.querySelectorAll(".dropdown-menu").forEach((m) => m.classList.remove("open"));
    });

    document.querySelectorAll("[data-role-option]").forEach((btn) => {
      btn.addEventListener("click", () => setRole(btn.dataset.roleOption));
    });

    // Global search form
    const globalSearchForm = document.getElementById("global-search-form");
    if (globalSearchForm) {
      globalSearchForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const val = document.getElementById("global-search-input")?.value?.trim() || "";
        window.location.href = val ? `/calls?q=${encodeURIComponent(val)}` : "/calls";
      });
    }
  }

  document.addEventListener("DOMContentLoaded", initShell);

  return {
    apiFetch,
    toast,
    escapeHtml,
    badge,
    formatDate,
    confirmAction,
    getRoleConfig,
    loadTopbarStatus,
  };
})();
