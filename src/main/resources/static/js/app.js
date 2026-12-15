// =========================================================================
// DASHBOARD DE CIBERSEGURIDAD - CLIENTE FRONTEND (VANILLA JS + JWT)
// =========================================================================

const state = {
    token: null,
    username: null,
    role: null,
    expiresAt: null,
    countdownInterval: null,
    currentServerEndpoint: "/api/servers",
    serversCache: [],
    cvesCache: []
};

// ================= ELEMENTOS DEL DOM =================
const loginView = document.getElementById("login-view");
const dashboardView = document.getElementById("dashboard-view");
const loginForm = document.getElementById("login-form");
const loginError = document.getElementById("login-error");
const globalAlert = document.getElementById("global-alert");
const countdownEl = document.getElementById("jwt-countdown");
const jwtTimerBox = document.querySelector(".jwt-timer");

// ================= UTILIDADES =================
function showAlert(message, type = "success") {
    globalAlert.textContent = message;
    globalAlert.className = `alert alert-${type}`;
    globalAlert.classList.remove("hidden");
    setTimeout(() => globalAlert.classList.add("hidden"), 4500);
}

function formatDate(isoString) {
    if (!isoString) return "-";
    const d = new Date(isoString);
    return isNaN(d.getTime()) ? isoString : d.toLocaleString("es-AR", {
        day: "2-digit", month: "2-digit", year: "numeric",
        hour: "2-digit", minute: "2-digit"
    });
}

function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

function severityBadge(severity) {
    const map = {
        CRITICAL: "badge-danger",
        HIGH: "badge-warn",
        MEDIUM: "badge-info",
        LOW: "badge-neutral"
    };
    return `<span class="badge ${map[severity] || "badge-neutral"}">${escapeHtml(severity)}</span>`;
}

// ================= CLIENTE HTTP CON JWT =================
async function apiFetch(url, options = {}) {
    const headers = {
        "Content-Type": "application/json",
        ...(options.headers || {})
    };

    if (state.token) {
        headers["Authorization"] = `Bearer ${state.token}`;
    }

    const response = await fetch(url, { ...options, headers });

    // Si el token expiró o fue rechazado (401 Unauthorized), cerramos sesión
    if (response.status === 401 && url !== "/api/auth/login") {
        logout("Tu token JWT de vida útil corta expiró. Inicia sesión nuevamente.");
        throw new Error("Sesión expirada (401 Unauthorized)");
    }

    const text = await response.text();
    const data = text ? JSON.parse(text) : null;

    if (!response.ok) {
        const msg = data?.message || `Error HTTP ${response.status}`;
        throw new Error(msg);
    }

    return data;
}

// ================= AUTENTICACIÓN Y TEMPORIZADOR JWT =================
function startJwtCountdown() {
    clearInterval(state.countdownInterval);

    const tick = () => {
        const remainingMs = state.expiresAt - Date.now();
        if (remainingMs <= 0) {
            clearInterval(state.countdownInterval);
            logout("El token JWT cumplió su vida útil de 5 minutos. Vuelve a iniciar sesión.");
            return;
        }
        const totalSec = Math.floor(remainingMs / 1000);
        const mins = String(Math.floor(totalSec / 60)).padStart(2, "0");
        const secs = String(totalSec % 60).padStart(2, "0");
        countdownEl.textContent = `${mins}:${secs}`;
        jwtTimerBox.classList.toggle("expiring", totalSec <= 60);
    };

    tick();
    state.countdownInterval = setInterval(tick, 1000);
}

function saveSession(authData) {
    state.token = authData.token;
    state.username = authData.username;
    state.role = authData.role;
    state.expiresAt = Date.now() + (authData.expiresInSeconds * 1000);

    sessionStorage.setItem("cybersec_session", JSON.stringify({
        token: state.token,
        username: state.username,
        role: state.role,
        expiresAt: state.expiresAt
    }));
}

function restoreSession() {
    const raw = sessionStorage.getItem("cybersec_session");
    if (!raw) return false;
    try {
        const saved = JSON.parse(raw);
        if (saved.token && saved.expiresAt > Date.now()) {
            state.token = saved.token;
            state.username = saved.username;
            state.role = saved.role;
            state.expiresAt = saved.expiresAt;
            return true;
        }
    } catch (_) {
        // Ignorar datos corruptos
    }
    sessionStorage.removeItem("cybersec_session");
    return false;
}

function enterDashboard() {
    loginView.classList.add("hidden");
    dashboardView.classList.remove("hidden");
    document.getElementById("current-user").textContent = state.username;
    document.getElementById("current-role").textContent = state.role;

    // Mostrar/ocultar botón de registro de servidores según rol
    const canManageServers = state.role === "ROLE_ADMIN" || state.role === "ROLE_OPERATOR";
    document.getElementById("open-server-modal-btn").classList.toggle("hidden", !canManageServers);

    startJwtCountdown();
    loadAllData();
}

function logout(reasonMessage = null) {
    clearInterval(state.countdownInterval);
    state.token = null;
    state.username = null;
    state.role = null;
    state.expiresAt = null;
    sessionStorage.removeItem("cybersec_session");

    dashboardView.classList.add("hidden");
    loginView.classList.remove("hidden");
    loginForm.reset();

    if (reasonMessage) {
        loginError.textContent = reasonMessage;
        loginError.classList.remove("hidden");
    } else {
        loginError.classList.add("hidden");
    }
}

// ================= CARGA DE DATOS =================
async function loadAllData() {
    await Promise.allSettled([
        loadMetrics(),
        loadServers(state.currentServerEndpoint),
        loadFindings(),
        loadAuditLogs(),
        loadMyScans(),
        loadCves()
    ]);
}

async function loadMetrics() {
    try {
        const m = await apiFetch("/api/dashboard/metrics");
        document.getElementById("m-total-servers").textContent = m.totalServers;
        document.getElementById("m-exposed-servers").textContent = m.exposedServers;
        document.getElementById("m-outdated-servers").textContent = m.outdatedOsServers;
        document.getElementById("m-critical-servers").textContent = m.exposedServersWithCriticalVulnerabilities;
        document.getElementById("m-active-findings").textContent = m.activeFindings;
        document.getElementById("m-mitigated-findings").textContent = m.mitigatedFindings;
    } catch (err) {
        console.error("Error cargando métricas:", err);
    }
}

async function loadServers(endpoint = "/api/servers") {
    state.currentServerEndpoint = endpoint;
    const tbody = document.getElementById("servers-tbody");
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">Consultando MySQL...</td></tr>`;

    try {
        const servers = await apiFetch(endpoint);
        if (endpoint === "/api/servers") {
            state.serversCache = servers;
        }

        if (!servers.length) {
            tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No se encontraron servidores para este filtro.</td></tr>`;
            return;
        }

        tbody.innerHTML = servers.map(s => {
            const isExposed = s.exposed ?? s.isExposed;
            const isOutdated = s.outdatedOs ?? s.isOutdatedOs;
            return `
                <tr>
                    <td>
                        <strong>${escapeHtml(s.hostname)}</strong>
                        <span class="subtext">${escapeHtml(s.location || "")}</span>
                    </td>
                    <td><code>${escapeHtml(s.ipAddress)}</code></td>
                    <td>${escapeHtml(s.operatingSystem)} ${escapeHtml(s.osVersion)}</td>
                    <td><span class="badge badge-neutral">${escapeHtml(s.environment)}</span></td>
                    <td>${isExposed ? '<span class="badge badge-danger">SÍ (Público)</span>' : '<span class="badge badge-success">Interno</span>'}</td>
                    <td>${isOutdated ? '<span class="badge badge-warn">Desactualizado</span>' : '<span class="badge badge-success">Al día</span>'}</td>
                    <td>${s.activeFindingsCount > 0 ? `<span class="badge badge-danger">${s.activeFindingsCount} activas</span>` : '<span class="badge badge-success">0</span>'}</td>
                </tr>
            `;
        }).join("");
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">Error: ${escapeHtml(err.message)}</td></tr>`;
    }
}

async function loadFindings() {
    const tbody = document.getElementById("findings-tbody");
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">Cargando hallazgos...</td></tr>`;

    try {
        const findings = await apiFetch("/api/findings");
        if (!findings.length) {
            tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No hay vulnerabilidades registradas.</td></tr>`;
            return;
        }

        const canMitigate = state.role === "ROLE_ADMIN" || state.role === "ROLE_OPERATOR";

        tbody.innerHTML = findings.map(f => {
            const isMitigated = f.status === "MITIGATED";
            const statusHtml = isMitigated
                ? '<span class="badge badge-success">MITIGATED</span>'
                : `<span class="badge badge-danger">${escapeHtml(f.status)}</span>`;

            const mitigationInfo = isMitigated
                ? `<strong>${escapeHtml(f.mitigatedBy)}</strong>
                   <span class="subtext">${escapeHtml(f.mitigatorIp)} · ${formatDate(f.mitigatedAt)}</span>
                   <span class="subtext">${escapeHtml(f.mitigationNotes || "")}</span>`
                : '<span class="subtext">Pendiente</span>';

            const actionBtn = (!isMitigated && canMitigate)
                ? `<button class="btn btn-success btn-sm" onclick="openMitigateModal(${f.id}, '${escapeHtml(f.cveCode)}', '${escapeHtml(f.serverHostname)}')">Mitigar</button>`
                : '<span class="subtext">-</span>';

            return `
                <tr>
                    <td>#${f.id}</td>
                    <td>
                        <strong>${escapeHtml(f.serverHostname)}</strong>
                        <span class="subtext">${escapeHtml(f.serverIp)}</span>
                    </td>
                    <td>
                        <strong>${escapeHtml(f.cveCode)}</strong> ${severityBadge(f.severity)}
                        <span class="subtext">CVSS ${f.cvssScore}</span>
                    </td>
                    <td>${f.port || "-"}/${escapeHtml(f.protocol || "")}</td>
                    <td>${statusHtml}</td>
                    <td>
                        <strong>${escapeHtml(f.reportedBy)}</strong>
                        <span class="subtext">IP: ${escapeHtml(f.reporterIp)}</span>
                        <span class="subtext">${formatDate(f.reportedAt)}</span>
                    </td>
                    <td>${mitigationInfo}</td>
                    <td>${actionBtn}</td>
                </tr>
            `;
        }).join("");
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">Error: ${escapeHtml(err.message)}</td></tr>`;
    }
}

async function loadAuditLogs() {
    const tbody = document.getElementById("audit-tbody");

    // Solo ROLE_ADMIN y ROLE_AUDITOR tienen acceso a /api/audit-logs/**
    if (state.role === "ROLE_OPERATOR") {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Acceso restringido: solo ADMIN y AUDITOR pueden consultar los logs forenses (403 Forbidden).</td></tr>`;
        return;
    }

    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Cargando auditoría...</td></tr>`;
    try {
        const logs = await apiFetch("/api/audit-logs/recent?limit=30");
        if (!logs.length) {
            tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Sin eventos de auditoría.</td></tr>`;
            return;
        }

        tbody.innerHTML = logs.map(l => `
            <tr>
                <td>${formatDate(l.timestamp)}</td>
                <td><span class="badge badge-info">${escapeHtml(l.eventType)}</span></td>
                <td><strong>${escapeHtml(l.performedBy)}</strong></td>
                <td><code>${escapeHtml(l.sourceIp)}</code></td>
                <td>${escapeHtml(l.targetEntity || "-")} #${escapeHtml(l.targetId || "-")}</td>
                <td>
                    ${escapeHtml(l.action)}
                    <span class="subtext">${escapeHtml(l.details || "")}</span>
                </td>
            </tr>
        `).join("");
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">${escapeHtml(err.message)}</td></tr>`;
    }
}

async function loadMyScans() {
    const tbody = document.getElementById("scans-tbody");
    if (!tbody) return;

    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">Consultando tu historial...</td></tr>`;

    const scannerTool = document.getElementById("scan-tool-filter").value.trim();
    const status = document.getElementById("scan-status-filter").value;
    const params = new URLSearchParams();

    if (scannerTool) params.set("scannerTool", scannerTool);
    if (status) params.set("status", status);

    const query = params.toString();
    const endpoint = query ? `/api/scans/mine?${query}` : "/api/scans/mine";

    try {
        const scans = await apiFetch(endpoint);
        if (!scans.length) {
            tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No hay escaneos para los filtros seleccionados.</td></tr>`;
            return;
        }

        tbody.innerHTML = scans.map(scan => {
            const statusClass = {
                COMPLETED: "badge-success",
                FAILED: "badge-danger",
                IN_PROGRESS: "badge-info",
                PENDING: "badge-warn"
            }[scan.status] || "badge-neutral";

            return `
                <tr>
                    <td><strong>${escapeHtml(scan.scanCode)}</strong><span class="subtext">#${escapeHtml(scan.id)}</span></td>
                    <td>${escapeHtml(scan.scannerTool)}</td>
                    <td><span class="badge ${statusClass}">${escapeHtml(scan.status)}</span></td>
                    <td><code>${escapeHtml(scan.targetRange)}</code></td>
                    <td>${formatDate(scan.startedAt)}</td>
                    <td>${escapeHtml(scan.findingsCount ?? 0)}</td>
                    <td>${escapeHtml(scan.summary || "-")}</td>
                </tr>
            `;
        }).join("");
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No se pudo cargar el historial: ${escapeHtml(err.message)}</td></tr>`;
    }
}

async function loadCves() {
    try {
        state.cvesCache = await apiFetch("/api/cves");
    } catch (err) {
        console.error("Error cargando CVEs:", err);
    }
}

// ================= MODALES Y FORMULARIOS =================
function openModal(id) {
    document.getElementById(id).classList.remove("hidden");
}

function closeModal(id) {
    document.getElementById(id).classList.add("hidden");
}

window.openMitigateModal = function(findingId, cveCode, hostname) {
    document.getElementById("mitigate-finding-id").value = findingId;
    document.getElementById("mitigate-summary").textContent =
        `Hallazgo #${findingId} — ${cveCode} en ${hostname}`;
    document.getElementById("mitigate-notes").value = "";
    openModal("mitigate-modal");
};

// ================= EVENT LISTENERS =================

// Botones de credenciales rápidas en Login
document.querySelectorAll(".chip-btn").forEach(btn => {
    btn.addEventListener("click", () => {
        document.getElementById("username").value = btn.dataset.user;
        document.getElementById("password").value = btn.dataset.pass;
    });
});

// Submit Login
loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    loginError.classList.add("hidden");

    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;

    try {
        const authData = await apiFetch("/api/auth/login", {
            method: "POST",
            body: JSON.stringify({ username, password })
        });
        saveSession(authData);
        enterDashboard();
    } catch (err) {
        loginError.textContent = err.message;
        loginError.classList.remove("hidden");
    }
});

// Logout
document.getElementById("logout-btn").addEventListener("click", () => logout());

// Pestañas
document.querySelectorAll(".tab-btn").forEach(btn => {
    btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
        document.querySelectorAll(".tab-panel").forEach(p => p.classList.add("hidden"));
        btn.classList.add("active");
        document.getElementById(`tab-${btn.dataset.tab}`).classList.remove("hidden");
        if (btn.dataset.tab === "scans") loadMyScans();
    });
});

// Filtros nativos de servidores
document.querySelectorAll(".filter-btn").forEach(btn => {
    btn.addEventListener("click", () => {
        document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        loadServers(btn.dataset.endpoint);
    });
});

// Cerrar modales
document.querySelectorAll("[data-close]").forEach(btn => {
    btn.addEventListener("click", () => closeModal(btn.dataset.close));
});

// Abrir modal Registrar Servidor
document.getElementById("open-server-modal-btn").addEventListener("click", () => {
    document.getElementById("server-form").reset();
    openModal("server-modal");
});

// Guardar Servidor
document.getElementById("server-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
        hostname: document.getElementById("srv-hostname").value.trim(),
        ipAddress: document.getElementById("srv-ip").value.trim(),
        operatingSystem: document.getElementById("srv-os").value.trim(),
        osVersion: document.getElementById("srv-os-ver").value.trim(),
        environment: document.getElementById("srv-env").value,
        location: document.getElementById("srv-location").value.trim(),
        exposed: document.getElementById("srv-exposed").checked,
        outdatedOs: document.getElementById("srv-outdated").checked
    };

    try {
        await apiFetch("/api/servers", { method: "POST", body: JSON.stringify(payload) });
        closeModal("server-modal");
        showAlert("Servidor registrado y auditado correctamente.", "success");
        await loadAllData();
    } catch (err) {
        showAlert(err.message, "error");
    }
});

// Abrir modal Reportar Vulnerabilidad
document.getElementById("open-finding-modal-btn").addEventListener("click", async () => {
    if (!state.serversCache.length) {
        state.serversCache = await apiFetch("/api/servers");
    }
    if (!state.cvesCache.length) {
        await loadCves();
    }

    const serverSelect = document.getElementById("find-server");
    serverSelect.innerHTML = state.serversCache
        .map(s => `<option value="${s.id}">${escapeHtml(s.hostname)} (${escapeHtml(s.ipAddress)})</option>`)
        .join("");

    const cveSelect = document.getElementById("find-cve");
    cveSelect.innerHTML = state.cvesCache
        .map(c => `<option value="${escapeHtml(c.cveCode)}">${escapeHtml(c.cveCode)} - ${escapeHtml(c.severity)} (${escapeHtml(c.title)})</option>`)
        .join("");

    openModal("finding-modal");
});

// Guardar Vulnerabilidad
document.getElementById("finding-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
        serverId: Number(document.getElementById("find-server").value),
        cveCode: document.getElementById("find-cve").value,
        port: Number(document.getElementById("find-port").value),
        protocol: document.getElementById("find-protocol").value
    };

    try {
        await apiFetch("/api/findings", { method: "POST", body: JSON.stringify(payload) });
        closeModal("finding-modal");
        showAlert("Vulnerabilidad reportada con auditoría de usuario e IP.", "success");
        await loadAllData();
    } catch (err) {
        showAlert(err.message, "error");
    }
});

// Confirmar Mitigación
document.getElementById("mitigate-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = document.getElementById("mitigate-finding-id").value;
    const mitigationNotes = document.getElementById("mitigate-notes").value.trim();

    try {
        await apiFetch(`/api/findings/${id}/mitigate`, {
            method: "PUT",
            body: JSON.stringify({ mitigationNotes })
        });
        closeModal("mitigate-modal");
        showAlert(`Hallazgo #${id} mitigado y registrado en auditoría.`, "success");
        await loadAllData();
    } catch (err) {
        showAlert(err.message, "error");
    }
});

// Filtros del historial personal de escaneos
document.getElementById("scan-filters-form").addEventListener("submit", (e) => {
    e.preventDefault();
    loadMyScans();
});

document.getElementById("clear-scan-filters-btn").addEventListener("click", () => {
    document.getElementById("scan-filters-form").reset();
    loadMyScans();
});

document.getElementById("refresh-scans-btn").addEventListener("click", () => loadMyScans());

// Refrescar auditoría
document.getElementById("refresh-audit-btn").addEventListener("click", () => loadAuditLogs());

// ================= INICIO =================
if (restoreSession()) {
    enterDashboard();
}
