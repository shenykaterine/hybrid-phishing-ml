// PhishGuard · cliente del dashboard.
// La URL de la API viene de settings.yaml vía /config.js; si no existe, se usa la local por defecto.
const API_BASE_URL = (window.APP_CONFIG && window.APP_CONFIG.apiBaseUrl) || "http://127.0.0.1:8000";
const REQUEST_TIMEOUT_MS = 90000;
const CIRCLE_LENGTH = 251.2;   // longitud del arco del medidor
const DECISION_THRESHOLD = 50; // umbral de decisión del modelo (decision.phishing_threshold)

const $ = (id) => document.getElementById(id);
const history_ = [];

// ---------- Utilidades ----------
function setText(el, value) {
    el.textContent = value === undefined || value === null || value === "" ? "—" : String(value);
}

function formatLatency(ms) {
    const v = Number(ms) || 0;
    return v >= 1000 ? `${(v / 1000).toFixed(2)} s` : `${v.toFixed(0)} ms`;
}

function formatTime(d) {
    return d.toLocaleTimeString("es-PE", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function stripEmoji(text) {
    return String(text).replace(/\p{Extended_Pictographic}/gu, "").replace(/\s+/g, " ").trim();
}

function verdictState(data) {
    if (data.verdict_reliable === false) return "warn";
    return data.prediction_class === 1 ? "danger" : "safe";
}

function badgeFor(state) {
    return { safe: "Legítimo", danger: "Phishing", warn: "Sin veredicto" }[state];
}

// ---------- Formulario ----------
function showError(message) {
    const box = $("formError");
    box.textContent = message;
    box.classList.add("show");
}

function clearError() {
    $("formError").classList.remove("show");
    $("formError").textContent = "";
}

function setBusy(busy) {
    const btn = $("btnScan");
    btn.disabled = busy;
    btn.textContent = busy ? "Analizando…" : "Analizar";
}

$("scanForm").addEventListener("submit", (event) => {
    event.preventDefault();
    runAudit();
});

// ---------- Pestañas ----------
document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
        document.querySelectorAll(".tab").forEach((t) => t.setAttribute("aria-selected", "false"));
        document.querySelectorAll(".pane").forEach((p) => p.classList.remove("active"));
        tab.setAttribute("aria-selected", "true");
        $(tab.dataset.tab).classList.add("active");
    });
});

// ---------- Llamada a la API ----------
async function runAudit() {
    const raw = $("targetUrl").value.trim();
    clearError();
    if (!raw) {
        showError("Ingrese una URL para analizar.");
        return;
    }

    setBusy(true);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

    try {
        const response = await fetch(`${API_BASE_URL}/predict_url`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: raw }),
            signal: controller.signal,
        });
        if (!response.ok) {
            throw new Error(`El servidor respondió con código ${response.status}.`);
        }
        const data = await response.json();
        const now = new Date();
        renderResult(data, now);
        addToHistory(data, now);
    } catch (err) {
        const reason = err.name === "AbortError"
            ? "El análisis tardó demasiado. Intente de nuevo."
            : "No se pudo conectar con el servicio de análisis. Verifique que esté en ejecución.";
        showError(reason);
        console.error(err);
    } finally {
        clearTimeout(timer);
        setBusy(false);
    }
}

// ---------- Render del resultado ----------
function renderResult(data, when) {
    $("resultSection").hidden = false;
    const state = verdictState(data);
    const isIndeterminate = state === "warn";
    const phishPct = Math.round((data.probabilities?.phishing ?? 0) * 100);
    const legitPct = Math.round((data.probabilities?.legitimate ?? 0) * 100);

    renderVerdict(state, isIndeterminate, phishPct, data, when);
    renderGauge(state, isIndeterminate, phishPct, legitPct);
    renderFindings(data, state);
    renderFeatureTables(data.extracted_features_summary || {});
    renderRedirect(data);
}

function renderVerdict(state, isIndeterminate, phishPct, data, when) {
    const box = $("verdict");
    box.className = `verdict ${state}`;

    const icon = { safe: "✓", danger: "!", warn: "?" }[state];
    setText($("verdictIcon"), icon);

    let title, sub;
    if (isIndeterminate) {
        title = "Sin veredicto confiable";
        sub = "El sitio no devolvió contenido HTML (caído, bloqueado o sin respuesta). Intente de nuevo más tarde.";
    } else if (state === "danger") {
        title = "Phishing detectado";
        sub = `El modelo estima una probabilidad de phishing de ${phishPct}%.`;
    } else {
        title = "Sitio legítimo";
        sub = `Probabilidad de phishing de ${phishPct}%, por debajo del umbral de decisión.`;
    }
    setText($("verdictTitle"), title);
    setText($("verdictSub"), sub);
    setText($("verdictLatency"), `Latencia: ${formatLatency(data.total_processing_latency_ms)}`);
    setText($("verdictTime"), formatTime(when));
}

function renderGauge(state, isIndeterminate, phishPct, legitPct) {
    const fill = $("gaugeFill");
    if (isIndeterminate) {
        setText($("gaugeValue"), "—");
        fill.style.strokeDashoffset = CIRCLE_LENGTH;
        fill.style.stroke = "#3b4a66";
        setText($("probPhishing"), "—");
        setText($("probLegit"), "—");
        return;
    }
    fill.style.strokeDashoffset = CIRCLE_LENGTH - CIRCLE_LENGTH * (phishPct / 100);
    fill.style.stroke = state === "danger" ? "#f87171" : "#34d399";
    setText($("gaugeValue"), phishPct);
    setText($("probPhishing"), `${phishPct}%`);
    setText($("probLegit"), `${legitPct}%`);
}

function renderFindings(data, state) {
    const list = $("findingsList");
    list.replaceChildren();
    const reasons = (data.soc_audit_reasons && data.soc_audit_reasons.length)
        ? data.soc_audit_reasons
        : ["Análisis completado sin hallazgos adicionales."];

    reasons.forEach((reason) => {
        const li = document.createElement("li");
        li.textContent = stripEmoji(reason);
        if (state === "danger") li.className = "bad";
        else if (state === "safe") li.className = "good";
        list.appendChild(li);
    });

    const visual = data.visual_logo_pattern_analysis || {};
    if (visual.is_impersonation) {
        const li = document.createElement("li");
        li.className = "bad";
        li.textContent = `Posible suplantación visual de la marca "${visual.brand_logo_detected}" en un dominio no oficial.`;
        list.appendChild(li);
    }
}

// Filas de características: [clave en el resumen, etiqueta, descripción, formateador]
const yesNo = (v) => (v === 1 ? "Sí" : v === 0 ? "No" : "—");
const URL_ROWS = [
    ["URLLength", "Longitud de la URL", "Caracteres totales. Las URLs muy largas son frecuentes en phishing.", (v) => v],
    ["DomainLength", "Longitud del dominio", "Caracteres del nombre de dominio.", (v) => v],
    ["IsDomainIP", "Dominio es una IP", "Usa una dirección IP en lugar de un nombre de dominio.", yesNo],
    ["NoOfSubDomain", "Subdominios", "Número de niveles de subdominio.", (v) => v],
    ["IsHTTPS", "Conexión cifrada (HTTPS)", "Indica si la página se sirve con HTTPS.", yesNo],
    ["URLSimilarityIndex", "Similitud léxica", "Qué tanto se parece la URL a patrones conocidos de suplantación.", (v) => `${v}%`],
];
const WHOIS_ROWS = [
    ["WhoisAvailable", "Registro WHOIS disponible", "Se pudo consultar el registro del dominio.", yesNo],
    ["DomainAgeMonths", "Antigüedad del dominio", "Meses desde la creación del dominio. Dominios muy nuevos son más sospechosos.", (v) => (v > 0 ? `${v} meses` : "Sin dato")],
    ["HasPrimaryDomain", "Dominio con antigüedad mínima", "Supera el umbral de antigüedad configurado (6 meses).", yesNo],
];
const HTML_ROWS = [
    ["LineOfCode", "Líneas de código", "Tamaño del HTML. Las páginas de phishing suelen ser pequeñas.", (v) => v],
    ["HasPasswordField", "Campo de contraseña", "Pide credenciales en el propio formulario.", yesNo],
    ["HasSubmitButton", "Botón de envío", "Tiene un formulario de envío activo.", yesNo],
    ["NoOfExternalRef", "Referencias externas", "Recursos cargados desde otros dominios.", (v) => v],
    ["Bank", "Términos bancarios", "Aparecen palabras del sector financiero en la página.", yesNo],
    ["Pay", "Términos de pago", "Aparecen palabras de pasarelas de pago en la página.", yesNo],
];

function renderFeatureTables(summary) {
    const fill = (tbodyId, rows) => {
        const tbody = $(tbodyId);
        tbody.replaceChildren();
        rows.forEach(([key, label, desc, fmt]) => {
            const value = summary[key];
            const tr = document.createElement("tr");
            const tdLabel = document.createElement("td");
            tdLabel.textContent = label;
            const tdVal = document.createElement("td");
            tdVal.className = "val";
            tdVal.textContent = value === undefined || value === null ? "—" : fmt(value);
            const tdDesc = document.createElement("td");
            tdDesc.className = "desc";
            tdDesc.textContent = desc;
            tr.append(tdLabel, tdVal, tdDesc);
            tbody.appendChild(tr);
        });
    };
    fill("urlRows", URL_ROWS);
    fill("htmlRows", HTML_ROWS);
    fill("whoisRows", WHOIS_ROWS);
}

function renderRedirect(data) {
    const tbody = $("redirectRows");
    tbody.replaceChildren();
    const ra = data.redirect_analysis;
    if (!ra) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.className = "desc";
        td.textContent = "No se registró información de redirección.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }
    const usedLabel = ra.usado === "destino" ? "Destino final" : "URL original";
    const rows = [
        ["Destino final", ra.destino || data.final_url || "—"],
        ["Análisis usado", usedLabel],
        ["Veredicto de la URL original", ra.original || "—"],
        ["Veredicto del destino", ra.destino_veredicto || "No analizado (mismo dominio)"],
    ];
    rows.forEach(([label, value]) => {
        const tr = document.createElement("tr");
        const th = document.createElement("th");
        th.textContent = label;
        const td = document.createElement("td");
        td.className = "val";
        td.style.whiteSpace = "normal";
        td.style.wordBreak = "break-all";
        td.textContent = value;
        tr.append(th, td);
        tbody.appendChild(tr);
    });
}

// ---------- Historial ----------
function addToHistory(data, when) {
    const state = verdictState(data);
    history_.unshift({
        time: formatTime(when),
        url: data.url_analyzed || "",
        state,
        phishPct: ((data.probabilities?.phishing ?? 0) * 100).toFixed(1),
        latency: formatLatency(data.total_processing_latency_ms),
    });
    renderHistory();
}

function renderHistory() {
    const tbody = $("historyBody");
    tbody.replaceChildren();
    if (!history_.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "empty";
        td.textContent = "Aún no hay análisis en esta sesión.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }
    history_.forEach((item) => {
        const tr = document.createElement("tr");

        const tdTime = document.createElement("td");
        tdTime.textContent = item.time;

        const tdUrl = document.createElement("td");
        tdUrl.className = "url";
        tdUrl.textContent = item.url;   // textContent: la URL nunca se interpreta como HTML
        tdUrl.title = item.url;

        const tdVerdict = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = `badge ${item.state}`;
        badge.textContent = badgeFor(item.state);
        tdVerdict.appendChild(badge);

        const tdProb = document.createElement("td");
        tdProb.textContent = `${item.phishPct}%`;

        const tdLat = document.createElement("td");
        tdLat.textContent = item.latency;

        tr.append(tdTime, tdUrl, tdVerdict, tdProb, tdLat);
        tbody.appendChild(tr);
    });
}
