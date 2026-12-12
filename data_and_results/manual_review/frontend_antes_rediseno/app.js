// La URL de la API viene de settings.yaml (api.host / api.port) via /config.js.
// Si se abre el HTML sin servidor, se usa la URL local por defecto.
const API_BASE_URL = (window.APP_CONFIG && window.APP_CONFIG.apiBaseUrl) || "http://127.0.0.1:8000";

function setSample(url) {
    document.getElementById("targetUrl").value = url;
    runAudit();
}



function switchTab(tabId, btn) {
    document.querySelectorAll(".tab-pane").forEach(pane => pane.classList.remove("active"));
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));

    document.getElementById(tabId).classList.add("active");
    btn.classList.add("active");
}

async function runAudit() {
    const input = document.getElementById("targetUrl");
    const targetUrl = input.value.trim();

    if (!targetUrl) {
        alert("Por favor ingrese una URL válida.");
        return;
    }

    const btn = document.getElementById("btnScan");
    btn.disabled = true;
    btn.innerText = "Auditando...";

    try {
        const response = await fetch(`${API_BASE_URL}/predict_url`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: targetUrl })
        });

        if (!response.ok) {
            throw new Error(`Error en el servidor API: ${response.status}`);
        }

        const data = await response.json();
        updateDashboard(data);
        addToAuditTrail(data);

    } catch (err) {
        console.error("Error al conectar con la API:", err);
        alert(`Error al ejecutar auditoría: ${err.message}\nVerifique que 'api_service.py' esté activo en http://127.0.0.1:8000`);
    } finally {
        btn.disabled = false;
        btn.innerText = "Ejecutar Auditoría";
    }
}

function updateDashboard(data) {
    // Sin HTML no hay veredicto confiable (verdict_reliable === false): no se marca ni como phishing ni como seguro
    const isIndeterminate = data.verdict_reliable === false;
    const isPhishing = !isIndeterminate && data.prediction_class === 1;
    const phishingProbPercent = Math.round(data.probabilities.phishing * 100);

    // 1. BANNER SOC
    const banner = document.getElementById("alertBanner");
    const alertIcon = document.getElementById("alertIcon");
    const alertMainText = document.getElementById("alertMainText");
    const alertSubText = document.getElementById("alertSubText");

    if (isIndeterminate) {
        banner.className = "alert-banner warn";
        alertIcon.innerText = "SIN VEREDICTO";
        alertMainText.innerText = "NO SE PUDO VERIFICAR: EL SITIO NO DEVOLVIÓ CONTENIDO HTML";
        alertSubText.innerText = "[INDETERMINADO] Sitio caído, bloqueado o sin respuesta. Reintente o analice el sitio desde otra conexión.";
    } else if (isPhishing) {
        banner.className = "alert-banner danger";
        alertIcon.innerText = "ALERTA";
        alertMainText.innerText = "ALERTA SOC: AMENAZA DE PHISHING DETECTADA";
        alertSubText.innerText = `[ALERTA CRÍTICA] Diagnóstico Heurístico: Probabilidad de phishing del ${phishingProbPercent}% según el modelo híbrido.`;
    } else {
        banner.className = "alert-banner safe";
        alertIcon.innerText = "SEGURO";
        alertMainText.innerText = "AUDITORÍA SOC COMPLETADA: SITIO WEB LEGÍTIMO Y SEGURO";
        alertSubText.innerText = `[SITIO SEGURO] Análisis multivariable completado con ${100 - phishingProbPercent}% de confianza legítima.`;
    }

    // 2. GAUGE Y RIESGO
    const gaugeValue = document.getElementById("gaugeValue");
    const gaugeFill = document.getElementById("gaugeFill");
    const gaugeThreat = document.getElementById("gaugeThreat");

    if (isIndeterminate) {
        // Sin HTML la probabilidad del modelo no es confiable: el medidor queda vacio y en gris
        gaugeValue.innerText = "N/D";
        gaugeFill.style.strokeDashoffset = 251.2;
        gaugeFill.style.stroke = "#9ca3af";
        gaugeThreat.innerText = "SIN VEREDICTO";
        gaugeThreat.className = "status-badge warn";
    } else {
        gaugeValue.innerText = phishingProbPercent;
        const strokeOffset = 251.2 - (251.2 * (phishingProbPercent / 100));
        gaugeFill.style.strokeDashoffset = strokeOffset;
        gaugeFill.style.stroke = isPhishing ? "#dc2626" : "#16a34a";
    }

    if (isIndeterminate) {
        // ya configurado arriba
    } else if (isPhishing) {
        gaugeThreat.innerText = "AMENAZA MALICIOSA";
        gaugeThreat.className = "status-badge danger";
    } else {
        gaugeThreat.innerText = "SITIO SEGURO";
        gaugeThreat.className = "status-badge safe";
    }

    const latMs = data.total_processing_latency_ms || 0;
    const formattedLat = latMs >= 1000 ? `${(latMs / 1000).toFixed(2)} s` : `${latMs.toFixed(2)} ms`;
    document.getElementById("infoLatency").innerText = formattedLat;
    document.getElementById("infoUrl").innerText = data.url_analyzed;
    
    const infoVerdict = document.getElementById("infoVerdict");
    infoVerdict.innerText = data.label;
    infoVerdict.className = `verdict-badge ${isIndeterminate ? 'warn' : (isPhishing ? 'danger' : 'safe')}`;

    document.getElementById("infoProbPhishing").innerText = isIndeterminate ? "N/D" : `${Math.round(data.probabilities.phishing * 100)}%`;
    document.getElementById("infoProbLegit").innerText = isIndeterminate ? "N/D" : `${Math.round(data.probabilities.legitimate * 100)}%`;

    // 4. HALLAZGOS LISTA SOC SIN EMOJIS
    const socReasonsList = document.getElementById("socReasonsList");
    if (socReasonsList) {
        socReasonsList.innerHTML = "";
        const rawReasons = data.soc_audit_reasons || ["Evaluación completada."];
        
        rawReasons.forEach(reason => {
            const cleanReason = reason.replace(/🚨|✅|⚠️|📦|🦆|🔑|📊|🔗|🛡️|⚡|🟢|🔴|🏛️|🌍|🎓|🏥|🔍|🎣|🔥|🌐|🛑/g, "").trim();
            const li = document.createElement("li");
            li.style.color = isPhishing ? "#dc2626" : "#16a34a";
            li.innerText = `• ${cleanReason}`;
            socReasonsList.appendChild(li);
        });
    }

    // 5. CAPA VISUAL
    const visualBox = document.getElementById("visualAnalysisText");
    if (visualBox) {
        const brand = data.visual_logo_pattern_analysis || {};
        if (brand.is_impersonation) {
            visualBox.innerText = `SUPLANTACIÓN VISUAL DETECTADA: Se identificó el patrón de logo/marca de '${brand.brand_logo_detected}' en un servidor no autorizado.`;
            visualBox.style.color = "#dc2626";
        } else {
            visualBox.innerText = `ANÁLISIS VISUAL CONFORME: No se registraron inconsistencias de logotipo o favicon en el DOM.`;
            visualBox.style.color = "#16a34a";
        }
    }

    // 6. CAPAS TABULARES
    const summary = data.extracted_features_summary || {};
    document.getElementById("f_URLLength").innerText = summary.URLLength || "--";
    document.getElementById("f_DomainLength").innerText = summary.DomainLength || "--";
    document.getElementById("f_IsDomainIP").innerText = (summary.IsDomainIP === 1 ? "1 (IP Directa)" : "0 (Dominio Normal)");
    document.getElementById("f_NoOfSubDomain").innerText = summary.NoOfSubDomain || "0";
    document.getElementById("f_IsHTTPS").innerText = (summary.IsHTTPS === 1 ? "1 (HTTPS Activo)" : "0 (No HTTPS)");
    document.getElementById("f_URLSimilarityIndex").innerText = (summary.URLSimilarityIndex !== undefined && summary.URLSimilarityIndex !== null) ? `${summary.URLSimilarityIndex}%` : "--";

    if (document.getElementById("f_LineOfCode")) {
        document.getElementById("f_LineOfCode").innerText = summary.LineOfCode || "0";
    }
    document.getElementById("f_HasPasswordField").innerText = (summary.HasPasswordField === 1 ? "1 (CAPTURA CREDENCIALES)" : "0 (No)");
    document.getElementById("f_HasSubmitButton").innerText = (summary.HasSubmitButton === 1 ? "1 (Formulario Activo)" : "0 (No)");
    document.getElementById("f_NoOfExternalRef").innerText = (summary.NoOfExternalRef !== undefined && summary.NoOfExternalRef !== null) ? summary.NoOfExternalRef : "0";
    document.getElementById("f_Bank").innerText = (summary.Bank === 1 ? "1 (Coincidencia Financiera)" : "0 (No)");
    document.getElementById("f_Pay").innerText = (summary.Pay === 1 ? "1 (Coincidencia Pasarela Pago)" : "0 (No)");

    const ageMonths = summary.DomainAgeMonths;
    document.getElementById("f_DomainAgeMonths").innerText = (ageMonths !== undefined && ageMonths > 0) ? `${ageMonths} Meses` : "0 Meses (Dominio Nuevo / No WHOIS)";
    const hasPrimary = summary.HasPrimaryDomain;
    document.getElementById("f_HasPrimaryDomain").innerText = (hasPrimary === 1) ? "1 (Consistente)" : "0 (No Consistente)";
}

function addToAuditTrail(data) {
    const tbody = document.getElementById("auditTrailBody");
    if (!tbody) return;
    const row = document.createElement("tr");

    const now = new Date();
    const timeStr = now.toTimeString().split(' ')[0];
    const isIndeterminate = data.verdict_reliable === false;
    const isPhishing = !isIndeterminate && data.prediction_class === 1;
    const phishingProb = (data.probabilities.phishing * 100).toFixed(4);
    const latMs = data.total_processing_latency_ms || 0;
    const formattedLat = latMs >= 1000 ? `${(latMs / 1000).toFixed(2)} s` : `${latMs.toFixed(2)} ms`;

    row.innerHTML = `
        <td>${timeStr}</td>
        <td class="mono">${data.url_analyzed}</td>
        <td><span class="verdict-badge ${isIndeterminate ? 'warn' : (isPhishing ? 'danger' : 'safe')}">${data.label}</span></td>
        <td class="${isPhishing ? 'txt-danger' : 'txt-safe'}">${phishingProb}%</td>
        <td>${formattedLat}</td>
    `;

    tbody.insertBefore(row, tbody.firstChild);
}

window.addEventListener("DOMContentLoaded", () => {
    const input = document.getElementById("targetUrl");
    if (input && input.value.trim()) {
        runAudit();
    }
});




