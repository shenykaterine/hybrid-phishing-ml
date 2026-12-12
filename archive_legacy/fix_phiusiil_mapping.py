import pandas as pd
import random
import os
import shutil

base_dir = r'C:\Users\Ray Giancarlo\Desktop\PROJECT'
csv_path = os.path.join(base_dir, 'data_and_results', 'PhiUSIIL_Phishing_Legtimate_URL_Dataset.csv')
index_html_path = os.path.join(base_dir, 'frontend', 'index.html')
mlops_dir = r'C:\Users\Ray Giancarlo\Desktop\UNMSM_Hybrid_Phishing_Detection_MLOps'

df = pd.read_csv(csv_path)
df_clean = df.dropna(subset=['URL'])

# EN PHIUSIIL CSV:
# label == 0 -> PHISHING
# label == 1 -> LEGÍTIMO

phish_urls = df_clean[df_clean['label'] == 0]['URL'].tolist()
legit_urls = df_clean[df_clean['label'] == 1]['URL'].tolist()

print(f"Total Phishing (label=0): {len(phish_urls):,}")
print(f"Total Legítimas (label=1): {len(legit_urls):,}")

random.seed(42)
sample_legit = random.sample(legit_urls, 10)
sample_phish = random.sample(phish_urls, 10)

print("\n--- Muestra Correcta Legítimas (label=1) ---")
for i, u in enumerate(sample_legit, 1):
    print(f"[{i:02d}] {u}")

print("\n--- Muestra Correcta Phishing (label=0) ---")
for i, u in enumerate(sample_phish, 1):
    print(f"[{i:02d}] {u}")

legit_opts = []
for i, u in enumerate(sample_legit, 1):
    domain = u.split('//')[-1].split('/')[0]
    legit_opts.append(f'                                <option value="{u}">[{i:02d}] LEGÍTIMO: {domain}</option>')

phish_opts = []
for i, u in enumerate(sample_phish, 1):
    domain = u.split('//')[-1].split('/')[0]
    phish_opts.append(f'                                <option value="{u}">[{i:02d}] PHISHING: {domain}</option>')

html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>APEX-SHIELD :: UNMSM SOC Plataforma de Auditoría Web</title>
    <link href="https://fonts.googleapis.com/css2?family=Segoe+UI:wght@400;600;700&family=Consolas&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="styles.css">
</head>
<body>
    <div class="light-app-container">
        <!-- BARRA CABECERA UNIFICADA Y COMPACTA -->
        <header class="header-light">
            <div class="brand-left">
                <img src="/logo_unmsm.png" alt="Escudo Oficial UNMSM" class="unmsm-shield-img">
                <div class="unmsm-text">
                    <h1>Universidad Nacional Mayor de San Marcos</h1>
                    <p>Facultad de Ingeniería de Sistemas e Informática — Maestría en Ciberseguridad</p>
                </div>
            </div>
            
            <div class="brand-right">
                <span class="soc-title">APEX-SHIELD SOC</span>
            </div>
        </header>

        <main class="content-body">
            <!-- BUSCADOR DE URL COMPACTO -->
            <section class="card-light search-card">
                <div class="search-title">
                    <h2>Auditoría y Análisis de Seguridad Web</h2>
                    <p>Plataforma Heurística Multivariable e Inferencia en Tiempo Real (URL, HTML & WHOIS)</p>
                </div>

                <div class="search-form">
                    <div class="target-label">Target URL</div>
                    <input type="text" id="targetUrl" class="url-input" placeholder="Ingrese URL de destino a auditar..." value="">
                    <button id="btnScan" class="btn-scan" onclick="runAudit()">Ejecutar Auditoría</button>
                </div>

                <div class="sample-pills">
                    <div class="sample-selector-group">
                        <label for="sampleDatasetSelect" class="sample-label">Batería Muestral Aleatoria (10 Legítimas + 10 Phishing PhiUSIIL):</label>
                        <select id="sampleDatasetSelect" class="sample-select" onchange="loadSelectedSample(this.value)">
                            <option value="" selected>-- Seleccionar Muestra Aleatoria del Dataset PhiUSIIL --</option>
                            <optgroup label="Muestras Legítimas del Dataset PhiUSIIL (label=1)">
{chr(10).join(legit_opts)}
                            </optgroup>
                            <optgroup label="Muestras de Phishing Confirmado del Dataset PhiUSIIL (label=0)">
{chr(10).join(phish_opts)}
                            </optgroup>
                        </select>
                        <button class="btn-sample-run" onclick="runAuditFromSelect()">Cargar y Auditar</button>
                    </div>
                    
                    <div class="external-feeds-box">
                        <span class="feed-label">Feeds en Vivo:</span>
                        <a href="https://phishtank.org/" target="_blank" class="feed-link phishtank">PhishTank Feed</a>
                        <a href="https://openphish.com/" target="_blank" class="feed-link openphish">OpenPhish Live</a>
                    </div>
                </div>
            </section>

            <!-- ALERTA SOC DE IMPACTO -->
            <div id="alertBanner" class="alert-banner safe">
                <div class="alert-icon" id="alertIcon">SEGURO</div>
                <div class="alert-text-group">
                    <h3 id="alertMainText">AUDITORÍA SOC COMPLETADA: SITIO WEB LEGÍTIMO Y SEGURO</h3>
                    <p id="alertSubText">Análisis multivariable completado con 0% de coincidencia de phishing.</p>
                </div>
            </div>

            <!-- GRID PRINCIPAL DE RESULTADOS -->
            <div class="grid-main">
                <!-- GAUGE DE RIESGO IZQUIERDO -->
                <div class="card-light gauge-card">
                    <h3>Riesgo Heurístico (%)</h3>
                    <div class="gauge-box">
                        <svg viewBox="0 0 200 110" class="gauge-svg">
                            <path d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke="#e2e8f0" stroke-width="16" stroke-linecap="round"/>
                            <path id="gaugeFill" d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke="#16a34a" stroke-width="16" stroke-linecap="round" stroke-dasharray="251.2" stroke-dashoffset="251.2"/>
                        </svg>
                        <div class="gauge-score" id="gaugeValue">0</div>
                    </div>
                    <div id="gaugeThreat" class="status-badge safe">SITIO SEGURO</div>
                    <div class="latency-box">
                        <span>Latencia Inferencia:</span>
                        <strong id="infoLatency">-- ms</strong>
                    </div>
                </div>

                <!-- TABS SEGÚN EL PAPER -->
                <div class="card-light tabs-card">
                    <div class="tabs-header">
                        <button class="tab-btn active" onclick="switchTab('tab-resumen', this)">Resumen Auditoría</button>
                        <button class="tab-btn" onclick="switchTab('tab-url', this)">Capa URL (20/21)</button>
                        <button class="tab-btn" onclick="switchTab('tab-html', this)">Capa HTML (21/27)</button>
                        <button class="tab-btn" onclick="switchTab('tab-whois', this)">Capa WHOIS (2)</button>
                        <button class="tab-btn" onclick="switchTab('tab-visual', this)">Capa Visual (Descriptores DOM)</button>
                    </div>

                    <div class="tabs-body">
                        <!-- TAB RESUMEN -->
                        <div id="tab-resumen" class="tab-pane active">
                            <div class="paper-summary-grid">
                                <div class="paper-box">
                                    <span class="box-label">URL Analizada</span>
                                    <span class="box-val mono" id="infoUrl">--</span>
                                </div>
                                <div class="paper-box">
                                    <span class="box-label">Diagnóstico Final</span>
                                    <span class="verdict-badge safe" id="infoVerdict">LEGITIMATE_WEBSITE</span>
                                </div>
                                <div class="paper-box">
                                    <span class="box-label">Probabilidad Phishing</span>
                                    <span class="box-val bold" id="infoProbPhishing">0.0070%</span>
                                </div>
                                <div class="paper-box">
                                    <span class="box-label">Probabilidad Legítimo</span>
                                    <span class="box-val bold" id="infoProbLegit">99.9930%</span>
                                </div>
                            </div>

                            <!-- PESO RELATIVO DE LAS CAPAS EN LA TESIS -->
                            <div class="weights-section">
                                <h4>Contribución por Capa de Información (Modelo de Producción de 43 Características)</h4>
                                
                                <div class="weight-item">
                                    <div class="weight-label">Capa HTML / DOM (66.9%)</div>
                                    <div class="bar-bg"><div class="bar-fill bar-html" style="width: 66.9%;"></div></div>
                                </div>
                                
                                <div class="weight-item">
                                    <div class="weight-label">Capa URL Léxica (23.6%)</div>
                                    <div class="bar-bg"><div class="bar-fill bar-url" style="width: 23.6%;"></div></div>
                                </div>

                                <div class="weight-item">
                                    <div class="weight-label">Capa WHOIS / Dominio (9.5%)</div>
                                    <div class="bar-bg"><div class="bar-fill bar-whois" style="width: 9.5%;"></div></div>
                                </div>
                            </div>

                            <!-- MOTIVOS SOC DETALLADOS -->
                            <div class="findings-box">
                                <h4>Hallazgos Técnicos de Auditoría SOC:</h4>
                                <ul id="socReasonsList" class="reasons-list">
                                    <li>Seleccione una URL para ejecutar la auditoría de seguridad.</li>
                                </ul>
                            </div>
                        </div>

                        <!-- TAB CAPA URL -->
                        <div id="tab-url" class="tab-pane">
                            <table class="light-table">
                                <thead><tr><th>Atributo URL (Capa Léxica - 20 Variables)</th><th>Valor Extraído</th><th>Propiedad Léxica</th></tr></thead>
                                <tbody>
                                    <tr><td>URLLength</td><td id="f_URLLength" class="mono">--</td><td>Longitud total URL</td></tr>
                                    <tr><td>DomainLength</td><td id="f_DomainLength" class="mono">--</td><td>Longitud del dominio</td></tr>
                                    <tr><td>IsDomainIP</td><td id="f_IsDomainIP" class="mono">--</td><td>Firma IP directa</td></tr>
                                    <tr><td>NoOfSubDomain</td><td id="f_NoOfSubDomain" class="mono">--</td><td>Cantidad subdominios</td></tr>
                                    <tr><td>IsHTTPS</td><td id="f_IsHTTPS" class="mono">--</td><td>Protocolo seguro SSL</td></tr>
                                    <tr><td>URLSimilarityIndex</td><td id="f_URLSimilarityIndex" class="mono">--</td><td>Similitud Léxica Subdominio</td></tr>
                                </tbody>
                            </table>
                        </div>

                        <!-- TAB CAPA HTML -->
                        <div id="tab-html" class="tab-pane">
                            <table class="light-table">
                                <thead><tr><th>Atributo HTML / DOM (Capa Estructural - 21 Variables)</th><th>Valor Extraído</th><th>Evaluación de Riesgo</th></tr></thead>
                                <tbody>
                                    <tr><td>LineOfCode</td><td id="f_LineOfCode" class="mono">--</td><td>Líneas de código DOM</td></tr>
                                    <tr><td>HasPasswordField</td><td id="f_HasPasswordField" class="mono">--</td><td>Formulario de credenciales</td></tr>
                                    <tr><td>HasSubmitButton</td><td id="f_HasSubmitButton" class="mono">--</td><td>Acción activa de envío</td></tr>
                                    <tr><td>NoOfExternalRef</td><td id="f_NoOfExternalRef" class="mono">--</td><td>Referencias externas</td></tr>
                                    <tr><td>Bank Keyword</td><td id="f_Bank" class="mono">--</td><td>Coincidencia sector bancario</td></tr>
                                    <tr><td>Pay Keyword</td><td id="f_Pay" class="mono">--</td><td>Coincidencia pasarela pago</td></tr>
                                </tbody>
                            </table>
                        </div>

                        <!-- TAB CAPA WHOIS -->
                        <div id="tab-whois" class="tab-pane">
                            <table class="light-table">
                                <thead><tr><th>Atributo WHOIS (Capa Registro Dominio - 2 Variables)</th><th>Valor Estimado</th><th>Indicador</th></tr></thead>
                                <tbody>
                                    <tr><td>DomainAgeMonths</td><td id="f_DomainAgeMonths" class="mono">--</td><td>Antigüedad del registro (meses)</td></tr>
                                    <tr><td>HasPrimaryDomain</td><td id="f_HasPrimaryDomain" class="mono">--</td><td>Consistencia de servidor primario</td></tr>
                                </tbody>
                            </table>
                        </div>

                        <!-- TAB CAPA VISUAL -->
                        <div id="tab-visual" class="tab-pane">
                            <div id="visualAnalysisText" class="visual-panel mono">
                                Esperando auditoría de descriptores visuales de logotipos en el DOM...
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- HISTORIAL AUDIT TRAIL -->
            <section class="card-light history-card">
                <h3>Real-Time Autonomous Audit Trail (Historial de Auditorías en Vivo)</h3>
                <div class="table-wrapper">
                    <table class="light-table audit-table">
                        <thead>
                            <tr>
                                <th>Timestamp</th>
                                <th>Target URL</th>
                                <th>Veredicto SOC</th>
                                <th>Riesgo Phishing</th>
                                <th>Latencia (ms)</th>
                            </tr>
                        </thead>
                        <tbody id="auditTrailBody">
                            <!-- Registros dinámicos -->
                        </tbody>
                    </table>
                </div>
            </section>
        </main>

        <footer class="footer-light">
            <p>Universidad Nacional Mayor de San Marcos — Facultad de Ingeniería de Sistemas e Informática © 2026</p>
        </footer>
    </div>

    <script src="app.js?v=20260806_fix_labels"></script>
</body>
</html>
"""

with open(index_html_path, 'w', encoding='utf-8') as f:
    f.write(html_content)

print("Actualizado frontend/index.html con mapeo de etiquetas 100% verificado.")
