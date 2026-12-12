// La URL de la API viene de settings.yaml (api.host / api.port) via /config.js.
// Si se abre el HTML sin servidor, se usa la URL local por defecto.
const API_BASE_URL = (window.APP_CONFIG && window.APP_CONFIG.apiBaseUrl) || "http://127.0.0.1:8000";

function setSample(url) {
    document.getElementById("targetUrl").value = url;
    runAudit();
}

function loadSelectedSample(url) {
    if (url) {
        document.getElementById("targetUrl").value = url;
        runAudit();
    }
}

function runAuditFromSelect() {
    const select = document.getElementById("sampleDatasetSelect");
    const url = select ? select.value : "";
    if (url) {
        document.getElementById("targetUrl").value = url;
        runAudit();
    } else {
        alert("Por favor seleccione una muestra de la lista desplegable.");
    }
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
        alertSubText.innerText = `[ALERTA CRÍTICA] Diagnóstico Heurístico: Coincidencia del ${phishingProbPercent}% con vectores maliciosos de suplantación.`;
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
    loadRandomSamplesFromApi();
    const input = document.getElementById("targetUrl");
    if (input && input.value.trim()) {
        runAudit();
    }
});
// POOL DE MUESTRAS DEL DATASET PHIUSIIL
const LOCAL_PHI_LEGIT_POOL = ["https://www.atelierozmoz.be", "https://www.diemon.com", "https://www.wausauschools.org", "https://www.paademode.com", "https://www.boxturtles.com", "https://www.mmstadium.com", "https://www.brswimwear.com", "https://www.leathercouncil.org", "https://www.historync.org", "https://www.toshin.com", "https://www.autotech-co.com", "https://www.everystudent.com", "https://www.uuum.jp", "https://www.jointhealthmagazine.com", "https://www.wbs.co.jp", "https://www.mtbs3d.com", "https://www.sor.ro", "https://www.harmonicinc.com", "https://www.kmu.edu.tw", "https://www.worldenergy.net", "https://www.myhealthyfit.com", "https://www.jusline.at", "https://www.mera400.pl", "https://www.signswithanattitude.com", "https://www.gymx-app.de", "https://www.massterpenes.com", "https://www.plantamed.com.br", "https://www.cinejosh.com", "https://www.zm.com.br", "https://www.usehammock.com", "https://www.peteinfo.com", "https://www.hamburger-reformation.de", "https://www.ketteringtownfc.com", "https://www.cassproject.org", "https://www.local1259iaff.org", "https://www.discoverytours.com.my", "https://www.ovsd.org", "https://www.ymcafoxcities.org", "https://www.wscs.info", "https://www.hewale.net", "https://www.moca-news.net", "https://www.vala.ma", "https://www.aiayu.com", "https://www.sporcle.com", "https://www.sovrn.com", "https://www.huntingact.org", "https://www.news.janegoodall.org", "https://www.shiatv.net", "https://www.webbdeepsky.com", "https://www.tee-app.com", "https://www.yadifa.eu", "https://www.policyarchive.org", "https://www.bahaibookstore.com", "https://www.calafco.org", "https://www.ncl.ucar.edu", "https://www.epita.fr", "https://www.circusscientist.com", "https://www.miamibreastcenter.com", "https://www.aspire.com", "https://www.ourredeemerlcms.org", "https://www.cell-auto.com", "https://www.inovablood.org", "https://www.mfah.org", "https://www.estovadetapas.com", "https://www.cambsfire.gov.uk", "https://www.mhresources.org", "https://www.al-shia.org", "https://www.compstonkitchen.com", "https://www.thecity.nyc", "https://www.xpresidentx.es", "https://www.corriecooks.com", "https://www.otakustudy.com", "https://www.landmarkpallavaa.com", "https://www.birdsnz.org.nz", "https://www.annoyingfreakgames.com", "https://www.missionnetaji.org", "https://www.royaldocks.london", "https://www.hakes.com", "https://www.greenrope.com", "https://www.clawhammersupply.com", "https://www.thisidoforme.com", "https://www.kizzykingston.com", "https://www.losarcanos.com", "https://www.rarlab.com", "https://www.worldswithoutend.com", "https://www.equalizersoccer.com", "https://www.eastrussia.ru", "https://www.vtgatherings.com", "https://www.lakecowichangazette.com", "https://www.extremepickyeating.com", "https://www.chrisfinke.com", "https://www.yogapedia.com", "https://www.threerivers.gov.uk", "https://www.scribendi.com", "https://www.aquahabitat.com", "https://www.liverpoollep.org", "https://www.hibiny.com", "https://www.trishtech.com", "https://www.menstylefashion.com", "https://www.skiplino.com"];
const LOCAL_PHI_PHISH_POOL = ["http://www.soeme.com", "http://www.v2cde1b0d66c767a23cfb34c14552836d3.ws", "https://locateme.co.nz/wp-content/jam/ichiemagiksouthwest123.html", "http://www.kwan078lj.web.app", "https://jumptruegallery.000webhostapp.com/download-documents", "https://www.jcb.dotcombinations.com/", "https://www.1000bottlesparty.com/jp", "http://www.artzvuk.by", "https://leszek.arekhasnik.pl/add/email@example.com", "https://193-42-33-145.cprapid.com/", "http://www.procareinsurance.gr", "https://inezkelley-1317634057.cos.na-siliconvalley.myqcloud.com/inezkelley.html", "http://www.theloveiskindnetwork.com", "https://shorturl.at/msfs7", "https://service-106870.weeblysite.com/", "https://jainux.net/malcolmx/#dxnlckbkb21haw4udgxk", "http://thauthproximus.from-ia.com", "http://www.httpws024.hemnes.win", "http://www.securenab-aus.com", "http://www.sena-adrlins.cf", "https://wvvwaave.com/airdrop2/", "http://site9610130.92.webydo.com/page5.html", "http://www.lespetitsplatsdetina.com", "https://www-info-orico.kilnpay.com/", "https://att-100201.weeblysite.com/", "http://www.api081902.seemonitor.xyz", "http://metawalletss.com/", "https://serviceuxl.pro/service/", "http://mail.pemulihan11297.3gp.work.gd/", "http://www.moveonedegree.com", "https://gateway.ipfs.io/ipfs/bafybeihbg3efsd2hiqwl3xba37vfj5vcd23zwy747mcz6nkc7piu3gecpq/dropmebox22_ofic4.html", "https://aol-102365.weeblysite.com/", "http://www.mamj.ru", "http://www.tcc525e282b7a0afb69db3198b8dc8bb3b.ws", "http://sdpmlf.hyperphp.com/", "https://aol-mail-106111.weeblysite.com/", "https://veganbuddha.co.uk/js/afcu", "http://www.ip-shaparak.gq", "https://ancubache.web.app/", "http://www.fense.nowurl.fun", "http://account741.weebly.com/", "http://www.quicksytes.com", "https://www.moneyklt.gzmoce.com/sonn/index.php#/login", "https://g6puo3.webwave.dev/", "https://connexion-bpnsecur-fondation.web.app/", "http://www.xinyidaijieru.info", "https://rinnovo-dominio.abletotravel.it/managehosting/", "https://saika69sex.monster/qdoj8", "http://enviosdhlexpress.com/", "https://secure.oldschool.com-n.cz/assisted-login825,295,688,41525479,2912", "http://www.sam-sdelai.blogspot.com", "http://www.frehan.com", "https://optusnet-login.com/au/webmail/index.html", "http://cc04196-wordpress-qm7qa.tw1.ru/wp-admin/fr/ca/w11s", "http://www.db1.samuelblog.site", "http://newrog.godaddysites.com/", "https://maildinshaakckjnw179.web.app/", "https://authsecuritecle.web.app/", "http://www.faceookbook.com", "https://092c9c3b-dd9b-441e-a3b5-8ee2d397bdd7.id.repl.co/", "https://s3.amazonaws.com/appforest_uf/f1680235453077x466266419017948160/linkj.html", "https://did.li/vxwty", "http://www.simmonitor.gq", "https://sosconsulta.co/deep/web.php?email=dipankar@jmjgroup.co.in", "https://triflingflashyapplicationpackage--digitaloceanc.repl.co/", "http://www.acmarketsapp.com", "http://www.nerohut.com", "http://www.pagsalon.com", "http://www.thruhere.net", "http://antille-guyane.github.io/bnpparibas.net", "http://www.donatewa.phpnet.us", "https://ww3.site-promo-and.co.ua/html/classico/index.shtm/", "http://help-id-meta-6425472544.web.app/", "https://ipfs.io/ipfs/bafybeidszm5hjkodoz44tw2fpdiaomoanrtpcqwf6ym236mjsxvop75paa/ddoonncn.html", "http://netflix-lsvt9s3tm-jssdestroyerman.vercel.app/", "https://hdsxd1.firebaseapp.com/", "https://login-cliente-rapido2023.com/luiza/home.php?userid=&uri=yc4kgyxpyiiys6i9h2e5vzj2n/mgjfs1d73alcee5ug=", "http://www.eve-rpg2d.netlify.app", "http://usuariociudad.com/", "http://www.ymailaccounts.us", "https://e8620582-8a7b-461f-a8bd-f255565d2980.id.repl.co/", "http://mail.portale-utente-info.162-0-216-30.cprapid.com/checkclient.php?&amp;sessionid=9d30164cdeb61a4caaff2d044a3fd599", "http://www.lwe-shaparak.ga", "https://load-delay-wait.web.app/", "http://www.omwowxisx.cf", "http://u2004226.plsk.regruhosting.ru/f/", "http://www.ulka-gallery.yoyo.pl", "http://mcgu457dcvbnfgtu.bio/login.php", "http://nilstiers.com", "https://business-page-appeal-2334.web.app/", "https://khqyuakjqkyi.firebaseapp.com/", "https://accessible0-document-morroco-3jl58.ondigitalocean.app/", "http://www.radiolevi.ro", "https://ksheami.com/?article301=&_=/spip.php%232ul6dol2gmegls4woqvi8s0qdn05rgzpwjtdrzhh1pba", "http://www.agentad.cc", "https://sej.eleveniw.info/", "http://www.integrity-roofers.com", "http://www.myanmarnewsrecent.com", "https://mojomusic.ro/wp-admin/xleetkdn/liinkedinhardest/900/index.php", "https://connection-orangebank-certicode.derlma.com/5489723/"];

function getRandomItemsFromArr(arr, count) {
    const shuffled = [...arr].sort(() => 0.5 - Math.random());
    return shuffled.slice(0, count);
}

async function loadRandomSamplesFromApi() {
    const selectEl = document.getElementById("sampleDatasetSelect");
    if (!selectEl) return;
    
    selectEl.innerHTML = '<option value="" selected>-- Generando muestras aleatorias (PhiUSIIL)... --</option>';

    let legitList = [];
    let phishList = [];
        let loadedFromApi = false;

    try {
        const apiUrls = ['/api/v1/samples/random', 'http://127.0.0.1:8000/api/v1/samples/random'];
        for (const url of apiUrls) {
            try {
                const res = await fetch(url, { mode: 'cors' });
                if (res.ok) {
                    const data = await res.json();
                    if (data.status === "success" && data.legitimate && data.phishing) {
                        legitList = data.legitimate.map(item => item.url);
                        phishList = data.phishing.map(item => item.url);
                        loadedFromApi = true;
                        break;
                    }
                }
            } catch (e) {
                // Continuar al siguiente intento
            }
        }
    } catch (err) {
        console.warn("API de muestras no disponible, utilizando pools locales PhiUSIIL:", err);
    }

    // Fallbacks locales garantizados si la API no responde o se abre via file://
    if (!loadedFromApi || legitList.length === 0) {
        legitList = getRandomItemsFromArr(LOCAL_PHI_LEGIT_POOL, 10);
        phishList = getRandomItemsFromArr(LOCAL_PHI_PHISH_POOL, 10);
    }

    // Construir HTML del menú desplegable con 3 categorías
    let html = '<option value="" selected>-- Seleccionar Muestra Aleatoria --</option>';
    
    html += '<optgroup label="1. Muestras Legítimas (Dataset PhiUSIIL)">';
    legitList.forEach((urlStr, idx) => {
        const domain = urlStr.replace('https://', '').replace('http://', '').split('/')[0];
        html += `<option value="${urlStr}">[${String(idx+1).padStart(2, '0')}] LEGÍTIMO: ${domain}</option>`;
    });
    html += '</optgroup>';

    html += '<optgroup label="2. Muestras de Phishing (Dataset PhiUSIIL)">';
    phishList.forEach((urlStr, idx) => {
        const domain = urlStr.replace('https://', '').replace('http://', '').split('/')[0];
        html += `<option value="${urlStr}">[${String(idx+1).padStart(2, '0')}] PHISHING PHIUSIIL: ${domain}</option>`;
    });
    html += '</optgroup>';

    selectEl.innerHTML = html;
}

function loadSelectedSampleAndRun(val) {
    if (!val) return;
    const targetInput = document.getElementById("targetUrl");
    if (targetInput) {
        targetInput.value = val;
    }
    runAudit();
}

function loadSelectedSample(val) {
    loadSelectedSampleAndRun(val);
}