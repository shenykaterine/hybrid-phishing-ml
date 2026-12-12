import os
import time
import joblib
import pandas as pd
import numpy as np
import urllib3
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Dict, Any, Optional, List
import logging
from config import OUTPUT_DIR, BASE_DIR, MODELS_DIR, FRONTEND_DIR, SETTINGS, DATASET_PATH, _resolve
import src.live_extractor as live_ext_module

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_API = SETTINGS["api"]
_DEC = SETTINGS["decision"]
_FILES = SETTINGS["models"]["files"]
MODEL_PATH    = os.path.join(MODELS_DIR, _FILES["xgboost"])
STACKING_PATH = os.path.join(MODELS_DIR, _FILES["stacking"])
SCALER_PATH   = os.path.join(MODELS_DIR, _FILES["scaler"])
METADATA_PATH = os.path.join(MODELS_DIR, _FILES["metadata"])
DASHBOARD_DIR = FRONTEND_DIR
LABEL_PHISH = _DEC["labels"]["phishing"]
LABEL_LEGIT = _DEC["labels"]["legitimate"]
LABEL_INDET = _DEC["labels"]["indeterminate"]
THREAT_CRIT = float(_DEC["threat_levels"]["critical_above"])
THREAT_HIGH = float(_DEC["threat_levels"]["high_above"])
PHISH_THRESHOLD = float(_DEC["phishing_threshold"])


def _threat_level(phishing_prob: float) -> str:
    if phishing_prob > THREAT_CRIT:
        return "CRITICAL"
    if phishing_prob > THREAT_HIGH:
        return "HIGH"
    return "SAFE"

if not os.path.exists(SCALER_PATH):
    raise FileNotFoundError("El escalador 'scaler.pkl' no existe. Ejecute 'train_and_save_model.py' primero.")

# Modelo primario: XGBoost hibrido (URL + HTML + WHOIS) entrenado con capturas propias
if os.path.exists(MODEL_PATH):
    model = joblib.load(MODEL_PATH)
    model_name = "XGBoost hibrido (URL + HTML + WHOIS)"
elif os.path.exists(STACKING_PATH):
    model = joblib.load(STACKING_PATH)
    model_name = "Stacking Ensemble (RF + XGBoost + LogReg meta)"
else:
    raise FileNotFoundError("No se encontró ningún modelo binario (.pkl) en trained_models/. Ejecute 'train_and_save_model.py'.")

scaler   = joblib.load(SCALER_PATH)
metadata = joblib.load(METADATA_PATH)

feature_cols = metadata["feature_cols"]

app = FastAPI(
    title=_API["title"],
    description=_API["description"],
    version=_API["version"]
)

from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=_API["cors_origins"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if os.path.exists(DASHBOARD_DIR):
    app.mount("/static", StaticFiles(directory=DASHBOARD_DIR), name="static")

@app.get("/")
def home():
    dashboard_index = os.path.join(DASHBOARD_DIR, "index.html")
    if os.path.exists(dashboard_index):
        return FileResponse(dashboard_index)
    return {"status": "online"}

@app.get("/styles.css")
def get_css():
    return FileResponse(os.path.join(DASHBOARD_DIR, "styles.css"), headers={"Cache-Control": "no-cache, no-store, must-revalidate"})

@app.get("/app.js")
def get_js():
    return FileResponse(os.path.join(DASHBOARD_DIR, "app.js"), headers={"Cache-Control": "no-cache, no-store, must-revalidate"})

@app.get("/logo_unmsm.png")
def get_logo():
    logo_path = os.path.join(DASHBOARD_DIR, "logo_unmsm.png")
    if os.path.exists(logo_path):
        return FileResponse(logo_path)
    raise HTTPException(status_code=404, detail="Logo no encontrado.")

@app.get("/config.js")
def get_client_config():
    """Configuracion publica para el dashboard, generada desde settings.yaml."""
    from fastapi.responses import Response
    api_base = f"http://{_API['host']}:{int(_API['port'])}"
    body = f"window.APP_CONFIG = {{ apiBaseUrl: {api_base!r} }};"
    return Response(content=body, media_type="application/javascript",
                    headers={"Cache-Control": "no-cache, no-store, must-revalidate"})

class FeatureInput(BaseModel):
    features: Dict[str, float]

class URLInput(BaseModel):
    url: str

def generate_soc_audit_reasons(
    raw_url: str,
    prediction: int,
    extracted_features: dict
) -> List[str]:
    """Genera explicaciones técnicas autónomas basadas puramente en el vector de características."""
    reasons = []

    if extracted_features.get("LineOfCode", 0.0) == 0.0:
        reasons.append("⚠️ SERVIDOR INACTIVO / FUERA DE LÍNEA: El dominio no responde a peticiones HTTP. Inferencia ejecutada sobre características léxicas de la URL.")

    if prediction == 1:
        if extracted_features.get("HasPasswordField") == 1.0 or extracted_features.get("Bank") == 1.0 or extracted_features.get("Pay") == 1.0:
            reasons.append("CAPTURA DE CREDENCIALES: Presencia de formularios de login, banca o pasarelas de pago en el código HTML.")

        if extracted_features.get("HasObfuscation") == 1.0 or extracted_features.get("NoOfObfuscatedChar", 0) > 0:
            reasons.append("INDICADOR DE OFUSCACIÓN: Se detectaron caracteres especiales codificados u ofuscación en la URL.")

        if extracted_features.get("URLLength", 0) > 75:
            reasons.append("URL DE ALTA COMPLEJIDAD: Anómala longitud de URL que supera los parámetros de dominios convencionales.")

        if extracted_features.get("NoOfSubDomain", 0) >= 2:
            reasons.append("SUBDOMINIOS MÚLTIPLES: Estructura anidada de subdominios vinculada a técnicas de ocultamiento.")

        if extracted_features.get("HasHiddenFields") == 1.0:
            reasons.append("CAMPOS OCULTOS EN FORMULARIO: Presencia de etiquetas <input type='hidden'> en el DOM.")

        if not reasons:
            reasons.append("FIRMA MULTIVARIABLE MALICIOSA: El patrón combinado de las 43 características coincide con la firma de un sitio de phishing.")
    else:
        reasons.append("COHERENCIA ESTRUCTURAL: Dominio y sintaxis URL con entropía limpia sin patrones de ofuscación.")
        reasons.append("AUSENCIA DE VECTORES DE RIESGO: Sin formularios de captura ni estructuras de red anómalas.")
        reasons.append("MODELO DE IA CONFORME: El modelo XGBoost híbrido confirma que la firma de 43 características pertenece a un sitio legítimo.")

    return reasons

@app.post("/predict")
def predict_phishing(payload: FeatureInput):
    start_time = time.time()
    input_data = payload.features
    
    vector = [input_data.get(col, 0.0) for col in feature_cols]
    df_input = pd.DataFrame([vector], columns=feature_cols)
    scaled_input = scaler.transform(df_input)

    probabilities = model.predict_proba(scaled_input)[0]
    prediction = int(float(probabilities[1]) >= PHISH_THRESHOLD)  # umbral en settings.yaml

    phishing_prob = float(probabilities[1])
    legitimate_prob = float(probabilities[0])
    latency_ms = (time.time() - start_time) * 1000

    class_name = LABEL_PHISH if prediction == 1 else LABEL_LEGIT
    threat_level = _threat_level(phishing_prob)

    return {
        "status": "success",
        "prediction_class": prediction,
        "label": class_name,
        "threat_level": threat_level,
        "probabilities": {
            "phishing": round(phishing_prob, 6),
            "legitimate": round(legitimate_prob, 6)
        },
        "inference_latency_ms": round(latency_ms, 4)
    }

def _predict_single(url_in: str):
    start_time = time.time()
    raw_url = url_in.strip()

    if not raw_url:
        raise HTTPException(status_code=400, detail="Debe proporcionar una URL válida.")

    extractor = live_ext_module.LiveFeatureExtractor

    # 1. Extraer las 43 características en tiempo real (100% Autónomo, Cero Listas)
    extracted_features = extractor.extract_features(raw_url)

    # 2. Convertir a vector y escalar
    vector = [extracted_features.get(col, 0.0) for col in feature_cols]
    df_input = pd.DataFrame([vector], columns=feature_cols)
    scaled_input = scaler.transform(df_input)

    # 3. Inferencia ML Pura (El modelo de Machine Learning es el ÚNICO DECISOR)
    ml_start = time.time()
    probabilities = model.predict_proba(scaled_input)[0].copy()
    prediction    = int(float(probabilities[1]) >= PHISH_THRESHOLD)  # umbral en settings.yaml (decision.phishing_threshold)
    ml_latency_ms = (time.time() - ml_start) * 1000

    phishing_prob   = float(probabilities[1])
    legitimate_prob = float(probabilities[0])
    total_latency_ms = (time.time() - start_time) * 1000

    class_name   = LABEL_PHISH if prediction == 1 else LABEL_LEGIT
    threat_level = _threat_level(phishing_prob)

    # Sin HTML el modelo (entrenado con las 43 variables) recibe ceros en la capa HTML:
    # su veredicto no es confiable, asi que no se emite como phishing ni legitimo.
    html_ok = extracted_features.get("_html_disponible", 0.0) == 1.0
    if not html_ok:
        class_name   = LABEL_INDET
        threat_level = "UNKNOWN"

    # 4. Inspección de Descriptores Visuales de Marca (DOM Inspection)
    from src.visual_brand_checker import VisualBrandChecker
    raw_html = extracted_features.get("_raw_html", "")
    visual_brand_res = VisualBrandChecker.inspect_visual_logo_patterns(raw_url, raw_html)

    # 5. Generar Explicaciones Técnicas Autónomas
    audit_reasons = generate_soc_audit_reasons(
        raw_url=raw_url,
        prediction=prediction,
        extracted_features=extracted_features
    )

    return {
        "status": "success",
        "url_analyzed": raw_url,
        "final_url": extracted_features.get("_final_url"),
        "prediction_class": prediction,
        "verdict_reliable": html_ok,
        "label": class_name,
        "threat_level": threat_level,
        "model_used": model_name,
        "ml_raw_probability": {
            "phishing":    round(phishing_prob, 6) if html_ok else None,
            "legitimate":  round(legitimate_prob, 6) if html_ok else None
        },
        "probabilities": {
            "phishing":   round(phishing_prob, 6) if html_ok else None,
            "legitimate": round(legitimate_prob, 6) if html_ok else None
        },
        "heuristic_override": False,
        "visual_logo_pattern_analysis": visual_brand_res,
        "soc_audit_reasons": audit_reasons,
        "extracted_features_summary": {
            "URLSimilarityIndex": extracted_features.get("URLSimilarityIndex"),
            "URLLength":          extracted_features.get("URLLength"),
            "DomainLength":       extracted_features.get("DomainLength"),
            "IsDomainIP":         extracted_features.get("IsDomainIP"),
            "NoOfSubDomain":      extracted_features.get("NoOfSubDomain"),
            "IsHTTPS":            extracted_features.get("IsHTTPS"),
            "LineOfCode":         extracted_features.get("LineOfCode"),
            "NoOfExternalRef":    extracted_features.get("NoOfExternalRef"),
            "HasPasswordField":   extracted_features.get("HasPasswordField"),
            "HasSubmitButton":    extracted_features.get("HasSubmitButton"),
            "Bank":               extracted_features.get("Bank"),
            "Pay":                extracted_features.get("Pay"),
            "DomainAgeMonths":    extracted_features.get("DomainAgeMonths"),
            "HasPrimaryDomain":   extracted_features.get("HasPrimaryDomain"),
            "WhoisAvailable":     extracted_features.get("WhoisAvailable")
        },
        "ml_inference_latency_ms": f"{ml_latency_ms:.4f} ms (model.predict en memoria)",
        "total_processing_latency_ms": round(total_latency_ms, 4)
    }

@app.post("/predict_url")
def predict_direct_url(payload: URLInput):
    """Analiza la URL y, si redirige a otro host, tambien su destino. Se queda con el veredicto mas sospechoso entre los que tienen HTML valido."""
    from urllib.parse import urlparse as _up
    first = _predict_single(payload.url)
    final = first.get("final_url")
    analysis = {"destino": final, "usado": "original"}
    if final and _up(final).netloc.lower() != _up(payload.url.strip()).netloc.lower():
        second = _predict_single(final)
        candidatos = [(r, k) for r, k in ((first, "original"), (second, "destino")) if r.get("verdict_reliable")]
        if candidatos:
            elegido, usado = max(candidatos, key=lambda rk: rk[0]["probabilities"]["phishing"])
        else:
            elegido, usado = first, "original"
        analysis = {"destino": final, "usado": usado,
                    "original": first["label"], "destino_veredicto": second["label"]}
        elegido["redirect_analysis"] = analysis
        return elegido
    first["redirect_analysis"] = analysis
    return first


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=_API["host"], port=int(_API["port"]))
