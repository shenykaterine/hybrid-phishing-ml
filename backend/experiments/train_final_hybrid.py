"""
Entrena el modelo HIBRIDO final para el dashboard (URL + HTML + WHOIS).

- Variables: las 41 que calcula el extractor en vivo, sin TLDLegitimateProb y URLCharProb
  (estadisticas aprendidas de PhiUSIIL, excluidas igual que en la evaluacion temporal).
- Datos: todas las capturas con HTML valido (HTTP 200). Phishing: Phishing.Database,
  PhishStats lotes 1-3. Legitimos: run1, run2, run3 (sin sondas de login falsas).
  OpenPhish NO se usa.
- Modelo: XGBoost con hiperparametros de settings.yaml; MinMaxScaler ajustado con todos los datos.
- Salida: models/phishing_model_hibrido.pkl, scaler_hibrido.pkl, metadata_hibrido.pkl
  (los archivos anteriores no se tocan).

Nota: al usar todos los datos, este modelo no tiene prueba propia. La evaluacion
temporal que reportamos es la de hybrid_temporal_eval.py.
"""
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "experiments"))

from config import SETTINGS, MODELS_DIR
from src.models import PhishingModelFactory
from feasibility_captures import soft_login_urls, load_jsonl, CAP

LEARNED_EXCLUDED = ["TLDLegitimateProb", "URLCharProb"]
SEED = SETTINGS["split"]["random_state"]
THR = float(SETTINGS["decision"]["phishing_threshold"])


def main():
    api_cols = joblib.load(Path(MODELS_DIR) / "model_metadata.pkl")["feature_cols"]
    WHOIS_COLS = ["DomainAgeMonths", "HasPrimaryDomain", "WhoisAvailable"]  # WHOIS real (no existia en el dataset PhiUSIIL original)
    cols = [c for c in api_cols if c not in LEARNED_EXCLUDED] + [c for c in WHOIS_COLS if c not in api_cols]

    ph_files = ["features_phish_run2_phishingdb.csv", "features_phish_run2b_remaining.csv",
                "features_phish_run4_phishstats.csv", "features_phish_run5_phishstats.csv",
                "features_phish_run3_phishstats.csv",
                "features_phish_run6_phishstats.csv", "features_phish_run7_phishtank.csv"]
    ph = pd.concat([pd.read_csv(CAP / f) for f in ph_files], ignore_index=True)
    ph = ph[ph["_html_disponible"] == 1.0].assign(label=1)
    from prueba_whois_v3 import prepare as prepare_v3  # mismo criterio v3 (www, SLD pais, WHOIS corregido, indicador)

    leg_raw = load_jsonl(CAP / "legit_run2_expansion.jsonl") + load_jsonl(CAP / "legit_run1.jsonl")
    soft = soft_login_urls(leg_raw)
    leg = pd.concat([pd.read_csv(CAP / "features_legit_run1.csv"),
                     pd.read_csv(CAP / "features_legit_run2_expansion.csv"),
                     pd.read_csv(CAP / "features_legit_run3_homepages.csv")], ignore_index=True)
    leg = leg[(leg["_html_disponible"] == 1.0) & (~leg["url"].isin(soft))].assign(label=0)
    ph = prepare_v3(ph)
    leg = prepare_v3(leg)
    # --- v4: legitimos diversos (PhiUSIIL no-Tranco), sin duplicados y sin dominios de prueba ---
    from urllib.parse import urlparse as _up
    def _apex(u):
        h = _up(u if "://" in u else "http://" + u).netloc.lower().split(":")[0].replace("www.", "")
        p = h.split(".")
        return ".".join(p[-2:]) if len(p) >= 2 else h
    _extra = pd.read_csv(CAP / "features_legit_train_phiusiil.csv")
    _extra = _extra[(_extra["_html_disponible"] == 1.0) & (_extra["http_status"] == 200)].drop_duplicates("url").assign(label=0)
    _test_apex = set(pd.read_csv(CAP / "features_legit_test_phiusiil.csv")["url"].map(_apex))
    _extra = _extra[~_extra["url"].map(_apex).isin(_test_apex)]
    print(f"Legitimos diversos agregados: {len(_extra)}")
    _extra = prepare_v3(_extra)
    leg = pd.concat([leg, _extra], ignore_index=True)

    df = pd.concat([ph, leg], ignore_index=True)
    X = df[cols].astype(float).replace([np.inf, -np.inf], np.nan).fillna(0.0).values
    y = df["label"].values
    print(f"Phishing {int((y==1).sum())} | Legitimos {int((y==0).sum())} | variables {len(cols)}")

    scaler = MinMaxScaler().fit(X)
    model = PhishingModelFactory.get_xgboost(random_state=SEED)
    model.fit(scaler.transform(X), y)

    out = Path(MODELS_DIR)
    joblib.dump(model, out / "phishing_model_hibrido.pkl")
    joblib.dump(scaler, out / "scaler_hibrido.pkl")
    joblib.dump({"feature_cols": cols, "learned_excluded": LEARNED_EXCLUDED,
                 "source": "capturas propias (sin OpenPhish), extractor en vivo",
                 "threshold": THR}, out / "metadata_hibrido.pkl")
    print("Guardado:", [f"phishing_model_hibrido.pkl", "scaler_hibrido.pkl", "metadata_hibrido.pkl"])


if __name__ == "__main__":
    main()
