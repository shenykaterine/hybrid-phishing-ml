"""
Validacion externa de la capa URL con el dataset de Mendeley 3jddhy2f6s (dataset2.csv).

- Usa los modelos de solo URL entrenados en PhiUSIIL (experiments/models_final/),
  con las variables lexicas calculadas por src/url_lexical.py.
- Quita de Mendeley cualquier URL que ya aparezca en PhiUSIIL (comparacion normalizada),
  para no evaluar con datos de entrenamiento.
- Reporta metricas globales y separadas por tipo de ruta (raiz vs ruta interna),
  porque el sesgo de los legitimos es precisamente ese.
- No hace ninguna peticion de red: solo analiza el texto de la URL.

Uso: python experiments/external_mendeley_url_validation.py
"""
import sys
import json
from pathlib import Path
from urllib.parse import urlparse

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

from config import DATASET_PATH
from src.url_lexical import lexical_features

EXT = BACKEND.parent / "data_and_results" / "external" / "mendeley_3jddhy2f6s_dataset2.csv"
MODELS = BACKEND / "experiments" / "models_final"
OUT = BACKEND / "experiments" / "out_final"
OUT.mkdir(parents=True, exist_ok=True)


def norm(u: str) -> str:
    s = str(u).strip().lower()
    for pre in ("https://", "http://"):
        if s.startswith(pre):
            s = s[len(pre):]
    return s.rstrip("/")


def is_root(u: str) -> bool:
    p = urlparse(u if "://" in str(u) else "https://" + str(u))
    return p.path in ("", "/")


def main():
    meta = joblib.load(MODELS / "url_recalc_metadata.pkl")
    feature_cols = meta["feature_cols"]
    scaler = joblib.load(MODELS / "scaler_url_recalc.pkl")
    models = {
        "XGBoost_URL_recalc": joblib.load(MODELS / "XGBoost_URL_recalc.pkl"),
        "Stacking_URL_recalc": joblib.load(MODELS / "Stacking_URL_recalc.pkl"),
    }

    ext = pd.read_csv(EXT)
    ext = ext.rename(columns={"Label": "label"})
    n0 = len(ext)
    ext = ext.drop_duplicates(subset=["URL"]).reset_index(drop=True)
    print(f"Mendeley: {n0} filas, {len(ext)} URLs unicas")

    phi = pd.read_csv(DATASET_PATH, usecols=["URL"])
    phi_set = set(norm(u) for u in phi["URL"])
    mask_overlap = ext["URL"].map(lambda u: norm(u) in phi_set)
    n_overlap = int(mask_overlap.sum())
    ext = ext[~mask_overlap].reset_index(drop=True)
    print(f"Solapamiento con PhiUSIIL: {n_overlap} URLs eliminadas -> {len(ext)} para evaluar")
    print(f"  clases tras limpiar: {ext['label'].value_counts().to_dict()}")

    lex = pd.DataFrame([lexical_features(u) for u in ext["URL"]])
    X = lex.reindex(columns=feature_cols).astype(float).fillna(0.0).values
    Xs = scaler.transform(X)
    y = ext["label"].values
    root = ext["URL"].map(is_root).values

    rows = []
    for name, model in models.items():
        yhat = model.predict(Xs)
        yprob = model.predict_proba(Xs)[:, 1]
        tn, fp, fn, tp = confusion_matrix(y, yhat).ravel()
        rows.append({"Modelo": name, "Subconjunto": "todas", "N": len(y),
                     "Accuracy": accuracy_score(y, yhat), "Precision": precision_score(y, yhat),
                     "Recall": recall_score(y, yhat), "F1": f1_score(y, yhat),
                     "ROC_AUC": roc_auc_score(y, yprob), "TP": tp, "TN": tn, "FP": fp, "FN": fn})
        for label_name, m in [("legitimos_raiz", (y == 0) & root), ("legitimos_ruta_interna", (y == 0) & ~root),
                              ("phishing_raiz", (y == 1) & root), ("phishing_ruta_interna", (y == 1) & ~root)]:
            if m.sum() == 0:
                continue
            acc = float((yhat[m] == y[m]).mean())
            rows.append({"Modelo": name, "Subconjunto": label_name, "N": int(m.sum()), "Accuracy": acc})

    out = pd.DataFrame(rows)
    out.to_csv(OUT / "resultados_mendeley_url_externo.csv", index=False)
    print("\n" + out.to_string(index=False))
    print(f"\nGuardado en: {OUT / 'resultados_mendeley_url_externo.csv'}")


if __name__ == "__main__":
    main()
