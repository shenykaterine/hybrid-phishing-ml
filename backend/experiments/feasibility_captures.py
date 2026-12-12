"""
Prueba de viabilidad con el dataset propio de capturas (no es el modelo final).

Datos:
  - phishing : features_phish_run1.csv (solo filas con HTML)
  - legitimos: features_legit_run1.csv + features_legit_run2_expansion.csv (solo filas con HTML),
               sin las sondas de login "falsas" (redirigidas a otro host, o iguales a la pagina principal)

Validacion: 5 folds agrupados por dominio (GroupKFold), para que un mismo sitio
no aparezca en entrenamiento y prueba a la vez.

Variables: las de la capa lexica y HTML que el extractor en vivo calcula, excluyendo
las 7 que el proyecto ya descarta por leakage y las que no se calculan en vivo.
Resultado: metricas agregadas. Es una prueba de viabilidad, no un resultado final.

Uso: python experiments/feasibility_captures.py
"""
import sys
import json
import hashlib
from pathlib import Path
from urllib.parse import urlparse

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

import pandas as pd
import numpy as np
from bs4 import BeautifulSoup
from sklearn.model_selection import GroupKFold
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score, confusion_matrix
from sklearn.preprocessing import MinMaxScaler
from src.models import PhishingModelFactory
from config import SETTINGS

CAP = BACKEND.parent / "data_and_results" / "captures"
EXCLUDE = {"URL", "url", "label", "http_status", "captured_at_utc", "_html_disponible", "_whois_disponible",
           "URLSimilarityIndex", "LineOfCode", "NoOfExternalRef", "NoOfSelfRef",  # descartadas por leakage (proyecto)
           "NoOfImage", "NoOfCSS", "NoOfJS", "ObfuscationRatio",               # no calculadas en vivo / constantes
           "DomainAgeMonths", "HasPrimaryDomain", "_raw_html"}                 # WHOIS casi vacio en la muestra


def load_jsonl(p):
    with open(p, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def host(u):
    return urlparse(u).netloc.lower()


def soft_login_urls(recs):
    """Sondas de login que no son paginas de login reales."""
    home = {}
    for r in recs:
        if r["source"] in ("tranco_top10k", "peru_seed_list") and r.get("http_status") == 200 and r.get("html"):
            home[host(r["url"])] = hashlib.md5(r["html"].encode()).hexdigest()
    soft = set()
    for r in recs:
        if r["source"] != "legit_login_probe":
            continue
        if r.get("http_status") != 200 or not r.get("html"):
            continue
        redirected = bool(r.get("final_url")) and host(r["final_url"]) != host(r["url"])
        same_home = home.get(host(r["url"])) == hashlib.md5(r["html"].encode()).hexdigest()
        if redirected or same_home:
            soft.add(r["url"])
    return soft


def main():
    # OpenPhish excluido por sus terminos de uso; phishing solo de Phishing.Database
    phish = pd.read_csv(CAP / "features_phish_run2_phishingdb.csv")
    phish = phish[phish["_html_disponible"] == 1.0].copy()
    phish["label"] = 1

    legit_raw = load_jsonl(CAP / "legit_run2_expansion.jsonl") + load_jsonl(CAP / "legit_run1.jsonl")
    soft = soft_login_urls(legit_raw)
    leg1 = pd.read_csv(CAP / "features_legit_run1.csv")
    leg2 = pd.read_csv(CAP / "features_legit_run2_expansion.csv")
    legit = pd.concat([leg1, leg2], ignore_index=True)
    legit = legit[legit["_html_disponible"] == 1.0].copy()
    n_before = len(legit)
    legit = legit[~legit["url"].isin(soft)].copy()
    legit["label"] = 0
    print(f"Legitimos con HTML: {n_before} | excluidas sondas de login falsas: {n_before - len(legit)} | quedan: {len(legit)}")
    print(f"Phishing con HTML: {len(phish)}")

    df = pd.concat([phish, legit], ignore_index=True)
    df["_group"] = df["url"].map(lambda u: ".".join(host(u).split(".")[-2:]))

    feature_cols = [c for c in df.columns
                    if c not in EXCLUDE and c not in ("_group", "_group_") and pd.api.types.is_numeric_dtype(df[c])
                    and c != "label"]
    feature_cols = [c for c in feature_cols if c not in ("TLDLegitimateProb", "URLCharProb")]
    X = df[feature_cols].astype(float).replace([np.inf, -np.inf], np.nan).fillna(0.0).values
    y = df["label"].values
    groups = df["_group"].values
    print(f"Variables usadas ({len(feature_cols)}): {feature_cols}")
    print(f"Grupos (dominios): {len(set(groups))}")

    gkf = GroupKFold(n_splits=int(SETTINGS["experiments"]["cv_folds"]))
    y_true_all, y_pred_all, y_prob_all = [], [], []
    for fold, (tr, te) in enumerate(gkf.split(X, y, groups), 1):
        scaler = MinMaxScaler().fit(X[tr])
        model = PhishingModelFactory.get_xgboost(random_state=SETTINGS["split"]["random_state"])
        model.fit(scaler.transform(X[tr]), y[tr])
        p = model.predict_proba(scaler.transform(X[te]))[:, 1]
        y_true_all.extend(y[te]); y_prob_all.extend(p); y_pred_all.extend((p >= float(SETTINGS["decision"]["phishing_threshold"])).astype(int))
        print(f"  fold {fold}: test={len(te)} phishing={int(y[te].sum())}")

    yt, yp, yprob = np.array(y_true_all), np.array(y_pred_all), np.array(y_prob_all)
    tn, fp, fn, tp = confusion_matrix(yt, yp).ravel()
    print("\nResultado agregado (GroupKFold 5, XGBoost):")
    print(f"  F1={f1_score(yt, yp):.4f}  Precision={precision_score(yt, yp):.4f}  Recall={recall_score(yt, yp):.4f}")
    print(f"  ROC_AUC={roc_auc_score(yt, yprob):.4f}  TP={tp} TN={tn} FP={fp} FN={fn}")
    print("Advertencia: muestra pequena y sesgada (legitimos casi todos paginas principales). No es resultado final.")


if __name__ == "__main__":
    main()
