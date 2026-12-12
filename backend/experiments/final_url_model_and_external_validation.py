"""
Opcion 1 + 2 del plan:
  1) Entrenar la capa URL con PhiUSIIL completo, con las variables lexicas
     recalculadas por src/url_lexical.py (mismo codigo que el extractor en vivo),
     sin TLDLegitimateProb ni URLCharProb (aprendidas del dataset).
     Modelos: XGBoost y Stacking (RF+XGB -> LR). Split 70/15/15, random_state=42.
  2) Validacion externa: evaluar esos modelos sobre las capturas propias
     (OpenPhish, Phishing.Database, Tranco/Peru y sitios internos), que no
     se usaron para entrenar.

Salidas nuevas en experiments/models_final/ y experiments/out_final/.
No modifica trained_models/.

Uso: python experiments/final_url_model_and_external_validation.py
"""
import sys
import json
import time
from pathlib import Path
from urllib.parse import urlparse

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

from config import DATASET_PATH, RANDOM_STATE
from src.preprocessor import DataPreprocessor
from src.models import PhishingModelFactory
from src.url_lexical import lexical_features

CAP = BACKEND.parent / "data_and_results" / "captures"
MODELS_DIR = BACKEND / "experiments" / "models_final"
OUT_DIR = BACKEND / "experiments" / "out_final"
MODELS_DIR.mkdir(parents=True, exist_ok=True)
OUT_DIR.mkdir(parents=True, exist_ok=True)

LEARNED = ["TLDLegitimateProb", "URLCharProb"]
IGNORE = ["FILENAME", "URL", "Domain", "TLD", "Title", "URLSimilarityIndex", "LineOfCode",
          "NoOfExternalRef", "NoOfImage", "NoOfCSS", "NoOfJS", "NoOfSelfRef"]


def metrics(y, yhat, yprob, name, n_fn_extra=None):
    tn, fp, fn, tp = confusion_matrix(y, yhat).ravel()
    return {
        "Variante": name, "N": len(y),
        "Accuracy": accuracy_score(y, yhat), "Precision": precision_score(y, yhat, zero_division=0),
        "Recall": recall_score(y, yhat, zero_division=0), "F1": f1_score(y, yhat, zero_division=0),
        "ROC_AUC": roc_auc_score(y, yprob) if len(set(y)) > 1 else float("nan"),
        "TP": int(tp), "TN": int(tn), "FP": int(fp), "FN": int(fn),
    }


def train_phiusiil_url_models():
    print("Cargando PhiUSIIL completo...")
    df = pd.read_csv(DATASET_PATH)
    raw_urls = df["URL"].copy()
    y_all = 1 - df["label"].astype(int)  # convencion del proyecto: 1 = phishing

    lex = pd.DataFrame([lexical_features(u) for u in raw_urls], index=df.index)
    url_cols = [c for c in [
        "URLLength", "DomainLength", "IsDomainIP", "CharContinuationRate", "TLDLength", "NoOfSubDomain",
        "HasObfuscation", "NoOfObfuscatedChar", "ObfuscationRatio", "NoOfLettersInURL", "LetterRatioInURL",
        "NoOfDegitsInURL", "DegitRatioInURL", "NoOfEqualsInURL", "NoOfQMarkInURL", "NoOfAmpersandInURL",
        "NoOfOtherSpecialCharsInURL", "SpacialCharRatioInURL"] if c not in LEARNED]
    work = df[url_cols].copy()
    for c in url_cols:
        work[c] = lex[c].astype(float)
    work["label"] = y_all.values

    pre = DataPreprocessor(random_state=RANDOM_STATE)
    processed = pre.split_and_scale(work, url_cols)
    Xtr, ytr = processed["X_train"], processed["y_train"]
    Xte, yte = processed["X_test"], processed["y_test"]
    scaler = processed["scaler"]

    results = []
    for name, model in [("XGBoost_URL_recalc", PhishingModelFactory.get_xgboost(random_state=RANDOM_STATE)),
                        ("Stacking_URL_recalc", PhishingModelFactory.get_stacking_ensemble(random_state=RANDOM_STATE))]:
        t0 = time.time()
        model.fit(Xtr, ytr)
        yhat = model.predict(Xte)
        yprob = model.predict_proba(Xte)[:, 1]
        results.append(metrics(yte.values, yhat, yprob, f"{name} (test PhiUSIIL)"))
        joblib.dump(model, MODELS_DIR / f"{name}.pkl")
        print(f"  {name}: F1={results[-1]['F1']:.5f} ({time.time()-t0:.0f}s)", flush=True)

    joblib.dump(scaler, MODELS_DIR / "scaler_url_recalc.pkl")
    joblib.dump({"feature_cols": url_cols, "learned_excluded": LEARNED, "source": "PhiUSIIL recalc lexical"},
                MODELS_DIR / "url_recalc_metadata.pkl")
    return url_cols, scaler, results


def load_external():
    """Capturas propias. Features calculadas con el mismo codigo (src/url_lexical + src/html_features)."""
    fs = {
        # OpenPhish excluido por sus terminos de uso (solo uso personal/academico acreditado)
        "phish_phishingdb": ("features_phish_run2_phishingdb.csv", 1),
        "legit_run1": ("features_legit_run1.csv", 0),
        "legit_expansion": ("features_legit_run2_expansion.csv", 0),
    }
    frames = []
    for tag, (fn, lab) in fs.items():
        d = pd.read_csv(CAP / fn)
        d["label"] = lab
        d["origin"] = tag
        frames.append(d)
    ext = pd.concat(frames, ignore_index=True)

    # Excluir sondas de login falsas (redirigidas a otro host o iguales a la pagina principal)
    recs = []
    for fn in ["legit_run2_expansion.jsonl", "legit_run1.jsonl"]:
        with open(CAP / fn, encoding="utf-8") as f:
            recs += [json.loads(l) for l in f if l.strip()]
    import hashlib
    from bs4 import BeautifulSoup  # noqa: F401 (solo para consistencia con feasibility_captures)
    home = {}
    for r in recs:
        if r["source"] in ("tranco_top10k", "peru_seed_list") and r.get("http_status") == 200 and r.get("html"):
            home[urlparse(r["url"]).netloc.lower()] = hashlib.md5(r["html"].encode()).hexdigest()
    soft = set()
    for r in recs:
        if r["source"] != "legit_login_probe" or r.get("http_status") != 200 or not r.get("html"):
            continue
        redirected = bool(r.get("final_url")) and urlparse(r["final_url"]).netloc.lower() != urlparse(r["url"]).netloc.lower()
        same_home = home.get(urlparse(r["url"]).netloc.lower()) == hashlib.md5(r["html"].encode()).hexdigest()
        if redirected or same_home:
            soft.add(r["url"])
    n0 = len(ext)
    ext = ext[~((ext["label"] == 0) & (ext["url"].isin(soft)))].copy()
    print(f"Externo: {n0} filas, excluidas {n0 - len(ext)} sondas de login falsas -> {len(ext)}")
    return ext


def evaluate_external(url_cols, scaler, models_names):
    ext = load_external()
    X = ext[url_cols].astype(float).fillna(0.0).values
    Xs = scaler.transform(X)
    y = ext["label"].values
    results = []
    for name in models_names:
        model = joblib.load(MODELS_DIR / f"{name}.pkl")
        yhat = model.predict(Xs)
        yprob = model.predict_proba(Xs)[:, 1]
        results.append(metrics(y, yhat, yprob, f"{name} (externo, todas las filas)"))
        # subconjuntos por origen
        for origin in ["phish_phishingdb", "legit_run1", "legit_expansion"]:
            m = (ext["origin"] == origin).values
            if m.sum() == 0:
                continue
            tp_or_tn = (yhat[m] == y[m]).sum()
            results.append({"Variante": f"{name} | {origin}", "N": int(m.sum()),
                            "Accuracy": tp_or_tn / m.sum()})
    return pd.DataFrame(results)


def main():
    url_cols, scaler, train_results = train_phiusiil_url_models()
    ext_res = evaluate_external(url_cols, scaler, ["XGBoost_URL_recalc", "Stacking_URL_recalc"])
    train_df = pd.DataFrame(train_results)
    train_df.to_csv(OUT_DIR / "resultados_entrenamiento_phiusiil_url.csv", index=False)
    ext_res.to_csv(OUT_DIR / "resultados_validacion_externa_url.csv", index=False)
    print("\n== Entrenamiento (PhiUSIIL test) ==")
    print(train_df.to_string(index=False))
    print("\n== Validacion externa (capturas propias) ==")
    print(ext_res.to_string(index=False))
    print(f"\nGuardado en: {OUT_DIR}")


if __name__ == "__main__":
    main()
