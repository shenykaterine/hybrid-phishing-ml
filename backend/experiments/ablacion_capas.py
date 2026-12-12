"""
Ablacion por capas de informacion: URL, HTML, WHOIS y sus combinaciones.

Mismo protocolo para todas las configuraciones:
  - Entrenamiento: phishing anteriores al corte (run2, run2b, run4, run5, run6, run7) con HTML valido;
    legitimos run1, run2 expansion y run3 (excepto los 100 de prueba). Sin login falsos.
  - Prueba temporal: PhishStats run3 (HTTP 200 con HTML) + 100 legitimos de run3 listados en vt_compare_input.csv.
  - Mismas filas para todas las configuraciones (solo filas con HTML valido), para que la comparacion sea justa.
  - XGBoost (settings.yaml), MinMaxScaler ajustado solo en entrenamiento, umbral 0.5.
  - Incertidumbre: bootstrap 95% en F1, recall, ROC AUC; y diferencia pareada de F1 frente a URL-only.

Salida: experiments/out_hybrid/ablacion_capas.csv
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "experiments"))

from config import SETTINGS
from src.models import PhishingModelFactory
from feasibility_captures import soft_login_urls, load_jsonl

CAP = BACKEND.parent / "data_and_results" / "captures"
EXT = BACKEND.parent / "data_and_results" / "external"
OUT = BACKEND / "experiments" / "out_hybrid"
OUT.mkdir(parents=True, exist_ok=True)
SEED = SETTINGS["split"]["random_state"]
THR = float(SETTINGS["decision"]["phishing_threshold"])
N_BOOT = 1000

# ---- Definicion de capas (solo variables que existen en las capturas) ----
URL_COLS = ["URLLength", "DomainLength", "IsDomainIP", "CharContinuationRate", "TLDLength", "NoOfSubDomain",
            "HasObfuscation", "NoOfObfuscatedChar", "ObfuscationRatio", "NoOfLettersInURL", "LetterRatioInURL",
            "NoOfDegitsInURL", "DegitRatioInURL", "NoOfEqualsInURL", "NoOfQMarkInURL", "NoOfAmpersandInURL",
            "NoOfOtherSpecialCharsInURL", "SpacialCharRatioInURL", "NoOfHyphenInURL", "NoOfUnderscoreInURL",
            "IsHTTPS"]
WHOIS_COLS = ["DomainAgeMonths", "HasPrimaryDomain"]
HTML_COLS = ["DomainTitleMatchScore", "HasCopyright", "HasCopyrightInfo", "HasDescription", "HasExternalFormSubmit",
             "HasFavicon", "HasHiddenFields", "HasPasswordField", "HasSocialNet", "HasSubmitButton", "HasTitle",
             "IsResponsive", "LargestLineLength", "LineOfCode", "NoOfEmptyRef", "NoOfExternalRef", "NoOfPopup",
             "NoOfSelfRedirect", "NoOfSelfRef", "NoOfURLRedirect", "NoOfiFrame", "Pay", "Bank", "Crypto", "Robots",
             "TitleMatchScore", "URLTitleMatchScore", "URLSimilarityIndex"]

CONFIGS = [
    ("URL", URL_COLS),
    ("HTML", HTML_COLS),
    ("WHOIS", WHOIS_COLS),
    ("URL+HTML", URL_COLS + HTML_COLS),
    ("URL+WHOIS", URL_COLS + WHOIS_COLS),
    ("HTML+WHOIS", HTML_COLS + WHOIS_COLS),
    ("URL+HTML+WHOIS", URL_COLS + HTML_COLS + WHOIS_COLS),
]


def load_data():
    ph_tr = pd.concat([pd.read_csv(CAP / f"features_phish_{n}.csv") for n in [
        "run2_phishingdb", "run2b_remaining", "run4_phishstats", "run5_phishstats",
        "run6_phishstats", "run7_phishtank"]], ignore_index=True)
    ph_tr = ph_tr[ph_tr["_html_disponible"] == 1.0].assign(label=1)

    leg_raw = load_jsonl(CAP / "legit_run2_expansion.jsonl") + load_jsonl(CAP / "legit_run1.jsonl")
    soft = soft_login_urls(leg_raw)
    leg1 = pd.read_csv(CAP / "features_legit_run1.csv")
    leg2 = pd.read_csv(CAP / "features_legit_run2_expansion.csv")
    run3 = pd.read_csv(CAP / "features_legit_run3_homepages.csv")
    run3 = run3[run3["_html_disponible"] == 1.0]

    vt_in = pd.read_csv(EXT / "vt_compare_input.csv")
    test_legit = set(vt_in.loc[vt_in["label"] == 0, "url"])

    leg_tr = pd.concat([leg1, leg2, run3[~run3["url"].isin(test_legit)]], ignore_index=True)
    leg_tr = leg_tr[(leg_tr["_html_disponible"] == 1.0) & (~leg_tr["url"].isin(soft))].assign(label=0)

    ph_te = pd.read_csv(CAP / "features_phish_run3_phishstats.csv")
    ph_te = ph_te[(ph_te["_html_disponible"] == 1.0) & (ph_te["http_status"] == 200)].assign(label=1)
    leg_te = run3[run3["url"].isin(test_legit)].assign(label=0)

    tr = pd.concat([ph_tr, leg_tr], ignore_index=True)
    te = pd.concat([ph_te, leg_te], ignore_index=True)
    return tr, te


def prep(df, cols):
    return df[cols].astype(float).replace([np.inf, -np.inf], np.nan).fillna(0.0)


def boot_idx(n, rng):
    return rng.integers(0, n, n)


def main():
    tr, te = load_data()
    y_tr = tr["label"].values
    y = te["label"].values
    print(f"Entrenamiento: phishing {int((y_tr==1).sum())}, legit {int((y_tr==0).sum())}")
    print(f"Prueba temporal: phishing {int((y==1).sum())}, legit {int((y==0).sum())}")

    rng = np.random.default_rng(SEED)
    boots = [boot_idx(len(y), rng) for _ in range(N_BOOT)]
    boots = [b for b in boots if y[b].sum() > 0 and (y[b] == 0).sum() > 0]

    results, probs = [], {}
    for name, cols in CONFIGS:
        Xtr = prep(tr, cols).values
        Xte = prep(te, cols).values
        scaler = MinMaxScaler().fit(Xtr)
        model = PhishingModelFactory.get_xgboost(random_state=SEED)
        model.fit(scaler.transform(Xtr), y_tr)
        prob = model.predict_proba(scaler.transform(Xte))[:, 1]
        pred = (prob >= THR).astype(int)
        probs[name] = (prob, pred)
        tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
        f1s = [f1_score(y[b], pred[b], zero_division=0) for b in boots]
        recs = [recall_score(y[b], pred[b], zero_division=0) for b in boots]
        results.append({
            "Configuracion": name, "Variables": len(cols),
            "Accuracy": (tp + tn) / len(y),
            "Precision": precision_score(y, pred, zero_division=0),
            "Recall": recall_score(y, pred, zero_division=0),
            "F1": f1_score(y, pred, zero_division=0),
            "F1_IC95": f"[{np.percentile(f1s,2.5):.2f}, {np.percentile(f1s,97.5):.2f}]",
            "Recall_IC95": f"[{np.percentile(recs,2.5):.2f}, {np.percentile(recs,97.5):.2f}]",
            "ROC_AUC": roc_auc_score(y, prob),
            "FP_legit": int(fp), "TP": int(tp), "FN": int(fn), "TN": int(tn),
        })

    # Diferencia pareada de F1 frente a URL-only (bootstrap sobre las mismas filas)
    base_pred = probs["URL"][1]
    diffs = {}
    for name, _ in CONFIGS[1:]:
        p = probs[name][1]
        d = [f1_score(y[b], p[b], zero_division=0) - f1_score(y[b], base_pred[b], zero_division=0) for b in boots]
        diffs[name] = f"{np.mean(d):+.3f} [{np.percentile(d,2.5):+.3f}, {np.percentile(d,97.5):+.3f}]"
    out = pd.DataFrame(results)
    out["F1_vs_URL_pareado"] = out["Configuracion"].map({"URL": "referencia", **diffs})
    out.to_csv(OUT / "ablacion_capas.csv", index=False)

    pd.DataFrame({"url": te["url"].values, "label": y,
                  **{f"prob_{k}": v[0] for k, v in probs.items()}}).to_csv(OUT / "ablacion_capas_preds.csv", index=False)
    print("\n" + out.to_string(index=False, float_format=lambda v: f"{v:.3f}"))
    print(f"\nGuardado en: {OUT / 'ablacion_capas.csv'}")


if __name__ == "__main__":
    main()
