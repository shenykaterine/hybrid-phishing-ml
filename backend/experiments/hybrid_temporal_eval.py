"""
Evaluacion del modelo HIBRIDO (URL + HTML + WHOIS) con separacion temporal y por dominio.

Entrenamiento (datos anteriores al corte):
  - Phishing: Phishing.Database (primera tanda + pendientes), solo filas con HTML valido.
  - Legitimos: run1, run2 expansion, y run3 excepto los URLs de prueba.
Prueba (posteriores al corte):
  - Phishing: PhishStats (solo HTML valido, HTTP 200).
  - Legitimos: 100 URLs de run3 listadas en vt_compare_input.csv (no vistos en entrenamiento).

Modelo: XGBoost (settings.yaml), MinMaxScaler ajustado solo en entrenamiento.
Comparacion: mismo protocolo con solo variables de URL (baseline).
Incertidumbre: bootstrap 95% sobre el conjunto de prueba.

Salida: experiments/out_hybrid/resultados_hibrido_temporal.csv
"""
import sys
from pathlib import Path

import os
import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "experiments"))

from config import SETTINGS
from src.models import PhishingModelFactory
from feasibility_captures import EXCLUDE, host, soft_login_urls, load_jsonl

CAP = BACKEND.parent / "data_and_results" / "captures"
EXT = BACKEND.parent / "data_and_results" / "external"
OUT = BACKEND / "experiments" / "out_hybrid"
OUT.mkdir(parents=True, exist_ok=True)
SUF = os.environ.get("FEAT_SUFFIX", "")  # "_v2" usa las variables DOM nuevas
SEED = SETTINGS["split"]["random_state"]
THR = float(SETTINGS["decision"]["phishing_threshold"])

URL_ONLY = ["URLLength", "DomainLength", "IsDomainIP", "CharContinuationRate", "TLDLength", "NoOfSubDomain",
            "HasObfuscation", "NoOfObfuscatedChar", "NoOfLettersInURL", "LetterRatioInURL", "NoOfDegitsInURL",
            "DegitRatioInURL", "NoOfEqualsInURL", "NoOfQMarkInURL", "NoOfAmpersandInURL",
            "NoOfOtherSpecialCharsInURL", "SpacialCharRatioInURL", "NoOfHyphenInURL", "NoOfUnderscoreInURL"]


def feats(df, cols):
    return df[cols].astype(float).replace([np.inf, -np.inf], np.nan).fillna(0.0)


def bootstrap_ci(y, pred, fn, n=1000, seed=SEED):
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        if y[i].sum() == 0:
            continue
        vals.append(fn(y[i], pred[i]))
    return np.percentile(vals, [2.5, 97.5])


def main():
    # --- entrenamiento: fases anteriores al corte ---
    ph_tr = pd.concat([
        pd.read_csv(CAP / f"features_phish_run2_phishingdb{SUF}.csv"),
        pd.read_csv(CAP / f"features_phish_run2b_remaining{SUF}.csv"),
        pd.read_csv(CAP / f"features_phish_run4_phishstats{SUF}.csv"),  # PhishStats lote 2 (mas antiguo que la prueba)
        pd.read_csv(CAP / f"features_phish_run5_phishstats{SUF}.csv"),  # PhishStats lote 3 (mas antiguo que la prueba)
        *([pd.read_csv(CAP / "features_phish_run6_phishstats.csv")] if os.environ.get("ADD_RUN6") else []),
        *([pd.read_csv(CAP / "features_phish_run7_phishtank.csv")] if os.environ.get("ADD_RUN7") else []),
    ], ignore_index=True)
    ph_tr = ph_tr[ph_tr["_html_disponible"] == 1.0].assign(label=1)

    leg_raw = load_jsonl(CAP / "legit_run2_expansion.jsonl") + load_jsonl(CAP / "legit_run1.jsonl")
    soft = soft_login_urls(leg_raw)
    leg_tr = pd.concat([pd.read_csv(CAP / f"features_legit_run1{SUF}.csv"),
                        pd.read_csv(CAP / f"features_legit_run2_expansion{SUF}.csv")], ignore_index=True)
    leg_tr = leg_tr[(leg_tr["_html_disponible"] == 1.0) & (~leg_tr["url"].isin(soft))]

    # --- prueba: PhishStats y 100 legitimos de run3 ---
    ph_te = pd.read_csv(CAP / f"features_phish_run3_phishstats{SUF}.csv")
    ph_te = ph_te[(ph_te["_html_disponible"] == 1.0) & (ph_te["http_status"] == 200)].assign(label=1)

    vt_in = pd.read_csv(EXT / "vt_compare_input.csv")
    test_legit_urls = set(vt_in.loc[vt_in["label"] == 0, "url"])
    run3 = pd.read_csv(CAP / f"features_legit_run3_homepages{SUF}.csv")  # generado al terminar la captura
    run3 = run3[run3["_html_disponible"] == 1.0]
    leg_te = run3[run3["url"].isin(test_legit_urls)].assign(label=0)
    leg_tr = pd.concat([leg_tr, run3[~run3["url"].isin(test_legit_urls)].assign(label=0)], ignore_index=True)
    leg_tr = leg_tr[~leg_tr["url"].isin(soft)]

    tr = pd.concat([ph_tr.assign(label=1), leg_tr], ignore_index=True)
    te = pd.concat([ph_te, leg_te], ignore_index=True)
    print(f"Entrenamiento: phishing {int((tr.label==1).sum())}, legit {int((tr.label==0).sum())}")
    print(f"Prueba temporal: phishing {int((te.label==1).sum())}, legit {int((te.label==0).sum())}")

    hybrid_cols = [c for c in tr.columns if c not in EXCLUDE and c != "label" and pd.api.types.is_numeric_dtype(tr[c])
                   and c not in ("TLDLegitimateProb", "URLCharProb", "NoOfObfuscationCalls", "HasRightClickBlock", "TextToHtmlRatio", "NoOfExternalScriptDomains")]
    rows = []
    for name, cols in [("Hibrido (URL+HTML+WHOIS)", hybrid_cols),
                       ("Solo URL (baseline)", [c for c in URL_ONLY if c in tr.columns])]:
        Xtr = feats(tr, cols).values
        Xte = feats(te, cols).values
        scaler = MinMaxScaler().fit(Xtr)
        model = PhishingModelFactory.get_xgboost(random_state=SEED)
        model.fit(scaler.transform(Xtr), tr["label"].values)
        prob = model.predict_proba(scaler.transform(Xte))[:, 1]
        y = te["label"].values
        pred = (prob >= THR).astype(int)
        tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
        f1_ci = bootstrap_ci(y, pred, lambda a, b: f1_score(a, b, zero_division=0))
        rec_ci = bootstrap_ci(y, pred, lambda a, b: recall_score(a, b, zero_division=0))
        pd.DataFrame({"url": te["url"].values, "label": y, "prob": prob, "pred": pred,
                      "modelo": name}).to_csv(OUT / f"preds_{'hibrido' if len(cols) > 19 else 'url'}{SUF}.csv", index=False)
        rows.append({"Modelo": name, "Variables": len(cols), "N_prueba": len(y),
                     "Accuracy": (tp + tn) / len(y), "Precision": precision_score(y, pred, zero_division=0),
                     "Recall": recall_score(y, pred, zero_division=0), "F1": f1_score(y, pred, zero_division=0),
                     "F1_IC95": f"[{f1_ci[0]:.2f}, {f1_ci[1]:.2f}]", "Recall_IC95": f"[{rec_ci[0]:.2f}, {rec_ci[1]:.2f}]",
                     "ROC_AUC": roc_auc_score(y, prob), "FP_legit": int(fp), "TP": int(tp), "FN": int(fn), "TN": int(tn)})

    out = pd.DataFrame(rows)
    out.to_csv(OUT / f"resultados_hibrido_temporal{SUF}.csv", index=False)
    print("\n" + out.to_string(index=False, float_format=lambda v: f"{v:.3f}"))
    print(f"\nGuardado en: {OUT / 'resultados_hibrido_temporal.csv'}")


if __name__ == "__main__":
    main()
