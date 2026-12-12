"""
Recalculo del modelo HIBRIDO (Stacking RF+XGB -> LR) con la capa lexica
calculada por src/url_lexical.py (mismo codigo que el extractor en vivo).

Variantes (mismo split 70/15/15, random_state=42, MinMax ajustado solo en train):
  1) URL_only_original       : capa URL tal como viene en PhiUSIIL (referencia)
  2) URL_only_recalc         : capa URL recalculada
  3) Hibrido_original        : 43 variables originales (referencia de la tesis)
  4) Hibrido_recalc          : capa URL + IsHTTPS recalculadas, resto original
  5) Hibrido_recalc_sin_aprendidas : como 4, sin TLDLegitimateProb ni URLCharProb

La capa HTML sigue siendo la de PhiUSIIL (no se puede recalcular sin HTML).
No modifica trained_models/. Salida: experiments/out_recalc_url/.
Uso: python experiments/recalc_hybrid_stacking.py
"""
import sys
import time
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "experiments"))

import logging
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

from config import DATASET_PATH, RANDOM_STATE
from src.data_loader import PhiUSIILDataLoader
from src.preprocessor import DataPreprocessor
from src.models import PhishingModelFactory
from recalc_url_layer import recalc_lexical, LEARNED_COLS, OUT_DIR

logging.basicConfig(level=logging.WARNING)

RECALC_EXTRA = ["IsHTTPS"]  # cae en la capa WHOIS por palabra clave, pero es lexica (se deduce de la URL)


def evaluate_stacking(df, cols, name):
    pre = DataPreprocessor(random_state=RANDOM_STATE)
    processed = pre.split_and_scale(df, cols)
    model = PhishingModelFactory.get_stacking_ensemble(random_state=RANDOM_STATE)
    t0 = time.time()
    model.fit(processed["X_train"], processed["y_train"])
    train_s = time.time() - t0

    y_test = processed["y_test"].values
    y_pred = model.predict(processed["X_test"])
    y_prob = model.predict_proba(processed["X_test"])[:, 1]
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    res = {
        "Variante": name,
        "N_features": len(cols),
        "Accuracy": accuracy_score(y_test, y_pred),
        "Precision": precision_score(y_test, y_pred),
        "Recall": recall_score(y_test, y_pred),
        "F1": f1_score(y_test, y_pred),
        "ROC_AUC": roc_auc_score(y_test, y_prob),
        "FP": int(fp),
        "FN": int(fn),
        "Train_s": round(train_s, 1),
    }
    print(f"[{name}] F1={res['F1']:.5f}  Prec={res['Precision']:.5f}  Rec={res['Recall']:.5f}  "
          f"FP={fp}  FN={fn}  features={len(cols)}  ({train_s:.0f}s)", flush=True)
    return res


def main():
    loader = PhiUSIILDataLoader(dataset_path=DATASET_PATH)
    df = loader.load_data()
    url_cols = list(loader.url_cols)
    all_cols = list(loader.feature_cols)
    assert "IsHTTPS" in all_cols

    raw = pd.read_csv(DATASET_PATH, usecols=["URL"])
    assert len(raw) == len(df)
    recalc = recalc_lexical(raw["URL"])

    recomputed_url = [c for c in url_cols if c in recalc.columns]
    df_recalc = df.copy()
    df_recalc[recomputed_url] = recalc[recomputed_url].astype(float).values
    df_recalc["IsHTTPS"] = recalc["IsHTTPS"].astype(float).values

    hyb_sin = [c for c in all_cols if c not in LEARNED_COLS]
    url_sin = [c for c in url_cols if c not in LEARNED_COLS]

    results = [
        evaluate_stacking(df, url_cols, "URL_only_original"),
        evaluate_stacking(df_recalc, url_cols, "URL_only_recalc"),
        evaluate_stacking(df, all_cols, "Hibrido_original"),
        evaluate_stacking(df_recalc, all_cols, "Hibrido_recalc"),
        evaluate_stacking(df_recalc, hyb_sin, "Hibrido_recalc_sin_aprendidas"),
    ]

    out = pd.DataFrame(results)
    out_path = OUT_DIR / "resultados_recalc_hibrido_stacking.csv"
    out.to_csv(out_path, index=False)
    print("\n" + out.to_string(index=False))
    print(f"\nGuardado en: {out_path}")


if __name__ == "__main__":
    main()
