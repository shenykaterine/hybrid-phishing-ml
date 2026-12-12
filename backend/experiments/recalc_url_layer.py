"""
Punto 1 del plan: recalcular la capa lexica de la URL de PhiUSIIL con el mismo
codigo que usa el extractor en vivo (src/url_lexical.py) y medir el efecto.

Compara, con el mismo split 70/15/15 (random_state=42), el mismo escalado
(MinMax ajustado solo en train) y el mismo XGBoost que usa el proyecto:

  A) original        : capa URL tal como viene en PhiUSIIL
  B) recalc_lexica   : capa URL recalculada con url_lexical (TLD y URLCharProb originales)
  C) recalc_sin_aprendidas : igual que B, pero sin TLDLegitimateProb ni URLCharProb

No modifica trained_models/. Los resultados van a experiments/out_recalc_url/.
Uso:  python experiments/recalc_url_layer.py
"""
import sys
import time
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

import logging
import pandas as pd
import numpy as np
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

from config import DATASET_PATH, TARGET_COLUMN, RANDOM_STATE
from src.data_loader import PhiUSIILDataLoader
from src.preprocessor import DataPreprocessor
from src.models import PhishingModelFactory
from src.url_lexical import lexical_features

logging.basicConfig(level=logging.WARNING)

OUT_DIR = BACKEND / "experiments" / "out_recalc_url"
OUT_DIR.mkdir(parents=True, exist_ok=True)

LEARNED_COLS = ["TLDLegitimateProb", "URLCharProb"]  # dependen del dataset: no se recalculan aqui


def recalc_lexical(urls: pd.Series) -> pd.DataFrame:
    rows = [lexical_features(u) for u in urls]
    return pd.DataFrame(rows, index=urls.index)


def evaluate(df, cols, name):
    pre = DataPreprocessor(random_state=RANDOM_STATE)
    processed = pre.split_and_scale(df, cols)
    model = PhishingModelFactory.get_xgboost(random_state=RANDOM_STATE)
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
          f"FP={fp}  FN={fn}  features={len(cols)}")
    return res


def main():
    print(f"Cargando dataset: {DATASET_PATH}")
    loader = PhiUSIILDataLoader(dataset_path=DATASET_PATH)
    df = loader.load_data()  # mismo cargador y limpieza que el entrenamiento
    url_cols = list(loader.url_cols)
    print(f"Capa URL original: {len(url_cols)} variables -> {url_cols}")

    # Recalculo lexico desde la columna URL (misma fila/orden que el dataframe cargado)
    raw = pd.read_csv(DATASET_PATH, usecols=["URL"])
    assert len(raw) == len(df), "El orden de filas no coincide con el cargador"
    print("Recalculando capa lexica con src/url_lexical.py ...")
    t0 = time.time()
    recalc = recalc_lexical(raw["URL"])
    print(f"  listo en {time.time() - t0:.1f} s")

    recomputable = [c for c in url_cols if c in recalc.columns]
    print(f"Variables recalculadas ({len(recomputable)}): {recomputable}")
    not_recomputed = [c for c in url_cols if c not in recalc.columns]
    print(f"Variables NO recalculadas ({len(not_recomputed)}): {not_recomputed}")

    df_recalc = df.copy()
    df_recalc[recomputable] = recalc[recomputable].astype(float).values

    results = []
    results.append(evaluate(df, url_cols, "A_original"))
    results.append(evaluate(df_recalc, url_cols, "B_recalc_lexica"))
    cols_sin = [c for c in url_cols if c not in LEARNED_COLS]
    results.append(evaluate(df_recalc, cols_sin, "C_recalc_sin_aprendidas"))

    out = pd.DataFrame(results)
    out_path = OUT_DIR / "resultados_recalc_url_xgboost.csv"
    out.to_csv(out_path, index=False)
    print("\n" + out.to_string(index=False))
    print(f"\nGuardado en: {out_path}")


if __name__ == "__main__":
    main()
