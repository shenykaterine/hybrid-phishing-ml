"""
Calibracion del umbral de decision para la capa URL (configuracion B: entrenada solo con Mendeley).

Protocolo (sin tocar las capturas propias para elegir el umbral):
  1) Mendeley se separa por dominio: 30% prueba (igual que retrain_url_with_mendeley.py).
  2) El 80% restante de entrenamiento se separa por dominio: 20% = calibracion.
  3) XGBoost se entrena con el 80%; el umbral se elige en la calibracion.
  4) Se evalua en Mendeley prueba y en capturas propias, con umbral 0.5 y con el calibrado.

Salida: experiments/out_retrain/calibracion_umbral.csv
"""
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "experiments"))

import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

from config import SETTINGS
from src.models import PhishingModelFactory
from retrain_url_with_mendeley import (load_phiusiil, load_mendeley, load_own_captures,
                                       split_by_domain, lex_matrix, norm, SEED)

OUT = BACKEND / "experiments" / "out_retrain"
OUT.mkdir(parents=True, exist_ok=True)


def metrics(y, prob, thr):
    yhat = (prob >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, yhat, labels=[0, 1]).ravel()
    return {"Umbral": round(thr, 3), "Accuracy": accuracy_score(y, yhat),
            "Precision": precision_score(y, yhat, zero_division=0),
            "Recall": recall_score(y, yhat, zero_division=0),
            "F1": f1_score(y, yhat, zero_division=0),
            "ROC_AUC": roc_auc_score(y, prob), "FPR_legit_marcados": fp / max(fp + tn, 1)}


def main():
    phi = load_phiusiil()
    men = load_mendeley()
    own = load_own_captures()
    phi_norm = set(norm(u) for u in phi["url"])
    men = men[~men["url"].map(lambda u: norm(u) in phi_norm)].reset_index(drop=True)

    men_tr, men_te = split_by_domain(men, test_size=0.30)
    cal_tr, cal_val = split_by_domain(men_tr, test_size=0.20)

    tr_set = set(norm(x) for x in men_tr["url"])
    own_eval = own[~own["url"].map(lambda u: norm(u) in phi_norm or norm(u) in tr_set)].reset_index(drop=True)

    print(f"Entrenamiento: {len(cal_tr)} | calibracion (dominios distintos): {len(cal_val)} | "
          f"prueba Mendeley: {len(men_te)} | capturas: {len(own_eval)}")

    X_tr = lex_matrix(cal_tr["url"])
    scaler = MinMaxScaler().fit(X_tr.values)
    model = PhishingModelFactory.get_xgboost(random_state=SEED)
    model.fit(scaler.transform(X_tr.values), cal_tr["y"].values)

    def prob(df):
        return model.predict_proba(scaler.transform(lex_matrix(df["url"]).values))[:, 1]

    p_cal = prob(cal_val)
    y_cal = cal_val["y"].values
    # umbral que maximiza F1 en calibracion
    grid = np.linspace(0.05, 0.95, 91)
    f1s = [f1_score(y_cal, (p_cal >= t).astype(int), zero_division=0) for t in grid]
    thr_best = float(grid[int(np.argmax(f1s))])
    print(f"Umbral calibrado (max F1 en calibracion Mendeley): {thr_best:.2f}")

    rows = []
    for ename, df in [("Mendeley_prueba", men_te), ("Capturas_propias", own_eval)]:
        p = prob(df)
        y = df["y"].values
        for thr, tname in [(0.5, "0.5 (actual)"), (thr_best, "calibrado")]:
            m = metrics(y, p, thr)
            rows.append({"Evaluacion": ename, "Umbral_tipo": tname, "N": len(y), **m})

    out = pd.DataFrame(rows)
    out.to_csv(OUT / "calibracion_umbral.csv", index=False)
    print("\n" + out.to_string(index=False, float_format=lambda v: f"{v:.3f}"))
    print(f"\nGuardado en: {OUT / 'calibracion_umbral.csv'}")


if __name__ == "__main__":
    main()
