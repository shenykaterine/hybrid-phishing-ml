"""
Prueba de la hipotesis WHOIS sin sesgo por falta de datos:
usa solo filas con WHOIS consultado (_whois_disponible == 1) en entrenamiento y prueba.
Compara URL vs URL+HTML vs URL+HTML+WHOIS con el mismo protocolo temporal.
"""
import sys
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import f1_score, recall_score, precision_score, roc_auc_score, confusion_matrix
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ablacion_capas as A

tr, te = A.load_data()
tr = tr[tr["_whois_disponible"] == 1.0]
te = te[te["_whois_disponible"] == 1.0]
y_tr, y = tr["label"].values, te["label"].values
print(f"Con WHOIS -> entrenamiento: phishing {int((y_tr==1).sum())}, legit {int((y_tr==0).sum())} | prueba: phishing {int((y==1).sum())}, legit {int((y==0).sum())}")

rng = np.random.default_rng(A.SEED)
boots = [b for b in (rng.integers(0, len(y), len(y)) for _ in range(1000)) if y[b].sum() > 0 and (y[b]==0).sum() > 0]
res, preds = [], {}
for name, cols in [("URL", A.URL_COLS), ("URL+HTML", A.URL_COLS + A.HTML_COLS),
                   ("URL+HTML+WHOIS", A.URL_COLS + A.HTML_COLS + A.WHOIS_COLS)]:
    Xtr = A.prep(tr, cols).values; Xte = A.prep(te, cols).values
    sc = MinMaxScaler().fit(Xtr)
    m = A.PhishingModelFactory.get_xgboost(random_state=A.SEED)
    m.fit(sc.transform(Xtr), y_tr)
    p = m.predict_proba(sc.transform(Xte))[:, 1]; pr = (p >= A.THR).astype(int); preds[name] = pr
    tn, fp, fn, tp = confusion_matrix(y, pr, labels=[0, 1]).ravel()
    f1s = [f1_score(y[b], pr[b], zero_division=0) for b in boots]
    res.append({"Config": name, "N_prueba": len(y), "F1": round(f1_score(y, pr), 3),
                "F1_IC95": f"[{np.percentile(f1s,2.5):.2f}, {np.percentile(f1s,97.5):.2f}]",
                "Recall": round(recall_score(y, pr), 3), "Precision": round(precision_score(y, pr, zero_division=0), 3),
                "ROC_AUC": round(roc_auc_score(y, p), 3), "FP": int(fp), "FN": int(fn)})
for name in ["URL+HTML", "URL+HTML+WHOIS"]:
    d = [f1_score(y[b], preds[name][b], zero_division=0) - f1_score(y[b], preds["URL"][b], zero_division=0) for b in boots]
    print(f"F1 {name} - URL: {np.mean(d):+.3f} IC95 [{np.percentile(d,2.5):+.3f}, {np.percentile(d,97.5):+.3f}]")
print(pd.DataFrame(res).to_string(index=False))
