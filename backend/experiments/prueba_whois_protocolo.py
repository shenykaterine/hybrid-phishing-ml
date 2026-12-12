"""Ejecuta el PROTOCOLO_whois.md: prueba nueva (PhishTank holdout + PhiUSIIL legit no-Tranco)."""
import sys
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import f1_score, recall_score, precision_score, roc_auc_score, confusion_matrix
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ablacion_capas as A

CAP = A.CAP
tr, _ = A.load_data()                     # entrenamiento: igual que la prueba temporal (sin cambios)
ph = pd.read_csv(CAP / "features_phish_test_holdout.csv")
lg = pd.read_csv(CAP / "features_legit_test_phiusiil.csv")
ph = ph[(ph["_html_disponible"] == 1.0) & (ph["http_status"] == 200)].assign(label=1)
lg = lg[(lg["_html_disponible"] == 1.0) & (lg["http_status"] == 200)].assign(label=0)
print(f"Prueba nueva con HTML valido: phishing {len(ph)}, legit {len(lg)}")

print("\nDISTRIBUCION WHOIS POR CLASE (reporte obligatorio)")
for nm, df in [("phishing", ph), ("legit", lg)]:
    avail = df["_whois_disponible"].mean() * 100
    age = df.loc[df["_whois_disponible"] == 1.0, "DomainAgeMonths"]
    print(f"  {nm:9s} WHOIS disponible {avail:5.1f}% | antiguedad mediana {age.median():6.1f} meses | "
          f"primario consistente {df.loc[df['_whois_disponible']==1.0,'HasPrimaryDomain'].mean():.2f}")

te = pd.concat([ph, lg], ignore_index=True)
te = te[te["_whois_disponible"] == 1.0]   # solo filas con WHOIS consultado
y_tr, y = tr["label"].values, te["label"].values
tr_w = tr[tr["_whois_disponible"] == 1.0]
print(f"\nEntrenamiento (con WHOIS): phishing {int((tr_w.label==1).sum())}, legit {int((tr_w.label==0).sum())}")
print(f"Prueba (con WHOIS): phishing {int((y==1).sum())}, legit {int((y==0).sum())}")

rng = np.random.default_rng(A.SEED)
boots = [b for b in (rng.integers(0, len(y), len(y)) for _ in range(1000)) if y[b].sum() > 0 and (y[b]==0).sum() > 0]
preds, probs, rows = {}, {}, []
for name, cols in [("URL", A.URL_COLS), ("URL+HTML", A.URL_COLS + A.HTML_COLS),
                   ("URL+HTML+WHOIS", A.URL_COLS + A.HTML_COLS + A.WHOIS_COLS)]:
    Xtr = A.prep(tr_w, cols).values; Xte = A.prep(te, cols).values
    sc = MinMaxScaler().fit(Xtr)
    m = A.PhishingModelFactory.get_xgboost(random_state=A.SEED)
    m.fit(sc.transform(Xtr), tr_w["label"].values)
    p = m.predict_proba(sc.transform(Xte))[:, 1]; pr = (p >= A.THR).astype(int)
    preds[name], probs[name] = pr, p
    tn, fp, fn, tp = confusion_matrix(y, pr, labels=[0, 1]).ravel()
    f1s = [f1_score(y[b], pr[b], zero_division=0) for b in boots]
    rows.append({"Config": name, "F1": round(f1_score(y, pr), 3),
                 "F1_IC95": f"[{np.percentile(f1s,2.5):.2f}, {np.percentile(f1s,97.5):.2f}]",
                 "Recall": round(recall_score(y, pr), 3), "Precision": round(precision_score(y, pr, zero_division=0), 3),
                 "ROC_AUC": round(roc_auc_score(y, p), 3), "FP": int(fp), "FN": int(fn)})
print("\n" + pd.DataFrame(rows).to_string(index=False))

d = np.array([f1_score(y[b], preds["URL+HTML+WHOIS"][b], zero_division=0) -
              f1_score(y[b], preds["URL+HTML"][b], zero_division=0) for b in boots])
lo, hi = np.percentile(d, [2.5, 97.5])
print(f"\nH1: F1(URL+HTML+WHOIS) - F1(URL+HTML) = {d.mean():+.3f} IC95 [{lo:+.3f}, {hi:+.3f}]")
print("CRITERIO CUMPLIDO" if lo > 0 else "CRITERIO NO CUMPLIDO (resultado negativo segun protocolo)")
