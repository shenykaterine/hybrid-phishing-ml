"""
PROTOCOLO v2 (DESVIACION declarada del v1): normaliza 'www.' antes de calcular las variables de URL,
en entrenamiento y en prueba. Motivo: el v1 tenia un atajo (legitimos de entrenamiento casi sin 'www.',
legitimos nuevos 100% con 'www.'). Solo cambian las variables de URL; HTML y WHOIS no se recalculan.
Criterio H1 identico al v1.
"""
import re, sys
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import f1_score, recall_score, precision_score, roc_auc_score, confusion_matrix
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ablacion_capas as A
from src.url_lexical import lexical_features

def strip_www(u):
    return re.sub(r"^(https?://)www\.", r"\1", str(u).strip(), flags=re.I)

def normalize_url_features(df):
    df = df.copy()
    rows = [lexical_features(strip_www(u)) for u in df["url"]]
    lex = pd.DataFrame(rows, index=df.index)
    for c in A.URL_COLS:
        if c in lex.columns:
            df[c] = lex[c].values
    return df

def run(tr, te, title):
    tr_w = tr[tr["_whois_disponible"] == 1.0]
    te_w = te[te["_whois_disponible"] == 1.0]
    y_tr, y = tr_w["label"].values, te_w["label"].values
    print(f"\n== {title}: entrenamiento phishing {int((y_tr==1).sum())}, legit {int((y_tr==0).sum())} | "
          f"prueba phishing {int((y==1).sum())}, legit {int((y==0).sum())}")
    rng = np.random.default_rng(A.SEED)
    boots = [b for b in (rng.integers(0, len(y), len(y)) for _ in range(1000)) if y[b].sum()>0 and (y[b]==0).sum()>0]
    preds, rows = {}, []
    for name, cols in [("URL", A.URL_COLS), ("URL+HTML", A.URL_COLS + A.HTML_COLS),
                       ("URL+HTML+WHOIS", A.URL_COLS + A.HTML_COLS + A.WHOIS_COLS)]:
        Xtr = A.prep(tr_w, cols).values; Xte = A.prep(te_w, cols).values
        sc = MinMaxScaler().fit(Xtr)
        m = A.PhishingModelFactory.get_xgboost(random_state=A.SEED)
        m.fit(sc.transform(Xtr), y_tr)
        p = m.predict_proba(sc.transform(Xte))[:, 1]; pr = (p >= A.THR).astype(int); preds[name] = pr
        tn, fp, fn, tp = confusion_matrix(y, pr, labels=[0,1]).ravel()
        f1s = [f1_score(y[b], pr[b], zero_division=0) for b in boots]
        rows.append({"Config": name, "F1": round(f1_score(y, pr),3),
                     "F1_IC95": f"[{np.percentile(f1s,2.5):.2f}, {np.percentile(f1s,97.5):.2f}]",
                     "Recall": round(recall_score(y, pr),3), "Precision": round(precision_score(y, pr, zero_division=0),3),
                     "ROC_AUC": round(roc_auc_score(y, p),3), "FP": int(fp), "FN": int(fn)})
    print(pd.DataFrame(rows).to_string(index=False))
    d = np.array([f1_score(y[b], preds["URL+HTML+WHOIS"][b], zero_division=0) -
                  f1_score(y[b], preds["URL+HTML"][b], zero_division=0) for b in boots])
    lo, hi = np.percentile(d, [2.5, 97.5])
    print(f"H1: F1(URL+HTML+WHOIS) - F1(URL+HTML) = {d.mean():+.3f} IC95 [{lo:+.3f}, {hi:+.3f}] -> "
          + ("CRITERIO CUMPLIDO" if lo > 0 else "CRITERIO NO CUMPLIDO"))

def main():
    tr, te_old = A.load_data()
    tr = normalize_url_features(tr)
    CAP = A.CAP
    ph = pd.read_csv(CAP/"features_phish_test_holdout.csv"); lg = pd.read_csv(CAP/"features_legit_test_phiusiil.csv")
    ph = ph[(ph["_html_disponible"]==1.0)&(ph["http_status"]==200)].assign(label=1)
    lg = lg[(lg["_html_disponible"]==1.0)&(lg["http_status"]==200)].assign(label=0)
    te_new = normalize_url_features(pd.concat([ph, lg], ignore_index=True))
    te_old = normalize_url_features(te_old)
    run(tr, te_new, "PRUEBA NUEVA (v2)")
    run(tr, te_old, "PRUEBA TEMPORAL ORIGINAL (v2, referencia)")

if __name__ == "__main__":
    main()
