"""
PROTOCOLO v3 (desviacion declarada, 2a correccion): sobre v2 se agrega
  (a) indicador WhoisAvailable (WHOIS no disponible deja de ser 'dominio nuevo'),
  (b) dominio registrable de segundo nivel de pais (.gov.uk, .com.br) y su WHOIS recalculado.
Usa TODAS las filas (ya no se filtra por WHOIS). H1 identico al v1/v2.
"""
import sys, json
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import f1_score, recall_score, precision_score, roc_auc_score, confusion_matrix
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ablacion_capas as A
from prueba_whois_v2 import normalize_url_features
from config import SETTINGS

PRIM = float(SETTINGS["extractor"]["whois"]["primary_domain_months"])
CACHE = json.load(open(A.CAP / "whois_cache_sld.json", encoding="utf-8"))
V3_WHOIS = ["DomainAgeMonths", "HasPrimaryDomain", "WhoisAvailable"]

def fix_whois(df):
    df = df.copy()
    df["WhoisAvailable"] = df["_whois_disponible"].astype(float)
    m = df["url"].isin(CACHE)
    for i in df.index[m]:
        c = CACHE[df.at[i, "url"]]
        df.at[i, "DomainAgeMonths"] = c["age"]
        df.at[i, "_whois_disponible"] = 1.0 if c["ok"] else 0.0
        df.at[i, "WhoisAvailable"] = 1.0 if c["ok"] else 0.0
        df.at[i, "HasPrimaryDomain"] = 1.0 if (c["ok"] and c["age"] > PRIM) else 0.0
    return df

def prepare(df):
    return fix_whois(normalize_url_features(df))

def run(tr, te, title):
    y_tr, y = tr["label"].values, te["label"].values
    print(f"\n== {title}: entrenamiento phishing {int((y_tr==1).sum())}, legit {int((y_tr==0).sum())} | "
          f"prueba phishing {int((y==1).sum())}, legit {int((y==0).sum())}")
    rng = np.random.default_rng(A.SEED)
    boots = [b for b in (rng.integers(0, len(y), len(y)) for _ in range(1000)) if y[b].sum()>0 and (y[b]==0).sum()>0]
    preds, rows = {}, []
    for name, cols in [("URL", A.URL_COLS), ("URL+HTML", A.URL_COLS + A.HTML_COLS),
                       ("URL+HTML+WHOIS", A.URL_COLS + A.HTML_COLS + V3_WHOIS)]:
        Xtr = A.prep(tr, cols).values; Xte = A.prep(te, cols).values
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
    tr = prepare(tr); te_old = prepare(te_old)
    ph = pd.read_csv(A.CAP/"features_phish_test_holdout.csv"); lg = pd.read_csv(A.CAP/"features_legit_test_phiusiil.csv")
    ph = ph[(ph["_html_disponible"]==1.0)&(ph["http_status"]==200)].assign(label=1)
    lg = lg[(lg["_html_disponible"]==1.0)&(lg["http_status"]==200)].assign(label=0)
    te_new = prepare(pd.concat([ph, lg], ignore_index=True))
    print("WHOIS disponible por clase (prueba nueva):")
    for k in [1, 0]:
        s = te_new[te_new.label==k]
        print(f"  {'phishing' if k else 'legit'}: {s['WhoisAvailable'].mean()*100:.1f}%  mediana antiguedad (con WHOIS) "
              f"{s.loc[s.WhoisAvailable==1,'DomainAgeMonths'].median():.1f} meses")
    run(tr, te_new, "PRUEBA NUEVA (v3)")
    run(tr, te_old, "PRUEBA TEMPORAL ORIGINAL (v3, referencia)")

if __name__ == "__main__":
    main()
