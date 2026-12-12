"""
Reentrenamiento de la capa URL incluyendo legitimos con rutas internas (Mendeley),
y comparacion de tres configuraciones de entrenamiento:

  A) PhiUSIIL                 (referencia: lo que ya tenemos)
  B) Mendeley                 (entrenado solo con Mendeley)
  C) PhiUSIIL + Mendeley      (mezcla)

Evaluacion (sin red, solo texto de URL; variables de src/url_lexical.py):
  1) Mendeley retenido por dominio (30%, nunca visto en entrenamiento de B ni C)
  2) PhiUSIIL test (solo para A y B, que no lo usaron)
  3) Capturas propias: phishing (Phishing.Database; OpenPhish excluido) y legitimos
     (Tranco, Peru, internos, login), filtrando sondas de login falsas.

Separacion por dominio: GroupShuffleSplit con el dominio apex como grupo.
Modelos: XGBoost y Stacking, hiperparametros de settings.yaml.
Salida: experiments/out_retrain/. No modifica trained_models ni models_final.

Uso: python experiments/retrain_url_with_mendeley.py
"""
import sys
import json
import hashlib
from pathlib import Path
from urllib.parse import urlparse

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

from config import DATASET_PATH, SETTINGS
from src.models import PhishingModelFactory
from src.url_lexical import lexical_features

SEED = SETTINGS["split"]["random_state"]
CAP = BACKEND.parent / "data_and_results" / "captures"
EXT = BACKEND.parent / "data_and_results" / "external" / "mendeley_3jddhy2f6s_dataset2.csv"
OUT = BACKEND / "experiments" / "out_retrain"
OUT.mkdir(parents=True, exist_ok=True)

LEARNED = ["TLDLegitimateProb", "URLCharProb"]
URL_COLS = ["URLLength", "DomainLength", "IsDomainIP", "CharContinuationRate", "TLDLength", "NoOfSubDomain",
            "HasObfuscation", "NoOfObfuscatedChar", "NoOfLettersInURL", "LetterRatioInURL",
            "NoOfDegitsInURL", "DegitRatioInURL", "NoOfEqualsInURL", "NoOfQMarkInURL", "NoOfAmpersandInURL",
            "NoOfOtherSpecialCharsInURL", "SpacialCharRatioInURL"]


def apex(u: str) -> str:
    host = urlparse(u if "://" in str(u) else "https://" + str(u)).netloc.lower().split(":")[0]
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def norm(u: str) -> str:
    s = str(u).strip().lower()
    for pre in ("https://", "http://"):
        if s.startswith(pre):
            s = s[len(pre):]
    return s.rstrip("/")


def lex_matrix(urls):
    rows = [lexical_features(u) for u in urls]
    return pd.DataFrame(rows).reindex(columns=URL_COLS).astype(float).fillna(0.0)


def load_phiusiil():
    df = pd.read_csv(DATASET_PATH, usecols=["URL", "label"])
    df["y"] = 1 - df["label"].astype(int)
    return df[["URL", "y"]].rename(columns={"URL": "url"})


def load_mendeley():
    df = pd.read_csv(EXT).rename(columns={"URL": "url", "Label": "y"})
    return df.drop_duplicates(subset=["url"]).reset_index(drop=True)[["url", "y"]]


def load_own_captures():
    recs = []
    # OpenPhish (phish_run1) excluido: sus terminos solo permiten uso personal/academico acreditado
    for fn, lab in [("phish_run2_phishingdb.jsonl", 1),
                    ("legit_run1.jsonl", 0), ("legit_run2_expansion.jsonl", 0), ("legit_run3_homepages.jsonl", 0)]:
        p = CAP / fn
        if not p.exists():
            continue
        with open(p, encoding="utf-8") as f:
            for l in f:
                if l.strip():
                    r = json.loads(l); r["_lab"] = lab; recs.append(r)
    # sondas de login falsas: redirigidas a otro host o iguales a la pagina principal
    home = {}
    for r in recs:
        if r["source"] in ("tranco_top10k", "peru_seed_list", "tranco_top10k_run3") and r.get("http_status") == 200 and r.get("html"):
            home[urlparse(r["url"]).netloc.lower()] = hashlib.md5(r["html"].encode()).hexdigest()
    soft = set()
    for r in recs:
        if r["source"] != "legit_login_probe" or r.get("http_status") != 200 or not r.get("html"):
            continue
        redirected = bool(r.get("final_url")) and urlparse(r["final_url"]).netloc.lower() != urlparse(r["url"]).netloc.lower()
        same = home.get(urlparse(r["url"]).netloc.lower()) == hashlib.md5(r["html"].encode()).hexdigest()
        if redirected or same:
            soft.add(r["url"])
    rows = [{"url": r["url"], "y": r["_lab"]} for r in recs if r["url"] not in soft]
    return pd.DataFrame(rows).drop_duplicates(subset=["url"]).reset_index(drop=True)


def split_by_domain(df, test_size=0.30):
    gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=SEED)
    groups = df["url"].map(apex).values
    tr, te = next(gss.split(df, df["y"], groups))
    return df.iloc[tr].reset_index(drop=True), df.iloc[te].reset_index(drop=True)


def fit_eval(train_df, eval_sets):
    X = lex_matrix(train_df["url"])
    scaler = MinMaxScaler().fit(X.values)
    Xs = scaler.transform(X.values)
    y = train_df["y"].values
    results = []
    models = {"XGBoost": PhishingModelFactory.get_xgboost(random_state=SEED),
              "Stacking": PhishingModelFactory.get_stacking_ensemble(random_state=SEED)}
    for mname, model in models.items():
        model.fit(Xs, y)
        for ename, edf in eval_sets.items():
            if edf is None or len(edf) == 0:
                continue
            Xe = scaler.transform(lex_matrix(edf["url"]).values)
            ye = edf["y"].values
            yhat = model.predict(Xe)
            yprob = model.predict_proba(Xe)[:, 1]
            tn, fp, fn, tp = confusion_matrix(ye, yhat, labels=[0, 1]).ravel()
            results.append({"Modelo": mname, "Evaluacion": ename, "N": len(ye),
                            "Accuracy": accuracy_score(ye, yhat),
                            "Precision": precision_score(ye, yhat, zero_division=0),
                            "Recall": recall_score(ye, yhat, zero_division=0),
                            "F1": f1_score(ye, yhat, zero_division=0),
                            "ROC_AUC": roc_auc_score(ye, yprob) if len(set(ye)) > 1 else np.nan,
                            "FP_legit_marcados": int(fp), "Legit_total": int((ye == 0).sum())})
    return results


def main():
    phi = load_phiusiil()
    men = load_mendeley()
    own = load_own_captures()

    # quitar del entrenamiento y evaluacion cualquier URL que ya este en PhiUSIIL
    phi_norm = set(norm(u) for u in phi["url"])
    men = men[~men["url"].map(lambda u: norm(u) in phi_norm)].reset_index(drop=True)

    men_tr, men_te = split_by_domain(men, test_size=0.30)
    phi_te = phi.sample(frac=0.15, random_state=SEED)  # 15% de PhiUSIIL reservado para evaluar
    phi_tr = phi.drop(phi_te.index).reset_index(drop=True)  # 85% para entrenar A y C

    own_eval = own.copy()
    own_eval = own_eval[~own_eval["url"].map(lambda u: norm(u) in phi_norm)].reset_index(drop=True)
    own_eval = own_eval[~own_eval["url"].map(lambda u: norm(u) in set(norm(x) for x in men_tr["url"]))].reset_index(drop=True)

    print(f"Mendeley entrenamiento: {len(men_tr)} | prueba (dominios distintos): {len(men_te)}")
    print(f"PhiUSIIL entrenamiento (85%): {len(phi_tr)} | referencia (15%): {len(phi_te)}")
    print(f"Capturas propias para evaluar: {len(own_eval)} (phishing {int((own_eval['y']==1).sum())}, legit {int((own_eval['y']==0).sum())})")

    results = []
    print("\nA) PhiUSIIL", flush=True)
    results += [dict(r, Entrenamiento="A_PhiUSIIL") for r in fit_eval(phi_tr, {
        "Mendeley_prueba": men_te, "PhiUSIIL_muestra": phi_te, "Capturas_propias": own_eval})]
    print("B) Mendeley", flush=True)
    results += [dict(r, Entrenamiento="B_Mendeley") for r in fit_eval(men_tr, {
        "Mendeley_prueba": men_te, "PhiUSIIL_muestra": phi_te, "Capturas_propias": own_eval})]
    print("C) PhiUSIIL + Mendeley", flush=True)
    mix = pd.concat([phi_tr, men_tr], ignore_index=True)
    results += [dict(r, Entrenamiento="C_PhiUSIIL+Mendeley") for r in fit_eval(mix, {
        "Mendeley_prueba": men_te, "Capturas_propias": own_eval})]

    out = pd.DataFrame(results)[["Entrenamiento", "Modelo", "Evaluacion", "N", "Accuracy", "Precision",
                                 "Recall", "F1", "ROC_AUC", "FP_legit_marcados", "Legit_total"]]
    out.to_csv(OUT / "resultados_reentrenamiento_url.csv", index=False)
    print("\n" + out.to_string(index=False))
    print(f"\nGuardado en: {OUT / 'resultados_reentrenamiento_url.csv'}")


if __name__ == "__main__":
    main()
