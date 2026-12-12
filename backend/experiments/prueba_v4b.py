"""v4 corregida: sin duplicados y sin dominios de prueba en el entrenamiento nuevo (mismo H1 y pruebas)."""
import sys
from pathlib import Path
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ablacion_capas as A
from prueba_whois_v3 import prepare, run
from urllib.parse import urlparse

def apex(u):
    h = urlparse(u if "://" in u else "http://" + u).netloc.lower().split(":")[0].replace("www.", "")
    p = h.split("."); return ".".join(p[-2:]) if len(p) >= 2 else h

def main():
    tr, te_old = A.load_data()
    extra = pd.read_csv(A.CAP / "features_legit_train_phiusiil.csv")
    extra = extra[(extra["_html_disponible"] == 1.0) & (extra["http_status"] == 200)].drop_duplicates("url").assign(label=0)
    ph = pd.read_csv(A.CAP/"features_phish_test_holdout.csv"); lg = pd.read_csv(A.CAP/"features_legit_test_phiusiil.csv")
    ph = ph[(ph["_html_disponible"]==1.0)&(ph["http_status"]==200)].assign(label=1)
    lg = lg[(lg["_html_disponible"]==1.0)&(lg["http_status"]==200)].assign(label=0)
    test_apex = set(lg["url"].map(apex))
    before = len(extra)
    extra = extra[~extra["url"].map(apex).isin(test_apex)]
    print(f"Legitimos nuevos: {before} tras quitar duplicados; {len(extra)} tras quitar dominios de prueba (quitados {before-len(extra)})")
    tr = prepare(pd.concat([tr, extra], ignore_index=True))
    te_new = prepare(pd.concat([ph, lg], ignore_index=True))
    te_old = prepare(te_old)
    run(tr, te_new, "PRUEBA NUEVA (v4b)")
    run(tr, te_old, "PRUEBA TEMPORAL ORIGINAL (v4b, referencia)")

if __name__ == "__main__":
    main()
