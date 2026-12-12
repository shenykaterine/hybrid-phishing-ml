"""
v4: igual que v3 (mismas pruebas, mismo H1, mismo umbral) pero el entrenamiento suma
1000 legitimos diversos de PhiUSIIL (no Tranco, no usados en prueba). Es la mejora de datos, no de variables.
"""
import sys
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ablacion_capas as A
import prueba_whois_v3 as V3
from prueba_whois_v3 import prepare, run

def main():
    tr, te_old = A.load_data()
    extra = pd.read_csv(A.CAP / "features_legit_train_phiusiil.csv")
    extra = extra[(extra["_html_disponible"] == 1.0) & (extra["http_status"] == 200)].assign(label=0)
    print(f"Legitimos diversos agregados al entrenamiento: {len(extra)}")
    tr = prepare(pd.concat([tr, extra], ignore_index=True))
    te_old = prepare(te_old)
    ph = pd.read_csv(A.CAP/"features_phish_test_holdout.csv"); lg = pd.read_csv(A.CAP/"features_legit_test_phiusiil.csv")
    ph = ph[(ph["_html_disponible"]==1.0)&(ph["http_status"]==200)].assign(label=1)
    lg = lg[(lg["_html_disponible"]==1.0)&(lg["http_status"]==200)].assign(label=0)
    te_new = prepare(pd.concat([ph, lg], ignore_index=True))
    run(tr, te_new, "PRUEBA NUEVA (v4)")
    run(tr, te_old, "PRUEBA TEMPORAL ORIGINAL (v4, referencia)")

if __name__ == "__main__":
    main()
