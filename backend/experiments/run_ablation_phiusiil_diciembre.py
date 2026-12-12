"""
Ablacion por capas sobre PhiUSIIL con el codigo de la copia de diciembre (Desktop\\PROJECT).
Reutiliza run_leakage_and_ablation_experiment.py de la copia F: (mismo protocolo, split 70/15/15).
La salida va a data_and_results/ablacion_phiusiil_diciembre/ para no sobrescribir resultados previos.
"""
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
import config

OUT = BACKEND.parent / "data_and_results" / "ablacion_phiusiil_diciembre"
OUT.mkdir(parents=True, exist_ok=True)
config.OUTPUT_DIR = str(OUT)

SRC = Path(r"F:/MAESTRIA CIBERSEGURIDAD/CICLO II/SEMINARIO/Proyecto/PROJECT/backend/run_leakage_and_ablation_experiment.py")
ns = {"__name__": "ablacion_dic", "__file__": str(SRC)}
exec(compile(SRC.read_text(encoding="utf-8"), str(SRC), "exec"), ns)
ns["main"]()
