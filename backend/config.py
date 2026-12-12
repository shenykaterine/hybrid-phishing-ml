"""
Carga de la configuracion central (backend/settings.yaml).

Todos los valores ajustables viven en settings.yaml. Este modulo:
  - carga el YAML (o el que indique la variable de entorno PHISHING_SETTINGS),
  - valida lo esencial (claves obligatorias, particion que suma 1.0),
  - expone SETTINGS y las constantes de siempre (RANDOM_STATE, DATASET_PATH, ...)
    para que los scripts existentes sigan funcionando.
"""
import os
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent  # raiz del proyecto
SETTINGS_PATH = Path(os.environ.get("PHISHING_SETTINGS", Path(__file__).resolve().parent / "settings.yaml"))

with open(SETTINGS_PATH, encoding="utf-8") as _f:
    SETTINGS = yaml.safe_load(_f)

_REQUIRED = {
    "paths": ["dataset", "results", "captures", "models", "figures", "documentation", "frontend"],
    "split": ["random_state", "train_ratio", "val_ratio", "test_ratio", "target_column"],
    "models": ["logistic_regression", "random_forest", "xgboost", "stacking"],
    "decision": ["phishing_threshold", "threat_levels", "labels"],
    "api": ["host", "port", "cors_origins", "title", "version"],
    "extractor": ["http_timeout_s", "verify_tls", "user_agent", "accept", "accept_language",
                  "tld_default_prob", "url_char_prob", "similarity_threshold_pct",
                  "short_subdomain_max_len", "letter_ratio_cap", "min_title_token_len", "ignored_title_tokens",
                  "whois", "terms"],
    "capture": ["timeout_s", "delay_s", "max_html_bytes", "verify_tls", "user_agent", "accept_language"],
    "experiments": ["seed", "tranco_top_n", "legit_sample_size", "phishing_sample_size",
                    "login_paths", "skip_extensions"],
    "feature_groups": ["url_keywords", "html_keywords", "whois_keywords", "ignore_columns"],
}
for _section, _keys in _REQUIRED.items():
    if _section not in SETTINGS:
        raise KeyError(f"settings.yaml: falta la seccion '{_section}'")
    for _k in _keys:
        if _k not in SETTINGS[_section]:
            raise KeyError(f"settings.yaml: falta '{_section}.{_k}'")

_split = SETTINGS["split"]
if abs(_split["train_ratio"] + _split["val_ratio"] + _split["test_ratio"] - 1.0) > 1e-9:
    raise ValueError("settings.yaml: train_ratio + val_ratio + test_ratio debe sumar 1.0")

# Rutas (relativas a la raiz del proyecto salvo que sean absolutas)
def _resolve(p: str) -> Path:
    pp = Path(p)
    return pp if pp.is_absolute() else BASE_DIR / pp

DATA_DIR = _resolve(SETTINGS["paths"]["results"])
DATASET_PATH = os.environ.get("DATASET_PATH", str(_resolve(SETTINGS["paths"]["dataset"])))
OUTPUT_DIR = DATA_DIR
CAPTURES_DIR = _resolve(SETTINGS["paths"]["captures"])
MODELS_DIR = _resolve(SETTINGS["paths"]["models"])
FIGURES_DIR = _resolve(SETTINGS["paths"]["figures"])
DOCS_DIR = _resolve(SETTINGS["paths"]["documentation"])
FRONTEND_DIR = _resolve(SETTINGS["paths"]["frontend"])

for _d in (OUTPUT_DIR, MODELS_DIR, FIGURES_DIR, DOCS_DIR):
    os.makedirs(_d, exist_ok=True)

# Constantes de compatibilidad (valores tomados de settings.yaml)
RANDOM_STATE = _split["random_state"]
TRAIN_RATIO = _split["train_ratio"]
VAL_RATIO = _split["val_ratio"]
TEST_RATIO = _split["test_ratio"]
TARGET_COLUMN = _split["target_column"]

URL_KEYWORDS = SETTINGS["feature_groups"]["url_keywords"]
HTML_KEYWORDS = SETTINGS["feature_groups"]["html_keywords"]
WHOIS_KEYWORDS = SETTINGS["feature_groups"]["whois_keywords"]
COLUMNS_TO_IGNORE = SETTINGS["feature_groups"]["ignore_columns"]

if __name__ == "__main__":
    print("\n" + "=" * 70)
    print(f" Configuracion: {SETTINGS_PATH}")
    print("=" * 70)
    print(f" -> Directorio Base del Proyecto: {BASE_DIR}")
    print(f" -> Dataset Oficial: {DATASET_PATH}")
    print(f" -> Columnas Censuradas por Leakage ({len(COLUMNS_TO_IGNORE)}): {COLUMNS_TO_IGNORE}")
    print(f" -> Variable Objetivo (Target): '{TARGET_COLUMN}' (0: Legitimo, 1: Phishing)")
    print("=" * 70 + "\n")
