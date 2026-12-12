import sys
import os
from pathlib import Path

# Permitir ejecucion directa desde src/
sys.path.append(str(Path(__file__).resolve().parent.parent))

import pandas as pd
import numpy as np
import logging

from config import (
    DATASET_PATH, TARGET_COLUMN, COLUMNS_TO_IGNORE,
    URL_KEYWORDS, HTML_KEYWORDS, WHOIS_KEYWORDS
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class PhiUSIILDataLoader:
    """Cargador y categorizador de características del dataset PhiUSIIL (235,795 muestras)."""

    def __init__(self, dataset_path=DATASET_PATH):
        self.dataset_path = Path(dataset_path)
        self.df = None
        self.feature_cols = []
        self.url_cols = []
        self.html_cols = []
        self.whois_cols = []

    def load_data(self, sample_size=None):
        if not self.dataset_path.exists():
            raise FileNotFoundError(f"No se encontró el dataset en: {self.dataset_path}")

        logging.info(f"Cargando dataset desde: {self.dataset_path}")
        if sample_size:
            logging.info(f"Cargando subconjunto de {sample_size} muestras para agilizar...")
            self.df = pd.read_csv(self.dataset_path, nrows=sample_size)
        else:
            logging.info("Cargando dataset completo...")
            self.df = pd.read_csv(self.dataset_path)

        logging.info(f"Forma del dataset cargado: {self.df.shape}")

        existing_ignore = [c for c in COLUMNS_TO_IGNORE if c in self.df.columns]
        if existing_ignore:
            logging.info(f"Excluyendo {len(existing_ignore)} columnas no explicativas/leakage: {existing_ignore}")
            self.df.drop(columns=existing_ignore, inplace=True)

        all_feature_cols = [c for c in self.df.columns if c != TARGET_COLUMN]
        
        numeric_df = self.df[all_feature_cols].select_dtypes(include=[np.number])
        non_numeric_cols = set(all_feature_cols) - set(numeric_df.columns)
        if non_numeric_cols:
            logging.warning(f"Ignorando columnas no numéricas: {non_numeric_cols}")
            
        self.feature_cols = numeric_df.columns.tolist()
        
        self.df[self.feature_cols] = self.df[self.feature_cols].replace([np.inf, -np.inf], np.nan)
        self.df[self.feature_cols] = self.df[self.feature_cols].fillna(self.df[self.feature_cols].median())

        self.df[TARGET_COLUMN] = 1 - self.df[TARGET_COLUMN].astype(int)
        
        self._categorize_features()
        self._print_summary()
        return self.df

    def _categorize_features(self):
        for col in self.feature_cols:
            col_lower = col.lower()
            if any(k in col_lower for k in WHOIS_KEYWORDS):
                self.whois_cols.append(col)
            elif any(k in col_lower for k in HTML_KEYWORDS):
                self.html_cols.append(col)
            elif any(k in col_lower for k in URL_KEYWORDS):
                self.url_cols.append(col)
            else:
                if "domain" in col_lower or "tld" in col_lower or "url" in col_lower:
                    self.url_cols.append(col)
                elif "match" in col_lower or "has" in col_lower or "noof" in col_lower:
                    self.html_cols.append(col)
                else:
                    self.url_cols.append(col)

        logging.info("Categorización de características finalizada.")

    def _print_summary(self):
        class_counts = self.df[TARGET_COLUMN].value_counts().to_dict()
        logging.info("--- RESUMEN DEL DATASET ---")
        logging.info(f"Total Instancias: {len(self.df)}")
        logging.info(f"Distribución de Clases (0: Legítimo, 1: Phishing): {class_counts}")
        logging.info(f"Total Características Híbridas: {len(self.feature_cols)}")
        logging.info(f" - Capa URL: {len(self.url_cols)} variables")
        logging.info(f" - Capa HTML: {len(self.html_cols)} variables")
        logging.info(f" - Capa WHOIS/Dominio: {len(self.whois_cols)} variables")
        logging.info("---------------------------")

    def get_feature_subsets(self):
        return {
            "URL_only": self.url_cols,
            "URL_HTML": self.url_cols + self.html_cols,
            "Hybrid_All": self.feature_cols
        }

if __name__ == "__main__":
    print("\n" + "="*70)
    print(" CODIGO 2: backend/src/data_loader.py (Carga y Categorizacion Multicapa)")
    print("="*70)
    loader = PhiUSIILDataLoader()
    df = loader.load_data(sample_size=100)
    print(f" -> Forma final del DataFrame: {df.shape}")
    print(f" -> Caracteristicas de Capa URL ({len(loader.url_cols)}): {loader.url_cols[:5]}...")
    print(f" -> Caracteristicas de Capa HTML ({len(loader.html_cols)}): {loader.html_cols[:5]}...")
    print(f" -> Caracteristicas de Capa WHOIS ({len(loader.whois_cols)}): {loader.whois_cols}")
    print("="*70 + "\n")
