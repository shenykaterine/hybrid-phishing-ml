import sys
import os
from pathlib import Path

# Permitir ejecucion directa
sys.path.append(str(Path(__file__).resolve().parent.parent))

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler
import logging
from config import RANDOM_STATE, TRAIN_RATIO, VAL_RATIO, TEST_RATIO, TARGET_COLUMN

class DataPreprocessor:
    def __init__(self, random_state=RANDOM_STATE):
        self.random_state = random_state
        self.scaler = MinMaxScaler()

    def split_and_scale(self, df, feature_cols):
        X = df[feature_cols].copy()
        y = df[TARGET_COLUMN].copy()

        temp_ratio = VAL_RATIO + TEST_RATIO
        X_train, X_temp, y_train, y_temp = train_test_split(
            X, y,
            test_size=temp_ratio,
            stratify=y,
            random_state=self.random_state
        )

        X_val, X_test, y_val, y_test = train_test_split(
            X_temp, y_temp,
            test_size=0.5,
            stratify=y_temp,
            random_state=self.random_state
        )

        scaler = MinMaxScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_val_scaled = scaler.transform(X_val)
        X_test_scaled = scaler.transform(X_test)

        logging.info(f"División de datos ({len(feature_cols)} atributos):")
        logging.info(f" - Train: {X_train.shape[0]} muestras")
        logging.info(f" - Val:   {X_val.shape[0]} muestras")
        logging.info(f" - Test:  {X_test.shape[0]} muestras")

        return {
            "X_train": X_train_scaled,
            "X_val": X_val_scaled,
            "X_test": X_test_scaled,
            "y_train": y_train,
            "y_val": y_val,
            "y_test": y_test,
            "scaler": scaler,
            "feature_names": feature_cols
        }

if __name__ == "__main__":
    from src.data_loader import PhiUSIILDataLoader
    print("\n" + "="*70)
    print(" CODIGO 3: backend/src/preprocessor.py (Particion MLOps 70/15/15 y Escalado)")
    print("="*70)
    loader = PhiUSIILDataLoader()
    df = loader.load_data(sample_size=100)
    preprocessor = DataPreprocessor()
    data = preprocessor.split_and_scale(df, loader.feature_cols)
    print(f" -> Matriz X_train (Scaled): {data['X_train'].shape}")
    print(f" -> Matriz X_val   (Scaled): {data['X_val'].shape}")
    print(f" -> Matriz X_test  (Scaled): {data['X_test'].shape}")
    print(" -> Garantia MLOps: Scaler ajustado UNICAMENTE sobre X_train (Cero Fuga).")
    print("="*70 + "\n")
