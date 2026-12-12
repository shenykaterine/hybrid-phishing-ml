import os
import joblib
import logging
from config import DATASET_PATH, OUTPUT_DIR, RANDOM_STATE
from src.data_loader import PhiUSIILDataLoader
from src.preprocessor import DataPreprocessor
from src.models import PhishingModelFactory

logging.basicConfig(level=logging.INFO, format="%(asctime)s - [%(levelname)s] - %(message)s")

def train_and_export_pipeline():
    logging.info("Entrenando y guardando modelo definitivo (Hybrid XGBoost + Stacking Ensemble)...")
    logging.info("Usando el dataset COMPLETO PhiUSIIL (N = 235,795 muestras)...")

    # 1. Cargar dataset COMPLETO (sin limitador nrows)
    loader = PhiUSIILDataLoader(dataset_path=DATASET_PATH)
    df = loader.load_data()  # Sin sample_size -> carga las 235,795 muestras

    feature_cols = loader.feature_cols

    # 2. Preprocesar con partición 70/15/15
    preprocessor = DataPreprocessor(random_state=RANDOM_STATE)
    processed = preprocessor.split_and_scale(df, feature_cols)

    X_train, y_train = processed["X_train"], processed["y_train"]
    X_val, y_val     = processed["X_val"], processed["y_val"]
    scaler = processed["scaler"]

    logging.info(f"Entrenamiento: {X_train.shape[0]} muestras | Validación: {X_val.shape[0]} muestras")

    # 3. Entrenar XGBoost (modelo primario)
    logging.info("Entrenando XGBoost...")
    xgb_model = PhishingModelFactory.get_xgboost(random_state=RANDOM_STATE)
    xgb_model.fit(X_train, y_train)
    xgb_val_acc = xgb_model.score(X_val, y_val)
    logging.info(f"XGBoost - Accuracy en Validación: {xgb_val_acc:.4f}")

    # 4. Entrenar Stacking Ensemble (RF + XGBoost + LogReg meta)
    logging.info("Entrenando Stacking Ensemble (RF + XGB + LogReg meta)...")
    stacking_model = PhishingModelFactory.get_stacking_ensemble(random_state=RANDOM_STATE)
    stacking_model.fit(X_train, y_train)
    stacking_val_acc = stacking_model.score(X_val, y_val)
    logging.info(f"Stacking Ensemble - Accuracy en Validación: {stacking_val_acc:.4f}")

    # 5. Exportar ambos modelos a disco
    xgb_path      = os.path.join(OUTPUT_DIR, "phishing_model_xgboost.pkl")
    stacking_path = os.path.join(OUTPUT_DIR, "phishing_model_stacking.pkl")
    scaler_path   = os.path.join(OUTPUT_DIR, "scaler.pkl")
    metadata_path = os.path.join(OUTPUT_DIR, "model_metadata.pkl")

    joblib.dump(xgb_model,      xgb_path)
    joblib.dump(stacking_model, stacking_path)
    joblib.dump(scaler,         scaler_path)
    joblib.dump({
        "feature_cols": feature_cols,
        "url_cols":     loader.url_cols,
        "html_cols":    loader.html_cols,
        "whois_cols":   loader.whois_cols,
        "n_train":      X_train.shape[0],
        "n_val":        X_val.shape[0],
        "xgb_val_acc":      xgb_val_acc,
        "stacking_val_acc": stacking_val_acc
    }, metadata_path)

    logging.info(f"XGBoost guardado en:         {xgb_path}")
    logging.info(f"Stacking Ensemble guardado en: {stacking_path}")
    logging.info(f"Escalador guardado en:        {scaler_path}")
    logging.info("=== ENTRENAMIENTO COMPLETO CON 235,795 MUESTRAS FINALIZADO ===")

if __name__ == "__main__":
    train_and_export_pipeline()
