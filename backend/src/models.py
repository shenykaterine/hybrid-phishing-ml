import sys
import os
from pathlib import Path

# Permitir ejecucion directa
sys.path.append(str(Path(__file__).resolve().parent.parent))

from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, StackingClassifier
import xgboost as xgb
import logging
from config import RANDOM_STATE, SETTINGS

_M = SETTINGS["models"]


class PhishingModelFactory:
    """Fabrica de modelos de Machine Learning. Hiperparametros en settings.yaml (seccion models)."""

    @staticmethod
    def get_logistic_regression(random_state=RANDOM_STATE):
        return LogisticRegression(
            max_iter=_M["logistic_regression"]["max_iter"],
            solver='lbfgs',
            random_state=random_state,
            n_jobs=-1
        )

    @staticmethod
    def get_random_forest(n_estimators=None, random_state=RANDOM_STATE):
        rf = _M["random_forest"]
        return RandomForestClassifier(
            n_estimators=n_estimators if n_estimators is not None else rf["n_estimators"],
            max_depth=rf["max_depth"],
            random_state=random_state,
            n_jobs=-1
        )

    @staticmethod
    def get_xgboost(n_estimators=None, random_state=RANDOM_STATE):
        xg = _M["xgboost"]
        return xgb.XGBClassifier(
            n_estimators=n_estimators if n_estimators is not None else xg["n_estimators"],
            max_depth=xg["max_depth"],
            learning_rate=xg["learning_rate"],
            eval_metric=xg["eval_metric"],
            random_state=random_state,
            n_jobs=-1
        )

    @staticmethod
    def get_stacking_ensemble(random_state=RANDOM_STATE):
        rf, xg, st = _M["random_forest"], _M["xgboost"], _M["stacking"]
        base_estimators = [
            ('rf', RandomForestClassifier(n_estimators=rf["n_estimators"], max_depth=rf["max_depth"],
                                          random_state=random_state, n_jobs=-1)),
            ('xgb', xgb.XGBClassifier(n_estimators=xg["n_estimators"], max_depth=xg["max_depth"],
                                      learning_rate=xg["learning_rate"], eval_metric=xg["eval_metric"],
                                      random_state=random_state, n_jobs=-1))
        ]
        meta_classifier = LogisticRegression(max_iter=st["meta_max_iter"], random_state=random_state)

        stacking_model = StackingClassifier(
            estimators=base_estimators,
            final_estimator=meta_classifier,
            cv=st["cv"],
            n_jobs=-1
        )
        return stacking_model

    @classmethod
    def get_all_models(cls, random_state=RANDOM_STATE):
        return {
            "Logistic Regression": cls.get_logistic_regression(random_state),
            "Random Forest": cls.get_random_forest(random_state=random_state),
            "XGBoost": cls.get_xgboost(random_state=random_state),
            "Stacking Ensemble": cls.get_stacking_ensemble(random_state)
        }


if __name__ == "__main__":
    print("\n" + "="*70)
    print(" CODIGO 4: backend/src/models.py (Fabrica Algoritmica MLOps)")
    print("="*70)
    models = PhishingModelFactory.get_all_models()
    print(" -> Suite de Clasificadores Registrados:")
    for name, model_obj in models.items():
        print(f"    |- {name}: {type(model_obj).__name__}")
    print(" -> Arquitectura Hibrida Propuesta: Stacking Ensemble (Base: RF + XGB -> Meta: LR)")
    print("="*70 + "\n")
