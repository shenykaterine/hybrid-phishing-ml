import time
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix
)
import logging
from pathlib import Path

class Evaluator:
    """Módulo de evaluación de rendimiento y latencia para los clasificadores."""

    @staticmethod
    def evaluate_model(model, X_test, y_test, model_name="Model", feature_subset_name="Hybrid"):
        """Evalúa un modelo entrenado en el conjunto de prueba y mide latencia de inferencia."""
        
        # Medir tiempo de inferencia
        start_time = time.time()
        y_pred = model.predict(X_test)
        end_time = time.time()
        
        total_inference_time_ms = (end_time - start_time) * 1000
        latency_per_sample_ms = total_inference_time_ms / len(X_test)

        # Probabilidades si están disponibles
        if hasattr(model, "predict_proba"):
            y_proba = model.predict_proba(X_test)[:, 1]
            auc = roc_auc_score(y_test, y_proba)
        else:
            auc = np.nan

        # Métricas principales
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        cm = confusion_matrix(y_test, y_pred)
        
        tn, fp, fn, tp = cm.ravel()

        results = {
            "Model": model_name,
            "Feature_Subset": feature_subset_name,
            "Accuracy": acc,
            "Precision": prec,
            "Recall": rec,
            "F1_Score": f1,
            "ROC_AUC": auc,
            "Latency_per_sample_ms": latency_per_sample_ms,
            "TP": tp,
            "TN": tn,
            "FP": fp,
            "FN": fn
        }

        logging.info(
            f"[{feature_subset_name}] {model_name} -> "
            f"Acc: {acc:.4f} | Prec: {prec:.4f} | Recall: {rec:.4f} | F1: {f1:.4f} | Latencia: {latency_per_sample_ms:.4f} ms/muestra"
        )
        return results, cm

    @staticmethod
    def plot_confusion_matrices(cm_dict, output_path):
        """Genera un gráfico combinado de matrices de confusión."""
        n_models = len(cm_dict)
        cols = min(2, n_models)
        rows = (n_models + 1) // 2

        fig, axes = plt.subplots(rows, cols, figsize=(6 * cols, 5 * rows))
        axes = np.array(axes).reshape(-1)

        for i, (name, cm) in enumerate(cm_dict.items()):
            sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=axes[i],
                        xticklabels=['Legítimo (0)', 'Phishing (1)'],
                        yticklabels=['Legítimo (0)', 'Phishing (1)'])
            axes[i].set_title(f'Matriz de Confusión: {name}', fontsize=12, fontweight='bold')
            axes[i].set_xlabel('Predicción')
            axes[i].set_ylabel('Valor Real')

        # Ocultar ejes sobrantes
        for j in range(i + 1, len(axes)):
            fig.delaxes(axes[j])

        plt.tight_layout()
        plt.savefig(output_path, dpi=300)
        plt.close()
        logging.info(f"Matriz de confusión guardada en: {output_path}")
