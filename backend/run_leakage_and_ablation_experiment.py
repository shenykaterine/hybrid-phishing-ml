"""
run_leakage_and_ablation_experiment_v2.py

Versión ampliada: hace todo lo del script anterior (auditoría de leakage,
ablación por subconjunto, prueba de McNemar) y ADEMÁS genera las figuras
para el paper/tesis, en trained_models/:

  phiusiil_class_distribution.png   -> balance de clases del dataset
  ablation_study.png                -> F1-score por modelo x subconjunto
  confusion_matrices_hybrid.png     -> matrices de confusión (Hybrid_All_sin_leakage)
  roc_curves_hybrid.png             -> curvas ROC (Hybrid_All_sin_leakage)
  feature_importance_analysis.png   -> top 15 features + peso por capa (URL/HTML/WHOIS)
  feature_importances.csv
  metrics_summary.csv               -> misma info que ablation_results.csv
  leakage_audit.csv
  rq1_mcnemar_test.txt

Ejecutar desde la raíz del proyecto (junto a config.py y src/):
    python run_leakage_and_ablation_experiment_v2.py
"""

import os
import sys
import time
import logging
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import accuracy_score, roc_curve, auc
from statsmodels.stats.contingency_tables import mcnemar

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import DATASET_PATH, OUTPUT_DIR, RANDOM_STATE
from src.data_loader import PhiUSIILDataLoader
from src.preprocessor import DataPreprocessor
from src.models import PhishingModelFactory
from src.evaluation import Evaluator

logging.basicConfig(level=logging.INFO, format="%(asctime)s - [%(levelname)s] - %(message)s")

SUSPECTED_LEAKY_FEATURES = [
    "URLSimilarityIndex", "LineOfCode", "NoOfExternalRef",
    "NoOfImage", "NoOfCSS", "NoOfJS", "NoOfSelfRef",
]
LEAKAGE_THRESHOLD = 0.97
MAIN_SUBSET_FOR_FIGURES = "Hybrid_All_sin_leakage"  # subconjunto que se usa para confusion/ROC/feature importance


# ---------------------------------------------------------------------------
# Figura 0: distribución de clases del dataset
# ---------------------------------------------------------------------------
def plot_class_distribution(df, target_col="label"):
    counts = df[target_col].value_counts().sort_index()
    labels = ["Legítimo (0)", "Phishing (1)"]

    plt.figure(figsize=(6, 5))
    sns.barplot(x=labels, y=counts.values, palette=["#16a34a", "#dc2626"])
    plt.title("Distribución de clases: PhiUSIIL Phishing Legitimate URL Dataset\n(N = %d)" % len(df),
              fontsize=12, fontweight="bold")
    plt.ylabel("Número de instancias")
    for i, v in enumerate(counts.values):
        plt.text(i, v + len(df) * 0.01, f"{v:,}", ha="center", fontweight="bold")
    plt.tight_layout()
    out_path = os.path.join(OUTPUT_DIR, "phiusiil_class_distribution.png")
    plt.savefig(out_path, dpi=300)
    plt.close()
    logging.info(f"Guardado: {out_path}")


# ---------------------------------------------------------------------------
# Paso 1: auditoría de leakage
# ---------------------------------------------------------------------------
def leakage_audit(df, feature_cols, target_col="label"):
    logging.info("=== PASO 1: Auditoría de fuga de datos (leakage audit) ===")
    X = df[feature_cols].values
    y = df[target_col].values

    results = []
    for i, col in enumerate(feature_cols):
        stump = DecisionTreeClassifier(max_depth=1, random_state=RANDOM_STATE)
        stump.fit(X[:, [i]], y)
        preds = stump.predict(X[:, [i]])
        acc = accuracy_score(y, preds)
        results.append({"Feature": col, "Standalone_Accuracy": acc})

    df_leak = pd.DataFrame(results).sort_values("Standalone_Accuracy", ascending=False)
    df_leak["Suspicious"] = df_leak["Standalone_Accuracy"] > LEAKAGE_THRESHOLD

    out_path = os.path.join(OUTPUT_DIR, "leakage_audit.csv")
    df_leak.to_csv(out_path, index=False)
    logging.info(f"Auditoría guardada en: {out_path}")
    return df_leak


# ---------------------------------------------------------------------------
# Paso 2: ablación -- ahora también guarda modelos entrenados y probabilidades
# para poder graficar matrices de confusión y curvas ROC sin reentrenar
# ---------------------------------------------------------------------------
def train_eval_subset(X_train, y_train, X_test, y_test, subset_name):
    models = PhishingModelFactory.get_all_models(random_state=RANDOM_STATE)
    rows = []
    fitted_models = {}
    predictions = {}
    probabilities = {}

    for model_name, model in models.items():
        t0 = time.time()
        model.fit(X_train, y_train)
        train_time = time.time() - t0

        results, cm = Evaluator.evaluate_model(model, X_test, y_test, model_name, subset_name)
        results["Train_Time_s"] = round(train_time, 2)
        rows.append(results)

        fitted_models[model_name] = model
        predictions[model_name] = model.predict(X_test)
        if hasattr(model, "predict_proba"):
            probabilities[model_name] = model.predict_proba(X_test)[:, 1]

    return rows, fitted_models, predictions, probabilities


def run_ablation(df, subsets, target_col="label"):
    logging.info("=== PASO 2: Ablación por subconjunto de features (RQ1 / RQ3) ===")
    all_rows = []
    all_predictions = {}
    all_probabilities = {}
    all_y_test = {}
    all_fitted_models = {}
    all_feature_names = {}

    preprocessor = DataPreprocessor(random_state=RANDOM_STATE)

    for subset_name, cols in subsets.items():
        logging.info(f"--- Subconjunto: {subset_name} ({len(cols)} features) ---")
        processed = preprocessor.split_and_scale(df, cols)
        rows, fitted_models, preds, probs = train_eval_subset(
            processed["X_train"], processed["y_train"],
            processed["X_test"], processed["y_test"],
            subset_name
        )
        all_rows.extend(rows)
        all_predictions[subset_name] = preds
        all_probabilities[subset_name] = probs
        all_y_test[subset_name] = processed["y_test"].values
        all_fitted_models[subset_name] = fitted_models
        all_feature_names[subset_name] = cols

    df_results = pd.DataFrame(all_rows)
    ablation_path = os.path.join(OUTPUT_DIR, "ablation_results.csv")
    metrics_path = os.path.join(OUTPUT_DIR, "metrics_summary.csv")
    df_results.to_csv(ablation_path, index=False)
    df_results.to_csv(metrics_path, index=False)  # mismo contenido, nombre familiar
    logging.info(f"Resultados guardados en: {ablation_path} y {metrics_path}")
    print("\n" + df_results.to_markdown(index=False))

    return df_results, all_predictions, all_probabilities, all_y_test, all_fitted_models, all_feature_names


# ---------------------------------------------------------------------------
# Figura 1: Ablation study (F1 por modelo x subconjunto)
# ---------------------------------------------------------------------------
def plot_ablation_study(df_results, output_path):
    plt.figure(figsize=(11, 6))
    sns.barplot(data=df_results, x="Feature_Subset", y="F1_Score", hue="Model", palette="viridis")
    plt.title("Estudio de Ablación (RQ1): Impacto de las Capas de Información en F1-Score",
              fontsize=13, fontweight="bold")
    plt.xlabel("Subconjunto de Características")
    plt.ylabel("F1-Score")
    plt.ylim(0.85, 1.001)
    plt.legend(title="Modelo", bbox_to_anchor=(1.02, 1), loc="upper left")
    plt.xticks(rotation=15)
    plt.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close()
    logging.info(f"Guardado: {output_path}")


# ---------------------------------------------------------------------------
# Figura 2: matrices de confusión de los 4 modelos en el subconjunto principal
# ---------------------------------------------------------------------------
def plot_confusion_matrices_grid(all_predictions, all_y_test, subset_name, output_path):
    y_test = all_y_test[subset_name]
    preds = all_predictions[subset_name]

    fig, axes = plt.subplots(2, 2, figsize=(11, 10))
    axes = axes.reshape(-1)
    for i, (model_name, y_pred) in enumerate(preds.items()):
        from sklearn.metrics import confusion_matrix
        cm = confusion_matrix(y_test, y_pred)
        sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", ax=axes[i],
                    xticklabels=["Legítimo (0)", "Phishing (1)"],
                    yticklabels=["Legítimo (0)", "Phishing (1)"])
        axes[i].set_title(model_name, fontsize=12, fontweight="bold")
        axes[i].set_xlabel("Predicción")
        axes[i].set_ylabel("Valor Real")

    fig.suptitle(f"Matrices de Confusión -- {subset_name}", fontsize=14, fontweight="bold")
    plt.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close()
    logging.info(f"Guardado: {output_path}")


# ---------------------------------------------------------------------------
# Figura 3: curvas ROC de los 4 modelos en el subconjunto principal
# ---------------------------------------------------------------------------
def plot_roc_curves(all_probabilities, all_y_test, subset_name, output_path):
    y_test = all_y_test[subset_name]
    probs = all_probabilities[subset_name]

    plt.figure(figsize=(7, 6))
    for model_name, y_prob in probs.items():
        fpr, tpr, _ = roc_curve(y_test, y_prob)
        roc_auc = auc(fpr, tpr)
        plt.plot(fpr, tpr, label=f"{model_name} (AUC = {roc_auc:.4f})", linewidth=2)

    plt.plot([0, 1], [0, 1], "k--", linewidth=1, label="Azar (AUC = 0.5)")
    plt.xlabel("Tasa de Falsos Positivos (FPR)")
    plt.ylabel("Tasa de Verdaderos Positivos (TPR)")
    plt.title(f"Curvas ROC -- {subset_name}", fontsize=13, fontweight="bold")
    plt.legend(loc="lower right", fontsize=9)
    plt.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close()
    logging.info(f"Guardado: {output_path}")


# ---------------------------------------------------------------------------
# Figura 4: importancia de features (usa Random Forest del subconjunto principal)
# ---------------------------------------------------------------------------
def plot_feature_importance(fitted_models, feature_names, subset_name,
                             url_cols, html_cols, whois_cols, output_path, csv_path):
    rf_model = fitted_models[subset_name].get("Random Forest")
    if rf_model is None or not hasattr(rf_model, "feature_importances_"):
        logging.warning("No se encontró Random Forest con feature_importances_; se omite esta figura.")
        return

    cols = feature_names[subset_name]
    importances = rf_model.feature_importances_
    df_imp = pd.DataFrame({"Feature": cols, "Importance": importances}).sort_values(
        "Importance", ascending=False)

    def assign_group(f):
        if f in url_cols:
            return "URL"
        elif f in html_cols:
            return "HTML"
        elif f in whois_cols:
            return "WHOIS/Domain"
        return "Other"

    df_imp["Group"] = df_imp["Feature"].apply(assign_group)
    df_imp.to_csv(csv_path, index=False)
    logging.info(f"Guardado: {csv_path}")

    group_summary = df_imp.groupby("Group")["Importance"].sum().reset_index()
    group_summary = group_summary.sort_values("Importance", ascending=False)

    fig, axes = plt.subplots(1, 2, figsize=(16, 6))
    sns.barplot(data=df_imp.head(15), x="Importance", y="Feature", hue="Group",
                dodge=False, palette="Set2", ax=axes[0])
    axes[0].set_title(f"Top 15 Características ({subset_name})", fontsize=12, fontweight="bold")
    axes[0].set_xlabel("Importancia Relativa")

    sns.barplot(data=group_summary, x="Group", y="Importance", palette="Set1", ax=axes[1])
    axes[1].set_title("Contribución Acumulada por Capa de Información", fontsize=12, fontweight="bold")
    axes[1].set_xlabel("Capa de Información")
    axes[1].set_ylabel("Suma de Importancia")

    plt.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close()
    logging.info(f"Guardado: {output_path}")


# ---------------------------------------------------------------------------
# Paso 3: McNemar
# ---------------------------------------------------------------------------
def mcnemar_rq1(all_predictions, all_y_test, model_name="Stacking Ensemble",
                 subset_a="URL_only", subset_b="Hybrid_All_sin_leakage"):
    logging.info(f"=== PASO 3: Prueba de McNemar ({subset_a} vs {subset_b}, modelo={model_name}) ===")

    y_test_a = all_y_test[subset_a]
    y_test_b = all_y_test[subset_b]
    if len(y_test_a) != len(y_test_b):
        logging.warning("Tamaños de test distintos entre subconjuntos; se omite McNemar.")
        return

    pred_a = all_predictions[subset_a][model_name]
    pred_b = all_predictions[subset_b][model_name]
    y_true = y_test_a

    correct_a = (pred_a == y_true)
    correct_b = (pred_b == y_true)

    both_correct = int(np.sum(correct_a & correct_b))
    only_a = int(np.sum(correct_a & ~correct_b))
    only_b = int(np.sum(~correct_a & correct_b))
    both_wrong = int(np.sum(~correct_a & ~correct_b))

    table = [[both_correct, only_a], [only_b, both_wrong]]
    result = mcnemar(table, exact=False, correction=True)

    summary = (
        f"McNemar's test -- {model_name}: {subset_a} vs {subset_b}\n"
        f"Tabla de contingencia: {table}\n"
        f"Estadistico: {result.statistic:.4f}\n"
        f"p-valor: {result.pvalue:.6f}\n"
        f"Significativo al 5%: {'SI' if result.pvalue < 0.05 else 'NO'}\n"
    )
    print(summary)
    out_path = os.path.join(OUTPUT_DIR, "rq1_mcnemar_test.txt")
    with open(out_path, "w") as f:
        f.write(summary)
    logging.info(f"Guardado: {out_path}")


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    loader = PhiUSIILDataLoader(dataset_path=DATASET_PATH)
    df = loader.load_data()

    plot_class_distribution(df)

    df_leak = leakage_audit(df, loader.feature_cols)
    confirmed_leaky = sorted(set(
        df_leak[df_leak["Suspicious"]]["Feature"].tolist() + SUSPECTED_LEAKY_FEATURES
    ) & set(loader.feature_cols))
    logging.info(f"Columnas excluidas en Hybrid_All_sin_leakage: {confirmed_leaky}")

    subsets_base = loader.get_feature_subsets()
    subsets = dict(subsets_base)
    subsets["Hybrid_All_sin_leakage"] = [c for c in subsets_base["Hybrid_All"] if c not in confirmed_leaky]

    (df_results, all_predictions, all_probabilities,
     all_y_test, all_fitted_models, all_feature_names) = run_ablation(df, subsets)

    plot_ablation_study(df_results, os.path.join(OUTPUT_DIR, "ablation_study.png"))
    plot_confusion_matrices_grid(all_predictions, all_y_test, MAIN_SUBSET_FOR_FIGURES,
                                  os.path.join(OUTPUT_DIR, "confusion_matrices_hybrid.png"))
    plot_roc_curves(all_probabilities, all_y_test, MAIN_SUBSET_FOR_FIGURES,
                     os.path.join(OUTPUT_DIR, "roc_curves_hybrid.png"))
    plot_feature_importance(all_fitted_models, all_feature_names, MAIN_SUBSET_FOR_FIGURES,
                             loader.url_cols, loader.html_cols, loader.whois_cols,
                             os.path.join(OUTPUT_DIR, "feature_importance_analysis.png"),
                             os.path.join(OUTPUT_DIR, "feature_importances.csv"))

    mcnemar_rq1(all_predictions, all_y_test, model_name="Stacking Ensemble",
                subset_a="URL_only", subset_b=MAIN_SUBSET_FOR_FIGURES)

    logging.info("=== EXPERIMENTO Y FIGURAS COMPLETOS ===")
    logging.info(f"Revisa la carpeta {OUTPUT_DIR} -- todos los .png y .csv están listos para el paper.")


if __name__ == "__main__":
    main()
