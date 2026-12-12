import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import logging

class FeatureAnalyzer:
    """Módulo para análisis de importancia de características y estudio de ablación (RQ1, RQ3)."""

    @staticmethod
    def calculate_feature_importances(trained_rf_or_xgb_model, feature_names, url_cols, html_cols, whois_cols):
        """Calcula la importancia relativa de cada variable y el peso acumulado por grupo (URL, HTML, WHOIS)."""
        if not hasattr(trained_rf_or_xgb_model, "feature_importances_"):
            logging.warning("El modelo proporcionado no expone 'feature_importances_'.")
            return None, None

        importances = trained_rf_or_xgb_model.feature_importances_
        df_imp = pd.DataFrame({
            'Feature': feature_names,
            'Importance': importances
        }).sort_values(by='Importance', ascending=False)

        # Asignar grupo a cada variable
        def assign_group(f_name):
            if f_name in url_cols:
                return 'URL'
            elif f_name in html_cols:
                return 'HTML'
            elif f_name in whois_cols:
                return 'WHOIS/Domain'
            return 'Other'

        df_imp['Group'] = df_imp['Feature'].apply(assign_group)
        
        group_summary = df_imp.groupby('Group')['Importance'].agg(['sum', 'mean', 'count']).reset_index()
        group_summary.rename(columns={'sum': 'Total_Importance', 'mean': 'Mean_Importance', 'count': 'Feature_Count'}, inplace=True)
        group_summary = group_summary.sort_values(by='Total_Importance', ascending=False)

        return df_imp, group_summary

    @staticmethod
    def plot_ablation_study(df_metrics, output_path):
        """Genera un gráfico comparativo del estudio de ablación (RQ1)."""
        plt.figure(figsize=(10, 6))
        sns.barplot(
            data=df_metrics,
            x="Feature_Subset",
            y="F1_Score",
            hue="Model",
            palette="viridis"
        )
        plt.title("Estudio de Ablación (RQ1): Impacto de las Capas de Información en F1-Score", fontsize=13, fontweight='bold')
        plt.xlabel("Subconjunto de Características")
        plt.ylabel("F1-Score")
        plt.ylim(0.8, 1.0)
        plt.legend(title="Modelo", bbox_to_anchor=(1.05, 1), loc='upper left')
        plt.tight_layout()
        plt.savefig(output_path, dpi=300)
        plt.close()
        logging.info(f"Gráfico de ablación guardado en: {output_path}")

    @staticmethod
    def plot_feature_group_importance(df_imp, group_summary, output_path):
        """Genera gráficos de importancia por grupo y por top 15 variables."""
        fig, axes = plt.subplots(1, 2, figsize=(16, 6))

        # Top 15 variables
        sns.barplot(
            data=df_imp.head(15),
            x='Importance',
            y='Feature',
            hue='Group',
            dodge=False,
            palette='Set2',
            ax=axes[0]
        )
        axes[0].set_title('Top 15 Características Más Determinantes (RQ3)', fontsize=12, fontweight='bold')
        axes[0].set_xlabel('Importancia Relativa')

        # Importancia acumulada por grupo
        sns.barplot(
            data=group_summary,
            x='Group',
            y='Total_Importance',
            palette='Set1',
            ax=axes[1]
        )
        axes[1].set_title('Contribución Acumulada por Capa de Información (RQ3)', fontsize=12, fontweight='bold')
        axes[1].set_xlabel('Capa de Información')
        axes[1].set_ylabel('Suma de Importancia')
        axes[1].set_ylim(0, 1.0)

        plt.tight_layout()
        plt.savefig(output_path, dpi=300)
        plt.close()
        logging.info(f"Gráfico de importancia de características guardado en: {output_path}")
