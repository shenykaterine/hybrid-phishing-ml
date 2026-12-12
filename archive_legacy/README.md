# REGISTRO Y ARCHIVO DE SCRIPTS SECUNDARIOS E HISTÓRICOS (LEGACY)
## Proyecto de Investigación: Detección Híbrida de Phishing basada en Machine Learning — UNMSM (2026)

---

### 📋 NOTA DE ORGANIZACIÓN DEL PROYECTO

Los scripts ubicados en esta carpeta corresponden a utilidades auxiliares de un solo uso, conversores históricos y pruebas de concepto secundarias que fueron utilizadas durante las etapas de prueba.

Para mantener la carpeta de producción **`backend/`** 100% limpia, profesional y libre de archivos temporales, estos scripts fueron movidos a `archive_legacy/`.

---

### 📂 ÍNDICE DE ARCHIVOS ARCHIVADOS EN `archive_legacy/`:

1. **`generate_ieee_latex_document.py`**:
   * *Descripción*: Generador inicial de código LaTeX monolítico.
   * *Motivo de Archivado*: Reemplazado por el script modular estilo profesor `backend/build_clean_latex_paper.py`.

2. **`generate_system_architecture_diagram.py`**:
   * *Descripción*: Generador individual de la Figura 1.
   * *Motivo de Archivado*: Integrado directamente en el pipeline de evaluación `run_leakage_and_ablation_experiment.py`.

3. **`create_perfect_phiusiil_txt.py`**:
   * *Descripción*: Script que dio formato al archivo `data_and_results/all_phiusiil_urls.txt`.
   * *Motivo de Archivado*: Tarea de formateo completada.

4. **`create_separated_url_files.py`**:
   * *Descripción*: Script exportador de archivos TXT y CSV separados por Phishing y Legítimo.
   * *Motivo de Archivado*: Archivos de datos generados y disponibles en `data_and_results/`.

5. **`dump_and_sample_phiusiil.py`**:
   * *Descripción*: Muestreador inicial del dataset.
   * *Motivo de Archivado*: Tarea completada.

6. **`fix_phiusiil_mapping.py`**:
   * *Descripción*: Validador y corrector de las etiquetas `label = 0` (Phishing) y `label = 1` (Legítimo).
   * *Motivo de Archivado*: Mapeo verificado y corregido en el backend.

7. **`build_phiusiil_frontend.py`**:
   * *Descripción*: Generador auxiliar del selector HTML del frontend.
   * *Motivo de Archivado*: Tarea completada en `frontend/index.html`.

8. **`format_urls.py`**:
   * *Descripción*: Formateador de texto para opciones desplegables.
   * *Motivo de Archivado*: Tarea completada.

---

### 🟢 SCRIPTS CORE DE PRODUCCIÓN (PERMANECEN EN `backend/`):

* **`api_service.py`**: Servidor REST API en producción con FastAPI (Puerto 8000).
* **`config.py`**: Configuración global de rutas y exclusión de 7 variables contaminadas.
* **`train_and_save_model.py`**: Entrenamiento offline MLOps y exportación de modelos `.pkl`.
* **`build_clean_latex_paper.py`**: Generador modular Python del Paper IEEE (Plantilla del profesor).
* **`build_synopsis_pure_ieee_paper.py`**: Generador del documento entregable Word (`.docx`).
* **`run_leakage_and_ablation_experiment.py`**: Experimento de Ablación y Prueba McNemar.
* **`verify_images_now.py`**: Verificador de figuras 300 DPI y tablas de métricas.
* **`src/`**: Módulos core de abstracción (`data_loader.py`, `preprocessor.py`, `models.py`, `evaluation.py`, `live_extractor.py`, `visual_brand_checker.py`, `feature_analysis.py`).
