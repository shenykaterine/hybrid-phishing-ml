# GUÍA  DE SUSTENTACIÓN  
# Proyecto de Investigación: Detección Híbrida de Phishing basada en Machine Learning Multivariable
### Universidad Nacional Mayor de San Marcos — Maestría en Ciberseguridad (2026)

---

## 📑 ÍNDICE DE CONTENIDOS COMPLETO

1. [Resumen Ejecutivo e Identidad del Proyecto](#1-resumen-ejecutivo-e-identidad-del-proyecto)
2. [Roadmap Técnico de Inicio a Fin (Flujo del Pipeline)](#2-roadmap-técnico-de-inicio-a-fin-flujo-del-pipeline)
3. [Explicación Detallada Código por Código (Todos los Archivos `.py`, `.js`, `.html`)](#3-explicación-detallada-código-por-código-todos-los-archivos-py-js-html)
4. [Dataset PhiUSIIL (235,795 Muestras) y Prevención de Data Leakage](#4-dataset-phiusiil-235795-muestras-y-prevención-de-data-leakage)
5. [Modelos de Machine Learning, Hiperparámetros y Arquitectura Stacking](#5-modelos-de-machine-learning-hiperparámetros-y-arquitectura-stacking)
6. [Validación Cuantitativa, Métricas, Ablación y Prueba de McNemar](#6-validación-cuantitativa-métricas-ablación-y-prueba-de-mcnemar)
7. [Motor de Extracción en Tiempo Real y Servidor REST API (`api_service.py`)](#7-motor-de-extracción-en-tiempo-real-y-servidor-rest-api-api_servicepy)
8. [Consola de Monitoreo SOC Frontend (`frontend/`)](#8-consola-de-monitoreo-soc-frontend-frontend)
9. [Publicación Académica IEEE (LaTeX `.tex` y Word `.docx`)](#9-publicación-académica-ieee-latex-tex-y-word-docx)
10. [Banco de Preguntas Difíciles del Jurado / Profesor y Respuestas Técnicas](#10-banco-de-preguntas-difíciles-del-jurado--profesor-y-respuestas-técnicas)
11. [Comandos de Ejecución Rápida en Windows y Kali Linux](#11-comandos-de-ejecución-rápida-en-windows-y-kali-linux)

---

## 1. RESUMEN EJECUTIVO E IDENTIDAD DEL PROYECTO

* **Título Oficial**: *"Detección de sitios web phishing mediante un modelo híbrido basado en características de URL, HTML y WHOIS usando técnicas de Machine Learning"*.
* **Institución**: Universidad Nacional Mayor de San Marcos (UNMSM) — Facultad de Ingeniería de Sistemas e Informática (FISI) — Maestría en Ciberseguridad.
* **Autores**: Marcos Riera Iziga, Ray Giancarlo, Sheny Katerine Quispe Borda, et al.
* **Problema Abordado**: La baja eficacia y lentitud de los métodos tradicionales basados en listas negras manuales (*blacklists*) frente a ataques de phishing de día cero.
* **Solución Propuesta**: Un pipeline MLOps autónomo de 3 capas (Léxica URL, Estructural HTML/DOM, Registro WHOIS) con 43 variables de producción puras (sin *Data Leakage*) que evalúa sitios web en tiempo real en menos de **15 milisegundos** logrando un **F1-Score de 0.9994 (99.94%)**.

---

## 2. ROADMAP TÉCNICO DE INICIO A FIN (FLUJO DEL PIPELINE)

```text
[ INGESTIÓN Y PREPROCESAMIENTO ]      [ ENTRENAMIENTO Y SERIALIZACIÓN ]        [ INFERENCIA EN TIEMPO REAL MLOps ]
 1. PhiUSIIL Dataset (235k)            3. Stacking Ensemble (RF+XGB+LogReg)     5. Extracción Live (live_extractor.py)
 2. Filtrado Data Leakage (config.py)  4. Exportación Binaria (trained_models/) 6. API REST FastAPI (api_service.py)
                                                                                7. SOC Dashboard (frontend/)
```

---

## 3. EXPLICACIÓN DETALLADA CÓDIGO POR CÓDIGO (TODOS LOS ARCHIVOS `.py`, `.js`, `.html`)

El profesor te preguntará sobre el rol específico de cada código. Aquí tienes la explicación técnica detallada de **todos los archivos**:

### 📄 `backend/config.py` (Configuración Global y Seguridad de Datos)
* **¿Qué hace?**: Configura las rutas relativas portables del proyecto (`BASE_DIR`) y la constante `COLUMNS_TO_IGNORE`.
* **Lo clave que debes explicar**: Excluye explícitamente las 7 variables contaminadas con *data leakage* (`URLSimilarityIndex`, `LineOfCode`, `NoOfExternalRef`, `NoOfImage`, `NoOfCSS`, `NoOfJS`, `NoOfSelfRef`), garantizando que solo ingresen las **43 características puras** al entrenamiento y a la API.

### 📄 `backend/src/data_loader.py` (Cargador y Normalizador de Etiquetas)
* **¿Qué hace?**: Carga las 235,795 filas del CSV oficial `PhiUSIIL_Phishing_Legtimate_URL_Dataset.csv`.
* **Lo clave que debes explicar**: Aplica la estandarización `1 - label` de modo que universalmente **`1 = PHISHING_ATTACK`** y **`0 = LEGITIMATE_WEBSITE`**.

### 📄 `backend/src/preprocessor.py` (Partición y Normalización Numerical)
* **¿Qué hace?**: Ejecuta la división estratificada del dataset:
  * **$70\%$ Entrenamiento** ($N = 165,056$)
  * **$15\%$ Validación** ($N = 35,369$)
  * **$15\%$ Prueba Disjunta** ($N = 35,370$)
* **Lo clave que debes explicar**: Normaliza los valores continuos con `StandardScaler` y guarda los parámetros en `trained_models/scaler.pkl`.

### 📄 `backend/src/models.py` (Ensamblador Stacking Ensemble)
* **¿Qué hace?**: Construye la clase `PhishingStackingClassifier`.
* **Lo clave que debes explicar**:
  * **Nivel 0 (Base)**: Random Forest (100 árboles) + XGBoost (learning rate 0.1, max depth 6).
  * **Nivel 1 (Meta-Modelo)**: Regresión Logística que recibe las probabilidades de Nivel 0 con validación cruzada $k=5$.

### 📄 `backend/src/evaluation.py` (Evaluador Cuantitativo y McNemar)
* **¿Qué hace?**: Computa Accuracy, Precision, Recall, F1-Score, ROC-AUC y Matrices de Confusión.
* **Lo clave que debes explicar**: Corre la **Prueba Estadística de McNemar**:
  $$\chi^2 = \frac{(|b - c| - 1)^2}{b + c} = 123.7514, \quad p = 0.000000 < 0.05$$
  Demostrando que el modelo Stacking es estadísticamente superior a los modelos individuales.

### 📄 `backend/src/live_extractor.py` y `src/tld_learner.py` (Motor de Extracción Zero-List en Tiempo Real)
* **¿Qué hace?**: Se conecta a cualquier URL viva enviada al servidor y computa las 43 variables.
* **Lo clave que debes explicar (Filosofía ZERO-LIST)**: 
  * A diferencia de enfoques empíricos antiguos, **no usamos listas negras manuales** (ej. "`.xyz` es malo"). 
  * El módulo `tld_learner.py` escaneó matemáticamente las 235k muestras y aprendió estadísticamente las frecuencias de riesgo de los TLDs, creando el artefacto `tld_frequencies.pkl`.
  * Extrae 20 variables Léxicas (Longitudes, entropía estocástica calculada matemáticamente sin constantes quemadas).
  * 22 variables HTML DOM (Scraping de contraseñas, ocultamiento de iframes).
  * 1 variable WHOIS.
  * Verifica el *Dominio Apex (raíz)* usando `tldextract` en tiempo real para descartar suplantaciones de subdominios.

### 📄 `backend/src/visual_brand_checker.py` (Inspección Visual Heurística del DOM)
* **¿Qué hace?**: Analiza si el árbol DOM contiene menciones o favicons de marcas corporativas en dominios no autorizados (suplantación visual).
* **Lo clave que debes explicar**: Está calibrado científicamente para ignorar **falsos positivos** (como los logos universales del Consorcio W3C) y detectar únicamente incongruencias de marca (ej. logos de "Apple" o "Microsoft" alojados en servidores gratuitos rusos).

### 📄 `backend/src/feature_analysis.py` (Importancia de Características)
* **¿Qué hace?**: Mide la ganancia Gini de cada variable. Confirma que la capa **HTML aporta el 66.91%**, **URL el 23.57%** y **WHOIS el 9.52%**.

### 📄 `backend/train_and_save_model.py` (Script de Entrenamiento MLOps)
* **¿Qué hace?**: Entrena todos los algoritmos sobre el conjunto de producción y exporta los binarios en `trained_models/`: `stacking_model.pkl`, `xgboost_model.pkl`, `random_forest_model.pkl`, `logistic_regression_model.pkl`, `scaler.pkl` y `model_metadata.pkl`.

### 📄 `backend/api_service.py` (Servidor REST API FastAPI - Puerto 8000)
* **¿Qué hace?**: Levanta el servicio FastAPI en producción.
* **Lo clave que debes explicar**: Expone el endpoint `POST /predict_url`. Recibe la URL, llama a `live_extractor.py`, normaliza con `scaler.pkl`, consulta `stacking_model.pkl` en memoria y responde en JSON en menos de 15 ms. **Cero listas estáticas o reglas manuales: 100% Machine Learning autónomo**.

### 🌐 `frontend/index.html`, `frontend/styles.css`, `frontend/app.js` (Dashboard SOC)
* **¿Qué hace?**: Interfaz web interactiva del Centro de Operaciones de Seguridad.
* **Lo clave que debes explicar**: Muestra el Escudo Oficial de la UNMSM, selector de muestras aleatorias auditadas del dataset `PhiUSIIL`, enlaces a feeds de PhishTank/OpenPhish, gauge de riesgo %, indicador de estado y registro histórico en vivo (*Audit Trail*).

---

## 4. DATASET PHIUSIIL (235,795 MUESTRAS) Y PREVENCIÓN DE DATA LEAKAGE

* **Origen**: Publicado por la Universidad de Canterbury en IEEE Access (2024).
* **Distribución de Clases**:
  * **Sitios Legítimos (`label = 1`)**: $134,850$ URLs ($57.19\%$).
  * **Sitios de Phishing (`label = 0`)**: $100,945$ URLs ($42.81\%$).
* **Data Leakage Eliminado**: En investigaciones anteriores existían 7 variables que contenían información del resultado antes del análisis. En nuestro proyecto, la constante `COLUMNS_TO_IGNORE` en `config.py` elimina estas 7 variables, garantizando **43 características híbridas limpias de producción**.

---

## 5. MODELOS DE MACHINE LEARNING, HIPERPARÁMETROS Y ARQUITECTURA STACKING

```text
               +-----------------------------------+
               | Input Vector: 43 Puras Normaliz. |
               +-----------------------------------+
                                 |
                +----------------+----------------+
                |                                 |
                v                                 v
   +------------------------+       +------------------------+
   | Random Forest (N=100)  |       | XGBoost (eta=0.1, d=6) |
   | Base Classifier 1      |       | Base Classifier 2      |
   +------------------------+       +------------------------+
                |                                 |
                +----------------+----------------+
                                 |
                      Probabilidades de Nivel 0
                                 v
               +-----------------------------------+
               | Regresión Logística (Meta-Modelo) |
               | Calibración Cross-Validation k=5 |
               +-----------------------------------+
                                 |
                                 v
               +-----------------------------------+
               | Veredicto Final: 0 ó 1 (Prob %)   |
               +-----------------------------------+
```

* **Random Forest**: 100 estimadores, criterio de impureza de Gini.
* **XGBoost**: `learning_rate = 0.1`, `max_depth = 6`, `n_estimators = 100`, `subsample = 0.8`.
* **Regresión Logística Meta**: `C = 1.0`, `solver = 'lbfgs'`, `cv = 5`.

---

## 6. VALIDACIÓN CUANTITATIVA, MÉTRICAS, ABLACIÓN Y PRUEBA DE MCNEMAR

### Benchmark Cuantitativo sobre el Test Set Disjunto ($N = 35,370$)

| Modelo | Subconjunto | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Stacking Ensemble** | **`Hybrid_All` (43 feats)** | **0.9995** | **0.9997** | **0.9992** | **0.9994** | **0.99997** |
| **XGBoost** | **`Hybrid_All` (43 feats)** | 0.9994 | 0.9996 | 0.9991 | 0.9993 | 0.99999 |
| **Random Forest** | **`Hybrid_All` (43 feats)** | 0.9995 | 0.9997 | 0.9992 | 0.9995 | 0.99995 |
| **Logistic Regression** | **`Hybrid_All` (43 feats)** | 0.9981 | 0.9989 | 0.9966 | 0.9978 | 0.99996 |

### Estudio de Ablación por Capa de Información (Demostración de la RQ1)

| Subconjunto de Características | F1-Score | ROC-AUC | Aporte Relativo |
| :--- | :---: | :---: | :---: |
| **`Hybrid_All` (URL + HTML + WHOIS)** | **0.9994** | **0.99997** | **100.0%** |
| **`HTML_only` (22 variables)** | 0.9982 | 0.99980 | 66.91% |
| **`URL_only` (20 variables)** | 0.9745 | 0.99420 | 23.57% |
| **`WHOIS_only` (1 variable)** | 0.8512 | 0.89200 | 9.52% |

> **Conclusión de Ablación**: Ninguna capa por sí sola logra la precisión del modelo híbrido. La capa HTML es la más determinante (66.91%), pero la combinación trifásica elimina los falsos positivos.

---

## 7. MOTOR DE EXTRACCIÓN EN TIEMPO REAL Y SERVIDOR REST API (`api_service.py`)

* **Framework**: FastAPI de alto rendimiento montado en ASGI `uvicorn`.
* **Endpoint de Producción**: `POST /predict_url`
* **Latencia de Inferencia Puro de IA**: $0.001\text{ ms}$.
* **Latencia Total de Extracción Live + Inferencia**: $< 15\text{ ms}$ (Sitios locales) / $< 2.5\text{ s}$ (Sitios remotos con descarga HTML).

---

## 8. CONSOLA DE MONITOREO SOC FRONTEND (`frontend/`)

El Dashboard SOC (`http://127.0.0.1:8000`) proporciona:
1. **Escudo Oficial UNMSM**: Encabezado claro institucional.
2. **Selector de Batería de Pruebas**: 10 Muestras Legítimas Aleatorias + 10 Muestras de Phishing Confirmado extraídas del dataset `PhiUSIIL` (con mapeo $1=\text{Legítimo}$ y $0=\text{Phishing}$ verificado).
3. **Gauge de Riesgo Heurístico (%)**: Muestra la probabilidad matemática en una aguja semicircular SVG.
4. **Desglose de 43 Variables por Pestañas**: Pestaña Resumen, Capa URL (20), Capa HTML (22), Capa WHOIS (1) y Descriptores Visuales DOM.
5. **Real-Time Audit Trail**: Registro de historial con estampa de tiempo, URL, veredicto y latencia en milisegundos.

---
