# 📖 DICCIONARIO DE ARCHIVOS (Guía de Bolsillo para la Sustentación)
**Proyecto**: Detección Autónoma de Phishing Mediante Machine Learning Multivariable y Plataforma SOC en Tiempo Real.

> [!TIP]
> **La Regla de Oro de la Sustentación:** "Se expone la Arquitectura, no la Carpintería".
> No gasten tiempo de exposición explicando archivos secundarios que solo cargan datos o pintan colores. Concéntrense en la Inteligencia Artificial. Usen este diccionario como **"Escudo de Defensa"** por si un jurado señala un archivo que no expusieron y pregunta: *"¿Para qué sirve eso?"*.

---

## ⭐️ 1. LOS ARCHIVOS CORE (Los que SÍ van en la exposición)
*Estos son los archivos estrella del proyecto. Contienen toda la lógica matemática y científica.*

* **`backend/config.py`**: El escudo del proyecto. Aquí definimos las variables y solucionamos matemáticamente la Fuga de Datos (Data Leakage) para que el modelo no haga "trampa".
* **`backend/train_and_save_model.py`**: El script maestro. Lee el dataset y entrena a la Inteligencia Artificial, empaquetando su "Cerebro" en archivos `.pkl`.
* **`backend/run_leakage_and_ablation_experiment.py`**: El script científico. Es el responsable de validar estadísticamente el modelo y generar todas las imágenes `.png` (Curvas ROC, McNemar, Matrices) que van en la tesis.
* **`backend/api_service.py`**: El servidor de producción FastAPI que carga el modelo en memoria RAM para hacer inferencias ultrarrápidas.
* **`backend/src/live_extractor.py`**: El motor híbrido. Es el código que viaja a internet en tiempo real para raspar y calcular las 43 variables de cualquier web viva.
* **`backend/src/models.py`**: Donde está declarada la arquitectura central de Aprendizaje Automático (*Stacking Ensemble*: Random Forest + XGBoost + Logistic Regression).
* **`backend/src/preprocessor.py`**: Donde estandarizamos y limpiamos los datos (Partición 70/15/15 y `StandardScaler`).
* **`backend/src/visual_brand_checker.py`**: El algoritmo heurístico que busca engaños visuales y suplantación de marcas (ej. logos falsos de Apple o Microsoft en el código fuente).

---

## 🛠️ 2. LOS ARCHIVOS DE "CARPINTERÍA" (No se exponen, uso interno)
*Son archivos "ayudantes" (Helpers). Solo hacen tareas repetitivas para mantener el código principal limpio. Menciónenlos solo si el jurado pregunta por ellos directamente.*

* **`backend/src/data_loader.py`**: Solo tiene una función básica de la librería `pandas` que sirve para abrir el archivo `.csv` gigante y cargarlo en la memoria de la computadora.
* **`backend/src/evaluation.py`**: Un archivo secundario que guarda las fórmulas matemáticas (Precision, Recall, F1-Score) para no ensuciar el código principal.
* **`backend/src/feature_analysis.py`**: Un archivo auxiliar que contiene instrucciones de colores y coordenadas de `matplotlib` para poder dibujar las gráficas limpiamente.

---

## 🎨 3. LA CARPETA FRONTEND (La Interfaz Web)
*El jurado de ingeniería suele enfocarse en el backend y la IA, pero si preguntan por la plataforma web, aquí tienen la respuesta.*

* **`frontend/index.html`**: El esqueleto visual y la estructura de bloques del Dashboard del Centro de Operaciones de Seguridad (SOC).
* **`frontend/styles.css`**: Contiene la paleta de colores profesionales, el modo oscuro, y los diseños de las alertas críticas de amenaza.
* **`frontend/app.js`**: El "puente". Es el código que toma la URL que el usuario escribe, se la envía silenciosamente al `api_service.py` y luego pinta las barras de porcentaje en la pantalla de acuerdo al veredicto de la IA.

---

## 🗑️ 4. ARCHIVOS LEGACY Y SCRIPTS MENORES (Ignorar por completo)
*Archivos residuales o de uso exclusivo del desarrollador.*

* **`archive_legacy/`**: Códigos viejos y obsoletos de cuando el proyecto aún usaba listas como PhishTank (antes de migrar a la arquitectura Zero-List actual). No influyen en la plataforma actual.
* **`documentation/scripts/`**: Scripts utilitarios creados únicamente para automatizar la generación de documentos (Word y LaTeX). No forman parte del producto de Inteligencia Artificial que audita URLs en vivo.
* **`trained_models/`**: Esta no es una carpeta de código, sino de "Binarios". Aquí reside el cerebro compilado (`.pkl`) y matemáticamente sellado de la Inteligencia Artificial.