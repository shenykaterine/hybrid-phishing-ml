# 🛡️ Hybrid Phishing ML

> **Detección Autónoma de Phishing mediante Machine Learning Multivariable y Plataforma SOC en Tiempo Real**  
> *Universidad Nacional Mayor de San Marcos (UNMSM) — Maestría en Ciberseguridad (2026)*

---

## 📌 Descripción

Este proyecto implementa un sistema híbrido de detección de sitios web de phishing basado en **Machine Learning**, combinando tres capas de análisis multivariable sin Data Leakage:

* **Léxica (URL)**: 20 variables
* **Estructural (HTML / DOM)**: 22 variables
* **Registro (WHOIS / Dominio)**: 1 variable

A diferencia de los enfoques tradicionales basados en listas negras (*blacklists*), este sistema sigue una **Filosofía Zero-List**: analiza cualquier URL en vivo, extrae sus características matemáticamente y emite un veredicto en tiempo real sobre la infraestructura actual del sitio web, sin depender de bases de datos de amenazas pasadas ni reglas manuales escritas a mano.

---

## 🎯 Resultados de Evaluación

Validado sobre un conjunto de prueba disjunto de **35,370 muestras** (partición Hold-out 15%), con significancia estadística confirmada mediante la prueba de **McNemar** ($p < 0.000001$).

| Métrica | Valor |
| :--- | :--- |
| **Accuracy** | 99.95% |
| **Precision** | 99.97% |
| **Recall** | 99.92% |
| **F1-Score** | 99.94% |
| **ROC-AUC** | 99.997% |
| **Latencia de Inferencia** | < 15 ms |

---

## 🧠 Arquitectura del Modelo

El núcleo de inferencia utiliza una arquitectura **Stacking Ensemble**:

```text
Input: 43 variables normalizadas
        │
   ┌────┴────┐
   ▼         ▼
Random Forest   XGBoost
(100 árboles)   (lr=0.1, depth=6)
   └────┬────┘
        ▼
Regresión Logística (Meta-Modelo)
        ▼
Veredicto Final (0 = Legítimo, 1 = Phishing)
```

---

## 📂 Estructura del Proyecto

```text
├── backend/                 # Lógica de ML, API y extracción en tiempo real
│   ├── config.py             # Configuración y prevención de Data Leakage
│   ├── train_and_save_model.py
│   ├── run_leakage_and_ablation_experiment.py
│   ├── api_service.py        # Servidor FastAPI (endpoint /predict_url)
│   └── src/
│       ├── models.py         # Arquitectura Stacking Ensemble
│       ├── preprocessor.py   # Partición y normalización de datos
│       ├── live_extractor.py # Motor de extracción en tiempo real
│       └── visual_brand_checker.py
├── frontend/                 # Dashboard SOC (HTML, CSS, JS)
├── data/                    # Datasets y muestras aleatorias
├── trained_models/           # Modelos serializados (.pkl) y artefactos
├── visualizations/           # Gráficas y curvas de evaluación (.png)
├── documentation/            # Documentación técnica y guías
└── requirements.txt          # Dependencias de producción
```

---

## ⚙️ Instalación

```bash
git clone https://github.com/tu-organizacion/hybrid-phishing-ml.git
cd hybrid-phishing-ml
pip install -r requirements.txt
```

---

## 🚀 Uso

### 1. Entrenar el Modelo
```bash
python backend/train_and_save_model.py
```

### 2. Validar Experimentos y Generar Gráficas
```bash
python backend/run_leakage_and_ablation_experiment.py
```

### 3. Levantar la API en Producción
```bash
python backend/api_service.py
```

### 4. Consultar el Endpoint API
```bash
POST http://127.0.0.1:8000/predict_url
Content-Type: application/json

{
  "url": "https://ejemplo.com"
}
```

### 5. Dashboard SOC
Abre tu navegador en `http://127.0.0.1:8000` (con la API corriendo) para acceder al panel de monitoreo y auditoría en tiempo real.

---

## 📊 Dataset

Se utiliza el dataset científico **PhiUSIIL** (Universidad de Canterbury, publicado en IEEE Access), compuesto por **235,795 muestras** etiquetadas entre sitios legítimos y de phishing.

---

## 👥 Autores

**Equipo de Investigación en Ciberseguridad e Inteligencia Artificial**  
*Facultad de Ingeniería de Sistemas e Informática (FISI)*  
*Universidad Nacional Mayor de San Marcos (UNMSM)*

---

## 📄 Licencia

Este proyecto es de uso académico y de investigación, desarrollado como parte de la Maestría en Ciberseguridad de la UNMSM.
