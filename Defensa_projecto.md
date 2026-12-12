# 🛡️ DEFENSA DE LOS ARCHIVOS CORE (Guion de Sustentación)
**Proyecto**: Detección Autónoma de Phishing Mediante Machine Learning Multivariable y Plataforma SOC en Tiempo Real.

> [!IMPORTANT]
> **Instrucciones para el Equipo:**  
> Para defender los 8 Archivos Core con el máximo rigor académico y nivel de ingeniería, no deben leer el código línea por línea. El jurado de tesis de maestría quiere escuchar la **estrategia matemática y arquitectónica** detrás de cada archivo. 
> 
> Escojan quién expone qué archivo, miren al jurado a los ojos y usen estos argumentos exactos. Un ingeniero de alto nivel domina la teoría y explica *por qué* lo programó, no *cómo* lo tipeó.

---

### 🛡️ 1. `backend/config.py` (La Integridad de los Datos)
**Cómo sustentarlo frente al jurado:**
> "Señores del jurado, todo modelo de Machine Learning es tan bueno como sus datos. En nuestra investigación con el dataset PhiUSIIL, descubrimos un problema de **Data Leakage (Fuga de Datos)**. Si dejábamos variables como *'Líneas de Código'*, el modelo podía acertar haciendo trampa. 
> Por ello, en el archivo `config.py` definimos estrictamente la constante `COLUMNS_TO_IGNORE`. Allí censuramos 7 características sesgadas y delimitamos el entrenamiento a **43 variables híbridas puras**. Este archivo es nuestro seguro de vida estadístico, garantizando que el modelo aprenda la verdadera morfología de un ataque y no características circunstanciales."

### 🧠 2. `backend/src/models.py` (La Arquitectura Matemática)
**Cómo sustentarlo frente al jurado:**
> "En el archivo `models.py` es donde materializamos la Inteligencia Artificial. No usamos un algoritmo básico. Diseñamos un **Stacking Ensemble**. 
> Para construirlo, declaramos una base con **Random Forest** (que por su naturaleza de árboles de decisión es excelente diseccionando la jerarquía de un HTML) y **XGBoost** (altamente preciso para penalizar patrones anómalos en la URL). Las probabilidades que arrojan ambos algoritmos no se promedian; pasan a un meta-clasificador final de **Regresión Logística**. Esta triangulación algorítmica es lo que nos permite rozar el 100% de precisión sin sufrir de sobreajuste."

### 🧹 3. `backend/src/preprocessor.py` (El Rigor Estadístico)
**Cómo sustentarlo frente al jurado:**
> "Antes de que la IA pueda aprender, los datos deben estar matemáticamente neutralizados. Nuestro archivo `preprocessor.py` hace dos cosas críticas. Primero, usa `StandardScaler` para que todas las 43 variables tengan una media de 0 y varianza de 1, evitando que características con números grandes dominen a las de números pequeños. Segundo, aplica la partición científica estricta: reservando un **15% de datos (35,370 sitios) que la IA jamás ve durante el entrenamiento**, dejándolos bajo llave para la validación final."

### ⚙️ 4. `backend/train_and_save_model.py` (El Aprendizaje MLOps)
**Cómo sustentarlo frente al jurado:**
> "Este archivo representa el inicio de nuestro pipeline MLOps. El script `train_and_save_model.py` es el orquestador que invoca al preprocesador y a los modelos, y los entrena con las 235,000 muestras. Pero su aporte real a nivel de ingeniería es que, al terminar, **serializa el conocimiento adquirido en la memoria y lo empaqueta en binarios (.pkl)**. Gracias a esto, logramos desacoplar el entrenamiento (que es lento y pesado) de la inferencia (que debe ser instantánea)."

### 🌐 5. `backend/src/live_extractor.py` (El Motor Zero-List en Tiempo Real)
**Cómo sustentarlo frente al jurado:**
> "Este es el núcleo de nuestra propuesta para un Centro de Operaciones de Seguridad (SOC). El archivo `live_extractor.py` rompe con los antivirus tradicionales basados en listas negras. Cuando recibe una URL sospechosa, este código viaja a internet en vivo, descarga el documento DOM, y calcula matemáticamente la entropía, la longitud estructural y las 43 variables necesarias en tan solo 2 segundos. Transforma un sitio web vivo en un vector matemático puro, adaptándose a ataques de Día Cero sin intervención humana."

### 👁️ 6. `backend/src/visual_brand_checker.py` (La Heurística Visual)
**Cómo sustentarlo frente al jurado:**
> "Para complementar el modelo estocástico, en el archivo `visual_brand_checker.py` implementamos una heurística de suplantación visual. Este código audita los metadatos y enlaces internos del sitio buscando tokens reservados (como Microsoft o Apple) alojados en dominios no autorizados. Está calibrado científicamente para ignorar logos universales, pero dispara una anomalía si el atacante intenta clonar la interfaz de una marca registrada para engañar al usuario."

### 📊 7. `backend/run_leakage_and_ablation_experiment.py` (La Evidencia Científica)
**Cómo sustentarlo frente al jurado:**
> "Para sustentar esta tesis, no bastaba con decir que el modelo funciona; debíamos probarlo. Este script ejecuta nuestra validación científica. Primero, ejecuta el **Estudio de Ablación**, donde le apagamos los "sentidos" a la IA (ej. quitándole la capa HTML) para demostrar empíricamente que la precisión colapsa, justificando nuestra arquitectura híbrida. Segundo, ejecuta la rigurosa **Prueba de McNemar** sobre 35,000 muestras, obteniendo un *p-valor de 0.000000*, descartando estadísticamente cualquier factor de suerte."

### 🚀 8. `backend/api_service.py` (El Despliegue Empresarial)
**Cómo sustentarlo frente al jurado:**
> "Finalmente, todo este trabajo de ciencia de datos debía convertirse en un producto utilizable. El `api_service.py` es nuestro servidor de producción escrito en **FastAPI**. Su trabajo es mantener el 'cerebro' de la IA cargado en la memoria RAM, listo para recibir llamadas del frontend. Es capaz de normalizar los datos en vivo y devolverle al SOC un veredicto probabilístico de amenaza en menos de 15 milisegundos, cumpliendo con los estándares de velocidad de la industria moderna."
