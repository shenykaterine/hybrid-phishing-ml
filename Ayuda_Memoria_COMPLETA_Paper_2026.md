# 🏆 AYUDA MEMORIA COMPLETA DE INICIO A FIN (IEEE RESEARCH PAPER UNMSM 2026)
**Documento Origen**: `IEEE_Research_Paper_UNMSM_2026_EN.docx` / `IEEE_Research_Paper_UNMSM_2026.tex`

---

## 📌 1. DATOS GENERALES DEL PAPER
- **Título**: *Phishing Website Detection Using a Hybrid Model Based on URL, HTML, and WHOIS Features Using Machine Learning Techniques*
- **Afiliación**: Facultad de Ingeniería de Sistemas e Informática (FISI), Universidad Nacional Mayor de San Marcos (UNMSM), Lima, Perú.
- **Autores (5 Integrantes)**:
  1. Sheny Katerine Quispe Borda (Team Leader)
  2. Gustavo Segundo Ortiz
  3. Álvaro Salazar Zela
  4. Marcos Riera Iziga
  5. Juan Carlos Molina Pachas

---

## 📌 2. RESUMEN EJECUTIVO (ABSTRACT)
- **Problema**: Ataques de ingeniería social en aumento. Las listas negras reactivas (Google Safe Browsing, PhishTank) fallan ante dominios maliciosos de vida corta ($<24\text{h}$). Los modelos monofuente de URL sufren de altos falsos negativos (3,793 FN en Regresión Logística, $\text{Recall} = 74.95\%$). Los modelos de solo HTML causan alta latencia.
- **Solución**: Arquitectura híbrida MLOps que procesa **43 características puras de producción** en 3 capas (20 URL, 22 HTML, 1 WHOIS), sometida a auditoría de *Data Leakage*.
- **Dataset de Evaluación**: PhiUSIIL ($N = 235,795$ muestras; 134,850 legítimas [57.19%], 100,945 phishing [42.81%]).
- **Resultados en Test Set Disjunto ($N_{\text{test}} = 35,370$)**:
  - **Stacking Ensemble** (Random Forest + XGBoost + Meta Regresión Logística): F1-Score = **99.94%** ($0.999439$), Precision = **99.97%**, Recall = **99.92%**, Accuracy = **99.95%**. Errores: $FP = 5$, $FN = 12$.
  - **Random Forest**: F1-Score = **99.95%** (marginalmente más alto en F1, pero mayor latencia).
  - **XGBoost**: Latencia del modelo pura en RAM de solo **0.0010 ms** por muestra.
- **Estudio de Ablación**: La unificación multicapa incrementa el F1-Score en **16.38 puntos porcentuales** (ganancia relativa del $19.58\%$) respecto al baseline de URL ($83.57\% \rightarrow 99.94\%$).
- **Operatividad**: Despliegue en API REST con FastAPI para Centros de Operaciones de Seguridad (SOC).

---

## 📌 3. SECCIÓN I: INTRODUCCIÓN Y BRECHAS CIENTÍFICAS
- **El Vector del Problema**: El phishing web replica sitios bancarios/institucionales para sustraer credenciales y datos financieros.
- **Tres Brechas Científicas de la Literatura**:
  1. *Vulnerabilidad Monofuente*: URL manipulables con acortadores/subdominios; HTML vulnerable a *cloaking* y JS dinámico.
  2. *Data Leakage de Laboratorio*: Modelos entrenados con atributos sintéticos o precalculados inalcanzables en producción.
  3. *Falta de Operatividad MLOps*: Pocos trabajos entregan pipelines auditables y desplegables en tiempo real.

### ❓ Las 4 Preguntas de Investigación (Research Questions - RQs):
- **RQ1**: ¿La combinación estratégica de URL, HTML y WHOIS mejora la detección frente a solo URL?
- **RQ2**: ¿Qué algoritmo propone el mejor equilibrio entre rendimiento predictivo y costo computacional?
- **RQ3**: ¿Qué grupo de características contribuye más a la clasificación?
- **RQ4**: ¿Es viable desplegar una arquitectura interpretable y liviana en tiempo real para centros SOC?

### 🌟 Contribuciones Clave:
1. Pipeline de extracción multicapa de 43 variables puras (20 URL, 22 HTML, 1 WHOIS) sin Data Leakage.
2. Modelo Stacking Ensemble alcanzando 99.94% F1-Score.
3. Estudio de ablación por capa, prueba estadística de McNemar ($\chi^2 = 123.75, p < 0.0001$) y latencia de $0.0010\text{ ms}$.

---

## 📌 4. SECCIÓN II: ESTADO DEL ARTE Y TABLA COMPARATIVA (TABLE I)
- **URL-based**: Bajos costos computacionales, vulnerables a evasión léxica (Almujahid 2024, Safi 2023). PageRank inviable en producción.
- **HTML/DOM-based**: Alta precisión con formularios e iFrames, pero pesados ante parseo DOM y ofuscación JS (Bahaghighat 2023, Zara 2024).
- **WHOIS/Domain-based**: Fuertes ante zero-hour (antigüedad de dominio), pero vulnerables a WhoisGuard (Taha 2024, Naqvi 2023).
- **Enfoques Híbridos y Posicionamiento (Table I)**: Comparativa con Almujahid (2024), Bahaghighat (2023), Bari (2025) y Yeasmin (2026). Nuestra propuesta destaca por usar 43 características puras en tiempo real.

---

## 📌 5. SECCIÓN III: ARQUITECTURA Y METODOLOGÍA DEL SISTEMA
- **Pipeline Extractor de 43 Variables (`live_extractor.py`)**:
  - **Capa 1: URL Léxica (20 vars)**: Longitud URL/Dominio, subdominios, ratio de ofuscación, IP en dominio, dígitos, letras, caracteres especiales (`@`, `-`, `=`, `?`).
  - **Capa 2: HTML/DOM (22 vars)**: Parseo BeautifulSoup4 de campos de contraseña (`HasPasswordField`), botón de envío (`HasSubmitButton`), palabras clave bancarias (`Bank`, `Pay`, `Crypto`), copyright (`HasCopyrightInfo`), referencias vacías, iFrames, etc.
  - **Capa 3: WHOIS/DNS (1 var)**: Estado SSL/HTTPS y registrador.
- **Motor Stacking Ensemble**:
  - **Nivel 0 (Base Learners)**: Random Forest (100 árboles, entropía) + XGBoost ($\text{max\_depth}=6, \eta=0.1$).
  - **Nivel 1 (Meta-Learner)**: Regresión Logística regularizada ($L_2$).

---

## 📌 6. SECCIÓN IV: MARCO MATEMÁTICO DE EVALUACIÓN
Formulación formal de métricas:
- **Accuracy**: $\frac{TP + TN}{TP + TN + FP + FN}$
- **Precision**: $\frac{TP}{TP + FP}$
- **Recall**: $\frac{TP}{TP + FN}$
- **F1-Score**: $\frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}} = \frac{2 \cdot TP}{2 \cdot TP + FP + FN}$
- **ROC-AUC**: $\int_{0}^{1} \text{TPR}(\text{FPR}) \, d\text{FPR}$
- **Latencia per Muestra**: $\text{Lat}_{\text{sample}} = \frac{T_{\text{total\_eval}}}{N_{\text{test}}} \times 1000 \quad [\text{ms}]$

---

## 📌 7. SECCIÓN V: CONFIGURACIÓN EXPERIMENTAL Y DATASET
- **Dataset PhiUSIIL**: $N = 235,795$ (134,850 legítimas [57.19%], 100,945 phishing [42.81%]).
- **Partición Stratified**:
  - **Train (70%)**: $165,057$ muestras.
  - **Val (15%)**: $35,368$ muestras.
  - **Test (15%)**: $35,370$ muestras ($15,142$ phishing, $20,228$ legítimas).
- **Normalización sin Leakage**: `MinMaxScaler` ajustado únicamente en Train.

---

## 📌 8. SECCIÓN VI: RESULTADOS EXPERIMENTALES Y DISCUSIÓN

### 📊 Tabla II-A: Rendimiento Comparativo ($N_{\text{test}} = 35,370$)
- **URL Only (20 vars)**: Logistic Regression ($F1=83.57\%$), Stacking ($F1=99.45\%$).
- **URL + HTML (42 vars)**: Stacking ($F1=99.89\%$).
- **Hybrid Sin Leakage (43 vars)**:
  - **Random Forest**: F1 = **99.95%**, Acc = **99.95%**, Prec = **99.97%**, Rec = **99.92%**, Latencia = $0.00526\text{ ms}$.
  - **Stacking Ensemble**: F1 = **99.94%**, Acc = **99.95%**, Prec = **99.97%**, Rec = **99.92%**, Latencia = **0.00414 ms**.
  - **XGBoost**: F1 = **99.93%**, Acc = **99.94%**, Prec = **99.96%**, Rec = **99.91%**, Latencia = **0.00100 ms**.

### 📊 Tabla II-B: Matriz de Confusión del Modelo Propuesto
- **True Positives ($TP$)**: $15,130$
- **True Negatives ($TN$)**: $20,223$
- **False Positives ($FP$)**: $5$
- **False Negatives ($FN$)**: $12$

### ⏱️ Aclaración de Latencia (Sección VI-A):
- **Latencia del Modelo (RAM)**: $0.0010\text{ ms}$ (XGBoost) / $0.0041\text{ ms}$ (Stacking).
- **Latencia Red Extremo-a-Extremo**: $1.5$ a $3.0$ segundos (RTT de red + scraping HTML remoto).

### 📈 Curvas ROC e Importancia de Capas (Sección VI-B, VI-D):
- **ROC-AUC**: Prácticamente perfecto ($\text{AUC} = 99.99\%$).
- **Peso por Capa**: HTML/DOM = **66.91%**, URL = **23.57%**, WHOIS = **9.52%**.

### 🧪 Prueba de McNemar y Respuestas a RQs (Sección VI-F):
- **McNemar**: Discordantes $b=14, c=163 \implies \chi^2 = 123.75, p < 0.0001$. Rechazo nulo con $99.99\%$ de confianza.
- **Respuesta RQ1**: Híbrido supera a solo URL, ganando +16.38 pp en F1 (83.57% -> 99.94%) y bajando FN de 3,793 a 12.
- **Respuesta RQ2**: Random Forest logra el F1 marginal más alto (99.95%), pero **Stacking Ensemble** ofrece una latencia $21.3\%$ menor ($0.0041\text{ ms}$ vs $0.0053\text{ ms}$) manteniendo rendimiento equivalente ($99.94\%$ F1), siendo el mejor compromiso para producción. XGBoost ofrece la menor latencia absoluta ($0.0010\text{ ms}$).
- **Respuesta RQ3**: HTML/DOM es la capa más importante (66.91%), seguida de URL (23.57%) y WHOIS (9.52%).
- **Respuesta RQ4**: Viable para despliegue SOC en tiempo real con 43 variables puras y FastAPI.

### 🛡️ Limitaciones y Amenazas a la Validez (Sección VI-G):
- Discute **Dataset Collection Bias**: Variables del DOM como `HasCopyrightInfo`, `HasSocialNet` y `HasDescription` miden completitud del sitio (sitios trabajados legítimos vs páginas desechables de phishing). Se plantea validación externa en PhishTank/OpenPhish.

---

## 📌 9. SECCIÓN VII: CONCLUSIONES Y TRABAJO FUTURO
- **Conclusión**: Se logró un sistema MLOps híbrido de 43 variables alcanzando 99.94% F1-Score con Stacking y 0.0010 ms de latencia con XGBoost sobre PhiUSIIL ($N=235,795$).
- **Trabajo Futuro**:
  1. Modelos multimodales con visión por computadora para inspección de capturas de pantalla.
  2. Validación externa sobre fuentes independientes de phishing en tiempo real.

---

## 📌 10. REFERENCIAS BIBLIOGRÁFICAS (LAS 17 CITAS DEL PAPER)
1. Almujahid et al. (2024) - PeerJ CompSci
2. Safi & Singh (2023) - JKSU-CIS
3. Santa Cruz & Dios-Castillo (2025) - LACCEI
4. Alkhalil et al. (2021) - Frontiers CompSci
5. Qasim & Flayh (2023) - WJPS
6. Thalor & Chavan (2023) - IJIST
7. Taha et al. (2024) - IJCS
8. Kapan & Gunal (2023) - Applied Sciences
9. Wang et al. (2023) - Applied Sciences
10. Naqvi et al. (2023) - Computers & Security
11. Alnemari & Alshammari (2023) - Applied Sciences
12. Zara et al. (2024) - IEEE Access
13. Bari et al. (2025) - CMES
14. Li et al. (2024) - IEEE Access
15. Bahaghighat et al. (2023) - JISA
16. Yeasmin et al. (2026) - EURASIP JIS
17. Kustiawan & Ghauth (2025) - IEEE Access
