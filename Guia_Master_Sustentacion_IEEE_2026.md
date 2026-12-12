# 📋 GUÍA MASTER Y AYUDA MEMORIA SECCIÓN POR SECCIÓN (IEEE PAPER - ENGLISH VERSION)
**Documento de Origen**: `C:\Users\Ray Giancarlo\Desktop\PROJECT\IEEE_Research_Paper_UNMSM_2026_EN.docx` / `.tex`

---

## 📌 TITLE & AUTHOR AFFILIATION (Título y Afiliación)
* **Title**: *Phishing Website Detection Using a Hybrid Model Based on URL, HTML, and WHOIS Features Using Machine Learning Techniques*
* **Institution**: Faculty of Systems Engineering and Informatics (FISI), National University of San Marcos (UNMSM), Lima, Peru.
* **Team**: Sheny Katerine Quispe Borda (Team Leader), Gustavo Segundo Ortiz, Álvaro Salazar Zela, Marcos Riera Iziga, Juan Carlos Molina Pachas.

---

## 📌 ABSTRACT & KEYWORDS (Resumen y Palabras Clave)
* **Problem Statement**: Social engineering attacks evolve rapidly. Reactive blacklists (Google Safe Browsing, PhishTank) fail against new domains (lifespan $<24\text{ hours}$). Monolithic URL classifiers suffer high false negative rates ($3,793\text{ FN}$ in linear models, $\text{Recall} = 74.95\%$), while pure HTML scraping causes high computational latency.
* **Proposed Solution**: A multi-layer MLOps hybrid architecture evaluating **43 pure production tabular features** across 3 layers: Lexical URL (20), HTML/DOM structure (22), and WHOIS/DNS metadata (1), free of data leakage.
* **Key Empirical Results ($N_{\text{test}} = 35,370$)**:
  - **Stacking Ensemble** (Random Forest + XGBoost with Logistic Regression meta-learner): F1-Score **99.94%**, Precision **99.97%**, Recall **99.92%**, Accuracy **99.95%**. Errors: $FP=5$ and $FN=12$.
  - **Random Forest**: F1-Score **99.95%**.
  - **XGBoost**: Pure model latency **0.0010 ms** per sample.
* **Ablation Study**: Multi-layer integration increases F1-Score by **16.38 percentage points** (relative gain of $19.58\%$) over URL baseline ($83.57\% \rightarrow 99.94\%$).
* **Deployment**: Deployed via FastAPI REST API for Security Operations Centers (SOC).
* **Keywords**: Phishing detection, Machine Learning, Stacking Ensemble, Feature Engineering, Multi-source analysis, PhiUSIIL Dataset, MLOps, Real-time inference.

---

## 📌 SECTION I: INTRODUCTION (Introducción)
* **Context**: Phishing is a top cyber threat replicating banking and institutional portals to steal credentials and financial data.
* **Three Critical Literature Gaps**:
  1. *Single-source vulnerability*: URL-only models are fast but bypassed by subdomains and shorteners; HTML-only models suffer from cloaking and asynchronous JS.
  2. *Laboratory bias (Data Leakage)*: Models trained on synthetic or pre-computed global features inaccessible in live production.
  3. *Lack of MLOps operationalization*: Few works deliver an auditable, deployable pipeline for real-time SOC integration.

### ❓ The 4 Research Questions (RQs):
* **RQ1**: Does combining URL, HTML, and WHOIS features improve phishing detection compared to URL-only models?
* **RQ2**: Which ML algorithm or ensemble provides the optimal trade-off between predictive performance and computational cost?
* **RQ3**: Which feature layer contributes most to classification accuracy?
* **RQ4**: Is a hybrid architecture viable, interpretable, and lightweight for real-time SOC deployment?

### 🌟 Main Contributions:
1. Leakage-free 43-feature multi-layer extraction pipeline (20 URL, 22 HTML, 1 WHOIS).
2. High-performance Stacking Ensemble (RF + XGB + LR) reaching 99.94% F1-Score.
3. Layer-wise ablation study, McNemar statistical test ($p < 0.0001$), and $0.0010\text{ ms}$ model latency verification.

---

## 📌 SECTION II: RELATED WORK & LITERATURE SURVEY (Estado del Arte)
* **Categorization of Literature**:
  - **URL-based**: Low computational cost, but vulnerable to lexical evasion (Almujahid 2024, Safi 2023). External metrics like PageRank are unviable in production.
  - **HTML/DOM-based**: High accuracy via credential forms, iFrames, and scripts, but suffers from DOM parsing latency and JS obfuscation (Bahaghighat 2023, Zara 2024).
  - **WHOIS/Domain-based**: Effective against zero-hour attacks (domain age, expiry), but limited by WhoisGuard privacy services (Taha 2024, Naqvi 2023).
  - **Hybrid & Ensemble**: High accuracy, but deep learning models lack interpretability and incur high latency. Most prior works lack layer-wise ablation and leakage audits.
* **Table I Comparison**: Compares Almujahid et al. (2024), Bahaghighat et al. (2023), Bari et al. (2025), and Yeasmin et al. (2026) against UNMSM proposed Stacking model ($99.94\%$ F1 on 43 pure features).

---

## 📌 SECTION III: ARCHITECTURE & METHODOLOGY (Arquitectura y Metodología)
* **5-Stage MLOps Modular Architecture**:
  - Stage 1: Live Feature Extractor (`live_extractor.py`).
  - Stage 2: Preprocessing & Scaling (`preprocessor.py`).
  - Stage 3: Model Training Suite (`models.py`).
  - Stage 4: Evaluation & Ablation (`evaluation.py`, `feature_analysis.py`).
  - Stage 5: REST API & SOC Dashboard (`api_service.py`).
* **Layer Vector Breakdown (43 Dimensions)**:
  - **Layer 1 (URL - 20 features)**: `URLLength`, `DomainLength`, `IsDomainIP`, `NoOfSubDomain`, `ObfuscationRatio`, `NoOfLettersInURL`, `NoOfDegitsInURL`, `NoOfEqualsInURL`, `NoOfQMarkInURL`, etc.
  - **Layer 2 (HTML - 22 features)**: `HasPasswordField`, `HasSubmitButton`, `Bank`, `Pay`, `Crypto`, `HasCopyrightInfo`, `NoOfEmptyRef`, `NoOfiFrame`, etc.
  - **Layer 3 (WHOIS - 1 feature)**: `IsHTTPS` / SSL registrar status.
* **Stacking Ensemble Engine**:
  - **Level 0 (Base Learners)**: Random Forest (100 trees, entropy) + XGBoost ($\text{max\_depth}=6, \eta=0.1$).
  - **Level 1 (Meta-Learner)**: Regularized binomial Logistic Regression ($L_2$).

---

## 📌 SECTION IV: EVALUATION FRAMEWORK & MATHEMATICAL METRICS (Marco Matemático)
* **Confusion Matrix Elements**: True Positives ($TP$), True Negatives ($TN$), False Positives ($FP$), False Negatives ($FN$).
* **Formulas**:
  $$\text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN}$$
  $$\text{Precision} = \frac{TP}{TP + FP}, \quad \text{Recall} = \frac{TP}{TP + FN}$$
  $$\text{F1-Score} = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}} = \frac{2 \cdot TP}{2 \cdot TP + FP + FN}$$
  $$\text{ROC-AUC} = \int_{0}^{1} \text{TPR}(\text{FPR}) \, d\text{FPR}$$
  $$\text{Lat}_{\text{sample}} = \frac{T_{\text{total\_eval}}}{N_{\text{test}}} \times 1000 \quad [\text{ms}]$$

---

## 📌 SECTION V: EXPERIMENTAL SETUP & DATASET (Configuración Experimental)
* **Dataset**: PhiUSIIL Phishing Legitimate URL Dataset ($N = 235,795$ samples).
  - Legitimate: $134,850$ ($57.19\%$).
  - Phishing: $100,945$ ($42.81\%$).
* **Stratified Data Splitting**:
  - **Training (70%)**: $165,057$ samples.
  - **Validation (15%)**: $35,368$ samples.
  - **Disjoint Test Set (15%)**: $35,370$ samples ($15,142$ phishing, $20,228$ legitimate).
* **Leakage Prevention**: `MinMaxScaler` fitted exclusively on the training split ($X_{\text{train}}$) and applied to validation/test sets without target exposure.

---

## 📌 SECTION VI: EXPERIMENTAL RESULTS & DISCUSSION (Resultados y Discusión)

### 📊 Performance Table II-A ($N_{\text{test}} = 35,370$):
* **Layer 1 (URL Only - 20 features)**: Logistic Regression ($F1=83.57\%$), Random Forest ($F1=96.33\%$), XGBoost ($F1=99.40\%$), Stacking ($F1=99.45\%$).
* **Layer 1+2 (URL + HTML - 42 features)**: Logistic Regression ($F1=98.68\%$), Random Forest ($F1=99.85\%$), XGBoost ($F1=99.89\%$), Stacking ($F1=99.89\%$).
* **Hybrid Production Model (43 pure features)**:
  - **Random Forest**: $\text{Acc} = 99.95\%$, $\text{Prec} = 99.97\%$, $\text{Rec} = 99.92\%$, $\text{F1} = \mathbf{99.95\%}$, Latency = $0.00526\text{ ms}$.
  - **Stacking Ensemble**: $\text{Acc} = 99.95\%$, $\text{Prec} = 99.97\%$, $\text{Rec} = 99.92\%$, $\text{F1} = \mathbf{99.94\%}$, Latency = $\mathbf{0.00414\text{ ms}}$.
  - **XGBoost**: $\text{Acc} = 99.94\%$, $\text{Prec} = 99.96\%$, $\text{Rec} = 99.91\%$, $\text{F1} = \mathbf{99.93\%}$, Latency = $\mathbf{0.00100\text{ ms}}$.

### 📊 Table II-B (Confusion Matrix & Errors):
- **Stacking Ensemble**: $TP=15,130$, $TN=20,223$, $FP=5$, $FN=12$.
- **Random Forest**: $TP=15,130$, $TN=20,224$, $FP=4$, $FN=12$.

### ⏱️ Latency Clarification (Section VI-A):
- **Model Inferences Latency**: $0.0010\text{ ms}$ (XGBoost) / $0.0041\text{ ms}$ (Stacking) in RAM.
- **End-to-End Latency**: $1.5$ to $3.0$ seconds, dominated by network RTT and live remote HTML scraping.

### 📈 ROC Curves & Feature Importance (Section VI-B, VI-D):
- **ROC-AUC**: Near-perfect area under curve ($\text{AUC} = 99.99\%$).
- **Layer Weights**: HTML/DOM ($66.91\%$), URL ($23.57\%$), WHOIS ($9.52\%$).

### 🧪 McNemar Test & Synthetic RQ Answers (Section VI-F):
- **McNemar Test**: $b=14$, $c=163$, $\chi^2 = 123.75$, $p < 0.0001$. Statistically significant at $99.99\%$ confidence.
- **Answer RQ1**: Hybrid model outperforms URL-only, gaining +16.38 pp in F1 (83.57% -> 99.94%) and dropping FN from 3,793 to 12.
- **Answer RQ2**: Random Forest has marginally higher F1 (99.95%), but **Stacking Ensemble** offers 21.3% lower latency (0.0041 ms vs 0.0053 ms) maintaining 99.94% F1, making it the best production compromise. XGBoost offers lowest absolute latency (0.0010 ms).
- **Answer RQ3**: HTML/DOM is the top contributor (66.91%), followed by URL (23.57%) and WHOIS (9.52%).
- **Answer RQ4**: Technically viable with 43 features, 0.0010 ms model latency, and interpretable MLOps design.

### 🛡️ Limitations & Threats to Validity (Section VI-G):
- Discusses **Dataset Collection Bias**: Features like `HasCopyrightInfo`, `HasSocialNet`, and `HasDescription` measure site completeness rather than explicit deception. Phishing sites tend to be low-effort disposable pages in PhiUSIIL.
- Future validation requires testing on independent holdout sources (PhishTank / OpenPhish).

---

## 📌 SECTION VII: CONCLUSION & FUTURE WORK (Conclusiones y Trabajo Futuro)
* **Conclusion**: Successfully designed a 43-feature multi-layer hybrid MLOps system achieving 99.94% F1-Score with Stacking Ensemble and 0.0010 ms model latency with XGBoost on PhiUSIIL ($N=235,795$).
* **Future Work**:
  1. Multimodal computer vision models for screenshot inspection.
  2. External holdout validation on live independent phishing feeds.

---

## 📌 REFERENCES (Las 17 Citas Bibliográficas)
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
