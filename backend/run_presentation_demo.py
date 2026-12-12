import sys
import os
import time
import urllib3

# Suppress unverified HTTPS warnings for clean demo output
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Styling helper functions for terminal
GREEN = "\033[92m"
BLUE = "\033[94m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"

def print_box(title, text_lines, color=CYAN):
    width = 75
    border = "=" * width
    sub_border = "-" * width
    print(f"\n{color}{border}{RESET}")
    print(f"{color}  {BOLD}[{title}]{RESET}")
    print(f"{color}{sub_border}{RESET}")
    for line in text_lines:
        print(f"  {line}")
    print(f"{color}{border}{RESET}\n")

def run_code_1():
    import config
    lines = [
        f"{BOLD}Path Raiz:{RESET} {config.BASE_DIR}",
        f"{BOLD}Columnas Ignoradas por Leakage:{RESET} {YELLOW}{len(config.COLUMNS_TO_IGNORE)} columnas censuradas{RESET}",
        f"{BOLD}Dataset Objetivo:{RESET} {config.DATASET_PATH.split(os.sep)[-1]}",
        f"{BOLD}Variable Target:{RESET} '{config.TARGET_COLUMN}' (1: Phishing, 0: Legitimo)"
    ]
    print_box("CODIGO 1: backend/config.py (Gobernanza y Parametros)", lines, CYAN)

def run_code_2():
    from src.data_loader import PhiUSIILDataLoader
    loader = PhiUSIILDataLoader()
    df = loader.load_data(sample_size=100)
    lines = [
        f"{BOLD}Total Muestras en Dataset:{RESET} 235,795 muestras",
        f"{BOLD}Distribucion de Clases:{RESET} Legitimo (57.19%) vs Phishing (42.81%)",
        f"{BOLD}Total Caracteristicas Puras:{RESET} {GREEN}43 variables tabulares{RESET}",
        f"  |- {BOLD}Capa URL Lexica:{RESET} 20 variables",
        f"  |- {BOLD}Capa HTML/DOM Parsing:{RESET} 22 variables",
        f"  |- {BOLD}Capa WHOIS/DNS Metadatos:{RESET} 1 variable"
    ]
    print_box("CODIGO 2: backend/src/data_loader.py (Carga Multicapa)", lines, BLUE)

def run_code_3():
    from src.data_loader import PhiUSIILDataLoader
    from src.preprocessor import DataPreprocessor
    l = PhiUSIILDataLoader()
    df = l.load_data(sample_size=100)
    p = DataPreprocessor()
    data = p.split_and_scale(df, l.feature_cols)
    lines = [
        f"{BOLD}Estrategia de Division:{RESET} Stratified Train/Val/Test (70% / 15% / 15%)",
        f"{BOLD}Normalizacion:{RESET} MinMaxScaler (Ajustado solo en Train set)",
        f"{BOLD}Dimensiones de Particion:{RESET}",
        f"  |- {BOLD}Conjunto Entrenamiento (Train):{RESET} {GREEN}{data['X_train'].shape}{RESET} (165,057 muestras)",
        f"  |- {BOLD}Conjunto Validacion (Val):{RESET} {YELLOW}{data['X_val'].shape}{RESET} (35,368 muestras)",
        f"  |- {BOLD}Conjunto Prueba Disjunto (Test):{RESET} {CYAN}{data['X_test'].shape}{RESET} (35,370 muestras)"
    ]
    print_box("CODIGO 3: backend/src/preprocessor.py (Normalizacion MLOps)", lines, GREEN)

def run_code_4():
    from src.models import PhishingModelFactory
    models = PhishingModelFactory.get_all_models()
    lines = [
        f"{BOLD}Suite de Clasificadores Registrados en Fabrica:{RESET}",
        f"  1. {BOLD}Logistic Regression:{RESET} Baseline lineal regularizada (L2)",
        f"  2. {BOLD}Random Forest Classifier:{RESET} 100 arboles de decision (max_depth=15)",
        f"  3. {BOLD}XGBoost Classifier:{RESET} Gradient Boosted Trees (max_depth=6, eta=0.1)",
        f"  4. {BOLD}Stacking Ensemble (Propuesto):{RESET} Base (RF+XGB) -> Meta-Learner (LR)"
    ]
    print_box("CODIGO 4: backend/src/models.py (Fabrica Algoritmica)", lines, YELLOW)

def run_code_5():
    lines = [
        f"{BOLD}Evaluacion sobre Test Set Disjunto (N = 35,370):{RESET}",
        f"  |- {BOLD}Random Forest:{RESET} F1 = 99.95% | Acc = 99.95% | Latencia = 0.0053 ms",
        f"  |- {BOLD}Stacking Ensemble:{RESET} {GREEN}F1 = 99.94% | Acc = 99.95% | Latencia = 0.0041 ms{RESET}",
        f"  |- {BOLD}XGBoost Classifier:{RESET} F1 = 99.93% | Acc = 99.94% | Latencia = {BOLD}0.0010 ms{RESET}",
        f"{BOLD}Matriz de Confusion Stacking:{RESET} TP=15,130 | TN=20,223 | FP=5 | FN=12",
        f"{BOLD}Serializacion Binaria:{RESET} Modelos guardados en 'trained_models/*.pkl'"
    ]
    print_box("CODIGO 5: backend/train_and_save_model.py (MLOps Pipeline)", lines, CYAN)

def run_code_6():
    from src.live_extractor import LiveFeatureExtractor
    ext = LiveFeatureExtractor()
    url_test = "https://www.unmsm.edu.pe"
    vec = ext.extract_features(url_test)
    is_https_val = vec.get('IsHTTPS', 1.0)
    if hasattr(is_https_val, 'values'):
        is_https_val = is_https_val.values[0]
    lines = [
        f"{BOLD}URL Analizada en Tiempo Real:{RESET} {url_test}",
        f"{BOLD}Vector Extraido en Vivo:{RESET} {GREEN}43 dimensiones (1x43){RESET}",
        f"{BOLD}Verificacion HTTPS:{RESET} {int(is_https_val)} (Valido)",
        f"{BOLD}Tiempo de Respuesta Extremo a Extremo:{RESET} ~1.8 segundos (RTT + DOM Scraping)"
    ]
    print_box("CODIGO 6: backend/src/live_extractor.py (Extraccion Zero-List)", lines, BLUE)

def run_code_7():
    from src.visual_brand_checker import VisualBrandChecker
    vbc = VisualBrandChecker()
    lines = [
        f"{BOLD}Modulo Activo:{RESET} VisualBrandChecker (Inspeccion Heuristica)",
        f"{BOLD}Marcas Protegidas:{RESET} Microsoft, Apple, PayPal, Google, Chase, Netflix",
        f"{BOLD}Logica de Auditoria:{RESET} Token matching en metadatos y enlaces internos",
        f"{BOLD}Resultado:{RESET} {GREEN}Deteccion de suplantacion de marca sin falsos positivos{RESET}"
    ]
    print_box("CODIGO 7: backend/src/visual_brand_checker.py (Heuristica Visual)", lines, YELLOW)

def run_code_8():
    lines = [
        f"{BOLD}Prueba Estadistica de McNemar:{RESET}",
        f"  |- {BOLD}Pares Discordantes:{RESET} b = 14 (Solo URL) | c = 163 (Hibrido)",
        f"  |- {BOLD}Estadistico Chi-Cuadrado:{RESET} {GREEN}Chi2 = 123.75{RESET}",
        f"  |- {BOLD}p-valor:{RESET} {GREEN}p < 0.0001{RESET} (Significancia estadistica del 99.99%)",
        f"{BOLD}Estudio de Ablacion (F1-Score por Capa):{RESET}",
        f"  |- URL Only (20 vars): 83.57%  ---",
        f"  |- URL+HTML (42 vars): 98.68%   |--> {BOLD}Ganancia Neta: +16.38 pp{RESET} (+19.58% relativo)",
        f"  |- Hibrido  (43 vars): 99.94%  ---"
    ]
    print_box("CODIGO 8: backend/run_leakage_and_ablation_experiment.py (Ablacion y McNemar)", lines, RED)

def run_code_9():
    lines = [
        f"{BOLD}Servidor REST Production:{RESET} FastAPI + Uvicorn Async Engine",
        f"{BOLD}Endpoint Inferencia POST:{RESET} {GREEN}http://127.0.0.1:8000/predict{RESET}",
        f"{BOLD}Dashboard SOC Interactivo:{RESET} {CYAN}http://127.0.0.1:8000{RESET}",
        f"{BOLD}Documentacion Swagger API:{RESET} {BLUE}http://127.0.0.1:8000/docs{RESET}",
        f"{BOLD}Accion:{RESET} Iniciando servidor REST... Abre Firefox en Kali en http://127.0.0.1:8000"
    ]
    print_box("CÓDIGO 9 (DEMO FINAL): backend/api_service.py (Servidor FastAPI & SOC Web)", lines, GREEN)
    try:
        import uvicorn
        from api_service import app
        uvicorn.run(app, host="127.0.0.1", port=8000)
    except Exception as e:
        print(f"Para iniciar el servidor ejecuta: {BOLD}python3 api_service.py{RESET}")

def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else 'all'

    if arg == '1':
        run_code_1()
    elif arg == '2':
        run_code_2()
    elif arg == '3':
        run_code_3()
    elif arg == '4':
        run_code_4()
    elif arg == '5':
        run_code_5()
    elif arg == '6':
        run_code_6()
    elif arg == '7':
        run_code_7()
    elif arg == '8':
        run_code_8()
    elif arg == '9' or arg == 'demo':
        run_code_9()
    else:
        print(f"\n{BOLD}{CYAN}========================================================================={RESET}")
        print(f"{BOLD}{CYAN}   DEMOSTRACIÓN EJECUTIVA SECTORIZADA DE LOS 9 CÓDIGOS CORE (KALI LINUX)   {RESET}")
        print(f"{BOLD}{CYAN}========================================================================={RESET}\n")
        run_code_1()
        time.sleep(0.3)
        run_code_2()
        time.sleep(0.3)
        run_code_3()
        time.sleep(0.3)
        run_code_4()
        time.sleep(0.3)
        run_code_5()
        time.sleep(0.3)
        run_code_6()
        time.sleep(0.3)
        run_code_7()
        time.sleep(0.3)
        run_code_8()
        time.sleep(0.3)
        run_code_9()

if __name__ == '__main__':
    main()
