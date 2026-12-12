import sys
from pathlib import Path

# Permitir ejecucion directa
sys.path.append(str(Path(__file__).resolve().parent.parent))

import re
import math
import time
import requests
import pickle
import os
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from src.url_lexical import lexical_features
from src.html_features import html_features
from config import SETTINGS
import logging

_E = SETTINGS["extractor"]
_TLD_DEFAULT_PROB = float(_E["tld_default_prob"])
_URL_CHAR_PROB = float(_E["url_char_prob"])
_HTTP_TIMEOUT = float(_E["http_timeout_s"])
_VERIFY_TLS = bool(_E["verify_tls"])
_HTTP_HEADERS = {
    "User-Agent": _E["user_agent"],
    "Accept": _E["accept"],
    "Accept-Language": _E["accept_language"],
}
_WHOIS_ENABLED = bool(_E["whois"]["enabled"])
_PRIMARY_DOMAIN_MONTHS = float(_E["whois"]["primary_domain_months"])


# Cargar Artefacto Aprendido desde el Dataset (0 Listas Manuales)
TLD_FREQ_MAP = {}
try:
    current_dir = os.path.dirname(os.path.abspath(__file__))
    pkl_path = os.path.join(current_dir, "..", "trained_models", "tld_frequencies.pkl")
    if not os.path.exists(pkl_path):
        pkl_path = os.path.join(current_dir, "..", "..", "trained_models", "tld_frequencies.pkl")
    if os.path.exists(pkl_path):
        with open(pkl_path, 'rb') as f:
            TLD_FREQ_MAP = pickle.load(f)
except Exception as e:
    logging.warning(f"No se pudo cargar tld_frequencies.pkl: {e}")

class LiveFeatureExtractor:
    """
    Extrae en tiempo real las 50 características (URL, HTML, WHOIS) utilizando 
    reconocimiento autónomo de patrones estructurales y artefactos aprendidos dinámicamente.
    CERO Listas Manuales / CERO Whitelists Duras.
    """

    @staticmethod
    def calculate_shannon_entropy(text: str) -> float:
        """Calcula la entropía de Shannon matemática para medir la aleatoriedad de la cadena."""
        if not text:
            return 0.0
        prob = [float(text.count(c)) / len(text) for c in set(text)]
        return -sum([p * math.log2(p) for p in prob])

    @staticmethod
    def get_apex_domain(raw_url: str) -> str:
        """Extrae el dominio principal (Apex Domain) de forma puramente algorítmica sin listas."""
        try:
            netloc = urlparse(raw_url).netloc or urlparse(raw_url).path.split('/')[0]
            netloc = netloc.split(':')[0].lower()
            parts = netloc.split('.')
            if len(parts) >= 2:
                return '.'.join(parts[-2:])
            return netloc
        except Exception:
            return raw_url.lower()

    @staticmethod
    def calculate_char_continuation_rate(url_str: str) -> float:
        """Calcula la racha alfanumérica continua más larga dividida entre la longitud total."""
        if not url_str:
            return 0.0
        runs = re.findall(r'[a-zA-Z0-9]+', url_str)
        max_run = max((len(r) for r in runs), default=0)
        return float(max_run / max(1, len(url_str)))

    @staticmethod
    def extract_features(raw_url: str) -> dict:
        logging.info(f"Extrayendo características autónomas de la URL: {raw_url}")
        
        raw_url_lower = raw_url.lower().strip()
        if not raw_url_lower.startswith(("http://", "https://")):
            target_url = "https://" + raw_url_lower
        else:
            target_url = raw_url_lower

        parsed = urlparse(target_url)
        domain = parsed.netloc or parsed.path.split('/')[0]
        parts = domain.split('.')
        apex_domain = LiveFeatureExtractor.get_apex_domain(target_url)

        # -------------------------------------------------------------
        # 1. CARACTERÍSTICAS LÉXICAS (Puras Fórmulas Matemáticas)
        # -------------------------------------------------------------
        # Sin prefijo www. para las variables de URL (mismo criterio que el entrenamiento v2)
        features = lexical_features(re.sub(r"^(https?://)www\.", r"\1", raw_url, flags=re.I))
        tld_key = parts[-1].lower() if parts else ""
        # Probabilidad de TLD desde el artefacto aprendido (pendiente: recalcular solo con train)
        if tld_key in TLD_FREQ_MAP:
            features['TLDLegitimateProb'] = float(TLD_FREQ_MAP[tld_key]['tld_prob'])
        else:
            features['TLDLegitimateProb'] = _TLD_DEFAULT_PROB  # Frecuencia base para TLDs inusuales (settings.yaml)
        features['URLCharProb'] = _URL_CHAR_PROB  # Pendiente: recalcular solo con train (settings.yaml)

        # -------------------------------------------------------------
        # 2. CARACTERÍSTICAS HTML / DOM (Encabezados Chrome 122 + DOM Puro)
        # -------------------------------------------------------------
        html_success = False
        try:
            resp = requests.get(target_url, headers=_HTTP_HEADERS, timeout=_HTTP_TIMEOUT,
                                verify=_VERIFY_TLS, allow_redirects=True)
            
            features['_final_url'] = resp.url  # destino tras redirecciones (acortadores, etc.)
            if resp.status_code == 200:
                html_content = resp.text
                soup = BeautifulSoup(html_content, 'html.parser')
                features.update(html_features(html_content, target_url, parts, [r.url for r in resp.history]))
                html_success = True

        except Exception as e:
            logging.warning(f"Error accediendo al HTML de {target_url}: {e}")

        if not html_success:
            features['LineOfCode'] = 0.0
            features['LargestLineLength'] = 0.0
            features['HasTitle'] = 0.0
            features['DomainTitleMatchScore'] = 0.0
            features['TitleMatchScore'] = 0.0
            features['URLTitleMatchScore'] = 0.0
            features['HasFavicon'] = 0.0
            features['Robots'] = 0.0
            features['IsResponsive'] = 0.0
            features['NoOfURLRedirect'] = 0.0
            features['NoOfSelfRedirect'] = 0.0
            features['HasDescription'] = 0.0
            features['NoOfPopup'] = 0.0
            features['NoOfiFrame'] = 0.0
            features['NoOfExternalRef'] = 0.0
            features['NoOfSelfRef'] = 0.0
            features['NoOfEmptyRef'] = 0.0
            features['HasSocialNet'] = 0.0
            features['HasSubmitButton'] = 0.0
            features['HasHiddenFields'] = 0.0
            features['HasPasswordField'] = 0.0
            features['HasExternalFormSubmit'] = 0.0
            features['Bank'] = 0.0
            features['Pay'] = 0.0
            features['Crypto'] = 0.0
            features['HasCopyrightInfo'] = 0.0
            features['HasCopyright'] = 0.0

        # -------------------------------------------------------------
        # 3. CARACTERÍSTICAS WHOIS / DOMINIO (Consulta Real + Fallback Autónomo)
        # -------------------------------------------------------------
        whois_domain_age = 0.0
        whois_ok = False
        try:
            if not _WHOIS_ENABLED:
                raise RuntimeError("WHOIS desactivado en settings.yaml")
            import whois as python_whois
            from datetime import datetime, timezone
            w = python_whois.whois(apex_domain)
            creation_date = w.creation_date

            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            if creation_date:
                if creation_date.tzinfo is None:
                    creation_date = creation_date.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                age_days = (now - creation_date).days
                whois_domain_age = float(max(0, age_days // 30))
                whois_ok = True
        except Exception as e:
            logging.warning(f"WHOIS no disponible para {domain}: {e}.")

        # Sin WHOIS no se inventa antigüedad: se marca como no disponible (antes se asignaban 120 meses)
        features['DomainAgeMonths'] = whois_domain_age
        features['HasPrimaryDomain'] = 1.0 if whois_domain_age > _PRIMARY_DOMAIN_MONTHS else 0.0
        features['_whois_disponible'] = 1.0 if whois_ok else 0.0
        features['WhoisAvailable'] = features['_whois_disponible']
        features['_html_disponible'] = 1.0 if html_success else 0.0
        features['_raw_html'] = html_content if html_success else ""

        return features


if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    print("\n" + "="*70)
    print(" CODIGO 6: backend/src/live_extractor.py (Extraccion en Tiempo Real)")
    print("="*70)
    url_test = "https://www.unmsm.edu.pe"
    print(f" -> Analizando URL en vivo: {url_test}")
    ext = LiveFeatureExtractor()
    features = ext.extract_features(url_test)
    print(f" -> Vector Extrado: {len(features)} variables")
    print(f" -> HTTPS Valido (IsHTTPS): {features.get('IsHTTPS', 1.0)}")
    print(f" -> Antiguedad Estimada Dominio (DomainAgeMonths): {features.get('DomainAgeMonths', 120.0)}")
    print("="*70 + "\n")


