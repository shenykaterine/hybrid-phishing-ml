"""
Caracteristicas lexicas de la URL (capa URL).

Fuente UNICA de las formulas lexicas: lo usan tanto el extractor en vivo
(src/live_extractor.py) como el recalculo del dataset PhiUSIIL
(experiments/recalc_url_layer.py). Asi entrenamiento y produccion calculan
exactamente lo mismo.

Solo depende del texto de la URL: no hace peticiones de red.
Las variables aprendidas (TLDLegitimateProb, URLCharProb) NO se calculan aqui.
"""
import re
from urllib.parse import urlparse

from config import SETTINGS

_E = SETTINGS["extractor"]
_SIM_THRESHOLD = float(_E["similarity_threshold_pct"])
_SHORT_SUB_MAX = int(_E["short_subdomain_max_len"])
_LETTER_CAP = float(_E["letter_ratio_cap"])


# Sufijos de segundo nivel de pais (p. ej. .gov.uk, .com.br): el dominio registrable tiene 3 etiquetas.
_SECOND_LEVEL = {"co", "com", "gov", "org", "net", "edu", "ac", "or", "ne", "go", "gob", "mil", "gouv"}

def _registrable_label_count(labels):
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return 3
    return 2

def _apex_domain(raw_url: str) -> str:
    try:
        netloc = urlparse(raw_url).netloc or urlparse(raw_url).path.split('/')[0]
        netloc = netloc.split(':')[0].lower()
        parts = netloc.split('.')
        k = _registrable_label_count(parts)
        if len(parts) >= k:
            return '.'.join(parts[-k:])
        return netloc
    except Exception:
        return raw_url.lower()


def char_continuation_rate(text: str) -> float:
    """Racha alfanumerica continua mas larga dividida entre la longitud total."""
    if not text:
        return 0.0
    runs = re.findall(r'[a-zA-Z0-9]+', text)
    max_run = max((len(r) for r in runs), default=0)
    return float(max_run / max(1, len(text)))


def lexical_features(raw_url: str) -> dict:
    """Devuelve las variables lexicas de la URL (sin red, sin listas, sin artefactos)."""
    raw_url_lower = raw_url.lower().strip()
    if not raw_url_lower.startswith(("http://", "https://")):
        target_url = "https://" + raw_url_lower
    else:
        target_url = raw_url_lower

    parsed = urlparse(target_url)
    domain = parsed.netloc or parsed.path.split('/')[0]
    parts = domain.split('.')
    url_len = len(target_url)
    domain_len = len(domain)
    tld_key = parts[-1].lower() if parts else ""
    subdomain_str = parts[0] if len(parts) >= 3 else domain

    # Similitud algoritmica entre subdominio y dominio principal
    if len(parts) >= 3 and len(subdomain_str) <= _SHORT_SUB_MAX:
        sim_index = 100.0
    elif len(parts) >= 3:
        set_sub = set(parts[0])
        set_main = set(parts[1])
        intersection = set_sub.intersection(set_main)
        similarity = (len(intersection) / max(len(set_sub), 1)) * 100.0
        sim_index = 100.0 if similarity >= _SIM_THRESHOLD else 0.0
    else:
        sim_index = 100.0

    f = {}
    f['URLSimilarityIndex'] = sim_index
    f['HasObfuscation'] = 1.0 if ("%" in target_url or "@" in target_url) else 0.0
    f['NoOfObfuscatedChar'] = float(target_url.count("%") + target_url.count("@"))
    f['URLLength'] = float(url_len)
    f['DomainLength'] = float(domain_len)
    f['IsDomainIP'] = 1.0 if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", domain) else 0.0
    f['CharContinuationRate'] = char_continuation_rate(domain)
    f['TLDLength'] = float(len(tld_key))
    f['ObfuscationRatio'] = 0.0
    f['NoOfLettersInURL'] = float(sum(c.isalpha() for c in domain))
    f['LetterRatioInURL'] = min(_LETTER_CAP, f['NoOfLettersInURL'] / max(1, domain_len))
    f['NoOfDegitsInURL'] = float(sum(c.isdigit() for c in domain))
    f['DegitRatioInURL'] = f['NoOfDegitsInURL'] / max(1, domain_len)
    f['NoOfEqualsInURL'] = float(target_url.count("="))
    f['NoOfQMarkInURL'] = float(target_url.count("?"))
    f['NoOfAmpersandInURL'] = float(target_url.count("&"))
    f['NoOfHyphenInURL'] = float(target_url.count("-"))
    f['NoOfUnderscoreInURL'] = float(target_url.count("_"))
    f['NoOfOtherSpecialCharsInURL'] = float(sum(not c.isalnum() for c in domain))
    f['SpacialCharRatioInURL'] = f['NoOfOtherSpecialCharsInURL'] / max(1, domain_len)
    f['IsHTTPS'] = 1.0 if target_url.startswith("https://") else 0.0
    f['NoOfSubDomain'] = float(max(0, len(parts) - _registrable_label_count(parts)))
    return f
