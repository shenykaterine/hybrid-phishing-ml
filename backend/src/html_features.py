"""
Caracteristicas HTML/DOM (capa HTML).

Fuente UNICA de las formulas HTML: las usan el extractor en vivo
(src/live_extractor.py) y el calculo offline sobre capturas guardadas
(experiments/features_from_captures.py). Solo recibe texto: no hace red.
"""
import re

from bs4 import BeautifulSoup

from config import SETTINGS
from src.url_lexical import _apex_domain

# Todos los terminos y expresiones regulares vienen de settings.yaml (seccion extractor.terms)
_T = SETTINGS["extractor"]["terms"]
_TITLE_MIN_LEN = int(SETTINGS["extractor"]["min_title_token_len"])
_TITLE_IGNORED = set(t.lower() for t in SETTINGS["extractor"]["ignored_title_tokens"])
POPUP_TERMS = _T["popup"]
SOCIAL_TERMS = _T["social"]
EMPTY_HREFS = tuple(_T["empty_hrefs"])
COPYRIGHT_TERMS = _T["copyright"]
BANK_RE = _T["bank_regex"]
PAY_RE = _T["pay_regex"]
CRYPTO_RE = _T["crypto_regex"]
LOGIN_FIELD_RE = _T["login_field_regex"]


def html_features(html_content: str, target_url: str, parts: list, redirect_urls: list) -> dict:
    """
    html_content : HTML de la respuesta HTTP 200 (texto).
    target_url   : URL objetivo ya normalizada (con esquema), igual que en el extractor.
    parts        : domain.split('.') de la URL objetivo.
    redirect_urls: URLs intermedias de las redirecciones (resp.history), vacio si no hubo.
    """
    apex_domain = _apex_domain(target_url)
    f = {}
    lines = html_content.splitlines()

    f['LineOfCode'] = float(len(lines))
    f['LargestLineLength'] = float(max((len(l) for l in lines), default=0))

    soup = BeautifulSoup(html_content, 'html.parser')
    f['HasTitle'] = 1.0 if soup.title and soup.title.string else 0.0

    title_str = (soup.title.string or "").lower() if soup.title else ""
    title_match = any(p.lower() in title_str for p in parts if len(p) >= _TITLE_MIN_LEN and p.lower() not in _TITLE_IGNORED)
    f['DomainTitleMatchScore'] = 100.0 if title_match else 0.0
    f['TitleMatchScore'] = 100.0 if title_match else 0.0
    f['URLTitleMatchScore'] = 100.0 if title_match else 0.0

    f['HasFavicon'] = 1.0 if soup.find("link", rel=re.compile(r"icon", re.I)) else 0.0
    f['Robots'] = 1.0 if soup.find("meta", attrs={"name": re.compile(r"robots", re.I)}) else 0.0
    f['IsResponsive'] = 1.0 if soup.find("meta", attrs={"name": "viewport"}) else 0.0
    f['NoOfURLRedirect'] = float(len(redirect_urls))
    f['NoOfSelfRedirect'] = float(sum(1 for u in redirect_urls if apex_domain in u))
    f['HasDescription'] = 1.0 if soup.find("meta", attrs={"name": "description"}) else 0.0
    lower = html_content.lower()
    f['NoOfPopup'] = float(sum(lower.count(t) for t in POPUP_TERMS))
    f['NoOfiFrame'] = float(len(soup.find_all("iframe")))

    anchors = soup.find_all("a", href=True)
    external_refs = sum(1 for a in anchors if a['href'].startswith("http") and _apex_domain(a['href']) != apex_domain)
    self_refs = len(anchors) - external_refs
    empty_refs = sum(1 for a in anchors if a.get('href', '').strip() in EMPTY_HREFS)
    f['NoOfExternalRef'] = float(external_refs)
    f['NoOfSelfRef'] = float(max(0, self_refs))
    f['NoOfEmptyRef'] = float(empty_refs)
    f['HasSocialNet'] = 1.0 if any(s in lower for s in SOCIAL_TERMS) else 0.0

    forms = soup.find_all("form")
    f['HasSubmitButton'] = 1.0 if any(fm.find("input", attrs={"type": "submit"}) or fm.find("button") for fm in forms) else 0.0
    f['HasHiddenFields'] = 1.0 if any(fm.find("input", attrs={"type": "hidden"}) for fm in forms) else 0.0
    f['HasPasswordField'] = 1.0 if soup.find("input", attrs={"type": "password"}) else 0.0

    has_ext_credential_form = False
    for fm in forms:
        action = fm.get("action", "").strip()
        if action.startswith("//"):
            action_full = "https:" + action
        elif action.startswith(("http://", "https://")):
            action_full = action
        else:
            action_full = target_url + ("/" if not action.startswith("/") else "") + action
        if _apex_domain(action_full) != apex_domain:
            has_pwd = bool(fm.find("input", attrs={"type": "password"}))
            has_login_fields = any(
                re.search(LOGIN_FIELD_RE,
                          inp.get("name", "").lower() + inp.get("id", "").lower())
                for inp in fm.find_all("input"))
            if has_pwd or has_login_fields:
                has_ext_credential_form = True
                break
    f['HasExternalFormSubmit'] = 1.0 if has_ext_credential_form else 0.0

    # Con \b (word boundary). En el repositorio original estos patrones tenian bytes 0x08 en lugar de \b,
    # por lo que Bank/Pay/Crypto y el filtro de campos de login nunca coincidian.
    f['Bank'] = 1.0 if re.search(BANK_RE, lower) else 0.0
    f['Pay'] = 1.0 if re.search(PAY_RE, lower) else 0.0
    f['Crypto'] = 1.0 if re.search(CRYPTO_RE, lower) else 0.0

    has_copyright = 1.0 if any(term in lower for term in COPYRIGHT_TERMS) else 0.0
    f['HasCopyrightInfo'] = has_copyright
    f['HasCopyright'] = has_copyright
    return f
