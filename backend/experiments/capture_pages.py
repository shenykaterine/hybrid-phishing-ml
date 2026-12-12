"""
Punto 2 del plan: capturar datos crudos de cada URL en el momento de la captura,
para construir un dataset propio (HTML, cabeceras, codigo HTTP, WHOIS y fecha).

Principios:
- Solo lectura: hace GET, NO ejecuta JavaScript, NO envia formularios, NO sigue
  a dominios distintos del destino original sin registrarlo.
- Guarda el HTML crudo: las features se calculan despues, offline, con el mismo
  codigo del extractor. Asi la captura no depende de la version del extractor.
- Cada registro lleva la marca de tiempo de captura y el error si lo hubo.
- Pensado para correrse en Kali o en una VM aislada (sitios de phishing activos).

Entrada : CSV con columnas url,label[,source]  (ej: data_and_results/openphish_urls_CLEAN.csv)
Salida  : JSONL, una linea por URL, en el directorio --out

Uso:
  python experiments/capture_pages.py --input ..\\data_and_results\\openphish_urls_CLEAN.csv --out captures\\run1.jsonl
"""
import argparse
import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
import urllib3

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
from config import SETTINGS  # noqa: E402

_C = SETTINGS["capture"]
MAX_HTML_BYTES = int(_C["max_html_bytes"])
USER_AGENT = _C["user_agent"]
ACCEPT_LANGUAGE = _C["accept_language"]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def capture_http(url: str, timeout: float, verify_tls: bool) -> dict:
    rec = {"http_status": None, "final_url": None, "redirects": 0,
           "response_headers": None, "html": None, "html_truncated": False, "http_error": None}
    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT,
                                          "Accept-Language": ACCEPT_LANGUAGE},
                            timeout=timeout, verify=verify_tls, allow_redirects=True, stream=True)
        rec["http_status"] = resp.status_code
        rec["final_url"] = resp.url
        rec["redirects"] = len(resp.history)
        rec["response_headers"] = dict(resp.headers)
        raw = b""
        for chunk in resp.iter_content(chunk_size=65536):
            raw += chunk
            if len(raw) > MAX_HTML_BYTES:
                rec["html_truncated"] = True
                break
        resp.close()
        rec["html"] = raw.decode(resp.encoding or "utf-8", errors="replace")
    except Exception as e:  # red, DNS, TLS, timeout
        rec["http_error"] = f"{type(e).__name__}: {e}"
    return rec


def capture_whois(url: str) -> dict:
    from urllib.parse import urlparse
    host = (urlparse(url).netloc or "").split(":")[0].lower()
    rec = {"whois_domain": host, "whois_creation_date": None, "whois_error": None}
    try:
        import whois as python_whois
        w = python_whois.whois(host)
        cd = w.creation_date
        if isinstance(cd, list):
            cd = cd[0]
        rec["whois_creation_date"] = cd.isoformat() if cd else None
    except Exception as e:
        rec["whois_error"] = f"{type(e).__name__}: {e}"
    return rec


def read_urls(path: Path, limit: int | None):
    with open(path, newline="", encoding="utf-8-sig") as f:
        for i, row in enumerate(csv.DictReader(f)):
            if limit and i >= limit:
                break
            url = (row.get("url") or "").strip()
            if url:
                yield url, row.get("label", ""), row.get("source", "")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--timeout", type=float, default=float(_C["timeout_s"]))
    ap.add_argument("--delay", type=float, default=float(_C["delay_s"]), help="segundos entre URLs")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--no-whois", action="store_true")
    ap.add_argument("--insecure", action="store_true",
                    help="no verificar TLS (los sitios de phishing suelen tener certificados invalidos; "
                         "se registra igualmente el error)")
    args = ap.parse_args()

    if args.insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(args.out, "a", encoding="utf-8") as out:
        for url, label, source in read_urls(args.input, args.limit):
            rec = {"url": url, "label": label, "source": source,
                   "captured_at_utc": utc_now()}
            rec.update(capture_http(url, args.timeout, verify_tls=bool(_C["verify_tls"]) and not args.insecure))
            if not args.no_whois:
                rec.update(capture_whois(url))
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            n += 1
            print(f"[{n}] {rec['http_status']} {url}", flush=True)
            time.sleep(args.delay)
    print(f"Capturadas {n} URLs -> {args.out}")


if __name__ == "__main__":
    main()
