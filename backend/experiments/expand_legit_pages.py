"""
Amplia la muestra legitima con paginas internas y de login de los mismos sitios.

Para cada sitio legitimo cuya pagina principal respondio HTTP 200:
  - 1 enlace interno (mismo host) tomado del HTML de la pagina principal
  - sondas de login: /login, /signin, /iniciar-sesion (pueden dar 404: es esperado)

Genera un CSV de entrada compatible con experiments/capture_pages.py.
Solo lee las paginas ya capturadas (no rastrea mas alla de la pagina principal).

Uso:
  python experiments/expand_legit_pages.py --captures ..\\data_and_results\\captures\\legit_run1.jsonl --out ..\\data_and_results\\captures\\legit_expansion_input.csv
"""
import argparse
import csv
import json
from pathlib import Path
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

import sys
from pathlib import Path as _P
sys.path.insert(0, str(_P(__file__).resolve().parent.parent))
from config import SETTINGS  # noqa: E402

LOGIN_PATHS = SETTINGS["experiments"]["login_paths"]
SKIP_EXT = tuple(SETTINGS["experiments"]["skip_extensions"])


def internal_links(page_url: str, html: str, max_links: int = 1):
    host = urlparse(page_url).netloc.lower()
    soup = BeautifulSoup(html, "html.parser")
    found = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        absu = urljoin(page_url, href).split("#")[0]
        p = urlparse(absu)
        if p.scheme not in ("http", "https") or p.netloc.lower() != host:
            continue
        if p.path.lower().endswith(SKIP_EXT):
            continue
        if absu.rstrip("/") == page_url.rstrip("/"):
            continue
        if absu not in found:
            found.append(absu)
        if len(found) >= max_links:
            break
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--captures", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    with open(args.captures, encoding="utf-8") as f:
        recs = [json.loads(l) for l in f if l.strip()]
    base = [r for r in recs if r.get("http_status") == 200 and r.get("html")]

    seen = set()
    rows = []
    for r in base:
        host_base = f"{urlparse(r['url']).scheme}://{urlparse(r['url']).netloc}"
        for link in internal_links(r["url"], r["html"], max_links=1):
            if link not in seen:
                seen.add(link); rows.append((link, "legit_internal_link", "crawl_1_link"))
        for p in LOGIN_PATHS:
            u = host_base + p
            if u not in seen:
                seen.add(u); rows.append((u, "legit_login_probe", "login_path"))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "label", "source", "selection"])
        for u, src, sel in rows:
            w.writerow([u, 0, src, sel])
    n_int = sum(1 for r in rows if r[1] == "legit_internal_link")
    print(f"Sitios base: {len(base)} | URLs nuevas: {len(rows)} (internas: {n_int}, sondas login: {len(rows) - n_int})")
    print(f"Guardado en: {args.out}")


if __name__ == "__main__":
    main()
