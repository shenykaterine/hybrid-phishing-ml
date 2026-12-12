"""
Comparacion automatica con VirusTotal (solo comparador, NO fuente de etiquetas).

- Lee la clave de la variable de entorno VT_API_KEY (nunca se escribe en archivos).
- Para cada URL de prueba consulta /api/v3/urls/{id}. Si VT no la conoce (404),
  la envia con POST /api/v3/urls y la deja marcada como pendiente.
- Respeta la cuota gratuita (4 consultas por minuto).
- Guarda la respuesta resumida (stats y veredicto) en JSONL, local, fuera del repositorio.

Entrada : CSV con columnas url,label (label 1 = phishing segun feed, 0 = legitimo)
Salida  : JSONL con url, label, http, vt_malicious, vt_suspicious, vt_flagged, pending

Uso: set VT_API_KEY=... && python experiments/vt_compare.py --input X.csv --out Y.jsonl
"""
import os
import sys
import csv
import json
import time
import base64
import argparse
from pathlib import Path

import requests

VT = "https://www.virustotal.com/api/v3"
MIN_INTERVAL_S = 15.5  # cuota gratuita: 4 por minuto


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def lookup(session, key, url):
    r = session.get(f"{VT}/urls/{url_id(url)}", headers={"x-apikey": key}, timeout=30)
    if r.status_code == 404:
        return {"http": 404, "pending": True}
    r.raise_for_status()
    stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
    mal = int(stats.get("malicious", 0))
    sus = int(stats.get("suspicious", 0))
    return {"http": r.status_code, "pending": False, "vt_malicious": mal, "vt_suspicious": sus,
            "vt_flagged": int(mal >= 1 or sus >= 1)}


def submit(session, key, url):
    r = session.post(f"{VT}/urls", headers={"x-apikey": key}, data={"url": url}, timeout=30)
    return {"submit_http": r.status_code}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    key = os.environ.get("VT_API_KEY")
    if not key:
        sys.exit("Falta la variable de entorno VT_API_KEY")

    done = set()
    if args.out.exists():
        with open(args.out, encoding="utf-8") as f:
            done = {json.loads(l)["url"] for l in f if l.strip()}

    with open(args.input, encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["url"] not in done]

    session = requests.Session()
    last = 0.0
    with open(args.out, "a", encoding="utf-8") as out:
        for i, row in enumerate(rows, 1):
            wait = MIN_INTERVAL_S - (time.time() - last)
            if wait > 0:
                time.sleep(wait)
            try:
                res = lookup(session, key, row["url"])
                last = time.time()
                if res.get("pending"):
                    time.sleep(MIN_INTERVAL_S)
                    res.update(submit(session, key, row["url"]))
                    last = time.time()
            except requests.RequestException as e:
                res = {"http": None, "pending": None, "error": type(e).__name__}
                last = time.time()
            rec = {"url": row["url"], "label": int(row["label"]), **res}
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            print(f"[{i}/{len(rows)}] {rec.get('http')} label={rec['label']} flagged={rec.get('vt_flagged')}", flush=True)


if __name__ == "__main__":
    main()
