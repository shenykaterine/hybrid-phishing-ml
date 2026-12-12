"""
Calcula las features (lexicas + HTML + WHOIS) a partir de las capturas guardadas
por experiments/capture_pages.py. No hace red.

Usa EXACTAMENTE las mismas funciones que el extractor en vivo:
  - src/url_lexical.lexical_features
  - src/html_features.html_features
Igual que en vivo, las features HTML solo existen si la respuesta fue HTTP 200.

Limitacion conocida: la captura guarda el numero de redirecciones, no sus URLs,
asi que NoOfSelfRedirect queda en 0 (en vivo si se calcula).

Uso:
  python experiments/features_from_captures.py --captures ..\\data_and_results\\captures\\phish_run1.jsonl --out ..\\data_and_results\\captures\\features_phish_run1.csv
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

import pandas as pd
from src.url_lexical import lexical_features
from src.html_features import html_features


def normalize_target(raw_url: str) -> str:
    """Misma normalizacion que LiveFeatureExtractor.extract_features (minusculas, esquema)."""
    s = raw_url.lower().strip()
    return s if s.startswith(("http://", "https://")) else "https://" + s


def whois_age_months(creation_iso, captured_iso):
    if not creation_iso or not captured_iso:
        return 0.0
    created = datetime.fromisoformat(creation_iso)
    captured = datetime.fromisoformat(captured_iso)
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    if captured.tzinfo is None:
        captured = captured.replace(tzinfo=timezone.utc)
    return float(max(0, (captured - created).days // 30))


def row_features(rec: dict) -> dict:
    target = normalize_target(rec["url"])
    parsed = urlparse(target)
    domain = parsed.netloc or parsed.path.split("/")[0]
    parts = domain.split(".")

    out = {"url": rec["url"], "label": rec.get("label"), "http_status": rec.get("http_status"),
           "captured_at_utc": rec.get("captured_at_utc")}
    out.update(lexical_features(rec["url"]))
    out.pop("_tld_key", None)

    html_ok = rec.get("http_status") == 200 and bool(rec.get("html"))
    out["_html_disponible"] = 1.0 if html_ok else 0.0
    if html_ok:
        hf = html_features(rec["html"], target, parts, redirect_urls=[])
        hf["NoOfURLRedirect"] = float(rec.get("redirects") or 0)
        out.update(hf)

    out["DomainAgeMonths"] = whois_age_months(rec.get("whois_creation_date"), rec.get("captured_at_utc"))
    out["_whois_disponible"] = 1.0 if rec.get("whois_creation_date") else 0.0
    out["HasPrimaryDomain"] = 1.0 if out["DomainAgeMonths"] > 6 else 0.0
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    # Un registro por linea separada por \n (no splitlines: el HTML puede contener U+2028 u otros separadores)
    with open(args.captures, encoding="utf-8") as f:
        recs = [json.loads(l) for l in f if l.strip()]
    rows = [row_features(r) for r in recs]
    df = pd.DataFrame(rows)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.out, index=False)

    n_html = int(df["_html_disponible"].sum())
    print(f"Registros: {len(df)} | con HTML (HTTP 200): {n_html} | sin HTML: {len(df) - n_html}")
    print(f"Features por registro: {df.shape[1]} columnas en total")
    if n_html:
        sub = df[df["_html_disponible"] == 1.0]
        print("Promedios sobre registros con HTML:")
        for col in ["HasPasswordField", "HasExternalFormSubmit", "Bank", "Pay", "Crypto",
                    "HasCopyrightInfo", "HasTitle", "NoOfExternalRef", "NoOfiFrame"]:
            print(f"  {col}: {sub[col].mean():.3f}")
    print(f"Guardado en: {args.out}")


if __name__ == "__main__":
    main()
