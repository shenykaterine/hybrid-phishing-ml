"""Recalcula WHOIS para URLs cuyo dominio registrable es de segundo nivel de pais (.gov.uk, .com.br...)."""
import sys, json
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pandas as pd
from src.url_lexical import _apex_domain, _registrable_label_count
import ablacion_capas as A
import whois as python_whois

def host(u):
    return urlparse(u if "://" in u else "http://" + u).netloc.lower().split(":")[0]

urls = set()
tr, te = A.load_data()
for df in [tr, te, pd.read_csv(A.CAP/"features_phish_test_holdout.csv"), pd.read_csv(A.CAP/"features_legit_test_phiusiil.csv")]:
    for u in df["url"]:
        h = host(u).split(".")
        if len(h) >= 3 and _registrable_label_count(h) == 3:
            urls.add(u)
print("URLs a recalcular:", len(urls), flush=True)
cache = {}
for i, u in enumerate(sorted(urls), 1):
    apex = _apex_domain(u)
    age, ok = 0.0, False
    try:
        cd = python_whois.whois(apex).creation_date
        if isinstance(cd, list): cd = cd[0]
        if cd:
            if cd.tzinfo is None: cd = cd.replace(tzinfo=timezone.utc)
            age = float(max(0, (datetime.now(timezone.utc) - cd).days // 30)); ok = True
    except Exception as e:
        pass
    cache[u] = {"apex": apex, "age": age, "ok": ok}
    if i % 20 == 0:
        print(i, "de", len(urls), flush=True)
        json.dump(cache, open(A.CAP/"whois_cache_sld.json", "w", encoding="utf-8"), ensure_ascii=False)
json.dump(cache, open(A.CAP/"whois_cache_sld.json", "w", encoding="utf-8"), ensure_ascii=False)
print("TERMINADO", sum(v["ok"] for v in cache.values()), "con WHOIS de", len(cache), flush=True)
