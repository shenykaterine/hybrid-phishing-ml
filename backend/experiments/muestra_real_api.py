"""Pasa la muestra real por la API (flujo completo: captura, WHOIS, prediccion). Guarda cada resultado."""
import json, time, requests, pandas as pd
from pathlib import Path
BASE = Path(__file__).resolve().parent.parent.parent / "data_and_results" / "external" / "muestra_real"
df = pd.read_csv(BASE / "muestra_real.csv")
out = BASE / "resultados_api.jsonl"
done = set()
if out.exists():
    done = {json.loads(l)["url"] for l in open(out, encoding="utf-8") if l.strip()}
with open(out, "a", encoding="utf-8") as f:
    for i, r in df.iterrows():
        if r.url in done: continue
        t0 = time.time()
        try:
            resp = requests.post("http://127.0.0.1:8000/predict_url", json={"url": r.url}, timeout=200)
            d = resp.json()
            rec = {"url": r.url, "label": int(r.label), "fuente": r.fuente, "status": resp.status_code,
                   "verdict": d.get("label"), "reliable": d.get("verdict_reliable"),
                   "p_phish": (d.get("probabilities") or {}).get("phishing"),
                   "latency_ms": d.get("total_processing_latency_ms")}
        except Exception as e:
            rec = {"url": r.url, "label": int(r.label), "fuente": r.fuente, "error": str(e)[:200]}
        f.write(json.dumps(rec, ensure_ascii=False) + "\n"); f.flush()
        print(i + 1, len(df), round(time.time() - t0, 1), flush=True)
print("TERMINADO", flush=True)
