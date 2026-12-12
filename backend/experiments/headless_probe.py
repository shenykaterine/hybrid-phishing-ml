"""Prueba headless (solo lectura): visita URLs con Chromium, sin enviar formularios, sin descargas.
Guarda titulo, codigo final, URL final y largo del texto visible."""
import sys, json, re, csv
from pathlib import Path
from playwright.sync_api import sync_playwright

inp, out = Path(sys.argv[1]), Path(sys.argv[2])
urls = [r["url"] for r in csv.DictReader(open(inp, encoding="utf-8-sig"))]
with sync_playwright() as p, open(out, "w", encoding="utf-8") as fo:
    b = p.chromium.launch(headless=True)
    ctx = b.new_context(accept_downloads=False, ignore_https_errors=False)
    for u in urls:
        pg = ctx.new_page()
        rec = {"url": u}
        try:
            r = pg.goto(u, timeout=20000, wait_until="domcontentloaded")
            pg.wait_for_timeout(2000)
            rec.update({"status": r.status if r else None, "final_url": pg.url,
                        "title": pg.title()[:120],
                        "text_len": len(pg.inner_text("body")) if pg.query_selector("body") else 0,
                        "has_password": pg.query_selector('input[type="password"]') is not None})
        except Exception as e:
            rec["error"] = type(e).__name__
        fo.write(json.dumps(rec, ensure_ascii=False) + "\n"); fo.flush()
        pg.close()
    b.close()
print("listo", len(urls))
