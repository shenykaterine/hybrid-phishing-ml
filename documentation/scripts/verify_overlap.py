# verify_overlap.py (VERSION CORREGIDA - detecta columna 'url' sin importar mayus/minus)
import pandas as pd
import os

print("\n" + "="*80)
print("VERIFICACION: OPENPHISH vs PHIUSIIL")
print("="*80)

# RUTA CORRECTA
csv_path = r"C:\Users\Ray Giancarlo\Desktop\PROJECT\data_and_results\PhiUSIIL_Phishing_Legtimate_URL_Dataset.csv"

# Verificar que existe
if not os.path.exists(csv_path):
    print(f"[ERROR] Archivo no encontrado: {csv_path}")
    exit(1)


def find_url_col(df, df_name="dataframe"):
    """Busca la columna de URL sin importar mayusculas/minusculas ni espacios."""
    for c in df.columns:
        if c.strip().lower() == "url":
            return c
    raise KeyError(
        f"No se encontro columna 'url' en {df_name}. "
        f"Columnas disponibles: {df.columns.tolist()}"
    )


print(f"\n[1] Cargando PhiUSIIL...")
df_phiusiil = pd.read_csv(csv_path)
print(f"    Total: {len(df_phiusiil):,} URLs")
print(f"    Columnas detectadas: {df_phiusiil.columns.tolist()}")

print(f"\n[2] Cargando OpenPhish...")
df_openphish = pd.read_csv("openphish_urls.csv")
print(f"    Total: {len(df_openphish):,} URLs")
print(f"    Columnas detectadas: {df_openphish.columns.tolist()}")

# Detectar columnas reales (case-insensitive)
phi_col = find_url_col(df_phiusiil, "PhiUSIIL")
open_col = find_url_col(df_openphish, "OpenPhish")
print(f"\n    -> Usando columna '{phi_col}' en PhiUSIIL")
print(f"    -> Usando columna '{open_col}' en OpenPhish")


# Normalizar URLs
def normalize_url(url):
    """Normalizar para comparacion justa"""
    url = str(url).lower().strip()
    url = url.replace("https://", "").replace("http://", "")
    url = url.replace("www.", "")
    url = url.rstrip("/")
    if "/" in url:
        url = url.split("/")[0]
    return url


print(f"\n[3] Normalizando URLs...")
phiusiil_urls = set(df_phiusiil[phi_col].apply(normalize_url))
openphish_urls = set(df_openphish[open_col].apply(normalize_url))
print(f"    PhiUSIIL normalizadas: {len(phiusiil_urls):,}")
print(f"    OpenPhish normalizadas: {len(openphish_urls):,}")

# Buscar overlap
print(f"\n[4] Buscando coincidencias...")
overlap = phiusiil_urls & openphish_urls
print(f"    URLs en comun: {len(overlap)}")

if len(overlap) > 0:
    print(f"\n[!] ADVERTENCIA: {len(overlap)} URLs podrian estar en comun")
    print(f"    Ejemplos (primeras 5):")
    for url in list(overlap)[:5]:
        print(f"      - {url}")

    # Remover del dataset OpenPhish
    print(f"\n[5] Removiendo URLs comunes...")
    df_openphish_clean = df_openphish[
        ~df_openphish[open_col].apply(normalize_url).isin(phiusiil_urls)
    ].copy()

    print(f"    URLs despues de limpiar: {len(df_openphish_clean)}")
    df_openphish_clean.to_csv("openphish_urls_CLEAN.csv", index=False)
    print(f"    Guardado en: openphish_urls_CLEAN.csv")
else:
    print(f"\n[OK] PERFECTO: 100% disjuntos")
    print(f"    OpenPhish puede usarse sin riesgo de leakage")
    df_openphish.to_csv("openphish_urls_CLEAN.csv", index=False)

print(f"\n" + "="*80)
print(f"CONCLUSION:")
print(f"="*80)
print(f"PhiUSIIL (entrenamiento):  {len(df_phiusiil):,} URLs (2015-2018)")
print(f"OpenPhish (demostracion):  {len(df_openphish):,} URLs (2024-2026)")
print(f"Overlap:                   {len(overlap)} URLs")
if len(overlap) == 0:
    print(f"Status:                    SEGURO PARA DEMO")
else:
    print(f"Status:                    LIMPIADO - {len(overlap)} removidas")
print(f"="*80 + "\n")