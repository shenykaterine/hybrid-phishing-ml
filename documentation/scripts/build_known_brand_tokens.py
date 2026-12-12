"""
build_known_brand_tokens.py

Construye un artefacto 100% derivado de datos (NO lista manual) que detecta
cuando el texto de una URL contiene el nombre de un dominio legitimo MUY
frecuente en el dataset de entrenamiento, pero el dominio real de la URL
auditada NO coincide con ese dominio.

Ejemplo de lo que detecta:
    URL: instagram-curtidas-gratis.app.ufrj.br
    Apex real: ufrj.br
    Token detectado: "instagram" (aparece 4,812 veces como dominio LEGITIMO
    en PhiUSIIL, es decir, es una marca "conocida" segun tus propios datos)
    -> apex_domain != "instagram.com" -> ALERTA: posible suplantacion de marca

Metodologia (100% programatica, cero opinion humana):
1. Tomar todas las filas legitimas (label=1) del dataset.
2. Extraer el "nombre" de cada dominio (segundo nivel, ej. 'instagram' de
   'instagram.com').
3. Contar frecuencia: si un nombre aparece MUY seguido como dominio legitimo
   real (ej. mas de N veces), se considera una "marca de alta reputacion"
   segun la distribucion empirica del propio dataset.
4. Guardar la lista de (nombre, dominio_real_mas_comun) como .pkl artefacto.

En tiempo real, el extractor solo necesita comparar substrings contra este
artefacto, igual que ya hace con tld_frequencies.pkl.
"""
import pandas as pd
import joblib
import os
from collections import Counter

CSV_PATH = r"C:\Users\Ray Giancarlo\Desktop\PROJECT\data_and_results\PhiUSIIL_Phishing_Legtimate_URL_Dataset.csv"
OUTPUT_PATH = r"C:\Users\Ray Giancarlo\Desktop\PROJECT\outputs\known_brand_tokens.pkl"

# Umbral: cuantas veces debe aparecer un dominio como LEGITIMO en el dataset
# para considerarse una "marca de alta reputacion" (ajustable, es un
# parametro estadistico, no una opinion sobre que marca es importante)
MIN_FREQ_THRESHOLD = 15

print("=" * 80)
print("Construyendo artefacto de tokens de marca (derivado 100% del dataset)")
print("=" * 80)

df = pd.read_csv(CSV_PATH)

legit = df[df["label"] == 1].copy()

def extract_apex_name(domain: str) -> str:
    """Extrae el nombre de segundo nivel (ej. 'instagram' de 'instagram.com')."""
    parts = str(domain).lower().split(".")
    if len(parts) >= 2:
        return parts[-2]
    return parts[0] if parts else ""

legit["apex_name"] = legit["Domain"].apply(extract_apex_name)

# Contar cuantas veces cada nombre de dominio aparece como LEGITIMO
name_counts = Counter(legit["apex_name"])

# Para cada nombre frecuente, encontrar el dominio completo mas comun asociado
brand_tokens = {}
for name, count in name_counts.items():
    if count >= MIN_FREQ_THRESHOLD and len(name) >= 4:  # ignorar nombres muy cortos (ruido)
        matching_domains = legit[legit["apex_name"] == name]["Domain"]
        most_common_domain = matching_domains.mode()[0] if len(matching_domains) > 0 else name
        brand_tokens[name] = {
            "apex_domain_real": most_common_domain,
            "frequency_in_dataset": int(count)
        }

print(f"\n[OK] {len(brand_tokens)} tokens de marca de alta reputacion detectados")
print(f"     (aparecen >= {MIN_FREQ_THRESHOLD} veces como dominio legitimo en el dataset)")
print("\nEjemplos (top 20 por frecuencia):")
sorted_brands = sorted(brand_tokens.items(), key=lambda x: -x[1]["frequency_in_dataset"])
for name, info in sorted_brands[:20]:
    print(f"  {name:20s} -> dominio real mas comun: {info['apex_domain_real']:30s} (n={info['frequency_in_dataset']})")

os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
joblib.dump(brand_tokens, OUTPUT_PATH)
print(f"\n[OK] Guardado en: {OUTPUT_PATH}")