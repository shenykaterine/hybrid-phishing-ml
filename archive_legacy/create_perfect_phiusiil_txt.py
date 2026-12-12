import pandas as pd
import os
import shutil

base_dir = r'C:\Users\Ray Giancarlo\Desktop\PROJECT'
csv_path = os.path.join(base_dir, 'data_and_results', 'PhiUSIIL_Phishing_Legtimate_URL_Dataset.csv')
txt_out_path = os.path.join(base_dir, 'data_and_results', 'all_phiusiil_urls.txt')
mlops_dir = r'C:\Users\Ray Giancarlo\Desktop\UNMSM_Hybrid_Phishing_Detection_MLOps'

print("1. Procesando dataset completo PhiUSIIL (N = 235,795)...")
df = pd.read_csv(csv_path)
df_clean = df.dropna(subset=['URL'])

# En PhiUSIIL: label 0 = Phishing, label 1 = Legítimo
phish_urls = df_clean[df_clean['label'] == 0]['URL'].tolist()
legit_urls = df_clean[df_clean['label'] == 1]['URL'].tolist()

print(f"Total Phishing (label = 0): {len(phish_urls):,} URLs")
print(f"Total Legítimas (label = 1): {len(legit_urls):,} URLs")

print(f"2. Escribiendo archivo formal: {txt_out_path}...")

with open(txt_out_path, 'w', encoding='utf-8') as f:
    f.write("========================================================================================\n")
    f.write("UNIVERSIDAD NACIONAL MAYOR DE SAN MARCOS — MAESTRÍA EN CIBERSEGURIDAD\n")
    f.write("REGISTRO COMPLETO DE URLs DEL DATASET OFICIAL PHIUSIIL (N = 235,795 MUESTRAS)\n")
    f.write("========================================================================================\n\n")
    
    f.write(f"RESUMEN ESTADÍSTICO DEL DATASET:\n")
    f.write(f"  • Total Muestras Procesadas: {len(df_clean):,} URLs\n")
    f.write(f"  • URLs de Phishing Confirmado (label = 0): {len(phish_urls):,} URLs ({len(phish_urls)/len(df_clean)*100:.2f}%)\n")
    f.write(f"  • URLs Legítimas Verificadas (label = 1): {len(legit_urls):,} URLs ({len(legit_urls)/len(df_clean)*100:.2f}%)\n\n")
    
    f.write("========================================================================================\n")
    f.write(f"SECCIÓN 1: URLs DE PHISHING CONFIRMADO (label = 0 | Total: {len(phish_urls):,} URLs)\n")
    f.write("========================================================================================\n")
    for i, u in enumerate(phish_urls, 1):
        f.write(f"[{i:06d}] {u}\n")
        
    f.write("\n\n========================================================================================\n")
    f.write(f"SECCIÓN 2: URLs LEGÍTIMAS VERIFICADAS (label = 1 | Total: {len(legit_urls):,} URLs)\n")
    f.write("========================================================================================\n")
    for i, u in enumerate(legit_urls, 1):
        f.write(f"[{i:06d}] {u}\n")

file_size_mb = os.path.getsize(txt_out_path) / (1024 * 1024)
print(f"Archivo all_phiusiil_urls.txt creado exitosamente ({file_size_mb:.2f} MB).")

# Copiar a la carpeta UNMSM_Hybrid_Phishing_Detection_MLOps si existe
if os.path.exists(mlops_dir):
    shutil.copy2(txt_out_path, os.path.join(mlops_dir, 'data_and_results', 'all_phiusiil_urls.txt'))
    print("Sincronizado a UNMSM_Hybrid_Phishing_Detection_MLOps/data_and_results/")
