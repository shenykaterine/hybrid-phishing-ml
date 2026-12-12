import pandas as pd
import os
import shutil

base_dir = r'C:\Users\Ray Giancarlo\Desktop\PROJECT'
csv_path = os.path.join(base_dir, 'data_and_results', 'PhiUSIIL_Phishing_Legtimate_URL_Dataset.csv')
data_dir = os.path.join(base_dir, 'data_and_results')
mlops_dir = r'C:\Users\Ray Giancarlo\Desktop\UNMSM_Hybrid_Phishing_Detection_MLOps'

print("1. Procesando dataset completo PhiUSIIL (N = 235,795)...")
df = pd.read_csv(csv_path)
df_clean = df.dropna(subset=['URL'])

# En PhiUSIIL: label 0 = Phishing, label 1 = Legítimo
phish_df = df_clean[df_clean['label'] == 0][['URL']].copy()
legit_df = df_clean[df_clean['label'] == 1][['URL']].copy()

phish_df['LABEL'] = 0
phish_df['DIAGNOSTICO_SOC'] = 'PHISHING_ATTACK'

legit_df['LABEL'] = 1
legit_df['DIAGNOSTICO_SOC'] = 'LEGITIMATE_WEBSITE'

# 1. Archivo exclusivo de Phishing (TXT & CSV)
phish_txt_path = os.path.join(data_dir, 'phiusiil_phishing_urls_only.txt')
phish_csv_path = os.path.join(data_dir, 'phiusiil_phishing_urls_only.csv')

print(f"2. Generando archivos de solo PHISHING ({len(phish_df):,} URLs)...")
with open(phish_txt_path, 'w', encoding='utf-8') as f:
    f.write("=========================================================================\n")
    f.write("UNIVERSIDAD NACIONAL MAYOR DE SAN MARCOS — MAESTRÍA EN CIBERSEGURIDAD\n")
    f.write(f"REGISTRO EXCLUSIVO: URLs DE PHISHING CONFIRMADO (Total: {len(phish_df):,} URLs)\n")
    f.write("=========================================================================\n\n")
    for i, u in enumerate(phish_df['URL'], 1):
        f.write(f"[{i:06d}] PHISHING_ATTACK -> {u}\n")

phish_df.to_csv(phish_csv_path, index=False)

# 2. Archivo exclusivo Legítimo (TXT & CSV)
legit_txt_path = os.path.join(data_dir, 'phiusiil_legitimate_urls_only.txt')
legit_csv_path = os.path.join(data_dir, 'phiusiil_legitimate_urls_only.csv')

print(f"3. Generando archivos de solo LEGÍTIMAS ({len(legit_df):,} URLs)...")
with open(legit_txt_path, 'w', encoding='utf-8') as f:
    f.write("=========================================================================\n")
    f.write("UNIVERSIDAD NACIONAL MAYOR DE SAN MARCOS — MAESTRÍA EN CIBERSEGURIDAD\n")
    f.write(f"REGISTRO EXCLUSIVO: URLs LEGÍTIMAS VERIFICADAS (Total: {len(legit_df):,} URLs)\n")
    f.write("=========================================================================\n\n")
    for i, u in enumerate(legit_df['URL'], 1):
        f.write(f"[{i:06d}] LEGITIMATE_WEBSITE -> {u}\n")

legit_df.to_csv(legit_csv_path, index=False)

# 3. Archivo consolidado CSV etiquetado completo
combined_df = pd.concat([phish_df, legit_df], ignore_index=True)
combined_csv_path = os.path.join(data_dir, 'phiusiil_labeled_urls_complete.csv')
combined_df.to_csv(combined_csv_path, index=False)

print("\nArchivos generados exitosamente en data_and_results/:")
print(f"  • phiusiil_phishing_urls_only.txt ({os.path.getsize(phish_txt_path)/(1024*1024):.2f} MB)")
print(f"  • phiusiil_phishing_urls_only.csv ({os.path.getsize(phish_csv_path)/(1024*1024):.2f} MB)")
print(f"  • phiusiil_legitimate_urls_only.txt ({os.path.getsize(legit_txt_path)/(1024*1024):.2f} MB)")
print(f"  • phiusiil_legitimate_urls_only.csv ({os.path.getsize(legit_csv_path)/(1024*1024):.2f} MB)")
print(f"  • phiusiil_labeled_urls_complete.csv ({os.path.getsize(combined_csv_path)/(1024*1024):.2f} MB)")

# Sincronizar a la carpeta MLOps si existe
if os.path.exists(mlops_dir):
    target_data_dir = os.path.join(mlops_dir, 'data_and_results')
    for fname in ['phiusiil_phishing_urls_only.txt', 'phiusiil_phishing_urls_only.csv',
                  'phiusiil_legitimate_urls_only.txt', 'phiusiil_legitimate_urls_only.csv',
                  'phiusiil_labeled_urls_complete.csv']:
        shutil.copy2(os.path.join(data_dir, fname), os.path.join(target_data_dir, fname))
    print("\nSincronizados a UNMSM_Hybrid_Phishing_Detection_MLOps/data_and_results/")
