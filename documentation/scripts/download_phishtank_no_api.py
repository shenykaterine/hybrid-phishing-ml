# download_openphish.py
"""
Descargar URLs de phishing de OpenPhish
- Sin registro requerido
- Feed actualizado diariamente
- 50K+ URLs verificadas
"""

import requests
import pandas as pd
from datetime import datetime

class OpenPhishDownloader:
    def __init__(self):
        self.base_url = "https://openphish.com"
        self.user_agent = "phishing-detection-unmsm/1.0"
        
    def download_feed(self, output_path="openphish_urls.csv"):
        """
        Descargar feed de OpenPhish
        Formato: Una URL por línea, todas son phishing confirmado
        """
        print("[*] Descargando OpenPhish feed...")
        
        url = f"{self.base_url}/feed.txt"
        
        headers = {"User-Agent": self.user_agent}
        
        try:
            print(f"[*] Conectando a: {url}")
            response = requests.get(url, headers=headers, timeout=30)
            response.raise_for_status()
            
            # Parsear URLs
            urls = [line.strip() for line in response.text.split('\n') if line.strip()]
            
            print(f"[✓] Total URLs descargadas: {len(urls):,}")
            
            # Crear DataFrame
            df = pd.DataFrame({
                'url': urls,
                'source': 'OpenPhish',
                'label': 1,  # 1 = phishing
                'download_time': datetime.now().isoformat()
            })
            
            # Guardar
            df.to_csv(output_path, index=False)
            print(f"[✓] Guardado en: {output_path}")
            
            return df
            
        except Exception as e:
            print(f"[!] Error: {e}")
            return None

if __name__ == "__main__":
    downloader = OpenPhishDownloader()
    df = downloader.download_feed()
    
    if df is not None:
        print(f"\n[✓] Listo para usar")
        print(f"    Primeras 5 URLs:")
        for idx, url in enumerate(df['url'].head(5)):
            print(f"      {idx+1}. {url[:60]}...")