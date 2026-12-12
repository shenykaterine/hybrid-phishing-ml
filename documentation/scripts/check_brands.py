import joblib
brand_tokens = joblib.load(r"C:\Users\Ray Giancarlo\Desktop\PROJECT\outputs\known_brand_tokens.pkl")

print(f"Total tokens: {len(brand_tokens)}\n")

for brand in ["instagram", "google", "facebook", "paypal", "amazon", "netflix", "microsoft", "apple", "whatsapp"]:
    if brand in brand_tokens:
        print(f"[SI] {brand}: {brand_tokens[brand]}")
    else:
        print(f"[NO] {brand}: no aparece en el artefacto")