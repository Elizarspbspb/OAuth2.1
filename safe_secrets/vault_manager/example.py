import os
import requests

VAULT_URL = os.getenv("VAULT_ADDR", "http://localhost:8200")
VAULT_TOKEN = os.getenv("VAULT_TOKEN", "root-dev-token")

def get_secret_from_vault():
    headers = {"X-Vault-Token": VAULT_TOKEN}
    resp = requests.get(f"{VAULT_URL}/v1/secret/data/myapp", headers=headers)
    resp.raise_for_status()
    return resp.json()["data"]["data"]["JWT_SECRET"]

print("Загруженный секрет из Vault:", get_secret_from_vault())