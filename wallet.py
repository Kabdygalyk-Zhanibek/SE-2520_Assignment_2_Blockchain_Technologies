import json
import os
from typing import Any

from RSA import generate_keys, pub_to_str  


def load_wallet(path: str) -> dict[str, Any]:  
    if not os.path.exists(path):  
        return {"accounts": {}}  
    with open(path, "r", encoding="utf-8") as f:  
        return json.load(f)  


def save_wallet(path: str, data: dict[str, Any]) -> None:  
    folder = os.path.dirname(os.path.abspath(path))  
    if folder:  
        os.makedirs(folder, exist_ok=True)  
    with open(path, "w", encoding="utf-8") as f:  
        json.dump(data, f, indent=2)  


def create_account(wallet_path: str, name: str, bits: int = 512) -> dict[str, Any]:  
    wallet = load_wallet(wallet_path)  
    if name in wallet["accounts"]:  
        return wallet["accounts"][name]  
    pub, priv = generate_keys(bits=bits)  
    entry = {  
        "name": name,  
        "address": pub_to_str(pub),  
        "public_key": [pub[0], pub[1]],  
        "private_key": [priv[0], priv[1]],  
    }  
    wallet["accounts"][name] = entry  
    save_wallet(wallet_path, wallet)  
    return entry  