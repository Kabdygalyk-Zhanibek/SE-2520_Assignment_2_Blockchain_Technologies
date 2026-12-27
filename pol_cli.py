import os
from pos_chain import load_pos_chain
from RSA import pub_to_str
from wallet import create_account, load_wallet

def init_chain_and_wallet(chain_path: str, wallet_path: str, starter_name: str = "Victor"):
    wallet = load_wallet(wallet_path)
    if starter_name not in wallet["accounts"]:
        victor = create_account(wallet_path, starter_name)
    else:
        victor = wallet["accounts"][starter_name]

    state = load_pos_chain(
        chain_path,
        starter_validator=starter_name,
        starter_address=victor["address"],
    )
    state["names"][victor["address"]] = starter_name
    return state, victor