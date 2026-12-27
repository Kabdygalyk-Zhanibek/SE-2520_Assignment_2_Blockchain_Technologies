import argparse
from typing import Any

from wallet import create_account, load_wallet
from pos_chain import (
    balances_for_address,
    build_utxo_set,
    choose_validator,
    create_pos_block,
    create_signed_tx,
    load_pos_chain,
    make_faucet_tx,
    save_pos_chain,
    verify_pos_chain,
)
from RSA import short_addr, str_to_pub
from wallet import create_account, load_wallet

def ensure_starter_setup(chain_path: str, wallet_path: str, starter_name: str) -> str:
    wallet = load_wallet(wallet_path)
    starter_acc = wallet.get("accounts", {}).get(starter_name)
    if starter_acc is None:
        starter_acc = create_account(wallet_path, starter_name)
    starter_addr = starter_acc["address"]

    state = load_pos_chain(
        chain_path,
        starter_validator=starter_name,
        starter_address=starter_addr,
    )
    if state.get("names", {}).get(starter_addr) != starter_name:
        state.setdefault("names", {})[starter_addr] = starter_name
        save_pos_chain(chain_path, state)
    return starter_addr


def va_print_menu(state: dict[str, Any], wallet_path: str, chain_path: str) -> None:
    print("=== PoS Blockchain ===")
    print(f"file: {chain_path} | wallet: {wallet_path} | blocks: {len(state['blocks'])}")
    print("1. Create account (+100 faucet)")
    print("2. Show accounts & balances")
    print("3. Send coins")
    print("4. Stake / Unstake")
    print("5. Create block (PoS)")
    print("6. Verify chain")
    print("7. Explorer: block / tx / account")
    print("0. Exit")
    print("View: virtual assistant")


def find_tx(state: dict[str, Any], tx_id: str) -> tuple[str, int | None, dict[str, Any] | None]:
    for ptx in state.get("pending_transactions", []):
        if ptx["id"] == tx_id:
            return "waiting", None, ptx
    for blk in state["blocks"]:
        for tx in blk["transactions"]:
            if tx["id"] == tx_id:
                return "confirmed", blk["header"]["index"], tx
    return "not found", None, None


def collect_pub_keys(state: dict[str, Any], wallet: dict[str, Any]) -> dict[str, tuple[int, int]]:
    pubs: dict[str, tuple[int, int]] = {}
    for acc in wallet.get("accounts", {}).values():
        pubs[acc["address"]] = tuple(acc["public_key"])

    starter_addr = state.get("starter_address")
    if starter_addr and starter_addr not in pubs and ":" in starter_addr:
        try:
            pubs[starter_addr] = str_to_pub(starter_addr)
        except ValueError:
            pass

    for addr in state.get("names", {}):
        if addr not in pubs and ":" in addr:
            try:
                pubs[addr] = str_to_pub(addr)
            except ValueError:
                pass
    return pubs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--chain", default="pos_chain.json")
    parser.add_argument("--wallet", default="wallet_local.json")
    parser.add_argument("--starter", default="Victor")
    args = parser.parse_args()

    starter_addr = ensure_starter_setup(args.chain, args.wallet, args.starter)

    while True:
        state = load_pos_chain(
            args.chain,
            starter_validator=args.starter,
            starter_address=starter_addr,
        )
        wallet = load_wallet(args.wallet)
        va_print_menu(state, args.wallet, args.chain)
        cmd = input("> ").strip()

        if cmd == "1":
            name = input("Account name: ").strip()
            acc = create_account(args.wallet, name)
            state["names"][acc["address"]] = acc["name"]
            state["pending_transactions"].append(make_faucet_tx(acc["address"]))
            save_pos_chain(args.chain, state)
            print(f"Created {name} ({short_addr(acc['address'])}) with queued faucet.")
        elif cmd == "2":
            utxo = build_utxo_set(state["blocks"])
            for addr, name in state.get("names", {}).items():
                avail, locked = balances_for_address(utxo, addr)
                print(f"{name} ({short_addr(addr)}): available={avail}, locked={locked}")
        elif cmd == "3":
            sender = input("From: ").strip()
            receiver = input("To: ").strip()
            amount = int(input("Amount: ").strip())
            note = input("Note: ").strip()
            s_acc = wallet["accounts"].get(sender)
            r_addr = wallet["accounts"].get(receiver, {}).get("address", receiver)
            if not s_acc:
                print("Sender not in wallet")
                continue
            ok, reason, tx = create_signed_tx(
                "transfer", s_acc, [{"address": r_addr, "amount": amount, "locked": False}], state, note=note
            )
            if not ok or tx is None:
                print(f"Rejected: {reason}")
            else:
                state["pending_transactions"].append(tx)
                save_pos_chain(args.chain, state)
                print(f"Queued tx {tx['id'][:12]}...")
        elif cmd == "4":
            mode = input("stake or unstake: ").strip()
            name = input("Account: ").strip()
            amount = int(input("Amount: ").strip())
            acc = wallet["accounts"].get(name)
            if not acc:
                print("Account not in wallet")
                continue
            locked_out = mode == "stake"
            ok, reason, tx = create_signed_tx(
                mode, acc, [{"address": acc["address"], "amount": amount, "locked": locked_out}], state, note=mode
            )
            if not ok or tx is None:
                print(f"Rejected: {reason}")
            else:
                state["pending_transactions"].append(tx)
                save_pos_chain(args.chain, state)
        elif cmd == "5":
            ok, msg, blk = create_pos_block(args.chain, wallet)
            if not ok or blk is None:
                print(msg)
            else:
                h = blk["header"]
                print(f"Block #{h['index']} by {h['validator']} | hash={blk['hash']} | merkle={h['merkle_root']}")
        elif cmd == "6":
            pubs = collect_pub_keys(state, wallet)
            _, msg = verify_pos_chain(state, pubs)
            print(msg)
        elif cmd == "7":
            sub = input("block / tx / account: ").strip()
            if sub == "block":
                idx = int(input("Block index: ").strip())
                print(state["blocks"][idx])
            elif sub == "tx":
                tx_id = input("Tx id: ").strip()
                print(find_tx(state, tx_id))
            elif sub == "account":
                name = input("Account name: ").strip()
                addr = wallet["accounts"][name]["address"]
                for blk in state["blocks"]:
                    for tx in blk["transactions"]:
                        if any(o["address"] == addr for o in tx["outputs"]):
                            print(blk["header"]["index"], tx["id"][:12], tx["type"])
        elif cmd == "0":
            break


if __name__ == "__main__":  
    main()  
