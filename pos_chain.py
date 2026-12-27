from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Any

from hash import sha256  
from merkle_tree import merkle_tree  
from RSA import pub_to_str, sign_message, str_to_pub, verify_signature  

REWARD_COINS = 10  
FAUCET_COINS = 100  
GENESIS_STAKE = 50  


def _canon(obj: Any) -> str:  
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)  


def tx_payload_to_sign(tx: dict[str, Any]) -> str:  
    refs = [[inp["tx_id"], inp["vout"]] for inp in tx.get("inputs", [])]  
    return _canon({  
        "type": tx["type"],  
        "inputs": refs,  
        "outputs": tx["outputs"],  
        "note": tx.get("note", ""),  
    })  


def compute_tx_id(tx: dict[str, Any]) -> str:  
    refs = [[inp["tx_id"], inp["vout"]] for inp in tx.get("inputs", [])]  
    body = {  
        "type": tx["type"],  
        "inputs": refs,  
        "outputs": tx["outputs"],  
        "note": tx.get("note", ""),  
        "timestamp": tx["timestamp"],  
    }  
    return sha256(_canon(body).encode("utf-8"))  


def make_faucet_tx(address: str, note: str = "faucet") -> dict[str, Any]:  
    tx = {  
        "type": "faucet",  
        "inputs": [],  
        "outputs": [{"address": address, "amount": FAUCET_COINS, "locked": False}],  
        "note": note,  
        "timestamp": time.time(),  
    }  
    tx["id"] = compute_tx_id(tx)  
    return tx  


def make_genesis_tx(validator_address: str) -> dict[str, Any]:  
    tx = {  
        "type": "genesis",  
        "inputs": [],  
        "outputs": [{"address": validator_address, "amount": GENESIS_STAKE, "locked": True}],  
        "note": "genesis stake",  
        "timestamp": time.time(),  
    }  
    tx["id"] = compute_tx_id(tx)  
    return tx  


def make_reward_tx(validator_address: str) -> dict[str, Any]:  
    tx = {  
        "type": "reward",  
        "inputs": [],  
        "outputs": [{"address": validator_address, "amount": REWARD_COINS, "locked": False}],  
        "note": "block reward",  
        "timestamp": time.time(),  
    }  
    tx["id"] = compute_tx_id(tx)  
    return tx  


def build_utxo_set(blocks: list[dict[str, Any]]) -> dict[tuple[str, int], dict[str, Any]]:  
    utxo: dict[tuple[str, int], dict[str, Any]] = {}  
    for blk in blocks:  
        for tx in blk["transactions"]:  
            for inp in tx.get("inputs", []):  
                utxo.pop((inp["tx_id"], inp["vout"]), None)  
            for idx, out in enumerate(tx["outputs"]):  
                utxo[(tx["id"], idx)] = dict(out)  
    return utxo  


def balances_for_address(utxo: dict[tuple[str, int], dict[str, Any]], address: str) -> tuple[int, int]:  
    avail = 0  
    locked = 0  
    for out in utxo.values():  
        if out["address"] == address:  
            if out.get("locked"):  
                locked += out["amount"]  
            else:  
                avail += out["amount"]  
    return avail, locked  


def validate_user_tx(  
    tx: dict[str, Any],  
    state: dict[str, Any],  
    sender_pub: tuple[int, int],  
) -> tuple[bool, str]:  
    tx_type = tx["type"]  
    if tx_type not in ("transfer", "stake", "unstake"):  
        return False, "Forbidden transaction type"  

    if tx.get("id") != compute_tx_id(tx):  
        return False, "Transaction id mismatch"  

    sender_addr = pub_to_str(sender_pub)  
    utxo = build_utxo_set(state["blocks"])  

    pending_refs: set[tuple[str, int]] = set()  
    pending_unstake_amounts: dict[str, int] = {}  
    for ptx in state.get("pending_transactions", []):  
        for inp in ptx.get("inputs", []):  
            key = (inp["tx_id"], inp["vout"])  
            pending_refs.add(key)  
            if ptx.get("type") == "unstake" and key in utxo and utxo[key].get("locked"):  
                addr = utxo[key]["address"]  
                pending_unstake_amounts[addr] = pending_unstake_amounts.get(addr, 0) + utxo[key]["amount"]  

    seen_refs: set[tuple[str, int]] = set()  
    input_sum = 0  
    unstake_input_sum = 0  
    for inp in tx.get("inputs", []):  
        key = (inp["tx_id"], inp["vout"])  
        if key not in utxo:  
            return False, "Input does not exist or is already spent"  
        if key in seen_refs or key in pending_refs:  
            return False, "Double spend in inputs or pending transactions"  
        seen_refs.add(key)  
        out = utxo[key]  
        if out["address"] != sender_addr:  
            return False, "Input does not belong to sender"  
        if tx_type in ("transfer", "stake") and out.get("locked"):  
            return False, "Cannot spend locked output"  
        if tx_type == "unstake" and out.get("locked"):
            return False, "Unstake requires locked output"  
        if not verify_signature(tx_payload_to_sign(tx), inp["signature"], sender_pub):  
            return False, "Invalid transaction signature"  
        input_sum += out["amount"]  
        if tx_type == "unstake":  
            unstake_input_sum += out["amount"]  

    if not tx.get("inputs"):  
        return False, "Transaction has no inputs"  

    output_sum = 0  
    for out in tx.get("outputs", []):  
        amt = out["amount"]  
        if not isinstance(amt, int) or isinstance(amt, bool) or amt <= 0:  
            return False, "Amount must be a positive integer"  
        if tx_type == "stake" and not out.get("locked"):  
            return False, "Stake output must be locked"  
        if tx_type == "unstake" and out.get("locked"):  
            return False, "Unstake output must be unlocked"  
        output_sum += amt  

    if input_sum != output_sum:  
        return False, "Input sum does not equal output sum"  

    if tx_type == "unstake":  
        total_locked_now = sum(o["amount"] for o in utxo.values() if o.get("locked"))  
        already_pending_unstake = sum(pending_unstake_amounts.values())  
        remaining_locked = total_locked_now - already_pending_unstake - unstake_input_sum  
        if remaining_locked <= 0:  
            return False, "Unstake would leave no locked coins in system"  

    return True, "OK"  


def create_signed_tx(  
    tx_type: str,  
    sender_entry: dict[str, Any],  
    outputs: list[dict[str, Any]],  
    state: dict[str, Any],  
    note: str = "",  
) -> tuple[bool, str, dict[str, Any] | None]:  
    sender_addr = sender_entry["address"]  
    pub = tuple(sender_entry["public_key"])  
    priv = tuple(sender_entry["private_key"])  
    need_amount = sum(o["amount"] for o in outputs)  

    utxo = build_utxo_set(state["blocks"])  
    pending_refs = {  
        (i["tx_id"], i["vout"])  
        for p in state.get("pending_transactions", [])  
        for i in p.get("inputs", [])  
    }  

    selected_inputs: list[dict[str, Any]] = []  
    gathered = 0  
    want_locked = tx_type != "unstake"  
    for (tx_id, vout), out in utxo.items():
        print(out["address"])
        print(sender_addr)
        if (  
            out["address"] == sender_addr  
            and bool(out.get("locked")) == want_locked  
            and (tx_id, vout) not in pending_refs  
        ):  
            selected_inputs.append({"tx_id": tx_id, "vout": vout, "signature": 0})  
            gathered += out["amount"]  
            if gathered >= need_amount:  
                break  

    final_outputs = [dict(o) for o in outputs]  
    if gathered > need_amount:  
        final_outputs.append({  
            "address": sender_addr,  
            "amount": gathered - need_amount,  
            "locked": want_locked,  
        })  

    tx = {  
        "type": tx_type,  
        "inputs": selected_inputs,  
        "outputs": final_outputs,  
        "note": note,  
        "timestamp": time.time(),  
    }
    sig = sign_message(tx_payload_to_sign(tx), priv)  
    for inp in tx["inputs"]:  
        inp["signature"] = sig  
    tx["id"] = compute_tx_id(tx)  

    ok, reason = validate_user_tx(tx, state, pub)  
    if not ok:  
        return False, reason, None  
    return True, "OK", tx  


def load_pos_chain(  
    path: str,  
    starter_validator: str = "Victor",  
    starter_address: str = "0:1",  
) -> dict[str, Any]:  
    if not os.path.exists(path):  
        g_tx = make_genesis_tx(starter_address)  
        header = {  
            "index": 0,  
            "timestamp": time.time(),  
            "prev_hash": "0" * 64,  
            "merkle_root": merkle_tree([_canon(g_tx)]),  
            "validator": starter_validator,  
            "validator_address": starter_address,  
            "signature": 0,  
        }  
        genesis_block = {  
            "header": header,  
            "transactions": [g_tx],  
            "hash": sha256(_canon(header).encode("utf-8")),  
        }  
        state = {  
            "starter_validator": starter_validator,  
            "starter_address": starter_address,  
            "names": {starter_address: starter_validator},  
            "blocks": [genesis_block],  
            "pending_transactions": [],  
        }  
        save_pos_chain(path, state)  
        return state  
    with open(path, "r", encoding="utf-8") as f:  
        return json.load(f)  


def save_pos_chain(path: str, state: dict[str, Any]) -> None:  
    folder = os.path.dirname(os.path.abspath(path))  
    if folder:  
        os.makedirs(folder, exist_ok=True)  
    fd, tmp = tempfile.mkstemp(prefix=".pos_", suffix=".tmp", dir=folder or ".")  
    try:  
        with os.fdopen(fd, "w", encoding="utf-8") as f:  
            json.dump(state, f, indent=2)  
            f.flush()  
            os.fsync(f.fileno())  
        os.replace(tmp, path)  
    except Exception:  
        if os.path.exists(tmp):  
            os.remove(tmp)  
        raise  


def choose_validator(blocks_before: list[dict[str, Any]], block_index: int) -> tuple[str, int]:  
    utxo = build_utxo_set(blocks_before)  
    stakes: dict[str, int] = {}  
    for out in utxo.values():  
        if out.get("locked") and out["amount"] > 0:  
            stakes[out["address"]] = stakes.get(out["address"], 0) + out["amount"]  
    total_stake = sum(stakes.values())  
    if total_stake <= 0:  
        raise ValueError("No locked stake available")  
    prev_hash = blocks_before[-1]["hash"]  
    seed = int(sha256(f"{prev_hash}{block_index}".encode("utf-8")), 16)  
    ticket = seed % total_stake  
    running = 0  
    for addr in sorted(stakes.keys()):  
        running += stakes[addr]  
        if running > ticket:  
            return addr, ticket  
    return sorted(stakes.keys())[-1], ticket  


def create_pos_block(path: str, wallet: dict[str, Any]) -> tuple[bool, str, dict[str, Any] | None]:  
    state = load_pos_chain(path)  
    blocks = state["blocks"]  
    next_idx = blocks[-1]["header"]["index"] + 1  
    chosen_addr, _ = choose_validator(blocks, next_idx)  

    signer_entry = None  
    for acc in wallet.get("accounts", {}).values():  
        if acc["address"] == chosen_addr:  
            signer_entry = acc  
            break  
    if signer_entry is None:  
        name = state.get("names", {}).get(chosen_addr, chosen_addr[:12])  
        return False, f"Turn belongs to validator {name} (key not in this wallet)", None  

    valid_pending: list[dict[str, Any]] = []  
    accepted_refs: set[tuple[str, int]] = set()  
    utxo_now = build_utxo_set(blocks)  
    for ptx in state.get("pending_transactions", []):  
        t_type = ptx.get("type")  
        if t_type == "faucet":  
            if ptx.get("id") == compute_tx_id(ptx) and len(ptx.get("outputs", [])) == 1:  
                out = ptx["outputs"][0]  
                if out["amount"] == FAUCET_COINS and not out.get("locked"):  
                    valid_pending.append(ptx)  
            continue  
        refs = [(i["tx_id"], i["vout"]) for i in ptx.get("inputs", [])]  
        if not refs or any(r in accepted_refs or r not in utxo_now for r in refs):  
            continue  
        sender_addr = utxo_now[refs[0]]["address"]  
        try:  
            sender_pub = str_to_pub(sender_addr)  
        except Exception:  
            continue  
        temp_state = {**state, "pending_transactions": []}  
        ok, _ = validate_user_tx(ptx, temp_state, sender_pub)  
        if ok:  
            valid_pending.append(ptx)  
            accepted_refs.update(refs)  

    reward_tx = make_reward_tx(chosen_addr)  
    txs = [reward_tx, *valid_pending]  
    header_unsigned = {  
        "index": next_idx,  
        "timestamp": time.time(),  
        "prev_hash": blocks[-1]["hash"],  
        "merkle_root": merkle_tree([_canon(t) for t in txs]),  
        "validator": signer_entry["name"],  
        "validator_address": chosen_addr,  
    }  
    block_hash = sha256(_canon(header_unsigned).encode("utf-8"))  
    sig = sign_message(block_hash, tuple(signer_entry["private_key"]))  
    header = {**header_unsigned, "signature": sig}  
    block = {"header": header, "transactions": txs, "hash": block_hash}  

    blocks.append(block)  
    state["pending_transactions"] = []  
    save_pos_chain(path, state)  
    return True, "Block created", block  


def verify_pos_chain(state: dict[str, Any], pub_keys_by_addr: dict[str, tuple[int, int]]) -> tuple[bool, str]:  
    blocks = state.get("blocks", [])  
    if not blocks:  
        return False, "Block 0: empty chain"  

    faucet_addrs: set[str] = set()  
    starter_addr = state.get("starter_address", "")  
    blocks_after_genesis = 0  

    for i, blk in enumerate(blocks):  
        h = blk["header"]  
        txs = blk["transactions"]  
        if h["index"] != i:  
            return False, f"Block {i}: wrong index"  
        if i > 0 and h["prev_hash"] != blocks[i - 1]["hash"]:  
            return False, f"Block {i}: wrong prev_hash"  
        if merkle_tree([_canon(t) for t in txs]) != h["merkle_root"]:  
            return False, f"Block {i}: wrong Merkle root"  
        header_unsigned = {k: v for k, v in h.items() if k != "signature"}  
        if sha256(_canon(header_unsigned).encode("utf-8")) != blk["hash"]:  
            return False, f"Block {i}: wrong block hash"  

        if i == 0:  
            if len(txs) != 1 or txs[0]["type"] != "genesis":  
                return False, f"Block {i}: invalid genesis"  
        else:  
            blocks_after_genesis += 1  
            expected_val, _ = choose_validator(blocks[:i], i)  
            if h["validator_address"] != expected_val:  
                return False, f"Block {i}: wrong validator"  
            val_pub = pub_keys_by_addr.get(expected_val)  
            if not val_pub or not verify_signature(blk["hash"], h["signature"], val_pub):  
                return False, f"Block {i}: wrong signature"  
            rewards = [t for t in txs if t["type"] == "reward"]  
            if len(rewards) != 1 or rewards[0]["outputs"][0]["amount"] != REWARD_COINS:  
                return False, f"Block {i}: invalid reward"  

        utxo_before = build_utxo_set(blocks[:i])  
        block_seen_outpoints: set[tuple[str, int]] = set()  
        for tx in txs:  
            if tx.get("id") != compute_tx_id(tx):  
                return False, f"Block {i}: invalid transaction id"  
            t_type = tx["type"]  
            if t_type == "faucet":  
                outs = tx.get("outputs", [])  
                if len(outs) != 1:  
                    return False, f"Block {i}: invalid faucet outputs"  
                out = outs[0]  
                addr = out["address"]  
                if (  
                    addr == starter_addr  
                    or addr in faucet_addrs  
                    or out["amount"] != FAUCET_COINS  
                    or out.get("locked")  
                ):  
                    return False, f"Block {i}: invalid faucet"  
                faucet_addrs.add(addr)  
            elif t_type in ("transfer", "stake", "unstake"):  
                if not tx.get("inputs"):  
                    return False, f"Block {i}: transaction has no inputs"  
                in_sum = 0  
                for inp in tx["inputs"]:  
                    key = (inp["tx_id"], inp["vout"])  
                    if key in block_seen_outpoints or key not in utxo_before:  
                        return False, f"Block {i}: double spend or missing input"  
                    block_seen_outpoints.add(key)  
                    out = utxo_before[key]  
                    sender_pub = pub_keys_by_addr.get(out["address"])  
                    if not sender_pub or not verify_signature(tx_payload_to_sign(tx), inp["signature"], sender_pub):  
                        return False, f"Block {i}: wrong signature"  
                    if t_type in ("transfer", "stake") and out.get("locked"):  
                        return False, f"Block {i}: spent locked output"  
                    if t_type == "unstake" and out.get("locked"):
                        return False, f"Block {i}: unstake requires locked output"  
                    in_sum += out["amount"]  
                out_sum = 0  
                for out in tx.get("outputs", []):  
                    amt = out["amount"]  
                    if not isinstance(amt, int) or isinstance(amt, bool) or amt <= 0:  
                        return False, f"Block {i}: invalid output amount"  
                    if t_type == "stake" and not out.get("locked"):  
                        return False, f"Block {i}: stake output must be locked"  
                    if t_type == "unstake" and out.get("locked"):  
                        return False, f"Block {i}: unstake output must be unlocked"  
                    out_sum += amt  
                if in_sum != out_sum:  
                    return False, f"Block {i}: amount mismatch"  

    final_utxo = build_utxo_set(blocks)  
    expected_total = GENESIS_STAKE + FAUCET_COINS * len(faucet_addrs) + REWARD_COINS * blocks_after_genesis  
    actual_total = sum(o["amount"] for o in final_utxo.values())  
    if actual_total != expected_total:  
        return False, f"Total supply mismatch: {actual_total} != {expected_total}"  

    return True, "Blockchain is valid"  