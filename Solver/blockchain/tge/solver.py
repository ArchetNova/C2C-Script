#!/usr/bin/env python3
import re
import time
from web3 import Web3
from web3.exceptions import ContractLogicError

RPC_URL = "http://challenges.1pc.tf:49018/44bf7d96-37e7-4a53-bf62-70e1f9f92306"
PRIVKEY = "294d4e35bfbd49238d56c268d120c9d715723bce6b9c610197e23c3ca1dbcc89"
SETUP_CONTRACT_ADDR = "0x481489247AE92677987459FAFc87F936Aa427f79"
WALLET_ADDR = "0x5B41cec30774faD79aA3F357Fc26ab314D07920b"

SETUP_ABI = [
    {"name":"tge","type":"function","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
    {"name":"token","type":"function","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
    {"name":"enableTge","type":"function","stateMutability":"nonpayable","inputs":[{"type":"bool","name":"_tge"}],"outputs":[]},
    {"name":"isSolved","type":"function","stateMutability":"view","inputs":[],"outputs":[{"type":"bool"}]},
]

TGE_ABI = [
    {"name":"buy","type":"function","stateMutability":"nonpayable","inputs":[],"outputs":[]},
    {"name":"upgrade","type":"function","stateMutability":"nonpayable","inputs":[{"type":"uint256","name":"tier"}],"outputs":[]},
    {"name":"userTiers","type":"function","stateMutability":"view","inputs":[{"type":"address"}],"outputs":[{"type":"uint256"}]},
    {"name":"isTgePeriod","type":"function","stateMutability":"view","inputs":[],"outputs":[{"type":"bool"}]},
    {"name":"tgeActivated","type":"function","stateMutability":"view","inputs":[],"outputs":[{"type":"bool"}]},
]

TOKEN_ABI = [
    {"name":"approve","type":"function","stateMutability":"nonpayable",
     "inputs":[{"type":"address","name":"spender"},{"type":"uint256","name":"amount"}],
     "outputs":[{"type":"bool"}]},
    {"name":"balanceOf","type":"function","stateMutability":"view","inputs":[{"type":"address"}],"outputs":[{"type":"uint256"}]},
    {"name":"allowance","type":"function","stateMutability":"view",
     "inputs":[{"type":"address"},{"type":"address"}],"outputs":[{"type":"uint256"}]},
]

def clean_privkey(pk: str) -> str:
    pk2 = pk.strip().strip('"').strip("'").lower()
    if pk2.startswith("0x"):
        pk2 = pk2[2:]
    if not re.fullmatch(r"[0-9a-f]{64}", pk2):
        raise ValueError(f"Bad PRIVKEY format: repr={pk!r} len={len(pk)}")
    return "0x" + pk2

def fee_fields(w3: Web3) -> dict:
    blk = w3.eth.get_block("latest")
    base_fee = blk.get("baseFeePerGas")
    if base_fee is not None:
        prio = w3.to_wei(1, "gwei")
        return {"maxPriorityFeePerGas": prio, "maxFeePerGas": base_fee * 2 + prio}
    return {"gasPrice": w3.eth.gas_price}

def wait_receipt(w3: Web3, tx_hash, timeout=180):
    t0 = time.time()
    while True:
        try:
            return w3.eth.get_transaction_receipt(tx_hash)
        except Exception:
            if time.time() - t0 > timeout:
                raise TimeoutError(f"Timeout waiting receipt: {tx_hash.hex()}")
            time.sleep(1)

def send_tx(w3: Web3, acct, tx: dict, nonce_state: dict, label: str):
    if "nonce" not in nonce_state:
        nonce_state["nonce"] = w3.eth.get_transaction_count(acct.address)

    tx.setdefault("from", acct.address)
    tx.setdefault("chainId", w3.eth.chain_id)
    tx["nonce"] = nonce_state["nonce"]
    tx.update(fee_fields(w3))
    tx.setdefault("value", 0)

    # estimate gas
    try:
        est = w3.eth.estimate_gas(tx)
        tx.setdefault("gas", int(est * 12 // 10))
    except Exception:
        tx.setdefault("gas", 600_000)

    signed = acct.sign_transaction(tx)
    raw = getattr(signed, "rawTransaction", None) or getattr(signed, "raw_transaction")
    h = w3.eth.send_raw_transaction(raw)
    print(f"[+] {label}: {h.hex()}")

    rcpt = wait_receipt(w3, h)   # <<< ini yang tadi hilang
    if rcpt["status"] != 1:
        raise RuntimeError(f"Tx failed: {label} {h.hex()}")

    nonce_state["nonce"] += 1
    return rcpt


def safe_is_solved(setup):
    try:
        return bool(setup.functions.isSolved().call())
    except ContractLogicError as e:
        if "not yet" in str(e):
            return False
        raise

def mk_tx(contract, fn_name, args, sender):
    # web3 v7 compatible encoding
    fn = getattr(contract.functions, fn_name)(*args)
    data = fn._encode_transaction_data()
    return {"to": contract.address, "from": sender, "data": data, "value": 0}

def main():
    w3 = Web3(Web3.HTTPProvider(RPC_URL, request_kwargs={"timeout": 60}))
    assert w3.is_connected(), "RPC not connected (biasanya harus PoW dulu / instance expired)"

    acct = w3.eth.account.from_key(clean_privkey(PRIVKEY))
    player = Web3.to_checksum_address(WALLET_ADDR)
    setup_addr = Web3.to_checksum_address(SETUP_CONTRACT_ADDR)

    setup = w3.eth.contract(address=setup_addr, abi=SETUP_ABI)
    tge_addr = Web3.to_checksum_address(setup.functions.tge().call())
    token_addr = Web3.to_checksum_address(setup.functions.token().call())

    tge = w3.eth.contract(address=tge_addr, abi=TGE_ABI)
    token = w3.eth.contract(address=token_addr, abi=TOKEN_ABI)

    print("[*] chain_id:", w3.eth.chain_id)
    print("[*] acct    :", acct.address)
    print("[*] player  :", player)
    print("[*] setup   :", setup_addr)
    print("[*] tge     :", tge_addr)
    print("[*] token   :", token_addr)

    nonce_state = {}

    tier = int(tge.functions.userTiers(player).call())
    activated = bool(tge.functions.tgeActivated().call())
    open_ = bool(tge.functions.isTgePeriod().call())
    solved = safe_is_solved(setup)
    bal = int(token.functions.balanceOf(acct.address).call())
    print(f"[*] tier={tier} activated={activated} isTgePeriod={open_} solved={solved} tokenBal={bal}")

    # approve 15
    need = 15
    allowance = int(token.functions.allowance(acct.address, tge_addr).call())
    if allowance < need:
        send_tx(w3, acct, mk_tx(token, "approve", [tge_addr, need], acct.address), nonce_state, f"approve({need})")
    else:
        print(f"[*] allowance ok: {allowance} >= {need}")

    # buy tier1
    tier = int(tge.functions.userTiers(player).call())
    if tier == 0:
        send_tx(w3, acct, mk_tx(tge, "buy", [], acct.address), nonce_state, "buy()")
    else:
        print("[*] buy() skip")

    # snapshot/activate: close once, reopen
    send_tx(w3, acct, mk_tx(setup, "enableTge", [False], acct.address), nonce_state, "enableTge(false)")
    send_tx(w3, acct, mk_tx(setup, "enableTge", [True], acct.address), nonce_state, "enableTge(true)")

    # upgrade 2 then 3
    tier = int(tge.functions.userTiers(player).call())
    if tier < 2:
        send_tx(w3, acct, mk_tx(tge, "upgrade", [2], acct.address), nonce_state, "upgrade(2)")
    else:
        print("[*] upgrade(2) skip")

    tier = int(tge.functions.userTiers(player).call())
    if tier < 3:
        send_tx(w3, acct, mk_tx(tge, "upgrade", [3], acct.address), nonce_state, "upgrade(3)")
    else:
        print("[*] upgrade(3) skip")

    tier = int(tge.functions.userTiers(player).call())
    solved = safe_is_solved(setup)
    print(f"[✓] FINAL tier={tier} solved={solved}")

if __name__ == "__main__":
    main()

