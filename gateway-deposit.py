#!/usr/bin/env python3
"""Deposit USDC into Circle Gateway for x402 nanopayments."""

import json
import os
import sys

from eth_account import Account
from eth_abi import encode
from eth_utils import keccak
import requests

RPC = "https://rpc.testnet.arc.network"
USDC = "0x3600000000000000000000000000000000000000"
GATEWAY = "0x0077777d7EBA4688BDeF3E311b846F25870A19B9"
CHAIN_ID = 5042002
WALLET_FILE = os.path.expanduser("~/.boat-attest-wallet.json")


def rpc_call(method, params):
    resp = requests.post(RPC, json={"jsonrpc": "2.0", "method": method, "params": params, "id": 1}, timeout=30)
    result = resp.json()
    if "error" in result:
        raise Exception(f"RPC error: {result['error']}")
    return result["result"]


def get_nonce(addr):
    return int(rpc_call("eth_getTransactionCount", [addr, "latest"]), 16)


def get_gas_price():
    return int(rpc_call("eth_gasPrice", []), 16)


def send_tx(acct, to, data, value=0):
    nonce = get_nonce(acct.address)
    gas_price = get_gas_price()

    tx = {
        "nonce": nonce,
        "gasPrice": gas_price,
        "gas": 200000,
        "to": to,
        "value": value,
        "data": bytes.fromhex(data),
        "chainId": CHAIN_ID,
    }
    signed = acct.sign_transaction(tx)
    raw = signed.rawTransaction.hex()
    if not raw.startswith("0x"):
        raw = "0x" + raw
    tx_hash = rpc_call("eth_sendRawTransaction", [raw])
    print(f"  TX: {tx_hash}")

    # Wait for receipt
    import time
    for _ in range(60):
        try:
            receipt = rpc_call("eth_getTransactionReceipt", [tx_hash])
            if receipt:
                status = int(receipt["status"], 16)
                print(f"  Status: {'success' if status == 1 else 'FAILED'}")
                return receipt
        except:
            pass
        time.sleep(2)
    print("  Timeout waiting for receipt")
    return None


def main():
    amount = int(sys.argv[1]) if len(sys.argv) > 1 else 50000  # default 0.05 USDC

    acct = Account.from_key(json.load(open(WALLET_FILE))["private_key"])
    print(f"Wallet: {acct.address}")

    # Check balance
    bal_data = "0x70a08231" + encode(["address"], [acct.address]).hex()
    bal = int(rpc_call("eth_call", [{"to": USDC, "data": bal_data}, "latest"]), 16)
    print(f"USDC balance: {bal} ({bal/1e6:.6f} USDC)")

    if bal < amount:
        print(f"Insufficient balance. Need {amount}, have {bal}")
        sys.exit(1)

    # Step 1: Approve Gateway to spend USDC
    print(f"\n[1/2] Approving Gateway to spend {amount} USDC units...")
    approve_data = keccak(b"approve(address,uint256)")[:4].hex()
    approve_data += encode(["address", "uint256"], [GATEWAY, amount]).hex()
    send_tx(acct, USDC, approve_data)

    # Step 2: Deposit into Gateway
    print(f"\n[2/2] Depositing {amount} USDC units into Gateway...")
    deposit_data = keccak(b"deposit(address,uint256)")[:4].hex()
    deposit_data += encode(["address", "uint256"], [USDC, amount]).hex()
    send_tx(acct, GATEWAY, deposit_data)

    print("\nDeposit complete!")


if __name__ == "__main__":
    main()
