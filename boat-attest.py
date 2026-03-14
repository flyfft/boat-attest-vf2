#!/usr/bin/env python3
"""
BoAT Attestor (boat-attest)
Attests current memory and CPU usage to HashAnchor via x402 pay-per-use.
Uses pre-register + activate workflow with Ed25519 device signing.
"""

import argparse
import base64
import hashlib
import json
import os
import sys
import time

import ed25519
import requests
from eth_account import Account
from eth_account.messages import encode_typed_data

# --- Configuration ---
HASHANCHOR_URL = "https://hashanchor.xid.network"
SUBMIT_ENDPOINT = f"{HASHANCHOR_URL}/v1/device/submit-signed"
VERIFY_ENDPOINT = f"{HASHANCHOR_URL}/v1/verify"

WALLET_KEY_ENV = "BOAT_WALLET_KEY"
WALLET_KEY_FILE = os.path.expanduser("~/.boat-attest-wallet.json")
DEVICE_KEY_FILE = os.path.expanduser("~/.boat-attest-device.json")


def get_device_id():
    """Generate device ID from eth0 MAC address."""
    with open("/sys/class/net/eth0/address", "r") as f:
        mac = f.readline().strip().replace(":", "")
    return f"BoatAttestor-VF2-{mac}"


def get_system_stats():
    """Collect current CPU and memory usage from /proc."""
    stats = {"timestamp": int(time.time())}

    with open("/proc/meminfo", "r") as f:
        meminfo = {}
        for line in f:
            parts = line.split(":")
            if len(parts) == 2:
                key = parts[0].strip()
                val = parts[1].strip().split()[0]
                meminfo[key] = int(val)
        stats["memory"] = {
            "total_kb": meminfo.get("MemTotal", 0),
            "available_kb": meminfo.get("MemAvailable", 0),
            "used_kb": meminfo.get("MemTotal", 0) - meminfo.get("MemAvailable", 0),
        }

    with open("/proc/stat", "r") as f:
        line = f.readline()
        parts = line.split()
        vals = [int(x) for x in parts[1:9]]
        total = sum(vals)
        idle = vals[3] + vals[4]
        stats["cpu"] = {
            "user": vals[0], "nice": vals[1], "system": vals[2],
            "idle": vals[3], "iowait": vals[4],
            "total_ticks": total, "busy_ticks": total - idle,
        }

    with open("/proc/loadavg", "r") as f:
        parts = f.readline().split()
        stats["loadavg"] = {
            "1min": float(parts[0]), "5min": float(parts[1]), "15min": float(parts[2]),
        }

    return stats


def hash_data(data_str):
    """SHA-256 hash of data, returned as 0x-prefixed hex."""
    return "0x" + hashlib.sha256(data_str.encode("utf-8")).hexdigest()


def load_or_create_device_key():
    """Load or create Ed25519 keypair for device signing."""
    if os.path.exists(DEVICE_KEY_FILE):
        with open(DEVICE_KEY_FILE, "r") as f:
            data = json.load(f)
        sk = ed25519.SigningKey(bytes.fromhex(data["private_key"]))
        vk = sk.get_verifying_key()
        print(f"  Device key loaded: {vk.to_ascii(encoding='hex').decode()}")
        return sk, vk, data.get("activated", False)

    sk, vk = ed25519.create_keypair()
    with open(DEVICE_KEY_FILE, "w") as f:
        json.dump({
            "private_key": sk.to_ascii(encoding="hex").decode(),
            "public_key": vk.to_ascii(encoding="hex").decode(),
            "activated": False,
        }, f)
    os.chmod(DEVICE_KEY_FILE, 0o600)
    print(f"  New device key created: {vk.to_ascii(encoding='hex').decode()}")
    return sk, vk, False


def mark_device_activated():
    """Mark device as activated in the key file."""
    with open(DEVICE_KEY_FILE, "r") as f:
        data = json.load(f)
    data["activated"] = True
    with open(DEVICE_KEY_FILE, "w") as f:
        json.dump(data, f)


def load_or_create_wallet():
    """Load wallet from env or file, or create a new one."""
    key = os.environ.get(WALLET_KEY_ENV)
    if key:
        acct = Account.from_key(key)
        print(f"  Wallet loaded from env: {acct.address}")
        return acct

    if os.path.exists(WALLET_KEY_FILE):
        with open(WALLET_KEY_FILE, "r") as f:
            data = json.load(f)
        acct = Account.from_key(data["private_key"])
        print(f"  Wallet loaded from file: {acct.address}")
        return acct

    acct = Account.create()
    with open(WALLET_KEY_FILE, "w") as f:
        json.dump({"private_key": acct.key.hex(), "address": acct.address}, f)
    os.chmod(WALLET_KEY_FILE, 0o600)
    print(f"  New wallet created: {acct.address}")
    print(f"  IMPORTANT: Fund this wallet with USDC and deposit into Gateway.")
    return acct


def parse_402_response(resp):
    """Parse the 402 Payment Required response."""
    pr_header = resp.headers.get("payment-required") or resp.headers.get("PAYMENT-REQUIRED")
    if pr_header:
        return json.loads(base64.b64decode(pr_header).decode("utf-8"))
    return resp.json()


def build_x402_payment(account, accept):
    """Build and sign an x402 payment payload for Circle Gateway Nanopayments."""
    network = accept["network"]
    chain_id = int(network.split(":")[1])

    extra = accept.get("extra", {})
    nonce = "0x" + os.urandom(32).hex()
    valid_after = 0
    valid_before = int(time.time()) + max(accept.get("maxTimeoutSeconds", 345600), 3 * 86400)

    domain = {
        "name": extra.get("name", "GatewayWalletBatched"),
        "version": extra.get("version", "1"),
        "chainId": chain_id,
        "verifyingContract": extra.get("verifyingContract", accept["asset"]),
    }

    full_msg = {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "TransferWithAuthorization": [
                {"name": "from", "type": "address"},
                {"name": "to", "type": "address"},
                {"name": "value", "type": "uint256"},
                {"name": "validAfter", "type": "uint256"},
                {"name": "validBefore", "type": "uint256"},
                {"name": "nonce", "type": "bytes32"},
            ],
        },
        "primaryType": "TransferWithAuthorization",
        "domain": domain,
        "message": {
            "from": account.address,
            "to": accept["payTo"],
            "value": int(accept["amount"]),
            "validAfter": valid_after,
            "validBefore": valid_before,
            "nonce": bytes.fromhex(nonce[2:]),
        },
    }

    signable = encode_typed_data(full_message=full_msg)
    signed = account.sign_message(signable)

    sig_hex = signed.signature.hex() if isinstance(signed.signature, bytes) else hex(signed.signature)
    if not sig_hex.startswith("0x"):
        sig_hex = "0x" + sig_hex

    payload = {
        "x402Version": 2,
        "payload": {
            "signature": sig_hex,
            "authorization": {
                "from": account.address,
                "to": accept["payTo"],
                "value": accept["amount"],
                "validAfter": str(valid_after),
                "validBefore": str(valid_before),
                "nonce": nonce,
            },
        },
        "accepted": {
            "scheme": accept["scheme"],
            "network": accept["network"],
            "amount": accept["amount"],
            "asset": accept["asset"],
            "payTo": accept["payTo"],
            "maxTimeoutSeconds": accept.get("maxTimeoutSeconds", 345600),
            "extra": extra,
        },
        "resource": {
            "url": SUBMIT_ENDPOINT,
            "description": "HashAnchor device attestation",
            "mimeType": "application/json",
        },
    }

    if os.environ.get("BOAT_DEBUG"):
        debug_msg = {k: (v.hex() if isinstance(v, bytes) else v) for k, v in full_msg["message"].items()}
        print(f"  [debug] domain: {json.dumps(full_msg['domain'])}")
        print(f"  [debug] message: {json.dumps(debug_msg)}")
        print(f"  [debug] payload: {json.dumps(payload, indent=2)}")

    return base64.b64encode(json.dumps(payload).encode()).decode()


def submit_signed(data_json, device_id, sk, vk, is_activated, account=None, api_key=None):
    """Submit signed hash to HashAnchor via /v1/device/submit-signed."""
    content_hash = hash_data(data_json)
    hash_bytes = bytes.fromhex(content_hash[2:])
    device_sig = sk.sign(hash_bytes).hex()
    pub_hex = vk.to_ascii(encoding="hex").decode()

    body = {
        "deviceId": device_id,
        "hash": content_hash,
        "signature": device_sig,
        "algorithm": "ed25519",
    }
    # First submission includes publicKey to activate the device
    if not is_activated:
        body["publicKey"] = pub_hex
        print(f"  First submission — including publicKey for activation")

    print(f"  Data hash: {content_hash}")
    print(f"  Device signature: {device_sig[:32]}...")

    if api_key:
        # API key mode — single request with Bearer auth
        print("  Submitting with API key...")
        resp = requests.post(SUBMIT_ENDPOINT, json=body,
                             headers={"Content-Type": "application/json",
                                      "Authorization": f"Bearer {api_key}"}, timeout=30)
        if resp.status_code in (200, 201, 202):
            result = resp.json()
            print(f"  Accepted! Hash: {result.get('hash', content_hash)}")
            if not is_activated:
                mark_device_activated()
                print("  Device activated!")
            return result
        else:
            print(f"  Failed: {resp.status_code}")
            print(f"  Response: {resp.text}")
            return None

    # x402 mode
    print("  Sending initial request...")
    resp = requests.post(SUBMIT_ENDPOINT, json=body,
                         headers={"Content-Type": "application/json"}, timeout=30)

    if resp.status_code in (200, 201, 202):
        print("  Accepted without payment")
        return resp.json()

    if resp.status_code != 402:
        print(f"  Unexpected status: {resp.status_code}")
        print(f"  Response: {resp.text}")
        return None

    # Step 2: Parse 402 payment requirements
    print("  Got 402 Payment Required")
    payment_info = parse_402_response(resp)
    accepts = payment_info.get("accepts", [])
    if not accepts:
        print("  No payment options available")
        return None

    accept = accepts[0]
    print(f"  Network: {accept['network']}, Amount: {accept['amount']}")

    # Step 3: Sign payment
    print("  Signing x402 payment...")
    payment_sig = build_x402_payment(account, accept)

    # Step 4: Retry with payment
    print("  Retrying with payment signature...")
    resp2 = requests.post(SUBMIT_ENDPOINT, json=body,
                          headers={"Content-Type": "application/json",
                                   "PAYMENT-SIGNATURE": payment_sig}, timeout=30)

    pr_header = resp2.headers.get("PAYMENT-RESPONSE") or resp2.headers.get("payment-response")
    if pr_header:
        pr = json.loads(base64.b64decode(pr_header).decode("utf-8"))
        print(f"  Payment: success={pr.get('success')}, tx={pr.get('transaction', 'N/A')}")

    if resp2.status_code in (200, 201, 202):
        result = resp2.json()
        print(f"  Accepted! Hash: {result.get('hash', content_hash)}")
        if not is_activated:
            mark_device_activated()
            print("  Device activated!")
        return result
    else:
        print(f"  Failed: {resp2.status_code}")
        print(f"  Response: {resp2.text}")
        return None


def main():
    parser = argparse.ArgumentParser(
        prog="boat-attest",
        description="BoAT Attestor - Attest system metrics to HashAnchor",
    )
    parser.add_argument("--dry-run", action="store_true",
                        help="Collect and hash metrics without submitting")
    parser.add_argument("--api-key", type=str, default=os.environ.get("HASHANCHOR_API_KEY"),
                        help="Use API key auth instead of x402 (or set HASHANCHOR_API_KEY)")
    args = parser.parse_args()

    print("=" * 50)
    print("BoAT Attestor - System Metrics Attestation")
    print("=" * 50)

    # Device ID
    device_id = get_device_id()
    print(f"\nDevice ID: {device_id}")

    # Load device signing key
    print("\n[1/4] Loading device key...")
    sk, vk, is_activated = load_or_create_device_key()
    print(f"  Status: {'active' if is_activated else 'pending (will activate on first submit)'}")

    # Collect system stats
    print("\n[2/4] Collecting system metrics...")
    stats = get_system_stats()
    data_json = json.dumps(stats, sort_keys=True)
    content_hash = hash_data(data_json)
    mem = stats["memory"]
    mem_pct = (mem["used_kb"] / mem["total_kb"] * 100) if mem["total_kb"] > 0 else 0
    print(f"  Memory: {mem['used_kb']}KB / {mem['total_kb']}KB ({mem_pct:.1f}% used)")
    print(f"  Load avg: {stats['loadavg']['1min']}, {stats['loadavg']['5min']}, {stats['loadavg']['15min']}")
    print(f"  CPU ticks: {stats['cpu']['busy_ticks']} busy / {stats['cpu']['total_ticks']} total")
    print(f"  Data hash: {content_hash}")

    if args.dry_run:
        print("\n[dry-run] Skipping submit. Data that would be attested:")
        print(f"  {data_json}")
        return

    if args.api_key:
        # API key mode
        print("\n[3/4] Using API key authentication...")
        account = None
    else:
        # x402 mode
        print("\n[3/4] Loading wallet...")
        account = load_or_create_wallet()

    # Submit
    print("\n[4/4] Submitting to HashAnchor...")
    result = submit_signed(data_json, device_id, sk, vk, is_activated,
                           account=account, api_key=args.api_key)

    if result:
        print(f"\nAttestation complete!")
        print(f"  Verify at: {VERIFY_ENDPOINT}/{content_hash}")
    else:
        print("\nAttestation failed.")
        sys.exit(1)


if __name__ == "__main__":
    main()
