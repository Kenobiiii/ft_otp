import argparse
import os
import sys
import hmac
import hashlib
import time
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken

MASTER_KEY_PATH = Path(".master.key")
KEY_PATH = Path("ft_otp.key")

def print_error(error_msg: str, exit_code: int = 1):
    print(f"❌ {error_msg}", file=sys.stderr)
    sys.exit(exit_code)

def print_success(success_msg: str):
    print(f"✅ {success_msg}")

def print_alert(alert_msg: str):
    print(f"⚠️  {alert_msg}", file=sys.stderr)

def hotp(key_bytes: bytes, counter: int) -> str:
    msg = counter.to_bytes(8,"big")
    h = hmac.new(key_bytes, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F # 0x0F equals to 0000 1111, max position 15
    number = int.from_bytes(h[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{number % 10**6:06d}"

def totp(hex_key: str, timestamp: float | None = None) -> str:
    if timestamp is None:
        timestamp = time.time()
    key_bytes = bytes.fromhex(hex_key)
    counter = int(timestamp) // 30
    return hotp(key_bytes, counter)

def load_key(key_path: Path) -> str:
    if not MASTER_KEY_PATH.exists():
        print_error("Master key not found, use -g again to generate")
    try:
        master = MASTER_KEY_PATH.read_bytes()
    except PermissionError:
        print_error("No permission into accessing the MASTER_KEY")
    try:
        with open(key_path, 'rb') as file:
            token = file.read()
    except FileNotFoundError:
        print_error(f"{key_path} not found")
    except OSError as e:
        print_error(f"cannot read {key_path}: {e.strerror}")
    try:
        hex_key = Fernet(master).decrypt(token).decode()
    except (InvalidToken, ValueError):
        print_error(f"{key_path} is corrupted or was encrypted with another master key")
    return hex_key

def get_master_key() -> bytes:
    if MASTER_KEY_PATH.exists():
        return MASTER_KEY_PATH.read_bytes()
    master = Fernet.generate_key()
    MASTER_KEY_PATH.write_bytes(master)
    os.chmod(MASTER_KEY_PATH, 0o600)
    return master

def save_key(hex_path: Path):
    try:
        with open(hex_path, 'r') as file:
            content = file.read().strip()
    except FileNotFoundError:
        print_error(f"{hex_path} not found")
    except OSError as e:
        print_error(f"cannot read {hex_path}: {e.strerror}")
    except UnicodeDecodeError:
        print_error(f"{hex_path} is not a text file")
    if len(content) < 64:
        print_error(f"Less than 64 hexadecimal characters in: {hex_path}")

    if not all(c in "0123456789abcdefABCDEF" for c in content):
        print_error(f"Non-hexadecimal characters found in: {hex_path}")
    if len(content) % 2 != 0:
        print_error(f"{hex_path} must have an even number of hex characters")

    if KEY_PATH.exists():
        print_alert(f"{KEY_PATH} already exists. Overwrite? [y/N]")
        try:
            answer = input("> ")
        except EOFError:
            print(file=sys.stderr)
            print_error("Operation cancelled with CTRL-D")
        if answer.lower().strip() != "y":
            print_error("Operation cancelled")

    fernet = Fernet(get_master_key())
    token = fernet.encrypt(content.encode())
    KEY_PATH.write_bytes(token)
    os.chmod(KEY_PATH, 0o600)
    print_success(f"Key was successfully saved in {KEY_PATH}")

def main():
    parser = argparse.ArgumentParser(description="Store a password and generate a One-time password every time is requested")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-g", metavar="HEX_FILE", type=Path, help="save the hex key (>= 64 chars) from HEX_FILE encrypted in ft_otp.key")
    group.add_argument("-k", metavar="KEY_FILE", type=Path, help="generate a 6-digit TOTP from the encrypted KEY_FILE")
    args = parser.parse_args()

    if args.g:
        save_key(args.g)

    else:
        print(totp(load_key(args.k)))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(file=sys.stderr)
        print_error("Interrupted with CTRL-C", 130)