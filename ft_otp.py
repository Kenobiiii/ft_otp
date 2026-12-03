import argparse
import os
from pathlib import Path
from cryptography.fernet import Fernet

MASTER_KEY_PATH = Path(".master.key")
KEY_PATH = Path("ft_otp.key")

def print_error(error_msg: str):
    print(f"[❌] {error_msg}")

def print_success(success_msg: str):
    print(f"[✅] {success_msg}")

def print_alert(success_msg: str):
    print(f"[⚠️] {success_msg}")

def get_master_key() -> bytes:
    if MASTER_KEY_PATH.exists():
        return MASTER_KEY_PATH.read_bytes()
    master = Fernet.generate_key()
    MASTER_KEY_PATH.write_bytes(master)
    os.chmod(MASTER_KEY_PATH, 0o600)
    return master

def save_key(hex_path: Path):
    if hex_path.suffix != ".hex":
        print_error(f"{hex_path} isn't a .hex file")
        return
    try:
        with open(hex_path, 'r') as file:
            content = file.read().strip()
            if len(content) < 64:
                print_error(f"Less than 64 hexadecimal characters in: {hex_path}")
                return
            if not all(c in "0123456789abcdefABCDEF" for c in content):
                print_error(f"Non-hexadecimal characters found in: {hex_path}")
                return
    except FileNotFoundError:
        print_error(f"{hex_path} not found")
        return
    if KEY_PATH.exists():
        print_alert(f"{KEY_PATH} already exists. Overwrite? [Y/N]")
        answer = input("> ")
        if answer.lower() != "y":
            print_error("Operation cancelled")
            return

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

if __name__ == "__main__":
    main()