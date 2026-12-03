import argparse

def print_error(error_msg: str):
    print(f"[❌] {error_msg}")

def print_success(success_msg: str):
    print(f"[✅] {success_msg}")

   

def main():
    parser = argparse.ArgumentParser(description="Store a password and generate a One-time password every time is requested")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-g", metavar="HEX_FILE", help="save the hex key (>= 64 chars) from HEX_FILE encrypted in ft_otp.key")
    group.add_argument("-k", metavar="KEY_FILE", help="generate a 6-digit TOTP from the encrypted KEY_FILE")
    args = parser.parse_args()

    if args.g:
        save_key(args.g)

if __name__ == "__main__":
    main()