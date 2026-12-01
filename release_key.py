"""Release tooling only: reads a 32-byte seed as hexadecimal from standard input."""
import argparse
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from updates import VERSION, asset_name, setup_name, linux_name, make_envelope, verify

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--public", action="store_true")
    parser.add_argument("--exe", type=Path)
    flags=parser.add_mutually_exclusive_group()
    flags.add_argument("--setup", action="store_true")
    flags.add_argument("--linux", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sys.stdin.readline().strip()))
    public = key.public_key().public_bytes_raw()
    if args.public:
        print(public.hex())
        return
    from update_public_key import PUBLIC
    if public != PUBLIC or not args.exe or not args.output or args.exe.name != (linux_name if args.linux else (setup_name if args.setup else asset_name))(VERSION):
        parser.error("Unexpected signing key, asset name or missing output.")
    content = args.exe.read_bytes()
    blob = make_envelope(key, VERSION, content, setup=args.setup, linux=args.linux)
    if not verify(blob, PUBLIC, setup=args.setup, linux=args.linux).matches(content):
        raise RuntimeError("Manifest self-check failed")
    with args.output.open("xb") as stream:
        stream.write(blob)

if __name__ == "__main__":
    main()
