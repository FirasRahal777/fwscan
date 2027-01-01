import argparse
import json
from pathlib import Path

from . import analyze


def main() -> None:
    ap = argparse.ArgumentParser(prog="fwscan", description="Triage a Cortex-M firmware image.")
    ap.add_argument("image", type=Path, help="raw .bin file")
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0x08000000, help="load address")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    r = analyze(args.image.read_bytes(), args.base)
    if args.json:
        print(json.dumps(r, indent=2))
        return

    v = r["vectors"]
    print(f"{args.image.name}: {r['size']} bytes")
    print(f"vector table: SP=0x{v['sp']:08x} reset=0x{v['reset']:08x} "
          f"({'plausible' if v['valid'] else 'not a Cortex-M image at this base'})")
    print("crypto constants:")
    for hit in r["crypto"]:
        print(f"  0x{hit['address']:08x}  {hit['name']}")
    if not r["crypto"]:
        print("  none found")
    print("suspicious strings:")
    for s in r["strings"]:
        print(f"  0x{s['address']:08x}  {s['text']}")
    if not r["strings"]:
        print("  none found")
    print("entropy per KiB (near 8 = encrypted or compressed):")
    for e in r["entropy"]:
        print(f"  0x{e['address']:08x}  {e['bits']:4.2f}  {'#' * round(e['bits'] * 4)}")


if __name__ == "__main__":
    main()
