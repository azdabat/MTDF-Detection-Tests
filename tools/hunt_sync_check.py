"""Drift guard: every tested hunt copy under hunts/ must match its source in the hunt repo.
Usage: python tools/hunt_sync_check.py --hunt-repo <path to Threat-Hunting-Queries>
CRLF is normalised so a Windows checkout does not register as drift."""
import argparse, hashlib, os, sys
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def digest(path):
    data = open(path, "rb").read().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hunt-repo", required=True)
    args = ap.parse_args()
    manifest = yaml.safe_load(open(os.path.join(ROOT, "tools", "hunt_manifest.yml"), encoding="utf-8")) or []
    bad = 0
    for entry in manifest:
        copy = os.path.join(ROOT, "hunts", entry["copy"])
        src = os.path.join(args.hunt_repo, entry["source"])
        if not os.path.exists(copy):
            print(f"MISSING copy  {entry['copy']}"); bad += 1; continue
        if not os.path.exists(src):
            print(f"MISSING source {entry['source']}"); bad += 1; continue
        if digest(copy) != digest(src):
            print(f"DRIFT  {entry['copy']}  !=  {entry['source']}"); bad += 1
        else:
            print(f"in sync  {entry['copy']}")
    print(f"\n{len(manifest) - bad}/{len(manifest)} hunt copies in sync")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
