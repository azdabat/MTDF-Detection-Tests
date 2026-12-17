"""Schema-check the hunt-grade rules (Threat-Hunting-Queries) with the same
Kusto language service + strict Defender schema as semantic_check.py.
Usage: python tools/hunt_check.py <dir> [<dir> ...]   (dirs contain *.kql)"""
import glob, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kql_testkit as tk
import semantic_check as sc

def main(dirs):
    files = sorted(f for d in dirs for f in glob.glob(os.path.join(d, "**", "*.kql"), recursive=True))
    items = [{"kind": "hunt", "name": os.path.basename(f),
              "text": tk.build_query(sc.read(f), {}, sc.STRICT_SCHEMA)} for f in files]
    results = sc.analyze(items)
    bad = 0
    for item, res in zip(items, results):
        bad += bool(res["errors"])
        print(f"  {'ERROR' if res['errors'] else 'clean'}  {item['name']}")
        for e in res["errors"][:8]:
            print(f"           line {e['line']}: {e['message']}  [{e['at']}]")
    print(f"\n{len(items) - bad}/{len(items)} hunts compile clean")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
