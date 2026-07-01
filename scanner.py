import argparse
import hashlib
import os
import sys
import yara
import json
from datetime import datetime  

def compile_rules(rules_dir):
    sources = {}
    for fname in os.listdir(rules_dir):
        if fname.endswith(".yar") or fname.endswith(".yara"):
            path = os.path.join(rules_dir, fname)
            sources[fname] = path
    if not sources:
        raise SystemExit("no rule files found in " + rules_dir)
    return yara.compile(filepaths=sources)

def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def scan_file(rules, path, results):
    try:
        matches = rules.match(path, timeout=10)
    except yara.Error:
        return
    if matches:
        entry = {
            "path": path,
            "sha256": sha256_of(path),
            "rules": [m.rule for m in matches],
            "tags": sorted(set(t for m in matches for t in m.tags)),
            "time": datetime.now().isoformat()
        }
        results.append(entry)
        print(f"[!] {path}")
        for m in matches:
            print(f"      -> {m.rule}  tags={m.tags}")

def walk_and_scan(rules, target):
    results = []
    if os.path.isfile(target):
        scan_file(rules, target, results)
    else:
        for root, _, files in os.walk(target):
            for fname in files:
                scan_file(rules, os.path.join(root, fname), results)
    return results

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("-r", "--rules", default="rules")
    ap.add_argument("-o", "--out", default=None)
    args = ap.parse_args()

    rules = compile_rules(args.rules)
    results = walk_and_scan(rules, args.target)

    print(f"\nscanned target: {args.target}")
    print(f"matches: {len(results)}")

    if args.out:
        with open(args.out, "w") as f:
            json.dump(results, f, indent=2)

if __name__ == "__main__":
    main()
