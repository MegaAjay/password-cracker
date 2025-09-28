#!/usr/bin/env python3
"""
cracker.py
Simple educational password cracker (dictionary + small brute-force).
Works on MD5 and SHA256 hashes in hashes.csv (format: id,password,algorithm,hash).
Outputs results.csv with cracking results.

Usage:
    python cracker.py
"""

import hashlib
import csv
import time
import itertools
import os

# ---------- Config ----------
HASHES_FILE = "hashes.csv"        # input (created earlier)
WORDLIST_FILE = "wordlist.txt"    # dictionary to try (we'll default to passwords.txt)
RESULTS_FILE = "results.csv"      # output
DO_BRUTE_FORCE = True             # set False to skip brute-force
BRUTE_CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789"
BRUTE_MIN_LEN = 1
BRUTE_MAX_LEN = 4                 # keep small for beginner machines
# -----------------------------

def load_hashes(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append({
                "id": r.get("id"),
                "algorithm": r.get("algorithm"),
                "hash": r.get("hash").strip().lower()
            })
    return rows

def hash_candidate(candidate, algorithm):
    b = candidate.encode("utf-8", errors="ignore")
    if algorithm.upper() == "MD5":
        return hashlib.md5(b).hexdigest()
    elif algorithm.upper() in ("SHA256", "SHA-256"):
        return hashlib.sha256(b).hexdigest()
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

def run_dictionary_attack(targets, wordlist):
    """
    targets: list of dicts {'id','algorithm','hash','cracked'(opt)}
    wordlist: iterable of candidate passwords (strings)
    returns: updated targets with cracked info and stats per target
    """
    attempts = 0
    start = time.time()
    # For speed: pre-group targets by algorithm and hash -> index
    hash_to_targets = {}
    for i, t in enumerate(targets):
        key = (t["algorithm"].upper(), t["hash"])
        hash_to_targets.setdefault(key, []).append(i)

    for pwd in wordlist:
        pwd = pwd.strip()
        if not pwd:
            continue
        attempts += 1
        for alg in ("MD5", "SHA256"):
            h = hash_candidate(pwd, alg)
            key = (alg, h)
            if key in hash_to_targets:
                for idx in hash_to_targets[key]:
                    t = targets[idx]
                    if "cracked_password" not in t:
                        t["cracked_password"] = pwd
                        t["method"] = "dictionary"
                        t["attempts_when_cracked"] = attempts
                        t["time_when_cracked"] = time.time() - start
    return targets, attempts, time.time() - start

def run_bruteforce_for_length(targets, charset, min_len, max_len, stop_early=True):
    """Brute-force only for targets not cracked yet. Returns stats."""
    attempts = 0
    total_start = time.time()

    # Build set of remaining hashes per algorithm for quick lookup
    remaining = {}
    for t in targets:
        if "cracked_password" in t:
            continue
        remaining.setdefault(t["algorithm"].upper(), set()).add(t["hash"])

    # iterate lengths
    for length in range(min_len, max_len + 1):
        # generate all combinations (careful: grows fast)
        for combo in itertools.product(charset, repeat=length):
            pwd = "".join(combo)
            attempts += 1
            for alg in list(remaining.keys()):
                h = hash_candidate(pwd, alg)
                if h in remaining[alg]:
                    # mark targets that match
                    for t in targets:
                        if t["algorithm"].upper() == alg and t["hash"] == h:
                            if "cracked_password" not in t:
                                t["cracked_password"] = pwd
                                t["method"] = f"bruteforce_len{length}"
                                t["attempts_when_cracked"] = attempts
                                t["time_when_cracked"] = time.time() - total_start
                    # remove from remaining set
                    remaining[alg].remove(h)
            # optional early stop if nothing left
            if stop_early and all(len(s) == 0 for s in remaining.values()):
                return targets, attempts, time.time() - total_start
    return targets, attempts, time.time() - total_start

def save_results(targets, outpath):
    fieldnames = ["id","algorithm","hash","cracked_password","method","attempts_when_cracked","time_when_cracked"]
    with open(outpath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for t in targets:
            writer.writerow({
                "id": t.get("id"),
                "algorithm": t.get("algorithm"),
                "hash": t.get("hash"),
                "cracked_password": t.get("cracked_password",""),
                "method": t.get("method",""),
                "attempts_when_cracked": t.get("attempts_when_cracked",""),
                "time_when_cracked": round(t.get("time_when_cracked",0),4)
            })

def main():
    if not os.path.exists(HASHES_FILE):
        print("ERROR: hashes.csv not found. Run gen_hashes.py first.")
        return

    print("Loading hashes...")
    targets = load_hashes(HASHES_FILE)
    # initialize
    for t in targets:
        t["cracked_password"] = None

    # Prepare wordlist: if wordlist.txt exists use it, else use passwords.txt
    wl_path = WORDLIST_FILE
    if not os.path.exists(wl_path):
        if os.path.exists("passwords.txt"):
            wl_path = "passwords.txt"
            print("wordlist.txt not found — falling back to passwords.txt as dictionary.")
        else:
            print("No wordlist.txt or passwords.txt found. Create one and re-run.")
            return

    print(f"Using dictionary: {wl_path}")
    with open(wl_path, "r", encoding="utf-8") as f:
        wordlist = [line.strip() for line in f if line.strip()]

    print("Starting dictionary attack...")
    targets, dict_attempts, dict_time = run_dictionary_attack(targets, wordlist)
    print(f"Dictionary attack done: {dict_attempts} attempts, time {dict_time:.2f}s")

    if DO_BRUTE_FORCE:
        # check if any remain uncracked
        remaining = [t for t in targets if not t.get("cracked_password")]
        if remaining:
            print(f"{len(remaining)} hashes remain uncracked. Starting brute-force (len {BRUTE_MIN_LEN}-{BRUTE_MAX_LEN})")
            targets, bf_attempts, bf_time = run_bruteforce_for_length(
                targets, BRUTE_CHARSET, BRUTE_MIN_LEN, BRUTE_MAX_LEN)
            print(f"Brute-force done: {bf_attempts} attempts, time {bf_time:.2f}s")
        else:
            print("All hashes cracked by dictionary; skipping brute-force.")
    else:
        print("Brute-force disabled by configuration.")

    # Save results
    save_results(targets, RESULTS_FILE)
    print(f"Results saved to {RESULTS_FILE}")
    # Summary
    total = len(targets)
    cracked = sum(1 for t in targets if t.get("cracked_password"))
    print(f"Summary: cracked {cracked}/{total} hashes ({(cracked/total*100):.1f}%)")

if __name__ == "__main__":
    main()