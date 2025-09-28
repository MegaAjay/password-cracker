# password-cracker
Simple password hashing &amp; cracking tools for educational purposes.

# Simple Password Hashing & Cracking Tools

A small educational project in Python demonstrating hash generation and basic dictionary-style password cracking.

- `gen_hashes.py` — reads `passwords.txt` and writes MD5 & SHA-256 hashes to `hashes.csv`.
- `gen_hashes_clean.py` — writes one row per password with `md5` and `sha256` columns.
- `cracker.py` — simple dictionary attacker that reads target hashes and a wordlist and reports matches.

## Usage
1. Put test passwords (fake) in `passwords.txt` (do NOT use real passwords unless you own them).
2. Run `python gen_hashes.py` to create `hashes.csv`.
3. Prepare `wordlist.txt` with candidate passwords, then run `python cracker.py` to attempt cracking.

## Notes & Ethics
This repository is for learning only. Do not use these tools on any systems or data you do not own or have explicit permission to test.
