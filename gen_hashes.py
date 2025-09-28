import hashlib
import csv

# Input and output files
input_file = "passwords.txt"
output_file = "hashes.csv"

# Read passwords from the text file
with open(input_file, "r") as f:
    passwords = [line.strip() for line in f if line.strip()]

# Open CSV for writing
with open(output_file, "w", newline="") as csvfile:
    fieldnames = ["id", "password", "algorithm", "hash"]
    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
    writer.writeheader()

    for idx, pwd in enumerate(passwords, start=1):
        # MD5 hash
        md5_hash = hashlib.md5(pwd.encode()).hexdigest()
        writer.writerow({"id": idx, "password": pwd, "algorithm": "MD5", "hash": md5_hash})

        # SHA-256 hash
        sha256_hash = hashlib.sha256(pwd.encode()).hexdigest()
        writer.writerow({"id": idx, "password": pwd, "algorithm": "SHA256", "hash": sha256_hash})

print(f"Hashes saved to {output_file}")