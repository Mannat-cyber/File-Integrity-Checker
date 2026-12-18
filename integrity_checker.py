
import hashlib
import json
import os
from datetime import datetime

RECORD_FILE = "hash_record.json"
LOG_FILE = "security_log.txt"
REPORT_FILE = "security_report.txt"


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            data = file.read(4096)

            if not data:
                break

            sha256.update(data)

    return sha256.hexdigest()


def load_records():
    if os.path.exists(RECORD_FILE):
        try:
            with open(RECORD_FILE, "r") as file:
                return json.load(file)
        except json.JSONDecodeError:
            print("Hash record file is damaged.")
            return {}

    return {}


def write_log(file_path, status):
    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(LOG_FILE, "a") as log:
        log.write(
            f"File: {file_path} | "
            f"Date & Time: {current_time} | "
            f"Status: {status}\n"
        )


def generate_report(total, safe, modified, missing):
    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report = f"""
===== FILE INTEGRITY SECURITY REPORT =====

Scan Date & Time: {current_time}

Total Files Checked: {total}
Safe Files: {safe}
Modified Files: {modified}
Missing Files: {missing}

==========================================
"""

    with open(REPORT_FILE, "w") as file:
        file.write(report)

    print(report)
    print("Security report saved successfully!")


print("===== FILE INTEGRITY MONITOR =====")
print("1. Save Original Hashes")
print("2. Verify Files")

choice = input("Enter your choice (1/2): ")

if choice not in ["1", "2"]:
    print("Invalid choice!")

else:
    file_paths = input(
        "Enter file paths separated by commas: "
    ).split(",")

    records = load_records()

    total = 0
    safe = 0
    modified = 0
    missing = 0

    for path in file_paths:
        path = os.path.abspath(path.strip())

        if not path:
            continue

        total += 1

        try:
            current_hash = calculate_hash(path)

            if choice == "1":
                records[path] = current_hash
                print(f"Baseline saved: {path}")

            elif path not in records:
                print(f"No baseline found: {path}")
                missing += 1

            elif current_hash == records[path]:
                print(f"SAFE: {path}")
                safe += 1

            else:
                print(f"WARNING: File modified: {path}")
                modified += 1
                write_log(path, "MODIFIED")

        except FileNotFoundError:
            print(f"File not found: {path}")
            missing += 1

    if choice == "1":
        with open(RECORD_FILE, "w") as file:
            json.dump(records, file, indent=4)

        print("\nOriginal hashes saved successfully!")

    else:
        generate_report(total, safe, modified, missing)
