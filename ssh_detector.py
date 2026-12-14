
import re
import argparse
from collections import defaultdict

PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)"
)

def detect_bruteforce(log_file, threshold):
    attempts = defaultdict(list)

    try:
        with open(log_file, "r", errors="ignore") as file:
            for line in file:
                match = PATTERN.search(line)

                if match:
                    username, ip, port = match.groups()
                    attempts[ip].append(username)

    except FileNotFoundError:
        print("[ERROR] Log file not found!")
        return

    print("\n===== SSH SECURITY REPORT =====")

    found = False

    for ip, users in attempts.items():
        if len(users) >= threshold:
            found = True
            print("\n[ALERT] Possible brute-force activity!")
            print("IP Address:", ip)
            print("Failed Attempts:", len(users))
            print("Usernames:", ", ".join(sorted(set(users))))

    if not found:
        print("\n[INFO] No suspicious IP exceeded threshold.")

    print("\n===== ANALYSIS COMPLETED =====")


parser = argparse.ArgumentParser()
parser.add_argument("-f", "--file", required=True)
parser.add_argument("-t", "--threshold", type=int, default=5)

args = parser.parse_args()

if args.threshold < 1:
    parser.error("Threshold must be at least 1")

detect_bruteforce(args.file, args.threshold)
