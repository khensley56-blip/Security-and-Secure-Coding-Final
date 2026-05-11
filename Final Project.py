#Kyle Hensley

import argparse
import logging
import os
import re
from pathlib import Path



#Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("scanner.log"),
        logging.StreamHandler()
    ]
)

#Regex
patterns = [
    (re.compile(r'AKIA[0-9A-Z]{16}'), "AWS Key"),
    (re.compile(r'ghp_[a-zA-Z0-9]{36}'), "GitHub Token"),
    (re.compile(r'github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}'), "GitHub Fine-Grained PAT"),
    (re.compile(r'sk_live_[0-9a-zA-Z]{24}'), "Stripe API Key"),
    (re.compile(r'SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}'), "SendGrid API Key"),
    (re.compile(r'xoxb-[0-9]{11}-[0-9]{11}-[0-9a-zA-Z]{24}'), "Slack Bot Token"),
    (re.compile(r'(?i)(api[-_]?key|secret|password|auth[-_]?token)[\s\'\"=]+([A-Za-z0-9._~+/-]{20,})'), "Secret"),
    (re.compile(r'-----BEGIN (?:RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY-----'), "Private Key"),
]



def scan_file(file_path):
    findings = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            line_number = 1
            for line in f:
                for regex, secret_type in patterns:
                    if regex.search(line):
                        match = regex.search(line).group(0)
                        findings.append((line_number, secret_type, match[:100]))
                line_number += 1
    except Exception as e:
        logging.error(f"Could not read {file_path}: {e}")
    
    return findings


def scan_directory(directory):
    all_findings = []
    for root, dirs, files in os.walk(directory):
        for file in files:
            file_path = Path(root) / file
            findings = scan_file(file_path)
            for line_num, secret_type, match in findings:
                all_findings.append((file_path, line_num, secret_type, match))
    return all_findings


def main():
    parser = argparse.ArgumentParser(description="Secret Scanner")
    parser.add_argument("path", nargs="?", default=".", help="File to scan")
    parser.add_argument("-r", "--recursive", action="store_true", help="Scan folders recursively")
    
    args = parser.parse_args()

    path = Path(args.path)
    
    if not path.exists():
        print("Error: Path doesn't exist")
        return

    print(f"Scanning: {path}")
    logging.info(f"Started scanning {path}")

    if path.is_file():
        findings = scan_file(path)
        findings = [(path, ln, st, m) for ln, st, m in findings]
    else:
        findings = scan_directory(path)

    if findings:
        print("\n-----FOUND POTENTIAL SECRETS-----")
        for file, line, secret_type, match in findings:
            print(f"File: {file}")
            print(f"Line: {line}")
            print(f"Type: {secret_type}")
            print(f"Secret: {match}")
            print("-" * 60)
        print(f"\nTotal secrets found: {len(findings)}")
    else:
        print("No secrets found!")

    logging.info(f"Scan finished. Found {len(findings)} items.")


if __name__ == "__main__":
    main()