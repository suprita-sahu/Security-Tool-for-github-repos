import os
import re
import sys

# Define regex patterns for common secrets
SECRET_PATTERNS = {
    "AWS API Key": r"AKIA[0-9A-Z]{16}",
    "GitHub Personal Access Token": r"ghp_[a-zA-Z0-9]{36}",
    "Generic API Key / Secret": r"(?i)(api_key|secret|password|token|credentials|passwd)\s*[:=]\s*['\"]([a-zA-Z0-9_\-]{16,})['\"]",
    "Slack Webhook URL": r"https://hooks\.slack\.com/services/T[A-Z0-9_]{8}/B[A-Z0-9_]{8}/[A-Za-z0-9_]{24}",
    "Private Key": r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"
}

def scan_file(file_path):
    """Scans a single file for exposed secrets."""
    found_secrets = []
    try:
        with open(file_path, "r", errors="ignore") as f:
            for line_num, line in enumerate(f, start=1):
                for secret_type, pattern in SECRET_PATTERNS.items():
                    match = re.search(pattern, line)
                    if match:
                        # If the regex uses capture groups, isolate the secret itself
                        secret_value = match.group(2) if len(match.groups()) >= 2 else match.group(0)
                        found_secrets.append({
                            "file": file_path,
                            "line": line_num,
                            "type": secret_type,
                            "snippet": line.strip()
                        })
    except Exception as e:
        print(f"Error reading {file_path}: {e}")
    return found_secrets

def run_scan(target_path):
    """Walks through directories or scans a single file."""
    all_leaks = []
    
    if os.path.isfile(target_path):
        all_leaks.extend(scan_file(target_path))
    elif os.path.isdir(target_path):
        for root, _, files in os.walk(target_path):
            # Skip git operational files
            if ".git" in root:
                continue
            for file in files:
                full_path = os.path.join(root, file)
                all_leaks.extend(scan_file(full_path))
                
    return all_leaks

if __name__ == "__main__":
    # Default to scanning current directory if no path is provided
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    
    print(f"🔍 Scanning target: {target} for sensitive information...\n")
    leaks = run_scan(target)
    
    if leaks:
        print("❌ WARNING: Potential secrets exposed!")
        print("=" * 60)
        for leak in leaks:
            print(f"📍 File: {leak['file']}")
            print(f"   Line {leak['line']}: [{leak['type']}]")
            print(f"   Content: {leak['snippet']}\n")
        print("=" * 60)
        sys.exit(1)  # Exit code 1 blocks the git commit
    else:
        print("✅ Clean! No secrets detected.")
        sys.exit(0)  # Exit code 0 allows the git commit