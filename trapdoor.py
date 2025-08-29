import os
import re

# Common suspicious patterns that may indicate trapdoors/backdoors
suspicious_patterns = [
    r"exec\(",           # Dangerous command execution
    r"subprocess\.Popen",# Shell execution
    r"eval\(",           # Evaluating arbitrary code
    r"os\.system",       # Running system commands
    r"base64\.b64decode",# Hidden/encoded payloads
    r"password\s*=",     # Hardcoded passwords
    r"secret\s*=",       # Hidden secrets
    r"key\s*=",          # Hardcoded keys
    r"socket\.connect",  # Backdoor network connections
    r"bind\(",           # Hidden server binds
]

def scan_file(filepath):
    try:
        with open(filepath, "r", errors="ignore") as f:
            content = f.read()
            for pattern in suspicious_patterns:
                if re.search(pattern, content):
                    return f" Possible trapdoor found in {filepath} (pattern: {pattern})"
        return f"Safe: {filepath}"
    except Exception as e:
        return f"Could not scan {filepath}: {e}"

def scan_directory(directory):
    print(f"\n Scanning directory for trapdoors: {directory}\n")
    for root, _, files in os.walk(directory):
        for file in files:
            if file.endswith(".py"):  # Scan Python files
                filepath = os.path.join(root, file)
                result = scan_file(filepath)
                print(result)

# --- Example Run ---
if __name__ == "__main__":
    folder_to_scan = input("Enter folder path to scan for trapdoors: ")
    scan_directory(folder_to_scan)
