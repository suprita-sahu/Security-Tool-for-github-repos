# Security Tool for GitHub Repositories

A lightweight Python script that scans files for accidentally exposed sensitive credentials (API keys, tokens, passwords) and uses a local Git pre-commit hook to block compromised commits before they happen.

## ✨ Features
* **Automated Protection:** Checks your codebase every time you try to commit changes.
* **Regex Identification:** Detects AWS keys, GitHub PATs, Slack webhooks, private keys, and general secrets.
* **Leak Reports:** Gives the exact file name, line number, and content snippet causing the issue.

## 🧪 How to Test
Go back to your main directory (cd ../..):

Blocked Commit: Add a fake credential like my_key = "ghp_1234567890abcdef1234567890abcdef1234" to a file. Run git add . and git commit -m "test". The script will show the error details and block the commit.

Clean Commit: Remove the key, save the file, and run git commit again. The terminal will print ✅ Clean! No secrets detected. and successfully save your changes.
  
