# Security-and-Secure-Coding-Final


#Overview
This is a Python-based CLI tool that scans files or directories for common patterns indicating hardcoded secrets, such as:
API keys
Passwords
Tokens
Private keys


#Regex Patterns
I used Regular Expressions(Regex) to scan text line by line for secret-like patterns. 
I used the following link for reference https://github.com/odomojuli/regextokens


#Patterns
- **AWS Key** → "AKIA[0-9A-Z]{16}"
- **GitHub Token** → "ghp_[a-zA-Z0-9]{36}"
- **GitHub Fine-Grained PAT**
- **Stripe API Key** → `sk_live_[0-9a-zA-Z]{24}"
- **SendGrid API Key**
- **Slack Bot Token**
- **Generic Secrets** → Looks for words like "password", "api_key", `secret", "token" followed by long strings
- **Private Keys** → Detects "-----BEGIN ... PRIVATE KEY-----"


  #How it works
  1. The scanner read files in the folder line by line
  2. Checks for regex patterns
  3. If there is a match it records the filename, line number, what type of secret, and the matching text


  #How to use
  In your terminal input
  cd/where/your/file/is

  python "Final Project.py" .

  
