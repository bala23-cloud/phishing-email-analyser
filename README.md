
# Gmail Scanner Project

## Overview
A Python project that connects securely to Gmail using the Gmail API, scans your inbox, and retrieves email details such as sender, subject, and date. This project is designed for automation and educational purposes, demonstrating secure API usage and email data handling.

---

## Features
- Connects to Gmail using API credentials.
- Scans inbox for unread emails.
- Displays email details: sender, subject, date.
- Can be extended for filtering emails, downloading attachments, or sending notifications.

---

## Prerequisites
- Python 3.8 or higher
- Google Cloud project with Gmail API enabled
- API credentials (OAuth client ID or service account key)

---

## Installation
1. Clone the repository:
```bash
git clone https://github.com/yourusername/gmail-scanner.git
cd gmail-scanner


Install dependencies:

pip install -r requirements.txt


Set up your credentials:

Save your credentials.json from Google Cloud in the project folder.

Ensure Gmail API is enabled for your project.

Usage

Run the main Python script:

python main.py


Follow the prompts to authenticate and allow access to your Gmail account. Once connected, the script will scan your inbox and display email summaries.

Security

Do not share your API credentials publicly.

Avoid committing credentials.json to GitHub.

Use environment variables or a secure vault to store sensitive information.

Contributing

Feel free to fork the project and submit pull requests. Ensure sensitive data is never included.

License

This project is for educational purposes only. Use responsibly.