from __future__ import print_function
import os
import base64
import re
import pickle
from googleapiclient.discovery import build
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

# ------------------ AUTHENTICATION ------------------

def get_service():
    creds = None

    # Load saved token if exists
    if os.path.exists("token.pkl"):
        with open("token.pkl", "rb") as token:
            creds = pickle.load(token)

    # If no valid token -> login
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not os.path.exists("credentials.json"):
                print("\n❌ ERROR: credentials.json NOT FOUND\n")
                exit()

            flow = InstalledAppFlow.from_client_secrets_file("credentials.json", SCOPES)
            creds = flow.run_local_server(port=0)

        with open("token.pkl", "wb") as token:
            pickle.dump(creds, token)

    return build("gmail", "v1", credentials=creds)

# ------------------ PHISHING SCANNER ------------------

def check_phishing(text):
    score = 0
    reasons = []

    # Keywords
    keywords = [
        "urgent", "verify", "password", "click here", "reset",
        "account locked", "bank", "warning", "confirm"
    ]
    for key in keywords:
        if key.lower() in text.lower():
            score += 15
            reasons.append(f"Suspicious keyword: {key}")

    # Detect URLs
    links = re.findall(r'https?://\S+', text)
    for link in links:
        if any(bad in link for bad in ["bit.ly", "tinyurl", "weebly", "drive.google"]):
            score += 25
            reasons.append(f"Suspicious link: {link}")

    return score, reasons

# ------------------ READ + ANALYZE EMAILS ------------------

def read_and_analyze():
    service = get_service()
    print("\n✔ Gmail Connected Successfully")
    print("📥 Reading last 10 emails...\n")

    result = service.users().messages().list(userId="me", maxResults=10).execute()
    messages = result.get("messages", [])

    if not messages:
        print("📭 Inbox is empty.")
        return

    for msg in messages:
        msg_data = service.users().messages().get(
            userId="me", id=msg["id"], format="full"
        ).execute()

        headers = msg_data["payload"]["headers"]
        subject, sender = "No Subject", "Unknown Sender"

        for h in headers:
            if h["name"] == "Subject":
                subject = h["value"]
            if h["name"] == "From":
                sender = h["value"]

        # Extract body
        body = ""
        try:
            parts = msg_data["payload"].get("parts", [])
            if parts:
                data = parts[0]["body"]["data"]
            else:
                data = msg_data["payload"]["body"].get("data", "")
            body = base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")
        except:
            body = ""

        # Run phishing scanner
        score, reasons = check_phishing(body)

        print("========================================")
        print(f"📧 From: {sender}")
        print(f"📝 Subject: {subject}")

        if score >= 60:
            print(f"⚠ HIGH RISK ({score}%)")
        elif score >= 30:
            print(f"⚠ MEDIUM RISK ({score}%)")
        else:
            print(f"✔ LOW RISK ({score}%)")

        if reasons:
            print("Reasons:")
            for r in reasons:
                print(" -", r)
        else:
            print("No suspicious patterns found.")

        print("========================================\n")


# ------------------ MAIN ------------------

if __name__ == "__main__":
    read_and_analyze()
