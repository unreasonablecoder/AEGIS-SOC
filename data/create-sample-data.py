import os
import random
import pandas as pd

# Realistic benign URLs
BENIGN_URLS = [
    "https://www.google.com/search?q=cybersecurity+roadmap",
    "https://github.com/scikit-learn/scikit-learn",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://www.microsoft.com/en-in/security",
    "https://www.onlinesbi.sbi/",
    "https://www.hdfcbank.com/personal/ways-to-bank",
    "https://www.icicibank.com/personal-banking/insta-banking",
    "https://www.amazon.in/gp/css/homepage.html",
    "https://www.netflix.com/in/browse",
    "https://www.linkedin.com/jobs/soc-analyst-jobs",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.wikipedia.org/wiki/Phishing",
    "https://attack.mitre.org/techniques/T1566/",
    "https://www.paypal.com/in/webapps/mpp/home",
    "https://streamlit.io/gallery",
    "https://nptel.ac.in/courses",
    "https://www.irctc.co.in/nget/train-search",
    "https://paytm.com/recharge",
    "https://aws.amazon.com/console/",
    "https://www.cloudflare.com/learning/security/what-is-phishing/"
]

# Realistic phishing & malicious URL patterns
PHISHING_URLS = [
    "http://192.168.45.12/sbi-kyc-update/login.php",
    "http://paypa1-secure-verify.com/webapps/mpp/signin",
    "http://hdfc-bank-pan-kyc-update.online/verify/account",
    "https://micros0ft-office365-login-alert.xyz/auth/session",
    "http://secure-onlinesbi-reward-claim.info/login.html",
    "http://amazon-in-urgent-account-suspend.biz/update/password",
    "http://www.google.com@malicious-credential-harvester.ru/signin",
    "http://icici-netbanking-otp-verify.com.attacker-host.net/login",
    "http://netflix-billing-update-payment-now.xyz/account/confirm",
    "http://103.21.244.18:8080/aadhaar-pan-link-urgent/verify",
    "https://paytm-kyc-wallet-unlock.online/secure/login",
    "http://login.verify.account.apple-id-support-alert.com/reset",
    "http://irctc-ticket-refund-claim-bank.info/upi/pin",
    "http://phonepe-cashback-reward-verify.xyz/login/otp",
    "http://axisbank-corporate-netbanking-secure-login.top/auth",
    "http://g00gle-drive-shared-document-login.com/viewer",
    "http://linkedin-hr-job-offer-document-verify.net/signin",
    "http://45.133.1.99/admin/banking/kyc_update.exe",
    "http://secure-login-paypal-resolution-center.co.in.evil.org/cmd",
    "http://free-upi-reward-hdfcbank-kyc.online/claim"
]


def generate_dataset(output_path: str = "data/urls_dataset.csv", samples_per_class: int = 250):
    """
    Expands the seed URLs with realistic variations (random query strings, subdomains, paths)
    to create a clean 500-row dataset for immediate Random Forest / Logistic Regression training.
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    records = []

    for _ in range(samples_per_class):
        base_benign = random.choice(BENIGN_URLS)
        # Add realistic benign path/query variations
        suffix = random.choice(["", "?ref=nav", "/about", "/help/faq", "?page=1", "/docs"])
        records.append({"url": base_benign + suffix, "label": 0})  # 0 = Benign / Safe

        base_phish = random.choice(PHISHING_URLS)
        # Add realistic phishing tracking tokens
        token = random.randint(10000, 99999)
        phish_suffix = random.choice(["", f"?session={token}", f"&id={token}", "/index.php", f"?user_token={token}"])
        records.append({"url": base_phish + phish_suffix, "label": 1})  # 1 = Phishing / Malicious

    df = pd.DataFrame(records).sample(frac=1, random_state=42).reset_index(drop=True)
    df.to_csv(output_path, index=False)
    print(f"[+] Generated {len(df)} labeled URLs at '{output_path}' (0=Safe, 1=Phishing).")


if __name__ == "__main__":
    generate_dataset()
