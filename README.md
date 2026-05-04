# 🔐 Phishing Detection System

A web-based phishing detection tool built using Python and Flask. This system analyzes URLs and messages to identify potential phishing threats using rule-based detection.

## 🚀 Features

- URL analysis (HTTPS, IP address, suspicious patterns)
- Message scanning for phishing keywords
- Risk scoring system
- Classification:
  - Safe
  - Suspicious
  - Phishing Likely
- Security recommendations for users

## 🛠️ Technologies Used

- Python (Flask)
- HTML & CSS
- Regex (pattern detection)

## 🧪 How It Works

1. User inputs a URL or message
2. System analyzes input using predefined rules
3. Assigns a risk score
4. Displays:
   - Status
   - Reasons
   - Recommendations

## ▶️ How to Run

```bash
git clone https://github.com/YOUR-USERNAME/phishing-detection-system.git
cd phishing-detection-system
python3 -m venv venv
source venv/bin/activate
pip install flask
python app.py
