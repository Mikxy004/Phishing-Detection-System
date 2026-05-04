from flask import Flask, render_template, request
import re
from urllib.parse import urlparse

app = Flask(__name__)

def analyze_url(url):
    score = 0
    reasons = []

    if not url.startswith("https://"):
        score += 30
        reasons.append("URL is not secure (no HTTPS)")

    domain = urlparse(url).netloc

    if re.match(r'\d+\.\d+\.\d+\.\d+', domain):
        score += 40
        reasons.append("URL uses IP addess instead of domain")

    if "@" in url:
        score += 30
        reasons.append("URL contains '@' symbol (possible redirection attack)")

    if len(url) > 75:
        score += 20
        reasons.append("URL is excessively long")

    shorteners = ["bit.ly", "tinyurl", "goo.gl"]
    for short in shorteners:
        if short in url:
            score += 25
            reasons.append(f"Uses URL shortener: {short}")

    suspicious_words = ["login", "verify", "bank", "secure", "account", "update"]
    for word in suspicious_words:
        if word in url.lower():
            score += 10
            reasons.append(f"Contains suspicious word: {word}")


    return score, reasons


def analyze_text(text):
    score = 0
    reasons = []

    phishing_phrases = [
        "urgent", "act now", "verify your account",
        "click here", "limited time", "suspended"
    ]


    for phrase in phishing_phrases:
        if phrase in text.lower():
            score += 15
            reasons.append(f"Suspicious phrase detected: {phrase}")


    return score, reasons


@app.route('/', methods=['GET', 'POST'])
def index():
    result = None

    if request.method == 'POST':
        url = request.form.get('url')
        message = request.form.get('message')

        total_score = 0
        reasons = []

        if url:
            score, r = analyze_url(url)
            total_score += score
            reasons.extend(r)

        if message:
            score, r = analyze_text(message)
            total_score += score
            reasons.extend(r)

        if total_score < 30:
            status = "SAFE"
        elif total_score < 70:
            status = "SUSPICIOUS"
        else:
            status = "PHISHING LIKELY"


        if status == "SAFE":
            advice = ["No immediate threats detected."]

        elif status == "SUSPICIOUS":
              advice = [
                  "Double-check the URL before proceeding",
                  "Do not enter sensitive information",
                  "Verify the source manually"
              ]

        else:
            advice = [
                  "DO NOT click or open the link",
                  "Do not enter any personal information",
                  "Report this message as phishing",
                  "Delete the message immediately"
            ]

        result = {
            "score": total_score,
            "status": status,
            "reasons": reasons,
            "advice": advice

        }

    return render_template('index.html', result=result)


if __name__ == '__main__':
    app.run(host="0.0.0.0", port=5000)
