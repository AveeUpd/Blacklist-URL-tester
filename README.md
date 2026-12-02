# 🔎 URL Safety Scanner

A lightweight phishing/malicious URL detection tool built with **Flask**. It combines rule-based structural analysis (typosquatting, IP-address hosts, suspicious keywords, brand mismatches, etc.) with a **blacklist-checking module** to give each URL a clear verdict — `Safe`, `Suspicious`, `Dangerous`, or `Error` — along with a human-readable explanation.

<!--
📸 SCREENSHOT: Add a hero screenshot of the app here (empty input state)
Example: ![App Home](docs/screenshots/home.png)
-->

## ✨ Features

- **Structural URL validation** — flags malformed URLs, missing/unsafe protocols, IP-address domains, `@` redirect tricks, excessive subdomains, and abnormally long URLs.
- **Brand impersonation detection** — catches URLs that mention a popular brand (PayPal, Google, Amazon, etc.) alongside suspicious keywords (`login`, `verify`, `secure`...) but don't actually belong to that brand's domain.
- **Typosquat detection** — uses Levenshtein distance to catch lookalike domains (e.g. `paypa1.com`, `gooogle.com`).
- **Blacklist lookup** — cross-references the URL/domain against a maintained blacklist for known-bad matches.
- **Simple web UI** — paste a URL, click scan, and get an instant verdict with a breakdown of reasons.
- **Status endpoint** — reports whether the blacklist loaded correctly and how many entries it contains.

<!--
📸 SCREENSHOT: Add a screenshot showing a "Safe" verdict result here
Example: ![Safe Result](docs/screenshots/safe-result.png)
-->

<!--
📸 SCREENSHOT: Add a screenshot showing a "Dangerous" / "Suspicious" verdict result here
Example: ![Dangerous Result](docs/screenshots/dangerous-result.png)
-->

## 🧠 How It Works

1. A URL is submitted through the web form (or directly via the API).
2. **`url_validator.py`** runs a battery of structural checks on the raw URL. If any structural red flags are found, the URL is immediately marked **Suspicious** and scanning stops there.
3. If the URL passes structural validation, it's passed to the **`blacklist_checker`** module, which checks it against a list of known malicious domains.
4. Based on the result, the app returns one of four verdicts:

| Verdict | Meaning |
|---|---|
| ✅ `Safe` | No structural red flags and not found on the blacklist |
| ⚠️ `Suspicious` | Failed one or more structural checks |
| ❌ `Dangerous` | Matched an entry on the blacklist |
| ⚪ `Error` | The blacklist could not be loaded/checked |

## 🗂️ Project Structure

```
.
├── app.py                  # Flask application & routing
├── url_validator.py        # Structural URL/heuristic checks
├── blacklist_checker/      # Blacklist loading & matching logic
│   └── checker.py
└── templates/
    └── index.html           # Frontend UI
```

## 🚀 Getting Started

### Prerequisites

- Python 3.8+
- Flask

### Installation

```bash
git clone https://github.com/AveeUpd/Blacklist-URL-tester.git
cd Blacklist-URL-tester
pip install -r requirements.txt
```

### Run the app

```bash
python app.py
```

Then open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

<!--
📸 SCREENSHOT: Add a screenshot/GIF of the terminal running the app + browser side-by-side
Example: ![Running Locally](docs/screenshots/running-locally.gif)
-->

## 🔌 API Reference

### `POST /api/check`

Checks a single URL and returns a verdict.

**Request body:**
```json
{ "url": "https://paypa1-secure-login.com/verify" }
```

**Response:**
```json
{
  "verdict": "Suspicious",
  "reasons": [
    "Domain looks like a typosquat of 'paypal'",
    "Mentions a known brand + suspicious keyword, but domain doesn't match brand"
  ]
}
```

### `GET /api/status`

Reports whether the blacklist loaded successfully.

**Response:**
```json
{ "loaded": true, "entry_count": 1245 }
```

## 🧪 Try It Out

The UI includes two quick sample buttons:
- A known-pattern phishing URL (typosquatted domain)
- A clean, legitimate URL (Wikipedia)

<!--
📸 SCREENSHOT: Add a screenshot showing the sample-URL buttons in action
Example: ![Sample Buttons](docs/screenshots/sample-buttons.png)
-->

## 🛠️ Tech Stack

- **Backend:** Python, Flask
- **Frontend:** Vanilla HTML/CSS/JavaScript
- **Detection logic:** Custom heuristic rules + Levenshtein distance + blacklist matching

## 🗺️ Roadmap / Ideas

- [ ] Expand blacklist sources (e.g. PhishTank, OpenPhish integration)
- [ ] Add confidence scoring instead of a flat verdict
- [ ] Cache/refresh blacklist on a schedule
- [ ] Add unit tests for `url_validator.py` and `blacklist_checker`
- [ ] Dockerize for easier deployment

## 📄 License

This project is licensed under the MIT License — feel free to use and adapt it.

## 🙋 Author

**Avi** — B.Tech Computer Science, VIT Vellore
GitHub: [@AveeUpd](https://github.com/AveeUpd)

**Devika** — B.Tech Computer Science, PMEC Berhampur
GitHub: .[.@DevikaMOON].
.(https://github.com/DEVIKA MOON).
