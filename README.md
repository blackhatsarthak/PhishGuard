# PhishGuard 🛡️
### Browser-Based Phishing URL Detection Extension

PhishGuard is a browser extension designed to identify suspicious URLs and potential phishing websites using heuristic-based URL analysis.

It examines URL characteristics, domain structure, brand impersonation patterns, Unicode homographs and other suspicious indicators. When a URL reaches the configured risk threshold, PhishGuard displays a security warning explaining why the website was flagged.

> **Project status:** Version 1.0.0  
> **Project type:** Cybersecurity / Browser Extension  
> **Detection approach:** Client-side heuristic analysis

---

## 1. Project Overview

Phishing attacks often use deceptive URLs to impersonate legitimate websites and trick users into revealing sensitive information.

PhishGuard aims to help users recognise suspicious web destinations before accessing them.

The extension analyses URLs and assigns a risk score based on identified characteristics. It then classifies the website as Low Risk, Suspicious or High Risk.

PhishGuard also provides an explanation of the indicators that contributed to the assessment.

## 2. Features

- **URL Analysis:** Examines website URLs for suspicious characteristics.
- **IP Address Detection:** Identifies URLs that use IP addresses instead of domain names.
- **HTTP Detection:** Flags websites that do not use HTTPS.
- **URL Shortener Detection:** Identifies selected URL shortening services.
- **Subdomain Analysis:** Detects excessive subdomains and suspicious brand references.
- **Brand Impersonation Detection:** Identifies potential attempts to imitate recognised brands.
- **Lookalike Domain Detection:** Uses character substitution and spelling similarity checks.
- **Punycode Detection:** Identifies internationalised domain labels.
- **Unicode Homograph Detection:** Checks for potentially deceptive combinations of writing systems.
- **Security Warning Page:** Displays a warning when the risk threshold is reached.
- **Risk Explanation:** Shows the indicators responsible for a warning.
- **User-Controlled Navigation:** Allows users to return to a previously recorded low-risk website or continue to the original URL.

## 3. Detection Methodology

PhishGuard uses heuristic-based detection rather than relying on a real-time threat intelligence database.

Each identified indicator contributes points to a risk score.

### Detection indicators and scoring

| Indicator | Points |
|---|---:|
| HTTP instead of HTTPS | +10 |
| IP address used as hostname | +25 |
| Excessive subdomains | +15 |
| Suspicious URL user information | +20 |
| Recognised URL shortener | +20 |
| Punycode label detected | +5 |
| Mixed writing systems detected | +30 |
| Possible brand impersonation in subdomain | +35 |
| Exact brand name on a non-official domain | +25 |
| Brand name in suspicious domain variation | +25 |
| ASCII lookalike detected | +30 |
| Unicode brand homograph detected | +35 |
| Possible spelling variation | +30 |

The score is capped at 100.

### Risk classification

| Risk score | Classification |
|---|---|
| 0–19 | Low Risk |
| 20–49 | Suspicious |
| 50–100 | High Risk |

**Important:** These scores represent heuristic indicators, not the probability that a website is malicious.

Multiple indicators may contribute to the same assessment. The scoring system is designed to support awareness, not establish definitive maliciousness.

## 4. Brand Detection

The current detection engine includes a manually maintained list of recognised brands, including:

- Google
- Microsoft
- PayPal
- Amazon
- Instagram
- Facebook
- Apple
- Netflix
- LinkedIn
- Adobe
- Dropbox
- Yahoo
- Spotify
- Discord
- Twitter
- Steam

The engine checks for suspicious brand references, character substitutions, Unicode homographs and spelling variations.

The brand database is limited to the brands and official domains currently configured in the source code.

## 5. Technology Stack

| Technology | Purpose |
|---|---|
| HTML | Extension interface |
| CSS | User interface and styling |
| JavaScript | Detection logic and extension functionality |
| Chrome Extension Manifest V3 | Browser extension architecture |
| Node.js | Development and testing environment |
| npm | Dependency management |
| tldts | Domain and public suffix parsing |
| Punycode | Internationalised domain handling |
| Node.js test runner | Automated detection tests |
| esbuild | Dependency bundling |

## 6. Project Architecture

```text
PhishGuard/
│
├── icons/
│
├── lib/
│   ├── index.umd.min.js
│   ├── punycode.js
│   └── punycode.bundle.js
│
├── popup/
│   ├── popup.html
│   ├── popup.css
│   └── popup.js
│
├── scripts/
│   ├── background.js
│   ├── content.js
│   └── detector.js
│
├── test/
│   └── detector.test.js
│
├── warning.html
├── warning.css
├── warning.js
│
├── manifest.json
├── package.json
├── package-lock.json
└── Readme.md
```

### How it works

1. The browser reports URL changes to the extension's background service worker.
2. The background script passes the URL to the detection engine.
3. The detector analyses the URL and calculates its risk score.
4. The result is stored locally for the active browser tab.
5. The extension updates its security badge.
6. If the risk score reaches 20 or higher, the extension displays its warning page.
7. The warning page explains the detected indicators and provides navigation choices.

## 7. Installation

PhishGuard can be loaded locally in Google Chrome using Developer Mode.

1. Download or clone this repository.
2. Make sure the project dependencies and bundled libraries are present.
3. Open Google Chrome.
4. Navigate to `chrome://extensions`.
5. Enable **Developer mode**.
6. Select **Load unpacked**.
7. Choose the PhishGuard project folder.
8. Pin the extension to the browser toolbar if desired.

PhishGuard should now appear in your browser extensions.

## 8. Running Automated Tests

Make sure Node.js and the project dependencies are installed.

Open a terminal in the project directory and run:

```bash
npm test
```

### Current test results

| Result | Count |
|---|---:|
| Tests passed | 25 |
| Tests failed | 0 |
| Total tests | 25 |

The automated test suite checks URL parsing, domain analysis, brand impersonation, lookalike detection, Punycode handling and other detection behaviours.

## 9. Known Limitations

PhishGuard is an educational cybersecurity project and has several limitations:

- It uses heuristic-based detection rather than a continuously updated threat intelligence service.
- Its brand database is manually maintained.
- Legitimate websites may occasionally be flagged.
- New phishing techniques may evade the current detection rules.
- URL shorteners are treated as suspicious indicators, not proof of malicious activity.
- Only a limited selection of URL shorteners is recognised.
- Rapid redirects may cause the extension to analyse the final destination instead of the original shortened URL.
- A Low Risk result does not guarantee that a website is safe.
- The extension does not guarantee detection of every phishing website.

## 10. Privacy and Security

PhishGuard performs its URL analysis locally within the browser extension.

The current detection engine does not require an external phishing reputation API.

The extension uses Chrome storage to maintain analysis results and temporary navigation information.

It requests browser permissions for tab access and storage. It does not claim to provide complete protection against phishing, malware or other online threats.

## 11. Future Improvements

Potential improvements for future versions include:

- Integration with trusted threat intelligence services.
- Expanded brand and URL shortener databases.
- Improved redirect-chain analysis.
- Additional detection rules.
- Expanded automated testing.
- Further optimisation of detection accuracy.

These are possible future improvements and are not represented as implemented features in version 1.0.0.

## 12. Disclaimer

PhishGuard is developed for educational and defensive cybersecurity purposes.

Its results are based on heuristic analysis and should not be treated as definitive security verdicts.

Users should independently verify unfamiliar websites and avoid entering sensitive information on suspicious destinations.

---

**Developed as a cybersecurity learning and portfolio project.**

**PhishGuard — Identify. Analyse. Stay Aware.**