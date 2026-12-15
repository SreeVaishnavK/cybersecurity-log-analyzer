# Cybersecurity Log Analyzer

A browser-based capstone project that parses authentication and web access logs, detects suspicious patterns, and generates a concise incident report.

> **Use only authorized systems and synthetic or approved data.** This tool is designed for defensive analysis and local evidence review.

## Features

- Paste logs or upload a text file
- Parse Apache-style combined access logs and simple authentication records
- Detect repeated failed logins, brute-force patterns, suspicious status codes, SQLi indicators, and suspicious user agents
- Show event counts and IP/user summaries
- Filter findings by severity
- Export findings as JSON or CSV
- Keep uploaded log content in the browser; no server upload

## Run locally

Open `index.html` directly in a browser, or serve the repository with:

```bash
python3 -m http.server 8080
```

Then visit `http://localhost:8080`.

## GitHub Pages

The repository includes a Pages workflow. In GitHub repository settings, open **Pages**, select **GitHub Actions** as the source, and run the workflow from the Actions tab.

## Repository guide

- `index.html` - application interface
- `styles.css` - visual design
- `app.js` - parsing, detection, filtering, and export logic
- `samples/authorized-sample.log` - synthetic demonstration data
- `architecture.md` - system and security architecture
- `testing.md` - test plan and evidence checklist
- `incident-report-template.md` - completed-finding report structure

## Safety and privacy

- Never upload real credentials, secrets, private user data, or restricted evidence
- Redact IP addresses and usernames before publication when necessary
- Treat automated findings as hypotheses until manually verified
- Analyze systems and logs only within an authorized scope
