# Demo Script

## 1. Explain scope

Open the README and confirm that all log data is synthetic or authorized. State that the dashboard processes text locally in the browser.

## 2. Load evidence

Click **Load synthetic sample**. Explain that the sample contains authentication failures, suspicious HTTP requests, scanner-style user agents, and repeated 404 responses.

## 3. Analyze

Click **Analyze logs**. Point out parsed event count, unique source count, total findings, and high-severity findings.

## 4. Interpret

For one repeated-login finding, explain that it is a hypothesis based on the threshold and must be reviewed against account activity and business context.

For the SQL injection indicator, explain that encoded request text is low-confidence evidence and does not prove exploitation.

## 5. Filter and export

Switch the severity filter and export one report format. Explain that exported evidence must be redacted before sharing.

## 6. Summarize limitations

- Detection rules are baseline heuristics.
- Unknown log formats may remain unparsed.
- The browser does not provide SIEM-scale correlation.
- Every finding needs context and manual verification.
