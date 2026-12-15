# Security Architecture

## Purpose

The analyzer is a client-side defensive log review tool. It converts approved text logs into normalized events and findings without transmitting the source data to a backend.

## Components

```text
Browser
  |-- File input / pasted text
  |-- Parser
  |-- Detection engine
  |-- Dashboard and filters
  `-- JSON / CSV exporter
```

## Data flow

1. The user provides a synthetic or authorized log.
2. The browser reads the file or textarea.
3. The parser extracts a timestamp, source IP, request, status, and identity when present.
4. Detection rules create findings with severity, evidence, and confidence.
5. The dashboard renders counts and findings.
6. Exported reports are downloaded locally.

## Trust boundaries

- **User input:** Logs can contain arbitrary text and must be rendered safely.
- **Browser storage:** The application does not send or persist log content.
- **Derived findings:** Detection output is not proof and requires manual review.
- **Exports:** Reports must be reviewed for sensitive values before sharing.

## Detection rules

| Rule | Trigger | Confidence |
| --- | --- | --- |
| Repeated failed login | Five or more failures from one IP or for one user | Medium |
| Authentication pattern | Repeated `401` or `403` responses | Medium |
| Suspicious status | Excessive `5xx` or repeated `404` responses | Low to medium |
| Injection indicator | SQL keywords or encoded injection patterns in a URI | Low |
| Suspicious user agent | Empty, curl, scanner, bot, or script names | Low |

## Limitations

- Apache/Nginx combined and common formats are supported by parsing patterns.
- Authentication formats vary; unknown lines remain unparsed.
- Detection thresholds are configurable defaults, not universal baselines.
- Browser privacy does not remove sensitive values from exported files.
