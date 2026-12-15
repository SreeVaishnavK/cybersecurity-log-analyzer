# Testing Plan

## Automated browser checks

Open the sample log and confirm:

1. The analyzer reports at least 15 parsed events.
2. The failed-login source IP generates a high-severity finding.
3. SQLi indicators create a finding.
4. Severity filtering hides and restores findings.
5. JSON export downloads valid JSON.
6. CSV export contains finding fields and evidence.

## Parser edge cases

- [ ] Empty input shows a clear validation message.
- [ ] Invalid lines are counted as unparsed.
- [ ] Apache combined access format parses source IP and status.
- [ ] Authentication-style lines parse user and IP.
- [ ] Malformed timestamps do not stop analysis.
- [ ] HTML, quotes, and angle brackets are not interpreted as markup.

## Detection validation

Use separate synthetic accounts and source addresses. Confirm that positive cases detect the intended rule and negative cases do not create false findings.

## Privacy validation

- [ ] No network request is sent for log text.
- [ ] No API keys or credentials are required.
- [ ] Browser console contains no uploaded log content.
- [ ] Exported report excludes values marked for redaction.

## Browser compatibility

Test at desktop widths and a mobile viewport using current Chrome, Firefox, or Edge builds.
