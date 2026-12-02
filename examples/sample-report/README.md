# Sample report: 12 findings before the fix, 0 open after the re-test

A fully synthetic app (fake keys, fake users), scanned offline with [`scan_bundle.py`](../../scan_bundle.py).

| Step | File | Result |
|---|---|---|
| Before the fix | [`before-fix/REPORT.md`](before-fix/REPORT.md) | 12 findings, 5 of them priority 1; each with evidence, how to validate it and the fix |
| After the fix | [`after-fix/RETEST.md`](after-fix/RETEST.md) | Fixed: 12 · still open: 0 · new: 0 |

Secret values never appear in a report: only the type, the location and a one-way fingerprint.
Rebuild it yourself with the commands in the main [README](../../README.md#the-scanner).
