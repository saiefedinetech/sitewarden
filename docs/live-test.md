# Test, 30 December 2026

One demo shop, scanned three times. The shop was built for this test with planted weaknesses and fake secrets.

[Watch the video](sitewarden-live-test.mp4) (59 seconds, no sound)

| # | Scan | Score | Main findings |
|---|---|---|---|
| 1 | Quick scan | 17, grade F | HTTP not redirected to HTTPS, no script restrictions, unprotected cookies, no SPF or DMARC |
| 2 | Full scan, after proof of ownership | 0, grade F | Also a public secrets file, source code history, database backup and folder listing |
| 3 | Full scan, after the repairs | 84, grade B | SPF and DMARC still missing |

## What the test showed

- **A normal scan does not show everything.** The three critical leaks appeared only in the full scan.
- **Proof of ownership is enforced.** The full scan refused to start until the shop published its code.
- **Repairs are measured.** Every website problem that was repaired disappeared from the report. The two email records stayed, because the demo domain has no DNS zone to put them in.

## Limits of this test

The video was recorded on a local copy, with the shop on the same computer and a test certificate. Waiting time was added so the scan animation is visible. One demo shop shows how the app behaves. It does not measure accuracy across real websites.
