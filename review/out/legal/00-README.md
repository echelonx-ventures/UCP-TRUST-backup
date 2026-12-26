# Legal review package — UCP-TRUST 0.9.0

Prepared for counsel reviewing the platform's compliance mappings. This package is generated from repository version
`399a77662ffd156e` (full digest and per-file hashes in `../manifest.json`).

## What we ask

1. Confirm or correct each **regulation mapping** in `02-regulation-mappings.md`: is the requirement summarized correctly,
   is the responsibility split (P platform / S shared / O organizational) right, and does the mechanism address it?
2. Confirm or set every **default legal parameter** in `03-parameters.md` (deadlines, ages, notification windows). They
   are configuration, not legal advice; several are placeholders and are marked as such.
3. Decide the **open questions** in `04-questions.md`.
4. Record decisions. Each one is signed with a key only you hold (`review/sign.py`) and submitted to the platform, which
   verifies it, binds it to this package's tree digest and keeps it as governance evidence; `05-signoff.md` is the blank
   sheet, and the platform renders the completed one from the recorded decisions. `06-briefing.md` suggests an order.

## How to read the status columns

`01-control-evidence.md` lists the 42 common controls with the authors' implementation status, the code that
implements each, and the automated tests that demonstrate it. Statuses: IMPLEMENTED 23,
PARTIAL 15, NOT IMPLEMENTED 2, ORGANIZATIONAL 2. The
regulation tables show, per requirement, the weakest status among the controls it relies on. A security reviewer can
re-run every referenced test (see `../security/06-automated-results.md`).

## What this package is not

It is not a legal opinion and not a compliance certification. Mappings were written by engineers from the regulations'
text; they need counsel's review before anyone relies on them.
