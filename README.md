# TRIAGE – Explainable Rule-Based Email Trust-Worthiness Analysis

A standalone prototype that examines each email from three independent angles and explains every result:

| Perspective | Question | Output |
|---|---|---|
| **Threat** | Is it potentially risky? | Suspicious / Needs caution / No warning signs found |
| **Priority** | How soon should it be reviewed? | High / Normal / Low |
| **Topic** | What is it about? | Academics, Internship/Placement, Hostel, Clubs/Events, Administrative, Other |

Email threat, priority, and topic labels use predefined rules. A separate local logistic-regression
URL-structure model is retained for experimentation, but it is not included in the browser extension's
email threat score: tests on SpamAssassin ham corpora showed that URL-only signals did not transfer
reliably to email-level decisions.
TRIAGE does not connect to live email accounts.

The browser extension is TRIAGE's user-facing interface. Python scripts provide
local scoring evaluation and offline corpus benchmarks.

> "No warning signs found" does **not** mean the sender is verified or the email is safe.

## Run it

```bash
pip install -r requirements.txt
python evaluate.py            # accuracy on labelled test emails
pytest                        # unit tests
```

## Real-email extension pilot

The real-email evaluation area contains blank templates and local-only result
files. Keep real messages and completed label/result CSVs local;
`data/real_evaluation/.gitignore`
excludes those files from Git. Do not put message bodies, addresses, names,
verification codes, or live links in a public dataset.

1. Select a fresh set of emails with permission. The 14 emails previously
   discussed are not an independent holdout because they have already been
   reviewed and informed rule changes; use them only for development checks.
2. Give each message a non-identifying sample ID. Two reviewers independently
   fill `data/real_evaluation/reviewer_labels_template.csv` **before seeing
   TRIAGE's result**. Use `threat` for a confirmed malicious attempt, `benign`
   for a message reasonably established as legitimate, and `uncertain` when
   the evidence is insufficient. Resolve disagreements in `adjudicated_label`.
3. Run the current browser extension against each same message and record its
   outcome in `data/real_evaluation/extension_results_template.csv`:
   `analyzed`, `extraction_failed`, or `wrong_message`; for analyzed messages,
   record the extension's exact threat label. Keep these records separate
   from the blind human review until labels are locked.
4. Save completed copies locally as `reviewer_labels.csv` and
   `extension_results.csv`, then run:

   ```bash
   python evaluate_real_extension.py data/real_evaluation/reviewer_labels.csv data/real_evaluation/extension_results.csv
   ```

The evaluator reports reviewer agreement, extraction coverage, end-to-end
confusion counts, precision, recall, and false-positive rate. Extraction
failures and wrong-message reads count as not flagged in the end-to-end
metrics; uncertain adjudications are excluded. This first set is a pilot, not
a general accuracy claim. Keep the same holdout examples unchanged while
tuning; use a different future set for the final estimate.

## Offline browser-extension corpus benchmark

`evaluate_extension_corpus.py` runs the browser extension's own JavaScript
scoring implementation over local MBOX files or tar archives of EML messages.
It does not upload or extract archives to disk, open links, or print email
content. Node.js is required. The optional CSV contains generated IDs,
source class, predicted labels, scores, and matched rule names only.
It can also score labeled TRIAGE CSVs and compare the current rules with the
`extension/content.js` from a local Git commit using `--baseline-ref`.

Example on Windows:

```powershell
python evaluate_extension_corpus.py `
  --baseline-ref ed24741 `
  --labelled-csv "data\threat_type_accuracy_300.csv" `
  --benign "C:\data\hard_ham.tar.bz2" `
  --results-csv "data\real_evaluation\extension_results.csv"
```

`--labelled-csv` expects an `expected_threat` column containing `Suspicious`,
`Needs caution`, or `No warning signs found` labels. Repeat `--threat`,
`--benign`, or `--labelled-csv` for additional corpora. When `--baseline-ref`
is supplied, both versions are run on the identical messages; the report
compares precision, recall, false-positive rate, accuracy, and changed
decisions, then shows per-corpus results and score-threshold sweeps for each.
Choose thresholds on development data and reserve separate examples for final
evaluation. The built-in labeled CSV is synthetic and is not a real-world
performance estimate.
It treats each corpus's supplied class as ground truth; errors in those labels
and dataset bias are not measured. This tests the extension scoring logic on
parsed message content, **not** Gmail/Outlook DOM extraction, sender detection,
or behavior in a live browser. Do not describe this as a real-world estimate.

## Project layout

```
evaluate.py             Evaluation: accuracy, missed risky emails, false flags
evaluate_extension_corpus.py  Offline scoring benchmark for MBOX and tar email corpora
triage/
  config.py             ALL keyword lists, thresholds and trusted domains  <- tune here
  parser.py             EMAIL READER: .eml and .csv -> Email (sender, subject, body, links, date)
  reports.py            Uploaded-mailbox date counts and sender rankings
  dates.py              Date extraction (12 Dec 2026, 12/12/2026, tomorrow, within 24 hours, ...)
  threat.py             Email threat rules (payment, urgency, credentials, links, sender)
  url_model.py          URL feature extraction and locally trained phishing model
  priority.py           Priority rules (keywords + how near the deadline is)
  topic.py              Topic keyword scoring
  analyzer.py           Runs everything and builds the Result
data/sample_emails.csv  18 synthetic labelled emails
data/security_scenarios.csv  15 synthetic security and phishing cases
data/advanced_threat_scenarios.csv  15 synthetic advanced-threat cases and benign controls
data/threat_type_accuracy.csv  70 balanced synthetic cases across seven threat types
data/threat_type_accuracy_300.csv  300 balanced synthetic cases across ten threat types
data/threat_only_recall_150.csv  150 synthetic threat-only cases across ten threat types
data/student_inbox.csv  15 synthetic messages across student topics
data/phishing-dataset-variation.csv  Labeled URL-feature training data for the URL model
data/eml/               Five sample .eml files for scam and routine scenarios
tests/                  pytest suite
```

The advanced threat set covers business-email compromise, attachment warning
indicators, sender/header spoofing, QR-code credential theft, and malicious
links. It uses reserved example domains and inert attachment names, not real
malware or live phishing destinations. The parser reads attachment names,
authentication-result headers, and reply-to addresses from EML/CSV inputs; it
does not inspect attachment contents or independently validate email
authentication. Evaluate that set with
`python evaluate.py data/advanced_threat_scenarios.csv`.

For per-type threat accuracy, run
`python evaluate.py data/threat_type_accuracy.csv` and
`python evaluate.py data/threat_type_accuracy_300.csv`, respectively. The
expanded set has ten categories with 30 cases each (15 expected threats and 15
benign controls). It covers business-email compromise, attachment indicators,
sender/authentication spoofing, executive impersonation, credential phishing,
QR-code phishing, suspicious links, pressure and false promises, invoice
redirection, and IT/helpdesk impersonation. Attachment names and
authentication/reply-to metadata are analyzed when supplied in the CSV. URL
examples are analyzed as text and the evaluator does not open or resolve them. These are synthetic,
template-varied demonstration cases, not an independently collected dataset or
a real-world accuracy estimate; a 100% score means only that all cases in this
set were classified correctly.

To check detection on threats only, run
`python evaluate.py data/threat_only_recall_150.csv`. This set contains the
150 threat-labeled cases from the expanded 300-case synthetic set, across the
same ten categories. Because it has no benign cases, its score is **recall
(sensitivity)**, not overall accuracy; it cannot measure false positives.
This is still synthetic and is not a real-world estimate. A real-world
assessment requires independently verified, representative threat emails and
benign controls that were not used to tune the rules.

The URL dataset contains URL/domain feature measurements and a `phishing` label,
not email messages or raw URLs. The experimental Python URL model uses structural
features such as URL length, punctuation, and domain shape.
It excludes network-dependent fields such as domain age, DNS/ASN, response time,
and search-engine indexing. Its random 20% URL-row holdout scored 90.5% accuracy,
82.9% precision, and 91.3% recall, but when applied to the separate SpamAssassin
ham corpora it marked 67.4% of easy-ham and 95.6% of hard-ham messages as having
URL caution-or-higher signals. Those sets are not independently verified as safe,
but the mismatch is enough to keep the URL model out of extension decisions until
it is calibrated on representative email-level labels. URL scores do not verify
the sender or destination.
The Python parsers support `.eml`, `.csv`, and `.mbox` data for local tools and
tests; TRIAGE does not connect to or scan a live mailbox.

## Chrome and Edge extension

The `extension/` folder contains a local-only Manifest V3 extension for Gmail
and Outlook on the web (`outlook.live.com`, `outlook.office.com`,
`outlook.office365.com`, and `outlook.cloud.microsoft`). It automatically
checks for an open message and opens the TRIAGE overlay when a message is
detected, then saves recent results in the browser's extension storage. Message
content is analyzed in the browser and is not sent to a remote service. The
extension shares the text-based business-email and risky attachment-name
checks, but it does not inspect attachment contents or read
authentication/reply-to metadata.
Its warning evidence includes sender-name and domain claims, mismatches between
visible link text and link destinations, and requests to sign in through QR codes
or install remote-control software. A trusted sender domain does not subtract
from the risk score.
If a message is marked **Suspicious** or **Needs caution**, its page overlay lets
you mark it as safe or undo that mark later. This is a personal annotation:
TRIAGE keeps the original automated score and evidence unchanged, and the
extension's local history records the annotation alongside the original result.

To load the development version:

1. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
2. Turn on **Developer mode**.
3. Choose **Load unpacked** and select this project's `extension` folder.
4. Refresh the Gmail (`mail.google.com`) or Outlook on the web tab after
   installing/reloading the extension. Open a message; TRIAGE should analyze it
   and open its overlay automatically. The overlay closes when no open message
   is detected. Click the toolbar icon to view recent results stored by the
   extension, then select an entry for its detailed threat and priority
   evidence, detected links, and optional message text. This history stays in
   the browser and is not synchronized to a remote service.

If the extension says it cannot contact TRIAGE in the current tab, refresh the
mail tab and open an email again. Browser extensions cannot inject
their content scripts into a tab that was already open before installation or
an extension reload until that tab is refreshed.

After updating the extension files, reload TRIAGE from the browser's extensions
page, then refresh Outlook. Outlook's web interface changes over time, so email
body detection can still vary by account and layout.

The extension uses heuristic rules and can miss scams or flag legitimate
messages. "No warning signs found" does not verify the sender or mean an email
is safe. Gmail and Outlook may change their page markup, which can affect
message detection. This prototype does not connect to native desktop mail
applications or Outlook desktop.

## Input formats

* **EML** – standard `.eml` files (plain text or HTML bodies; links in `<a href>` are extracted).
* **MBOX** – Gmail Takeout mailbox archives.
* **CSV** – columns `sender, subject, body` plus optional `date, id`,
  `attachment_name`, `authentication_headers`, and `reply_to`; common Outlook
  export headers such as `From: (Address)` and `Received` are also supported.
  For evaluation add
  `expected_threat, expected_priority, expected_topic`.

## How scoring works

Each rule adds or subtracts points and records the evidence, so every label can be traced.
Topic and priority vocabularies include student-specific phrases such as course
materials, campus recruitment, hostel allotment, and fee deadlines. Credential
warnings look for explicit requests to provide passwords, OTPs, or verification
codes rather than treating every mention of “password” or “login” as a request.
These remain heuristic rules and should be checked against representative,
independently labeled emails.

* **Threat:** score ≥ 5 → *Suspicious*, ≥ 2 → *Needs caution*, otherwise *No warning signs found*.
  Examples: payment request +3, urgent wording +2, login/OTP request +3, raw-IP link +3, URL shortener +2,
  look-alike domain +3, official-sounding mail from a free address +2, sensitive records sent to a personal address +3,
  risky attachment type +2/+3, multiple authentication failures +3, trusted domain −2.
* **Priority:** score ≥ 3 → *High*, ≤ −1 → *Low*. Critical academic terms such as
  “internal marks” score +3; other important keywords +2, a date within 2 days +3,
  suspicious threat +3, newsletter-type wording −2.
* **Topic:** keyword hits (subject hits count double); at least 2 points needed, else *Other*.

**Before use, set `TRUSTED_DOMAINS` in `triage/config.py` to your institution's domain** (the default
`woxsen.edu.in` is an assumption).

## Known limitations

* Rules can miss new or cleverly worded scams, and can wrongly flag legitimate emails (for example a real fee notice).
* Sender identity is not verified – a trusted-looking domain can be spoofed.
* The sample set is synthetic and the rules were tuned on it, so its accuracy figures are optimistic;
  evaluate on fresh emails for honest numbers.
