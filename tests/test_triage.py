import csv
from datetime import date, datetime
from email.message import EmailMessage
from pathlib import Path

from triage import (
    Email,
    analyze_all,
    analyze_email,
    load_csv,
    load_eml,
    load_mbox,
    received_period_counts,
    sender_rankings,
)


def mk(subject, body, sender="x@woxsen.edu.in", when="2026-11-08 09:00", eid="t"):
    return Email(eid, sender, subject, body, datetime.strptime(when, "%Y-%m-%d %H:%M"))


def test_internship_scam_is_suspicious_high_placement():
    r = analyze_email(mk("Guaranteed internship", "Pay ₹999 within 24 hours: https://bit.ly/x", sender="hr@gmail.com"))
    r2 = analyze_all([Email("s", "hr@gmail.com", "Guaranteed internship", "Pay ₹999 within 24 hours: https://bit.ly/x",
                            datetime(2026, 11, 8, 9), ["https://bit.ly/x"])])[0]
    assert r2.threat == "Suspicious"
    assert r2.priority == "High"
    assert r2.topic == "Internship/Placement"
    assert any("Payment" in e.rule for e in r2.threat_evidence)


def test_exam_tomorrow_is_high_academics_no_warning():
    r = analyze_email(mk("Examination tomorrow", "Your exam is tomorrow at 10 AM. Carry your hall ticket."))
    assert (r.threat, r.priority, r.topic) == ("No warning signs found", "High", "Academics")


def test_internal_marks_notice_is_high_priority_academics():
    result = analyze_email(mk("Internal marks released", "Check the student portal for your marks."))

    assert (result.priority, result.topic) == ("High", "Academics")
    assert any(e.rule == "Critical academic keyword: 'Internal marks'" for e in result.priority_evidence)


def test_routine_academic_notice_does_not_become_high_priority():
    result = analyze_email(mk("Lecture notes uploaded", "The notes are available in the course portal."))

    assert (result.priority, result.topic) == ("Normal", "Academics")


def test_hostel_next_week_is_normal():
    r = analyze_email(mk("Hostel notice", "Room inspection next week in the hostel."))
    assert (r.priority, r.topic) == ("Normal", "Hostel")


def test_newsletter_is_low():
    assert analyze_email(mk("Weekly newsletter", "Your weekly digest. Unsubscribe any time.")).priority == "Low"


def test_specific_student_topic_phrases_classify_correctly():
    cases = [
        ("Course materials released", "Academics"),
        ("Campus recruitment opens", "Internship/Placement"),
        ("Residence hall allotment", "Hostel"),
        ("Orientation program schedule", "Clubs/Events"),
        ("Financial aid application", "Administrative"),
    ]

    for subject, expected_topic in cases:
        assert analyze_email(mk(subject, "Please review the details in the student portal.")).topic == expected_topic


def test_generic_password_mentions_do_not_trigger_credential_warning():
    result = analyze_email(mk(
        "Digital safety reminder",
        "Use a password manager and log in to the portal when you need it.",
        sender="security@example.invalid",
    ))

    assert not any(e.rule == "Asks for login / account details" for e in result.threat_evidence)
    assert not result.flagged


def test_explicit_password_request_with_account_threat_is_flagged():
    result = analyze_email(mk(
        "Mailbox verification required",
        "Sign in and enter your password to restore access; your account will be disabled today.",
        sender="security@example.invalid",
    ))

    assert result.threat == "Suspicious"
    assert any(e.rule == "Asks for login / account details" for e in result.threat_evidence)


def test_lookalike_sender_domain_flagged():
    r = analyze_email(mk("Hi", "Please log in to verify your account.", sender="it@woxsen-edu.in"))
    assert r.flagged


def test_trusted_sender_does_not_cancel_credential_evidence():
    result = analyze_email(mk(
        "Account access",
        "Enter your password to review your account.",
        sender="it@woxsen.edu.in",
    ))

    assert result.flagged
    assert result.threat_score == 3
    assert any(e.rule == "Sender domain is on the trusted list (not identity verification)" and e.weight == 0
               for e in result.threat_evidence)


def test_eml_parser_retains_sender_name_and_link_display_text():
    message = EmailMessage()
    message["From"] = "Registrar <registrar@gmail.com>"
    message["Subject"] = "Campus portal"
    message.set_content(
        '<p>Review the notice at <a href="https://attacker.example/login">'
        "https://woxsen.edu.in/login</a>.</p>",
        subtype="html",
    )

    email = load_eml(message.as_bytes(), "misleading-link.eml")
    result = analyze_email(email)

    assert email.sender_name == "Registrar"
    assert email.links == ["https://attacker.example/login"]
    assert email.link_texts == ["https://woxsen.edu.in/login"]
    assert result.threat == "Suspicious"
    assert any(e.rule == "Visible link text disguises its destination" for e in result.threat_evidence)


def test_qr_code_sign_in_request_adds_a_specific_warning():
    result = analyze_email(mk(
        "Portal access",
        "Scan the QR code to sign in to your account.",
        sender="support@example.invalid",
    ))

    assert result.threat == "Needs caution"
    assert any(e.rule == "QR code directs to a sensitive action" for e in result.threat_evidence)


def test_remote_control_software_request_adds_a_warning():
    result = analyze_email(mk(
        "IT support",
        "Install AnyDesk immediately and allow remote access so we can verify your account.",
        sender="support@example.invalid",
    ))

    assert result.threat == "Needs caution"
    assert any(e.rule == "Requests remote-control software" for e in result.threat_evidence)


def test_sensitive_records_to_personal_address_flagged():
    result = analyze_email(mk(
        "Confidential payroll records",
        "Send the staff salary spreadsheet to my personal email address before payroll closes.",
        sender="payroll@company.example",
    ))
    assert result.flagged
    assert any(e.rule == "Sensitive records sent to a personal address" for e in result.threat_evidence)


def test_uploaded_attachment_and_authentication_metadata_are_analyzed():
    data = (
        "sender,subject,body,attachment_name,authentication_headers,reply_to\n"
        '"Finance <finance@woxsen.edu.in>",Report,Please review the attached file.,'
        "finance.xlsm,"
        '"Authentication-Results: mx.example; spf=fail; dkim=fail",'
        "external@example.net\n"
    )
    email = load_csv(data)[0]
    result = analyze_email(email)

    assert email.attachment_names == ["finance.xlsm"]
    assert email.authentication_results.endswith("spf=fail; dkim=fail")
    assert email.reply_to == "external@example.net"
    assert result.flagged
    assert any(e.rule == "Potentially risky attachment type" for e in result.threat_evidence)
    assert any(e.rule == "Email authentication checks failed" for e in result.threat_evidence)
    assert any(e.rule == "Reply-To domain differs from sender domain" for e in result.threat_evidence)


def test_trusted_sender_with_external_reply_to_is_flagged():
    email = Email(
        "reply-mismatch",
        "Dean <dean@woxsen.edu.in>",
        "Campus update",
        "Please review the routine campus update.",
        reply_to="outside-contact@example.invalid",
    )
    result = analyze_email(email)
    assert result.flagged
    assert any(e.rule == "Reply-To domain differs from sender domain" for e in result.threat_evidence)


def test_eml_parser_reads_attachment_and_authentication_metadata():
    message = EmailMessage()
    message["From"] = "Finance <finance@company.example>"
    message["Reply-To"] = "external@example.net"
    message["Authentication-Results"] = "mx.example; spf=fail; dkim=fail"
    message["Subject"] = "Report"
    message.set_content("Please review the attached report.")
    message.add_attachment(
        b"sample",
        maintype="application",
        subtype="octet-stream",
        filename="finance.xlsm",
    )

    email = load_eml(message.as_bytes(), "metadata.eml")
    assert email.attachment_names == ["finance.xlsm"]
    assert "spf=fail" in email.authentication_results
    assert email.reply_to == "external@example.net"


def test_standard_pdf_attachment_does_not_trigger_attachment_rule():
    data = (
        "sender,subject,body,attachment_name\n"
        '"Library <library@example.org>",Reading list,See the attached reading list.,reading-list.pdf\n'
    )
    result = analyze_email(load_csv(data)[0])
    assert result.threat == "No warning signs found"


def test_eml_html_links_extracted():
    raw = open("data/eml/phishing_login.eml", "rb").read()
    em = load_eml(raw, "phishing_login.eml")
    assert "http://192.168.4.25/login" in em.links
    r = analyze_all([em])[0]
    assert r.threat == "Suspicious"


def test_csv_loader_reads_expected_labels():
    emails = load_csv(open("data/sample_emails.csv", "rb").read())
    assert len(emails) == 18 and emails[0].expected["threat"] == "Suspicious"


def test_builtin_test_sets_load_labeled_cases():
    data_dir = Path(__file__).parents[1] / "data"
    test_sets = [
        "sample_emails.csv",
        "security_scenarios.csv",
        "advanced_threat_scenarios.csv",
        "threat_type_accuracy.csv",
        "threat_type_accuracy_300.csv",
        "threat_only_recall_150.csv",
        "student_inbox.csv",
    ]

    for filename in test_sets:
        emails = load_csv((data_dir / filename).read_bytes(), prefix=filename)
        assert len(emails) >= 15
        assert all(email.expected for email in emails)


def test_threat_type_accuracy_cases_have_balanced_labels():
    path = Path(__file__).parents[1] / "data" / "threat_type_accuracy.csv"
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))

    grouped = {}
    for row in rows:
        grouped.setdefault(row["scenario"].strip(), []).append(row["expected_threat"])

    assert len(rows) == 70
    assert len(grouped) == 7
    assert all(
        labels.count("Suspicious") == 5 and labels.count("No warning signs found") == 5
        for labels in grouped.values()
    )


def test_expanded_threat_type_cases_have_balanced_labels():
    path = Path(__file__).parents[1] / "data" / "threat_type_accuracy_300.csv"
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))

    grouped = {}
    for row in rows:
        grouped.setdefault(row["scenario"].strip(), []).append(row["expected_threat"])

    assert len(rows) == 300
    assert len(grouped) == 10
    assert all(
        labels.count("Suspicious") == 15 and labels.count("No warning signs found") == 15
        for labels in grouped.values()
    )


def test_threat_only_recall_set_contains_only_threats():
    path = Path(__file__).parents[1] / "data" / "threat_only_recall_150.csv"
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))

    grouped = {}
    for row in rows:
        grouped.setdefault(row["scenario"].strip(), []).append(row["expected_threat"])

    assert len(rows) == 150
    assert len({row["id"] for row in rows}) == 150
    assert len(grouped) == 10
    assert all(len(labels) == 15 and set(labels) == {"Suspicious"} for labels in grouped.values())


def test_outlook_csv_export_headers_and_received_date():
    data = (
        "From: (Name),From: (Address),Subject,Received,Body\n"
        '"Campus Office",office@example.edu,Exam notice,11/09/2026 10:30 AM,Exam tomorrow\n'
    )
    email = load_csv(data)[0]
    assert email.sender == "office@example.edu"
    assert email.subject == "Exam notice"
    assert email.date == datetime(2026, 11, 9, 10, 30)


def test_mbox_loader_reads_all_messages():
    data = b"""From sender1@example.com Mon Nov 09 10:00:00 2026
From: Sender One <sender1@example.com>
To: student@example.edu
Subject: First message
Date: Mon, 09 Nov 2026 10:00:00 +0000

First body
From sender2@example.com Mon Nov 09 11:00:00 2026
From: Sender Two <sender2@example.com>
To: student@example.edu
Subject: Second message
Date: Mon, 09 Nov 2026 11:00:00 +0000

Second body
"""
    emails = load_mbox(data, "takeout.mbox")
    assert len(emails) == 2
    assert [email.subject for email in emails] == ["First message", "Second message"]
    assert [email.id for email in emails] == ["takeout-1", "takeout-2"]


def test_mailbox_report_periods_and_sender_rankings():
    emails = [
        Email("1", "Alice <ALICE@example.com>", "one", "", datetime(2026, 11, 9, 9)),
        Email("2", "alice@example.com", "two", "", datetime(2026, 11, 8, 9)),
        Email("3", "Bob <bob@example.com>", "three", "", datetime(2026, 11, 2, 9)),
        Email("4", "future@example.com", "future", "", datetime(2026, 11, 10, 9)),
        Email("5", "undated@example.com", "unknown", ""),
    ]
    assert received_period_counts(emails, date(2026, 11, 9)) == {
        "Today": 1,
        "This week": 1,
        "This month": 3,
        "This year": 3,
    }
    ranking = sender_rankings(emails)
    assert ranking[0] == {"Rank": 1, "Sender": "ALICE@example.com", "Emails": 2}
    assert ranking[1]["Rank"] == ranking[2]["Rank"] == 2
