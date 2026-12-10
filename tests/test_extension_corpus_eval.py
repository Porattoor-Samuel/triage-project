import io
import shutil
import tarfile
from datetime import datetime
from email.message import EmailMessage

import pytest

from evaluate_extension_corpus import (
    Sample,
    _validate_archive,
    load_samples,
    print_comparison,
    print_report,
    score_with_extension,
)
from triage import Email


NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="Node.js is required to exercise the extension scoring code")
def test_offline_runner_executes_extension_rules_without_browser(tmp_path):
    emails = [
        Email(
            "threat",
            "it@example.invalid",
            "Account notice",
            "Scan the QR code and sign in now to avoid account suspension.",
            datetime(2026, 12, 10),
        ),
        Email(
            "benign",
            "staff@example.edu",
            "Digital safety reminder",
            "Use a password manager and log in when you need the portal.",
            datetime(2026, 12, 10),
        ),
    ]
    samples = [
        Sample("threat-000001", "threat-1", "threat", emails[0]),
        Sample("benign-000001", "benign-1", "benign", emails[1]),
    ]

    results = score_with_extension(samples, node=NODE)

    assert results[0]["threat"] == "Suspicious"
    assert results[0]["priority"] == "High"
    assert results[1]["threat"] == "No warning signs found"


@pytest.mark.skipif(NODE is None, reason="Node.js is required to exercise the extension scoring code")
def test_extension_adds_link_text_and_url_model_signals():
    email = Email(
        "misleading-link",
        "Registrar <registrar@gmail.com>",
        "Campus portal",
        "Review the notice.",
        links=["https://attacker.example/login"],
        link_texts=["https://woxsen.edu.in/login"],
        sender_name="Registrar",
    )
    sample = Sample("sample-1", "test", "threat", email)

    result = score_with_extension([sample], node=NODE)[0]

    assert "Visible link text disguises its destination" in result["evidence_rules"]
    assert "Official-sounding message from a free mail address" in result["evidence_rules"]
    assert result["threat"] == "Suspicious"


@pytest.mark.skipif(NODE is None, reason="Node.js is required to exercise the extension scoring code")
def test_trusted_sender_does_not_cancel_extension_credential_signal():
    email = Email(
        "trusted-credential-request",
        "it@woxsen.edu.in",
        "Account access",
        "Enter your password to review your account.",
    )
    sample = Sample("sample-1", "test", "threat", email)

    result = score_with_extension([sample], node=NODE)[0]

    assert result["threat"] == "Needs caution"
    assert result["threat_score"] == 3


@pytest.mark.skipif(NODE is None, reason="Node.js is required to exercise the extension scoring code")
def test_extension_recognizes_qr_and_remote_access_requests():
    emails = [
        Email(
            "qr-request",
            "support@example.invalid",
            "Portal access",
            "Scan the QR code to sign in to your account.",
        ),
        Email(
            "remote-tool",
            "support@example.invalid",
            "IT support",
            "Install AnyDesk immediately and allow remote access so we can verify your account.",
        ),
    ]
    samples = [Sample(email.id, "test", "threat", email) for email in emails]

    results = score_with_extension(samples, node=NODE)

    assert "QR code directs to a sensitive action" in results[0]["evidence_rules"]
    assert results[0]["threat"] == "Needs caution"
    assert "Requests remote-control software" in results[1]["evidence_rules"]
    assert results[1]["threat"] == "Needs caution"


@pytest.mark.skipif(NODE is None, reason="Node.js is required to exercise the extension scoring code")
def test_offline_runner_can_score_a_supplied_baseline_script(tmp_path):
    baseline_script = tmp_path / "baseline.js"
    baseline_script.write_text(
        'module.exports = { analyze: () => ({ threat: "Suspicious", threatScore: 5, '
        'priority: "High", topic: "Other", threatEvidence: [] }) };',
        encoding="utf-8",
    )
    sample = Sample("sample-1", "test", "threat", Email("1", "sender@example.invalid", "Notice", "Body"))

    result = score_with_extension([sample], node=NODE, content_script=baseline_script)[0]

    assert result["threat"] == "Suspicious"
    assert result["threat_score"] == 5


def test_load_samples_includes_threat_and_benign_labeled_csv_rows(tmp_path):
    csv_path = tmp_path / "labeled.csv"
    csv_path.write_text(
        "id,sender,subject,body,expected_threat\n"
        "t1,alerts@example.invalid,Verify,Enter your password,Suspicious\n"
        "b1,staff@example.edu,Reminder,Class starts tomorrow,No warning signs found\n",
        encoding="utf-8",
    )

    samples = load_samples([], [], [csv_path])

    assert [sample.source_class for sample in samples] == ["threat", "benign"]
    assert [sample.sample_id for sample in samples] == ["labelled-1-000001", "labelled-1-000002"]


def test_labeled_csv_rejects_unknown_threat_label(tmp_path):
    csv_path = tmp_path / "unlabeled.csv"
    csv_path.write_text(
        "id,sender,subject,body,expected_threat\n"
        "u1,sender@example.invalid,Notice,Body,uncertain\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Unsupported expected_threat label"):
        load_samples([], [], [csv_path])


def test_comparison_reports_paired_decision_changes(capsys):
    samples = [
        Sample("t1", "test", "threat", Email("t1", "", "", "")),
        Sample("b1", "test", "benign", Email("b1", "", "", "")),
    ]
    baseline_results = [
        {"threat": "No warning signs found", "threat_score": 0},
        {"threat": "No warning signs found", "threat_score": 0},
    ]
    current_results = [
        {"threat": "Needs caution", "threat_score": 2},
        {"threat": "Needs caution", "threat_score": 2},
    ]

    print_comparison(samples, baseline_results, current_results, "baseline-ref")

    output = capsys.readouterr().out
    assert "Baseline baseline-ref" in output
    assert "newly caught threats=1" in output
    assert "new benign warnings=1" in output


def test_archive_rejects_path_traversal():
    member = tarfile.TarInfo("../outside.eml")
    member.size = 0

    with pytest.raises(ValueError, match="unsafe path"):
        _validate_archive([member])


def test_archive_accepts_regular_email_files(tmp_path):
    message = EmailMessage()
    message["From"] = "student@example.edu"
    message["Subject"] = "Class notice"
    message.set_content("The class starts at noon.")
    content = message.as_bytes()
    archive_path = tmp_path / "small.tar.bz2"
    with tarfile.open(archive_path, "w:bz2") as archive:
        info = tarfile.TarInfo("messages/0001.eml")
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))

    with tarfile.open(archive_path, "r:bz2") as archive:
        files = _validate_archive(archive.getmembers())

    assert len(files) == 1
    assert files[0].name == "messages/0001.eml"


def test_report_includes_score_threshold_tradeoffs(capsys):
    emails = [
        Email("threat", "sender@example.invalid", "Urgent", "Act now."),
        Email("benign", "sender@example.invalid", "Notice", "Class begins at noon."),
    ]
    samples = [
        Sample("threat-1", "threat-set", "threat", emails[0]),
        Sample("benign-1", "benign-set", "benign", emails[1]),
    ]
    results = [
        {"threat": "Needs caution", "threat_score": 2},
        {"threat": "No warning signs found", "threat_score": 0},
    ]

    print_report(samples, results)
    output = capsys.readouterr().out

    assert "Score-threshold sweep" in output
    assert "score >= 1" in output
    assert "score >= 5" in output
