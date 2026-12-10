import io
import shutil
import tarfile
from datetime import datetime
from email.message import EmailMessage

import pytest

from evaluate_extension_corpus import Sample, _validate_archive, score_with_extension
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
