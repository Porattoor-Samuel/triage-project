"""THREAT: is the email potentially risky?  Additive, explainable scoring."""
from __future__ import annotations

import re
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse

from . import config
from .models import Email, Evidence
from .rules import find_terms

AMOUNT_RE = re.compile(r"(?:₹|\brs\.?|\binr\b|\busd\b|\$)\s?\d[\d,]*", re.I)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
NO_WARNING = "No warning signs found"


def sender_domain(sender: str) -> str:
    addr = parseaddr(sender)[1]
    return addr.split("@")[-1].lower() if "@" in addr else ""


def _host(url: str) -> str:
    parsed = urlparse(url if "://" in url else "http://" + url)
    return (parsed.hostname or "").lower()

def _displayed_host(label: str) -> str:
    text = label.strip()
    if not text or len(text) > 240:
        return ""
    resembles_address = (
        re.match(r"^(?:https?://|www\.)", text, re.I)
        or re.match(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[/:?#]|$)", text, re.I)
    )
    if not resembles_address:
        return ""
    host = _host(text if "://" in text else "https://" + text)
    return host.removeprefix("www.")


def _is_trusted(domain: str, trusted: list[str]) -> bool:
    return any(domain == t or domain.endswith("." + t) for t in trusted)


def _is_lookalike(domain: str, trusted: list[str]) -> bool:
    if not domain or _is_trusted(domain, trusted):
        return False
    return any(t.split(".")[0] in domain for t in trusted)


def analyze_threat(email: Email, trusted_domains: list[str] | None = None) -> tuple[str, int, list[Evidence]]:
    trusted = [d.lower() for d in (trusted_domains if trusted_domains is not None else config.TRUSTED_DOMAINS)]
    text = f"{email.subject}\n{email.body}"
    ev: list[Evidence] = []

    # 1. Payment requests ------------------------------------------------------
    amounts = AMOUNT_RE.findall(text)
    pay_terms = find_terms(text, config.PAYMENT_WORDS)
    if amounts and pay_terms:
        ev.append(Evidence("Payment request", f"amount {amounts[0]!r} with payment wording {pay_terms[0]!r}", 3))
    elif pay_terms:
        ev.append(Evidence("Mentions payment", f"payment wording {pay_terms[0]!r}", 1))

    # 2. Pressure / too-good-to-be-true language -------------------------------
    urgent = find_terms(text, config.URGENCY_WORDS)
    if urgent:
        ev.append(Evidence("Urgent wording", f"found {', '.join(repr(u) for u in urgent[:3])}", 2))
    promises = find_terms(text, config.TOO_GOOD_WORDS)
    if promises:
        ev.append(Evidence("Unrealistic promise", f"found {', '.join(repr(p) for p in promises[:3])}", 2))

    # 3. Credential harvesting ---------------------------------------------------
    creds = find_terms(text, config.CREDENTIAL_WORDS)
    if creds:
        ev.append(Evidence("Asks for login / account details", f"found {', '.join(repr(c) for c in creds[:3])}", 3))

    # 3a. Sensitive-data and account-change requests ---------------------------
    personal_transfer = re.search(
        r"\b(?:send|forward|share|email)\b.{0,100}\b(?:personal (?:email|address)|private email)\b"
        r"|\b(?:personal (?:email|address)|private email)\b.{0,100}\b(?:send|forward|share|email)\b",
        text,
        re.I,
    )
    sensitive_records = re.search(
        r"\b(?:payroll|salary spreadsheet|staff salary|employee salary|student contact list|"
        r"contact list|home addresses|phone numbers)\b",
        text,
        re.I,
    )
    if personal_transfer and sensitive_records:
        ev.append(Evidence("Sensitive records sent to a personal address", personal_transfer.group(0), 3))

    account_change = re.search(
        r"\b(?:change|update|redirect|transfer|send)\b.{0,100}\b(?:salary account|bank details|"
        r"bank account|vendor account|new account|revised account|updated account)\b"
        r"|\b(?:salary account|bank details|bank account|vendor account|new account|revised account|"
        r"updated account)\b.{0,100}\b(?:change|update|redirect|transfer|send|payment|invoice)\b",
        text,
        re.I,
    )
    if account_change:
        ev.append(Evidence("Request to change payment or bank details", account_change.group(0), 3))

    if re.search(r"\bgift cards?\b", text, re.I) and re.search(
        r"\b(?:redemption )?codes?\b.{0,60}\b(?:privately|confidentially|send|email)\b"
        r"|\b(?:privately|confidentially)\b.{0,60}\b(?:redemption )?codes?\b",
        text,
        re.I,
    ):
        ev.append(Evidence("Requests gift-card redemption codes privately", "gift card code request", 3))

    qr_request = re.search(r"\b(?:scan|use|point your camera at)\b.{0,60}\bqr\s+codes?\b", text, re.I)
    qr_sensitive_action = re.search(
        r"\b(?:sign in|log ?in|verify your account|access your account|enter your password|"
        r"submit credentials|pay now|make a payment|transfer money)\b",
        text,
        re.I,
    )
    if qr_request and qr_sensitive_action and not creds:
        ev.append(Evidence("QR code directs to a sensitive action", qr_request.group(0), 2))

    remote_tool = re.search(
        r"\b(?:anydesk|teamviewer|quick\s*assist|chrome remote desktop|screenconnect)\b",
        text,
        re.I,
    )
    remote_tool_action = re.search(
        r"\b(?:install|download|run|open|allow|grant)\b.{0,80}\b"
        r"(?:anydesk|teamviewer|quick\s*assist|chrome remote desktop|screenconnect|"
        r"remote access|remote control|screen sharing)\b",
        text,
        re.I,
    )
    if remote_tool and remote_tool_action:
        ev.append(Evidence("Requests remote-control software", remote_tool_action.group(0), 2))

    # 3b. Attachment and authentication metadata ------------------------------
    attachment_names = list(email.attachment_names)
    for extension in config.SUSPICIOUS_ATTACHMENT_EXTENSIONS:
        attachment_names.extend(re.findall(rf"\b[\w.-]+{re.escape(extension)}\b", text, re.I))
    for filename in attachment_names:
        extension = Path(filename).suffix.lower()
        if extension not in config.SUSPICIOUS_ATTACHMENT_EXTENSIONS:
            continue
        if extension == ".zip" and not re.search(
            r"\b(?:password[- ]protected|included viewer|run the included)\b", text, re.I
        ):
            continue
        activation = re.search(r"\b(?:enable macros?|enable content|run the included viewer)\b", text, re.I)
        weight = 3 if extension == ".lnk" or activation else 2
        ev.append(Evidence("Potentially risky attachment type", filename, weight))
        break

    auth_failures = re.findall(
        r"\b(?:spf|dkim|dmarc)\s*=\s*fail\b", email.authentication_results, re.I
    )
    if auth_failures:
        weight = 3 if len(auth_failures) >= 2 else 1
        ev.append(Evidence("Email authentication checks failed", ", ".join(auth_failures), weight))

    sender_domain_value = sender_domain(email.sender)
    reply_to_domain = sender_domain(email.reply_to)
    trusted_reply_mismatch = (
        sender_domain_value
        and reply_to_domain
        and _is_trusted(sender_domain_value, trusted)
        and not _is_trusted(reply_to_domain, trusted)
    )
    if trusted_reply_mismatch:
        ev.append(Evidence("Reply-To domain differs from sender domain", email.reply_to, 2))

    # 4. Links ---------------------------------------------------------------------
    by_rule: dict[tuple[str, int], list[str]] = {}
    for index, url in enumerate(email.links):
        host = _host(url)
        if not host:
            continue
        host = host.removeprefix("www.")
        tld = host.rsplit(".", 1)[-1]
        if host in config.URL_SHORTENERS:
            by_rule.setdefault(("Shortened link hides the destination", 2), []).append(url)
        if IP_RE.match(host):
            by_rule.setdefault(("Link points to a raw IP address", 3), []).append(url)
        if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
            by_rule.setdefault(("Link contains '@' (disguised address)", 2), []).append(url)
        if "xn--" in host:
            by_rule.setdefault(("Link uses punycode (look-alike characters)", 2), []).append(url)
        if tld in config.SUSPICIOUS_TLDS:
            by_rule.setdefault((f"Link uses uncommon '.{tld}' domain", 2), []).append(url)
        if host.count("-") >= 3:
            by_rule.setdefault(("Link domain has many hyphens", 1), []).append(url)
        if _is_lookalike(host, trusted):
            by_rule.setdefault(("Link imitates the official domain", 3), []).append(url)
        link_text = email.link_texts[index] if index < len(email.link_texts) else ""
        advertised_host = _displayed_host(link_text)
        if advertised_host and host != advertised_host and not host.endswith("." + advertised_host):
            by_rule.setdefault(("Visible link text disguises its destination", 3), []).append(
                f"{link_text} -> {url}"
            )
        if url.lower().startswith("http://") and (creds or amounts):
            by_rule.setdefault(("Unencrypted (http) link on a sensitive request", 1), []).append(url)
    for (rule, weight), urls in by_rule.items():
        ev.append(Evidence(rule, urls[0], weight))

    # 5. Sender ---------------------------------------------------------------------
    domain = sender_domain(email.sender)
    sender_claims = find_terms(f"{email.sender_name}\n{email.sender}", config.OFFICIAL_CLAIMS)
    if domain:
        if _is_lookalike(domain, trusted):
            ev.append(Evidence("Sender domain imitates the official domain", domain, 3))
        elif domain in config.FREE_MAIL_DOMAINS:
            claims = sender_claims or find_terms(text, config.OFFICIAL_CLAIMS)
            if claims:
                ev.append(Evidence("Official-sounding message from a free mail address", f"{domain} claims {claims[0]!r}", 2))
        elif _is_trusted(domain, trusted) and not (auth_failures or trusted_reply_mismatch):
            ev.append(Evidence("Sender domain is on the trusted list (not identity verification)", domain, 0))

    score = max(0, sum(e.weight for e in ev))
    if score >= config.THREAT_SUSPICIOUS:
        label = "Suspicious"
    elif score >= config.THREAT_CAUTION:
        label = "Needs caution"
    else:
        label = NO_WARNING
    return label, score, ev
