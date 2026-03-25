"""
email_parser.py - Email Parsing Module
Extracts sender, domain, subject, body, URLs, and attachments from raw email text or .eml files.
"""

import re
import email
from email import policy
from email.parser import BytesParser, Parser
from urllib.parse import urlparse


# ─── Regex patterns ────────────────────────────────────────────────────────────
URL_PATTERN = re.compile(
    r'https?://[^\s\'"<>\)\]]+|www\.[^\s\'"<>\)\]]+',
    re.IGNORECASE
)
EMAIL_PATTERN = re.compile(r'[\w.\-+]+@[\w.\-]+\.[a-zA-Z]{2,}')


def parse_raw_text(raw_text: str) -> dict:
    """
    Parse a plain text email (pasted by user).
    Attempts to detect headers if present, otherwise treats the whole block as body.
    """
    result = {
        "sender": "",
        "sender_domain": "",
        "subject": "",
        "body": "",
        "urls": [],
        "attachments": [],
        "raw": raw_text,
    }

    lines = raw_text.strip().splitlines()
    body_lines = []
    in_headers = True
    header_map = {}

    for line in lines:
        if in_headers:
            if line.strip() == "":
                in_headers = False
                continue
            if ":" in line:
                key, _, val = line.partition(":")
                header_map[key.strip().lower()] = val.strip()
            else:
                in_headers = False
                body_lines.append(line)
        else:
            body_lines.append(line)

    result["body"] = "\n".join(body_lines) if body_lines else raw_text
    result["sender"] = header_map.get("from", "")
    result["subject"] = header_map.get("subject", "")

    # Extract email address from "From" header if wrapped in angle brackets
    email_match = EMAIL_PATTERN.search(result["sender"])
    if email_match:
        result["sender"] = email_match.group(0)

    result["sender_domain"] = _extract_domain_from_email(result["sender"])
    result["urls"] = extract_urls(result["body"] + " " + raw_text)

    return result


def parse_eml_bytes(file_bytes: bytes) -> dict:
    """
    Parse a .eml file (bytes) using Python's email library.
    """
    result = {
        "sender": "",
        "sender_domain": "",
        "subject": "",
        "body": "",
        "urls": [],
        "attachments": [],
        "raw": "",
    }

    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)

    result["sender"] = str(msg.get("From", ""))
    result["subject"] = str(msg.get("Subject", ""))

    email_match = EMAIL_PATTERN.search(result["sender"])
    if email_match:
        result["sender"] = email_match.group(0)

    result["sender_domain"] = _extract_domain_from_email(result["sender"])

    # Walk parts
    body_parts = []
    for part in msg.walk():
        content_type = part.get_content_type()
        disposition = str(part.get("Content-Disposition", ""))

        if "attachment" in disposition:
            filename = part.get_filename() or "unknown"
            result["attachments"].append(filename)
        elif content_type == "text/plain":
            try:
                body_parts.append(part.get_content())
            except Exception:
                pass
        elif content_type == "text/html":
            try:
                html = part.get_content()
                # Strip basic HTML tags for body text
                clean = re.sub(r'<[^>]+>', ' ', html)
                body_parts.append(clean)
            except Exception:
                pass

    result["body"] = "\n".join(body_parts)
    result["raw"] = result["body"]
    result["urls"] = extract_urls(result["body"])

    return result


def extract_urls(text: str) -> list:
    """Return a deduplicated list of URLs found in text."""
    found = URL_PATTERN.findall(text)
    # Normalise: strip trailing punctuation
    cleaned = []
    for url in found:
        url = url.rstrip(".,;:!?\"'")
        if url not in cleaned:
            cleaned.append(url)
    return cleaned


def extract_domain_from_url(url: str) -> str:
    """Return the netloc (domain) of a URL."""
    try:
        if not url.startswith("http"):
            url = "http://" + url
        return urlparse(url).netloc.lower().lstrip("www.")
    except Exception:
        return url


def _extract_domain_from_email(email_addr: str) -> str:
    """Return the domain part of an email address."""
    if "@" in email_addr:
        return email_addr.split("@")[-1].lower().strip()
    return ""
