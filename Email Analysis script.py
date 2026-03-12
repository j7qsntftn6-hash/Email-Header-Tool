#!/usr/bin/env python3
"""
Enterprise Email Phishing Analyzer
====================================
Analyzes email files (.eml) or raw email input for phishing indicators.
Checks: Headers, SPF, DKIM, DMARC, suspicious URLs, attachments, and more.

Usage:
    python3 phishing_analyzer.py --file email.eml
    python3 phishing_analyzer.py --file email.eml --output report.json
    python3 phishing_analyzer.py --dir /path/to/emails/      # Batch mode
    python3 phishing_analyzer.py --file email.eml --verbose

Requirements:
    pip install dnspython dkim requests colorama tldextract
"""

import email
import email.policy
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import argparse
import urllib.parse
from dataclasses import dataclass, field, asdict
from datetime import datetime
from email import message_from_bytes, message_from_string
from email.header import decode_header
from pathlib import Path
from typing import Optional

# ── Optional third-party imports (graceful degradation) ──────────────────────
try:
    import dns.resolver
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

try:
    import dkim
    DKIM_AVAILABLE = True
except ImportError:
    DKIM_AVAILABLE = False

try:
    import tldextract
    TLDEXTRACT_AVAILABLE = True
except ImportError:
    TLDEXTRACT_AVAILABLE = False

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    COLOR_AVAILABLE = True
except ImportError:
    COLOR_AVAILABLE = False

# ── Logging Setup ─────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger("PhishingAnalyzer")


# ── Risk Scoring Constants ────────────────────────────────────────────────────
RISK_WEIGHTS = {
    "spf_fail":               25,
    "spf_softfail":           10,
    "dkim_fail":              25,
    "dmarc_fail":             20,
    "dmarc_missing":          10,
    "reply_to_mismatch":      15,
    "display_name_spoof":     20,
    "suspicious_url":         15,
    "homograph_url":          20,
    "url_shortener":          10,
    "mismatched_received":    10,
    "suspicious_attachment":  30,
    "urgency_keywords":       10,
    "hex_encoded_content":    15,
    "ip_in_url":              15,
    "excessive_redirects":    10,
    "lookalike_domain":       20,
}

RISK_THRESHOLDS = {
    "low":      (0,  30),
    "medium":  (31,  59),
    "high":    (60,  79),
    "critical":(80, 999),
}

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".wsh",
    ".ps1", ".ps2", ".msi", ".scr", ".pif", ".com", ".hta", ".jar",
    ".docm", ".xlsm", ".pptm", ".doc", ".xls", ".zip", ".rar", ".7z",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "goo.gl", "buff.ly",
    "rebrand.ly", "short.io", "tiny.cc", "is.gd", "su.pr", "cutt.ly",
}

URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\bact now\b", r"\bverify.{0,20}account\b",
    r"\bsuspended?\b", r"\bcompromised?\b", r"\blimited time\b", r"\bexpires?\b",
    r"\bconfirm.{0,20}identity\b", r"\bclick here\b", r"\bunusual activity\b",
    r"\bsecurity alert\b", r"\bpassword.{0,20}reset\b", r"\blogin attempt\b",
]

LOOKALIKE_BRANDS = [
    "paypal", "apple", "amazon", "microsoft", "google", "facebook",
    "netflix", "instagram", "linkedin", "dropbox", "docusign", "wellsfargo",
    "chase", "bankofamerica", "irs", "fedex", "ups", "dhl",
]


# ── Data Structures ───────────────────────────────────────────────────────────
@dataclass
class Finding:
    category: str
    severity: str        # info | low | medium | high | critical
    description: str
    detail: str = ""
    score_impact: int = 0


@dataclass
class AnalysisResult:
    file_path: str
    analyzed_at: str
    message_id: str = ""
    subject: str = ""
    sender: str = ""
    reply_to: str = ""
    date: str = ""

    spf_result: str = "not_checked"
    dkim_result: str = "not_checked"
    dmarc_result: str = "not_checked"

    risk_score: int = 0
    risk_level: str = "unknown"

    findings: list = field(default_factory=list)
    urls: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    received_chain: list = field(default_factory=list)


# ── Helpers ───────────────────────────────────────────────────────────────────
def _decode_header_value(value: str) -> str:
    """Safely decode RFC 2047 encoded header values."""
    if not value:
        return ""
    parts = decode_header(value)
    decoded = []
    for part, charset in parts:
        if isinstance(part, bytes):
            decoded.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            decoded.append(part)
    return " ".join(decoded).strip()


def _extract_email_address(header_value: str) -> str:
    """Extract bare email address from a display-name + address string."""
    match = re.search(r"<([^>]+)>", header_value)
    if match:
        return match.group(1).strip().lower()
    return header_value.strip().lower()


def _extract_domain(email_address: str) -> str:
    """Return domain portion of an email address."""
    parts = email_address.split("@")
    return parts[-1].lower() if len(parts) == 2 else ""


def _color(text: str, color_code: str) -> str:
    if COLOR_AVAILABLE:
        return f"{color_code}{text}{Style.RESET_ALL}"
    return text


def _risk_color(level: str) -> str:
    mapping = {
        "low":      Fore.GREEN  if COLOR_AVAILABLE else "",
        "medium":   Fore.YELLOW if COLOR_AVAILABLE else "",
        "high":     Fore.RED    if COLOR_AVAILABLE else "",
        "critical": Fore.MAGENTA if COLOR_AVAILABLE else "",
    }
    return mapping.get(level, "")


# ── DNS / Protocol Checks ─────────────────────────────────────────────────────
class ProtocolChecker:

    @staticmethod
    def check_spf(sender_ip: str, sender_domain: str) -> tuple[str, str]:
        """
        Lightweight SPF check: look up the TXT record and compare mechanisms.
        Returns (result, detail).  Full RFC 7208 evaluation requires an SPF
        library; this implementation covers the most common mechanisms.
        """
        if not DNS_AVAILABLE:
            return "not_checked", "dnspython not installed"
        if not sender_domain:
            return "permerror", "No sender domain"

        try:
            answers = dns.resolver.resolve(sender_domain, "TXT", lifetime=5)
            spf_record = None
            for rdata in answers:
                txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
                if txt.startswith("v=spf1"):
                    spf_record = txt
                    break

            if not spf_record:
                return "none", f"No SPF record found for {sender_domain}"

            # Parse mechanisms
            mechanisms = spf_record.split()
            all_qualifier = "+"  # default pass

            for mech in mechanisms:
                if mech.startswith("redirect="):
                    redirect_domain = mech.split("=", 1)[1]
                    return ProtocolChecker.check_spf(sender_ip, redirect_domain)

                qualifier = "+"
                if mech[0] in ("+", "-", "~", "?"):
                    qualifier = mech[0]
                    mech = mech[1:]

                if mech.lower() == "all":
                    all_qualifier = qualifier

                elif mech.lower().startswith("ip4:") and sender_ip:
                    try:
                        network = ipaddress.ip_network(mech[4:], strict=False)
                        if ipaddress.ip_address(sender_ip) in network:
                            return (
                                "pass" if qualifier == "+" else
                                "fail" if qualifier == "-" else
                                "softfail" if qualifier == "~" else "neutral",
                                f"Matched ip4 mechanism: {mech}"
                            )
                    except ValueError:
                        pass

                elif mech.lower().startswith("include:"):
                    include_domain = mech[8:]
                    inc_result, _ = ProtocolChecker.check_spf(sender_ip, include_domain)
                    if inc_result == "pass":
                        return "pass", f"Matched include:{include_domain}"

            # Fall through to "all"
            result_map = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
            return result_map.get(all_qualifier, "neutral"), f"SPF record: {spf_record}"

        except dns.exception.DNSException as exc:
            return "temperror", str(exc)

    @staticmethod
    def check_dkim(raw_email: bytes) -> tuple[str, str]:
        """Verify DKIM signature using the dkim library."""
        if not DKIM_AVAILABLE:
            return "not_checked", "dkimpy not installed"
        try:
            result = dkim.verify(raw_email)
            return ("pass", "DKIM signature valid") if result else ("fail", "DKIM signature invalid")
        except Exception as exc:
            return "error", str(exc)

    @staticmethod
    def check_dmarc(sender_domain: str) -> tuple[str, str, dict]:
        """
        Fetch and parse DMARC policy for sender_domain.
        Returns (result_label, detail, policy_dict).
        """
        if not DNS_AVAILABLE:
            return "not_checked", "dnspython not installed", {}
        if not sender_domain:
            return "none", "No sender domain", {}

        for domain in [f"_dmarc.{sender_domain}", f"_dmarc.{'.'.join(sender_domain.split('.')[-2:])}"]:
            try:
                answers = dns.resolver.resolve(domain, "TXT", lifetime=5)
                for rdata in answers:
                    txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
                    if txt.startswith("v=DMARC1"):
                        policy = {}
                        for tag in txt.split(";"):
                            tag = tag.strip()
                            if "=" in tag:
                                k, v = tag.split("=", 1)
                                policy[k.strip().lower()] = v.strip()
                        p = policy.get("p", "none")
                        return "found", f"Policy: {p} | Record: {txt}", policy
            except dns.exception.NXDOMAIN:
                continue
            except dns.exception.DNSException:
                continue

        return "missing", f"No DMARC record found for {sender_domain}", {}


# ── Core Analyzer ─────────────────────────────────────────────────────────────
class PhishingAnalyzer:

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.checker = ProtocolChecker()

    # ── Public entry point ────────────────────────────────────────────────────
    def analyze_file(self, file_path: str) -> AnalysisResult:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Email file not found: {file_path}")

        raw = path.read_bytes()
        return self.analyze_raw(raw, file_path=str(path))

    def analyze_raw(self, raw_bytes: bytes, file_path: str = "<raw>") -> AnalysisResult:
        msg = message_from_bytes(raw_bytes, policy=email.policy.compat32)
        result = AnalysisResult(
            file_path=file_path,
            analyzed_at=datetime.utcnow().isoformat() + "Z",
        )

        self._parse_headers(msg, result)
        self._check_protocols(raw_bytes, msg, result)
        self._analyze_headers(msg, result)
        self._extract_and_analyze_urls(msg, result)
        self._analyze_attachments(msg, result)
        self._analyze_body_content(msg, result)
        self._calculate_risk(result)

        return result

    # ── Header Parsing ────────────────────────────────────────────────────────
    def _parse_headers(self, msg, result: AnalysisResult):
        result.message_id = _decode_header_value(msg.get("Message-ID", ""))
        result.subject    = _decode_header_value(msg.get("Subject", "(no subject)"))
        result.sender     = _decode_header_value(msg.get("From", ""))
        result.reply_to   = _decode_header_value(msg.get("Reply-To", ""))
        result.date       = _decode_header_value(msg.get("Date", ""))

        received = msg.get_all("Received") or []
        result.received_chain = [_decode_header_value(r) for r in received]

    # ── Protocol Checks ───────────────────────────────────────────────────────
    def _check_protocols(self, raw_bytes: bytes, msg, result: AnalysisResult):
        sender_email  = _extract_email_address(result.sender)
        sender_domain = _extract_domain(sender_email)
        sender_ip     = self._extract_sender_ip(result.received_chain)

        # ── SPF ───────────────────────────────────────────────────────────────
        spf_result, spf_detail = self.checker.check_spf(sender_ip, sender_domain)
        result.spf_result = spf_result

        if spf_result == "fail":
            result.findings.append(Finding(
                category="SPF", severity="high",
                description="SPF check FAILED — sender IP not authorized",
                detail=spf_detail, score_impact=RISK_WEIGHTS["spf_fail"]
            ))
        elif spf_result == "softfail":
            result.findings.append(Finding(
                category="SPF", severity="medium",
                description="SPF SOFTFAIL (~all) — sender IP not authorized but policy is lenient",
                detail=spf_detail, score_impact=RISK_WEIGHTS["spf_softfail"]
            ))
        elif spf_result in ("none", "permerror", "temperror"):
            result.findings.append(Finding(
                category="SPF", severity="low",
                description=f"SPF result: {spf_result}",
                detail=spf_detail, score_impact=5
            ))
        else:
            result.findings.append(Finding(
                category="SPF", severity="info",
                description=f"SPF PASS for {sender_domain}",
                detail=spf_detail, score_impact=0
            ))

        # ── DKIM ──────────────────────────────────────────────────────────────
        dkim_result, dkim_detail = self.checker.check_dkim(raw_bytes)
        result.dkim_result = dkim_result

        if dkim_result == "fail":
            result.findings.append(Finding(
                category="DKIM", severity="high",
                description="DKIM signature verification FAILED",
                detail=dkim_detail, score_impact=RISK_WEIGHTS["dkim_fail"]
            ))
        elif dkim_result == "not_checked":
            result.findings.append(Finding(
                category="DKIM", severity="info",
                description="DKIM not checked (dkimpy library not available)",
                detail=dkim_detail, score_impact=0
            ))
        else:
            result.findings.append(Finding(
                category="DKIM", severity="info",
                description="DKIM signature VALID",
                detail=dkim_detail, score_impact=0
            ))

        # ── DMARC ─────────────────────────────────────────────────────────────
        dmarc_result, dmarc_detail, dmarc_policy = self.checker.check_dmarc(sender_domain)
        result.dmarc_result = dmarc_result

        if dmarc_result == "missing":
            result.findings.append(Finding(
                category="DMARC", severity="medium",
                description="No DMARC record found — domain has no email authentication policy",
                detail=dmarc_detail, score_impact=RISK_WEIGHTS["dmarc_missing"]
            ))
        elif dmarc_result == "found":
            p = dmarc_policy.get("p", "none")
            if p == "none":
                result.findings.append(Finding(
                    category="DMARC", severity="low",
                    description="DMARC policy is 'none' — monitoring only, no enforcement",
                    detail=dmarc_detail, score_impact=5
                ))
            else:
                result.findings.append(Finding(
                    category="DMARC", severity="info",
                    description=f"DMARC policy: {p.upper()} (enforced)",
                    detail=dmarc_detail, score_impact=0
                ))

    # ── Header Analysis ───────────────────────────────────────────────────────
    def _analyze_headers(self, msg, result: AnalysisResult):
        sender_email  = _extract_email_address(result.sender)
        sender_domain = _extract_domain(sender_email)

        # Reply-To mismatch
        if result.reply_to:
            reply_email  = _extract_email_address(result.reply_to)
            reply_domain = _extract_domain(reply_email)
            if reply_domain and reply_domain != sender_domain:
                result.findings.append(Finding(
                    category="Header", severity="high",
                    description="Reply-To domain differs from sender domain",
                    detail=f"From: {sender_email} | Reply-To: {reply_email}",
                    score_impact=RISK_WEIGHTS["reply_to_mismatch"]
                ))

        # Display name spoofing
        from_raw = result.sender
        display_name_match = re.match(r'^"?([^"<]+)"?\s*<', from_raw)
        if display_name_match:
            display_name = display_name_match.group(1).strip().lower()
            for brand in LOOKALIKE_BRANDS:
                if brand in display_name and brand not in sender_domain:
                    result.findings.append(Finding(
                        category="Header", severity="high",
                        description=f"Display name spoofs brand '{brand}' but domain is '{sender_domain}'",
                        detail=f"Full From: {from_raw}",
                        score_impact=RISK_WEIGHTS["display_name_spoof"]
                    ))
                    break

        # Lookalike domain detection
        for brand in LOOKALIKE_BRANDS:
            if brand in sender_domain and not sender_domain.endswith(f"{brand}.com"):
                if TLDEXTRACT_AVAILABLE:
                    ext = tldextract.extract(sender_domain)
                    if brand not in ext.domain or ext.domain != brand:
                        result.findings.append(Finding(
                            category="Header", severity="high",
                            description=f"Sender domain resembles brand '{brand}': {sender_domain}",
                            detail="Potential lookalike/typosquat domain",
                            score_impact=RISK_WEIGHTS["lookalike_domain"]
                        ))
                        break

        # Received chain analysis
        self._analyze_received_chain(result)

        # Authentication-Results header (if present)
        auth_results = msg.get("Authentication-Results", "")
        if auth_results:
            ar_lower = auth_results.lower()
            for proto in ("spf", "dkim", "dmarc"):
                match = re.search(rf"{proto}=(\S+)", ar_lower)
                if match:
                    ar_val = match.group(1).rstrip(";")
                    result.findings.append(Finding(
                        category="Auth-Results Header", severity="info",
                        description=f"MTA reports {proto.upper()}={ar_val}",
                        detail=auth_results[:200], score_impact=0
                    ))

    def _analyze_received_chain(self, result: AnalysisResult):
        """Look for inconsistencies in the Received chain."""
        if not result.received_chain:
            return

        ip_pattern = re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        )
        domains_seen = set()
        for header in result.received_chain[:5]:
            ips = ip_pattern.findall(header)
            for ip in ips:
                try:
                    if not ipaddress.ip_address(ip).is_private:
                        domains_seen.add(ip)
                except ValueError:
                    pass

        if len(domains_seen) > 3:
            result.findings.append(Finding(
                category="Header", severity="medium",
                description="Unusually long Received chain — may indicate relay abuse",
                detail=f"Distinct public IPs: {domains_seen}",
                score_impact=RISK_WEIGHTS["mismatched_received"]
            ))

    def _extract_sender_ip(self, received_chain: list) -> str:
        """Extract the originating sender IP from the last Received header."""
        ip_pattern = re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        )
        for header in reversed(received_chain):
            ips = ip_pattern.findall(header)
            for ip in ips:
                try:
                    addr = ipaddress.ip_address(ip)
                    if not addr.is_private and not addr.is_loopback:
                        return ip
                except ValueError:
                    pass
        return ""

    # ── URL Analysis ──────────────────────────────────────────────────────────
    def _extract_and_analyze_urls(self, msg, result: AnalysisResult):
        body = self._get_body(msg)
        urls = re.findall(r'https?://[^\s\'"<>\]]+', body)

        # Also extract from anchors
        anchors = re.findall(r'href=["\']?(https?://[^\s\'"<>]+)', body, re.IGNORECASE)
        all_urls = list(set(urls + anchors))
        result.urls = all_urls

        for url in all_urls:
            self._analyze_url(url, result)

    def _analyze_url(self, url: str, result: AnalysisResult):
        try:
            parsed = urllib.parse.urlparse(url)
            host = parsed.hostname or ""
        except Exception:
            return

        # IP address in URL
        try:
            ipaddress.ip_address(host)
            result.findings.append(Finding(
                category="URL", severity="high",
                description=f"URL uses raw IP address instead of domain name",
                detail=url[:150], score_impact=RISK_WEIGHTS["ip_in_url"]
            ))
        except ValueError:
            pass

        # URL shortener
        if TLDEXTRACT_AVAILABLE:
            ext = tldextract.extract(host)
            registered = f"{ext.domain}.{ext.suffix}"
        else:
            registered = host

        if registered in URL_SHORTENERS:
            result.findings.append(Finding(
                category="URL", severity="medium",
                description=f"URL uses a known shortening service ({registered})",
                detail=url[:150], score_impact=RISK_WEIGHTS["url_shortener"]
            ))

        # Lookalike brand in URL
        for brand in LOOKALIKE_BRANDS:
            if brand in host:
                if TLDEXTRACT_AVAILABLE:
                    ext = tldextract.extract(host)
                    if ext.domain != brand:
                        result.findings.append(Finding(
                            category="URL", severity="high",
                            description=f"URL references brand '{brand}' in suspicious domain: {host}",
                            detail=url[:150], score_impact=RISK_WEIGHTS["suspicious_url"]
                        ))
                        break

        # Homograph / punycode detection
        if "xn--" in host or any(ord(c) > 127 for c in host):
            result.findings.append(Finding(
                category="URL", severity="high",
                description="Potential homograph/IDN attack in URL",
                detail=f"Host: {host}", score_impact=RISK_WEIGHTS["homograph_url"]
            ))

        # Excessive subdomains (e.g. paypal.com.evil.com)
        subdomain_count = host.count(".")
        if subdomain_count > 4:
            result.findings.append(Finding(
                category="URL", severity="medium",
                description=f"URL has excessive subdomains ({subdomain_count} dots)",
                detail=url[:150], score_impact=RISK_WEIGHTS["suspicious_url"]
            ))

    # ── Attachment Analysis ───────────────────────────────────────────────────
    def _analyze_attachments(self, msg, result: AnalysisResult):
        for part in msg.walk():
            disposition = part.get_content_disposition()
            if disposition in ("attachment", "inline"):
                filename = part.get_filename() or ""
                filename = _decode_header_value(filename)
                content_type = part.get_content_type()
                payload = part.get_payload(decode=True) or b""
                sha256 = hashlib.sha256(payload).hexdigest() if payload else ""

                attachment_info = {
                    "filename": filename,
                    "content_type": content_type,
                    "size_bytes": len(payload),
                    "sha256": sha256,
                }
                result.attachments.append(attachment_info)

                ext = Path(filename).suffix.lower()
                if ext in SUSPICIOUS_EXTENSIONS:
                    result.findings.append(Finding(
                        category="Attachment", severity="critical",
                        description=f"Suspicious attachment: '{filename}' ({ext})",
                        detail=f"SHA256: {sha256} | Size: {len(payload)} bytes",
                        score_impact=RISK_WEIGHTS["suspicious_attachment"]
                    ))

                # Double extension trick (e.g. invoice.pdf.exe)
                double_ext = re.search(r'\.(pdf|doc|txt|img|jpg)\.(exe|bat|cmd|vbs|js|ps1)$',
                                       filename, re.IGNORECASE)
                if double_ext:
                    result.findings.append(Finding(
                        category="Attachment", severity="critical",
                        description=f"Double-extension trick detected: '{filename}'",
                        detail="Commonly used to disguise executables as harmless files",
                        score_impact=RISK_WEIGHTS["suspicious_attachment"]
                    ))

    # ── Body Content Analysis ─────────────────────────────────────────────────
    def _analyze_body_content(self, msg, result: AnalysisResult):
        body = self._get_body(msg)
        if not body:
            return

        body_lower = body.lower()

        # Urgency keywords
        urgency_hits = [p for p in URGENCY_PATTERNS if re.search(p, body_lower)]
        if urgency_hits:
            result.findings.append(Finding(
                category="Content", severity="medium",
                description=f"Urgency/manipulation language detected ({len(urgency_hits)} patterns)",
                detail=f"Matched: {urgency_hits[:5]}",
                score_impact=RISK_WEIGHTS["urgency_keywords"]
            ))

        # Hex encoded content
        hex_blocks = re.findall(r'(?:\\x[0-9a-fA-F]{2}){4,}', body)
        if hex_blocks:
            result.findings.append(Finding(
                category="Content", severity="high",
                description="Hex-encoded content detected (possible obfuscation)",
                detail=f"Sample: {hex_blocks[0][:60]}",
                score_impact=RISK_WEIGHTS["hex_encoded_content"]
            ))

    def _get_body(self, msg) -> str:
        """Extract plain text and HTML body from a MIME message."""
        body_parts = []
        if msg.is_multipart():
            for part in msg.walk():
                ct = part.get_content_type()
                if ct in ("text/plain", "text/html"):
                    try:
                        payload = part.get_payload(decode=True)
                        charset = part.get_content_charset() or "utf-8"
                        body_parts.append(payload.decode(charset, errors="replace"))
                    except Exception:
                        pass
        else:
            try:
                payload = msg.get_payload(decode=True)
                charset = msg.get_content_charset() or "utf-8"
                if payload:
                    body_parts.append(payload.decode(charset, errors="replace"))
            except Exception:
                pass
        return "\n".join(body_parts)

    # ── Risk Calculation ──────────────────────────────────────────────────────
    def _calculate_risk(self, result: AnalysisResult):
        total = sum(f.score_impact for f in result.findings)
        result.risk_score = min(total, 100)

        for level, (lo, hi) in RISK_THRESHOLDS.items():
            if lo <= result.risk_score <= hi:
                result.risk_level = level
                break


# ── Reporting ─────────────────────────────────────────────────────────────────
class ReportFormatter:

    SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    SEV_COLORS = {
        "critical": Fore.MAGENTA if COLOR_AVAILABLE else "",
        "high":     Fore.RED     if COLOR_AVAILABLE else "",
        "medium":   Fore.YELLOW  if COLOR_AVAILABLE else "",
        "low":      Fore.CYAN    if COLOR_AVAILABLE else "",
        "info":     Fore.WHITE   if COLOR_AVAILABLE else "",
    }

    @classmethod
    def console(cls, result: AnalysisResult, verbose: bool = False):
        sep = "=" * 70
        print(f"\n{sep}")
        print(_color("  ENTERPRISE EMAIL PHISHING ANALYSIS REPORT", Fore.CYAN if COLOR_AVAILABLE else ""))
        print(sep)
        print(f"  File       : {result.file_path}")
        print(f"  Analyzed   : {result.analyzed_at}")
        print(f"  Subject    : {result.subject}")
        print(f"  From       : {result.sender}")
        if result.reply_to:
            print(f"  Reply-To   : {result.reply_to}")
        print(f"  Date       : {result.date}")

        # Risk badge
        rc = _risk_color(result.risk_level)
        print(f"\n  Risk Score : {_color(str(result.risk_score) + '/100', rc)}")
        print(f"  Risk Level : {_color(result.risk_level.upper(), rc)}")

        # Protocol summary
        print(f"\n  {'─'*50}")
        print(f"  Authentication Protocols")
        print(f"  {'─'*50}")
        for proto, val in [("SPF", result.spf_result), ("DKIM", result.dkim_result), ("DMARC", result.dmarc_result)]:
            color = (Fore.GREEN if "pass" in val or "found" in val else
                     Fore.RED   if "fail" in val or "missing" in val else
                     Fore.YELLOW) if COLOR_AVAILABLE else ""
            print(f"  {proto:<6}: {_color(val.upper(), color)}")

        # Findings
        print(f"\n  {'─'*50}")
        print(f"  Findings ({len(result.findings)} total)")
        print(f"  {'─'*50}")

        sorted_findings = sorted(result.findings,
                                 key=lambda f: cls.SEVERITY_ORDER.get(f.severity, 99))
        for f in sorted_findings:
            if not verbose and f.severity == "info":
                continue
            sev_color = cls.SEV_COLORS.get(f.severity, "")
            badge = _color(f"[{f.severity.upper():<8}]", sev_color)
            print(f"  {badge} [{f.category}] {f.description}")
            if f.detail and verbose:
                print(f"             {f.detail[:100]}")

        # URLs
        if result.urls and verbose:
            print(f"\n  {'─'*50}")
            print(f"  Extracted URLs ({len(result.urls)})")
            print(f"  {'─'*50}")
            for url in result.urls[:10]:
                print(f"  {url[:100]}")

        # Attachments
        if result.attachments:
            print(f"\n  {'─'*50}")
            print(f"  Attachments ({len(result.attachments)})")
            print(f"  {'─'*50}")
            for att in result.attachments:
                print(f"  {att['filename']} ({att['content_type']}, {att['size_bytes']} bytes)")
                if verbose:
                    print(f"    SHA256: {att['sha256']}")

        print(f"\n{sep}\n")

    @staticmethod
    def to_json(result: AnalysisResult) -> str:
        d = asdict(result)
        d["findings"] = [asdict(f) for f in result.findings]
        return json.dumps(d, indent=2)


# ── CLI ───────────────────────────────────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Enterprise Email Phishing Analyzer — checks headers, SPF, DKIM, DMARC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 phishing_analyzer.py --file suspicious.eml
  python3 phishing_analyzer.py --file suspicious.eml --verbose
  python3 phishing_analyzer.py --file suspicious.eml --output report.json
  python3 phishing_analyzer.py --dir /var/mail/quarantine/ --output-dir ./reports/
        """
    )
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--file",  metavar="PATH", help="Path to a single .eml file")
    group.add_argument("--dir",   metavar="PATH", help="Directory of .eml files (batch mode)")
    p.add_argument("--output",     metavar="FILE", help="Save JSON report to file (single mode)")
    p.add_argument("--output-dir", metavar="DIR",  help="Directory to save JSON reports (batch mode)")
    p.add_argument("--verbose",    action="store_true", help="Show all findings including INFO")
    p.add_argument("--json-only",  action="store_true", help="Print only JSON output, no console report")
    p.add_argument("--min-score",  type=int, default=0, metavar="N",
                   help="Only report emails with risk score >= N (batch mode)")
    return p


def main():
    parser = build_parser()
    args   = parser.parse_args()

    if not DNS_AVAILABLE:
        logger.warning("dnspython not installed — SPF/DMARC DNS checks disabled. "
                       "Install with: pip install dnspython")
    if not DKIM_AVAILABLE:
        logger.warning("dkimpy not installed — DKIM verification disabled. "
                       "Install with: pip install dkim")
    if not TLDEXTRACT_AVAILABLE:
        logger.warning("tldextract not installed — URL domain analysis limited. "
                       "Install with: pip install tldextract")

    analyzer  = PhishingAnalyzer(verbose=args.verbose)
    formatter = ReportFormatter()

    if args.file:
        # ── Single file mode ──────────────────────────────────────────────────
        result = analyzer.analyze_file(args.file)

        if not args.json_only:
            formatter.console(result, verbose=args.verbose)

        json_output = formatter.to_json(result)

        if args.output:
            Path(args.output).write_text(json_output)
            logger.info(f"JSON report saved to: {args.output}")
        elif args.json_only:
            print(json_output)

        # Exit code reflects risk level
        exit_codes = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        sys.exit(exit_codes.get(result.risk_level, 0))

    elif args.dir:
        # ── Batch mode ────────────────────────────────────────────────────────
        email_dir = Path(args.dir)
        if not email_dir.is_dir():
            logger.error(f"Not a directory: {args.dir}")
            sys.exit(1)

        eml_files = list(email_dir.rglob("*.eml"))
        if not eml_files:
            logger.warning(f"No .eml files found in {args.dir}")
            sys.exit(0)

        output_dir = Path(args.output_dir) if args.output_dir else None
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)

        summary = []
        for eml_file in eml_files:
            try:
                result = analyzer.analyze_file(str(eml_file))
                if result.risk_score < args.min_score:
                    continue

                if not args.json_only:
                    formatter.console(result, verbose=args.verbose)

                if output_dir:
                    out_file = output_dir / (eml_file.stem + "_report.json")
                    out_file.write_text(formatter.to_json(result))

                summary.append({
                    "file": str(eml_file),
                    "subject": result.subject,
                    "risk_score": result.risk_score,
                    "risk_level": result.risk_level,
                    "spf": result.spf_result,
                    "dkim": result.dkim_result,
                    "dmarc": result.dmarc_result,
                })
            except Exception as exc:
                logger.error(f"Failed to analyze {eml_file}: {exc}")

        # Batch summary
        print("\n" + "=" * 70)
        print(f"  BATCH SUMMARY — {len(summary)} emails analyzed")
        print("=" * 70)
        summary.sort(key=lambda x: x["risk_score"], reverse=True)
        for s in summary:
            rc = _risk_color(s["risk_level"])
            badge = _color(f"[{s['risk_level'].upper():<8}]", rc)
            print(f"  {badge} Score:{s['risk_score']:>3}  {Path(s['file']).name[:40]:<40}  {s['subject'][:30]}")
        print()


if __name__ == "__main__":
    main()