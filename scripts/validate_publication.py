#!/usr/bin/env python3
"""Fail-closed validation of public subscription files and generated QR documents."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import struct
from pathlib import Path
from urllib.parse import urlsplit

# Support both `python scripts/validate_publication.py` and module execution.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.publish import parse_uri, subscription_url
from samson_branding import BRANDING_VERSION, validate_profile_uri

OUT = ROOT / "data" / "published"
QR_ROOT = ROOT / "docs" / "QR"
IMAGE_ROOT = QR_ROOT / "images"
SUBSCRIPTIONS = (
    "SAMSON_GLOBAL", "SAMSON_TOP10", "SAMSON_TOP20", "SAMSON_TOP30",
    "SAMSON_FAST", "SAMSON_STABLE", "SAMSON_PREMIUM", "SAMSON_GPT",
    "SAMSON_GEMINI", "SAMSON_YOUTUBE", "SAMSON_TELEGRAM", "SAMSON_TEST",
    "SAMSON_PUBLIC", "SAMSON_LOW_PING", "SAMSON_SPEED", "SAMSON_MOBILE",
    "SAMSON_BACKUP", "SAMSON_VLESS", "SAMSON_VMESS", "SAMSON_TROJAN",
    "SAMSON_SHADOWSOCKS", "SAMSON_HYSTERIA2", "SAMSON_TUIC",
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}"),
)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def validate() -> list[str]:
    errors: list[str] = []
    if not OUT.is_dir():
        return ["data/published directory is missing"]

    for path in sorted(OUT.glob("*.txt")):
        try:
            raw = path.read_bytes()
            if len(raw) > 25 * 1024 * 1024:
                errors.append(f"{path.name}: exceeds 25 MiB")
                continue
            content = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            errors.append(f"{path.name}: unreadable or not UTF-8")
            continue
        if any(pattern.search(content) for pattern in SECRET_PATTERNS):
            errors.append(f"{path.name}: potential private key or access token detected")
        for number, line in enumerate(content.splitlines(), 1):
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            if value.lower().startswith(("vless://", "vmess://", "trojan://", "ss://", "ssr://", "hysteria2://", "hy2://", "tuic://")):
                if parse_uri(value) is None:
                    errors.append(f"{path.name}:{number}: malformed configuration URI")
                elif path.name != "PENDING.txt" and not validate_profile_uri(value):
                    errors.append(f"{path.name}:{number}: missing Russian SAMSON branding or contains a foreign flag")

    for json_path in sorted(OUT.glob("*.json")):
        try:
            if json_path.stat().st_size > 25 * 1024 * 1024:
                errors.append(f"{json_path.name}: exceeds 25 MiB")
                continue
            json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            errors.append(f"{json_path.name}: unreadable or invalid JSON")

    manifest_path = OUT / "manifest.json"
    manifest = {}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or not isinstance(manifest.get("categories"), dict):
            errors.append("manifest.json: invalid structure")
            manifest = {}
    except (OSError, json.JSONDecodeError):
        errors.append("manifest.json: missing or invalid JSON")

    if manifest.get("branding_version") != BRANDING_VERSION:
        errors.append("manifest.json: branding_version does not match the canonical engine")

    for name in SUBSCRIPTIONS:
        txt = OUT / f"{name}.txt"
        png = IMAGE_ROOT / f"{name}.png"
        svg = IMAGE_ROOT / f"{name}.svg"
        doc = QR_ROOT / f"{name}.md"
        if not txt.is_file() or not png.is_file() or not svg.is_file() or not doc.is_file():
            errors.append(f"{name}: subscription, PNG, SVG or QR document is missing")
            continue
        try:
            png_bytes = png.read_bytes()
            if png_bytes[:8] != PNG_SIGNATURE or png.stat().st_size < 1024:
                errors.append(f"{name}: invalid or undersized PNG")
            elif len(png_bytes) >= 24:
                width, height = struct.unpack(">II", png_bytes[16:24])
                if width < 600 or height < 600:
                    errors.append(f"{name}: PNG resolution is below 600x600")
            svg_text = svg.read_text(encoding="utf-8")
            if "<svg" not in svg_text:
                errors.append(f"{name}: invalid SVG")
            document = doc.read_text(encoding="utf-8")
            expected_url = subscription_url(name)
            if expected_url not in document:
                errors.append(f"{name}: QR URL label does not match the canonical public URL")
            expected_hash = hashlib.sha256(txt.read_bytes()).hexdigest()
            if f"**SHA-256 файла подписки:** `{expected_hash}`" not in document:
                errors.append(f"{name}: subscription SHA-256 metadata does not match the TXT file")
            policy_version = str(manifest.get("policy_version", "unknown"))
            if f"Версия политики:** {policy_version}" not in document:
                errors.append(f"{name}: policy version metadata does not match manifest")
            parsed_url = urlsplit(expected_url)
            if (parsed_url.scheme != "https" or parsed_url.hostname != "raw.githubusercontent.com"
                    or parsed_url.username or parsed_url.password or parsed_url.query or parsed_url.fragment):
                errors.append(f"{name}: QR URL is not a clean public HTTPS URL")
            if f"images/{name}.png" not in document or f"images/{name}.svg" not in document:
                errors.append(f"{name}: QR image links are incomplete")
        except (OSError, UnicodeDecodeError, ValueError):
            errors.append(f"{name}: QR assets or document cannot be read")

    return errors


if __name__ == "__main__":
    problems = validate()
    if problems:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        raise SystemExit(1)
    print("Publication validation passed: UTF-8, URI syntax, size limits, secret patterns, manifest, PNG/SVG and canonical QR URLs.")
