"""Canonical SAMSON GLOBAL display-name and URI branding engine."""
from __future__ import annotations
import base64
import json
import re
import urllib.parse

BRANDING_VERSION = "1.0.2"
BRAND_FLAG = "🇷🇺"
BRAND_NAME = "SAMSON"
_FLAG_PAIR_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
_PREFIX_RE = re.compile(
    r"(?:🇷🇺\s*)?(?:\S+\s+)?SAMSON\s*\|\s*[^|]+(?:\s*\|\s*[^|]+){0,4}\s*",
    re.IGNORECASE,
)

_BADGES = {
    "PUBLIC": "🛡️", "LOW PING": "⚡", "FAST": "⚡", "STABLE": "🛡️",
    "SPEED": "🚀", "PREMIUM": "💎", "MOBILE": "📱", "BACKUP": "🔄",
    "IOS": "📱", "ANDROID": "📱", "GPT": "🧠", "GEMINI": "🧠",
    "YOUTUBE": "🌐", "TELEGRAM": "🌐", "GLOBAL": "🌐", "TEST": "🧪",
    "VLESS": "🔌", "VMESS": "🔌", "TROJAN": "🔌",
    "SHADOWSOCKS": "🔌", "HYSTERIA2": "🔌", "TUIC": "🔌",
    "TOP10": "🔥", "TOP20": "🔥", "TOP30": "🔥",
}


def category_label(category: str) -> str:
    value = str(category or "GLOBAL").upper()
    if value.startswith("SAMSON_"):
        value = value[len("SAMSON_"):]
    return value.replace("_", " ")


def _clean(value: object) -> str:
    text = str(value or "").strip()
    while True:
        cleaned = _PREFIX_RE.sub(" ", text)
        if cleaned == text:
            break
        text = cleaned.strip()
    text = text.replace(BRAND_FLAG, " ")
    text = _FLAG_PAIR_RE.sub(" ", text)
    return re.sub(r"[\s|,;]+", " ", text).strip()


def badge_for(category: str, state: str, latency_ms: float | None = None) -> str:
    key = category_label(category)
    state = str(state or "").upper()
    if "НЕ РАБОТАЕТ" in state:
        return "❌"
    if "УСТАРЕЛО" in state:
        return "⚠️"
    if "ОЖИДАЕТ" in state or "КАНДИДАТ" in state:
        return "🧪" if key == "TEST" else "⏳"
    if key in {"TOP10", "TOP20", "TOP30"}:
        return "🔥"
    if key == "FAST":
        return "🚀" if latency_ms is not None and latency_ms <= 80 else "⚡"
    return _BADGES.get(key, "🌐")


def format_profile_name(
    category: str,
    protocol: str,
    state: str,
    latency_ms: float | None = None,
    speed_mbps: float | None = None,
    country: str = "",
    region: str = "",
    operator: str = "",
    source_label: str = "",
) -> str:
    key = category_label(category)
    proto = str(protocol or "UNKNOWN").upper()
    badge = badge_for(category, state, latency_ms)
    parts = [BRAND_FLAG, badge, BRAND_NAME, "|", key, "|", proto, "|", str(state or "UNKNOWN")]
    if latency_ms is not None and latency_ms > 0:
        parts.append(f"PING-{latency_ms:g}MS")
    if speed_mbps is not None and speed_mbps >= 0:
        parts.append(f"DL-{speed_mbps:g}MBPS")
    details = [_clean(x) for x in (country, region, operator, source_label) if _clean(x)]
    if details:
        parts.extend(["|", " / ".join(details)])
    return " ".join(parts)


def subscription_title(category: str) -> str:
    key = category_label(category)
    return f"{BRAND_FLAG} {_BADGES.get(key, '🌐')} {BRAND_NAME} | {key}"


def validate_profile_name(name: str) -> bool:
    text = str(name or "")
    if not text.startswith(BRAND_FLAG + " ") or BRAND_NAME not in text:
        return False
    return not _FLAG_PAIR_RE.search(text.replace(BRAND_FLAG, ""))


def validate_profile_uri(uri: str) -> bool:
    value = str(uri or "").strip()
    if "#" not in value:
        return False
    return validate_profile_name(urllib.parse.unquote(value.partition("#")[2]))


def set_uri_display_name(uri: str, display_name: str) -> str:
    """Set the display fragment and VMess ps while preserving connection fields."""
    value = str(uri or "").strip()
    scheme, separator, remainder = value.partition("://")
    if not separator:
        raise ValueError("Unsupported URI: missing scheme")
    connection, _marker, _old_name = remainder.partition("#")
    if scheme.lower() == "vmess":
        payload_part, query_marker, query = connection.partition("?")
        padded = payload_part + ("=" * (-len(payload_part) % 4))
        try:
            payload = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        except (ValueError, UnicodeEncodeError):
            payload = None
        config = None
        if payload is not None:
            try:
                candidate = json.loads(payload)
                if isinstance(candidate, dict):
                    config = candidate
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
            for encoding in ("utf-8", "gbk", "latin-1") if config is None else ():
                try:
                    candidate = json.loads(payload.decode(encoding))
                    if isinstance(candidate, dict):
                        config = candidate
                        break
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
        if config is None:
            # Keep opaque VMess connection bytes untouched; brand the fragment.
            fragment = urllib.parse.quote(str(display_name), safe="[]|_-.()")
            return f"{scheme}://{connection}#{fragment}"
        config["ps"] = display_name
        encoded = base64.urlsafe_b64encode(
            json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii").rstrip("=")
        connection = encoded + (("?" + query) if query_marker else "")
    fragment = urllib.parse.quote(str(display_name), safe="[]|_-.()")
    return f"{scheme}://{connection}#{fragment}"
