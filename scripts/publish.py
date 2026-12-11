#!/usr/bin/env python3
"""SAMSON_GLOBAL publication pipeline. Fail closed: only independently verified nodes go live."""
from __future__ import annotations
import base64, hashlib, json, os, re, sys, time
import qrcode
from qrcode.image.svg import SvgPathImage
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
RAW = DATA / "raw"
OUT = DATA / "published"
HISTORY = DATA / "history"
POLICY = ROOT / "config" / "policy.json"
VERIFIED = ROOT / "config" / "verified.json"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from samson_branding import BRANDING_VERSION, format_profile_name, set_uri_display_name, subscription_title, validate_profile_uri
SOURCE_BASE = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/"
SOURCES = [
 "BLACK_VLESS_RUS.txt", "BLACK_VLESS_RUS_mobile.txt", "BLACK_SS+All_RUS.txt",
 "BLACK_SS_WEAK_DPI_RUS.txt", "Vless-Reality-White-Lists-Rus-Mobile.txt",
 "WHITE-CIDR-RU-all.txt", "WHITE-CIDR-RU-checked.txt", "WHITE-SNI-RU-all.txt"
]
PREFIXES = ("vless://","vmess://","trojan://","ss://","ssr://","hysteria2://","hy2://","tuic://")
CATEGORIES = ("SAMSON_PUBLIC","SAMSON_LOW_PING","SAMSON_FAST","SAMSON_STABLE","SAMSON_SPEED","SAMSON_MOBILE","SAMSON_BACKUP","SAMSON_IOS","SAMSON_ANDROID","SAMSON_VLESS","SAMSON_VMESS","SAMSON_TROJAN","SAMSON_SHADOWSOCKS","SAMSON_HYSTERIA2","SAMSON_TUIC")
STATUSES = ("ПРОВЕРЕНО","ИСТОЧНИК ДОСТУПЕН","ОЖИДАЕТ ПРОВЕРКИ","НЕ РАБОТАЕТ","ДУБЛИКАТ","ОШИБКА ИСТОЧНИКА","ЗАПРЕЩЕНО ИСТОЧНИКОМ","УСТАРЕЛО")
OPERATORS = ("БИЛАЙН","МТС","МЕГАФОН","ТЕЛЕ2","НЕИЗВЕСТНО")
def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def read_json(path, default):
    try: return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError: return default
def atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp=path.with_suffix(path.suffix+".tmp"); tmp.write_text(text,encoding="utf-8")
    tmp.replace(path)
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_URI_LENGTH = 16_384

def fetch(url):
    """Fetch only the pinned public source host with bounded retries and response size."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != "raw.githubusercontent.com" or parsed.username or parsed.password:
        raise RuntimeError("source URL is outside the public source allowlist")
    for attempt in range(3):
        try:
            req = Request(url, headers={"User-Agent": "SAMSON_GLOBAL-Publisher/1.0"})
            with urlopen(req, timeout=25) as response:
                final = urlsplit(response.geturl())
                if response.status != 200 or final.scheme != "https" or final.hostname != "raw.githubusercontent.com":
                    raise RuntimeError("source response failed host or status validation")
                body = response.read(MAX_SOURCE_BYTES + 1)
                if len(body) > MAX_SOURCE_BYTES:
                    raise RuntimeError("source exceeds the 8 MiB safety limit")
                return body.decode("utf-8")
        except HTTPError as exc:
            if exc.code != 429 and exc.code < 500:
                raise RuntimeError(f"source HTTP status {exc.code}") from None
            if attempt == 2:
                raise RuntimeError(f"source HTTP status {exc.code} after retries") from None
        except (URLError, TimeoutError, UnicodeDecodeError, RuntimeError) as exc:
            if attempt == 2 or isinstance(exc, (UnicodeDecodeError, RuntimeError)):
                raise RuntimeError(type(exc).__name__ + ": source fetch rejected") from None
        time.sleep(2 ** attempt)
    raise RuntimeError("source fetch failed after retries")
def parse_uri(line):
    """Parse a bounded VPN URI; this validates syntax, not reachability or trust."""
    s = line.strip()
    if not s or s.startswith("#") or not s.lower().startswith(PREFIXES):
        return None
    if len(s) > MAX_URI_LENGTH or any(ord(char) < 32 for char in s):
        return None
    scheme = s.split("://", 1)[0].lower()
    try:
        tail = s.split("://", 1)[1].split("#", 1)[0]
        if not tail:
            return None
        if scheme == "vmess":
            raw = tail.split("?", 1)[0]
            vmess_query = tail.partition("?")[2] if "?" in tail else ""
            if not raw or len(raw) > MAX_URI_LENGTH:
                return None
            padded = raw + "=" * ((4 - len(raw) % 4) % 4)
            obj = json.loads(base64.b64decode(padded, altchars=b"-_", validate=True))
            if not isinstance(obj, dict):
                return None
            host = str(obj.get("add", "")).strip()
            port = int(obj.get("port", 0))
            if not host or not 1 <= port <= 65535:
                return None
        elif scheme == "ss":
            if any(char.isspace() for char in tail):
                return None
            authority = tail.split("?", 1)[0]
            if "@" in authority:
                parsed = urlsplit(s)
                host, port = parsed.hostname or "", parsed.port
            else:
                # Legacy SIP002 form: the complete method:password@host:port
                # authority is base64-encoded after ss://.
                padded = authority + "=" * ((4 - len(authority) % 4) % 4)
                decoded = base64.b64decode(padded, altchars=b"-_", validate=True).decode("utf-8")
                decoded_authority = decoded.rsplit("@", 1)[-1]
                parsed = urlsplit("//" + decoded_authority)
                host, port = parsed.hostname or "", parsed.port
            if not host or port is None or not 1 <= port <= 65535:
                return None
        elif scheme == "ssr":
            encoded = tail.split("?", 1)[0]
            padded = encoded + "=" * ((4 - len(encoded) % 4) % 4)
            decoded = base64.b64decode(padded, altchars=b"-_", validate=True).decode("utf-8")
            parts = decoded.split(":")
            if len(parts) < 6:
                return None
            host, port = parts[0].strip("[]"), int(parts[1])
            if not host or not 1 <= port <= 65535:
                return None
        else:
            parsed = urlsplit(s)
            host = parsed.hostname or ""
            port = parsed.port
            if not host or port is None or not 1 <= port <= 65535:
                return None
    except (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    canonical = s.split("#", 1)[0]
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    identity_material = canonical
    if scheme == "vmess":
        identity_obj = dict(obj)
        identity_obj.pop("ps", None)
        identity_material = json.dumps(identity_obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if vmess_query:
            identity_material += "?" + vmess_query
    identity_fingerprint = hashlib.sha256(identity_material.encode("utf-8")).hexdigest()
    return {"uri": s, "protocol": scheme.upper(), "host": host,
            "fingerprint": fingerprint, "identity_fingerprint": identity_fingerprint}

def brand_whitelist_line(line):
    """Brand VPN URIs copied into whitelist/rule inventories; preserve non-URI rules."""
    value = str(line or "").strip()
    item = parse_uri(value)
    if item is None:
        return value
    display_name = format_profile_name(
        "SAMSON_WHITELIST", item["protocol"], "ОЖИДАЕТ ПРОВЕРКИ",
        source_label=item["host"],
    )
    branded = set_uri_display_name(item["uri"], display_name)
    if not validate_profile_uri(branded):
        raise RuntimeError("branding validation failed for a whitelist profile")
    return branded

def load_candidates():
    RAW.mkdir(parents=True,exist_ok=True)
    downloaded = {}
    failures = []
    for name in SOURCES:
        try:
            body = fetch(SOURCE_BASE + name)
            if not body.strip():
                raise RuntimeError("empty source")
            downloaded[name] = body
        except Exception as exc:
            # Do not echo remote URLs or response bodies into public Actions logs.
            failures.append({"source": name, "error": type(exc).__name__})
    if failures:
        raise RuntimeError("SOURCE_FAILURE " + json.dumps(failures, ensure_ascii=False))
    source_hashes = {}
    for name, body in downloaded.items():
        atomic_write(RAW / name, body)
        source_hashes[name] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    found = {}
    for name, body in downloaded.items():
        for line in body.splitlines():
            item = parse_uri(line)
            if item:
                found.setdefault(item["fingerprint"], item)
    ordered = sorted(found.values(), key=lambda item: item["fingerprint"])
    return ordered, len(downloaded), source_hashes
def load_proofs():
    obj=read_json(VERIFIED,{"records":[]})
    return {x.get("fingerprint"):x for x in obj.get("records",[]) if x.get("fingerprint")}
def proof_is_valid(p, item, ttl_hours=24):
    """Accept only explicit boolean proof with bounded, timezone-aware validity."""
    if not isinstance(p, dict) or p.get("status") != "ПРОВЕРЕНО":
        return False
    required_flags = ("vpn_connected", "traffic_confirmed", "egress_ip_verified", "country_verified")
    if any(p.get(key) is not True for key in required_flags):
        return False
    evidence = p.get("evidence")
    if not isinstance(evidence, str) or len(evidence.strip()) < 12:
        return False
    if p.get("fingerprint") != item.get("fingerprint"):
        return False
    try:
        tested_at = datetime.fromisoformat(str(p["tested_at"]).replace("Z", "+00:00"))
        expires_at = datetime.fromisoformat(str(p["expires_at"]).replace("Z", "+00:00"))
        if tested_at.tzinfo is None or expires_at.tzinfo is None:
            return False
        now_utc = datetime.now(timezone.utc)
        ttl = timedelta(hours=int(ttl_hours))
        if ttl.total_seconds() <= 0:
            return False
        if tested_at > now_utc or expires_at <= now_utc:
            return False
        if expires_at <= tested_at or expires_at > tested_at + ttl:
            return False
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
    return True
def safe_label(value):
    value = re.sub(r"[^A-ZА-ЯЁ0-9]+", "_", str(value).upper()).strip("_")
    return value or "НЕИЗВЕСТНО"

def subscription_url(name):
    """Return a public raw-file URL only for a canonical subscription filename."""
    if not re.fullmatch(r"SAMSON_[A-Z0-9_]+", name):
        raise ValueError("invalid subscription name")
    url = f"https://raw.githubusercontent.com/vlvladimirov1988-lang/SAMSON_GLOBAL_PUBLIC/main/data/published/{name}.txt"
    parsed = urlsplit(url)
    expected_path = f"/vlvladimirov1988-lang/SAMSON_GLOBAL_PUBLIC/main/data/published/{name}.txt"
    if (parsed.scheme != "https" or parsed.hostname != "raw.githubusercontent.com"
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path != expected_path):
        raise ValueError("subscription URL is not a credential-free public URL")
    return url
QR_ERROR_CORRECTION = qrcode.constants.ERROR_CORRECT_H
QR_BOX_SIZE = 16
QR_BORDER = 4

def generate_qr(url, png_path, svg_path):
    """Generate identical high-correction QR payloads as print-ready PNG and SVG."""
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname != "raw.githubusercontent.com"
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ValueError("QR payload must be a credential-free public HTTPS URL")
    code = qrcode.QRCode(
        version=None,
        error_correction=QR_ERROR_CORRECTION,
        box_size=QR_BOX_SIZE,
        border=QR_BORDER,
    )
    code.add_data(url)
    code.make(fit=True)
    code.make_image(fill_color="#060B16", back_color="#FFFFFF").save(str(png_path))
    code.make_image(image_factory=SvgPathImage, fill_color="#060B16", back_color="#FFFFFF").save(str(svg_path))


def main():
    policy=read_json(POLICY,{})
    try: candidates,source_count,source_hashes=load_candidates()
    except Exception as e:
        print(str(e),file=sys.stderr)
        return 2
    proofs=load_proofs()
    live=[]; pending=[]; retained=[]; ranked=[]; categorized={c:[] for c in CATEGORIES}
    rows=[]
    # Keep last known-good entries if a source drops them or evidence expires.
    previous={}
    previous_path=OUT/"subscription.txt"
    if previous_path.exists():
        for old_line in previous_path.read_text(encoding="utf-8").splitlines():
            old_item=parse_uri(old_line)
            if old_item: previous[old_item.get("identity_fingerprint", old_item["fingerprint"])]=old_line
    for item in candidates:
        proof=proofs.get(item["fingerprint"])
        if proof and proof.get("status")=="НЕ РАБОТАЕТ" and int(proof.get("consecutive_failures",0))>=2 and proof.get("failure_evidence"):
            previous.pop(item.get("identity_fingerprint", item["fingerprint"]),None)
            pending.append(item["uri"])
            rows.append({**{k:v for k,v in item.items() if k not in {"uri", "identity_fingerprint"}},"status":"НЕ РАБОТАЕТ","country":"НЕИЗВЕСТНО","region":"НЕИЗВЕСТНО","operator":"НЕИЗВЕСТНО","categories":[]})
            continue
        if proof_is_valid(proof,item,policy.get("verification_ttl_hours",24)):
            previous.pop(item.get("identity_fingerprint", item["fingerprint"]),None)
            country=safe_label(proof.get("country","НЕИЗВЕСТНО"))
            region=safe_label(proof.get("region","НЕИЗВЕСТНО"))
            operator=safe_label(proof.get("operator","НЕИЗВЕСТНО"))
            if operator not in OPERATORS: operator="НЕИЗВЕСТНО"
            assigned=proof.get("categories",[])
            service={"SAMSON_GEMINI","SAMSON_GPT","SAMSON_YOUTUBE","SAMSON_TELEGRAM","SAMSON_WHITELIST"}
            valid={c for c in assigned if c in service} if proof.get("route_policy_verified") else set()
            valid.add("SAMSON_PUBLIC")
            protocols={"VLESS":"SAMSON_VLESS","VMESS":"SAMSON_VMESS","TROJAN":"SAMSON_TROJAN","SS":"SAMSON_SHADOWSOCKS","SSR":"SAMSON_SHADOWSOCKS","HYSTERIA2":"SAMSON_HYSTERIA2","HY2":"SAMSON_HYSTERIA2","TUIC":"SAMSON_TUIC"}
            if item["protocol"] in protocols: valid.add(protocols[item["protocol"]])
            try: ping=float(proof.get("latency_ms"))
            except (TypeError,ValueError): ping=None
            try: speed=float(proof.get("download_mbps"))
            except (TypeError,ValueError): speed=None
            try: rate=float(proof.get("success_rate"))
            except (TypeError,ValueError): rate=None
            try: samples=int(proof.get("sample_count",0))
            except (TypeError,ValueError): samples=0
            if ping is not None and 0 < ping <= 80: valid.add("SAMSON_LOW_PING")
            if ping is not None and 0 < ping <= 150: valid.add("SAMSON_FAST")
            if speed is not None and speed >= 25: valid.add("SAMSON_SPEED")
            if rate is not None and rate >= 0.95 and samples >= 20: valid.add("SAMSON_STABLE")
            if proof.get("mobile_compatibility_verified") is True: valid.add("SAMSON_MOBILE")
            if proof.get("backup_role_verified") is True: valid.add("SAMSON_BACKUP")
            ping_tag=f"-PING-{int(ping)}MS" if ping is not None and ping > 0 else ""
            speed_tag=f"-DL-{speed:g}MBPS" if speed is not None and speed >= 0 else ""
            for category in sorted(valid):
                name=format_profile_name(category, item["protocol"], "ПРОВЕРЕНО", ping, speed, country, region, operator, item["host"])
                live.append((name,item["uri"]))
                categorized[category].append((name,item["uri"]))
            ranked.append((item,proof))
            rows.append({**{k:v for k,v in item.items() if k not in {"uri", "identity_fingerprint"}},"status":"ПРОВЕРЕНО","categories":sorted(valid),"country":country,"region":region,"operator":operator})
        else:
            pending.append(item["uri"])
            rows.append({**{k:v for k,v in item.items() if k not in {"uri", "identity_fingerprint"}},"status":"ОЖИДАЕТ ПРОВЕРКИ","country":"НЕИЗВЕСТНО","region":"НЕИЗВЕСТНО","operator":"НЕИЗВЕСТНО","categories":[]})
    # A missing source record is not proof of failure. Retain the prior live copy
    # until two independently evidenced failure checks have been recorded.
    for fp,old_line in previous.items():
        parsed=parse_uri(old_line)
        if parsed:
            name=format_profile_name("SAMSON_PUBLIC", parsed["protocol"], "УСТАРЕЛО", source_label=parsed["host"])
            retained.append((name,old_line))
            rows.append({k:v for k,v in parsed.items() if k not in {"uri", "identity_fingerprint"}} | {"status":"УСТАРЕЛО","retained_last_known_good":True,"categories":[]})
    # Deterministic outputs. The live list is proof-gated; candidates never leak into it.
    def emit(items):
        output=[]
        for name,uri in items:
            branded=set_uri_display_name(uri,name)
            if not validate_profile_uri(branded):
                raise RuntimeError("branding validation failed for a generated profile")
            output.append(branded+"\n")
        return "".join(output)
    OUT.mkdir(parents=True,exist_ok=True)
    atomic_write(OUT/"subscription.txt",emit(live))
    atomic_write(OUT/"SAMSON_PUBLIC.txt",emit(categorized["SAMSON_PUBLIC"]))
    for category in CATEGORIES:
        atomic_write(OUT/f"{category}.txt",emit(categorized[category]))

    # Кандидатные подписки не являются подтверждением работоспособности или доступа к сервисам.
    def candidate_emit(items, category):
        return emit([
            (format_profile_name(category, item["protocol"], "ОЖИДАЕТ ПРОВЕРКИ", source_label=item["host"]), item["uri"])
            for item in items
        ])
    atomic_write(OUT/"SAMSON_GLOBAL.txt",candidate_emit(candidates,"SAMSON_GLOBAL"))
    atomic_write(OUT/"SAMSON_TEST.txt",candidate_emit([parse_uri(x) for x in pending if parse_uri(x)],"SAMSON_TEST"))
    # Protocol-specific candidate inventories; not proof-gated live subscriptions.
    protocol_map = {"SAMSON_VLESS":{"VLESS"},"SAMSON_VMESS":{"VMESS"},"SAMSON_TROJAN":{"TROJAN"},"SAMSON_SHADOWSOCKS":{"SS","SSR"},"SAMSON_HYSTERIA2":{"HYSTERIA2","HY2"},"SAMSON_TUIC":{"TUIC"}}
    for category, protocols in protocol_map.items():
        subset = [item for item in candidates if item["protocol"] in protocols]
        atomic_write(OUT/f"{category}.txt",candidate_emit(subset,category))
    for category in ("SAMSON_GPT","SAMSON_GEMINI","SAMSON_YOUTUBE","SAMSON_TELEGRAM"):
        atomic_write(OUT/f"{category}.txt",candidate_emit(candidates,category))
    # Platform lists are import-oriented candidate pools, not proof of client compatibility.
    for category in ("SAMSON_IOS","SAMSON_ANDROID"):
        atomic_write(OUT/f"{category}.txt",candidate_emit(candidates,category))

    def metric(proof,key,default=None):
        try: return float(proof.get(key))
        except (TypeError,ValueError): return default
    by_ping=sorted([(i,p) for i,p in ranked if metric(p,"latency_ms") is not None and metric(p,"latency_ms")>0],key=lambda x:metric(x[1],"latency_ms"))
    by_stability=sorted([(i,p) for i,p in ranked if metric(p,"success_rate") is not None and int(p.get("sample_count",0) or 0)>=5],key=lambda x:(-metric(x[1],"success_rate"),metric(x[1],"latency_ms",999999)))
    by_speed=sorted([(i,p) for i,p in ranked if metric(p,"download_mbps") is not None],key=lambda x:-metric(x[1],"download_mbps"))
    by_premium=sorted(ranked,key=lambda x:(-metric(x[1],"success_rate",0),metric(x[1],"latency_ms",999999),-metric(x[1],"download_mbps",0)))
    def ranked_emit(pairs, limit, category):
        out=[]
        for item,proof in pairs[:limit]:
            country=safe_label(proof.get("country","НЕИЗВЕСТНО"))
            region=safe_label(proof.get("region","НЕИЗВЕСТНО"))
            operator=safe_label(proof.get("operator","НЕИЗВЕСТНО"))
            ping=metric(proof,"latency_ms")
            speed=metric(proof,"download_mbps")
            name=format_profile_name(category,item["protocol"],"ПРОВЕРЕНО",ping,speed,country,region,operator,item["host"])
            out.append((name,item["uri"]))
        return emit(out)
    atomic_write(OUT/"SAMSON_TOP10.txt",ranked_emit(by_ping,10,"SAMSON_TOP10"))
    atomic_write(OUT/"SAMSON_TOP20.txt",ranked_emit(by_ping,20,"SAMSON_TOP20"))
    atomic_write(OUT/"SAMSON_TOP30.txt",ranked_emit(by_ping,30,"SAMSON_TOP30"))
    atomic_write(OUT/"SAMSON_FAST.txt",ranked_emit(by_ping,100,"SAMSON_FAST"))
    atomic_write(OUT/"SAMSON_STABLE.txt",ranked_emit(by_stability,100,"SAMSON_STABLE"))
    atomic_write(OUT/"SAMSON_SPEED.txt",ranked_emit(by_speed,100,"SAMSON_SPEED"))
    atomic_write(OUT/"SAMSON_PREMIUM.txt",ranked_emit(by_premium,50,"SAMSON_PREMIUM"))

    # WHITE — это правила CIDR/SNI, а не список VPN-серверов.
    rules=[]
    for source_name in ("WHITE-CIDR-RU-all.txt","WHITE-CIDR-RU-checked.txt","WHITE-SNI-RU-all.txt"):
        source_path=RAW/source_name
        if source_path.exists():
            rules.append(f"# ИСТОЧНИК: {source_name}")
            rules.extend(
                brand_whitelist_line(line)
                for line in source_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
    atomic_write(OUT/"SAMSON_WHITELIST.txt","\n".join(rules)+"\n" if rules else "# ПРАВИЛА ПОКА НЕ ЗАГРУЖЕНЫ\n")
    atomic_write(OUT/"SAMSON_WHITELIST_RULES.txt","\n".join(rules)+"\n" if rules else "# ПРАВИЛА ПОКА НЕ ЗАГРУЖЕНЫ\n")
    atomic_write(OUT/"PENDING.txt","".join(x.split("#",1)[0]+"\n" for x in pending))
    atomic_write(OUT/"RETAINED.txt",emit(retained))
    manifest={"brand":"SAMSON VPN | GLOBAL MASTER","branding_version":BRANDING_VERSION,"policy_version":policy.get("version","unknown"),"generated_at":now(),"sources_ok":source_count,"source_sha256":source_hashes,"unique_candidates":len(candidates),"verified_live":len(live),"pending":len(pending),"categories":{**{k:len(v) for k,v in categorized.items()},"SAMSON_GLOBAL":len(candidates),"SAMSON_IOS":len(candidates),"SAMSON_ANDROID":len(candidates),"SAMSON_TEST":len(pending),"SAMSON_TOP10":min(10,len(by_ping)),"SAMSON_TOP20":min(20,len(by_ping)),"SAMSON_TOP30":min(30,len(by_ping)),"SAMSON_FAST":min(100,len(by_ping)),"SAMSON_STABLE":min(100,len(by_stability)),"SAMSON_SPEED":min(100,len(by_speed)),"SAMSON_PREMIUM":min(50,len(by_premium)),"SAMSON_GPT":len(candidates),"SAMSON_GEMINI":len(candidates),"SAMSON_YOUTUBE":len(candidates),"SAMSON_TELEGRAM":len(candidates)},"policy":"verified rankings require evidence; candidate pools are explicitly unverified","statuses":list(STATUSES)}
    previous_manifest = read_json(OUT / "manifest.json", {})
    comparable = dict(manifest)
    previous_comparable = dict(previous_manifest) if isinstance(previous_manifest, dict) else {}
    comparable.pop("generated_at", None)
    previous_comparable.pop("generated_at", None)
    if comparable == previous_comparable and previous_manifest.get("generated_at"):
        manifest["generated_at"] = previous_manifest["generated_at"]
    # Один документ на одну подписку: внутри ссылка на TXT-файл и ровно один QR-код.
    subscription_names = [
        "SAMSON_GLOBAL", "SAMSON_IOS", "SAMSON_ANDROID", "SAMSON_TOP10", "SAMSON_TOP20", "SAMSON_TOP30",
        "SAMSON_FAST", "SAMSON_STABLE", "SAMSON_PREMIUM", "SAMSON_GPT",
        "SAMSON_GEMINI", "SAMSON_YOUTUBE", "SAMSON_TELEGRAM", "SAMSON_TEST",
        "SAMSON_PUBLIC", "SAMSON_LOW_PING", "SAMSON_SPEED", "SAMSON_MOBILE",
        "SAMSON_BACKUP", "SAMSON_VLESS", "SAMSON_VMESS", "SAMSON_TROJAN",
        "SAMSON_SHADOWSOCKS", "SAMSON_HYSTERIA2", "SAMSON_TUIC"
    ]
    descriptions = {
        "SAMSON_GLOBAL": "Все уникальные собранные конфигурации; кандидаты, не гарантия работы.",
        "SAMSON_IOS": "Кандидатный список для импорта в VPN-клиенты iOS; совместимость зависит от приложения и версии.",
        "SAMSON_ANDROID": "Кандидатный список для импорта в VPN-клиенты Android; совместимость зависит от приложения и версии.",
        "SAMSON_TOP10": "10 лучших узлов по измеренной задержке среди подтверждённых.",
        "SAMSON_TOP20": "20 лучших узлов по измеренной задержке среди подтверждённых.",
        "SAMSON_TOP30": "30 лучших узлов по измеренной задержке среди подтверждённых.",
        "SAMSON_FAST": "До 100 подтверждённых узлов с наименьшей измеренной задержкой.",
        "SAMSON_STABLE": "До 100 узлов с лучшими показателями стабильности по серии проверок.",
        "SAMSON_PREMIUM": "До 50 лучших подтверждённых узлов по совокупному рейтингу.",
        "SAMSON_GPT": "Кандидаты для отдельной проверки доступа к ChatGPT.",
        "SAMSON_GEMINI": "Кандидаты для отдельной проверки доступа к Google Gemini.",
        "SAMSON_YOUTUBE": "Кандидаты для отдельной проверки доступа к YouTube.",
        "SAMSON_TELEGRAM": "Кандидаты для отдельной проверки доступа к Telegram.",
        "SAMSON_TEST": "Конфигурации, ожидающие проверки.",
        "SAMSON_PUBLIC": "Узлы с подтверждённым VPN-подключением, трафиком и внешним IP.",
        "SAMSON_LOW_PING": "Подтверждённые узлы с измеренной задержкой не выше 80 мс.",
        "SAMSON_SPEED": "До 100 подтверждённых узлов с наибольшей измеренной скоростью.",
        "SAMSON_MOBILE": "Узлы с отдельно подтверждённой работой на мобильной сети.",
        "SAMSON_BACKUP": "Узлы с подтверждённой ролью резервного подключения.",
        "SAMSON_VLESS": "Конфигурации протокола VLESS.",
        "SAMSON_VMESS": "Конфигурации протокола VMess.",
        "SAMSON_TROJAN": "Конфигурации протокола Trojan.",
        "SAMSON_SHADOWSOCKS": "Конфигурации Shadowsocks и SSR.",
        "SAMSON_HYSTERIA2": "Конфигурации протокола Hysteria2.",
        "SAMSON_TUIC": "Конфигурации протокола TUIC."
    }
    qr_root = ROOT / "docs" / "QR"
    image_root = qr_root / "images"
    image_root.mkdir(parents=True, exist_ok=True)
    for sub_name in subscription_names:
        sub_url = subscription_url(sub_name)
        qr_path = image_root / f"{sub_name}.png"
        svg_path = image_root / f"{sub_name}.svg"
        generate_qr(sub_url, qr_path, svg_path)
        sub_path = OUT / f"{sub_name}.txt"
        subscription_sha256 = hashlib.sha256(sub_path.read_bytes()).hexdigest() if sub_path.exists() else "EMPTY"
        count = sum(1 for line in sub_path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")) if sub_path.exists() else 0
        doc = f"""# {subscription_title(sub_name)}

**Назначение:** {descriptions[sub_name]}

![Единственный QR-код подписки {sub_name}](images/{sub_name}.png)

**Файл подписки:** [Открыть или скачать {sub_name}.txt]({sub_url})

**Прямая ссылка, зашитая в QR:** {sub_url}

**QR для печати:** [PNG](images/{sub_name}.png) · [SVG](images/{sub_name}.svg)

**Записей в последней публикации:** {count}

**SHA-256 файла подписки:** `{subscription_sha256}`

**Версия политики:** {policy.get("version", "unknown")}

**Формат QR:** EC level H · quiet zone 4 modules

## Добавление в приложение
1. Откройте VPN-приложение.
2. Нажмите **«+» → «QR-код»**.
3. Отсканируйте QR-код выше и подтвердите импорт.

QR-код ведёт прямо на файл этой подписки. Если приложение не поддерживает импорт по QR, откройте ссылку на TXT-файл выше и добавьте подписку по URL.

**Важно:** QR-код один и относится только к этой категории. Количество записей не означает, что все узлы проверены; статус определяется назначением подборки и текущим манифестом.

---
**SAMSON VPN | GLOBAL MASTER** · ONE DATABASE. ALL CONNECTIONS.
"""
        atomic_write(qr_root / f"{sub_name}.md", doc)
    atomic_write(qr_root / "README.md", "# Подписки SAMSON — файл и QR\n\nКаждый документ содержит один QR-код и прямую ссылку на соответствующий TXT-файл. Выбирайте документ нужной категории.\n\n" + "".join(f"- [{subscription_title(name)}]({name}.md)\n" for name in subscription_names))
    atomic_write(OUT/"manifest.json",json.dumps(manifest,ensure_ascii=False,indent=2)+"\n")
    atomic_write(OUT/"registry.json",json.dumps(rows,ensure_ascii=False,indent=2)+"\n")
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    HISTORY.mkdir(parents=True,exist_ok=True)
    atomic_write(HISTORY/f"{stamp}.json",json.dumps(manifest,ensure_ascii=False,indent=2)+"\n")
    # Keep the latest 180 daily/hourly snapshots; git history remains the permanent audit trail.
    snapshots=sorted(HISTORY.glob("*.json"))
    for old in snapshots[:-180]: old.unlink(missing_ok=True)
    print(json.dumps(manifest,ensure_ascii=False,indent=2))
    return 0
if __name__=="__main__": raise SystemExit(main())
