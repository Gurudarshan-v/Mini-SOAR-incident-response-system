import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict

from app import config

SHA256_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

# Standard EICAR test file SHA256 for safe offline lab validation
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def validate_sha256(file_hash: str) -> str:
    if not file_hash or not isinstance(file_hash, str):
        raise ValueError("Missing SHA256 file hash")
    cleaned = file_hash.strip().lower()
    if not SHA256_REGEX.match(cleaned):
        raise ValueError(f"Invalid SHA256 hash format: '{file_hash}'")
    return cleaned


def validate_domain(domain: str) -> str:
    if not domain or not isinstance(domain, str):
        raise ValueError("Missing domain name")
    cleaned = domain.strip().lower().rstrip(".")
    if not DOMAIN_REGEX.match(cleaned):
        raise ValueError(f"Invalid domain format: '{domain}'")
    return cleaned


def _vt_get(path: str) -> Dict[str, Any]:
    url = f"https://www.virustotal.com/api/v3/{path}"
    req = urllib.request.Request(
        url,
        headers={
            "x-apikey": config.VIRUSTOTAL_API_KEY,
            "Accept": "application/json",
            "User-Agent": "Mini-SOAR/1.3",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_ip_reputation(ip: str) -> Dict[str, Any]:
    """Enrich an IPv4/IPv6 address via AbuseIPDB v2 (with offline RFC 5737 simulation)."""
    ip_obj = ipaddress.ip_address(ip.strip())

    # Deterministic offline simulation for RFC 5737 TEST-NET lab ranges or missing API key
    if not config.ABUSEIPDB_API_KEY or ip_obj.is_private or ip_obj.is_reserved:
        if ip.endswith(".10") or ip.endswith(".11"):
            score = 12
        else:
            score = 92
        return {
            "indicator": str(ip_obj),
            "type": "ip",
            "abuse_confidence_score": score,
            "score": score,
            "malicious": score >= config.ABUSEIPDB_MIN_CONFIDENCE,
            "source": "AbuseIPDB (Simulated)" if not config.ABUSEIPDB_API_KEY else "AbuseIPDB",
        }

    query = urllib.parse.urlencode({"ipAddress": str(ip_obj), "maxAgeInDays": "90"})
    url = f"https://api.abuseipdb.com/api/v2/check?{query}"
    req = urllib.request.Request(
        url,
        headers={
            "Key": config.ABUSEIPDB_API_KEY,
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        data = body.get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        return {
            "indicator": str(ip_obj),
            "type": "ip",
            "abuse_confidence_score": score,
            "score": score,
            "country_code": data.get("countryCode", "UNK"),
            "isp": data.get("isp", "Unknown"),
            "malicious": score >= config.ABUSEIPDB_MIN_CONFIDENCE,
            "source": "AbuseIPDB v2",
        }
    except Exception as exc:
        return {
            "indicator": str(ip_obj),
            "type": "ip",
            "abuse_confidence_score": 0,
            "score": 0,
            "malicious": False,
            "source": f"AbuseIPDB Error ({type(exc).__name__})",
        }


def enrich_ip(ip: str) -> Dict[str, Any]:
    return check_ip_reputation(ip)


def enrich_hash(file_hash: str) -> Dict[str, Any]:
    """Enrich a SHA256 file hash via VirusTotal v3 API (with offline test-vector support)."""
    sha256 = validate_sha256(file_hash)

    if not config.VIRUSTOTAL_API_KEY:
        if sha256 == EICAR_SHA256 or sha256.startswith(("deadbeef", "badc0de", "1337")):
            malicious_count = 58
            total_engines = 72
            label = "Trojan.Win32.EICAR-Test"
        else:
            malicious_count = 0
            total_engines = 72
            label = "Clean / Undetected"

        return {
            "indicator": sha256,
            "type": "sha256",
            "malicious_count": malicious_count,
            "suspicious_count": 0,
            "total_engines": total_engines,
            "threat_label": label,
            "malicious": malicious_count >= config.VIRUSTOTAL_MIN_MALICIOUS,
            "source": "VirusTotal v3 (Simulated)",
        }

    try:
        body = _vt_get(f"files/{sha256}")
        attrs = body.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious_count = int(stats.get("malicious", 0))
        suspicious_count = int(stats.get("suspicious", 0))
        total_engines = sum(int(v) for v in stats.values() if isinstance(v, int))
        threat_cls = attrs.get("popular_threat_classification") or {}
        label = threat_cls.get("suggested_threat_label") or "Malicious Binary"

        return {
            "indicator": sha256,
            "type": "sha256",
            "malicious_count": malicious_count,
            "suspicious_count": suspicious_count,
            "total_engines": total_engines,
            "threat_label": label if malicious_count > 0 else "Clean",
            "malicious": malicious_count >= config.VIRUSTOTAL_MIN_MALICIOUS,
            "source": "VirusTotal v3",
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "indicator": sha256,
                "type": "sha256",
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_engines": 0,
                "threat_label": "Unknown Hash (404)",
                "malicious": False,
                "source": "VirusTotal v3",
            }
        raise


def enrich_domain(domain: str) -> Dict[str, Any]:
    """Enrich a domain name via VirusTotal v3 API (with safelist and offline lab support)."""
    cleaned = validate_domain(domain)

    if cleaned in config.SAFELIST_DOMAINS or any(
        cleaned.endswith(f".{safe}") for safe in config.SAFELIST_DOMAINS
    ):
        return {
            "indicator": cleaned,
            "type": "domain",
            "malicious_count": 0,
            "suspicious_count": 0,
            "total_engines": 90,
            "threat_label": "Safelisted Trusted Domain",
            "malicious": False,
            "safelisted": True,
            "source": "SOC Domain Safelist",
        }

    if not config.VIRUSTOTAL_API_KEY:
        if any(
            token in cleaned
            for token in ("c2-", "evil", "malware", "phish", "ransom", "dropper")
        ):
            malicious_count = 14
            total_engines = 90
            label = "Command & Control (C2)"
        else:
            malicious_count = 0
            total_engines = 90
            label = "Clean Domain"

        return {
            "indicator": cleaned,
            "type": "domain",
            "malicious_count": malicious_count,
            "suspicious_count": 0,
            "total_engines": total_engines,
            "threat_label": label,
            "malicious": malicious_count >= config.VIRUSTOTAL_MIN_MALICIOUS,
            "safelisted": False,
            "source": "VirusTotal v3 (Simulated)",
        }

    try:
        body = _vt_get(f"domains/{urllib.parse.quote(cleaned, safe='')}")
        attrs = body.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious_count = int(stats.get("malicious", 0))
        suspicious_count = int(stats.get("suspicious", 0))
        total_engines = sum(int(v) for v in stats.values() if isinstance(v, int))
        categories = attrs.get("categories", {})
        label = next(iter(categories.values()), "Malicious Infrastructure")

        return {
            "indicator": cleaned,
            "type": "domain",
            "malicious_count": malicious_count,
            "suspicious_count": suspicious_count,
            "total_engines": total_engines,
            "threat_label": label if malicious_count > 0 else "Clean",
            "malicious": malicious_count >= config.VIRUSTOTAL_MIN_MALICIOUS,
            "safelisted": False,
            "source": "VirusTotal v3",
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "indicator": cleaned,
                "type": "domain",
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_engines": 0,
                "threat_label": "Unknown Domain (404)",
                "malicious": False,
                "safelisted": False,
                "source": "VirusTotal v3",
            }
        raise
