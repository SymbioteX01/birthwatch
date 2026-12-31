"""IPv4, IPv6, obfuscated IP literal, cloud metadata, and hostname guards."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

_OCTAL_RE = re.compile(r"^0[0-7]+$")
_HEX_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_DEC_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_BAD_HOST_CHARS_RE = re.compile(r"[\x00-\x20\x7f\s\\]")

CLOUD_METADATA_V4: frozenset[str] = frozenset(
    {
        "169.254.169.254",  # AWS, GCP, Azure, DigitalOcean, OpenStack, Oracle, Hetzner
        "169.254.170.2",    # AWS ECS task metadata
        "169.254.169.253",  # AWS Route 53 resolver
        "169.254.169.123",  # AWS Time Sync
        "169.254.169.250",  # Oracle / legacy cloud metadata
        "169.254.169.251",  # Legacy cloud metadata
        "100.100.100.200",  # Alibaba Cloud metadata
    }
)

CLOUD_METADATA_V6: tuple[tuple[ipaddress.IPv6Network, str], ...] = (
    (ipaddress.IPv6Network("fd00:ec2::254/128"), "cloud_metadata"),  # AWS EC2 IPv6 IMDS
)

IPV4_BLOCKED_NETWORKS: tuple[tuple[ipaddress.IPv4Network, str], ...] = (
    (ipaddress.IPv4Network("0.0.0.0/8"), "unspecified_or_this_network"),
    (ipaddress.IPv4Network("10.0.0.0/8"), "private_network"),
    (ipaddress.IPv4Network("100.64.0.0/10"), "carrier_grade_nat"),
    (ipaddress.IPv4Network("127.0.0.0/8"), "loopback"),
    (ipaddress.IPv4Network("169.254.0.0/16"), "link_local"),
    (ipaddress.IPv4Network("172.16.0.0/12"), "private_network"),
    (ipaddress.IPv4Network("192.0.0.0/24"), "reserved_or_special"),
    (ipaddress.IPv4Network("192.0.2.0/24"), "documentation_range"),
    (ipaddress.IPv4Network("192.88.99.0/24"), "deprecated_relay"),
    (ipaddress.IPv4Network("192.168.0.0/16"), "private_network"),
    (ipaddress.IPv4Network("198.18.0.0/15"), "benchmarking_range"),
    (ipaddress.IPv4Network("198.51.100.0/24"), "documentation_range"),
    (ipaddress.IPv4Network("203.0.113.0/24"), "documentation_range"),
    (ipaddress.IPv4Network("224.0.0.0/4"), "multicast"),
    (ipaddress.IPv4Network("240.0.0.0/4"), "reserved_or_broadcast"),
)

_IPV6_MAPPED_V4_NET = ipaddress.IPv6Network("::ffff:0:0/96")
_IPV6_COMPAT_V4_NET = ipaddress.IPv6Network("::/96")
_IPV6_GLOBAL_UNICAST_NET = ipaddress.IPv6Network("2000::/3")

IPV6_BLOCKED_NETWORKS: tuple[tuple[ipaddress.IPv6Network, str], ...] = (
    (ipaddress.IPv6Network("::1/128"), "loopback"),
    (ipaddress.IPv6Network("::/128"), "unspecified"),
    (ipaddress.IPv6Network("64:ff9b::/96"), "nat64_transition"),
    (ipaddress.IPv6Network("64:ff9b:1::/48"), "nat64_local_transition"),
    (ipaddress.IPv6Network("100::/64"), "discard_only"),
    (ipaddress.IPv6Network("2001::/32"), "teredo_transition"),
    (ipaddress.IPv6Network("2001:2::/48"), "benchmarking_range"),
    (ipaddress.IPv6Network("2001:db8::/32"), "documentation_range"),
    (ipaddress.IPv6Network("2002::/16"), "six_to_four_transition"),
    (ipaddress.IPv6Network("fc00::/7"), "private_network"),
    (ipaddress.IPv6Network("fe80::/10"), "link_local"),
    (ipaddress.IPv6Network("fec0::/10"), "site_local"),
    (ipaddress.IPv6Network("ff00::/8"), "multicast"),
)

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "metadata.tencentyun.com",
        "instance-data",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".localhost.localdomain",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
    ".intranet",
    ".corp",
    ".private",
)


@dataclass(frozen=True)
class ParsedIpv4:
    address: ipaddress.IPv4Address
    canonical: str
    non_standard: bool


@dataclass(frozen=True)
class IpClassification:
    blocked: bool
    family: int
    ip: str
    reason: str
    cidr: Optional[str] = None
    embedded_ipv4: Optional[str] = None


@dataclass(frozen=True)
class HostnameClassification:
    blocked: bool
    reason: str
    is_ip_literal: bool
    normalized_hostname: str
    ip_classification: Optional[IpClassification] = None


def parse_ipv4_any(raw: str) -> Optional[ParsedIpv4]:
    """Parse standard dotted-quad AND obfuscated IPv4 literals.

    Supports octal (0177.0.0.1), hex (0x7f000001), decimal integer (2130706433),
    and shortened forms (127.1, 127.0.1). Flags non-standard forms explicitly.
    """
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped:
        return None

    non_standard = False
    value_str = stripped
    if value_str.endswith("."):
        non_standard = True
        value_str = value_str[:-1]
        if not value_str or value_str.endswith("."):
            return None

    parts = value_str.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        if _HEX_RE.match(part):
            non_standard = True
            nums.append(int(part, 16))
        elif _OCTAL_RE.match(part):
            non_standard = True
            nums.append(int(part[1:], 8))
        elif _DEC_RE.match(part):
            nums.append(int(part, 10))
        else:
            return None

    if len(nums) != 4:
        non_standard = True

    for octet in nums[:-1]:
        if octet > 255:
            return None

    last_bits = (5 - len(nums)) * 8
    max_last = (1 << last_bits) - 1
    if nums[-1] > max_last:
        return None

    total = nums[-1]
    for idx, octet in enumerate(nums[:-1]):
        total |= octet << ((3 - idx) * 8)

    if not (0 <= total <= 0xFFFFFFFF):
        return None

    addr = ipaddress.IPv4Address(total)
    return ParsedIpv4(address=addr, canonical=str(addr), non_standard=non_standard)


def parse_ipv6(raw: str) -> Optional[ipaddress.IPv6Address]:
    """Parse an IPv6 literal (optional brackets). Explicitly rejects zone IDs (%)."""
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text or "%" in text or ":" not in text:
        return None
    try:
        return ipaddress.IPv6Address(text)
    except ipaddress.AddressValueError:
        return None


def _classify_ipv4_obj(addr: ipaddress.IPv4Address) -> IpClassification:
    canonical = str(addr)
    if canonical in CLOUD_METADATA_V4:
        return IpClassification(
            blocked=True,
            family=4,
            ip=canonical,
            reason="cloud_metadata",
            cidr=f"{canonical}/32",
        )
    for network, reason in IPV4_BLOCKED_NETWORKS:
        if addr in network:
            return IpClassification(
                blocked=True,
                family=4,
                ip=canonical,
                reason=reason,
                cidr=str(network),
            )
    return IpClassification(blocked=False, family=4, ip=canonical, reason="public_unicast")


def classify_ip(raw_ip: str) -> IpClassification:
    """Classify an IPv4 or IPv6 literal as blocked or public unicast."""
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        return IpClassification(blocked=True, family=0, ip=str(raw_ip), reason="invalid_ip")

    unwrapped = raw_ip.strip()
    if unwrapped.startswith("[") and unwrapped.endswith("]"):
        unwrapped = unwrapped[1:-1]

    if "%" in unwrapped:
        return IpClassification(blocked=True, family=6, ip=unwrapped, reason="ipv6_zone_id")

    v4 = parse_ipv4_any(unwrapped)
    if v4 is not None:
        return _classify_ipv4_obj(v4.address)

    v6 = parse_ipv6(unwrapped)
    if v6 is not None:
        canonical = str(v6)
        for network, reason in CLOUD_METADATA_V6:
            if v6 in network:
                return IpClassification(
                    blocked=True,
                    family=6,
                    ip=canonical,
                    reason=reason,
                    cidr=str(network),
                )

        if v6 in _IPV6_MAPPED_V4_NET:
            embedded = v6.ipv4_mapped or ipaddress.IPv4Address(int(v6) & 0xFFFFFFFF)
            v4_check = _classify_ipv4_obj(embedded)
            reason = f"ipv4_mapped_{v4_check.reason}" if v4_check.blocked else "ipv4_mapped_ipv6"
            return IpClassification(
                blocked=True,
                family=6,
                ip=canonical,
                reason=reason,
                cidr=v4_check.cidr or str(_IPV6_MAPPED_V4_NET),
                embedded_ipv4=str(embedded),
            )

        for network, reason in IPV6_BLOCKED_NETWORKS:
            if v6 in network:
                return IpClassification(
                    blocked=True,
                    family=6,
                    ip=canonical,
                    reason=reason,
                    cidr=str(network),
                )

        if v6 in _IPV6_COMPAT_V4_NET:
            embedded = ipaddress.IPv4Address(int(v6) & 0xFFFFFFFF)
            return IpClassification(
                blocked=True,
                family=6,
                ip=canonical,
                reason="ipv4_compatible_ipv6",
                cidr=str(_IPV6_COMPAT_V4_NET),
                embedded_ipv4=str(embedded),
            )

        if v6 not in _IPV6_GLOBAL_UNICAST_NET:
            return IpClassification(blocked=True, family=6, ip=canonical, reason="non_global_ipv6")

        return IpClassification(blocked=False, family=6, ip=canonical, reason="public_unicast")

    return IpClassification(blocked=True, family=0, ip=unwrapped, reason="invalid_ip")


def _normalize_idna_hostname(raw: str) -> Optional[str]:
    """Convert Unicode/fullwidth hostnames to ASCII punycode (catches spoofing like １２７.０.０.１)."""
    try:
        ascii_host = raw.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    return ascii_host


def classify_hostname(raw_hostname: str) -> HostnameClassification:
    """Check whether a hostname is safe to resolve and fetch publicly."""
    if not isinstance(raw_hostname, str) or not raw_hostname:
        return HostnameClassification(
            blocked=True,
            reason="empty_hostname",
            is_ip_literal=False,
            normalized_hostname="",
        )

    if _BAD_HOST_CHARS_RE.search(raw_hostname):
        return HostnameClassification(
            blocked=True,
            reason="invalid_hostname_chars",
            is_ip_literal=False,
            normalized_hostname=raw_hostname,
        )

    unwrapped = raw_hostname.strip()
    if unwrapped.startswith("[") and unwrapped.endswith("]"):
        unwrapped = unwrapped[1:-1]

    if "%" in unwrapped:
        return HostnameClassification(
            blocked=True,
            reason="ipv6_zone_id",
            is_ip_literal=True,
            normalized_hostname=unwrapped.lower(),
        )

    # Reject raw IPv6 before IDNA encoding (colons fail IDNA).
    if ":" in unwrapped:
        ip_info = classify_ip(unwrapped)
        return HostnameClassification(
            blocked=ip_info.blocked,
            reason=ip_info.reason,
            is_ip_literal=True,
            normalized_hostname=ip_info.ip,
            ip_classification=ip_info,
        )

    # IDNA-normalize Unicode/fullwidth tricks (e.g. "１２７。０。０。１" -> "127.0.0.1", "ⓛⓞⓒⓐⓛⓗⓞⓢⓣ" -> "localhost").
    ascii_host = _normalize_idna_hostname(unwrapped)
    if ascii_host is None:
        return HostnameClassification(
            blocked=True,
            reason="invalid_idna_hostname",
            is_ip_literal=False,
            normalized_hostname=unwrapped,
        )

    # Strip trailing dots (e.g. "localhost." or "metadata.google.internal.").
    normalized = ascii_host.rstrip(".")
    if not normalized:
        return HostnameClassification(
            blocked=True,
            reason="empty_hostname",
            is_ip_literal=False,
            normalized_hostname="",
        )

    # Also reject malformed double trailing dots or leading dots.
    if normalized.startswith(".") or ".." in normalized:
        return HostnameClassification(
            blocked=True,
            reason="invalid_dns_label",
            is_ip_literal=False,
            normalized_hostname=normalized,
        )

    # Check IPv4 literals (standard and obfuscated octal/hex/decimal/shortened).
    v4 = parse_ipv4_any(normalized)
    if v4 is not None:
        ip_info = _classify_ipv4_obj(v4.address)
        if v4.non_standard:
            reason = ip_info.reason if ip_info.blocked else "non_standard_ipv4_notation"
            return HostnameClassification(
                blocked=True,
                reason=reason,
                is_ip_literal=True,
                normalized_hostname=v4.canonical,
                ip_classification=ip_info,
            )
        return HostnameClassification(
            blocked=ip_info.blocked,
            reason=ip_info.reason,
            is_ip_literal=True,
            normalized_hostname=v4.canonical,
            ip_classification=ip_info,
        )

    if normalized in BLOCKED_HOSTNAMES:
        is_meta = "metadata" in normalized or normalized == "instance-data"
        return HostnameClassification(
            blocked=True,
            reason="cloud_metadata_hostname" if is_meta else "blocked_hostname",
            is_ip_literal=False,
            normalized_hostname=normalized,
        )

    for suffix in BLOCKED_HOSTNAME_SUFFIXES:
        if normalized.endswith(suffix):
            is_meta = suffix == ".internal" and "metadata" in normalized
            return HostnameClassification(
                blocked=True,
                reason="cloud_metadata_hostname" if is_meta else "internal_hostname_suffix",
                is_ip_literal=False,
                normalized_hostname=normalized,
            )

    if len(normalized) > 253:
        return HostnameClassification(
            blocked=True,
            reason="hostname_too_long",
            is_ip_literal=False,
            normalized_hostname=normalized,
        )

    if "." not in normalized:
        return HostnameClassification(
            blocked=True,
            reason="single_label_hostname",
            is_ip_literal=False,
            normalized_hostname=normalized,
        )

    labels = normalized.split(".")
    for label in labels:
        if not label or len(label) > 63 or not _DNS_LABEL_RE.match(label):
            return HostnameClassification(
                blocked=True,
                reason="invalid_dns_label",
                is_ip_literal=False,
                normalized_hostname=normalized,
            )

    if labels[-1].isdigit():
        return HostnameClassification(
            blocked=True,
            reason="numeric_tld_not_allowed",
            is_ip_literal=False,
            normalized_hostname=normalized,
        )

    return HostnameClassification(
        blocked=False,
        reason="allowed_hostname",
        is_ip_literal=False,
        normalized_hostname=normalized,
    )
