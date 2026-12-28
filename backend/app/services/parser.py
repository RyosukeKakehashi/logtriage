"""Regex-based parsers for Linux security logs (sshd and nftables)."""

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from app.schemas.log import SourceType

DEFAULT_SSH_PORT = 22

# Matches ISO 8601 / RFC 3339 timestamps at the start of a log line.
_ISO_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
)

# Matches traditional BSD syslog timestamps (e.g., "Dec 26 10:15:30" or "Jan  5 08:01:02").
_BSD_TS_RE = re.compile(
    r"^(?P<ts>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
)

# Matches sshd and OpenSSH 9.8+ sshd-session syslog lines.
_SSHD_LINE_RE = re.compile(r"\bsshd(?:-session)?(?:\[\d+\])?:\s*(?P<message>.+)$")

# Ordered sshd message patterns paired with their normalized event action names.
_SSHD_ACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "failed_password",
        re.compile(
            r"^Failed password for (?:invalid user )?\S+ "
            r"from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "accepted_publickey",
        re.compile(
            r"^Accepted publickey for \S+ from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "accepted_password",
        re.compile(
            r"^Accepted password for \S+ from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "failed_publickey",
        re.compile(
            r"^Failed publickey for (?:invalid user )?\S+ "
            r"from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "invalid_user",
        re.compile(
            r"^Invalid user \S* from (?P<src_ip>\S+)(?: port (?P<src_port>\d+))?"
        ),
    ),
    (
        "max_auth_attempts",
        re.compile(
            r"^error: maximum authentication attempts exceeded for (?:invalid user )?\S+ "
            r"from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "connection_closed",
        re.compile(
            r"^Connection closed by (?:(?:authenticating|invalid) user \S+ )?"
            r"(?P<src_ip>\S+)(?: port (?P<src_port>\d+))?"
        ),
    ),
    (
        "disconnected",
        re.compile(
            r"^Disconnected from (?:(?:authenticating|invalid) user \S+ )?"
            r"(?P<src_ip>\S+)(?: port (?P<src_port>\d+))?"
        ),
    ),
    (
        "no_identification",
        re.compile(
            r"^Did not receive identification string from (?P<src_ip>\S+)"
            r"(?: port (?P<src_port>\d+))?"
        ),
    ),
    (
        "connection",
        re.compile(
            r"^Connection from (?P<src_ip>\S+) port (?P<src_port>\d+) "
            r"on \S+ port (?P<dest_port>\d+)"
        ),
    ),
)

_SSHD_GENERIC_FROM_RE = re.compile(r"\bfrom\s+(?P<src_ip>\S+)(?:\s+port\s+(?P<src_port>\d+))?")
_SSHD_DEST_PORT_RE = re.compile(r"\bon\s+\S+\s+port\s+(?P<dest_port>\d+)\b")

# Matches Linux kernel netfilter / nftables key-value fields.
_NFT_MARKER_RE = re.compile(r"(?P<prefix>.*?)\bIN=\S*\b.*\bSRC=(?P<src_ip>\S+)\b")
_NFT_DPT_RE = re.compile(r"\bDPT=(?P<dest_port>\d+)\b")


@dataclass(frozen=True, slots=True)
class ParsedLog:
    """Structured fields extracted from a raw log line."""

    source_type: SourceType
    src_ip: str | None
    dest_port: int | None
    event_action: str
    log_timestamp: datetime | None


def _normalize_ip(candidate: str | None) -> str | None:
    """Validate and normalize an IPv4 or IPv6 address string."""
    if not candidate:
        return None
    cleaned = candidate.strip("[](),;")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _normalize_port(candidate: str | None) -> int | None:
    """Validate and convert a TCP/UDP port number string to an integer."""
    if not candidate:
        return None
    try:
        port = int(candidate)
    except ValueError:
        return None
    if 0 <= port <= 65535:
        return port
    return None


def extract_timestamp(raw_log: str, *, reference_year: int | None = None) -> datetime | None:
    """Extract a leading ISO 8601 or BSD syslog timestamp normalized to UTC."""
    stripped = raw_log.strip()

    iso_match = _ISO_TS_RE.match(stripped)
    if iso_match:
        ts_str = iso_match.group("ts")
        try:
            dt = datetime.fromisoformat(ts_str)
        except ValueError:
            return None
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)

    bsd_match = _BSD_TS_RE.match(stripped)
    if bsd_match:
        year = reference_year if reference_year is not None else datetime.now(UTC).year
        # Collapse double spaces in single-digit days (e.g., "Jan  5 08:01:02").
        normalized = " ".join(bsd_match.group("ts").split())
        try:
            return datetime.strptime(f"{year} {normalized}", "%Y %b %d %H:%M:%S").replace(
                tzinfo=UTC
            )
        except ValueError:
            return None

    return None


def parse_sshd_log(raw_log: str, log_timestamp: datetime | None) -> ParsedLog | None:
    """Parse an OpenSSH daemon (sshd) log line."""
    line_match = _SSHD_LINE_RE.search(raw_log)
    if not line_match:
        return None

    message = line_match.group("message").strip()
    event_action = "unknown"
    src_ip: str | None = None
    dest_port: int | None = None

    for action_name, pattern in _SSHD_ACTION_PATTERNS:
        match = pattern.search(message)
        if match:
            event_action = action_name
            src_ip = _normalize_ip(match.groupdict().get("src_ip"))
            dest_port = _normalize_port(match.groupdict().get("dest_port"))
            break
    else:
        generic_match = _SSHD_GENERIC_FROM_RE.search(message)
        if generic_match:
            src_ip = _normalize_ip(generic_match.group("src_ip"))

    # Check for an explicit local destination port (e.g., "on 10.0.0.5 port 2222").
    if dest_port is None:
        dest_port_match = _SSHD_DEST_PORT_RE.search(message)
        if dest_port_match:
            dest_port = _normalize_port(dest_port_match.group("dest_port"))

    # In sshd logs, "from <ip> port <n>" is the client's ephemeral source port;
    # default dest_port to the standard SSH port 22 when no local port is logged.
    if dest_port is None:
        dest_port = DEFAULT_SSH_PORT

    return ParsedLog(
        source_type=SourceType.SSHD,
        src_ip=src_ip,
        dest_port=dest_port,
        event_action=event_action,
        log_timestamp=log_timestamp,
    )


def _infer_nftables_action(prefix: str) -> str:
    """Infer the firewall verdict action from the nftables log prefix."""
    lowered = prefix.lower()
    if "drop" in lowered:
        return "dropped"
    if "reject" in lowered:
        return "rejected"
    if "accept" in lowered or "allow" in lowered:
        return "accepted"
    return "logged"


def parse_nftables_log(raw_log: str, log_timestamp: datetime | None) -> ParsedLog | None:
    """Parse a Linux kernel nftables/netfilter log line."""
    match = _NFT_MARKER_RE.search(raw_log)
    if not match:
        return None

    src_ip = _normalize_ip(match.group("src_ip"))
    dpt_match = _NFT_DPT_RE.search(raw_log)
    dest_port = _normalize_port(dpt_match.group("dest_port")) if dpt_match else None
    event_action = _infer_nftables_action(match.group("prefix"))

    return ParsedLog(
        source_type=SourceType.NFTABLES,
        src_ip=src_ip,
        dest_port=dest_port,
        event_action=event_action,
        log_timestamp=log_timestamp,
    )


type _LogParserFn = Callable[[str, datetime | None], ParsedLog | None]

# Ordered registry of source-specific log parsers.
_PARSERS: tuple[_LogParserFn, ...] = (
    parse_sshd_log,
    parse_nftables_log,
)


def parse_log(raw_log: str, *, reference_year: int | None = None) -> ParsedLog:
    """Parse a raw log line into structured fields with fallback to unknown."""
    log_timestamp = extract_timestamp(raw_log, reference_year=reference_year)

    for parser in _PARSERS:
        parsed = parser(raw_log, log_timestamp)
        if parsed is not None:
            return parsed

    return ParsedLog(
        source_type=SourceType.UNKNOWN,
        src_ip=None,
        dest_port=None,
        event_action="unknown",
        log_timestamp=log_timestamp,
    )
