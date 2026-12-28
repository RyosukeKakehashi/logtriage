"""Unit tests for the regex log parser and AI triage output schemas."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.schemas.log import SourceType
from app.schemas.triage import Severity, TriageOutput
from app.services.parser import parse_log

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


class TestSshdParser:
    """Tests for OpenSSH daemon (sshd) log parsing."""

    def test_failed_password_invalid_user(self) -> None:
        line = (
            "Dec 26 09:10:01 bastion-01 sshd[10412]: "
            "Failed password for invalid user admin from 203.0.113.42 port 54321 ssh2"
        )
        parsed = parse_log(line, reference_year=2026)

        assert parsed.source_type == SourceType.SSHD
        assert parsed.src_ip == "203.0.113.42"
        assert parsed.dest_port == 22
        assert parsed.event_action == "failed_password"
        assert parsed.log_timestamp == datetime(2026, 12, 26, 9, 10, 1, tzinfo=UTC)

    def test_failed_password_root(self) -> None:
        line = (
            "Jan  5 08:01:02 web-01 sshd[2201]: "
            "Failed password for root from 198.51.100.10 port 49152 ssh2"
        )
        parsed = parse_log(line, reference_year=2026)

        assert parsed.source_type == SourceType.SSHD
        assert parsed.src_ip == "198.51.100.10"
        assert parsed.dest_port == 22
        assert parsed.event_action == "failed_password"
        assert parsed.log_timestamp == datetime(2026, 1, 5, 8, 1, 2, tzinfo=UTC)

    def test_accepted_publickey(self) -> None:
        line = (
            "Dec 26 09:12:30 bastion-01 sshd[10455]: "
            "Accepted publickey for deploy from 192.0.2.15 port 51234 ssh2: ED25519 SHA256:abc"
        )
        parsed = parse_log(line, reference_year=2026)

        assert parsed.source_type == SourceType.SSHD
        assert parsed.src_ip == "192.0.2.15"
        assert parsed.dest_port == 22
        assert parsed.event_action == "accepted_publickey"

    def test_sshd_session_iso_timestamp_and_ipv6(self) -> None:
        line = (
            "2026-12-26T09:15:00+09:00 bastion-01 sshd-session[10501]: "
            "Accepted password for ops from 2001:db8:0010::25 port 44120 ssh2"
        )
        parsed = parse_log(line)

        assert parsed.source_type == SourceType.SSHD
        assert parsed.src_ip == "2001:db8:10::25"
        assert parsed.dest_port == 22
        assert parsed.event_action == "accepted_password"
        assert parsed.log_timestamp == datetime(2026, 12, 26, 0, 15, 0, tzinfo=UTC)

    def test_explicit_destination_port(self) -> None:
        line = (
            "Dec 26 09:17:02 bastion-01 sshd[10522]: "
            'Connection from 192.0.2.20 port 50112 on 10.0.0.5 port 2222 rdomain ""'
        )
        parsed = parse_log(line, reference_year=2026)

        assert parsed.source_type == SourceType.SSHD
        assert parsed.src_ip == "192.0.2.20"
        assert parsed.dest_port == 2222
        assert parsed.event_action == "connection"

    def test_all_sample_sshd_logs(self) -> None:
        lines = (SAMPLES_DIR / "sshd.log").read_text(encoding="utf-8").splitlines()
        assert lines

        for line in lines:
            parsed = parse_log(line, reference_year=2026)
            assert parsed.source_type == SourceType.SSHD
            assert parsed.src_ip is not None
            assert parsed.dest_port is not None
            assert parsed.event_action != "unknown"
            assert parsed.log_timestamp is not None


class TestNftablesParser:
    """Tests for Linux kernel nftables/netfilter log parsing."""

    def test_drop_tcp_ipv4(self) -> None:
        line = (
            "Dec 26 09:20:01 fw-01 kernel: [14820.112004] [nft-drop] "
            "IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=49821 DPT=22 SYN"
        )
        parsed = parse_log(line, reference_year=2026)

        assert parsed.source_type == SourceType.NFTABLES
        assert parsed.src_ip == "203.0.113.55"
        assert parsed.dest_port == 22
        assert parsed.event_action == "dropped"
        assert parsed.log_timestamp == datetime(2026, 12, 26, 9, 20, 1, tzinfo=UTC)

    def test_drop_tcp_ipv6_with_iso_timestamp(self) -> None:
        line = (
            "2026-12-26T09:21:15+09:00 fw-01 kernel: [14894.501000] NFT_DROP "
            "IN=ens3 OUT= SRC=2001:db8:dead:beef::99 DST=2001:db8::1 PROTO=TCP SPT=55123 DPT=8080"
        )
        parsed = parse_log(line)

        assert parsed.source_type == SourceType.NFTABLES
        assert parsed.src_ip == "2001:db8:dead:beef::99"
        assert parsed.dest_port == 8080
        assert parsed.event_action == "dropped"
        assert parsed.log_timestamp == datetime(2026, 12, 26, 0, 21, 15, tzinfo=UTC)

    def test_reject_and_accept_actions(self) -> None:
        reject_line = (
            "Dec 26 09:22:10 fw-01 kernel: [nft-reject] "
            "IN=eth0 OUT= SRC=198.51.100.44 DST=10.0.0.5 PROTO=UDP SPT=53122 DPT=53"
        )
        accept_line = (
            "Dec 26 09:23:05 fw-01 kernel: [nft-accept] "
            "IN=eth0 OUT= SRC=192.0.2.10 DST=10.0.0.5 PROTO=TCP SPT=40120 DPT=443 SYN"
        )

        rejected = parse_log(reject_line, reference_year=2026)
        accepted = parse_log(accept_line, reference_year=2026)

        assert rejected.event_action == "rejected"
        assert rejected.dest_port == 53
        assert accepted.event_action == "accepted"
        assert accepted.dest_port == 443

    def test_icmp_without_dest_port(self) -> None:
        line = (
            "Dec 26 09:24:00 fw-01 kernel: [nft-drop] "
            "IN=eth0 OUT= SRC=198.51.100.90 DST=10.0.0.5 LEN=84 PROTO=ICMP TYPE=8 CODE=0"
        )
        parsed = parse_log(line, reference_year=2026)

        assert parsed.source_type == SourceType.NFTABLES
        assert parsed.src_ip == "198.51.100.90"
        assert parsed.dest_port is None
        assert parsed.event_action == "dropped"

    def test_all_sample_nftables_logs(self) -> None:
        lines = (SAMPLES_DIR / "nftables.log").read_text(encoding="utf-8").splitlines()
        assert lines

        for line in lines:
            parsed = parse_log(line, reference_year=2026)
            assert parsed.source_type == SourceType.NFTABLES
            assert parsed.src_ip is not None
            assert parsed.event_action in {"dropped", "rejected", "accepted"}
            assert parsed.log_timestamp is not None


class TestFallbackAndSchemas:
    """Tests for unknown log fallback and Day 2 triage output schema validation."""

    def test_unknown_log_fallback(self) -> None:
        line = "Some unstructured application warning without firewall or sshd context"
        parsed = parse_log(line)

        assert parsed.source_type == SourceType.UNKNOWN
        assert parsed.src_ip is None
        assert parsed.dest_port is None
        assert parsed.event_action == "unknown"
        assert parsed.log_timestamp is None

    def test_unknown_syslog_keeps_timestamp(self) -> None:
        line = "Dec 26 10:00:00 app-01 cron[999]: (root) CMD (/usr/local/bin/backup.sh)"
        parsed = parse_log(line, reference_year=2026)

        assert parsed.source_type == SourceType.UNKNOWN
        assert parsed.event_action == "unknown"
        assert parsed.log_timestamp == datetime(2026, 12, 26, 10, 0, 0, tzinfo=UTC)

    def test_triage_output_schema_validation(self) -> None:
        output = TriageOutput(
            severity=Severity.HIGH,
            attack_type="ssh_brute_force",
            summary="Repeated failed SSH password logins from 203.0.113.42.",
            recommended_action="nft add rule inet filter input ip saddr 203.0.113.42 drop",
            confidence_score=0.92,
        )
        assert output.severity == Severity.HIGH
        assert output.confidence_score == pytest.approx(0.92)

        with pytest.raises(ValidationError):
            TriageOutput(
                severity=Severity.HIGH,
                attack_type="ssh_brute_force",
                summary="Invalid score test",
                recommended_action="Investigate",
                confidence_score=1.5,
            )
