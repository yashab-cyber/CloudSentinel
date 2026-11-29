"""Unit tests for threat intelligence IOC matching, expiration, feed parsing, and FP suppression."""

from __future__ import annotations

from datetime import timedelta

from app.db.base import utcnow
from app.db.models import ThreatIndicator
from app.engines.threat_intel.engine import ThreatIntelEngine


def test_ioc_matching_expiration_and_false_positive():
    now = utcnow()
    indicators = [
        ThreatIndicator(
            indicator_type="ip",
            indicator_value="198.51.100.99",
            source_name="AbuseFeed",
            confidence=0.9,
            severity="high",
            expires_at=now + timedelta(days=5),
            is_false_positive=False,
        ),
        ThreatIndicator(
            indicator_type="cidr",
            indicator_value="203.0.113.0/24",
            source_name="BotnetCIDR",
            confidence=0.85,
            severity="critical",
            expires_at=now + timedelta(days=5),
            is_false_positive=False,
        ),
        ThreatIndicator(
            indicator_type="ip",
            indicator_value="192.0.2.10",
            source_name="ExpiredFeed",
            confidence=0.8,
            severity="high",
            expires_at=now - timedelta(days=1),
            is_false_positive=False,
        ),
        ThreatIndicator(
            indicator_type="ip",
            indicator_value="192.0.2.20",
            source_name="SuppressedFeed",
            confidence=0.8,
            severity="high",
            expires_at=now + timedelta(days=5),
            is_false_positive=True,
        ),
    ]

    hit_cidr = ThreatIntelEngine.match_event({"source_ip": "203.0.113.42"}, indicators)
    assert len(hit_cidr) == 1
    assert hit_cidr[0]["source_name"] == "BotnetCIDR"

    hit_expired = ThreatIntelEngine.match_event({"source_ip": "192.0.2.10"}, indicators)
    assert hit_expired == []

    hit_fp = ThreatIntelEngine.match_event({"source_ip": "192.0.2.20"}, indicators)
    assert hit_fp == []


def test_stix_and_csv_feed_parsers():
    stix = '{"objects":[{"type":"indicator","pattern":"[ipv4-addr:value = \'198.51.100.55\']","confidence":90,"name":"C2 Node"}]}'
    parsed_stix = ThreatIntelEngine._parse_feed_payload("stix_json", stix, "STIX-Test")
    assert len(parsed_stix) == 1
    assert parsed_stix[0]["indicator_type"] == "ip"
    assert parsed_stix[0]["indicator_value"] == "198.51.100.55"

    csv_body = "type,value,severity,confidence\ndomain,evil-exfil.example,critical,0.95\n"
    parsed_csv = ThreatIntelEngine._parse_feed_payload("csv", csv_body, "CSV-Test")
    assert parsed_csv[0]["indicator_type"] == "domain"
    assert parsed_csv[0]["indicator_value"] == "evil-exfil.example"
