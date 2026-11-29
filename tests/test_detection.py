"""Tests for stateful authentication detection rules."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from itertools import count
from pathlib import Path

from logsentry.detection import (
    AlertSeverity,
    DetectionEngine,
    DetectionSettings,
)
from logsentry.events import EventType, NormalizedEvent

START = datetime(2026, 1, 1, 12, 0, 0)
EVENT_IDS = count()


def event(
    timestamp: datetime,
    *,
    source_ip: str | None = "203.0.113.10",
    username: str | None = "alice",
    event_type: EventType = EventType.AUTHENTICATION_FAILURE,
) -> NormalizedEvent:
    """Build a unique synthetic normalized event for a test."""
    event_id = next(EVENT_IDS)
    return NormalizedEvent(
        timestamp=timestamp,
        hostname="synthetic-host",
        service="sshd",
        process_id=1000 + event_id,
        event_type=event_type,
        username=username,
        source_ip=ip_address(source_ip) if source_ip is not None else None,
        source_port=50000 + event_id % 10000,
        raw_line=f"synthetic event {event_id}",
        source_file=Path("synthetic_auth.log"),
        authentication_method=(
            "password"
            if event_type
            in {
                EventType.AUTHENTICATION_FAILURE,
                EventType.AUTHENTICATION_SUCCESS,
            }
            else None
        ),
    )


def settings(**overrides: int) -> DetectionSettings:
    """Create short, deterministic test windows and thresholds."""
    values = {
        "brute_force_threshold": 3,
        "brute_force_window_seconds": 60,
        "password_spray_min_failures": 4,
        "password_spray_min_usernames": 3,
        "password_spray_window_seconds": 60,
        "repeated_failure_threshold": 3,
        "repeated_failure_window_seconds": 60,
        "success_after_failures_threshold": 3,
        "success_after_failures_window_seconds": 60,
        "invalid_user_enumeration_min_usernames": 3,
        "invalid_user_enumeration_window_seconds": 60,
        "alert_cooldown_seconds": 300,
        "max_state_age_seconds": 120,
    }
    values.update(overrides)
    return replace(DetectionSettings(), **values)


def alerts_for(alerts, rule_id: str):
    """Select alerts from one rule for concise assertions."""
    return [alert for alert in alerts if alert.rule_id == rule_id]


def test_brute_force_threshold_emits_structured_high_alert() -> None:
    """Emit at the threshold with bounded supporting references."""
    engine = DetectionEngine(settings(max_event_references=2))
    emitted = []
    for offset in range(3):
        emitted.extend(
            engine.process(event(START + timedelta(seconds=offset), username=None))
        )

    brute_force = alerts_for(emitted, "auth.brute_force")
    assert len(brute_force) == 1
    alert = brute_force[0]
    assert alert.severity is AlertSeverity.HIGH
    assert alert.event_count == 3
    assert len(alert.supporting_event_refs) == 2
    assert alert.source_ip == ip_address("203.0.113.10")
    assert alert.username is None
    assert alert.first_seen == START
    assert alert.last_seen == START + timedelta(seconds=2)
    assert alert.alert_id


def test_brute_force_window_is_inclusive_at_lower_boundary() -> None:
    """Include a failure exactly one configured window before the current one."""
    engine = DetectionEngine(settings())
    alerts = []
    timestamps = (START, START + timedelta(seconds=1), START + timedelta(seconds=60))
    for timestamp in timestamps:
        alerts.extend(engine.process(event(timestamp, username=None)))

    assert len(alerts_for(alerts, "auth.brute_force")) == 1


def test_brute_force_ignores_events_just_outside_window() -> None:
    """Do not combine failures separated by more than the configured window."""
    engine = DetectionEngine(settings())
    alerts = []
    timestamps = (START, START + timedelta(seconds=1), START + timedelta(seconds=62))
    for timestamp in timestamps:
        alerts.extend(engine.process(event(timestamp, username=None)))

    assert alerts_for(alerts, "auth.brute_force") == []


def test_failures_from_different_ips_do_not_combine() -> None:
    """Keep independent sources in separate rolling histories."""
    engine = DetectionEngine(settings())
    alerts = []
    for source_ip in ("203.0.113.10", "203.0.113.11"):
        for offset in range(2):
            alerts.extend(
                engine.process(
                    event(
                        START + timedelta(seconds=offset),
                        source_ip=source_ip,
                        username=None,
                    )
                )
            )

    assert alerts_for(alerts, "auth.brute_force") == []
    assert engine.tracked_source_count == 2


def test_password_spray_requires_failure_and_username_thresholds() -> None:
    """Require both enough failures and enough distinct known usernames."""
    engine = DetectionEngine(settings())
    emitted = []
    for offset, username in enumerate(("alice", "bob", "carol")):
        emitted.extend(
            engine.process(event(START + timedelta(seconds=offset), username=username))
        )
    assert alerts_for(emitted, "auth.password_spray") == []

    emitted.extend(
        engine.process(event(START + timedelta(seconds=3), username="alice"))
    )
    spray = alerts_for(emitted, "auth.password_spray")
    assert len(spray) == 1
    assert spray[0].severity is AlertSeverity.CRITICAL
    assert spray[0].event_count == 4
    assert spray[0].username is None


def test_password_spray_does_not_count_repeated_same_username() -> None:
    """Repeated failures for one account do not meet the spray rule."""
    engine = DetectionEngine(settings())
    emitted = []
    for offset in range(5):
        emitted.extend(
            engine.process(event(START + timedelta(seconds=offset), username="alice"))
        )

    assert alerts_for(emitted, "auth.password_spray") == []


def test_repeated_failures_are_scoped_to_one_username() -> None:
    """Detect repeated targeting without mixing accounts or source IPs."""
    engine = DetectionEngine(settings(brute_force_threshold=20))
    emitted = []
    for offset, username in enumerate(("alice", "bob", "alice", "alice")):
        emitted.extend(
            engine.process(event(START + timedelta(seconds=offset), username=username))
        )

    targeted = alerts_for(emitted, "auth.repeated_failures")
    assert len(targeted) == 1
    assert targeted[0].username == "alice"
    assert targeted[0].severity is AlertSeverity.MEDIUM
    assert targeted[0].event_count == 3


def test_success_after_failures_requires_compatible_username_when_available() -> None:
    """Correlate success with prior failures for the same known username."""
    engine = DetectionEngine(
        settings(brute_force_threshold=20, repeated_failure_threshold=20)
    )
    for offset in range(3):
        assert (
            engine.process(event(START + timedelta(seconds=offset), username="alice"))
            == []
        )

    wrong_user = event(
        START + timedelta(seconds=3),
        username="bob",
        event_type=EventType.AUTHENTICATION_SUCCESS,
    )
    assert alerts_for(engine.process(wrong_user), "auth.success_after_failures") == []

    success = event(
        START + timedelta(seconds=4),
        username="alice",
        event_type=EventType.AUTHENTICATION_SUCCESS,
    )
    correlated = alerts_for(engine.process(success), "auth.success_after_failures")
    assert len(correlated) == 1
    assert correlated[0].username == "alice"
    assert correlated[0].severity is AlertSeverity.CRITICAL
    assert correlated[0].event_count == 4


def test_missing_ip_is_not_inferred_and_missing_user_stays_optional() -> None:
    """Require source IPs, while allowing IP-only rules for unknown usernames."""
    engine = DetectionEngine(settings())
    for offset in range(5):
        assert (
            engine.process(
                event(
                    START + timedelta(seconds=offset),
                    source_ip=None,
                    username="alice",
                )
            )
            == []
        )
    assert engine.tracked_source_count == 0

    emitted = []
    for offset in range(3):
        emitted.extend(
            engine.process(
                event(
                    START + timedelta(seconds=offset),
                    username=None,
                )
            )
        )
    assert len(alerts_for(emitted, "auth.brute_force")) == 1
    assert alerts_for(emitted, "auth.repeated_failures") == []
    assert alerts_for(emitted, "auth.password_spray") == []


def test_success_correlation_uses_ip_when_username_is_missing() -> None:
    """Correlate by source IP without assigning an absent username."""
    engine = DetectionEngine(
        settings(brute_force_threshold=20, repeated_failure_threshold=20)
    )
    for offset in range(3):
        engine.process(event(START + timedelta(seconds=offset), username=None))

    success = event(
        START + timedelta(seconds=4),
        username="alice",
        event_type=EventType.AUTHENTICATION_SUCCESS,
    )
    correlated = alerts_for(engine.process(success), "auth.success_after_failures")
    assert len(correlated) == 1
    assert correlated[0].username == "alice"


def test_invalid_user_enumeration_uses_distinct_invalid_user_events() -> None:
    """Detect enumeration only from parsed invalid-user entries with usernames."""
    engine = DetectionEngine(settings(brute_force_threshold=20))
    emitted = []
    for offset, username in enumerate(("alice", "bob", "carol")):
        emitted.extend(
            engine.process(
                event(
                    START + timedelta(seconds=offset),
                    username=username,
                    event_type=EventType.INVALID_USER,
                )
            )
        )

    enumeration = alerts_for(emitted, "auth.invalid_user_enumeration")
    assert len(enumeration) == 1
    assert enumeration[0].severity is AlertSeverity.MEDIUM
    assert enumeration[0].event_count == 3


def test_duplicate_events_do_not_increment_detection_counts() -> None:
    """Ignore a repeated normalized record within the retained state window."""
    engine = DetectionEngine(settings())
    first = event(START, username=None)
    second = event(START + timedelta(seconds=1), username=None)

    engine.process(first)
    engine.process(second)
    assert engine.process(second) == []
    assert engine.tracked_event_count == 2
    assert alerts_for(
        engine.process(event(START + timedelta(seconds=2), username=None)),
        "auth.brute_force",
    )


def test_cooldown_suppresses_repeats_until_exact_expiry() -> None:
    """Suppress the same ongoing rule alert, then allow it at cooldown expiry."""
    engine = DetectionEngine(settings(alert_cooldown_seconds=10))
    initial = []
    for offset in range(3):
        initial.extend(
            engine.process(event(START + timedelta(seconds=offset), username=None))
        )
    assert len(alerts_for(initial, "auth.brute_force")) == 1

    suppressed = engine.process(event(START + timedelta(seconds=11), username=None))
    assert alerts_for(suppressed, "auth.brute_force") == []
    assert engine.suppressed_alert_count > 0

    expired = engine.process(event(START + timedelta(seconds=12), username=None))
    assert len(alerts_for(expired, "auth.brute_force")) == 1


def test_late_event_recalculates_latest_window_and_alert_times() -> None:
    """Insert out-of-order failures safely and evaluate the watermark window."""
    engine = DetectionEngine(settings())
    engine.process(event(START, username=None))
    engine.process(event(START + timedelta(seconds=10), username=None))

    emitted = engine.process(event(START + timedelta(seconds=5), username=None))

    brute_force = alerts_for(emitted, "auth.brute_force")
    assert len(brute_force) == 1
    assert brute_force[0].first_seen == START
    assert brute_force[0].last_seen == START + timedelta(seconds=10)


def test_late_failure_correlates_with_previously_seen_success() -> None:
    """Create a retrospective correlation when failures arrive out of order."""
    engine = DetectionEngine(
        settings(brute_force_threshold=20, repeated_failure_threshold=20)
    )
    engine.process(
        event(
            START + timedelta(seconds=4),
            username="alice",
            event_type=EventType.AUTHENTICATION_SUCCESS,
        )
    )
    engine.process(event(START, username="alice"))
    engine.process(event(START + timedelta(seconds=1), username="alice"))

    emitted = engine.process(event(START + timedelta(seconds=2), username="alice"))

    correlations = alerts_for(emitted, "auth.success_after_failures")
    assert len(correlations) == 1
    assert correlations[0].last_seen == START + timedelta(seconds=4)


def test_aware_timestamps_normalize_to_utc_and_do_not_mix_with_naive() -> None:
    """Use UTC for aware inputs and isolate naive local-wall timestamps."""
    aware_settings = settings(brute_force_threshold=2, repeated_failure_threshold=20)
    engine = DetectionEngine(aware_settings)
    offset = timezone(timedelta(hours=2))
    aware_one = event(START.replace(tzinfo=offset), username=None)

    assert engine.process(event(START, username=None)) == []
    assert engine.process(aware_one) == []
    emitted = engine.process(
        event(
            (START + timedelta(seconds=1)).replace(tzinfo=offset),
            username=None,
        )
    )

    brute_force = alerts_for(emitted, "auth.brute_force")
    assert len(brute_force) == 1
    assert brute_force[0].first_seen.tzinfo is timezone.utc
    assert brute_force[0].first_seen.hour == 10


def test_expiry_and_per_source_memory_limits() -> None:
    """Expire old histories and enforce configured source/event caps."""
    engine = DetectionEngine(
        settings(
            max_state_age_seconds=60,
            brute_force_threshold=100,
            repeated_failure_threshold=100,
            max_tracked_sources=2,
            max_events_per_source=2,
        )
    )
    engine.process(event(START, username=None))
    engine.process(
        event(
            START + timedelta(seconds=61),
            source_ip="203.0.113.11",
            username=None,
        )
    )
    assert engine.tracked_source_count == 1
    assert engine.tracked_event_count == 1

    engine.process(
        event(
            START + timedelta(seconds=62),
            source_ip="203.0.113.11",
            username=None,
        )
    )
    engine.process(
        event(
            START + timedelta(seconds=63),
            source_ip="203.0.113.11",
            username=None,
        )
    )
    assert engine.tracked_event_count == 2

    engine.process(
        event(
            START + timedelta(seconds=64),
            source_ip="203.0.113.12",
            username=None,
        )
    )
    engine.process(
        event(
            START + timedelta(seconds=65),
            source_ip="203.0.113.13",
            username=None,
        )
    )
    assert engine.tracked_source_count == 2


def test_suppression_map_has_a_per_source_cap() -> None:
    """Bound username-specific suppression keys even for high-cardinality input."""
    engine = DetectionEngine(
        settings(
            brute_force_threshold=100,
            repeated_failure_threshold=1,
            max_suppression_keys_per_source=1,
        )
    )
    emitted = []
    for offset, username in enumerate(("alice", "bob", "carol")):
        emitted.extend(
            engine.process(event(START + timedelta(seconds=offset), username=username))
        )

    assert len(alerts_for(emitted, "auth.repeated_failures")) == 1
    assert engine.suppressed_alert_count >= 2


def test_suppression_keys_expire_and_allow_new_user_alerts() -> None:
    """Release cooldown keys after their expiry so a new account can alert."""
    engine = DetectionEngine(
        settings(
            repeated_failure_threshold=1,
            alert_cooldown_seconds=10,
            max_state_age_seconds=60,
            max_suppression_keys_per_source=1,
        )
    )
    first = engine.process(event(START, username="alice"))
    assert len(alerts_for(first, "auth.repeated_failures")) == 1

    next_user = engine.process(event(START + timedelta(seconds=61), username="bob"))

    assert len(alerts_for(next_user, "auth.repeated_failures")) == 1
