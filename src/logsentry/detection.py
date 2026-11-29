"""Stateful detection rules over normalized authentication events."""

from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from hashlib import sha256
import json
from ipaddress import IPv4Address, IPv6Address
from uuid import uuid4

from logsentry.events import EventType, NormalizedEvent

_FAILURE_TYPES = {
    EventType.AUTHENTICATION_FAILURE,
    EventType.PAM_AUTHENTICATION_FAILURE,
}
_DETECTION_TYPES = _FAILURE_TYPES | {
    EventType.AUTHENTICATION_SUCCESS,
    EventType.INVALID_USER,
}


class AlertSeverity(StrEnum):
    """Severity levels assigned to detection alerts."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class DetectionSettings:
    """Thresholds, time windows, suppression, and memory bounds for detection."""

    brute_force_threshold: int = 5
    brute_force_window_seconds: int = 300
    password_spray_min_failures: int = 10
    password_spray_min_usernames: int = 5
    password_spray_window_seconds: int = 600
    repeated_failure_threshold: int = 3
    repeated_failure_window_seconds: int = 600
    success_after_failures_threshold: int = 5
    success_after_failures_window_seconds: int = 900
    invalid_user_enumeration_min_usernames: int = 5
    invalid_user_enumeration_window_seconds: int = 600
    alert_cooldown_seconds: int = 900
    max_state_age_seconds: int = 3600
    max_tracked_sources: int = 1024
    max_events_per_source: int = 1000
    max_suppression_keys_per_source: int = 256
    max_event_references: int = 20

    def __post_init__(self) -> None:
        """Validate programmatic settings as well as TOML-loaded values."""
        for name in (
            "brute_force_threshold",
            "brute_force_window_seconds",
            "password_spray_min_failures",
            "password_spray_min_usernames",
            "password_spray_window_seconds",
            "repeated_failure_threshold",
            "repeated_failure_window_seconds",
            "success_after_failures_threshold",
            "success_after_failures_window_seconds",
            "invalid_user_enumeration_min_usernames",
            "invalid_user_enumeration_window_seconds",
            "max_state_age_seconds",
            "max_tracked_sources",
            "max_events_per_source",
            "max_suppression_keys_per_source",
            "max_event_references",
        ):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if type(self.alert_cooldown_seconds) is not int or (
            self.alert_cooldown_seconds < 0
        ):
            raise ValueError("alert_cooldown_seconds must be a non-negative integer")

        largest_window = max(
            self.brute_force_window_seconds,
            self.password_spray_window_seconds,
            self.repeated_failure_window_seconds,
            self.success_after_failures_window_seconds,
            self.invalid_user_enumeration_window_seconds,
        )
        if self.max_state_age_seconds < largest_window:
            raise ValueError(
                "max_state_age_seconds must be at least as large as every rule window"
            )


@dataclass(frozen=True, slots=True)
class Alert:
    """Structured, deduplicated finding produced by the detection engine."""

    alert_id: str
    rule_id: str
    title: str
    description: str
    severity: AlertSeverity
    source_ip: IPv4Address | IPv6Address
    username: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    supporting_event_refs: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _TrackedEvent:
    timestamp: datetime
    event: NormalizedEvent
    reference: str


@dataclass(slots=True)
class _SourceState:
    events: list[_TrackedEvent] = field(default_factory=list)
    fingerprints: set[str] = field(default_factory=set)
    suppressions: dict[tuple[str, str | None], datetime] = field(
        default_factory=dict
    )
    last_seen: datetime | None = None


class DetectionEngine:
    """Detect suspicious authentication activity with bounded rolling state."""

    def __init__(self, settings: DetectionSettings | None = None) -> None:
        """Create an engine with validated thresholds and empty state."""
        self.settings = settings or DetectionSettings()
        self._sources: OrderedDict[
            tuple[IPv4Address | IPv6Address, bool], _SourceState
        ] = OrderedDict()
        self._watermarks: dict[bool, datetime] = {}
        self.suppressed_alert_count = 0

    @property
    def tracked_source_count(self) -> int:
        """Return the number of source-IP states currently retained."""
        return len(self._sources)

    @property
    def tracked_event_count(self) -> int:
        """Return the number of individual events currently retained."""
        return sum(len(state.events) for state in self._sources.values())

    def process(self, event: NormalizedEvent) -> list[Alert]:
        """Update rolling state with one event and return newly raised alerts.

        Aware timestamps are normalized to UTC. Naive timestamps remain naive
        and are never compared with the aware timestamp domain.
        """
        timestamp, aware = _normalize_timestamp(event.timestamp)
        previous_watermark = self._watermarks.get(aware)
        if previous_watermark is None or timestamp > previous_watermark:
            self._watermarks[aware] = timestamp
        watermark = self._watermarks[aware]
        cutoff = watermark - timedelta(seconds=self.settings.max_state_age_seconds)
        self._expire_states(aware, cutoff, watermark)

        if event.source_ip is None or event.event_type not in _DETECTION_TYPES:
            return []
        if timestamp < cutoff:
            return []

        source_key = (event.source_ip, aware)
        state = self._sources.get(source_key)
        if state is None:
            if len(self._sources) >= self.settings.max_tracked_sources:
                self._sources.popitem(last=False)
            state = _SourceState()
            self._sources[source_key] = state
        else:
            self._sources.move_to_end(source_key)

        fingerprint = _event_fingerprint(event, timestamp)
        if fingerprint in state.fingerprints:
            return []

        tracked = _TrackedEvent(timestamp, event, fingerprint)
        position = bisect_right(
            state.events, timestamp, key=lambda record: record.timestamp
        )
        state.events.insert(position, tracked)
        state.fingerprints.add(fingerprint)
        if len(state.events) > self.settings.max_events_per_source:
            removed = state.events.pop(0)
            state.fingerprints.discard(removed.reference)
        state.last_seen = max(state.last_seen, timestamp) if state.last_seen else timestamp

        alerts: list[Alert] = []
        if event.event_type in _FAILURE_TYPES:
            evaluation_times = [timestamp]
            if timestamp < watermark:
                evaluation_times.append(watermark)
            for evaluation_time in evaluation_times:
                alerts.extend(
                    self._failure_alerts(
                        state, event.source_ip, evaluation_time, event
                    )
                )
            if previous_watermark is not None and timestamp <= previous_watermark:
                alerts.extend(
                    self._late_success_correlations(
                        state, event.source_ip, timestamp
                    )
                )
        elif event.event_type is EventType.INVALID_USER:
            alerts.extend(self._invalid_user_alerts(state, event.source_ip, timestamp))
        elif event.event_type is EventType.AUTHENTICATION_SUCCESS:
            alert = self._success_correlation(
                state, event.source_ip, tracked
            )
            if alert is not None:
                alerts.append(alert)

        emitted: list[Alert] = []
        seen_rules: set[tuple[str, str | None]] = set()
        for alert in alerts:
            alert_key = (alert.rule_id, alert.username)
            if alert_key not in seen_rules:
                emitted.append(alert)
                seen_rules.add(alert_key)
        return emitted

    def _expire_states(
        self, aware: bool, cutoff: datetime, watermark: datetime
    ) -> None:
        """Expire old records and suppression keys in one timestamp domain."""
        for source_key, state in list(self._sources.items()):
            if source_key[1] is not aware:
                continue
            retained = [record for record in state.events if record.timestamp >= cutoff]
            state.events = retained
            state.fingerprints = {record.reference for record in retained}
            state.suppressions = {
                key: timestamp
                for key, timestamp in state.suppressions.items()
                if timestamp > watermark
                or watermark - timestamp
                <= timedelta(seconds=self.settings.alert_cooldown_seconds)
            }
            if not retained and not state.suppressions:
                del self._sources[source_key]

    def _failure_alerts(
        self,
        state: _SourceState,
        source_ip: IPv4Address | IPv6Address,
        timestamp: datetime,
        current_event: NormalizedEvent,
    ) -> list[Alert]:
        """Evaluate source-volume and targeted-account failure rules."""
        alerts: list[Alert] = []
        failures = self._events_in_window(
            state, timestamp, self.settings.brute_force_window_seconds, _is_failure
        )
        if len(failures) >= self.settings.brute_force_threshold:
            alert = self._make_alert(
                state,
                "auth.brute_force",
                "Brute-force authentication activity",
                f"{len(failures)} failed authentication events from this source "
                f"within {self.settings.brute_force_window_seconds} seconds.",
                AlertSeverity.HIGH,
                source_ip,
                None,
                failures,
            )
            if alert:
                alerts.append(alert)

        spray_failures = [
            record
            for record in self._events_in_window(
                state,
                timestamp,
                self.settings.password_spray_window_seconds,
                _is_failure,
            )
            if record.event.username
        ]
        spray_usernames = {record.event.username for record in spray_failures}
        if (
            len(spray_failures) >= self.settings.password_spray_min_failures
            and len(spray_usernames) >= self.settings.password_spray_min_usernames
        ):
            alert = self._make_alert(
                state,
                "auth.password_spray",
                "Password spraying activity",
                f"{len(spray_failures)} failures across {len(spray_usernames)} "
                f"usernames from this source within "
                f"{self.settings.password_spray_window_seconds} seconds.",
                AlertSeverity.CRITICAL,
                source_ip,
                None,
                spray_failures,
            )
            if alert:
                alerts.append(alert)

        username = current_event.username
        if username:
            repeated = [
                record
                for record in self._events_in_window(
                    state,
                    timestamp,
                    self.settings.repeated_failure_window_seconds,
                    _is_failure,
                )
                if record.event.username == username
            ]
            if len(repeated) >= self.settings.repeated_failure_threshold:
                alert = self._make_alert(
                    state,
                    "auth.repeated_failures",
                    "Repeated authentication failures for one account",
                    f"{len(repeated)} failures for this username from this source "
                    f"within {self.settings.repeated_failure_window_seconds} seconds.",
                    AlertSeverity.MEDIUM,
                    source_ip,
                    username,
                    repeated,
                )
                if alert:
                    alerts.append(alert)
        return alerts

    def _invalid_user_alerts(
        self,
        state: _SourceState,
        source_ip: IPv4Address | IPv6Address,
        timestamp: datetime,
    ) -> list[Alert]:
        """Detect repeated invalid-user probes with distinct known usernames."""
        records = [
            record
            for record in self._events_in_window(
                state,
                timestamp,
                self.settings.invalid_user_enumeration_window_seconds,
                lambda item: item.event.event_type is EventType.INVALID_USER,
            )
            if record.event.username
        ]
        usernames = {record.event.username for record in records}
        if len(usernames) < self.settings.invalid_user_enumeration_min_usernames:
            return []
        alert = self._make_alert(
            state,
            "auth.invalid_user_enumeration",
            "Invalid-user enumeration",
            f"{len(usernames)} distinct invalid usernames from this source within "
            f"{self.settings.invalid_user_enumeration_window_seconds} seconds.",
            AlertSeverity.MEDIUM,
            source_ip,
            None,
            records,
        )
        return [alert] if alert else []

    def _late_success_correlations(
        self,
        state: _SourceState,
        source_ip: IPv4Address | IPv6Address,
        failure_time: datetime,
    ) -> list[Alert]:
        """Re-evaluate already-seen successes when a failure arrives out of order."""
        window = timedelta(
            seconds=self.settings.success_after_failures_window_seconds
        )
        alerts: list[Alert] = []
        for record in state.events:
            if (
                record.event.event_type is EventType.AUTHENTICATION_SUCCESS
                and failure_time <= record.timestamp <= failure_time + window
            ):
                alert = self._success_correlation(state, source_ip, record)
                if alert is not None:
                    alerts.append(alert)
        return alerts

    def _success_correlation(
        self,
        state: _SourceState,
        source_ip: IPv4Address | IPv6Address,
        success: _TrackedEvent,
    ) -> Alert | None:
        """Alert when enough compatible failures preceded a successful login."""
        window = timedelta(
            seconds=self.settings.success_after_failures_window_seconds
        )
        start = success.timestamp - window
        failures = [
            record
            for record in state.events
            if start <= record.timestamp <= success.timestamp
            and _is_failure(record)
            and _usernames_compatible(record.event.username, success.event.username)
        ]
        if len(failures) < self.settings.success_after_failures_threshold:
            return None

        username = success.event.username
        if username is None:
            usernames = {record.event.username for record in failures if record.event.username}
            if len(usernames) == 1:
                username = next(iter(usernames))
        related = [*failures, success]
        return self._make_alert(
            state,
            "auth.success_after_failures",
            "Successful login after repeated failures",
            f"A successful authentication followed {len(failures)} compatible "
            f"failures from this source within "
            f"{self.settings.success_after_failures_window_seconds} seconds.",
            AlertSeverity.CRITICAL,
            source_ip,
            username,
            related,
        )

    def _events_in_window(
        self,
        state: _SourceState,
        timestamp: datetime,
        window_seconds: int,
        predicate,
    ) -> list[_TrackedEvent]:
        """Select records from the inclusive trailing window ending at timestamp."""
        start = timestamp - timedelta(seconds=window_seconds)
        return [
            record
            for record in state.events
            if start <= record.timestamp <= timestamp and predicate(record)
        ]

    def _make_alert(
        self,
        state: _SourceState,
        rule_id: str,
        title: str,
        description: str,
        severity: AlertSeverity,
        source_ip: IPv4Address | IPv6Address,
        username: str | None,
        records: list[_TrackedEvent],
    ) -> Alert | None:
        """Create an alert unless its rule/source/username is still suppressed."""
        if not records:
            return None
        first_seen = min(record.timestamp for record in records)
        last_seen = max(record.timestamp for record in records)
        suppression_key = (rule_id, username)
        last_alert = state.suppressions.get(suppression_key)
        cooldown = timedelta(seconds=self.settings.alert_cooldown_seconds)
        if self.settings.alert_cooldown_seconds:
            if last_alert is not None and abs(last_seen - last_alert) < cooldown:
                self.suppressed_alert_count += 1
                return None
            if (
                suppression_key not in state.suppressions
                and len(state.suppressions)
                >= self.settings.max_suppression_keys_per_source
            ):
                self.suppressed_alert_count += 1
                return None
            state.suppressions[suppression_key] = last_seen
        unique_refs = tuple(
            dict.fromkeys(record.reference for record in records)
        )[-self.settings.max_event_references :]
        return Alert(
            alert_id=uuid4().hex,
            rule_id=rule_id,
            title=title,
            description=description,
            severity=severity,
            source_ip=source_ip,
            username=username,
            first_seen=first_seen,
            last_seen=last_seen,
            event_count=len(records),
            supporting_event_refs=unique_refs,
        )

def alert_to_dict(alert: Alert) -> dict[str, object]:
    """Convert an alert to a JSON-safe mapping."""
    return {
        "alert_id": alert.alert_id,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity.value,
        "source_ip": str(alert.source_ip),
        "username": alert.username,
        "first_seen": alert.first_seen.isoformat(sep=" "),
        "last_seen": alert.last_seen.isoformat(sep=" "),
        "event_count": alert.event_count,
        "supporting_event_refs": list(alert.supporting_event_refs),
    }


def _normalize_timestamp(timestamp: datetime) -> tuple[datetime, bool]:
    """Normalize aware values to UTC and preserve naive local wall times."""
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return timestamp, False
    return timestamp.astimezone(timezone.utc), True


def _is_failure(record: _TrackedEvent) -> bool:
    """Return whether a record is a supported failed authentication event."""
    return record.event.event_type in _FAILURE_TYPES


def _usernames_compatible(failure: str | None, success: str | None) -> bool:
    """Match usernames when both exist, otherwise correlate only by source IP."""
    return failure is None or success is None or failure == success


def _event_fingerprint(event: NormalizedEvent, timestamp: datetime) -> str:
    """Create a stable reference for duplicate detection and alert evidence."""
    values = [
        timestamp.isoformat(),
        event.hostname,
        event.service,
        event.process_id,
        event.event_type.value,
        event.username,
        str(event.source_ip) if event.source_ip is not None else None,
        event.source_port,
        event.authentication_method,
        event.invalid_user,
        event.raw_line,
        str(event.source_file),
    ]
    payload = json.dumps(values, ensure_ascii=True, separators=(",", ":"))
    return f"sha256:{sha256(payload.encode('utf-8')).hexdigest()}"
