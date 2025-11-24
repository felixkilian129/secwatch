# Creator: Felix
"""Detection rules and engine for SecWatch."""

from __future__ import annotations

import collections
import dataclasses
import logging
import re
import time
from typing import Any, Callable, Deque, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclasses.dataclass
class RuleConfig:
    name: str
    threshold: int
    window_seconds: int = 300
    cooldown_seconds: Optional[int] = None
    pattern: Optional[str] = None
    status_codes: Optional[List[int]] = None
    description: str = ""
    severity: str = "medium"
    field: str = "request"
    model_path: Optional[str] = None
    score_threshold: float = 0.65
    feature_set: Optional[List[str]] = None
    device: Optional[str] = None


@dataclasses.dataclass
class RuleState:
    events: Deque[float] = dataclasses.field(
        default_factory=collections.deque
    )
    last_alert: Optional[float] = None


class DetectorRule:
    """Base class for specific detection rule behavior."""

    def __init__(self, config: RuleConfig) -> None:
        self.config = config
        self.state: Dict[str, RuleState] = {}

    def evaluate(
        self,
        entry: Dict[str, Any],
        now: float,
    ) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    def _get_state(self, key: str) -> RuleState:
        if key not in self.state:
            self.state[key] = RuleState()
        return self.state[key]

    def _window_cleanup(self, state: RuleState, now: float) -> None:
        window = self.config.window_seconds
        while state.events and now - state.events[0] > window:
            state.events.popleft()

    def _is_cooldown_active(self, state: RuleState, now: float) -> bool:
        cooldown = self.config.cooldown_seconds or self.config.window_seconds
        return (
            state.last_alert is not None
            and now - state.last_alert < cooldown
        )

    def _build_incident(
        self,
        entry: Dict[str, Any],
        hits: int,
        now: float,
    ) -> Dict[str, Any]:
        timestamp = entry.get("timestamp")
        iso_timestamp = None
        if timestamp:
            iso_timestamp = timestamp.isoformat()
        else:
            iso_timestamp = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(now),
            )

        return {
            "rule": self.config.name,
            "severity": self.config.severity,
            "summary": f"{self.config.name} triggered for {entry.get('ip')}",
            "description": self.config.description,
            "ip": entry.get("ip"),
            "hits": hits,
            "timestamp": iso_timestamp,
            "entry": entry,
        }


class PatternRule(DetectorRule):
    """Detect repeated pattern matches in request fields."""

    def __init__(
        self,
        config: RuleConfig,
        matcher: Callable[[Dict[str, Any]], bool],
    ) -> None:
        super().__init__(config)
        self.matcher = matcher

    def evaluate(
        self,
        entry: Dict[str, Any],
        now: float,
    ) -> Optional[Dict[str, Any]]:
        ip = entry.get("ip")
        if not ip or not self.matcher(entry):
            return None

        state = self._get_state(ip)
        state.events.append(now)
        self._window_cleanup(state, now)

        exceeded_threshold = len(state.events) >= self.config.threshold
        cooldown = self._is_cooldown_active(state, now)
        if exceeded_threshold and not cooldown:
            state.last_alert = now
            return self._build_incident(entry, len(state.events), now)

        return None


class StatusRule(DetectorRule):
    """Detect bursts of specific HTTP status codes."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)
        self.status_codes = set(config.status_codes or [])

    def evaluate(
        self,
        entry: Dict[str, Any],
        now: float,
    ) -> Optional[Dict[str, Any]]:
        ip = entry.get("ip")
        status = entry.get("status")
        if not ip or status not in self.status_codes:
            return None

        state = self._get_state(ip)
        state.events.append(now)
        self._window_cleanup(state, now)

        exceeded_threshold = len(state.events) >= self.config.threshold
        cooldown = self._is_cooldown_active(state, now)
        if exceeded_threshold and not cooldown:
            state.last_alert = now
            return self._build_incident(entry, len(state.events), now)

        return None


class MLRule(DetectorRule):
    """Anomaly detector backed by a PyTorch model."""

    def __init__(
        self,
        config: RuleConfig,
        model_runner: "MLModelRunner",
        extractor: "RequestFeatureExtractor",
    ) -> None:
        super().__init__(config)
        self.model_runner = model_runner
        self.extractor = extractor

    def evaluate(
        self,
        entry: Dict[str, Any],
        now: float,
    ) -> Optional[Dict[str, Any]]:
        ip = entry.get("ip")
        if not ip:
            return None

        features = self.extractor.extract(entry)
        score = self.model_runner.score(features)
        if score < self.model_runner.threshold:
            return None

        state = self._get_state(ip)
        state.events.append(now)
        self._window_cleanup(state, now)

        exceeded_threshold = len(state.events) >= self.config.threshold
        cooldown = self._is_cooldown_active(state, now)
        if exceeded_threshold and not cooldown:
            state.last_alert = now
            incident = self._build_incident(entry, len(state.events), now)
            incident["ml_score"] = round(score, 4)
            incident["ml_features"] = dict(features.values)
            incident["rule_type"] = "ml"
            incident["model_path"] = (
                str(self.model_runner.model_path)
                if self.model_runner.model_path
                else None
            )
            incident["summary"] = f"{incident['summary']} (ml_score={score:.2f})"
            return incident

        return None


class DetectorEngine:
    """Evaluate log entries against configured rules."""

    def __init__(
        self,
        configs: List[Dict[str, Any]],
        *,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.rules: List[DetectorRule] = []
        self.clock = clock or time.time
        for cfg in configs:
            rule = self._build_rule(cfg)
            if rule:
                self.rules.append(rule)

    def _build_rule(self, cfg: Dict[str, Any]) -> Optional[DetectorRule]:
        is_ml_rule = bool(
            cfg.get("model_path")
            or cfg.get("use_ml")
            or str(cfg.get("type", "")).lower() == "ml"
        )
        try:
            config = RuleConfig(
                name=cfg["name"],
                threshold=int(cfg.get("threshold", 1)),
                window_seconds=int(cfg.get("window_seconds", 300)),
                cooldown_seconds=(
                    int(cfg["cooldown_seconds"])
                    if cfg.get("cooldown_seconds")
                    else None
                ),
                pattern=cfg.get("pattern"),
                status_codes=cfg.get("status_codes"),
                description=cfg.get("description", ""),
                severity=cfg.get("severity", "medium"),
                field=str(cfg.get("field", "request")),
                model_path=cfg.get("model_path"),
                score_threshold=float(cfg.get("score_threshold", 0.65)),
                feature_set=cfg.get("feature_set"),
                device=cfg.get("device"),
            )
        except KeyError as exc:
            logger.error("Invalid detector configuration: missing %s", exc)
            return None

        if is_ml_rule:
            try:
                from .ml import MLModelRunner, RequestFeatureExtractor
            except ImportError:
                logger.error(
                    "PyTorch is not installed; skipping ML rule %s",
                    config.name,
                )
                return None

            extractor = RequestFeatureExtractor(config.feature_set)
            runner = MLModelRunner(
                config.model_path,
                len(extractor.feature_names),
                threshold=config.score_threshold,
                device=config.device,
            )
            return MLRule(config, runner, extractor)

        if config.pattern:
            try:
                regex = re.compile(config.pattern, re.IGNORECASE)
            except re.error:
                logger.error("Invalid regex for rule %s", config.name)
                return None

            def matcher(
                entry: Dict[str, Any],
                *,
                _regex=regex,
                _field=config.field,
            ) -> bool:
                value = entry.get(_field) or ""
                return bool(_regex.search(str(value)))

            return PatternRule(config, matcher)

        if config.status_codes:
            return StatusRule(config)

        logger.error("Unsupported rule configuration for %s", config.name)
        return None

    def check(self, entry: Dict[str, Any]) -> List[Dict[str, Any]]:
        now = self.clock()
        incidents: List[Dict[str, Any]] = []
        for rule in self.rules:
            incident = rule.evaluate(entry, now)
            if incident:
                incidents.append(incident)
        return incidents
