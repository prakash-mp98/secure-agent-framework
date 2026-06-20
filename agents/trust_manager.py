import logging
import time
from dataclasses import dataclass, field
from typing import Dict, List

logger = logging.getLogger(__name__)

QUARANTINE_THRESHOLD = 0.30

_TRUST_DELTAS: Dict[str, float] = {
    "success":          +0.02,
    "failure":          -0.10,
    "attack_detected":  -0.40,
    "anomaly":          -0.15,
    "message_verified": +0.01,
    "message_tampered": -0.25,
}


@dataclass
class TrustEvent:
    agent_id: str
    event_type: str
    delta: float
    timestamp: float = field(default_factory=time.time)
    details: str = ""


class TrustManager:
    def __init__(self):
        self._scores: Dict[str, float] = {}
        self._history: Dict[str, List[TrustEvent]] = {}
        self._quarantined: set = set()

    def register(self, agent_id: str, initial_trust: float = 1.0) -> None:
        self._scores[agent_id] = initial_trust
        self._history[agent_id] = []

    def get(self, agent_id: str) -> float:
        return self._scores.get(agent_id, 0.0)

    def record(self, agent_id: str, event_type: str, details: str = "") -> float:
        delta = _TRUST_DELTAS.get(event_type, 0.0)
        current = self._scores.get(agent_id, 1.0)
        new_score = max(0.0, min(1.0, current + delta))
        self._scores[agent_id] = new_score

        self._history.setdefault(agent_id, []).append(
            TrustEvent(agent_id=agent_id, event_type=event_type, delta=delta, details=details)
        )

        if new_score <= QUARANTINE_THRESHOLD and agent_id not in self._quarantined:
            self._quarantined.add(agent_id)
            logger.warning("Agent %s quarantined — trust score: %.2f", agent_id, new_score)

        return new_score

    def is_quarantined(self, agent_id: str) -> bool:
        return agent_id in self._quarantined

    def report(self) -> Dict:
        return {
            agent_id: {
                "trust_score": round(score, 4),
                "quarantined": agent_id in self._quarantined,
                "events": len(self._history.get(agent_id, [])),
            }
            for agent_id, score in self._scores.items()
        }
