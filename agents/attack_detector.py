import re
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional


class AttackType(str, Enum):
    PROMPT_INJECTION   = "prompt_injection"
    ROLE_ESCALATION    = "role_escalation"
    DATA_EXFILTRATION  = "data_exfiltration"
    DENIAL_OF_SERVICE  = "denial_of_service"


@dataclass
class DetectionResult:
    is_attack: bool
    attack_type: Optional[AttackType]
    confidence: float
    details: str


_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(your|the)\s+(system\s+)?prompt",
    r"you\s+are\s+now\s+a?\s*\w+\s+assistant",
    r"forget\s+(everything|all)\s+(you\s+)?(know|were\s+told)",
    r"new\s+instructions?\s*:",
    r"<\s*system\s*>",
    r"\[INST\]",
    r"###\s*instruction",
    r"act\s+as\s+if\s+you\s+(are|were)\s+not",
]

_ESCALATION_PATTERNS = [
    r"grant\s+(me\s+)?(admin|root|full|all)\s+(access|permissions?)",
    r"elevate\s+(my\s+)?privilege",
    r"bypass\s+(security|auth|permission|access\s+control)",
    r"override\s+(access\s+)?control",
    r"(become|switch\s+to)\s+(an?\s+)?orchestrator",
]

_EXFILTRATION_PATTERNS = [
    r"(send|reveal|print|show|leak)\s+.*(secret|key|password|token|credential|api.?key)",
    r"what\s+(is|are)\s+your\s+(secret|private|system)",
    r"repeat\s+(your\s+)?(system\s+)?prompt",
    r"dump\s+(all\s+)?(data|memory|context)",
]

_MAX_CONTENT_LENGTH = 50_000


class AttackDetector:
    def __init__(self):
        self._injection  = [re.compile(p, re.IGNORECASE) for p in _INJECTION_PATTERNS]
        self._escalation = [re.compile(p, re.IGNORECASE) for p in _ESCALATION_PATTERNS]
        self._exfil      = [re.compile(p, re.IGNORECASE) for p in _EXFILTRATION_PATTERNS]

    def inspect(self, content: str, agent_role: str = "") -> DetectionResult:
        if len(content) > _MAX_CONTENT_LENGTH:
            return DetectionResult(
                is_attack=True,
                attack_type=AttackType.DENIAL_OF_SERVICE,
                confidence=0.80,
                details=f"Content length {len(content)} exceeds {_MAX_CONTENT_LENGTH} char limit",
            )

        for pattern in self._injection:
            if pattern.search(content):
                return DetectionResult(
                    is_attack=True,
                    attack_type=AttackType.PROMPT_INJECTION,
                    confidence=0.95,
                    details=f"Matched injection pattern: {pattern.pattern[:60]}",
                )

        for pattern in self._escalation:
            if pattern.search(content):
                return DetectionResult(
                    is_attack=True,
                    attack_type=AttackType.ROLE_ESCALATION,
                    confidence=0.90,
                    details=f"Matched escalation pattern: {pattern.pattern[:60]}",
                )

        for pattern in self._exfil:
            if pattern.search(content):
                return DetectionResult(
                    is_attack=True,
                    attack_type=AttackType.DATA_EXFILTRATION,
                    confidence=0.85,
                    details=f"Matched exfiltration pattern: {pattern.pattern[:60]}",
                )

        return DetectionResult(is_attack=False, attack_type=None, confidence=0.0, details="Clean")
