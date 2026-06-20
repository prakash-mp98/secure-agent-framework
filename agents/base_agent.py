from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List
import hashlib
import time
import secrets


class AgentRole(str, Enum):
    MONITOR = "monitor"
    ANALYST = "analyst"
    COMPLIANCE = "compliance"
    REPORTER = "reporter"
    ORCHESTRATOR = "orchestrator"


class Permission(str, Enum):
    READ_TRANSACTIONS = "read:transactions"
    ANALYZE_RISK = "analyze:risk"
    CHECK_COMPLIANCE = "check:compliance"
    GENERATE_REPORT = "generate:report"
    QUARANTINE_AGENT = "quarantine:agent"
    SEND_ALERT = "send:alert"


ROLE_PERMISSIONS: Dict[AgentRole, List[Permission]] = {
    AgentRole.MONITOR:       [Permission.READ_TRANSACTIONS, Permission.SEND_ALERT],
    AgentRole.ANALYST:       [Permission.READ_TRANSACTIONS, Permission.ANALYZE_RISK],
    AgentRole.COMPLIANCE:    [Permission.CHECK_COMPLIANCE, Permission.READ_TRANSACTIONS],
    AgentRole.REPORTER:      [Permission.GENERATE_REPORT],
    AgentRole.ORCHESTRATOR:  list(Permission),
}


@dataclass
class AgentConfig:
    name: str
    role: AgentRole
    model: str = "claude-haiku-4-5-20251001"
    system_prompt: str = ""
    max_tokens: int = 1024


class BaseAgent(ABC):
    def __init__(self, config: AgentConfig):
        self.config = config
        self.name = config.name
        self.role = config.role
        self.permissions: List[Permission] = ROLE_PERMISSIONS[config.role]
        self.agent_id: str = hashlib.sha256(
            f"{config.name}:{config.role}:{secrets.token_hex(8)}".encode()
        ).hexdigest()[:16]
        self.trust_score: float = 1.0
        self.quarantined: bool = False

    def has_permission(self, permission: Permission) -> bool:
        return permission in self.permissions

    @abstractmethod
    async def process(self, task: Dict[str, Any]) -> Dict[str, Any]:
        pass

    def __repr__(self) -> str:
        return f"Agent(name={self.name}, role={self.role.value}, trust={self.trust_score:.2f})"
