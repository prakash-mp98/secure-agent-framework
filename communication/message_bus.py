import hashlib
import hmac
import json
import secrets
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List


@dataclass
class Message:
    sender_id: str
    receiver_id: str
    content: Dict[str, Any]
    message_type: str
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))
    timestamp: float = field(default_factory=time.time)
    signature: str = ""

    def _payload(self) -> str:
        return json.dumps(
            {
                "sender_id": self.sender_id,
                "receiver_id": self.receiver_id,
                "content": self.content,
                "message_type": self.message_type,
                "nonce": self.nonce,
                "timestamp": self.timestamp,
            },
            sort_keys=True,
        )

    def to_dict(self) -> Dict:
        return asdict(self)


class MessageBus:
    """HMAC-signed message bus with replay-attack prevention."""

    def __init__(self):
        self._secret = secrets.token_bytes(32)
        self._used_nonces: set = set()
        self._subscribers: Dict[str, List[Callable]] = {}
        self._log: List[Message] = []

    # ------------------------------------------------------------------
    # Signing & verification
    # ------------------------------------------------------------------

    def _sign(self, payload: str) -> str:
        return hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()

    def create(
        self,
        sender_id: str,
        receiver_id: str,
        content: Dict[str, Any],
        message_type: str,
    ) -> Message:
        msg = Message(
            sender_id=sender_id,
            receiver_id=receiver_id,
            content=content,
            message_type=message_type,
        )
        msg.signature = self._sign(msg._payload())
        return msg

    def verify(self, message: Message) -> bool:
        if message.nonce in self._used_nonces:
            return False  # replay attack
        expected = self._sign(message._payload())
        return hmac.compare_digest(expected, message.signature)

    # ------------------------------------------------------------------
    # Pub / sub
    # ------------------------------------------------------------------

    def publish(self, message: Message) -> bool:
        if not self.verify(message):
            return False
        self._used_nonces.add(message.nonce)
        self._log.append(message)
        for handler in self._subscribers.get(message.receiver_id, []):
            handler(message)
        for handler in self._subscribers.get("*", []):
            handler(message)
        return True

    def subscribe(self, agent_id: str, handler: Callable) -> None:
        self._subscribers.setdefault(agent_id, []).append(handler)

    @property
    def message_count(self) -> int:
        return len(self._log)
