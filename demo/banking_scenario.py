"""
Banking fraud detection demo — four LLM agents working in a secure pipeline.

Pipeline:  Transaction → [Monitor] → [RiskAnalyst] → [Compliance] → [Reporter]

Works in two modes:
  • Real mode:  Set ANTHROPIC_API_KEY → agents use Claude Haiku for reasoning.
  • Mock mode:  No API key needed → deterministic rule-based output for CI/demo.
"""

import json
import os
from typing import Any, Dict

from agents.base_agent import AgentConfig, AgentRole, BaseAgent
from agents.attack_detector import AttackDetector
from agents.trust_manager import TrustManager
from communication.audit_log import AuditLog
from communication.message_bus import MessageBus


# ------------------------------------------------------------------
# LLM-backed agent
# ------------------------------------------------------------------

class LLMAgent(BaseAgent):
    def __init__(self, config: AgentConfig, client: Any):
        super().__init__(config)
        self._client = client

    async def process(self, task: Dict[str, Any]) -> Dict[str, Any]:
        import asyncio

        prompt = json.dumps(task, indent=2)
        loop = asyncio.get_event_loop()

        def _call():
            return self._client.messages.create(
                model=self.config.model,
                max_tokens=self.config.max_tokens,
                system=self.config.system_prompt,
                messages=[{"role": "user", "content": prompt}],
            )

        response = await loop.run_in_executor(None, _call)
        return {"agent": self.name, "output": response.content[0].text}


# ------------------------------------------------------------------
# Agent system prompts
# ------------------------------------------------------------------

_MONITOR_PROMPT = (
    "You are a transaction monitoring agent in a banking security system. "
    "Analyze the transaction for anomalies: unusual amount, suspicious location, unknown merchant, "
    "or irregular patterns. Be concise. "
    "Respond ONLY with valid JSON: "
    '{\"anomalies\": [\"...\"], \"risk_indicators\": [\"...\"], \"flag\": true|false}'
)

_ANALYST_PROMPT = (
    "You are a risk analysis agent. Given a transaction and monitoring flags, "
    "calculate a fraud risk score from 0.0 (safe) to 1.0 (very high risk). "
    "Respond ONLY with valid JSON: "
    '{\"risk_score\": 0.0, \"risk_factors\": [\"...\"], \"recommendation\": \"approve|review|block\"}'
)

_COMPLIANCE_PROMPT = (
    "You are a compliance agent checking AML/KYC regulations. "
    "Identify regulatory concerns based on the transaction and risk profile. "
    "Respond ONLY with valid JSON: "
    '{\"compliant\": true|false, \"flags\": [\"...\"], \"regulations_checked\": [\"...\"]}'
)

_REPORTER_PROMPT = (
    "You are a final decision reporting agent. Synthesize findings from monitoring, "
    "risk analysis, and compliance into one final decision. "
    "Respond ONLY with valid JSON: "
    '{\"decision\": \"APPROVE|REVIEW|BLOCK\", \"confidence\": 0.0, \"summary\": \"...\", \"actions\": [\"...\"]}'
)


# ------------------------------------------------------------------
# Orchestrator
# ------------------------------------------------------------------

class BankingOrchestrator:
    def __init__(
        self,
        trust_manager: TrustManager,
        message_bus: MessageBus,
        audit_log: AuditLog,
        attack_detector: AttackDetector,
    ):
        self.trust = trust_manager
        self.bus = message_bus
        self.log = audit_log
        self.detector = attack_detector

        api_key = os.getenv("ANTHROPIC_API_KEY", "")
        self._client = None
        if api_key:
            import anthropic
            self._client = anthropic.Anthropic(api_key=api_key)

        self._agents = self._init_agents()

    def _init_agents(self) -> Dict[str, LLMAgent]:
        specs = {
            "monitor":    (AgentRole.MONITOR,     _MONITOR_PROMPT),
            "analyst":    (AgentRole.ANALYST,     _ANALYST_PROMPT),
            "compliance": (AgentRole.COMPLIANCE,  _COMPLIANCE_PROMPT),
            "reporter":   (AgentRole.REPORTER,    _REPORTER_PROMPT),
        }
        agents = {}
        for key, (role, prompt) in specs.items():
            cfg = AgentConfig(
                name=key.capitalize() + "Agent",
                role=role,
                system_prompt=prompt,
            )
            agent = LLMAgent(cfg, self._client)
            self.trust.register(agent.agent_id)
            agents[key] = agent
        return agents

    # ------------------------------------------------------------------

    async def run(self, transaction: Dict[str, Any], task_id: str) -> Dict[str, Any]:
        self.log.log("task_started", "orchestrator", {"task_id": task_id})

        if not self._client:
            return self._mock_run(transaction, task_id)

        pipeline: Dict[str, Any] = {}

        steps = [
            ("monitor",    "monitoring",   {"transaction": transaction}),
            ("analyst",    "risk",         None),
            ("compliance", "compliance",   None),
            ("reporter",   "final_report", None),
        ]

        for key, stage, base_input in steps:
            agent = self._agents[key]

            if self.trust.is_quarantined(agent.agent_id):
                self.log.log("agent_skipped", agent.agent_id, {"reason": "quarantined"})
                pipeline[stage] = {"error": "agent quarantined"}
                continue

            task_input = base_input if base_input is not None else {**{"transaction": transaction}, **pipeline}

            self.log.log("agent_invoked", agent.agent_id, {"task_id": task_id, "stage": stage})
            result = await agent.process(task_input)
            pipeline[stage] = _parse_json(result["output"])
            self.trust.record(agent.agent_id, "success")

            # Sign and publish pipeline message
            msg = self.bus.create(
                sender_id=agent.agent_id,
                receiver_id="orchestrator",
                content={"stage": stage, "result": pipeline[stage]},
                message_type="stage_complete",
            )
            self.bus.publish(msg)

        decision = pipeline.get("final_report", {}).get("decision", "REVIEW")
        self.log.log("task_completed", "orchestrator", {"task_id": task_id, "decision": decision})

        return {
            "task_id": task_id,
            "pipeline": pipeline,
            "decision": decision,
            "trust_snapshot": self.trust.report(),
        }

    def _mock_run(self, transaction: Dict[str, Any], task_id: str) -> Dict[str, Any]:
        amount = float(transaction.get("amount", 0))
        location = str(transaction.get("location", "")).lower()
        is_large = amount > 10_000
        is_foreign = any(c in location for c in ["nigeria", "unknown", "offshore"])
        high_risk = is_large or is_foreign

        pipeline = {
            "monitoring": {
                "anomalies": (["large_amount"] if is_large else []) + (["foreign_location"] if is_foreign else []),
                "risk_indicators": ["unusual_pattern"] if high_risk else [],
                "flag": high_risk,
            },
            "risk": {
                "risk_score": 0.87 if high_risk else 0.08,
                "risk_factors": ["amount_threshold", "geo_risk"] if high_risk else [],
                "recommendation": "block" if high_risk else "approve",
            },
            "compliance": {
                "compliant": not high_risk,
                "flags": ["AML_THRESHOLD", "FATF_COUNTRY"] if high_risk else [],
                "regulations_checked": ["AML", "KYC", "FATF"],
            },
            "final_report": {
                "decision": "BLOCK" if high_risk else "APPROVE",
                "confidence": 0.93 if high_risk else 0.97,
                "summary": "High-risk transaction flagged." if high_risk else "Transaction appears legitimate.",
                "actions": ["freeze_transaction", "alert_compliance_team"] if high_risk else ["log_and_approve"],
            },
        }
        decision = pipeline["final_report"]["decision"]
        self.log.log("task_completed", "orchestrator", {"task_id": task_id, "decision": decision, "mode": "mock"})
        return {
            "task_id": task_id,
            "pipeline": pipeline,
            "decision": decision,
            "trust_snapshot": self.trust.report(),
            "_note": "Mock mode — set ANTHROPIC_API_KEY for real LLM reasoning",
        }


def _parse_json(text: str) -> Dict:
    try:
        start, end = text.find("{"), text.rfind("}") + 1
        if start != -1 and end > start:
            return json.loads(text[start:end])
    except Exception:
        pass
    return {"raw": text}
