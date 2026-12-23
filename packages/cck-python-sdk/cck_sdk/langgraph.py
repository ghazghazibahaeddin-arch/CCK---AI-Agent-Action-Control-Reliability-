"""LangGraph Integration Hook for CCK Action Gate."""

from typing import Any, Dict, Optional
from cck_sdk.client import CCKClient
from cck_sdk.models import ActionSeverity, AgentAction, AgentIdentity, VerdictDecision


class CCKLangGraphGuard:
    """Pre-tool execution node hook for LangGraph agent workflows."""

    def __init__(
        self,
        client: CCKClient,
        agent_id: str,
        agent_name: str = "LangGraphAgent",
        verify_commit: bool = False,
    ) -> None:
        self.client = client
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.verify_commit = verify_commit

    def check_tool_call(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        session_id: str = "langgraph-session",
        entity_id: Optional[str] = None,
        delegation_id: Optional[str] = None,
        contract_id: Optional[str] = None,
        verify_commit: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Verify tool call before execution in LangGraph graph."""
        resolved_target = str(tool_args.get("resource_id", tool_args.get("order_id", tool_args.get("target", "*"))))
        resolved_entity = entity_id or tool_args.get("entity_id") or resolved_target
        action = AgentAction(
            agent=AgentIdentity(agent_id=self.agent_id, name=self.agent_name),
            session_id=session_id,
            capability=tool_name,
            target=resolved_target,
            entity_id=str(resolved_entity) if resolved_entity is not None else None,
            delegation_id=delegation_id or tool_args.get("delegation_id"),
            contract_id=contract_id or tool_args.get("contract_id"),
            amount_usd=tool_args.get("amount_usd"),
            destination=tool_args.get("destination"),
            parameters=tool_args,
            severity=ActionSeverity.MUTATION,
        )

        verdict = self.client.evaluate_action(action)
        if verdict.decision != VerdictDecision.ALLOW:
            return {
                "allowed": False,
                "decision": verdict.decision.value,
                "error": f"CCK Action Gate BLOCKED tool call '{tool_name}': {verdict.reason}",
                "verdict_id": verdict.verdict_id,
                "receipt_id": verdict.receipt_id,
                "risk_score": verdict.risk_score,
            }

        should_commit = self.verify_commit if verify_commit is None else verify_commit
        if should_commit and (verdict.lease_id or verdict.certificate_id):
            action.lease_id = verdict.lease_id or verdict.certificate_id
            action.lease_token = verdict.lease_token or verdict.certificate_token
            action.certificate_id = verdict.certificate_id or verdict.lease_id
            action.certificate_token = verdict.certificate_token or verdict.lease_token
            if not action.effect_footprint and verdict.effect_footprint:
                action.effect_footprint = verdict.effect_footprint
            action.approval_id = action.approval_id or verdict.approval_id
            commit_res = self.client.execute_action(action)
            if str(commit_res.get("decision") or "BLOCK") != "ALLOW":
                return {
                    "allowed": False,
                    "decision": commit_res.get("decision", "BLOCK"),
                    "error": f"CCK Commit-Time Verification BLOCKED tool call '{tool_name}': {commit_res.get('reason')}",
                    "verdict_id": verdict.verdict_id,
                    "lease_id": verdict.lease_id or verdict.certificate_id,
                    "certificate_id": verdict.certificate_id,
                    "receipt_id": commit_res.get("receipt_id"),
                    "risk_score": commit_res.get("risk_score", 0.95),
                }

        return {
            "allowed": True,
            "decision": "ALLOW",
            "verdict_id": verdict.verdict_id,
            "certificate_id": verdict.certificate_id,
            "receipt_id": verdict.receipt_id,
        }
