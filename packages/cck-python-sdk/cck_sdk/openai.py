"""OpenAI Function Calling Guard for CCK Action Gate."""

from typing import Any, Callable, Dict, Optional
from cck_sdk.client import CCKClient
from cck_sdk.exceptions import CCKActionBlockedError, CCKApprovalRequiredError
from cck_sdk.models import ActionSeverity, AgentAction, AgentIdentity, ExecutionVerdict, VerdictDecision


class CCKOpenAIGuard:
    """Intercepts OpenAI Assistant / Function tool calls before execution."""

    def __init__(
        self,
        client: CCKClient,
        agent_id: str,
        agent_name: str = "OpenAIAssistant",
        verify_commit: bool = False,
    ) -> None:
        self.client = client
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.verify_commit = verify_commit

    def execute_tool_call(
        self,
        tool_call_id: str,
        function_name: str,
        arguments: Dict[str, Any],
        handler: Callable[[Dict[str, Any]], Any],
        session_id: str = "openai-session",
        entity_id: Optional[str] = None,
        delegation_id: Optional[str] = None,
        contract_id: Optional[str] = None,
        verify_commit: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Evaluate function call against CCK before calling actual tool handler."""
        resolved_target = str(arguments.get("account_id", arguments.get("order_id", arguments.get("target", "*"))))
        resolved_entity = entity_id or arguments.get("entity_id") or resolved_target
        action = AgentAction(
            agent=AgentIdentity(agent_id=self.agent_id, name=self.agent_name),
            session_id=session_id,
            capability=function_name,
            target=resolved_target,
            entity_id=str(resolved_entity) if resolved_entity is not None else None,
            delegation_id=delegation_id or arguments.get("delegation_id"),
            contract_id=contract_id or arguments.get("contract_id"),
            amount_usd=arguments.get("amount_usd"),
            destination=arguments.get("destination"),
            parameters=arguments,
            severity=ActionSeverity.MUTATION,
        )

        verdict = self.client.evaluate_action(action)
        if verdict.decision != VerdictDecision.ALLOW:
            if verdict.decision == VerdictDecision.REQUIRE_APPROVAL:
                raise CCKApprovalRequiredError(
                    verdict,
                    f"OpenAI function '{function_name}' call [{tool_call_id}] requires approval: {verdict.reason}",
                )
            raise CCKActionBlockedError(
                verdict,
                f"OpenAI function '{function_name}' call [{tool_call_id}] was BLOCKED by CCK: {verdict.reason}",
            )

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
            commit_decision_raw = str(commit_res.get("decision") or "BLOCK")
            if commit_decision_raw != "ALLOW":
                try:
                    failed_decision = VerdictDecision(commit_decision_raw)
                except ValueError:
                    failed_decision = VerdictDecision.BLOCK
                failed_verdict = ExecutionVerdict(
                    verdict_id=verdict.verdict_id,
                    action_id=str(commit_res.get("action_id") or verdict.action_id),
                    decision=failed_decision,
                    risk_level=verdict.risk_level,
                    risk_score=float(commit_res.get("risk_score", 0.95)),
                    reason=str(commit_res.get("reason") or "Commit-time continuity verification failed"),
                    receipt_id=commit_res.get("receipt_id"),
                    action_digest=commit_res.get("action_digest") or verdict.action_digest,
                    lease_id=commit_res.get("lease_id") or verdict.lease_id,
                    certificate_id=commit_res.get("certificate_id") or verdict.certificate_id,
                    approval_id=commit_res.get("approval_id") or verdict.approval_id,
                )
                if failed_decision == VerdictDecision.REQUIRE_APPROVAL:
                    raise CCKApprovalRequiredError(
                        failed_verdict,
                        f"OpenAI function '{function_name}' call [{tool_call_id}] requires commit-time approval: {failed_verdict.reason}",
                    )
                raise CCKActionBlockedError(
                    failed_verdict,
                    f"OpenAI function '{function_name}' call [{tool_call_id}] failed commit-time verification: {failed_verdict.reason}",
                )

        output = handler(arguments)
        return {
            "tool_call_id": tool_call_id,
            "output": output,
            "verdict_id": verdict.verdict_id,
            "certificate_id": verdict.certificate_id,
            "receipt_id": verdict.receipt_id,
        }
