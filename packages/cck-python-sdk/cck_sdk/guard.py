"""CCK Action Gate Fail-Closed Guard Decorator and Wrapper."""

from copy import copy
import functools
from typing import Any, Callable, TypeVar
from cck_sdk.client import CCKClient
from cck_sdk.exceptions import CCKActionBlockedError, CCKApprovalRequiredError
from cck_sdk.models import AgentAction, ExecutionVerdict, VerdictDecision

T = TypeVar("T")


def with_cck_guard(
    client: CCKClient,
    action: AgentAction,
    tool_fn: Callable[..., T],
    *args: Any,
    verify_commit_before_local_tool: bool = False,
    **kwargs: Any,
) -> T:
    """Execute a protected agent tool with authoritative fail-closed CCK verification.

    When verify_commit_before_local_tool=True, performs a second commit-time
    Decision Continuity Certificate check through CCK Gateway before local invocation.
    """
    verdict = client.evaluate_action(action)

    if verdict.decision == VerdictDecision.ALLOW:
        if verify_commit_before_local_tool and (verdict.lease_id or verdict.certificate_id):
            commit_action = copy(action)
            commit_action.lease_id = verdict.lease_id or verdict.certificate_id
            commit_action.lease_token = verdict.lease_token or verdict.certificate_token
            commit_action.certificate_id = verdict.certificate_id or verdict.lease_id
            commit_action.certificate_token = verdict.certificate_token or verdict.lease_token
            if not commit_action.effect_footprint and verdict.effect_footprint:
                commit_action.effect_footprint = verdict.effect_footprint
            commit_action.approval_id = action.approval_id or verdict.approval_id
            commit_res = client.execute_action(commit_action)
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
                    certificate_id=commit_res.get("certificate_id") or verdict.certificate_id,
                    approval_id=commit_res.get("approval_id") or verdict.approval_id,
                )
                if failed_decision == VerdictDecision.REQUIRE_APPROVAL:
                    raise CCKApprovalRequiredError(failed_verdict)
                raise CCKActionBlockedError(failed_verdict)
        return tool_fn(*args, **kwargs)

    if verdict.decision == VerdictDecision.BLOCK:
        raise CCKActionBlockedError(verdict)

    if verdict.decision == VerdictDecision.REQUIRE_APPROVAL:
        raise CCKApprovalRequiredError(verdict)

    # Any non-ALLOW verdict (REVALIDATE, SIMULATE_ONLY) defaults to fail-closed block
    raise CCKActionBlockedError(verdict)


def with_cck_proof_guard(
    client: CCKClient,
    action: AgentAction,
    tool_fn: Callable[..., T],
    *args: Any,
    **kwargs: Any,
) -> T:
    """Two-phase proof-carrying wrapper requiring both evaluation DCC and commit-time verification."""
    return with_cck_guard(
        client,
        action,
        tool_fn,
        *args,
        verify_commit_before_local_tool=True,
        **kwargs,
    )


def cck_protect(
    client: CCKClient,
    action_factory: Callable[..., AgentAction],
    verify_commit_before_local_tool: bool = False,
):
    """Decorator to protect any Python function with CCK Action Gate."""
    def decorator(fn: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            action = action_factory(*args, **kwargs)
            return with_cck_guard(
                client,
                action,
                fn,
                *args,
                verify_commit_before_local_tool=verify_commit_before_local_tool,
                **kwargs,
            )
        return wrapper
    return decorator
