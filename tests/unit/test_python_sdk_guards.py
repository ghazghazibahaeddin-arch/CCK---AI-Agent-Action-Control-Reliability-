"""Unit tests for CCK Python SDK LangGraph and OpenAI runtime guards."""

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

SDK_ROOT = str(Path(__file__).resolve().parents[2] / "packages" / "cck-python-sdk")
if SDK_ROOT not in sys.path:
    sys.path.insert(0, SDK_ROOT)

from cck_sdk.exceptions import CCKActionBlockedError, CCKApprovalRequiredError
from cck_sdk.langgraph import CCKLangGraphGuard
from cck_sdk.models import ExecutionVerdict, VerdictDecision
from cck_sdk.openai import CCKOpenAIGuard


def _allow_verdict() -> ExecutionVerdict:
    return ExecutionVerdict(
        verdict_id="vrd-001",
        action_id="act-001",
        decision=VerdictDecision.ALLOW,
        risk_level="LOW",
        risk_score=0.1,
        reason="Fresh evidence verified",
        receipt_id="rcpt-001",
        action_digest="sha256:abc",
        lease_id="lse-001",
        lease_token="ltok-001",
        certificate_id="cert-001",
        certificate_token="ctok-001",
        effect_footprint={"writes": ["order:42"]},
        approval_id="apr-001",
    )


class TestPythonSdkGuards(unittest.TestCase):
    def test_langgraph_guard_propagates_lease_and_blocks_on_commit_drift(self) -> None:
        mock_client = MagicMock()
        mock_client.evaluate_action.return_value = _allow_verdict()
        mock_client.execute_action.return_value = {
            "decision": "REVALIDATE",
            "reason": "Evidence stale at commit",
            "receipt_id": "rcpt-002",
            "risk_score": 0.9,
        }

        guard = CCKLangGraphGuard(client=mock_client, agent_id="agt-lg", verify_commit=True)
        res = guard.check_tool_call("shipping.dispatch", {"order_id": "order:42", "amount_usd": 120})

        self.assertFalse(res["allowed"])
        self.assertEqual(res["decision"], "REVALIDATE")
        self.assertEqual(res["lease_id"], "lse-001")

        commit_action = mock_client.execute_action.call_args[0][0]
        self.assertEqual(commit_action.lease_id, "lse-001")
        self.assertEqual(commit_action.lease_token, "ltok-001")
        self.assertEqual(commit_action.certificate_id, "cert-001")
        self.assertEqual(commit_action.certificate_token, "ctok-001")
        self.assertEqual(commit_action.effect_footprint, {"writes": ["order:42"]})
        self.assertEqual(commit_action.approval_id, "apr-001")

    def test_openai_guard_raises_approval_required_on_commit_require_approval(self) -> None:
        mock_client = MagicMock()
        mock_client.evaluate_action.return_value = _allow_verdict()
        mock_client.execute_action.return_value = {
            "decision": "REQUIRE_APPROVAL",
            "reason": "Step-up approval required at commit time",
            "receipt_id": "rcpt-003",
            "approval_id": "apr-commit",
        }
        handler = MagicMock()

        guard = CCKOpenAIGuard(client=mock_client, agent_id="agt-oai", verify_commit=True)
        with self.assertRaises(CCKApprovalRequiredError) as ctx:
            guard.execute_tool_call(
                tool_call_id="call_123",
                function_name="payment.wire_transfer",
                arguments={"account_id": "acct:7", "amount_usd": 5000},
                handler=handler,
            )

        handler.assert_not_called()
        self.assertEqual(ctx.exception.verdict.decision, VerdictDecision.REQUIRE_APPROVAL)
        self.assertEqual(ctx.exception.verdict.approval_id, "apr-commit")

        commit_action = mock_client.execute_action.call_args[0][0]
        self.assertEqual(commit_action.lease_id, "lse-001")
        self.assertEqual(commit_action.lease_token, "ltok-001")
        self.assertEqual(commit_action.effect_footprint, {"writes": ["order:42"]})

    def test_openai_guard_executes_handler_when_commit_allows(self) -> None:
        mock_client = MagicMock()
        mock_client.evaluate_action.return_value = _allow_verdict()
        mock_client.execute_action.return_value = {"decision": "ALLOW", "receipt_id": "rcpt-ok"}
        handler = MagicMock(return_value={"dispatched": True})

        guard = CCKOpenAIGuard(client=mock_client, agent_id="agt-oai", verify_commit=True)
        result = guard.execute_tool_call(
            tool_call_id="call_999",
            function_name="shipping.dispatch",
            arguments={"order_id": "order:42"},
            handler=handler,
        )

        handler.assert_called_once_with({"order_id": "order:42"})
        self.assertEqual(result["output"], {"dispatched": True})

    def test_openai_guard_raises_blocked_on_commit_block(self) -> None:
        mock_client = MagicMock()
        mock_client.evaluate_action.return_value = _allow_verdict()
        mock_client.execute_action.return_value = {
            "decision": "BLOCK",
            "reason": "Lease invalidated prior to commit",
        }
        handler = MagicMock()

        guard = CCKOpenAIGuard(client=mock_client, agent_id="agt-oai", verify_commit=True)
        with self.assertRaises(CCKActionBlockedError):
            guard.execute_tool_call(
                tool_call_id="call_blk",
                function_name="shipping.dispatch",
                arguments={"order_id": "order:42"},
                handler=handler,
            )
        handler.assert_not_called()


if __name__ == "__main__":
    unittest.main()
