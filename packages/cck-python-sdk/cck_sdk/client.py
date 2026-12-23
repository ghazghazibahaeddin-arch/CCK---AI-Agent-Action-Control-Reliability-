"""CCK Official Python Client."""

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional
from urllib.parse import quote, quote_plus

try:
    import httpx
except ImportError:
    httpx = None  # type: ignore

from cck_sdk.exceptions import CCKActionBlockedError, CCKConnectionError, CCKError
from cck_sdk.models import (
    ActionSeverity,
    AgentAction,
    DecisionReceipt,
    ExecutionVerdict,
    PolicyMatch,
    VerdictDecision,
)


class CCKClient:
    """Client for interacting with the CCK Action Gate and Reliability Control Plane."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        tenant_id: Optional[str] = None,
        timeout: float = 10.0,
        max_retries: int = 2,
    ) -> None:
        self.base_url = (base_url or os.getenv("CCK_BASE_URL", "http://localhost:3000")).rstrip("/")
        self.api_key = api_key or os.getenv("CCK_API_KEY")
        self.tenant_id = tenant_id or os.getenv("CCK_TENANT_ID")
        self.timeout = max(0.1, float(timeout))
        self.max_retries = max(0, int(max_retries))

    def _get_headers(self) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
            headers["x-api-key"] = self.api_key
        if self.tenant_id:
            headers["x-tenant-id"] = self.tenant_id
        return headers

    def _request_urllib(self, method: str, url: str, headers: Dict[str, str], **kwargs) -> Any:
        data_bytes = None
        if "json" in kwargs and kwargs["json"] is not None:
            data_bytes = json.dumps(kwargs["json"]).encode("utf-8")
        elif "data" in kwargs and kwargs["data"] is not None:
            raw_data = kwargs["data"]
            data_bytes = raw_data.encode("utf-8") if isinstance(raw_data, str) else raw_data

        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status_code = getattr(resp, "status", 200)
                body = resp.read().decode("utf-8")
                if status_code == 204 or not body:
                    return {}
                return json.loads(body)
        except urllib.error.HTTPError as http_err:
            raw_body = ""
            try:
                raw_body = http_err.read().decode("utf-8")
            except Exception:
                raw_body = str(http_err)
            detail = raw_body
            try:
                parsed = json.loads(raw_body)
                detail = parsed.get("detail", parsed.get("error", raw_body))
            except Exception:
                pass
            raise CCKError(f"CCK API Error [HTTP {http_err.code}]: {detail}") from http_err

    def _request(self, method: str, endpoint: str, **kwargs) -> Any:
        url = f"{self.base_url}{endpoint}"
        headers = self._get_headers()
        if "headers" in kwargs:
            headers.update(kwargs.pop("headers"))

        last_error = None
        for attempt in range(self.max_retries + 1):
            try:
                if httpx is not None:
                    with httpx.Client(timeout=self.timeout) as client:
                        resp = client.request(method, url, headers=headers, **kwargs)
                        if resp.status_code >= 400:
                            detail = resp.text
                            try:
                                parsed = resp.json()
                                detail = parsed.get("detail", parsed.get("error", resp.text))
                            except Exception:
                                pass
                            raise CCKError(f"CCK API Error [HTTP {resp.status_code}]: {detail}")
                        if resp.status_code == 204 or not resp.content:
                            return {}
                        return resp.json()
                return self._request_urllib(method, url, headers, **kwargs)
            except CCKError:
                raise
            except Exception as ex:
                last_error = ex
                if attempt == self.max_retries:
                    break
                time.sleep(min(1.0, 0.1 * (2 ** attempt)))

        raise CCKConnectionError(f"Failed to connect to CCK at {url}: {last_error}")

    def health(self) -> Dict[str, Any]:
        """Check status and health of the CCK Control Plane."""
        return self._request("GET", "/health")

    def heartbeat(self, agent_id: str) -> Dict[str, Any]:
        """Send authenticated heartbeat for agent, transitioning it to CONNECTED."""
        return self._request("POST", f"/api/v1/agents/{quote(agent_id, safe='')}/heartbeat")

    def evaluate_action(self, action: AgentAction) -> ExecutionVerdict:
        """Evaluate an action against CCK Action Gate rules."""
        payload = {
            "session_id": action.session_id,
            "agent": {
                "agent_id": action.agent.agent_id,
                "name": action.agent.name,
                "trust_tier": action.agent.trust_tier,
                "tenant_id": action.agent.tenant_id,
            },
            "capability": action.capability,
            "target": action.target,
            "command": action.command,
            "entity_id": action.entity_id,
            "tool_id": action.tool_id,
            "delegation_id": action.delegation_id,
            "contract_id": action.contract_id,
            "approval_id": action.approval_id,
            "lease_id": action.lease_id or action.certificate_id,
            "lease_token": action.lease_token or action.certificate_token,
            "effect_footprint": action.effect_footprint,
            "amount_usd": action.amount_usd,
            "destination": action.destination,
            "trace_id": action.trace_id,
            "tenant_id": action.tenant_id or self.tenant_id,
            "idempotency_key": action.idempotency_key,
            "parameters": action.parameters,
            "severity": action.severity.value if isinstance(action.severity, ActionSeverity) else action.severity,
        }
        data = self._request("POST", "/api/v1/actions/evaluate", json=payload)
        matched = [
            PolicyMatch(
                rule_id=m.get("rule_id", ""),
                rule_name=m.get("rule_name", ""),
                effect=m.get("effect", ""),
                reason=m.get("reason", ""),
                risk_score=float(m.get("risk_score", 0.0)),
            )
            for m in data.get("matched_policies", [])
        ]
        raw_decision = data.get("decision", "BLOCK")
        try:
            decision = VerdictDecision(raw_decision)
        except ValueError:
            decision = VerdictDecision.BLOCK
        return ExecutionVerdict(
            verdict_id=str(data.get("verdict_id") or ""),
            action_id=str(data.get("action_id") or ""),
            decision=decision,
            risk_level=str(data.get("risk_level") or "UNKNOWN"),
            risk_score=float(data.get("risk_score", 1.0)),
            reason=str(data.get("reason") or ""),
            matched_policies=matched,
            remediation_suggestions=data.get("remediation_suggestions", []) or [],
            evaluated_at=data.get("evaluated_at"),
            shadow_mode=bool(data.get("shadow_mode", False)),
            receipt_id=data.get("receipt_id"),
            action_digest=data.get("action_digest"),
            lease_id=data.get("lease_id") or data.get("certificate_id"),
            lease_token=data.get("lease_token") or data.get("certificate_token"),
            certificate_id=data.get("certificate_id") or data.get("lease_id"),
            certificate_token=data.get("certificate_token") or data.get("lease_token"),
            effect_footprint=data.get("effect_footprint"),
            approval_id=data.get("approval_id"),
        )

    def execute_action(
        self,
        action: AgentAction,
        downstream_url: Optional[str] = None,
        downstream_method: str = "POST",
        downstream_headers: Optional[Dict[str, str]] = None,
        downstream_body: Optional[Any] = None,
        allow_loopback: bool = False,
        project_id: Optional[str] = None,
        timeout_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Execute an action through CCK HTTP Action Gateway Proxy."""
        payload: Dict[str, Any] = {
            "session_id": action.session_id,
            "agent": {
                "agent_id": action.agent.agent_id,
                "name": action.agent.name,
                "trust_tier": action.agent.trust_tier,
                "tenant_id": action.agent.tenant_id,
            },
            "capability": action.capability,
            "target": action.target,
            "command": action.command,
            "entity_id": action.entity_id,
            "tool_id": action.tool_id,
            "delegation_id": action.delegation_id,
            "contract_id": action.contract_id,
            "approval_id": action.approval_id,
            "lease_id": action.lease_id or action.certificate_id,
            "lease_token": action.lease_token or action.certificate_token,
            "certificate_id": action.certificate_id or action.lease_id,
            "certificate_token": action.certificate_token or action.lease_token,
            "effect_footprint": action.effect_footprint,
            "amount_usd": action.amount_usd,
            "destination": action.destination,
            "trace_id": action.trace_id,
            "tenant_id": action.tenant_id or self.tenant_id,
            "idempotency_key": action.idempotency_key,
            "parameters": action.parameters,
            "severity": action.severity.value if isinstance(action.severity, ActionSeverity) else action.severity,
            "downstream_method": downstream_method,
            "allow_loopback": allow_loopback,
        }
        if downstream_url:
            payload["downstream_url"] = downstream_url
        if downstream_headers:
            payload["downstream_headers"] = downstream_headers
        if downstream_body is not None:
            payload["downstream_body"] = downstream_body
        if project_id:
            payload["project_id"] = project_id
        if timeout_ms is not None:
            payload["timeout_ms"] = timeout_ms

        url = f"{self.base_url}/api/v1/gateway/execute"
        headers = self._get_headers()
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status_code = getattr(resp, "status", 200)
                body = resp.read().decode("utf-8")
                parsed = json.loads(body) if body else {}
                parsed["http_status"] = status_code
                return parsed
        except urllib.error.HTTPError as http_err:
            raw_body = http_err.read().decode("utf-8")
            try:
                parsed = json.loads(raw_body)
            except Exception:
                parsed = {}
            if http_err.code in (202, 403, 409, 422) and parsed.get("decision"):
                parsed["http_status"] = http_err.code
                return parsed
            detail = parsed.get("detail", parsed.get("error", raw_body)) if isinstance(parsed, dict) else raw_body
            raise CCKError(f"CCK Gateway Error [HTTP {http_err.code}]: {detail}") from http_err
        except Exception as ex:
            raise CCKConnectionError(f"Failed to connect to CCK Gateway at {url}: {ex}") from ex

    def register_entity(
        self,
        entity_id: str,
        entity_type: str = "resource",
        display_name: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Register or update an explicit entity in the CCK Entity Registry."""
        return self._request(
            "POST",
            "/api/v1/entities",
            json={
                "entity_id": entity_id,
                "entity_type": entity_type,
                "display_name": display_name or entity_id,
                "metadata": metadata,
            },
        )

    def replay_decision(
        self,
        receipt_id: Optional[str] = None,
        action_id: Optional[str] = None,
        parameters: Optional[Dict[str, Any]] = None,
        analysis_mode: str = "both",
    ) -> Dict[str, Any]:
        """Replay a historical snapshot or analyze current-state causal drift."""
        return self._request(
            "POST",
            "/api/v1/replay/decision",
            json={
                "receipt_id": receipt_id,
                "action_id": action_id,
                "parameters": parameters or {},
                "analysis_mode": analysis_mode,
            },
        )

    def record_evidence(
        self,
        entity_id: str,
        field_name: str,
        value: Any,
        source: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record external evidence updating an entity fact."""
        return self._request(
            "POST",
            "/api/v1/webhooks/ingest",
            json={
                "entity_id": entity_id,
                "field_name": field_name,
                "value": value,
                "source": source or "python-sdk",
                "payload": payload,
                "idempotency_key": idempotency_key,
                "trace_id": trace_id,
            },
        )

    def evaluate_freshness(self, entity_id: str, field_name: str) -> Dict[str, Any]:
        """Evaluate adaptive freshness state of a fact."""
        return self._request(
            "POST",
            "/api/v1/freshness/evaluate",
            json={"entity_id": entity_id, "field_name": field_name},
        )

    def evaluate_permissions(
        self,
        agent_id: str,
        tool_id: str,
        resource: str = "*",
        action: str = "*",
        requested_scopes: Optional[list] = None,
    ) -> Dict[str, Any]:
        """Evaluate least-privilege effective permissions via Permission Graph."""
        return self._request(
            "POST",
            "/api/v1/permissions/evaluate",
            json={
                "agent_id": agent_id,
                "tool_id": tool_id,
                "resource": resource,
                "action": action,
                "requested_scopes": requested_scopes or [],
            },
        )

    def mcp_gateway_call(
        self,
        agent_id: str,
        tool_name: str,
        target: str,
        arguments: Optional[Dict[str, Any]] = None,
        entity_id: Optional[str] = None,
        required_fact_field: Optional[str] = None,
        lease_id: Optional[str] = None,
        lease_token: Optional[str] = None,
        certificate_id: Optional[str] = None,
        certificate_token: Optional[str] = None,
        effect_footprint: Optional[Dict[str, Any]] = None,
        approval_id: Optional[str] = None,
        secret_ref: Optional[str] = None,
        secret_scope: Optional[str] = None,
        session_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute a downstream MCP tool through CCK Runtime Enforcement Gateway."""
        return self._request(
            "POST",
            "/api/v1/mcp/gateway/invoke",
            json={
                "agent_id": agent_id,
                "tool_name": tool_name,
                "target": target,
                "arguments": arguments or {},
                "entity_id": entity_id,
                "required_fact_field": required_fact_field,
                "lease_id": lease_id,
                "lease_token": lease_token,
                "certificate_id": certificate_id,
                "certificate_token": certificate_token,
                "effect_footprint": effect_footprint,
                "approval_id": approval_id,
                "secret_ref": secret_ref,
                "secret_scope": secret_scope,
                "session_id": session_id,
                "trace_id": trace_id,
                "idempotency_key": idempotency_key,
            },
        )

    def get_public_keys(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/crypto/public-keys")

    def fetch_jwks(self) -> Dict[str, Any]:
        return self._request("GET", "/.well-known/cck-jwks.json")

    def rotate_signing_key(self) -> Dict[str, Any]:
        return self._request("POST", "/api/v1/crypto/keys/rotate", json={})

    def verify_receipt_public(self, receipt_id: str) -> Dict[str, Any]:
        return self._request("GET", f"/api/v1/receipts/{quote(receipt_id, safe='')}/verify-public")

    def verify_portable_receipt(
        self,
        receipt: Dict[str, Any],
        public_key_pem: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/receipts/verify-portable",
            json={"receipt": receipt, "public_key_pem": public_key_pem},
        )

    def reconcile_execution(
        self,
        execution_id: str,
        outcome: Optional[str] = None,
        reconciliation_url: Optional[str] = None,
        allow_loopback: bool = False,
        detail: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/executions/{quote(execution_id, safe='')}/reconcile",
            json={
                "outcome": outcome,
                "reconciliation_url": reconciliation_url,
                "allow_loopback": allow_loopback,
                "detail": detail,
            },
        )

    def compensate_execution(
        self,
        execution_id: str,
        reason: Optional[str] = None,
        compensation_url: Optional[str] = None,
        allow_loopback: bool = False,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/executions/{quote(execution_id, safe='')}/compensate",
            json={
                "reason": reason,
                "compensation_url": compensation_url,
                "allow_loopback": allow_loopback,
                "payload": payload,
            },
        )

    def get_gateway_coverage(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/gateway/coverage")

    def list_leases(
        self,
        status: Optional[str] = None,
        entity_id: Optional[str] = None,
        capability: Optional[str] = None,
    ) -> list:
        """List active/invalidated/consumed Causal Leases for the active tenant."""
        parts = []
        if status:
            parts.append(f"status={quote_plus(status)}")
        if entity_id:
            parts.append(f"entity_id={quote_plus(entity_id)}")
        if capability:
            parts.append(f"capability={quote_plus(capability)}")
        suffix = f"?{'&'.join(parts)}" if parts else ""
        return self._request("GET", f"/api/v1/leases{suffix}")

    def get_lease(self, lease_id: str) -> Dict[str, Any]:
        """Retrieve a single Causal Lease by ID."""
        return self._request("GET", f"/api/v1/leases/{quote(lease_id, safe='')}")

    def revoke_lease(self, lease_id: str, reason: Optional[str] = None) -> Dict[str, Any]:
        """Manually revoke an open Causal Lease and emit a CausalImpactEvent."""
        return self._request(
            "POST",
            f"/api/v1/leases/{quote(lease_id, safe='')}/revoke",
            json={"reason": reason},
        )

    def list_causal_impacts(
        self,
        entity_id: Optional[str] = None,
        trigger_type: Optional[str] = None,
    ) -> list:
        """List structured Causal Impact Engine events for the active tenant."""
        parts = []
        if entity_id:
            parts.append(f"entity_id={quote_plus(entity_id)}")
        if trigger_type:
            parts.append(f"trigger_type={quote_plus(trigger_type)}")
        suffix = f"?{'&'.join(parts)}" if parts else ""
        return self._request("GET", f"/api/v1/causal/impacts{suffix}")

    def evaluate_conflict(
        self,
        entity_id: str,
        field_name: str,
        manual_winner_observation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Evaluate multi-source conflict state for a fact."""
        return self._request(
            "POST",
            "/api/v1/conflicts/evaluate",
            json={
                "entity_id": entity_id,
                "field_name": field_name,
                "manual_winner_observation_id": manual_winner_observation_id,
            },
        )

    def run_smart_revalidation(
        self,
        mode: str = "DELTA",
        entity_id: Optional[str] = None,
        field_name: Optional[str] = None,
        source_id: Optional[str] = None,
        refresh_budget: int = 10,
    ) -> Dict[str, Any]:
        """Plan and run selective smart revalidation or delta refresh."""
        return self._request(
            "POST",
            "/api/v1/revalidation/plan-and-run",
            json={
                "mode": mode,
                "entity_id": entity_id,
                "field_name": field_name,
                "source_id": source_id,
                "refresh_budget": refresh_budget,
            },
        )

    def lease_ephemeral_secret(
        self,
        secret_ref: str,
        agent_id: str,
        tool_id: str,
        requested_scope: str,
        resource_scope: str = "*",
        purpose: str = "runtime_invocation",
        ttl_seconds: int = 60,
    ) -> Dict[str, Any]:
        """Request a short-lived scoped secret lease handle (never returns raw secret)."""
        return self._request(
            "POST",
            "/api/v1/secrets/lease",
            json={
                "secret_ref": secret_ref,
                "agent_id": agent_id,
                "tool_id": tool_id,
                "requested_scope": requested_scope,
                "resource_scope": resource_scope,
                "purpose": purpose,
                "ttl_seconds": ttl_seconds,
            },
        )

    def evaluate_data_flow(self, destination: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate Data Flow & Leakage Guard policy for a destination."""
        return self._request(
            "POST",
            "/api/v1/data-flow/evaluate",
            json={"destination": destination, "payload": payload},
        )

    def evaluate_egress(
        self,
        url: str,
        tool_id: str = "*",
        agent_id: str = "*",
        method: str = "POST",
    ) -> Dict[str, Any]:
        """Evaluate Network Egress Policy against destination URL & DNS resolution."""
        return self._request(
            "POST",
            "/api/v1/egress/evaluate",
            json={"url": url, "tool_id": tool_id, "agent_id": agent_id, "method": method},
        )

    def run_safe_replay(self, replay_pack_id: str) -> Dict[str, Any]:
        """Execute a declarative sanitized safe replay pack in dry-run isolation."""
        return self._request("POST", f"/api/v1/replay-packs/safe/{quote(replay_pack_id, safe='')}/run")

    def compute_source_health(self, source_id: str, is_public: Optional[bool] = None) -> Dict[str, Any]:
        """Compute live Source Health Profile from Change Radar & Freshness metrics."""
        payload: Dict[str, Any] = {}
        if is_public is not None:
            payload["is_public"] = is_public
        return self._request("POST", f"/api/v1/sources/{quote(source_id, safe='')}/health/compute", json=payload)

    def run_connector_harness(self, manifest: Dict[str, Any], sample_items: Optional[list] = None) -> Dict[str, Any]:
        """Execute CCK 12-check Connector Test Harness against a connector manifest."""
        return self._request("POST", "/api/v1/connectors/harness/run", json={"manifest": manifest, "sample_items": sample_items})

    def evaluate_pr_guardian(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate GitHub PR tool/MCP/policy diffs via CCK PR Guardian."""
        return self._request("POST", "/api/v1/pr-guardian/evaluate", json=payload)

    def create_trust_profile(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Publish or record a signed CCK Trust Profile."""
        return self._request("POST", "/api/v1/trust/profiles", json=payload)

    def search_trust_registry(self, query: str = "") -> list:
        """Discover verified MCP tools and connectors in the public CCK Trust Registry."""
        suffix = f"?q={quote_plus(query)}" if query else ""
        return self._request("GET", f"/api/v1/trust/registry{suffix}")

    def list_pending_approvals(self) -> list:
        """List pending human-in-the-loop approval requests."""
        return self._request("GET", "/api/v1/approvals")

    def resolve_approval(
        self,
        approval_id: str,
        approved: bool,
        reviewer: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Resolve a pending human-in-the-loop approval request."""
        payload: Dict[str, Any] = {"approved": approved}
        if reviewer is not None:
            payload["reviewer"] = reviewer
        if notes is not None:
            payload["notes"] = notes
        return self._request("POST", f"/api/v1/approvals/{quote(approval_id, safe='')}/resolve", json=payload)

    def list_facts(self) -> list:
        """List grounded facts registered for the active tenant."""
        return self._request("GET", "/api/v1/facts")

    def get_receipt(self, receipt_id: str, share_token: Optional[str] = None) -> DecisionReceipt:
        """Retrieve durable decision receipt (by auth or signed share token)."""
        suffix = f"?share=true&share_token={quote_plus(share_token)}" if share_token else ""
        data = self._request("GET", f"/api/v1/receipts/{quote(receipt_id, safe='')}{suffix}")
        action = data.get("action") or {}
        verdict = data.get("verdict") or {}
        matched = data.get("matched_policies") or []
        audit_ref = data.get("audit_ref") or {}
        proof = data.get("proof") or {}
        first_policy = matched[0] if isinstance(matched, list) and len(matched) > 0 and isinstance(matched[0], dict) else {}

        return DecisionReceipt(
            receipt_id=str(data.get("receipt_id") or ""),
            action_id=str(data.get("action_id") or ""),
            decision=str(data.get("decision") or data.get("status") or verdict.get("decision") or ""),
            agent_id=str(data.get("agent_id") or ""),
            tenant_id=str(data.get("tenant_id") or ""),
            project_id=str(data.get("project_id") or ""),
            capability=str(data.get("capability") or action.get("capability") or ""),
            target_resource=str(data.get("target_resource") or action.get("target") or ""),
            risk_score=float(data.get("risk_score") if data.get("risk_score") is not None else verdict.get("risk_score", 0.0)),
            timestamp=str(data.get("timestamp") or ""),
            rule_name=str(data.get("rule_name") or first_policy.get("name") or first_policy.get("rule_id") or ""),
            receipt_hash=str(data.get("receipt_hash") or proof.get("payload_digest") or audit_ref.get("action_hash") or ""),
            verified_chain_status=bool(
                data.get("verified_chain_status")
                if data.get("verified_chain_status") is not None
                else bool(audit_ref.get("action_hash") and (proof.get("hmac_signature") or audit_ref.get("audit_id")))
            ),
            causal_lease_ref=data.get("causal_lease_ref"),
            effect_footprint=data.get("effect_footprint"),
            effect_verification=data.get("effect_verification"),
            causal_impact_refs=list(data.get("causal_impact_refs") or []),
        )

    # ------------------------------------------------------------------
    # Verifiable Proof Links (Selective Disclosure)
    # ------------------------------------------------------------------
    def create_proof_link(
        self,
        receipt_id: str,
        disclosure_preset: str = "MINIMAL_AUDITOR",
        disclosed_fields: Optional[list] = None,
        ttl_seconds: Optional[int] = None,
        max_views: Optional[int] = None,
        passcode: Optional[str] = None,
        audience_hint: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"disclosure_preset": disclosure_preset}
        if disclosed_fields is not None:
            payload["disclosed_fields"] = disclosed_fields
        if ttl_seconds is not None:
            payload["ttl_seconds"] = ttl_seconds
        if max_views is not None:
            payload["max_views"] = max_views
        if passcode is not None:
            payload["passcode"] = passcode
        if audience_hint is not None:
            payload["audience_hint"] = audience_hint
        return self._request(
            "POST",
            f"/api/v1/receipts/{quote(receipt_id, safe='')}/proof-links",
            json=payload,
        )

    def verify_public_proof_link(
        self,
        proof_id: str,
        token: str,
        passcode: Optional[str] = None,
    ) -> Dict[str, Any]:
        headers = {"x-proof-token": token}
        if passcode:
            headers["x-proof-passcode"] = passcode
        return self._request(
            "GET",
            f"/api/v1/public/proofs/{quote(proof_id, safe='')}/json?token={quote_plus(token)}",
            headers=headers,
        )

    def revoke_proof_link(self, proof_id: str, reason: Optional[str] = None) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/proof-links/{quote(proof_id, safe='')}/revoke",
            json={"reason": reason},
        )

    # ------------------------------------------------------------------
    # Effect Contracts: Catalog, Versioning, Conformance, Execution
    # ------------------------------------------------------------------
    def list_contract_catalog(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/contracts/catalog")

    def install_contract_template(
        self,
        template_id: str,
        agent_id: Optional[str] = None,
        name: Optional[str] = None,
        target_resource: Optional[str] = None,
        spending_ceiling: Optional[float] = None,
        expiration_iso: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if agent_id is not None:
            payload["agent_id"] = agent_id
        if name is not None:
            payload["name"] = name
        if target_resource is not None:
            payload["target_resource"] = target_resource
        if spending_ceiling is not None:
            payload["spending_ceiling"] = spending_ceiling
        if expiration_iso is not None:
            payload["expiration_iso"] = expiration_iso
        return self._request(
            "POST",
            f"/api/v1/contracts/catalog/{quote(template_id, safe='')}/install",
            json=payload,
        )

    def run_contract_conformance_test(
        self,
        contract_id: str,
        downstream_probe_url: Optional[str] = None,
        allow_loopback: bool = False,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if downstream_probe_url is not None:
            payload["downstream_probe_url"] = downstream_probe_url
            payload["allow_loopback"] = allow_loopback
        return self._request(
            "POST",
            f"/api/v1/contracts/{quote(contract_id, safe='')}/conformance-test",
            json=payload,
        )

    def create_contract_version(
        self,
        contract_id: str,
        version: Optional[str] = None,
        spending_ceiling: Optional[float] = None,
        target_resource: Optional[str] = None,
        effect_footprint: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if version is not None:
            payload["version"] = version
        if spending_ceiling is not None:
            payload["spending_ceiling"] = spending_ceiling
        if target_resource is not None:
            payload["target_resource"] = target_resource
        if effect_footprint is not None:
            payload["effect_footprint"] = effect_footprint
        return self._request(
            "POST",
            f"/api/v1/contracts/{quote(contract_id, safe='')}/versions",
            json=payload,
        )

    def publish_contract(self, contract_id: str) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/contracts/{quote(contract_id, safe='')}/publish",
            json={},
        )

    def execute_contract(
        self,
        contract_id: str,
        idempotency_key: str,
        parameters: Optional[Dict[str, Any]] = None,
        execution_id: Optional[str] = None,
        simulate_unknown: bool = False,
        downstream_url: Optional[str] = None,
        downstream_method: str = "POST",
        allow_loopback: bool = False,
        approval_id: Optional[str] = None,
        lease_id: Optional[str] = None,
        lease_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "idempotency_key": idempotency_key,
            "parameters": parameters or {},
            "simulate_unknown": simulate_unknown,
            "downstream_method": downstream_method,
            "allow_loopback": allow_loopback,
        }
        if execution_id is not None:
            payload["execution_id"] = execution_id
        if downstream_url is not None:
            payload["downstream_url"] = downstream_url
        if approval_id is not None:
            payload["approval_id"] = approval_id
        if lease_id is not None:
            payload["lease_id"] = lease_id
        if lease_token is not None:
            payload["lease_token"] = lease_token

        url = f"{self.base_url}/api/v1/contracts/{quote(contract_id, safe='')}/execute"
        headers = self._get_headers()
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status_code = getattr(resp, "status", 200)
                body = resp.read().decode("utf-8")
                parsed = json.loads(body) if body else {}
                parsed["http_status"] = status_code
                return parsed
        except urllib.error.HTTPError as http_err:
            raw_body = http_err.read().decode("utf-8")
            try:
                parsed = json.loads(raw_body)
            except Exception:
                parsed = {}
            if http_err.code in (202, 403, 409, 422) and isinstance(parsed, dict) and (
                parsed.get("decision") or parsed.get("state") or parsed.get("error")
            ):
                parsed["http_status"] = http_err.code
                return parsed
            detail = parsed.get("detail", parsed.get("error", raw_body)) if isinstance(parsed, dict) else raw_body
            raise CCKError(f"CCK Contract Error [HTTP {http_err.code}]: {detail}") from http_err
        except Exception as ex:
            raise CCKConnectionError(f"Failed to connect to CCK Contract Execute at {url}: {ex}") from ex

    # ------------------------------------------------------------------
    # Cross-Company Causal Exchange
    # ------------------------------------------------------------------
    def get_exchange_identity(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/exchange/identity")

    def register_exchange_partner(
        self,
        partner_org_ref: str,
        partner_name: str,
        public_key_pem: str,
        partner_domain: Optional[str] = None,
        key_id: Optional[str] = None,
        allowed_event_types: Optional[list] = None,
        allowed_entity_prefixes: Optional[list] = None,
        direction: str = "BIDIRECTIONAL",
        webhook_url: Optional[str] = None,
        allow_loopback: bool = False,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "partner_org_ref": partner_org_ref,
            "partner_name": partner_name,
            "public_key_pem": public_key_pem,
            "direction": direction,
            "allow_loopback": allow_loopback,
        }
        if partner_domain is not None:
            payload["partner_domain"] = partner_domain
        if key_id is not None:
            payload["key_id"] = key_id
        if allowed_event_types is not None:
            payload["allowed_event_types"] = allowed_event_types
        if allowed_entity_prefixes is not None:
            payload["allowed_entity_prefixes"] = allowed_entity_prefixes
        if webhook_url is not None:
            payload["webhook_url"] = webhook_url
        return self._request("POST", "/api/v1/exchange/partners", json=payload)

    def revoke_exchange_partner(self, partner_id: str) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/exchange/partners/{quote(partner_id, safe='')}/revoke",
            json={},
        )

    def create_partner_invitation(
        self,
        target_org_name: Optional[str] = None,
        allowed_event_types: Optional[list] = None,
        allowed_entity_prefixes: Optional[list] = None,
        ttl_days: int = 14,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"ttl_days": ttl_days}
        if target_org_name is not None:
            payload["target_org_name"] = target_org_name
        if allowed_event_types is not None:
            payload["allowed_event_types"] = allowed_event_types
        if allowed_entity_prefixes is not None:
            payload["allowed_entity_prefixes"] = allowed_entity_prefixes
        return self._request("POST", "/api/v1/exchange/invitations", json=payload)

    def accept_partner_invitation(self, invite_code_or_id: str) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/exchange/invitations/{quote(invite_code_or_id, safe='')}/accept",
            json={},
        )

    def emit_exchange_event(
        self,
        entity_id: str,
        field_name: str,
        value: Any = "updated",
        event_type: str = "FACT_UPDATE",
        partner_id: Optional[str] = None,
        target_partner_ref: Optional[str] = None,
        invalidate_dependents: bool = True,
        proof_receipt_id: Optional[str] = None,
        ttl_seconds: int = 3600,
        source_sequence: Optional[int] = None,
        allow_loopback: bool = False,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "entity_id": entity_id,
            "field_name": field_name,
            "value": value,
            "event_type": event_type,
            "invalidate_dependents": invalidate_dependents,
            "ttl_seconds": ttl_seconds,
            "allow_loopback": allow_loopback,
        }
        if partner_id is not None:
            payload["partner_id"] = partner_id
        if target_partner_ref is not None:
            payload["target_partner_ref"] = target_partner_ref
        if proof_receipt_id is not None:
            payload["proof_receipt_id"] = proof_receipt_id
        if source_sequence is not None:
            payload["source_sequence"] = source_sequence
        return self._request("POST", "/api/v1/exchange/emit", json=payload)

    def receive_exchange_event(self, envelope: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", "/api/v1/exchange/receive", json={"envelope": envelope})

    def list_exchange_events(self) -> list:
        return self._request("GET", "/api/v1/exchange/events")

    # ------------------------------------------------------------------
    # Product-Led Growth Journey
    # ------------------------------------------------------------------
    def get_growth_journey(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/growth/journey")

    # ------------------------------------------------------------------
    # Three Viral Experiences: Playground, GitHub Impact, Causal Room
    # ------------------------------------------------------------------
    def evaluate_playground(
        self,
        scenario_id: Optional[str] = None,
        prompt: Optional[str] = None,
        trigger_type: Optional[str] = None,
        scenario: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if scenario_id is not None:
            payload["scenario_id"] = scenario_id
        if prompt is not None:
            payload["prompt"] = prompt
        if trigger_type is not None:
            payload["trigger_type"] = trigger_type
        if scenario is not None:
            payload["scenario"] = scenario
        return self._request("POST", "/api/v1/playground/evaluate", json=payload)

    def export_causal_test_pack(
        self,
        scenario_id: Optional[str] = None,
        prompt: Optional[str] = None,
        trigger_type: Optional[str] = None,
        scenario: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if scenario_id is not None:
            payload["scenario_id"] = scenario_id
        if prompt is not None:
            payload["prompt"] = prompt
        if trigger_type is not None:
            payload["trigger_type"] = trigger_type
        if scenario is not None:
            payload["scenario"] = scenario
        return self._request("POST", "/api/v1/playground/test-pack", json=payload)

    def analyze_github_change_impact(
        self,
        repository: str,
        pr_number: Optional[int] = None,
        base_sha: str = "base0000",
        head_sha: str = "head0000",
        diff_text: Optional[str] = None,
        changed_files: Optional[list] = None,
        fail_on_severity: str = "CRITICAL",
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "repository": repository,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "fail_on_severity": fail_on_severity,
        }
        if pr_number is not None:
            payload["pr_number"] = pr_number
        if diff_text is not None:
            payload["diff_text"] = diff_text
        if changed_files is not None:
            payload["changed_files"] = changed_files
        return self._request("POST", "/api/v1/github/impact/analyze", json=payload)

    def list_causal_rooms(self) -> list:
        return self._request("GET", "/api/v1/causal-rooms")

    def get_public_causal_room(self, room_id: str, token: str) -> Dict[str, Any]:
        return self._request(
            "GET",
            f"/api/v1/public/causal-rooms/{quote(room_id, safe='')}?token={quote_plus(token)}",
        )

    def submit_causal_room_evidence(self, room_id: str, envelope: Dict[str, Any]) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/causal-rooms/{quote(room_id, safe='')}/evidence",
            json={"envelope": envelope},
        )

    def resolve_causal_room(self, room_id: str, resolution_action: Optional[str] = None) -> Dict[str, Any]:
        payload = {"resolution_action": resolution_action} if resolution_action else {}
        return self._request(
            "POST",
            f"/api/v1/causal-rooms/{quote(room_id, safe='')}/resolve",
            json=payload,
        )


