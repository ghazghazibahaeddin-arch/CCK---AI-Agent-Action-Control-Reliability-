import React, { useEffect, useState } from 'react';
import { CheckCircle2, FileKey2, GitBranch, RefreshCw, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';

interface ReceiptCausalChainProps {
  receipt: {
    receipt_id: string;
    action_id: string;
    agent_id: string;
    entity_id: string;
    status: string;
    evidence?: Array<{
      evidence_id: string;
      source: string;
      payload_hash: string;
      observed_at: string;
      integrity_status?: string;
    }>;
    dependency?: {
      dep_id?: string;
      required_fact_entity?: string;
      required_fact_field?: string;
      max_age_seconds?: number;
      drift_detected?: boolean;
    };
    matched_policies?: Array<{ rule_id: string; name: string }>;
    proof?: {
      payload_digest?: string;
      hmac_signature?: string;
      algorithm?: string;
      key_id?: string;
      ed25519_signature?: string;
    };
    certificate_ref?: {
      certificate_id: string;
      action_digest: string;
      expires_at: string;
      nonce?: string;
      kid?: string;
    };
    causal_lease_ref?: {
      lease_id: string;
      certificate_id: string;
      status?: string;
      action_digest: string;
      expires_at: string;
      invalidated_by_impact_id?: string;
    };
    effect_footprint?: {
      expected_direct_effects: string[];
      expected_indirect_effects: string[];
      affected_resources: string[];
      downstream_operation: string;
      verification_method: string;
      expected_status_range?: [number, number];
      expected_response_fields?: Record<string, unknown>;
    };
    effect_verification?: {
      status: 'VERIFIED' | 'MISMATCH' | 'UNCERTAIN' | 'NOT_EXECUTED' | 'PENDING_VERIFICATION';
      verification_method: string;
      expected_effects: string[];
      matched_effects: string[];
      unmet_effects: string[];
      affected_resources: string[];
      actual_status: number | null;
      actual_downstream_ref?: string;
      actual_effect_summary: string;
      downstream_dispatched: boolean;
      verified_at: string;
      proof_digest?: string;
    };
    causal_impact_refs?: Array<{
      impact_id: string;
      trigger_type: string;
      trigger_ref: string;
      reason: string;
      created_at: string;
    }>;
    historical_snapshot?: {
      inputs_digest?: string;
      action_digest?: string;
      dependency_graph_version?: number;
      policy_version_digest?: string;
      fact_snapshots?: Array<{
        entity_id: string;
        field_name: string;
        version: number;
        state: string;
        source: string;
        source_event_id?: string;
        source_sequence?: number;
      }>;
      evidence_snapshots?: Array<{
        evidence_id: string;
        source: string;
        payload_hash: string;
        integrity_status?: string;
      }>;
      dependency_snapshots?: Array<{
        dep_id: string;
        action_capability: string;
        required_fact_entity: string;
        required_fact_field: string;
        max_age_seconds: number;
      }>;
      contract_snapshot?: {
        contract_id: string;
        status: string;
        expires_at: string;
        contract_version: string;
      };
      delegation_snapshot?: {
        delegation_id: string;
        status: string;
        hop_depth: number;
        chain_digest: string;
      };
      approval_snapshot?: {
        approval_id: string;
        status: string;
        reviewer?: string;
        action_digest?: string;
        consumed_at?: string;
      };
      effect_footprint?: {
        expected_direct_effects: string[];
        expected_indirect_effects: string[];
        affected_resources: string[];
        downstream_operation: string;
        verification_method: string;
        expected_status_range?: [number, number];
      };
    };
  };
  isDark: boolean;
  bgSubtle: string;
  borderSubtle: string;
  textMuted: string;
  authFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onNotification: (msg: string, type?: 'success' | 'error' | 'info') => void;
}

interface LiveCertificateMeta {
  certificate_id: string;
  lease_id?: string;
  status: string;
  invalidated_reason?: string;
  invalidated_by_impact_id?: string;
  consumed_at?: string;
  revoked_at?: string;
  expires_at: string;
}

interface LiveExecutionMeta {
  execution_id: string;
  state: string;
  lease_id?: string;
  causal_impact_id?: string;
  reconciliation_status?: string;
  downstream_called?: boolean;
  effect_footprint?: {
    expected_direct_effects: string[];
    affected_resources: string[];
    expected_status_range?: [number, number];
    downstream_operation?: string;
  };
  effect_verification?: {
    status: 'VERIFIED' | 'MISMATCH' | 'UNCERTAIN' | 'NOT_EXECUTED' | 'PENDING_VERIFICATION';
    actual_status: number | null;
    proof_digest?: string;
    unmet_effects: string[];
    actual_effect_summary: string;
  };
  transitions?: Array<{ from: string; to: string; timestamp: string; reason: string }>;
}

interface SigVerifyResult {
  verified: boolean;
  ed25519_valid?: boolean;
  public_key_kid?: string;
  public_key_status?: string;
  tampered?: boolean;
  computed_digest?: string;
}

interface HistoricalReplayResult {
  mode?: string;
  live_state_queried?: boolean;
  inputs_digest_verified?: boolean;
  inputs_digest?: string | null;
  historical_decision?: string;
  historical_risk_score?: number;
  historical_reasoning?: string;
  historical_evaluated_at?: string | null;
  historical_fact_count?: number;
  historical_evidence_count?: number;
}

interface CausalDriftResult {
  mode?: string;
  live_state_queried?: boolean;
  downstream_called?: boolean;
  original_decision?: string;
  live_decision?: string;
  live_risk_score?: number;
  live_reasoning?: string;
  decision_changed?: boolean;
  drift_detected?: boolean;
  receipt_id?: string;
  findings?: Array<{
    category: string;
    subject: string;
    historical_value?: string;
    current_value?: string;
    detail: string;
  }>;
}

interface ReplayDriftResult {
  analysis_mode?: 'historical' | 'drift' | 'both';
  historical_only?: boolean;
  historical_replay?: HistoricalReplayResult;
  causal_drift_analysis?: CausalDriftResult;
  historical_verification?: {
    inputs_digest_verified?: boolean;
    historical_decision?: string;
  };
  live_evaluation?: {
    decision?: string;
    reasoning?: string;
    reason?: string;
  };
  drift_detected?: boolean;
  causal_drift_findings?: Array<{ category: string; subject: string; detail: string }>;
}

export const ReceiptCausalChainPanel: React.FC<ReceiptCausalChainProps> = ({
  receipt,
  isDark,
  bgSubtle,
  borderSubtle,
  textMuted,
  authFetch,
  onNotification,
}) => {
  const [certMeta, setCertMeta] = useState<LiveCertificateMeta | null>(null);
  const [execMeta, setExecMeta] = useState<LiveExecutionMeta | null>(null);
  const [sigVerify, setSigVerify] = useState<SigVerifyResult | null>(null);
  const [verifyingSig, setVerifyingSig] = useState(false);
  const [replayDrift, setReplayDrift] = useState<ReplayDriftResult | null>(null);
  const [runningReplayMode, setRunningReplayMode] = useState<'historical' | 'drift' | null>(null);

  useEffect(() => {
    let cancelled = false;
    setCertMeta(null);
    setExecMeta(null);
    setSigVerify(null);
    setReplayDrift(null);

    const loadContext = async () => {
      try {
        const certId = receipt.certificate_ref?.certificate_id;
        const [certRes, execRes] = await Promise.all([
          certId ? authFetch(`/api/v1/certificates/${encodeURIComponent(certId)}`) : Promise.resolve(null),
          authFetch('/api/v1/executions'),
        ]);

        if (!cancelled && certRes && certRes.ok) {
          const cData = await certRes.json().catch(() => null);
          if (cData && !cancelled) setCertMeta(cData);
        }
        if (!cancelled && execRes.ok) {
          const list = await execRes.json().catch(() => []);
          if (Array.isArray(list) && !cancelled) {
            const found = list.find(
              (ex: any) =>
                ex.receipt_id === receipt.receipt_id ||
                ex.action_id === receipt.action_id ||
                (certId && ex.certificate_id === certId)
            );
            if (found) setExecMeta(found);
          }
        }
      } catch {
        // Optional enrichment fetch failed gracefully
      }
    };

    void loadContext();
    return () => {
      cancelled = true;
    };
  }, [receipt.receipt_id, receipt.action_id, receipt.certificate_ref?.certificate_id, authFetch]);

  const handleVerifySignature = async () => {
    setVerifyingSig(true);
    try {
      const res = await authFetch(`/api/v1/receipts/${encodeURIComponent(receipt.receipt_id)}/verify-public`);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Could not verify receipt signature', 'error');
        return;
      }
      setSigVerify(data);
      onNotification(
        data.verified ? 'Ed25519 signature and digest verified!' : 'Signature verification failed or receipt tampered!',
        data.verified ? 'success' : 'error'
      );
    } catch {
      onNotification('Verification request failed', 'error');
    } finally {
      setVerifyingSig(false);
    }
  };

  const handleRunReplay = async (analysisMode: 'historical' | 'drift') => {
    setRunningReplayMode(analysisMode);
    try {
      const res = await authFetch('/api/v1/replay/decision', {
        method: 'POST',
        body: JSON.stringify({ receipt_id: receipt.receipt_id, analysis_mode: analysisMode }),
      });
      const data = (await res.json().catch(() => ({}))) as ReplayDriftResult & { detail?: string; error?: string };
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Replay analysis failed', 'error');
        return;
      }
      setReplayDrift(data);
      if (analysisMode === 'historical') {
        const verified = Boolean(data.historical_replay?.inputs_digest_verified ?? data.historical_verification?.inputs_digest_verified);
        onNotification(
          verified
            ? 'Historical snapshot digest verified (zero live-state queries).'
            : 'Historical replay inspected; legacy snapshot lacks inputs digest.',
          verified ? 'success' : 'info'
        );
      } else {
        const findingsCount = data.causal_drift_analysis?.findings?.length ?? data.causal_drift_findings?.length ?? 0;
        const drift = Boolean(data.causal_drift_analysis?.drift_detected ?? data.drift_detected);
        onNotification(
          drift
            ? `Current-state causal drift detected (${findingsCount} change${findingsCount === 1 ? '' : 's'} since decision).`
            : 'No causal drift detected against live state.',
          drift ? 'info' : 'success'
        );
      }
    } catch {
      onNotification('Replay analysis request failed', 'error');
    } finally {
      setRunningReplayMode(null);
    }
  };

  const snap = receipt.historical_snapshot;
  const evidenceItems =
    (snap?.evidence_snapshots && snap.evidence_snapshots.length > 0 ? snap.evidence_snapshots : receipt.evidence) || [];
  const factSnaps = snap?.fact_snapshots || [];
  const depSnaps = snap?.dependency_snapshots || [];

  return (
    <div className="space-y-3 text-xs">
      {/* Supporting Evidence & Dependencies */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-1.5`}>
          <div className={`text-[10px] font-mono uppercase ${textMuted} font-bold`}>
            Supporting Evidence ({evidenceItems.length})
          </div>
          {evidenceItems.length === 0 ? (
            <div className={`text-[11px] font-mono ${textMuted}`}>No cryptographic evidence bound.</div>
          ) : (
            <div className="space-y-1">
              {evidenceItems.slice(0, 4).map((ev) => (
                <div key={ev.evidence_id} className="font-mono text-[11px] flex items-center justify-between gap-2">
                  <span className="truncate">
                    <span className="text-cyan-500 font-semibold">{ev.evidence_id}</span> ({ev.source})
                  </span>
                  <span
                    className={`px-1.5 py-0.5 rounded text-[9px] font-bold shrink-0 ${
                      ev.integrity_status === 'REVOKED' || ev.integrity_status === 'EXPIRED' || ev.integrity_status === 'CORRUPTED'
                        ? 'bg-rose-500/15 text-rose-400 border border-rose-500/30'
                        : 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                    }`}
                  >
                    {ev.integrity_status || 'VALID'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-1.5`}>
          <div className={`text-[10px] font-mono uppercase ${textMuted} font-bold`}>
            Dependencies &amp; Policy Context
          </div>
          <div className="font-mono text-[11px] space-y-1">
            <div>
              Policies: {(receipt.matched_policies || []).map((p) => p.rule_id).join(', ') || 'POL-DEFAULT'}
            </div>
            {snap?.dependency_graph_version !== undefined && (
              <div className={textMuted}>
                Graph Epoch: v{snap.dependency_graph_version} &bull; Policy Digest: {snap.policy_version_digest?.slice(0, 10) || 'N/A'}...
              </div>
            )}
            {depSnaps.length > 0 ? (
              depSnaps.slice(0, 2).map((d) => (
                <div key={d.dep_id} className="text-cyan-500 truncate">
                  {d.action_capability} &rarr; {d.required_fact_entity}.{d.required_fact_field} (TTL {d.max_age_seconds}s)
                </div>
              ))
            ) : receipt.dependency?.dep_id ? (
              <div className="text-cyan-500 truncate">
                {receipt.dependency.dep_id}: {receipt.dependency.required_fact_entity}.{receipt.dependency.required_fact_field}
              </div>
            ) : (
              <div className={textMuted}>No entity dependency rule bound.</div>
            )}
            {factSnaps.length > 0 && (
              <div className={`text-[10px] ${textMuted}`}>
                Fact Provenance: {factSnaps.map((f) => `${f.field_name}@v${f.version}${f.source_sequence !== undefined ? `#${f.source_sequence}` : ''}`).join(', ')}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Causal Lease + Decision Continuity Certificate + Bound Approval + Contract/Delegation */}
      {(receipt.causal_lease_ref || receipt.certificate_ref || snap?.approval_snapshot || snap?.contract_snapshot || snap?.delegation_snapshot) && (
        <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-2`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-mono text-[10px] uppercase font-bold text-cyan-500">
              <FileKey2 className="w-3.5 h-3.5" />
              <span>Causal Lease &amp; Authority Bindings</span>
            </div>
            {certMeta && (
              <span
                className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${
                  certMeta.status === 'CONSUMED' || certMeta.status === 'ACTIVE'
                    ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                    : 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                }`}
              >
                LEASE: {certMeta.status}
              </span>
            )}
          </div>

          <div className="font-mono text-[11px] space-y-1">
            {(receipt.causal_lease_ref || receipt.certificate_ref) && (
              <div className="flex flex-wrap gap-x-4 gap-y-0.5">
                <span>
                  Lease ID:{' '}
                  <span className="text-cyan-400">
                    {receipt.causal_lease_ref?.lease_id || certMeta?.lease_id || receipt.certificate_ref?.certificate_id}
                  </span>
                </span>
                <span>Signing Key ID: {receipt.certificate_ref?.kid || receipt.proof?.key_id || 'active'}</span>
                <span>
                  Digest: {(receipt.causal_lease_ref?.action_digest || receipt.certificate_ref?.action_digest || '').slice(0, 14)}...
                </span>
              </div>
            )}
            {(certMeta?.invalidated_reason || certMeta?.invalidated_by_impact_id || (receipt.causal_impact_refs && receipt.causal_impact_refs.length > 0)) && (
              <div className="text-rose-400 text-[10px] space-y-0.5">
                {certMeta?.invalidated_reason && <div>Invalidated Reason: {certMeta.invalidated_reason}</div>}
                {(certMeta?.invalidated_by_impact_id || (receipt.causal_impact_refs && receipt.causal_impact_refs.length > 0)) && (
                  <div>
                    Causal Impact Ref:{' '}
                    {certMeta?.invalidated_by_impact_id ||
                      receipt.causal_impact_refs?.map((ref) => `${ref.impact_id} (${ref.trigger_type})`).join(', ')}
                  </div>
                )}
              </div>
            )}
            {snap?.approval_snapshot && (
              <div className="text-amber-400">
                Bound Approval: {snap.approval_snapshot.approval_id} ({snap.approval_snapshot.status})
                {snap.approval_snapshot.reviewer ? ` by ${snap.approval_snapshot.reviewer}` : ''}
              </div>
            )}
            {snap?.contract_snapshot && (
              <div className={textMuted}>
                Contract: {snap.contract_snapshot.contract_id} ({snap.contract_snapshot.status}, v{snap.contract_snapshot.contract_version})
              </div>
            )}
            {snap?.delegation_snapshot && (
              <div className={textMuted}>
                Delegation Chain: {snap.delegation_snapshot.delegation_id} (depth={snap.delegation_snapshot.hop_depth}, {snap.delegation_snapshot.status})
              </div>
            )}
          </div>
        </div>
      )}

      {/* Commit & Effect Footprint Verification */}
      {(receipt.effect_verification || execMeta?.effect_verification || receipt.effect_footprint || snap?.effect_footprint) && (() => {
        const effFootprint = receipt.effect_footprint || execMeta?.effect_footprint || snap?.effect_footprint;
        const effVer = receipt.effect_verification || execMeta?.effect_verification;
        const status = effVer?.status || 'NOT_EXECUTED';
        const statusTone =
          status === 'VERIFIED'
            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
            : status === 'MISMATCH'
              ? 'bg-rose-500/10 text-rose-400 border-rose-500/30'
              : status === 'UNCERTAIN'
                ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                : 'bg-slate-500/10 text-slate-300 border-slate-500/30';
        return (
          <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-1.5`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-[10px] uppercase font-bold text-indigo-400">
                Commit &amp; Effect Verification
              </div>
              <span className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${statusTone}`}>
                Post-Action Effect: {status}
              </span>
            </div>
            {effFootprint && (
              <div className={`font-mono text-[10px] space-y-0.5 ${textMuted}`}>
                <div>
                  Declared Effects: {effFootprint.expected_direct_effects.join(', ') || 'external_mutation'} &bull; Resources:{' '}
                  {effFootprint.affected_resources.join(', ')}
                </div>
                {effFootprint.expected_status_range && (
                  <div>
                    Expected HTTP: {effFootprint.expected_status_range[0]}–{effFootprint.expected_status_range[1]}
                    {effVer?.actual_status !== undefined && effVer?.actual_status !== null
                      ? ` | Observed HTTP: ${effVer.actual_status}`
                      : ''}
                    {effVer?.proof_digest ? ` | Outcome Digest: ${effVer.proof_digest.slice(0, 12)}...` : ''}
                  </div>
                )}
              </div>
            )}
            {effVer?.actual_effect_summary && (
              <div className="font-mono text-[11px]">{effVer.actual_effect_summary}</div>
            )}
            {effVer?.unmet_effects && effVer.unmet_effects.length > 0 && (
              <div className="font-mono text-[10px] text-rose-400">
                Unmet / Mismatched: {effVer.unmet_effects.join(' | ')}
              </div>
            )}
          </div>
        );
      })()}

      {/* Downstream Execution & State Transitions */}
      {execMeta && (
        <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-1.5`}>
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-mono text-[10px] uppercase font-bold text-indigo-400">
              <GitBranch className="w-3.5 h-3.5" />
              <span>Execution State Machine ({execMeta.execution_id})</span>
            </div>
            <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-indigo-500/15 text-indigo-400 border border-indigo-500/30">
              {execMeta.state}
            </span>
          </div>
          {execMeta.transitions && execMeta.transitions.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
              {execMeta.transitions.map((t, idx) => (
                <span
                  key={`${t.to}-${idx}`}
                  title={`${t.reason} (${t.timestamp})`}
                  className={`px-1.5 py-0.5 rounded border ${borderSubtle} ${isDark ? 'bg-slate-900 text-slate-300' : 'bg-white text-slate-700'}`}
                >
                  {t.from} &rarr; {t.to}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Cryptographic Ed25519 Verification & Separated Replay / Drift Controls */}
      <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-2.5`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-mono text-[10px] uppercase font-bold text-emerald-500 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>
              Proof: {receipt.proof?.algorithm || 'Ed25519'} &bull; KID {receipt.proof?.key_id || 'embedded'}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={verifyingSig}
              onClick={() => void handleVerifySignature()}
              className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-[11px] flex items-center gap-1 transition-colors disabled:opacity-50"
            >
              <CheckCircle2 className="w-3 h-3" />
              <span>{verifyingSig ? 'Verifying...' : 'Verify Ed25519 Signature'}</span>
            </button>
            <button
              type="button"
              disabled={runningReplayMode !== null}
              onClick={() => void handleRunReplay('historical')}
              className="px-2.5 py-1 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-[11px] flex items-center gap-1 transition-colors disabled:opacity-50"
            >
              <RefreshCw className={`w-3 h-3 ${runningReplayMode === 'historical' ? 'animate-spin' : ''}`} />
              <span>{runningReplayMode === 'historical' ? 'Verifying...' : 'Verify Historical Replay'}</span>
            </button>
            <button
              type="button"
              disabled={runningReplayMode !== null}
              onClick={() => void handleRunReplay('drift')}
              className="px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-[11px] flex items-center gap-1 transition-colors disabled:opacity-50"
            >
              <ShieldAlert className={`w-3 h-3 ${runningReplayMode === 'drift' ? 'animate-pulse' : ''}`} />
              <span>{runningReplayMode === 'drift' ? 'Analyzing...' : 'Analyze Current-State Drift'}</span>
            </button>
          </div>
        </div>

        {sigVerify && (
          <div
            className={`p-2 rounded-lg border font-mono text-[11px] ${
              sigVerify.verified
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
            }`}
          >
            {sigVerify.verified ? 'VERIFIED' : 'FAILED'} &bull; Ed25519={String(sigVerify.ed25519_valid)} &bull; Key={sigVerify.public_key_kid} ({sigVerify.public_key_status}) &bull; Digest={sigVerify.computed_digest?.slice(0, 16)}...
          </div>
        )}

        {replayDrift && (() => {
          const hist = replayDrift.historical_replay;
          const histVerified = Boolean(hist?.inputs_digest_verified ?? replayDrift.historical_verification?.inputs_digest_verified);
          const histDecision = hist?.historical_decision ?? replayDrift.historical_verification?.historical_decision ?? receipt.status;
          const drift = replayDrift.causal_drift_analysis;
          const driftFindings = drift?.findings ?? replayDrift.causal_drift_findings ?? [];
          const hasDriftEvaluated = Boolean(drift);
          const isDriftDetected = Boolean(drift?.drift_detected ?? replayDrift.drift_detected);

          return (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px]">
              <div
                data-testid="panel-historical-replay"
                className={`p-2.5 rounded-lg border space-y-1 ${
                  histVerified
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                    : 'bg-amber-500/10 border-amber-500/30 text-amber-400'
                }`}
              >
                <div className="flex items-center justify-between gap-2 font-bold text-[10px] uppercase">
                  <span>Historical Replay (Recorded Inputs Only)</span>
                  <span>{histVerified ? 'SNAPSHOT VERIFIED' : 'LEGACY SNAPSHOT'}</span>
                </div>
                <div>
                  Recorded Verdict: <strong>{histDecision}</strong> &bull; Live Queried: <strong>{String(hist?.live_state_queried ?? false)}</strong>
                </div>
                <div className="text-[10px] opacity-85">
                  Digest={histVerified ? 'MATCHED' : 'MISSING'} &bull; Facts={hist?.historical_fact_count ?? 0} &bull; Evidence={hist?.historical_evidence_count ?? 0}
                </div>
              </div>

              {hasDriftEvaluated ? (
                <div
                  data-testid="panel-causal-drift"
                  className={`p-2.5 rounded-lg border space-y-1 ${
                    isDriftDetected
                      ? 'bg-amber-500/10 border-amber-500/30 text-amber-400'
                      : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 font-bold text-[10px] uppercase">
                    <span>Current-State Causal Drift</span>
                    <span>{isDriftDetected ? 'DRIFT DETECTED' : 'NO DRIFT'}</span>
                  </div>
                  <div>
                    Original=<strong>{drift?.original_decision ?? histDecision}</strong> &rarr; Live=<strong>{drift?.live_decision ?? 'UNKNOWN'}</strong> &bull; Downstream={String(drift?.downstream_called ?? false)}
                  </div>
                  {driftFindings.length > 0 && (
                    <div className="text-[10px] space-y-0.5 pt-0.5">
                      {driftFindings.map((f, idx) => (
                        <div key={`${f.category}-${idx}`}>
                          [{f.category}] {f.subject}: {f.detail}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <div
                  data-testid="panel-drift-skipped"
                  className={`p-2.5 rounded-lg border space-y-1 ${bgSubtle} ${borderSubtle} ${textMuted}`}
                >
                  <div className="font-bold text-[10px] uppercase">Current-State Causal Drift</div>
                  <div className="text-[10px]">
                    Not queried (Historical Replay mode checked recorded snapshot only). Click &ldquo;Analyze Current-State Drift&rdquo; to evaluate against live state.
                  </div>
                </div>
              )}
            </div>
          );
        })()}

        <div className={`flex items-center gap-1.5 text-[10px] font-mono ${textMuted}`}>
          <Terminal className="w-3 h-3 shrink-0" />
          <span className="truncate">
            Offline verify: npx tsx src/cli/cck.ts verify {receipt.receipt_id}.json --jwks cck-jwks.json
          </span>
        </div>
      </div>
    </div>
  );
};
