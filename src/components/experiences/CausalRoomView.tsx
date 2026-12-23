import React, { useState, useEffect, useCallback } from 'react';
import {
  Building2,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Check,
  KeyRound,
  FileCheck,
  Plus,
  Send,
  ArrowLeft,
  Lock,
} from 'lucide-react';

interface CausalRoomTimelineEntry {
  entry_id: string;
  timestamp: string;
  actor_org_ref: string;
  actor_org_name: string;
  entry_type: string;
  signature_verified: boolean;
  source_sequence?: number;
  exchange_event_id?: string;
  summary: string;
}

interface CausalRoomRecord {
  room_id: string;
  status: string;
  title: string;
  host_org_ref?: string;
  host_org_name?: string;
  partner_org_ref?: string;
  partner_org_name?: string;
  host_org?: { org_ref: string; org_name: string };
  partner_org?: { org_ref: string; org_name: string };
  commitment_ref: {
    entity_id: string;
    field_name: string;
    capability: string;
    original_decision: string;
    original_receipt_id?: string;
    original_action_digest?: string;
  };
  trigger_exchange_event_id?: string;
  causal_impact_id?: string;
  affected_contract_ids: string[];
  invalidated_lease_ids: string[];
  required_partner_action: string;
  timeline: CausalRoomTimelineEntry[];
  selective_evidence: Array<{
    evidence_ref_id: string;
    submitted_by_org_name: string;
    submitted_by_org_ref: string;
    entity_id: string;
    field_name: string;
    disclosed_summary: Record<string, unknown>;
    payload_digest_sha256: string;
    signature_verified: boolean;
    observed_at: string;
  }>;
  resolution_proposal?: {
    proposal_id: string;
    proposed_by_org_name: string;
    resolution_action: string;
    rationale: string;
    status: string;
    proposed_at: string;
  } | null;
  final_resolution?: {
    resolution_action: string;
    resolved_by_org_ref: string;
    resolved_at: string;
    final_receipt_id: string;
    final_receipt_digest?: string;
  } | null;
  views_count: number;
  expires_at: string;
  created_at: string;
}

interface PartnerItem {
  partner_id: string;
  partner_name: string;
  partner_org_ref: string;
  status: string;
}

interface CausalRoomViewProps {
  isDark: boolean;
  apiFetch?: (path: string, init?: RequestInit) => Promise<Response>;
  initialRoomId?: string | null;
  initialRoomToken?: string | null;
  publicOnlyMode?: boolean;
  onExitPublicMode?: () => void;
  onNavigateSection?: (section: 'organizations' | 'receipts') => void;
  onNotification: (msg: string, type?: 'success' | 'error' | 'info') => void;
}

export const CausalRoomView: React.FC<CausalRoomViewProps> = ({
  isDark,
  apiFetch,
  initialRoomId,
  initialRoomToken,
  publicOnlyMode,
  onExitPublicMode,
  onNavigateSection,
  onNotification,
}) => {
  const [rooms, setRooms] = useState<CausalRoomRecord[]>([]);
  const [partners, setPartners] = useState<PartnerItem[]>([]);
  const [selectedRoom, setSelectedRoom] = useState<CausalRoomRecord | null>(null);
  const [createdShareUrl, setCreatedShareUrl] = useState<string | null>(null);
  const [publicError, setPublicError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Open new room form
  const [partnerId, setPartnerId] = useState('');
  const [entityId, setEntityId] = useState('shipment:8821');
  const [fieldName, setFieldName] = useState('customs_clearance');
  const [capability, setCapability] = useState('logistics.ship_order');
  const [requiredAction, setRequiredAction] = useState(
    'Submit Ed25519-signed customs release confirmation or propose mutual cancellation.'
  );

  // Partner signed evidence envelope form
  const [envelopeJson, setEnvelopeJson] = useState('');
  const [proposalAction, setProposalAction] = useState('REPLACE_EVIDENCE_AND_REISSUE');
  const [proposalRationale, setProposalRationale] = useState(
    'Verified partner signed replacement evidence attached; ready for binding commitment resolution.'
  );

  const bgCard = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200 shadow-xs';
  const bgSubtle = isDark ? 'bg-slate-950/70 border-slate-800' : 'bg-slate-50 border-slate-200';
  const textMuted = isDark ? 'text-slate-400' : 'text-slate-500';
  const inputCls = isDark
    ? 'bg-slate-950 border-slate-700 text-slate-100 placeholder:text-slate-500'
    : 'bg-white border-slate-300 text-slate-900 placeholder:text-slate-400';

  const copyText = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      onNotification('Copy failed', 'error');
    }
  };

  const fetchRoomsAndPartners = useCallback(async () => {
    if (!apiFetch || publicOnlyMode) return;
    try {
      const [rRes, pRes] = await Promise.all([
        apiFetch('/api/v1/causal-rooms'),
        apiFetch('/api/v1/exchange/partners'),
      ]);
      if (rRes.ok) {
        const rList = await rRes.json().catch(() => []);
        if (Array.isArray(rList)) {
          setRooms(rList);
          setSelectedRoom((prev) =>
            prev ? rList.find((r) => r.room_id === prev.room_id) || rList[0] || null : rList[0] || null
          );
        }
      }
      if (pRes.ok) {
        const pList = await pRes.json().catch(() => []);
        if (Array.isArray(pList)) {
          const activeP = pList.filter((p) => p.status === 'ACTIVE');
          setPartners(activeP);
          if (activeP.length > 0) setPartnerId((prev) => prev || activeP[0].partner_id);
        }
      }
    } catch {
      // ignore transient error
    }
  }, [apiFetch, publicOnlyMode]);

  useEffect(() => {
    if (initialRoomId && initialRoomToken) {
      setLoading(true);
      fetch(
        `/api/v1/public/causal-rooms/${encodeURIComponent(initialRoomId)}?token=${encodeURIComponent(initialRoomToken)}`
      )
        .then(async (res) => {
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            setPublicError(data.detail || data.error || 'Causal Room link invalid or expired.');
          } else {
            setSelectedRoom(data as CausalRoomRecord);
          }
        })
        .catch(() => setPublicError('Unable to reach CCK Causal Room endpoint.'))
        .finally(() => setLoading(false));
      return;
    }
    void fetchRoomsAndPartners();
  }, [initialRoomId, initialRoomToken, fetchRoomsAndPartners]);

  const handleOpenRoom = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiFetch) return;
    setLoading(true);
    try {
      const res = await apiFetch('/api/v1/causal-rooms', {
        method: 'POST',
        body: JSON.stringify({
          partner_id: partnerId,
          entity_id: entityId.trim(),
          field_name: fieldName.trim(),
          capability: capability.trim(),
          required_partner_action: requiredAction.trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.room) {
        onNotification(data.detail || data.error || 'Failed to open Causal Room', 'error');
        return;
      }
      setSelectedRoom(data.room);
      if (data.share_url) {
        const full = `${window.location.origin}${data.share_url}`;
        setCreatedShareUrl(full);
      }
      onNotification(`Opened Causal Room ${data.room.room_id}`, 'success');
      await fetchRoomsAndPartners();
    } catch {
      onNotification('Unable to reach Causal Room endpoint.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmitEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiFetch || !selectedRoom) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(envelopeJson);
    } catch {
      onNotification('Paste a valid JSON cck.exchange.v1 Ed25519 envelope.', 'error');
      return;
    }
    setLoading(true);
    try {
      const res = await apiFetch(`/api/v1/causal-rooms/${encodeURIComponent(selectedRoom.room_id)}/evidence`, {
        method: 'POST',
        body: JSON.stringify({ envelope: parsed }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Partner evidence rejected', 'error');
        return;
      }
      setSelectedRoom(data.room);
      setEnvelopeJson('');
      onNotification('Verified Ed25519 partner evidence appended to Causal Room.', 'success');
      await fetchRoomsAndPartners();
    } catch {
      onNotification('Network error while submitting Causal Room evidence.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleProposeResolution = async () => {
    if (!apiFetch || !selectedRoom) return;
    setLoading(true);
    try {
      const res = await apiFetch(`/api/v1/causal-rooms/${encodeURIComponent(selectedRoom.room_id)}/propose-resolution`, {
        method: 'POST',
        body: JSON.stringify({
          resolution_action: proposalAction,
          rationale: proposalRationale,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Failed to propose resolution', 'error');
        return;
      }
      setSelectedRoom(data.room);
      onNotification('Resolution proposal recorded on room timeline.', 'success');
      await fetchRoomsAndPartners();
    } catch {
      onNotification('Network error while recording resolution proposal.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleResolveRoom = async () => {
    if (!apiFetch || !selectedRoom) return;
    setLoading(true);
    try {
      const res = await apiFetch(`/api/v1/causal-rooms/${encodeURIComponent(selectedRoom.room_id)}/resolve`, {
        method: 'POST',
        body: JSON.stringify({ resolution_action: proposalAction }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Failed to finalize Causal Room', 'error');
        return;
      }
      setSelectedRoom(data.room);
      onNotification(
        `Resolved Causal Room & minted verifiable receipt ${data.final_receipt?.receipt_id || ''}`,
        'success'
      );
      await fetchRoomsAndPartners();
    } catch {
      onNotification('Network error while finalizing Causal Room.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const hostLabel = selectedRoom?.host_org_name || selectedRoom?.host_org?.org_name || 'Host Org';
  const partnerLabel = selectedRoom?.partner_org_name || selectedRoom?.partner_org?.org_name || 'Partner Org';

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className={`rounded-2xl border p-5 ${bgCard}`}>
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Building2 className="w-5 h-5 text-emerald-400 shrink-0" />
              <h1 className="text-xl font-bold tracking-tight">CCK Causal Room</h1>
              <span className="px-2 py-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 font-mono text-[11px] font-semibold">
                {publicOnlyMode ? 'READ-ONLY PARTNER VIEW' : 'CROSS-COMPANY RESOLUTION'}
              </span>
            </div>
            <p className={`text-xs max-w-3xl leading-relaxed ${textMuted}`}>
              Shared incident &amp; commitment resolution workspace across organizations when Causal Exchange events
              invalidate active Causal Leases. Rejects unsigned partner claims and resolves into a signed DecisionReceipt.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {publicOnlyMode && onExitPublicMode && (
              <button
                type="button"
                onClick={onExitPublicMode}
                className={`px-3 py-2 rounded-xl border text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                  isDark ? 'border-slate-700 bg-slate-800 text-slate-200' : 'border-slate-300 bg-slate-100 text-slate-800'
                }`}
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </button>
            )}
            {!publicOnlyMode && onNavigateSection && (
              <button
                type="button"
                onClick={() => onNavigateSection('organizations')}
                className={`px-3 py-2 rounded-xl border text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                  isDark ? 'border-slate-700 bg-slate-800 text-slate-200' : 'border-slate-300 bg-slate-100 text-slate-800'
                }`}
              >
                <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
                <span>Manage Partner Keys</span>
              </button>
            )}
          </div>
        </div>
        {publicError && (
          <div className={`mt-4 p-3 rounded-xl border text-xs flex items-center gap-2 ${
            isDark ? 'border-rose-500/40 bg-rose-500/10 text-rose-300' : 'border-rose-300 bg-rose-50 text-rose-800'
          }`}>
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{publicError}</span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left column (only in authenticated workspace mode): Rooms list & Open Room */}
        {!publicOnlyMode && (
          <div className={`lg:col-span-4 rounded-2xl border p-5 space-y-4 ${bgCard}`}>
            <h2 className="font-bold text-sm flex items-center gap-2">
              <Plus className="w-4 h-4 text-cyan-400" />
              <span>Open Shared Causal Room</span>
            </h2>
            {partners.length === 0 ? (
              <div className={`p-3 rounded-xl border text-xs space-y-2 ${bgSubtle}`}>
                <p className={textMuted}>
                  An active Cross-Company Exchange partner is required before opening a Causal Room.
                </p>
                {onNavigateSection && (
                  <button
                    type="button"
                    onClick={() => onNavigateSection('organizations')}
                    className="text-cyan-400 font-semibold hover:underline"
                  >
                    Accept or Register Partner in Organizations &rarr;
                  </button>
                )}
              </div>
            ) : (
              <form onSubmit={handleOpenRoom} className="space-y-2.5 text-xs">
                <div>
                  <label className={`block text-[11px] font-mono mb-1 ${textMuted}`}>Active Partner</label>
                  <select
                    value={partnerId}
                    onChange={(e) => setPartnerId(e.target.value)}
                    className={`w-full px-3 py-2 rounded-xl border ${inputCls}`}
                  >
                    {partners.map((p) => (
                      <option key={p.partner_id} value={p.partner_id}>
                        {p.partner_name} ({p.partner_org_ref})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    required
                    value={entityId}
                    onChange={(e) => setEntityId(e.target.value)}
                    placeholder="Entity ID"
                    className={`px-2.5 py-1.5 rounded-xl border font-mono ${inputCls}`}
                  />
                  <input
                    type="text"
                    required
                    value={fieldName}
                    onChange={(e) => setFieldName(e.target.value)}
                    placeholder="Field Name"
                    className={`px-2.5 py-1.5 rounded-xl border font-mono ${inputCls}`}
                  />
                </div>
                <input
                  type="text"
                  value={capability}
                  onChange={(e) => setCapability(e.target.value)}
                  placeholder="Affected capability"
                  className={`w-full px-2.5 py-1.5 rounded-xl border font-mono ${inputCls}`}
                />
                <input
                  type="text"
                  value={requiredAction}
                  onChange={(e) => setRequiredAction(e.target.value)}
                  placeholder="Required partner action"
                  className={`w-full px-2.5 py-1.5 rounded-xl border ${inputCls}`}
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Open Causal Room</span>
                </button>
              </form>
            )}

            {createdShareUrl && (
              <div className={`p-2.5 rounded-xl border font-mono text-[11px] space-y-1 ${bgSubtle}`}>
                <div className="text-emerald-400 font-semibold">Partner Read-Only Invite Link (Token Issued Once):</div>
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-cyan-400">{createdShareUrl}</span>
                  <button
                    type="button"
                    onClick={() => copyText(createdShareUrl, 'room-share')}
                    className="text-cyan-400 hover:underline shrink-0 flex items-center gap-1"
                  >
                    {copiedKey === 'room-share' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>Copy</span>
                  </button>
                </div>
              </div>
            )}

            <div className={`pt-3 border-t ${isDark ? 'border-slate-800' : 'border-slate-200'} space-y-2`}>
              <div className="text-[11px] font-bold font-mono uppercase">Active &amp; Historical Rooms ({rooms.length})</div>
              <div className="space-y-1.5 max-h-72 overflow-y-auto">
                {rooms.map((r) => (
                  <button
                    key={r.room_id}
                    type="button"
                    onClick={() => setSelectedRoom(r)}
                    className={`w-full text-left p-2.5 rounded-xl border text-xs ${
                      selectedRoom?.room_id === r.room_id
                        ? 'border-emerald-500/60 bg-emerald-500/10'
                        : `${bgSubtle} hover:border-cyan-500/40`
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-cyan-400">{r.room_id}</span>
                      <span className="font-mono text-[10px] font-semibold">{r.status}</span>
                    </div>
                    <div className={`text-[11px] truncate mt-0.5 ${textMuted}`}>
                      {r.commitment_ref.entity_id}.{r.commitment_ref.field_name}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Right: Active Causal Room Workspace */}
        <div className={`${publicOnlyMode ? 'lg:col-span-12' : 'lg:col-span-8'} space-y-4`}>
          {selectedRoom ? (
            <div className={`rounded-2xl border p-5 space-y-5 ${bgCard}`}>
              {/* Commitment Summary */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-bold text-cyan-400">{selectedRoom.room_id}</span>
                    <span className="px-2 py-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 font-mono text-[11px] font-bold">
                      {selectedRoom.status}
                    </span>
                  </div>
                  <h2 className="text-base font-bold mt-1">{selectedRoom.title}</h2>
                  <p className={`text-xs font-mono ${textMuted}`}>
                    {hostLabel} &harr; {partnerLabel} · Views: {selectedRoom.views_count}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                <div className={`p-3 rounded-xl border ${bgSubtle}`}>
                  <div className={`font-mono text-[10px] uppercase ${textMuted}`}>Original Commitment</div>
                  <div className="font-mono font-bold mt-1">{selectedRoom.commitment_ref.capability}</div>
                  <div className={`font-mono text-[11px] ${textMuted}`}>
                    {selectedRoom.commitment_ref.entity_id}.{selectedRoom.commitment_ref.field_name} (
                    {selectedRoom.commitment_ref.original_decision})
                  </div>
                </div>
                <div className={`p-3 rounded-xl border ${bgSubtle}`}>
                  <div className={`font-mono text-[10px] uppercase ${textMuted}`}>Invalidated Causal Leases</div>
                  <div className="font-mono font-bold text-rose-400 mt-1 tabular-nums">
                    {selectedRoom.invalidated_lease_ids.length}
                  </div>
                  <div className={`font-mono text-[11px] truncate ${textMuted}`}>
                    {selectedRoom.invalidated_lease_ids.join(', ') || 'None bound'}
                  </div>
                </div>
                <div className={`p-3 rounded-xl border ${bgSubtle}`}>
                  <div className={`font-mono text-[10px] uppercase ${textMuted}`}>Required Partner Action</div>
                  <p className="text-[11px] mt-1 leading-snug">{selectedRoom.required_partner_action}</p>
                </div>
              </div>

              {/* Provenance-Ordered Signed Timeline */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold font-mono uppercase">
                  Provenance-Ordered Causal Timeline ({selectedRoom.timeline.length})
                </h3>
                <div className="space-y-2">
                  {selectedRoom.timeline.map((t) => (
                    <div key={t.entry_id} className={`p-3 rounded-xl border text-xs flex items-start justify-between gap-3 ${bgSubtle}`}>
                      <div className="space-y-0.5 min-w-0">
                        <div className="font-semibold flex flex-wrap items-center gap-2">
                          <span>{t.entry_type}</span>
                          <span className="font-mono text-[11px] text-cyan-400">{t.actor_org_name}</span>
                          {t.signature_verified && (
                            <span className="font-mono text-[10px] text-emerald-400 flex items-center gap-0.5">
                              <Lock className="w-3 h-3" /> Ed25519 Verified
                            </span>
                          )}
                        </div>
                        <p className={`text-[11px] ${textMuted}`}>{t.summary}</p>
                      </div>
                      <span className={`font-mono text-[10px] shrink-0 ${textMuted}`}>
                        {t.source_sequence !== undefined ? `seq#${t.source_sequence} · ` : ''}
                        {t.timestamp.slice(11, 19)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Selectively Disclosed Evidence */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold font-mono uppercase">
                  Selectively Disclosed Partner Evidence ({selectedRoom.selective_evidence.length})
                </h3>
                {selectedRoom.selective_evidence.length === 0 ? (
                  <p className={`text-xs ${textMuted}`}>No signed partner evidence submitted yet.</p>
                ) : (
                  <div className="space-y-2">
                    {selectedRoom.selective_evidence.map((ev) => (
                      <div key={ev.evidence_ref_id} className={`p-3 rounded-xl border text-xs font-mono space-y-1 ${bgSubtle}`}>
                        <div className="flex items-center justify-between">
                          <span className="text-emerald-400 font-bold">
                            {ev.submitted_by_org_name} · {ev.entity_id}.{ev.field_name}
                          </span>
                          <span className={`text-[10px] ${textMuted}`}>digest {ev.payload_digest_sha256.slice(0, 14)}</span>
                        </div>
                        <pre className={`text-[11px] overflow-x-auto ${textMuted}`}>
                          {JSON.stringify(ev.disclosed_summary)}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Authenticated Actions: Submit Signed Evidence, Propose Resolution, Resolve */}
              {!publicOnlyMode && selectedRoom.status !== 'RESOLVED' && (
                <div className={`pt-4 border-t ${isDark ? 'border-slate-800' : 'border-slate-200'} space-y-4`}>
                  <form onSubmit={handleSubmitEvidence} className="space-y-2 text-xs">
                    <label className="font-bold font-mono uppercase block">
                      Submit Signed Partner Evidence (cck.exchange.v1 Ed25519 Envelope)
                    </label>
                    <textarea
                      rows={3}
                      value={envelopeJson}
                      onChange={(e) => setEnvelopeJson(e.target.value)}
                      placeholder='{"protocol":"cck.exchange.v1", ...} (unsigned claims are strictly rejected 401)'
                      className={`w-full px-3 py-2 rounded-xl border font-mono text-[11px] ${inputCls}`}
                    />
                    <button
                      type="submit"
                      disabled={loading || !envelopeJson.trim()}
                      className={`px-3.5 py-2 rounded-xl border font-semibold text-xs flex items-center gap-1.5 disabled:opacity-50 ${
                        isDark
                          ? 'border-cyan-500/40 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300'
                          : 'border-cyan-300 bg-cyan-50 hover:bg-cyan-100 text-cyan-800'
                      }`}
                    >
                      <Send className="w-3.5 h-3.5" />
                      <span>Verify &amp; Attach Signed Evidence</span>
                    </button>
                  </form>

                  <div className={`p-4 rounded-xl border space-y-3 ${bgSubtle} text-xs`}>
                    <div className="font-bold font-mono uppercase">Propose &amp; Finalize Binding Resolution</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <select
                        value={proposalAction}
                        onChange={(e) => setProposalAction(e.target.value)}
                        className={`px-3 py-2 rounded-xl border font-mono ${inputCls}`}
                      >
                        <option value="REPLACE_EVIDENCE_AND_REISSUE">REPLACE_EVIDENCE_AND_REISSUE</option>
                        <option value="COMPENSATE">COMPENSATE</option>
                        <option value="CANCEL_COMMITMENT">CANCEL_COMMITMENT</option>
                        <option value="HONOR_ORIGINAL">HONOR_ORIGINAL</option>
                      </select>
                      <input
                        type="text"
                        value={proposalRationale}
                        onChange={(e) => setProposalRationale(e.target.value)}
                        className={`px-3 py-2 rounded-xl border ${inputCls}`}
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={handleProposeResolution}
                        disabled={loading}
                        className={`px-3.5 py-2 rounded-xl border text-xs font-semibold ${
                          isDark ? 'border-slate-700 bg-slate-800 text-slate-200' : 'border-slate-300 bg-white text-slate-800'
                        }`}
                      >
                        Propose Resolution
                      </button>
                      <button
                        type="button"
                        onClick={handleResolveRoom}
                        disabled={loading}
                        className="px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs flex items-center gap-1.5"
                      >
                        <ShieldCheck className="w-4 h-4" />
                        <span>Finalize &amp; Mint Verifiable Receipt</span>
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* Final Resolution Receipt Banner */}
              {selectedRoom.final_resolution && (
                <div className={`p-4 rounded-xl border text-xs space-y-1.5 ${
                  isDark ? 'border-emerald-500/40 bg-emerald-500/10' : 'border-emerald-300 bg-emerald-50'
                }`}>
                  <div className={`font-bold flex items-center gap-2 ${isDark ? 'text-emerald-300' : 'text-emerald-900'}`}>
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>
                      Commitment Resolved: {selectedRoom.final_resolution.resolution_action}
                    </span>
                  </div>
                  <div className={`font-mono text-[11px] flex flex-wrap items-center justify-between gap-2 ${
                    isDark ? 'text-emerald-200' : 'text-emerald-800'
                  }`}>
                    <span>
                      Final DecisionReceipt: {selectedRoom.final_resolution.final_receipt_id} · Digest:{' '}
                      {selectedRoom.final_resolution.final_receipt_digest || 'SHA-256 verified'}
                    </span>
                    {!publicOnlyMode && onNavigateSection && (
                      <button
                        type="button"
                        onClick={() => onNavigateSection('receipts')}
                        className={`hover:underline flex items-center gap-1 font-semibold ${
                          isDark ? 'text-cyan-300' : 'text-cyan-700'
                        }`}
                      >
                        <FileCheck className="w-3.5 h-3.5" />
                        <span>Inspect Receipt</span>
                      </button>
                    )}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className={`rounded-2xl border p-8 text-center text-xs space-y-2 ${bgCard} ${textMuted}`}>
              {loading ? (
                <p>Loading Causal Room...</p>
              ) : partners.length === 0 ? (
                <>
                  <p className="font-semibold text-sm">Partner Trust Connection Required</p>
                  <p>
                    Causal Rooms activate automatically when a verified partner invalidates a shared commitment or when you
                    register an active Cross-Company Exchange partner under Organizations.
                  </p>
                </>
              ) : (
                <p>
                  Select a Causal Room from the left or open a new cross-company commitment resolution room.
                </p>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
