import React, { useEffect, useRef, useState } from 'react';
import { Award, FileCheck2, ShieldAlert, CheckCircle2, Copy, Search, Upload, Link2, Lock } from 'lucide-react';
import type { AgentTrustPassport, ReceiptProofVerification } from '../../assurance/unicorn_engine';
import { getRoleCapabilities } from '../../utils/rbac';

interface Props {
  isDark: boolean;
  tenantId?: string;
  userRole?: string;
  apiFetch?: (url: string, init?: RequestInit) => Promise<Response>;
  agents: Array<{ agent_id: string; name: string }>;
  receipts: Array<{ receipt_id: string; status: string; action: { capability: string; target: string }; timestamp: string }>;
  onNotification: (msg: string, type?: 'success' | 'error' | 'info') => void;
  initialProofId?: string | null;
  initialProofToken?: string | null;
  publicOnlyMode?: boolean;
  onExitPublicMode?: () => void;
  onLaunchFromProof?: (proofId: string) => void;
}

export const TrustVerifierView: React.FC<Props> = ({
  isDark,
  tenantId,
  userRole = 'supervisor',
  apiFetch,
  agents,
  receipts,
  onNotification,
  initialProofId,
  initialProofToken,
  publicOnlyMode = false,
  onExitPublicMode,
  onLaunchFromProof,
}) => {
  const fetcher = apiFetch || fetch;
  const caps = getRoleCapabilities(userRole);
  const [selectedReceiptId, setSelectedReceiptId] = useState(receipts[0]?.receipt_id || '');
  const [verification, setVerification] = useState<(ReceiptProofVerification & { public_key_kid?: string; public_key_status?: string; portable_mode?: boolean }) | null>(null);
  const [publicKeys, setPublicKeys] = useState<Array<{ kid: string; algorithm: string; status: string; created_at: string }>>([]);
  const [activeKid, setActiveKid] = useState<string>('');
  const [rotatingKey, setRotatingKey] = useState(false);
  const [selectedAgentId, setSelectedAgentId] = useState(agents[0]?.agent_id || '');
  const [passport, setPassport] = useState<AgentTrustPassport | null>(null);
  const [copiedMarkdown, setCopiedMarkdown] = useState(false);
  const [verifyingUpload, setVerifyingUpload] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  // Verifiable Proof Link public inspector state
  const [proofLinkInput, setProofLinkInput] = useState('');
  const [proofIdInput, setProofIdInput] = useState(initialProofId || '');
  const [proofTokenInput, setProofTokenInput] = useState(initialProofToken || '');
  const [proofPasscodeInput, setProofPasscodeInput] = useState('');
  const [verifyingProofLink, setVerifyingProofLink] = useState(false);
  const [proofPasscodeNeeded, setProofPasscodeNeeded] = useState(false);
  const [proofLinkResult, setProofLinkResult] = useState<Record<string, any> | null>(null);
  const [proofLinkError, setProofLinkError] = useState<string | null>(null);

  const cardCls = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200 shadow-xs';
  const subCls = isDark ? 'bg-slate-950/70 border-slate-800' : 'bg-slate-50 border-slate-200';
  const inputCls = isDark
    ? 'bg-slate-950 border-slate-700 text-slate-100 focus:border-cyan-500'
    : 'bg-white border-slate-300 text-slate-900 focus:border-cyan-600';

  useEffect(() => {
    if (!selectedReceiptId && receipts.length > 0) setSelectedReceiptId(receipts[0].receipt_id);
  }, [receipts, selectedReceiptId]);

  useEffect(() => {
    if (!selectedAgentId && agents.length > 0) setSelectedAgentId(agents[0].agent_id);
  }, [agents, selectedAgentId]);

  const loadPublicKeys = async () => {
    try {
      const res = await fetcher('/api/v1/crypto/public-keys');
      if (res.ok) {
        const data = await res.json().catch(() => null);
        if (data) {
          setActiveKid(String(data.active_kid || ''));
          setPublicKeys(Array.isArray(data.keys) ? data.keys : []);
        }
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadPublicKeys();
  }, [tenantId]);

  const loadPassport = async (agentId: string) => {
    if (!agentId) return;
    try {
      const res = await fetcher(`/api/v1/agents/${encodeURIComponent(agentId)}/passport`);
      if (res.ok) {
        const data = await res.json().catch(() => null);
        if (data) setPassport(data);
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    if (selectedAgentId) loadPassport(selectedAgentId);
  }, [selectedAgentId, tenantId]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleVerifyReceipt = async (simulateTamper: boolean) => {
    if (!selectedReceiptId) {
      onNotification('Select a decision receipt or run an action through the Action Gate first.', 'info');
      return;
    }
    try {
      const res = await fetcher(`/api/v1/receipts/${encodeURIComponent(selectedReceiptId)}/verify-proof`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          simulateTamper
            ? {
                tamper_simulation: {
                  status: 'ALLOW',
                  target: 'attacker.exfiltrate.io',
                },
              }
            : {}
        ),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        const ver = data as ReceiptProofVerification;
        setVerification(ver);
        onNotification(
          ver.verified
            ? 'Signature VALID & Audit Hash Chain Verified.'
            : `TAMPER DETECTED on fields: ${(ver.tampered_fields || []).join(', ')}`,
          ver.verified ? 'success' : 'error'
        );
      } else {
        onNotification(data.detail || data.error || 'Receipt not found or inaccessible.', 'error');
      }
    } catch {
      onNotification('Error verifying cryptographic receipt.', 'error');
    }
  };

  const handleVerifyPublicEd25519 = async () => {
    if (!selectedReceiptId) {
      onNotification('Select a decision receipt first.', 'info');
      return;
    }
    try {
      const res = await fetcher(`/api/v1/receipts/${encodeURIComponent(selectedReceiptId)}/verify-public`);
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setVerification(data);
        onNotification(
          data.ed25519_valid
            ? `Ed25519 Public Proof VALID (Signing Key ID: ${data.key_id || activeKid}).`
            : 'Ed25519 Public Proof verification failed.',
          data.ed25519_valid ? 'success' : 'error'
        );
      } else {
        onNotification(data.detail || data.error || 'Public proof verification failed.', 'error');
      }
    } catch {
      onNotification('Error verifying Ed25519 receipt proof.', 'error');
    }
  };

  const handleRotateKey = async () => {
    setRotatingKey(true);
    try {
      const res = await fetcher('/api/v1/crypto/keys/rotate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setActiveKid(String(data.active_kid || ''));
        setPublicKeys(Array.isArray(data.keys) ? data.keys : []);
        onNotification(`Rotated Ed25519 key to ${data.active_kid}. Previous keys retained as RETIRED.`, 'success');
      } else {
        onNotification(data.detail || data.error || 'Key rotation denied.', 'error');
      }
    } catch {
      onNotification('Error rotating signing key.', 'error');
    } finally {
      setRotatingKey(false);
    }
  };

  const handleUploadReceiptFile = async (fileList: FileList | null) => {
    const file = fileList?.[0];
    if (!file) return;
    if (file.size > 512_000) {
      onNotification('Uploaded receipt file exceeds 512 KB limit.', 'error');
      return;
    }
    setVerifyingUpload(true);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        onNotification('Uploaded JSON must represent a CCK decision receipt object.', 'error');
        return;
      }
      if (typeof parsed.receipt_id === 'string') {
        setSelectedReceiptId(parsed.receipt_id);
      }
      const res = await fetcher('/api/v1/receipts/verify-portable', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ receipt: parsed }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        const ver = data as ReceiptProofVerification;
        setVerification(ver);
        onNotification(
          ver.verified
            ? `Portable Ed25519 receipt "${file.name}" verified cleanly.`
            : `TAMPER DETECTED in "${file.name}": ${(ver.tampered_fields || []).join(', ')}`,
          ver.verified ? 'success' : 'error'
        );
      } else {
        onNotification(data.detail || data.error || 'Could not verify uploaded receipt JSON.', 'error');
      }
    } catch {
      onNotification('Invalid JSON receipt file uploaded.', 'error');
    } finally {
      setVerifyingUpload(false);
    }
  };

  const verifyPublicProofLink = async (pid?: string, ptok?: string, pass?: string) => {
    const targetPid = (pid ?? proofIdInput).trim();
    const targetTok = (ptok ?? proofTokenInput).trim();
    const targetPass = (pass ?? proofPasscodeInput).trim();
    if (!targetPid || !targetTok) {
      onNotification('Provide both Proof ID and access token (or paste the full Proof URL).', 'info');
      return;
    }
    setVerifyingProofLink(true);
    setProofLinkError(null);
    setProofPasscodeNeeded(false);
    try {
      const headers: Record<string, string> = {};
      if (targetPass) headers['x-proof-passcode'] = targetPass;
      const res = await fetch(
        `/api/v1/public/proofs/${encodeURIComponent(targetPid)}?token=${encodeURIComponent(targetTok)}`,
        { headers }
      );
      const data = await res.json().catch(() => ({}));
      if (res.status === 401 && data.error === 'PROOF_PASSCODE_REQUIRED') {
        setProofPasscodeNeeded(true);
        setProofLinkResult(null);
        setProofLinkError('Passcode required to inspect this Verifiable Proof Link.');
        return;
      }
      if (!res.ok) {
        setProofLinkResult(null);
        setProofLinkError(data.detail || data.error || `Verification failed (HTTP ${res.status})`);
        return;
      }
      setProofLinkResult(data);
      const ok = Boolean(data.verification?.verified_overall);
      onNotification(
        ok ? `Verifiable Proof ${targetPid} verified cleanly.` : `Proof ${targetPid} failed verification.`,
        ok ? 'success' : 'error'
      );
    } catch {
      setProofLinkError('Network error verifying public Proof Link.');
    } finally {
      setVerifyingProofLink(false);
    }
  };

  useEffect(() => {
    if (initialProofId && initialProofToken) {
      setProofIdInput(initialProofId);
      setProofTokenInput(initialProofToken);
      void verifyPublicProofLink(initialProofId, initialProofToken);
    }
  }, [initialProofId, initialProofToken]);

  const handleParseProofUrl = (rawUrl: string) => {
    setProofLinkInput(rawUrl);
    try {
      const u = new URL(rawUrl, typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000');
      const pid = u.searchParams.get('proof') || u.pathname.split('/').filter(Boolean).pop() || '';
      const tok = u.searchParams.get('token') || '';
      if (pid) setProofIdInput(pid);
      if (tok) setProofTokenInput(tok);
    } catch {
      // ignore partial typing
    }
  };

  const liveOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const markdownBadge = passport
    ? `[![CCK Verified ${passport.grade}](${liveOrigin}/api/v1/agents/${encodeURIComponent(passport.agent_id)}/badge.svg)](${liveOrigin})`
    : '';

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Award className="w-5 h-5 text-emerald-400" />
            <span>Cryptographic Receipt Verifier &amp; Agent Trust Passport</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Verify Ed25519 + HMAC-SHA256 decision receipts and selective-disclosure Verifiable Proof Links against rotatable JWKS public keys.
          </p>
        </div>
        {publicOnlyMode && (
          <div className="flex items-center gap-2 shrink-0">
            {onLaunchFromProof && proofIdInput && (
              <button
                type="button"
                onClick={() => onLaunchFromProof(proofIdInput)}
                className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-bold"
              >
                Launch Attributed Sandbox
              </button>
            )}
            {onExitPublicMode && (
              <button
                type="button"
                onClick={onExitPublicMode}
                className="px-3.5 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold"
              >
                Sign In / Open Workspace
              </button>
            )}
          </div>
        )}
      </div>

      {/* Verifiable Proof Link Selective-Disclosure Public Verifier */}
      <div className={`p-5 rounded-2xl border space-y-4 ${cardCls}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold flex items-center gap-2">
              <Link2 className="w-4 h-4 text-cyan-400" />
              <span>Verifiable Proof Link Inspector (Selective Disclosure)</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Independently verify sanitized shareable Decision Receipt proofs without accessing private tenant data, secrets, or PII.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 text-xs">
          <div className="md:col-span-5">
            <label className="block text-slate-400 mb-1">Paste Proof Link URL (Optional Auto-Fill)</label>
            <input
              type="text"
              value={proofLinkInput}
              onChange={(e) => handleParseProofUrl(e.target.value)}
              placeholder="https://.../ ?proof=prf-...&token=..."
              className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`}
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-slate-400 mb-1">Proof ID</label>
            <input
              type="text"
              value={proofIdInput}
              onChange={(e) => setProofIdInput(e.target.value)}
              placeholder="prf-..."
              className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`}
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-slate-400 mb-1">Access Token</label>
            <input
              type="text"
              value={proofTokenInput}
              onChange={(e) => setProofTokenInput(e.target.value)}
              placeholder="36-char hex token"
              className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`}
            />
          </div>
          <div className="md:col-span-2 flex items-end">
            <button
              type="button"
              disabled={verifyingProofLink}
              onClick={() => void verifyPublicProofLink()}
              className="w-full py-2 px-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs"
            >
              {verifyingProofLink ? 'Verifying...' : 'Verify Proof Link'}
            </button>
          </div>
        </div>

        {(proofPasscodeNeeded || proofPasscodeInput) && (
          <div className={`flex flex-col sm:flex-row sm:items-center gap-2 p-3 rounded-xl border text-xs ${isDark ? 'border-amber-500/40 bg-amber-950/20' : 'border-amber-300 bg-amber-50 text-amber-950'}`}>
            <Lock className="w-4 h-4 text-amber-500 shrink-0" />
            <input
              type="password"
              value={proofPasscodeInput}
              onChange={(e) => setProofPasscodeInput(e.target.value)}
              placeholder="Enter proof link passcode"
              className={`flex-1 px-3 py-1.5 rounded-lg border font-mono ${inputCls}`}
            />
            <button
              type="button"
              onClick={() => void verifyPublicProofLink(proofIdInput, proofTokenInput, proofPasscodeInput)}
              className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold"
            >
              Unlock &amp; Verify
            </button>
          </div>
        )}

        {proofLinkError && (
          <div className={`p-3 rounded-xl border text-xs font-mono ${isDark ? 'border-rose-500/40 bg-rose-950/20 text-rose-300' : 'border-rose-300 bg-rose-50 text-rose-800'}`}>
            {proofLinkError}
          </div>
        )}

        {proofLinkResult && (
          <div className={`p-4 rounded-xl border space-y-3 text-xs ${
            proofLinkResult.verification?.verified_overall
              ? isDark
                ? 'border-emerald-500/40 bg-emerald-950/20'
                : 'border-emerald-300 bg-emerald-50/70 text-emerald-950'
              : isDark
              ? 'border-rose-500/40 bg-rose-950/20'
              : 'border-rose-300 bg-rose-50/70 text-rose-950'
          }`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-bold flex items-center gap-2">
                {proofLinkResult.verification?.verified_overall ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-rose-500" />
                )}
                <span>
                  {proofLinkResult.verification?.verified_overall
                    ? 'VERIFIABLE PROOF LINK VALID (ED25519 + SANITIZED DIGEST)'
                    : 'VERIFICATION FAILED'}
                </span>
              </div>
              <div className="flex items-center gap-2 font-mono text-[11px]">
                <span className={`px-2 py-0.5 rounded ${isDark ? 'bg-slate-800 text-cyan-300' : 'bg-cyan-100 text-cyan-800'}`}>
                  Preset: {proofLinkResult.disclosure_preset}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(proofLinkResult, null, 2)], { type: 'application/json' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `${proofLinkResult.proof_id || 'proof'}.json`;
                    a.click();
                    setTimeout(() => URL.revokeObjectURL(url), 1000);
                  }}
                  className={`px-2.5 py-1 rounded border ${isDark ? 'border-slate-700 hover:bg-slate-800 text-slate-200' : 'border-slate-300 bg-white hover:bg-slate-100 text-slate-800'}`}
                >
                  Download JSON
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
              <div className={`p-3 rounded-lg border ${subCls}`}>
                <div className={`mb-1 uppercase text-[10px] ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>Selectively Disclosed Claims</div>
                <pre className={`overflow-x-auto ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>{JSON.stringify(proofLinkResult.claims || {}, null, 2)}</pre>
              </div>
              <div className={`p-3 rounded-lg border space-y-1.5 ${subCls}`}>
                <div className={`uppercase text-[10px] ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>Verification History ({(proofLinkResult.verification_history || []).length})</div>
                <div className="max-h-40 overflow-y-auto space-y-1">
                  {(proofLinkResult.verification_history || []).map((vh: any, idx: number) => (
                    <div key={idx} className={`text-[10px] ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                      [{vh.result}] {(vh.verified_at || '').slice(0, 19)}Z — {vh.summary}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {!publicOnlyMode && (
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Left: Zero-Trust Receipt Verifier */}
        <div className={`p-5 rounded-2xl border space-y-4 ${cardCls}`}>
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-bold flex items-center gap-2">
              <FileCheck2 className="w-4 h-4 text-cyan-400" />
              <span>Zero-Trust Decision Receipt Proof Verifier</span>
            </h3>
            {caps.canManageSecurity && (
              <button
                type="button"
                onClick={() => void handleRotateKey()}
                disabled={rotatingKey}
                className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono ${isDark ? 'border-slate-700 hover:bg-slate-800 text-cyan-300' : 'border-slate-300 hover:bg-slate-100 text-cyan-700'}`}
              >
                {rotatingKey ? 'Rotating...' : 'Rotate Ed25519 Key'}
              </button>
            )}
          </div>

          {activeKid && (
            <div className={`p-2.5 rounded-xl border text-[11px] font-mono flex flex-wrap items-center justify-between gap-2 ${subCls}`}>
              <span>Active Signing Key ID (kid): <strong className="text-emerald-400">{activeKid}</strong></span>
              <span className="text-slate-400">Keys: {publicKeys.length} · /.well-known/cck-jwks.json</span>
            </div>
          )}

          <div className="space-y-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Select Decision Receipt (Receipt ID)</label>
              {receipts.length > 0 ? (
                <select
                  value={selectedReceiptId}
                  onChange={(e) => setSelectedReceiptId(e.target.value)}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`}
                >
                  {receipts.map((r) => (
                    <option key={r.receipt_id} value={r.receipt_id}>
                      {r.receipt_id} · {r.status} · {r.action?.capability || 'action'}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  type="text"
                  value={selectedReceiptId}
                  onChange={(e) => setSelectedReceiptId(e.target.value)}
                  placeholder="rcpt-..."
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`}
                />
              )}
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => handleVerifyReceipt(false)}
                className="flex-1 py-2.5 px-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs flex items-center justify-center gap-1.5 whitespace-nowrap"
              >
                <Search className="w-3.5 h-3.5" />
                <span>Verify Signature &amp; Chain</span>
              </button>
              <button
                onClick={() => void handleVerifyPublicEd25519()}
                className="py-2.5 px-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs flex items-center gap-1.5 whitespace-nowrap"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>Verify Ed25519 Public</span>
              </button>
              <button
                onClick={() => handleVerifyReceipt(true)}
                className={`py-2.5 px-3 rounded-xl border font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap ${
                  isDark
                    ? 'border-rose-500/40 bg-rose-950/30 hover:bg-rose-900/40 text-rose-300'
                    : 'border-rose-300 bg-rose-50 hover:bg-rose-100 text-rose-800'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Simulate Tamper</span>
              </button>
              <label
                className={`py-2.5 px-3 rounded-xl border font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
                  isDark
                    ? 'border-cyan-500/40 bg-cyan-950/20 hover:bg-cyan-900/30 text-cyan-300'
                    : 'border-cyan-300 bg-cyan-50 hover:bg-cyan-100 text-cyan-800'
                }`}
              >
                <Upload className="w-3.5 h-3.5" />
                <span>{verifyingUpload ? 'Verifying File...' : 'Verify Portable JSON'}</span>
                <input
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  disabled={verifyingUpload}
                  onChange={(e) => {
                    void handleUploadReceiptFile(e.target.files);
                    e.target.value = '';
                  }}
                />
              </label>
            </div>
          </div>

          {verification && (
            <div
              className={`p-4 rounded-xl border space-y-2.5 text-xs ${
                verification.verified
                  ? isDark
                    ? 'border-emerald-500/40 bg-emerald-950/20'
                    : 'border-emerald-300 bg-emerald-50 text-emerald-950'
                  : isDark
                  ? 'border-rose-500/50 bg-rose-950/30'
                  : 'border-rose-300 bg-rose-50 text-rose-950'
              }`}
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 font-bold">
                  {verification.verified ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                  ) : (
                    <ShieldAlert className="w-4 h-4 text-rose-500" />
                  )}
                  <span>
                    {verification.verified
                      ? 'CRYPTOGRAPHIC PROOF VALID'
                      : 'INTEGRITY FAILURE / TAMPER DETECTED'}
                  </span>
                </div>
                <span className={`font-mono text-[11px] ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>{verification.receipt_id}</span>
              </div>

              <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                <div>Signature Valid: {String(verification.signature_valid)}</div>
                <div>Ed25519 Valid: {String(verification.ed25519_valid ?? verification.signature_valid)}</div>
                <div>Chain Linked: {String(verification.chain_linked)}</div>
                <div>Algorithm / Key: {verification.algorithm || 'HMAC+Ed25519'}{verification.key_id ? ` (${verification.key_id})` : ''}</div>
              </div>

              {verification.tampered_fields.length > 0 && (
                <div className={`text-[11px] font-mono ${isDark ? 'text-rose-300' : 'text-rose-800'}`}>
                  Tampered Fields: {verification.tampered_fields.join(', ')}
                </div>
              )}

              <div className={`space-y-1 pt-1 border-t font-mono text-[10px] break-all ${isDark ? 'border-slate-800/80 text-slate-400' : 'border-slate-300 text-slate-600'}`}>
                <div>Stored Digest: {verification.stored_digest}</div>
                <div>Computed Digest: {verification.computed_digest}</div>
                {verification.hmac_signature && <div>HMAC Proof: {verification.hmac_signature}</div>}
              </div>
            </div>
          )}
        </div>

        {/* Right: Agent Trust Passport */}
        <div className={`p-5 rounded-2xl border space-y-4 ${cardCls}`}>
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-bold flex items-center gap-2">
              <Award className="w-4 h-4 text-amber-400" />
              <span>Agent Trust Passport</span>
            </h3>
            {agents.length > 0 && (
              <select
                value={selectedAgentId}
                onChange={(e) => setSelectedAgentId(e.target.value)}
                className={`px-2.5 py-1.5 rounded-lg border text-xs font-mono ${inputCls}`}
              >
                {agents.map((a) => (
                  <option key={a.agent_id} value={a.agent_id}>
                    {a.name}
                  </option>
                ))}
              </select>
            )}
          </div>

          {!passport ? (
            <div className="text-xs text-slate-400 py-8 text-center">Register an agent to view its live Trust Passport and verification badge.</div>
          ) : (
            <div className="space-y-4">
              <div className={`p-4 rounded-xl border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 ${subCls}`}>
                <div>
                  <div className="text-xs text-slate-400">{passport.agent_name} · {passport.framework}</div>
                  <div className="text-2xl font-extrabold font-mono tabular-nums mt-1">
                    Grade {passport.grade}{' '}
                    <span className="text-sm font-normal text-slate-400">({passport.trust_score}/100)</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 mt-1 break-all">
                    Passport Hash: {passport.passport_hash}
                  </div>
                </div>
                <img
                  src={`${liveOrigin}/api/v1/agents/${encodeURIComponent(passport.agent_id)}/badge.svg`}
                  alt={`CCK Trust Badge ${passport.grade}`}
                  className="h-8 max-w-full shrink-0"
                />
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className={`p-3 rounded-xl border ${subCls}`}>
                  <div className="text-[11px] text-slate-400">Total Evaluations</div>
                  <div className="text-base font-bold font-mono tabular-nums mt-1">{passport.total_evaluations}</div>
                </div>
                <div className={`p-3 rounded-xl border ${subCls}`}>
                  <div className="text-[11px] text-slate-400">Risks Blocked</div>
                  <div className="text-base font-bold font-mono tabular-nums text-rose-400 mt-1">{passport.blocked_count}</div>
                </div>
                <div className={`p-3 rounded-xl border ${subCls}`}>
                  <div className="text-[11px] text-slate-400">Value Protected</div>
                  <div className="text-base font-bold font-mono tabular-nums text-emerald-400 mt-1">
                    ${passport.estimated_usd_protected.toLocaleString()}
                  </div>
                </div>
                <div className={`p-3 rounded-xl border ${subCls}`}>
                  <div className="text-[11px] text-slate-400">Open Incidents</div>
                  <div className="text-base font-bold font-mono tabular-nums mt-1">{passport.open_incidents}</div>
                </div>
              </div>

              <div className={`p-3 rounded-xl border space-y-2 ${subCls}`}>
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-400 font-semibold">Embeddable Trust Badge (Markdown for GitHub / Docs)</span>
                  <button
                    onClick={async () => {
                      try {
                        if (!navigator.clipboard?.writeText) {
                          onNotification('Clipboard unavailable in this context.', 'error');
                          return;
                        }
                        await navigator.clipboard.writeText(markdownBadge);
                        setCopiedMarkdown(true);
                        if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
                        copyTimerRef.current = window.setTimeout(() => setCopiedMarkdown(false), 2000);
                      } catch {
                        onNotification('Failed to copy Trust Badge Markdown.', 'error');
                      }
                    }}
                    className={`px-2.5 py-1 rounded-lg border text-xs flex items-center gap-1 ${isDark ? 'border-slate-700 hover:bg-slate-800' : 'border-slate-300 bg-white hover:bg-slate-100 text-slate-800'}`}
                  >
                    <Copy className="w-3 h-3" />
                    <span>{copiedMarkdown ? 'Copied!' : 'Copy'}</span>
                  </button>
                </div>
                <pre className={`text-[11px] font-mono overflow-x-auto ${isDark ? 'text-cyan-200' : 'text-cyan-800'}`}>{markdownBadge}</pre>
              </div>
            </div>
          )}
        </div>
      </div>
      )}
    </div>
  );
};
