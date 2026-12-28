import React, { useState, useEffect, useCallback } from 'react';
import {
  Users,
  Building2,
  Plus,
  CheckCircle2,
  RotateCw,
  AlertTriangle,
  ShieldCheck,
  Settings,
  Download,
  RefreshCw,
  ArrowRightLeft,
  Mail,
  LifeBuoy,
} from 'lucide-react';
import { getRoleCapabilities } from '../utils/rbac';
import { CCK_SUPPORT_EMAIL, LEGAL_LINKS, SupportContactModal } from './LegalAndSupportFooter';

interface BaseViewProps {
  isDark: boolean;
  bgCard: string;
  bgSubtle: string;
  textMuted: string;
  borderSubtle: string;
  tenantId: string;
  userRole: string;
  apiFetch: (path: string, init?: RequestInit) => Promise<Response>;
  onNotification: (msg: string, type?: 'success' | 'error' | 'info') => void;
}

const RBAC_ROLE_OPTIONS = [
  { value: 'org_owner', label: 'Organization Owner (org_owner)' },
  { value: 'supervisor', label: 'Workspace Supervisor (supervisor)' },
  { value: 'security_admin', label: 'Security & Policy Admin (security_admin)' },
  { value: 'approver', label: 'Human Approver (approver)' },
  { value: 'developer', label: 'Developer / Integrator (developer)' },
  { value: 'operator', label: 'Runtime Operator (operator)' },
  { value: 'billing_admin', label: 'Billing Administrator (billing_admin)' },
  { value: 'auditor', label: 'Auditor / Compliance (auditor)' },
  { value: 'viewer', label: 'Read-Only Viewer (viewer)' },
  { value: 'agent_principal', label: 'AI Agent Principal (agent_principal)' },
];

export const OrganizationsTeamView: React.FC<
  BaseViewProps & {
    onTenantSwitched: (newToken: string, newTenantId: string) => void;
  }
> = ({
  isDark,
  bgCard,
  bgSubtle,
  textMuted,
  borderSubtle,
  tenantId,
  userRole,
  apiFetch,
  onNotification,
  onTenantSwitched,
}) => {
  const caps = getRoleCapabilities(userRole);
  const [organizations, setOrganizations] = useState<
    Array<{
      org_id: string;
      tenant_id: string;
      name: string;
      slug: string;
      environment: 'production' | 'sandbox';
      default_guardrail_mode: string;
      created_at: string;
    }>
  >([]);
  const [members, setMembers] = useState<
    Array<{
      user_id: string;
      username: string;
      display_name: string;
      role: string;
      is_current_user: boolean;
    }>
  >([]);
  const [newOrgName, setNewOrgName] = useState('');
  const [newOrgEnv, setNewOrgEnv] = useState<'production' | 'sandbox'>('production');
  const [creatingOrg, setCreatingOrg] = useState(false);

  const [newMemberEmail, setNewMemberEmail] = useState('');
  const [newMemberName, setNewMemberName] = useState('');
  const [newMemberRole, setNewMemberRole] = useState('developer');
  const [creatingMember, setCreatingMember] = useState(false);
  const [teamInvitations, setTeamInvitations] = useState<
    Array<{
      invitation_id: string;
      email: string;
      display_name: string;
      role: string;
      status: 'pending' | 'accepted' | 'revoked' | 'expired';
      expires_at: string;
      resent_count: number;
    }>
  >([]);
  const [lastTeamInviteUrl, setLastTeamInviteUrl] = useState<string | null>(null);

  // Cross-Company Causal Exchange state
  const [exchangeIdentity, setExchangeIdentity] = useState<{
    partner_org_ref: string;
    org_name: string;
    key_id: string;
    algorithm: string;
    public_key_pem: string;
  } | null>(null);
  const [partners, setPartners] = useState<Array<Record<string, any>>>([]);
  const [confirmRevokePartnerId, setConfirmRevokePartnerId] = useState<string | null>(null);
  const [invitations, setInvitations] = useState<Array<Record<string, any>>>([]);
  const [exchangeEvents, setExchangeEvents] = useState<Array<Record<string, any>>>([]);
  const [partnerForm, setPartnerForm] = useState({
    partner_org_ref: '',
    partner_name: '',
    public_key_pem: '',
    allowed_entity_prefixes: 'order:,shipment:',
  });
  const [inviteTargetName, setInviteTargetName] = useState('');
  const [lastInviteUrl, setLastInviteUrl] = useState<string | null>(null);
  const [acceptInviteInput, setAcceptInviteInput] = useState('');
  const [emitForm, setEmitForm] = useState({
    partner_id: '',
    event_type: 'COMMITMENT_INVALIDATED',
    entity_id: 'order:1099',
    field_name: 'status',
    value: 'cancelled_upstream',
  });
  const [lastEmittedEnvelope, setLastEmittedEnvelope] = useState<string>('');
  const [inboundEnvelopeJson, setInboundEnvelopeJson] = useState<string>('');

  const canManageOrg = ['org_owner', 'admin', 'supervisor'].includes(userRole);
  const canReadMembers = ['org_owner', 'admin', 'supervisor', 'security_admin', 'auditor'].includes(userRole);

  const loadData = useCallback(async () => {
    try {
      const [orgRes, idRes, prtRes, invRes, evtRes] = await Promise.all([
        apiFetch('/api/v1/organizations'),
        apiFetch('/api/v1/exchange/identity'),
        apiFetch('/api/v1/exchange/partners'),
        apiFetch('/api/v1/exchange/invitations'),
        apiFetch('/api/v1/exchange/events'),
      ]);
      if (orgRes.ok) {
        const orgData = await orgRes.json().catch(() => ({}));
        setOrganizations(Array.isArray(orgData.organizations) ? orgData.organizations : []);
      }
      if (idRes.ok) {
        const idData = await idRes.json().catch(() => null);
        if (idData?.partner_org_ref) setExchangeIdentity(idData);
      }
      if (prtRes.ok) {
        const prtData = await prtRes.json().catch(() => []);
        if (Array.isArray(prtData)) setPartners(prtData);
      }
      if (invRes.ok) {
        const invData = await invRes.json().catch(() => []);
        if (Array.isArray(invData)) setInvitations(invData);
      }
      if (evtRes.ok) {
        const evtData = await evtRes.json().catch(() => []);
        if (Array.isArray(evtData)) setExchangeEvents(evtData);
      }
      if (canReadMembers) {
        const [memRes, teamInvRes] = await Promise.all([
          apiFetch('/api/v1/auth/members'),
          apiFetch('/api/v1/auth/invitations'),
        ]);
        if (memRes.ok) {
          const memData = await memRes.json().catch(() => ({}));
          setMembers(Array.isArray(memData.members) ? memData.members : []);
        }
        if (teamInvRes.ok) {
          const teamInvData = await teamInvRes.json().catch(() => ({}));
          setTeamInvitations(Array.isArray(teamInvData.invitations) ? teamInvData.invitations : []);
        }
      }
    } catch {
      // ignore transient network errors
    }
  }, [apiFetch, canReadMembers]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newOrgName.trim()) return;
    setCreatingOrg(true);
    try {
      const res = await apiFetch('/api/v1/organizations', {
        method: 'POST',
        body: JSON.stringify({ name: newOrgName.trim(), environment: newOrgEnv }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to create organization');
      setNewOrgName('');
      onNotification(`Organization "${data.organization?.name}" created.`, 'success');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Could not create organization', 'error');
    } finally {
      setCreatingOrg(false);
    }
  };

  const handleSwitchOrg = async (orgId: string) => {
    try {
      const res = await apiFetch(`/api/v1/organizations/${encodeURIComponent(orgId)}/switch`, {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to switch organization');
      if (data.token && data.tenant_id) {
        onTenantSwitched(String(data.token), String(data.tenant_id));
      }
      onNotification(`Switched active tenant to ${data.organization?.name || data.tenant_id}`, 'success');
    } catch (err: any) {
      onNotification(err?.message || 'Switch failed', 'error');
    }
  };

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newMemberEmail.trim() || !newMemberEmail.includes('@')) {
      onNotification('Enter a valid email address to send an invitation.', 'error');
      return;
    }
    setCreatingMember(true);
    try {
      const res = await apiFetch('/api/v1/auth/invitations', {
        method: 'POST',
        body: JSON.stringify({
          email: newMemberEmail.trim(),
          display_name: newMemberName.trim() || newMemberEmail.trim().split('@')[0],
          role: newMemberRole,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to create invitation');
      const fullInviteUrl = data.accept_url ? `${window.location.origin}${data.accept_url}` : null;
      setLastTeamInviteUrl(fullInviteUrl);
      setNewMemberEmail('');
      setNewMemberName('');
      onNotification(`Created single-use invitation for ${data.invitation?.email} (${data.invitation?.role}).`, 'success');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Failed to create team invitation', 'error');
    } finally {
      setCreatingMember(false);
    }
  };

  const handleResendTeamInvite = async (invitationId: string) => {
    try {
      const res = await apiFetch(`/api/v1/auth/invitations/${encodeURIComponent(invitationId)}/resend`, {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to resend invitation');
      if (data.accept_url) {
        setLastTeamInviteUrl(`${window.location.origin}${data.accept_url}`);
      }
      onNotification('Invitation token rotated and expiration extended by 72 hours.', 'success');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Resend failed', 'error');
    }
  };

  const handleRevokeTeamInvite = async (invitationId: string) => {
    try {
      const res = await apiFetch(`/api/v1/auth/invitations/${encodeURIComponent(invitationId)}`, {
        method: 'DELETE',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to revoke invitation');
      onNotification('Pending invitation revoked.', 'info');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Revoke failed', 'error');
    }
  };

  const handleRoleChange = async (userId: string, role: string) => {
    try {
      const res = await apiFetch(`/api/v1/auth/members/${encodeURIComponent(userId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to update role');
      onNotification('Member RBAC role updated cleanly.', 'success');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Role update rejected', 'error');
    }
  };

  const handleRegisterPartner = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/v1/exchange/partners', {
        method: 'POST',
        body: JSON.stringify({
          partner_org_ref: partnerForm.partner_org_ref.trim(),
          partner_name: partnerForm.partner_name.trim(),
          public_key_pem: partnerForm.public_key_pem.trim(),
          allowed_entity_prefixes: partnerForm.allowed_entity_prefixes
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Partner registration failed');
      setPartnerForm({ partner_org_ref: '', partner_name: '', public_key_pem: '', allowed_entity_prefixes: 'order:,shipment:' });
      onNotification(`Registered trusted partner "${data.partner_name}".`, 'success');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Partner registration failed', 'error');
    }
  };

  const handleRevokePartner = async (partnerId: string) => {
    try {
      const res = await apiFetch(`/api/v1/exchange/partners/${encodeURIComponent(partnerId)}/revoke`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Revocation failed');
      onNotification(
        `Partner trust revoked (${(data.invalidated_entities || []).length} entity state(s) invalidated).`,
        'info'
      );
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Failed to revoke partner', 'error');
    }
  };

  const handleCreateInvitation = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/v1/exchange/invitations', {
        method: 'POST',
        body: JSON.stringify({ target_org_name: inviteTargetName.trim() || undefined }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Invitation creation failed');
      const fullUrl = `${window.location.origin}${data.invite_url}`;
      setLastInviteUrl(fullUrl);
      setInviteTargetName('');
      onNotification('Created Cross-Company Partner Invitation.', 'success');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Failed to create invitation', 'error');
    }
  };

  const handleAcceptInvitation = async () => {
    const raw = acceptInviteInput.trim();
    if (!raw) return;
    let code = raw;
    try {
      if (raw.includes('invite=')) {
        const u = new URL(raw, window.location.origin);
        code = u.searchParams.get('invite') || raw;
      }
    } catch {
      // keep raw
    }
    try {
      const res = await apiFetch(`/api/v1/exchange/invitations/${encodeURIComponent(code)}/accept`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Accept invitation failed');
      setAcceptInviteInput('');
      onNotification(`Connected reciprocal trust with ${data.partner?.partner_name || 'Partner'}.`, 'success');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Could not accept invitation', 'error');
    }
  };

  const handleEmitExchangeEvent = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/v1/exchange/emit', {
        method: 'POST',
        body: JSON.stringify({
          ...(emitForm.partner_id ? { partner_id: emitForm.partner_id } : {}),
          event_type: emitForm.event_type,
          entity_id: emitForm.entity_id,
          field_name: emitForm.field_name,
          value: emitForm.value,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Emit failed');
      setLastEmittedEnvelope(JSON.stringify(data.envelope, null, 2));
      onNotification(`Signed envelope ${data.envelope?.exchange_event_id} emitted.`, 'success');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Failed to emit signed event', 'error');
    }
  };

  const handleReceiveExchangeEvent = async () => {
    if (!inboundEnvelopeJson.trim()) return;
    try {
      const parsed = JSON.parse(inboundEnvelopeJson);
      const res = await apiFetch('/api/v1/exchange/receive', {
        method: 'POST',
        body: JSON.stringify({ envelope: parsed.envelope || parsed }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Receive rejected');
      onNotification(
        `Applied partner event ${data.exchange_event_id} (leases invalidated: ${(data.invalidated_lease_ids || []).length}).`,
        'success'
      );
      setInboundEnvelopeJson('');
      await loadData();
    } catch (err: any) {
      onNotification(err?.message || 'Invalid or rejected partner envelope', 'error');
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-200">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold flex items-center space-x-2">
            <Building2 className="w-5 h-5 text-cyan-400" />
            <span>Organizations &amp; 7-Role RBAC Team</span>
          </h2>
          <p className={`text-xs ${textMuted}`}>
            Manage tenant organizations, environment isolation, and server-enforced least-privilege team roles.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          className={`px-3 py-1.5 rounded-lg border text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 ${borderSubtle} ${bgSubtle}`}
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {/* Organizations List + Create */}
      <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-sm">Accessible Organizations</h3>
          <span className={`text-xs font-mono ${textMuted}`}>Active Tenant: {tenantId}</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {organizations.map((org) => {
            const isActive = org.tenant_id === tenantId;
            return (
              <div
                key={org.org_id}
                className={`p-4 rounded-xl border flex flex-col justify-between gap-3 ${
                  isActive
                    ? isDark
                      ? 'border-cyan-500/60 bg-cyan-950/20'
                      : 'border-cyan-400 bg-cyan-50/70'
                    : `${borderSubtle} ${bgSubtle}`
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-sm truncate">{org.name}</span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border uppercase shrink-0 ${
                        org.environment === 'production'
                          ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30'
                          : 'bg-amber-500/10 text-amber-500 border-amber-500/30'
                      }`}
                    >
                      {org.environment}
                    </span>
                  </div>
                  <div className={`text-[11px] font-mono mt-1 break-all ${textMuted}`}>
                    {org.org_id} &bull; {org.tenant_id}
                  </div>
                </div>
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className={`text-[11px] font-mono ${textMuted}`}>
                    Guardrail: {org.default_guardrail_mode}
                  </span>
                  {isActive ? (
                    <span className="text-cyan-500 font-bold text-[11px] flex items-center gap-1 whitespace-nowrap">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Active
                    </span>
                  ) : (
                    canManageOrg && (
                      <button
                        type="button"
                        onClick={() => void handleSwitchOrg(org.org_id)}
                        className="px-2.5 py-1 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center gap-1 whitespace-nowrap shrink-0"
                      >
                        <ArrowRightLeft className="w-3 h-3" />
                        <span>Switch</span>
                      </button>
                    )
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {canManageOrg && (
          <form onSubmit={handleCreateOrg} className={`pt-4 border-t grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end text-xs ${borderSubtle}`}>
            <div className="sm:col-span-6">
              <label className={`block text-[11px] mb-1 ${textMuted}`}>New Organization Name</label>
              <input
                type="text"
                required
                placeholder="e.g. Acme Production Agents"
                value={newOrgName}
                onChange={(e) => setNewOrgName(e.target.value)}
                className={`w-full px-3 py-2 rounded-lg border ${
                  isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                }`}
              />
            </div>
            <div className="sm:col-span-3">
              <label className={`block text-[11px] mb-1 ${textMuted}`}>Environment</label>
              <select
                value={newOrgEnv}
                onChange={(e) => setNewOrgEnv(e.target.value as 'production' | 'sandbox')}
                className={`w-full px-3 py-2 rounded-lg border font-mono ${
                  isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                }`}
              >
                <option value="production">production</option>
                <option value="sandbox">sandbox</option>
              </select>
            </div>
            <div className="sm:col-span-3">
              <button
                type="submit"
                disabled={creatingOrg}
                className="w-full py-2 px-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{creatingOrg ? 'Creating...' : 'Create Org'}</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Team Members & 7-Role RBAC Matrix */}
      <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
        <div className="flex items-center justify-between">
          <div>
            <h3 className="font-bold text-sm flex items-center gap-1.5">
              <Users className="w-4 h-4 text-indigo-400" />
              <span>Workspace Team &amp; RBAC Roles</span>
            </h3>
            <p className={`text-[11px] ${textMuted}`}>
              Your active role: <strong className="font-mono text-cyan-500">{userRole}</strong>
            </p>
          </div>
          <span className={`text-xs font-mono ${textMuted}`}>{members.length} members</span>
        </div>

        {canReadMembers ? (
          <div className="space-y-2">
            {members.map((m) => (
              <div
                key={m.user_id}
                className={`p-3 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs ${bgSubtle} ${borderSubtle}`}
              >
                <div className="min-w-0">
                  <div className="font-bold flex items-center gap-2">
                    <span className="truncate">{m.display_name}</span>
                    {m.is_current_user && (
                      <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-400 text-[10px] font-mono">
                        YOU
                      </span>
                    )}
                  </div>
                  <div className={`text-[11px] font-mono truncate ${textMuted}`}>{m.username}</div>
                </div>
                <div className="flex items-center gap-2">
                  {canManageOrg && !m.is_current_user ? (
                    <select
                      value={m.role}
                      aria-label={`Assign role for ${m.display_name}`}
                      onChange={(e) => void handleRoleChange(m.user_id, e.target.value)}
                      className={`px-2.5 py-1.5 rounded-lg border font-mono text-xs ${
                        isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                      }`}
                    >
                      {RBAC_ROLE_OPTIONS.filter((r) => r.value !== 'org_owner' || userRole === 'org_owner' || m.role === 'org_owner').map((r) => (
                        <option key={r.value} value={r.value}>
                          {r.label}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <span className="px-2.5 py-1 rounded-lg border border-indigo-500/30 bg-indigo-500/10 text-indigo-400 font-mono font-semibold text-[11px]">
                      {m.role}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className={`p-3 rounded-xl border text-xs ${bgSubtle} ${borderSubtle} ${textMuted}`}>
            Team member directory is restricted to Organization Owners, Security Admins, and Auditors.
          </div>
        )}

        {canManageOrg && (
          <div className={`pt-4 border-t space-y-3 ${borderSubtle}`}>
            <p className={`text-[11px] ${textMuted}`}>
              Invite members with a single-use, expiring link (72h). Invited members choose their own password upon acceptance — administrators never set or see plaintext passwords.
            </p>
            <form onSubmit={handleAddMember} className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end text-xs">
              <div className="sm:col-span-4">
                <label className={`block text-[11px] mb-1 ${textMuted}`}>Invitee Email</label>
                <input
                  type="email"
                  required
                  placeholder="secops@company.com"
                  value={newMemberEmail}
                  onChange={(e) => setNewMemberEmail(e.target.value)}
                  className={`w-full px-3 py-2 rounded-lg border font-mono ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
              </div>
              <div className="sm:col-span-3">
                <label className={`block text-[11px] mb-1 ${textMuted}`}>Display Name</label>
                <input
                  type="text"
                  placeholder="Security Admin"
                  value={newMemberName}
                  onChange={(e) => setNewMemberName(e.target.value)}
                  className={`w-full px-3 py-2 rounded-lg border ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
              </div>
              <div className="sm:col-span-3">
                <label className={`block text-[11px] mb-1 ${textMuted}`}>RBAC Role</label>
                <select
                  value={newMemberRole}
                  onChange={(e) => setNewMemberRole(e.target.value)}
                  className={`w-full px-3 py-2 rounded-lg border font-mono ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                >
                  {RBAC_ROLE_OPTIONS.filter((r) => r.value !== 'org_owner' || userRole === 'org_owner').map((r) => (
                    <option key={r.value} value={r.value}>
                      {r.value}
                    </option>
                  ))}
                </select>
              </div>
              <div className="sm:col-span-2">
                <button
                  type="submit"
                  disabled={creatingMember}
                  className="w-full py-2 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1 whitespace-nowrap"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>{creatingMember ? 'Sending...' : 'Send Invite'}</span>
                </button>
              </div>
            </form>

            {lastTeamInviteUrl && (
              <div className={`p-3 rounded-xl border text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2 ${
                isDark ? 'border-emerald-500/40 bg-emerald-950/20 text-emerald-200' : 'border-emerald-300 bg-emerald-50 text-emerald-900'
              }`}>
                <div className="min-w-0">
                  <div className="font-semibold">One-time invite link generated (shown once — hashed in storage):</div>
                  <div className="text-[11px] opacity-90 mt-0.5">
                    Automatic email delivery is not configured. Copy and share this single-use link directly with the invited recipient.
                  </div>
                  <div className="font-mono text-[11px] break-all mt-1">{lastTeamInviteUrl}</div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(lastTeamInviteUrl);
                    onNotification('Copied single-use team invite link.', 'success');
                  }}
                  className="px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs shrink-0"
                >
                  Copy Link
                </button>
              </div>
            )}

            {teamInvitations.length > 0 && (
              <div className="space-y-2 pt-2">
                <div className={`text-[11px] font-semibold uppercase font-mono ${textMuted}`}>
                  Team Invitations ({teamInvitations.length})
                </div>
                {teamInvitations.map((inv) => (
                  <div
                    key={inv.invitation_id}
                    className={`p-2.5 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs ${bgSubtle} ${borderSubtle}`}
                  >
                    <div className="min-w-0">
                      <div className="font-semibold truncate">{inv.email}</div>
                      <div className={`text-[11px] font-mono ${textMuted}`}>
                        role: {inv.role} &bull; status: {inv.status} &bull; expires: {new Date(inv.expires_at).toLocaleString()}
                      </div>
                    </div>
                    {inv.status === 'pending' && (
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => void handleResendTeamInvite(inv.invitation_id)}
                          className={`px-2 py-1 rounded-lg border text-[11px] font-semibold ${borderSubtle}`}
                        >
                          Resend
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleRevokeTeamInvite(inv.invitation_id)}
                          className="px-2 py-1 rounded-lg border border-rose-500/40 text-rose-400 text-[11px] font-semibold"
                        >
                          Revoke
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Cross-Company Causal Exchange Network */}
      <div className={`rounded-2xl border p-5 space-y-5 ${bgCard}`}>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="font-bold text-sm flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Cross-Company Causal Exchange Network</span>
            </h3>
            <p className={`text-[11px] ${textMuted}`}>
              Exchange Ed25519-signed causal state events across organizations with entity-prefix scoping, replay protection, and automatic Causal Lease invalidation.
            </p>
          </div>
          {exchangeIdentity && (
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(JSON.stringify(exchangeIdentity, null, 2));
                onNotification('Copied public org Exchange Identity JSON.', 'info');
              }}
              className={`px-3 py-1.5 rounded-lg border text-xs font-mono shrink-0 max-w-full truncate ${borderSubtle} ${bgSubtle}`}
            >
              Copy Identity ({exchangeIdentity.partner_org_ref})
            </button>
          )}
        </div>

        {caps.canManageSecurity && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
            {/* Partner Invitations */}
            <div className={`min-w-0 p-4 rounded-xl border space-y-3 ${bgSubtle} ${borderSubtle}`}>
              <div className="font-bold">Partner Invitations &amp; Onboarding</div>
              <form onSubmit={handleCreateInvitation} className="flex flex-col sm:flex-row gap-2">
                <input
                  type="text"
                  placeholder="Partner Org Name (optional)"
                  value={inviteTargetName}
                  onChange={(e) => setInviteTargetName(e.target.value)}
                  className={`flex-1 min-w-0 px-3 py-1.5 rounded-lg border ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
                <button type="submit" className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold whitespace-nowrap shrink-0">
                  Create Invite
                </button>
              </form>
              {lastInviteUrl && (
                <div className="p-2 rounded bg-slate-950 border border-indigo-500/40 font-mono text-[11px] text-indigo-300 break-all">
                  {lastInviteUrl}
                </div>
              )}
              <div className="flex flex-col sm:flex-row gap-2 pt-1">
                <input
                  type="text"
                  placeholder="Paste invite code or URL (inv_...)"
                  value={acceptInviteInput}
                  onChange={(e) => setAcceptInviteInput(e.target.value)}
                  className={`flex-1 min-w-0 px-3 py-1.5 rounded-lg border font-mono ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
                <button
                  type="button"
                  onClick={() => void handleAcceptInvitation()}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold whitespace-nowrap shrink-0"
                >
                  Accept Invite
                </button>
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                Active Invitations: {invitations.length} · Connected Partners: {partners.filter((p) => p.status === 'ACTIVE').length}
              </div>
            </div>

            {/* Add Explicit Trusted Partner */}
            <form onSubmit={handleRegisterPartner} className={`min-w-0 p-4 rounded-xl border space-y-2.5 ${bgSubtle} ${borderSubtle}`}>
              <div className="font-bold">Register Explicit Trusted Partner (Ed25519 SPKI)</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <input
                  type="text"
                  required
                  placeholder="partner_org_ref (orgref_...)"
                  value={partnerForm.partner_org_ref}
                  onChange={(e) => setPartnerForm({ ...partnerForm, partner_org_ref: e.target.value })}
                  className={`min-w-0 px-2.5 py-1.5 rounded-lg border font-mono ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
                <input
                  type="text"
                  required
                  placeholder="Partner Name"
                  value={partnerForm.partner_name}
                  onChange={(e) => setPartnerForm({ ...partnerForm, partner_name: e.target.value })}
                  className={`min-w-0 px-2.5 py-1.5 rounded-lg border ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
              </div>
              <input
                type="text"
                placeholder="Allowed entity prefixes (comma-separated, e.g. order:,shipment:)"
                value={partnerForm.allowed_entity_prefixes}
                onChange={(e) => setPartnerForm({ ...partnerForm, allowed_entity_prefixes: e.target.value })}
                className={`w-full px-2.5 py-1.5 rounded-lg border font-mono ${
                  isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                }`}
              />
              <textarea
                required
                rows={2}
                placeholder="-----BEGIN PUBLIC KEY----- ..."
                value={partnerForm.public_key_pem}
                onChange={(e) => setPartnerForm({ ...partnerForm, public_key_pem: e.target.value })}
                className={`w-full px-2.5 py-1.5 rounded-lg border font-mono text-[10px] ${
                  isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                }`}
              />
              <button type="submit" className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
                Add Trusted Partner
              </button>
            </form>
          </div>
        )}

        {/* Partners List */}
        {partners.length > 0 && (
          <div className="space-y-2 text-xs">
            <div className="font-bold">Trusted Partner Ledger ({partners.length})</div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {partners.map((p) => (
                <div key={p.partner_id} className={`p-3 rounded-xl border flex items-center justify-between gap-2 ${bgSubtle} ${borderSubtle}`}>
                  <div className="min-w-0 font-mono text-[11px]">
                    <div className="font-bold font-sans text-xs">{p.partner_name} ({p.status})</div>
                    <div className={`truncate ${textMuted}`}>{p.partner_org_ref} · Prefixes: {(p.allowed_entity_prefixes || []).join(', ')}</div>
                    <div className={textMuted}>In: {p.events_received} · Out: {p.events_emitted} · Score: {p.reliability_score}%</div>
                  </div>
                  {p.status === 'ACTIVE' && caps.canManageSecurity &&
                    (confirmRevokePartnerId === p.partner_id ? (
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => {
                            setConfirmRevokePartnerId(null);
                            void handleRevokePartner(p.partner_id);
                          }}
                          className="px-2 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-semibold"
                        >
                          Confirm Revoke
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmRevokePartnerId(null)}
                          className="px-2 py-1 rounded-lg border border-slate-700 text-slate-400"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmRevokePartnerId(p.partner_id)}
                        className="px-2.5 py-1 rounded-lg border border-rose-500/40 bg-rose-950/30 text-rose-300 font-semibold shrink-0"
                      >
                        Revoke Trust
                      </button>
                    ))}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Emit & Receive Signed Causal Envelopes */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          {caps.canOperateRuntime ? (
            <form onSubmit={handleEmitExchangeEvent} className={`p-4 rounded-xl border space-y-2.5 ${bgSubtle} ${borderSubtle}`}>
              <div className="font-bold">Emit Signed Causal State Event</div>
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={emitForm.event_type}
                  onChange={(e) => setEmitForm({ ...emitForm, event_type: e.target.value })}
                  className={`px-2.5 py-1.5 rounded-lg border font-mono ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                >
                  <option value="COMMITMENT_INVALIDATED">COMMITMENT_INVALIDATED</option>
                  <option value="EVIDENCE_REVOKED">EVIDENCE_REVOKED</option>
                  <option value="FACT_UPDATE">FACT_UPDATE</option>
                  <option value="FULFILLMENT_CONFIRMED">FULFILLMENT_CONFIRMED</option>
                  <option value="CONFLICT_NOTICE">CONFLICT_NOTICE</option>
                </select>
                <select
                  value={emitForm.partner_id}
                  onChange={(e) => setEmitForm({ ...emitForm, partner_id: e.target.value })}
                  className={`px-2.5 py-1.5 rounded-lg border font-mono ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                >
                  <option value="">Any / Broadcast</option>
                  {partners.filter((p) => p.status === 'ACTIVE').map((p) => (
                    <option key={p.partner_id} value={p.partner_id}>{p.partner_name}</option>
                  ))}
                </select>
                <input
                  type="text"
                  required
                  value={emitForm.entity_id}
                  onChange={(e) => setEmitForm({ ...emitForm, entity_id: e.target.value })}
                  placeholder="entity_id"
                  className={`px-2.5 py-1.5 rounded-lg border font-mono ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
                <input
                  type="text"
                  required
                  value={emitForm.value}
                  onChange={(e) => setEmitForm({ ...emitForm, value: e.target.value })}
                  placeholder="value"
                  className={`px-2.5 py-1.5 rounded-lg border font-mono ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
              </div>
              <button type="submit" className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
                Sign &amp; Emit Event
              </button>
              {lastEmittedEnvelope && (
                <textarea
                  readOnly
                  rows={4}
                  value={lastEmittedEnvelope}
                  className="w-full p-2 rounded bg-slate-950 border border-slate-800 font-mono text-[10px] text-emerald-300"
                />
              )}
            </form>
          ) : (
            <div className={`p-4 rounded-xl border ${bgSubtle} ${borderSubtle} ${textMuted}`}>
              Exchange event emission requires Runtime Operator, Developer, or Supervisor role ({userRole}).
            </div>
          )}

          <div className={`p-4 rounded-xl border space-y-2.5 ${bgSubtle} ${borderSubtle}`}>
            <div className="font-bold">Ingest Signed Partner Envelope</div>
            {caps.canOperateRuntime && (
              <>
                <textarea
                  rows={4}
                  value={inboundEnvelopeJson}
                  onChange={(e) => setInboundEnvelopeJson(e.target.value)}
                  placeholder='Paste signed cck.exchange.v1 JSON envelope from partner...'
                  className={`w-full p-2 rounded-lg border font-mono text-[10px] ${
                    isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                  }`}
                />
                <button
                  type="button"
                  onClick={() => void handleReceiveExchangeEvent()}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold"
                >
                  Verify &amp; Apply Partner Event
                </button>
              </>
            )}

            {exchangeEvents.length > 0 && (
              <div className="pt-2 space-y-1 max-h-36 overflow-y-auto font-mono text-[10px]">
                {exchangeEvents.slice(0, 8).map((ev) => (
                  <div key={`${ev.exchange_event_id}-${ev.direction}`} className="flex items-center justify-between gap-2 text-slate-300">
                    <span className="truncate">
                      [{ev.direction}/{ev.status}] {ev.envelope?.event_type} · {ev.envelope?.entity_id}
                    </span>
                    <span className={textMuted}>leases: {(ev.invalidated_lease_ids || []).length}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export const ReplayRecoveryView: React.FC<
  BaseViewProps & {
    receipts: Array<{
      receipt_id: string;
      action_id: string;
      status: string;
      action?: { capability?: string; target?: string };
      timestamp: string;
    }>;
    contractExecutions: Array<{
      execution_id: string;
      capability: string;
      target: string;
      state: string;
      compensation_supported?: boolean;
      created_at: string;
    }>;
    onRefresh: () => void;
  }
> = ({
  isDark,
  bgCard,
  bgSubtle,
  textMuted,
  borderSubtle,
  userRole,
  apiFetch,
  onNotification,
  receipts,
  contractExecutions,
  onRefresh,
}) => {
  const caps = getRoleCapabilities(userRole);
  const [selectedReceiptId, setSelectedReceiptId] = useState(receipts[0]?.receipt_id || '');
  const [replayingMode, setReplayingMode] = useState<'historical' | 'drift' | 'both' | null>(null);
  const [replayResult, setReplayResult] = useState<{
    receipt_id: string;
    analysis_mode?: 'historical' | 'drift' | 'both';
    historical_only?: boolean;
    original_decision: string;
    replayed_decision: string;
    drift_detected: boolean;
    original_reasoning: string;
    replayed_reasoning: string;
    replayed_at: string;
    historical_replay?: {
      mode: 'HISTORICAL_SNAPSHOT_ONLY';
      live_state_queried: false;
      inputs_digest_verified: boolean;
      snapshot_present: boolean;
      historical_decision: string;
      historical_risk_score: number;
      historical_reasoning: string;
      historical_evaluated_at: string;
      historical_fact_count: number;
      historical_evidence_count: number;
      fact_snapshots?: Array<{ entity_id: string; field_name: string; version: number; state: string }>;
      policy_snapshots?: Array<{ rule_id: string; name: string; action_effect: string }>;
    };
    causal_drift_analysis?: {
      mode: 'CURRENT_LIVE_STATE';
      live_state_queried: true;
      downstream_called: false;
      original_decision: string;
      live_decision: string;
      live_risk_score: number;
      live_reasoning: string;
      decision_changed: boolean;
      drift_detected: boolean;
      findings: Array<{
        category: string;
        subject: string;
        historical_value: string;
        current_value: string;
        detail: string;
      }>;
    };
    historical_verification?: {
      inputs_digest_verified: boolean;
      historical_fact_count: number;
      historical_evidence_count: number;
    };
    causal_drift_findings?: Array<{
      category: string;
      subject: string;
      historical_value: string;
      current_value: string;
      detail: string;
    }>;
  } | null>(null);
  const [safePacks, setSafePacks] = useState<Array<{ pack_id: string; title?: string; name?: string; status?: string }>>([]);
  const [actionExecutions, setActionExecutions] = useState<
    Array<{
      execution_id: string;
      capability: string;
      target: string;
      state: string;
      action_digest: string;
      certificate_id?: string;
      lease_id?: string;
      causal_impact_id?: string;
      effect_verification?: { status: string; actual_effect_summary?: string };
      reconciliation_status?: string;
      compensation_supported?: boolean;
      created_at: string;
      transitions?: Array<{ from: string; to: string; timestamp: string; reason: string }>;
    }>
  >([]);

  useEffect(() => {
    if (!selectedReceiptId && receipts.length > 0) {
      setSelectedReceiptId(receipts[0].receipt_id);
    }
  }, [receipts, selectedReceiptId]);

  const loadSafePacks = useCallback(async () => {
    try {
      const [packRes, execRes] = await Promise.all([
        apiFetch('/api/v1/replay-packs/safe'),
        apiFetch('/api/v1/executions'),
      ]);
      if (packRes.ok) {
        const data = await packRes.json().catch(() => []);
        setSafePacks(Array.isArray(data) ? data : []);
      }
      if (execRes.ok) {
        const execData = await execRes.json().catch(() => []);
        setActionExecutions(Array.isArray(execData) ? execData : []);
      }
    } catch {
      // ignore
    }
  }, [apiFetch]);

  useEffect(() => {
    void loadSafePacks();
  }, [loadSafePacks]);

  const handleReplayDecision = async (analysisMode: 'historical' | 'drift' | 'both') => {
    const id = selectedReceiptId.trim();
    if (!id) {
      onNotification('Enter or select a Decision Receipt ID to inspect.', 'info');
      return;
    }
    setReplayingMode(analysisMode);
    try {
      const res = await apiFetch('/api/v1/replay/decision', {
        method: 'POST',
        body: JSON.stringify({ receipt_id: id, analysis_mode: analysisMode }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Replay analysis failed');
      setReplayResult(data);
      if (analysisMode === 'historical') {
        const verified = Boolean(data.historical_replay?.inputs_digest_verified ?? data.historical_verification?.inputs_digest_verified);
        onNotification(
          verified
            ? `Historical snapshot verified (${data.original_decision}) without querying current live state.`
            : 'Historical snapshot missing or digest mismatch.',
          verified ? 'success' : 'error'
        );
      } else {
        onNotification(
          data.drift_detected
            ? `Current-state causal drift detected: ${data.original_decision} -> ${data.replayed_decision}`
            : `No causal drift against current live state: ${data.replayed_decision}`,
          data.drift_detected ? 'error' : 'success'
        );
      }
      onRefresh();
    } catch (err: any) {
      onNotification(err?.message || 'Decision analysis failed', 'error');
    } finally {
      setReplayingMode(null);
    }
  };

  const handleProbeOrCompensate = async (executionId: string, action: 'probe-external' | 'compensate') => {
    try {
      const res = await apiFetch(`/api/v1/contracts/executions/${encodeURIComponent(executionId)}/${action}`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || `Failed to ${action}`);
      onNotification(`Execution ${executionId}: ${action} completed.`, 'success');
      onRefresh();
    } catch (err: any) {
      onNotification(err?.message || `Action ${action} rejected`, 'error');
    }
  };

  const handleGatewayReconcile = async (executionId: string, outcome: 'CONFIRMED' | 'FAILED' | 'COMPENSATION_REQUIRED') => {
    try {
      const res = await apiFetch(`/api/v1/executions/${encodeURIComponent(executionId)}/reconcile`, {
        method: 'POST',
        body: JSON.stringify({ outcome }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Reconciliation failed');
      onNotification(`Execution ${executionId} reconciled to ${data.execution?.state || outcome}.`, 'success');
      await loadSafePacks();
      onRefresh();
    } catch (err: any) {
      onNotification(err?.message || 'Execution reconciliation rejected', 'error');
    }
  };

  const handleGatewayCompensate = async (executionId: string) => {
    try {
      const res = await apiFetch(`/api/v1/executions/${encodeURIComponent(executionId)}/compensate`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Operator compensation trigger' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Compensation failed');
      onNotification(`Execution ${executionId} transitioned to COMPENSATED.`, 'success');
      await loadSafePacks();
      onRefresh();
    } catch (err: any) {
      onNotification(err?.message || 'Execution compensation rejected', 'error');
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-200">
      <div>
        <h2 className="text-lg font-bold flex items-center space-x-2">
          <RotateCw className="w-5 h-5 text-cyan-400" />
          <span>Replay, Recovery &amp; Compensation</span>
        </h2>
        <p className={`text-xs ${textMuted}`}>
          Verify immutable historical decision snapshots separately from live-state causal drift analysis, reconcile UNKNOWN gateway transactions, and trigger safe compensation.
        </p>
      </div>

      {/* Decision Replay vs Live-State Drift Analysis */}
      <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="font-bold text-sm">Historical Replay vs. Current-State Causal Drift Analysis</h3>
            <p className={`text-[11px] ${textMuted}`}>
              Historical Replay proves what facts and policies existed when the receipt was issued (live DB untouched). Drift Analysis checks whether live state has changed since then.
            </p>
          </div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end text-xs">
          <div className="sm:col-span-6">
            <label className={`block text-[11px] mb-1 ${textMuted}`}>Select Recent Receipt</label>
            <select
              value={selectedReceiptId}
              onChange={(e) => setSelectedReceiptId(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border font-mono ${
                isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
              }`}
            >
              {receipts.length === 0 && <option value="">No receipts in workspace yet</option>}
              {receipts.slice(0, 30).map((r) => (
                <option key={r.receipt_id} value={r.receipt_id}>
                  {r.receipt_id} ({r.status} &bull; {r.action?.capability || 'action'})
                </option>
              ))}
            </select>
          </div>
          <div className="sm:col-span-6">
            <label className={`block text-[11px] mb-1 ${textMuted}`}>Or Receipt / Action ID</label>
            <input
              type="text"
              value={selectedReceiptId}
              onChange={(e) => setSelectedReceiptId(e.target.value)}
              placeholder="rcpt-..."
              className={`w-full px-3 py-2 rounded-lg border font-mono ${
                isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
              }`}
            />
          </div>
        </div>
        {caps.canOperateRuntime && (
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={replayingMode !== null || !selectedReceiptId.trim()}
              onClick={() => void handleReplayDecision('historical')}
              className={`py-2 px-3.5 rounded-lg border font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50 ${
                isDark ? 'bg-slate-950 border-slate-700 text-slate-100 hover:bg-slate-800' : 'bg-slate-50 border-slate-300 text-slate-900 hover:bg-slate-100'
              }`}
            >
              <RotateCw className={`w-3.5 h-3.5 ${replayingMode === 'historical' ? 'animate-spin' : ''}`} />
              <span>{replayingMode === 'historical' ? 'Verifying Snapshot...' : 'Verify Historical Replay'}</span>
            </button>
            <button
              type="button"
              disabled={replayingMode !== null || !selectedReceiptId.trim()}
              onClick={() => void handleReplayDecision('drift')}
              className="py-2 px-3.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap"
            >
              <RotateCw className={`w-3.5 h-3.5 ${replayingMode === 'drift' ? 'animate-spin' : ''}`} />
              <span>{replayingMode === 'drift' ? 'Analyzing Live Drift...' : 'Analyze Current-State Drift'}</span>
            </button>
            <button
              type="button"
              disabled={replayingMode !== null || !selectedReceiptId.trim()}
              onClick={() => void handleReplayDecision('both')}
              className={`py-2 px-3.5 rounded-lg border font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50 ${
                isDark ? 'border-cyan-500/40 text-cyan-300 hover:bg-cyan-950/40' : 'border-cyan-300 text-cyan-700 hover:bg-cyan-50'
              }`}
            >
              <span>{replayingMode === 'both' ? 'Comparing...' : 'Compare Both'}</span>
            </button>
          </div>
        )}

        {replayResult && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
            {/* Panel 1: Immutable Historical Snapshot Replay */}
            <div
              data-testid="historical-replay-card"
              className={`p-4 rounded-xl border space-y-2 ${
                (replayResult.historical_replay?.inputs_digest_verified ?? replayResult.historical_verification?.inputs_digest_verified)
                  ? isDark
                    ? 'border-emerald-500/40 bg-emerald-950/20 text-emerald-100'
                    : 'border-emerald-300 bg-emerald-50 text-emerald-950'
                  : isDark
                    ? 'border-amber-500/40 bg-amber-950/20 text-amber-100'
                    : 'border-amber-300 bg-amber-50 text-amber-950'
              }`}
            >
              <div className="flex items-center justify-between gap-2 font-mono font-bold">
                <span>1. Historical Snapshot Replay</span>
                <span className="px-2 py-0.5 rounded border border-current text-[10px]">
                  {(replayResult.historical_replay?.inputs_digest_verified ?? replayResult.historical_verification?.inputs_digest_verified)
                    ? 'SNAPSHOT VERIFIED'
                    : 'SNAPSHOT UNVERIFIED'}
                </span>
              </div>
              <div className="font-mono text-[11px]">
                Original Decision: <strong>{replayResult.historical_replay?.historical_decision || replayResult.original_decision}</strong> &bull; Live State Queried: <strong>No</strong>
              </div>
              <div className="text-[11px] opacity-90">
                {replayResult.historical_replay?.historical_reasoning || replayResult.original_reasoning || 'Recorded historical decision snapshot.'}
              </div>
              <div className="font-mono text-[10px] opacity-80">
                Captured Facts: {replayResult.historical_replay?.historical_fact_count ?? replayResult.historical_verification?.historical_fact_count ?? 0} &bull; Captured Evidence: {replayResult.historical_replay?.historical_evidence_count ?? replayResult.historical_verification?.historical_evidence_count ?? 0}
              </div>
            </div>

            {/* Panel 2: Current-State Causal Drift Analysis */}
            {replayResult.causal_drift_analysis ? (
              <div
                data-testid="causal-drift-card"
                className={`p-4 rounded-xl border space-y-2 ${
                  replayResult.causal_drift_analysis.drift_detected
                    ? isDark
                      ? 'border-rose-500/50 bg-rose-950/30 text-rose-100'
                      : 'border-rose-300 bg-rose-50 text-rose-950'
                    : isDark
                      ? 'border-cyan-500/40 bg-cyan-950/20 text-cyan-100'
                      : 'border-cyan-300 bg-cyan-50 text-cyan-950'
                }`}
              >
                <div className="flex items-center justify-between gap-2 font-mono font-bold">
                  <span>2. Current-State Causal Drift Analysis</span>
                  <span className="px-2 py-0.5 rounded border border-current text-[10px]">
                    {replayResult.causal_drift_analysis.drift_detected ? 'CAUSAL DRIFT DETECTED' : 'NO CURRENT DRIFT'}
                  </span>
                </div>
                <div className="font-mono text-[11px]">
                  {replayResult.causal_drift_analysis.original_decision} &rarr; Live Decision: <strong>{replayResult.causal_drift_analysis.live_decision}</strong> &bull; Downstream Called: <strong>No</strong>
                </div>
                <div className="text-[11px] opacity-90">{replayResult.causal_drift_analysis.live_reasoning}</div>
                {replayResult.causal_drift_analysis.findings.length > 0 && (
                  <div className="pt-1.5 border-t border-current/20 space-y-1 font-mono text-[10px]">
                    {replayResult.causal_drift_analysis.findings.map((f, i) => (
                      <div key={`${f.category}-${i}`}>
                        [{f.category}] {f.subject}: {f.detail}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div
                data-testid="causal-drift-skipped-card"
                className={`p-4 rounded-xl border space-y-1.5 ${bgSubtle} ${borderSubtle}`}
              >
                <div className={`font-mono font-bold ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>
                  2. Current-State Causal Drift Analysis
                </div>
                <p className={`text-[11px] ${textMuted}`}>
                  Not queried in Historical-Only mode. Click &ldquo;Analyze Current-State Drift&rdquo; to evaluate whether live workspace facts, evidence, or policies have changed since this decision.
                </p>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Gateway Action Executions Lifecycle & UNKNOWN Reconciliation */}
      <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-sm">Gateway Action Executions &amp; UNKNOWN Reconciliation</h3>
          <span className={`text-xs font-mono ${textMuted}`}>{actionExecutions.length} transactions</span>
        </div>
        {actionExecutions.length === 0 ? (
          <div className={`py-4 text-xs ${textMuted}`}>No gateway action transactions recorded yet.</div>
        ) : (
          <div className="space-y-2">
            {actionExecutions.slice(0, 12).map((ex) => (
              <div
                key={ex.execution_id}
                className={`p-3 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs ${bgSubtle} ${borderSubtle}`}
              >
                <div className="font-mono min-w-0 space-y-0.5">
                  <div className="font-bold flex flex-wrap items-center gap-2">
                    <span>{ex.execution_id}</span>
                    <span className="px-2 py-0.5 rounded text-[10px] border border-cyan-500/30 text-cyan-400">{ex.state}</span>
                    {ex.effect_verification?.status && (
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] border ${
                          ex.effect_verification.status === 'VERIFIED'
                            ? 'border-emerald-500/30 text-emerald-400'
                            : ex.effect_verification.status === 'MISMATCH'
                              ? 'border-rose-500/30 text-rose-400'
                              : 'border-amber-500/30 text-amber-400'
                        }`}
                      >
                        Post-Action Effect: {ex.effect_verification.status}
                      </span>
                    )}
                    {ex.reconciliation_status && ex.reconciliation_status !== 'NOT_REQUIRED' && (
                      <span className="px-2 py-0.5 rounded text-[10px] border border-amber-500/30 text-amber-400">
                        {ex.reconciliation_status}
                      </span>
                    )}
                  </div>
                  <div className={`text-[11px] truncate ${textMuted}`}>
                    {ex.capability} &rarr; {ex.target} &bull; digest={ex.action_digest.slice(0, 12)}...
                    {(ex.lease_id || ex.certificate_id) ? ` • lease=${ex.lease_id || ex.certificate_id}` : ''}
                    {ex.causal_impact_id ? ` • impact=${ex.causal_impact_id}` : ''}
                  </div>
                  {ex.transitions && ex.transitions.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-1">
                      {ex.transitions.map((t, idx) => (
                        <span
                          key={`${t.to}-${idx}`}
                          title={`${t.reason} (${t.timestamp})`}
                          className={`px-1.5 py-0.5 rounded text-[9px] border ${borderSubtle} ${textMuted}`}
                        >
                          {t.from} &rarr; {t.to}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                  {ex.state === 'UNKNOWN' && caps.canOperateRuntime && (
                    <>
                      <button
                        type="button"
                        onClick={() => void handleGatewayReconcile(ex.execution_id, 'CONFIRMED')}
                        className="px-2 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold"
                      >
                        Reconcile: Confirmed
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleGatewayReconcile(ex.execution_id, 'FAILED')}
                        className="px-2 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-[11px] font-semibold"
                      >
                        Reconcile: Failed
                      </button>
                    </>
                  )}
                  {(ex.compensation_supported || ex.state === 'COMPENSATION_REQUIRED') && ex.state !== 'COMPENSATED' && caps.canManageSecurity && (
                    <button
                      type="button"
                      onClick={() => void handleGatewayCompensate(ex.execution_id)}
                      className="px-2 py-1 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-[11px] font-semibold"
                    >
                      Compensate
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Uncertain / Compensatable Contract Executions */}
      <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-sm">Contract Executions Recovery Queue</h3>
          <span className={`text-xs font-mono ${textMuted}`}>{contractExecutions.length} executions</span>
        </div>
        {contractExecutions.length === 0 ? (
          <div className={`py-4 text-xs ${textMuted}`}>No contract executions recorded for recovery yet.</div>
        ) : (
          <div className="space-y-2">
            {contractExecutions.slice(0, 12).map((ex) => (
              <div
                key={ex.execution_id}
                className={`p-3 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs ${bgSubtle} ${borderSubtle}`}
              >
                <div className="font-mono min-w-0">
                  <div className="font-bold flex items-center gap-2">
                    <span>{ex.execution_id}</span>
                    <span className="px-2 py-0.5 rounded text-[10px] border border-slate-500/30">{ex.state}</span>
                  </div>
                  <div className={`text-[11px] ${textMuted}`}>
                    {ex.capability} &rarr; {ex.target}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {caps.canOperateRuntime && (
                    <button
                      type="button"
                      onClick={() => void handleProbeOrCompensate(ex.execution_id, 'probe-external')}
                      className={`px-2.5 py-1 rounded-lg border text-xs font-semibold whitespace-nowrap ${borderSubtle} ${isDark ? 'hover:bg-slate-700' : 'hover:bg-slate-200'}`}
                    >
                      Probe External
                    </button>
                  )}
                  {ex.compensation_supported && caps.canManageSecurity && (
                    <button
                      type="button"
                      onClick={() => void handleProbeOrCompensate(ex.execution_id, 'compensate')}
                      className="px-2.5 py-1 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold whitespace-nowrap"
                    >
                      Compensate
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Safe Replay Packs */}
      <div className={`rounded-2xl border p-5 space-y-2 ${bgCard}`}>
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-sm">Sanitized Safe Replay Packs</h3>
          <span className={`text-xs font-mono ${textMuted}`}>{safePacks.length} packs</span>
        </div>
        {safePacks.length === 0 ? (
          <p className={`text-xs ${textMuted}`}>
            Create safe dry-run replay packs from Incidents &amp; Replay Packs or Secure Runtime Guard to test regression stability.
          </p>
        ) : (
          <div className="space-y-2">
            {safePacks.map((p) => (
              <div key={p.pack_id} className={`p-2.5 rounded-lg border text-xs font-mono ${bgSubtle} ${borderSubtle}`}>
                {p.pack_id} &bull; {p.title || p.name || 'Safe Replay Pack'} ({p.status || 'READY'})
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

export const WorkspaceSettingsView: React.FC<BaseViewProps> = ({
  isDark,
  bgCard,
  bgSubtle,
  textMuted,
  borderSubtle,
  tenantId,
  userRole,
  apiFetch,
  onNotification,
}) => {
  const [guardrailMode, setGuardrailMode] = useState<'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY'>('ENFORCE_AND_BLOCK');
  const [enforceGuardrailFloor, setEnforceGuardrailFloor] = useState(false);
  const [failClosedOnStale, setFailClosedOnStale] = useState(true);
  const [egressStrictHttps, setEgressStrictHttps] = useState(false);
  const [maxRateLimit, setMaxRateLimit] = useState(2500);
  const [analyticsEnabled, setAnalyticsEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  const canEditSettings = ['org_owner', 'admin', 'supervisor', 'security_admin'].includes(userRole);

  const loadSettings = useCallback(async () => {
    try {
      const res = await apiFetch('/api/v1/settings');
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        if (data.settings) {
          setGuardrailMode(data.settings.default_guardrail_mode || 'ENFORCE_AND_BLOCK');
          setEnforceGuardrailFloor(Boolean(data.settings.enforce_guardrail_floor));
          setFailClosedOnStale(data.settings.fail_closed_on_stale !== false);
          setEgressStrictHttps(Boolean(data.settings.egress_strict_https));
          setMaxRateLimit(Number(data.settings.max_rate_limit_per_minute || 2500));
        }
        setAnalyticsEnabled(data.analytics_enabled !== false);
      }
    } catch {
      // ignore
    }
  }, [apiFetch]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const res = await apiFetch('/api/v1/settings', {
        method: 'PUT',
        body: JSON.stringify({
          default_guardrail_mode: guardrailMode,
          enforce_guardrail_floor: enforceGuardrailFloor,
          fail_closed_on_stale: failClosedOnStale,
          egress_strict_https: egressStrictHttps,
          max_rate_limit_per_minute: maxRateLimit,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to save settings');
      const privacyRes = await apiFetch('/api/v1/analytics/privacy-settings', {
        method: 'PUT',
        body: JSON.stringify({ analytics_enabled: analyticsEnabled }),
      });
      if (!privacyRes.ok) {
        const pErr = await privacyRes.json().catch(() => ({}));
        throw new Error(pErr.detail || pErr.error || 'Failed to save privacy settings');
      }
      onNotification('Workspace security and gateway settings saved.', 'success');
    } catch (err: any) {
      onNotification(err?.message || 'Could not update settings', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleExportAuditBundle = async () => {
    try {
      const res = await apiFetch('/api/v1/audits/export');
      const data = await res.json().catch(() => null);
      if (!res.ok || !data) throw new Error(data?.detail || 'Export denied for your role');
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `cck-workspace-audit-${tenantId}.json`;
      a.click();
      URL.revokeObjectURL(url);
      onNotification('Signed workspace audit export downloaded.', 'success');
    } catch (err: any) {
      onNotification(err?.message || 'Export failed', 'error');
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-200">
      <div>
        <h2 className="text-lg font-bold flex items-center space-x-2">
          <Settings className="w-5 h-5 text-cyan-400" />
          <span>Workspace Security &amp; Gateway Settings</span>
        </h2>
        <p className={`text-xs ${textMuted}`}>
          Configure fail-closed defaults, outbound HTTPS enforcement, project gateway rate caps, and privacy settings.
        </p>
      </div>

      <form onSubmit={handleSaveSettings} className={`rounded-2xl border p-5 space-y-4 text-xs ${bgCard}`}>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className={`block font-semibold mb-1 ${textMuted}`}>Default Guardrail Enforcement Mode</label>
            <select
              value={guardrailMode}
              disabled={!canEditSettings}
              onChange={(e) => setGuardrailMode(e.target.value as 'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY')}
              className={`w-full px-3 py-2 rounded-lg border font-mono ${
                isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
              }`}
            >
              <option value="ENFORCE_AND_BLOCK">ENFORCE_AND_BLOCK (Fail-Closed)</option>
              <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL (Human Sign-Off)</option>
              <option value="OBSERVE_ONLY">OBSERVE_ONLY (Shadow Audit)</option>
            </select>
            <p className={`text-[11px] mt-1 ${textMuted}`}>
              Applied as the default for newly registered agents; /api/v1/actions/execute always enforces strict Fail-Closed checks.
            </p>
          </div>
          <div>
            <label className={`block font-semibold mb-1 ${textMuted}`}>Default Gateway Rate Cap (new projects, req / min)</label>
            <input
              type="number"
              min={1}
              max={100000}
              disabled={!canEditSettings}
              value={maxRateLimit}
              onChange={(e) => setMaxRateLimit(Math.max(1, Number(e.target.value) || 2500))}
              className={`w-full px-3 py-2 rounded-lg border font-mono ${
                isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
              }`}
            />
            <p className={`text-[11px] mt-1 ${textMuted}`}>
              Applies to newly created projects without overwriting custom per-project limits.
            </p>
          </div>
        </div>

        <div className="space-y-2.5 pt-2">
          <label className="flex items-center gap-2.5 cursor-not-allowed opacity-85">
            <input
              type="checkbox"
              disabled
              checked={failClosedOnStale}
              readOnly
              className="rounded border-slate-600"
            />
            <span>Fail closed whenever required evidence is stale, missing, or invalidated (permanently enforced)</span>
          </label>
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              disabled={!canEditSettings}
              checked={enforceGuardrailFloor}
              onChange={(e) => setEnforceGuardrailFloor(e.target.checked)}
              className="rounded border-slate-600"
            />
            <span>Lock organization guardrail floor (prevent request-level downgrades below org/agent guardrail mode)</span>
          </label>
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              disabled={!canEditSettings}
              checked={egressStrictHttps}
              onChange={(e) => setEgressStrictHttps(e.target.checked)}
              className="rounded border-slate-600"
            />
            <span>Require strict HTTPS for all non-loopback downstream gateway executions</span>
          </label>
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              disabled={!canEditSettings}
              checked={analyticsEnabled}
              onChange={(e) => setAnalyticsEnabled(e.target.checked)}
              className="rounded border-slate-600"
            />
            <span>Allow privacy-preserving aggregate adoption analytics (zero tenant payloads)</span>
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-slate-700/40">
          {canEditSettings ? (
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <ShieldCheck className="w-4 h-4" />
              <span>{saving ? 'Saving...' : 'Save Workspace Settings'}</span>
            </button>
          ) : (
            <span className={textMuted}>Settings modifications require Security Admin or Organization Owner role.</span>
          )}

          {['org_owner', 'admin', 'supervisor', 'security_admin', 'auditor'].includes(userRole) && (
            <button
              type="button"
              onClick={() => void handleExportAuditBundle()}
              className={`px-3.5 py-2 rounded-lg border font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0 ${borderSubtle} ${bgSubtle}`}
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Audit Ledger JSON</span>
            </button>
          )}
        </div>
      </form>

      <WorkspaceLegalAndSupportCard isDark={isDark} bgCard={bgCard} bgSubtle={bgSubtle} textMuted={textMuted} borderSubtle={borderSubtle} />
    </div>
  );
};

const WorkspaceLegalAndSupportCard: React.FC<{
  isDark: boolean;
  bgCard: string;
  bgSubtle: string;
  textMuted: string;
  borderSubtle: string;
}> = ({ isDark, bgCard, bgSubtle, textMuted, borderSubtle }) => {
  const [supportOpen, setSupportOpen] = useState(false);
  return (
    <div className={`rounded-xl border p-5 space-y-4 ${bgCard}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <LifeBuoy className="w-4 h-4 text-teal-500" />
            <span>Privacy, Policies &amp; Support</span>
          </h3>
          <p className={`text-xs mt-1 ${textMuted}`}>
            Review CCK&rsquo;s privacy, security, terms, and cookie policies, or report an issue / send an inquiry directly.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setSupportOpen(true)}
          className="px-3.5 py-2 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0"
        >
          <Mail className="w-3.5 h-3.5" />
          <span>Contact Support / Report Issue</span>
        </button>
      </div>

      <div className={`rounded-lg border px-3.5 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2 ${borderSubtle} ${bgSubtle}`}>
        <span className={textMuted}>Direct email for inquiries, bugs, billing, privacy &amp; security:</span>
        <a href={`mailto:${CCK_SUPPORT_EMAIL}`} className="font-mono font-semibold text-teal-500 hover:underline">
          {CCK_SUPPORT_EMAIL}
        </a>
      </div>

      <div className="flex flex-wrap gap-2">
        {LEGAL_LINKS.map((link) => (
          <a
            key={link.href}
            href={link.href}
            target="_blank"
            rel="noreferrer"
            className={`px-2.5 py-1.5 rounded-md border text-xs font-medium hover:border-teal-500/60 transition ${borderSubtle} ${bgSubtle}`}
          >
            {link.label}
          </a>
        ))}
      </div>

      <SupportContactModal open={supportOpen} onClose={() => setSupportOpen(false)} isDark={isDark} />
    </div>
  );
};

