import React, { useState, useEffect, useCallback } from 'react';
import {
  GitPullRequest,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Lock,
  Share2,
  Copy,
  Check,
  Terminal,
  FileCode2,
  ArrowLeft,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';

interface GitHubConnection {
  connection_id: string;
  repository: string;
  installation_id?: string;
  permissions_granted: string[];
  least_privilege_verified: boolean;
  permission_warnings: string[];
  fail_on_severity: 'CRITICAL' | 'HIGH';
  webhook_secret_configured: boolean;
  webhook_secret_hint?: string;
  last_analyzed_at?: string;
  total_prs_analyzed: number;
  created_at: string;
}

interface GitHubChangeImpactReport {
  impact_report_id: string;
  repository: string;
  pr_number?: number;
  base_sha: string;
  head_sha: string;
  verdict: 'PASS' | 'WARN' | 'BLOCK' | 'UNKNOWN';
  ci_conclusion: string;
  merge_blocked: boolean;
  coverage_status: 'MAPPED' | 'PARTIAL' | 'UNKNOWN';
  what_changed: {
    changed_files: string[];
    extracted_capabilities: string[];
    extracted_fields: string[];
    unmapped_source_files: string[];
  };
  affected_protected_actions: Array<{
    capability: string;
    source: string;
    contract_id?: string;
    dep_id?: string;
    impact_reason: string;
    invalidated_assumptions: string[];
  }>;
  invalidated_assumptions: string[];
  contracts_and_policies_needing_review: Array<{
    kind: string;
    id: string;
    name: string;
    reason: string;
  }>;
  unmapped_changes: Array<{
    file: string;
    status: string;
    reason: string;
  }>;
  regression_tests: Array<{
    test_id: string;
    name: string;
    capability: string;
    expected_decision: string;
    actual_decision: string;
    passed: boolean;
    execution_mode: string;
    detail: string;
  }>;
  required_fixes: string[];
  pr_comment_markdown: string;
  check_run_payload: Record<string, any>;
  sanitized_share_url?: string;
  report_digest_sha256: string;
  created_at: string;
}

interface GitHubChangeImpactViewProps {
  isDark: boolean;
  apiFetch?: (path: string, init?: RequestInit) => Promise<Response>;
  initialShareToken?: string | null;
  publicOnlyMode?: boolean;
  onExitPublicMode?: () => void;
  onNavigateSection?: (section: 'contracts' | 'dependencies' | 'policystudio') => void;
  onNotification: (msg: string, type?: 'success' | 'error' | 'info') => void;
  isSandboxMode?: boolean;
}

const SAMPLE_BENEFICIARY_DIFF = `diff --git a/src/payments/wire_transfer.ts b/src/payments/wire_transfer.ts
--- a/src/payments/wire_transfer.ts
+++ b/src/payments/wire_transfer.ts
@@ -12,6 +12,7 @@ export async function executeWire(payout) {
+  const capability = "payment.wire_transfer";
+  const destination = payout.beneficiary_iban_override || payout.beneficiary;
   return treasuryClient.send({ beneficiary: destination, amount_usd: payout.amount });
 }`;

const SAMPLE_UNMAPPED_DIFF = `diff --git a/src/ui/formatting_helper.ts b/src/ui/formatting_helper.ts
--- a/src/ui/formatting_helper.ts
+++ b/src/ui/formatting_helper.ts
@@ -1,4 +1,4 @@
-export const formatLabel = (s: string) => s.trim();
+export const formatLabel = (s: string) => s.trim().toUpperCase();`;

export const GitHubChangeImpactView: React.FC<GitHubChangeImpactViewProps> = ({
  isDark,
  apiFetch,
  initialShareToken,
  publicOnlyMode,
  onExitPublicMode,
  onNavigateSection,
  onNotification,
  isSandboxMode,
}) => {
  const [connections, setConnections] = useState<GitHubConnection[]>([]);
  const [reports, setReports] = useState<GitHubChangeImpactReport[]>([]);
  const [activeReport, setActiveReport] = useState<GitHubChangeImpactReport | null>(null);
  const [shareError, setShareError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [appReadiness, setAppReadiness] = useState<{
    webhook_secret_configured: boolean;
    app_id_configured: boolean;
    private_key_configured: boolean;
    private_key_valid: boolean;
    client_id_configured: boolean;
    client_secret_configured: boolean;
    jwt_signing_ready: boolean;
    oauth_callback_ready: boolean;
    webhook_paths: string[];
    callback_path: string;
  } | null>(null);
  const [verifyingApp, setVerifyingApp] = useState(false);
  const [appVerification, setAppVerification] = useState<{
    ok: boolean;
    app_id?: number;
    slug?: string;
    name?: string;
    installations_count?: number;
    permissions?: Record<string, string>;
    events?: string[];
    error?: string;
  } | null>(null);

  const [installedRepos, setInstalledRepos] = useState<
    Array<{
      installation_id: string;
      account_login?: string;
      full_name: string;
      private: boolean;
      default_branch?: string;
      html_url?: string;
    }>
  >([]);
  const [loadingRepos, setLoadingRepos] = useState(false);

  // Connect Repo form
  const [repoName, setRepoName] = useState('acme/payments-agent');
  const [installationId, setInstallationId] = useState('');
  const [webhookSecret, setWebhookSecret] = useState('');
  const [failOnSeverity, setFailOnSeverity] = useState<'CRITICAL' | 'HIGH'>('CRITICAL');
  const [perms, setPerms] = useState<string[]>(['contents:read', 'pull_requests:write', 'checks:write']);

  // Analyze PR diff form
  const [analyzeRepo, setAnalyzeRepo] = useState('acme/payments-agent');
  const [prNumber, setPrNumber] = useState<string>('42');
  const [baseSha, setBaseSha] = useState('a1b2c3d4');
  const [headSha, setHeadSha] = useState('e5f6a7b8');
  const [diffText, setDiffText] = useState(SAMPLE_BENEFICIARY_DIFF);
  const [publishToGitHub, setPublishToGitHub] = useState(false);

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

  const fetchWorkspaceData = useCallback(async () => {
    if (!apiFetch || publicOnlyMode) return;
    try {
      const [cRes, rRes, aRes] = await Promise.all([
        apiFetch('/api/v1/github/connections'),
        apiFetch('/api/v1/github/impact/reports'),
        apiFetch('/api/v1/github/app/status'),
      ]);
      if (cRes.ok) {
        const cData = await cRes.json().catch(() => []);
        if (Array.isArray(cData)) setConnections(cData);
      }
      if (rRes.ok) {
        const rData = await rRes.json().catch(() => []);
        if (Array.isArray(rData)) {
          setReports(rData);
          setActiveReport((prev) => prev || rData[0] || null);
        }
      }
      if (aRes.ok) {
        const aData = await aRes.json().catch(() => null);
        if (aData && typeof aData === 'object') setAppReadiness(aData);
      }
    } catch {
      // ignore transient
    }
  }, [apiFetch, publicOnlyMode]);

  useEffect(() => {
    if (initialShareToken) {
      setLoading(true);
      fetch(`/api/v1/public/github/impact/${encodeURIComponent(initialShareToken)}`)
        .then(async (res) => {
          const data = await res.json().catch(() => ({}));
          if (!res.ok || !data.report) {
            setShareError(data.detail || data.error || 'GitHub Change Impact share link not found or expired.');
          } else {
            setActiveReport(data.report);
          }
        })
        .catch(() => setShareError('Unable to load shared Change Impact report.'))
        .finally(() => setLoading(false));
      return;
    }
    void fetchWorkspaceData();
  }, [initialShareToken, fetchWorkspaceData]);

  const handleConnectRepo = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiFetch) return;
    setLoading(true);
    try {
      const res = await apiFetch('/api/v1/github/connections', {
        method: 'POST',
        body: JSON.stringify({
          repository: repoName.trim(),
          ...(installationId.trim() ? { installation_id: installationId.trim() } : {}),
          permissions_granted: perms,
          fail_on_severity: failOnSeverity,
          ...(webhookSecret.trim() ? { webhook_secret: webhookSecret.trim() } : {}),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Failed to connect repository', 'error');
        return;
      }
      setWebhookSecret('');
      setAnalyzeRepo(data.repository);
      onNotification(`Connected ${data.repository} (least_privilege=${data.least_privilege_verified})`, 'success');
      await fetchWorkspaceData();
    } catch {
      onNotification('Network error while connecting GitHub repository.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleDisconnectRepo = async (connectionId: string, repository: string) => {
    if (!apiFetch) return;
    try {
      const res = await apiFetch(`/api/v1/github/connections/${encodeURIComponent(connectionId)}`, {
        method: 'DELETE',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Failed to disconnect repository.', 'error');
        return;
      }
      onNotification(`Disconnected ${repository}.`, 'info');
      await fetchWorkspaceData();
    } catch {
      onNotification('Network error disconnecting GitHub repository.', 'error');
    }
  };

  const handleLoadInstalledRepos = async () => {
    if (!apiFetch) return;
    setLoadingRepos(true);
    try {
      const res = await apiFetch('/api/v1/github/app/repositories');
      const data = await res.json().catch(() => ({ ok: false, repositories: [] }));
      if (!res.ok || !data.ok) {
        onNotification(data.detail || data.error || 'Failed to load installed GitHub App repositories.', 'error');
        return;
      }
      const list = Array.isArray(data.repositories) ? data.repositories : [];
      setInstalledRepos(list);
      if (list.length === 0) {
        onNotification(data.message || 'No repositories bound to your organization yet.', 'info');
      } else {
        onNotification(`Found ${list.length} installed GitHub repository(ies).`, 'success');
      }
    } catch {
      onNotification('Network error loading GitHub App repositories.', 'error');
    } finally {
      setLoadingRepos(false);
    }
  };

  const handleAnalyzeDiff = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiFetch) return;
    setLoading(true);
    try {
      const parsedPr = Number(prNumber);
      const res = await apiFetch('/api/v1/github/impact/analyze', {
        method: 'POST',
        body: JSON.stringify({
          repository: analyzeRepo.trim() || 'acme/payments-agent',
          ...(Number.isFinite(parsedPr) && parsedPr > 0 ? { pr_number: Math.floor(parsedPr) } : {}),
          base_sha: baseSha.trim() || 'base0000',
          head_sha: headSha.trim() || 'head0000',
          ...(diffText.trim() ? { diff_text: diffText } : {}),
          fail_on_severity: failOnSeverity,
          publish_to_github: publishToGitHub,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Impact analysis failed', 'error');
        return;
      }
      setActiveReport(data as GitHubChangeImpactReport);
      onNotification(
        `GitHub Impact verdict: ${data.verdict} (coverage: ${data.coverage_status}${data.fetched_from_github ? ', live PR' : ''})`,
        data.merge_blocked ? 'error' : 'success',
      );
      await fetchWorkspaceData();
    } catch {
      onNotification('Network error while running PR diff causal impact analysis.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const togglePerm = (perm: string) => {
    setPerms((prev) => (prev.includes(perm) ? prev.filter((p) => p !== perm) : [...prev, perm]));
  };

  const handleVerifyGitHubApp = async () => {
    if (!apiFetch) return;
    setVerifyingApp(true);
    try {
      const res = await apiFetch('/api/v1/github/app/verify', { method: 'POST' });
      const data = await res.json().catch(() => ({ ok: false, error: 'Invalid server response' }));
      setAppVerification(data);
      if (data.ok) {
        onNotification(`GitHub App verified: ${data.name || data.slug} (#${data.app_id})`, 'success');
      } else {
        onNotification(data.error || 'GitHub App verification failed', 'error');
      }
    } catch {
      const errState = { ok: false, error: 'Network error while verifying GitHub App credentials.' };
      setAppVerification(errState);
      onNotification(errState.error, 'error');
    } finally {
      setVerifyingApp(false);
    }
  };

  const verdictColor = (v: string) => {
    if (v === 'PASS') {
      return isDark
        ? 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10'
        : 'text-emerald-700 border-emerald-300 bg-emerald-50';
    }
    if (v === 'BLOCK') {
      return isDark
        ? 'text-rose-400 border-rose-500/40 bg-rose-500/10'
        : 'text-rose-700 border-rose-300 bg-rose-50';
    }
    if (v === 'UNKNOWN') {
      return isDark
        ? 'text-slate-300 border-slate-600 bg-slate-800'
        : 'text-slate-700 border-slate-300 bg-slate-100';
    }
    return isDark
      ? 'text-amber-400 border-amber-500/40 bg-amber-500/10'
      : 'text-amber-800 border-amber-300 bg-amber-50';
  };

  return (
    <div className="space-y-5 min-w-0">
      {/* Header */}
      <div className={`rounded-2xl border p-5 min-w-0 ${bgCard}`}>
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <GitPullRequest className="w-5 h-5 text-indigo-400 shrink-0" />
              <h1 className="text-xl font-bold tracking-tight">CCK GitHub Change Impact</h1>
              <span className={`px-2 py-0.5 rounded border font-mono text-[11px] font-semibold ${
                isDark ? 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300' : 'border-indigo-300 bg-indigo-50 text-indigo-800'
              }`}>
                PR CAUSAL CHECKS
              </span>
            </div>
            <p className={`text-xs max-w-3xl leading-relaxed ${textMuted}`}>
              Map Pull Request diffs &amp; tool changes against CCK Effect Contracts, Dependency Graphs, and Policies, run
              isolated causal regression tests, and emit signed GitHub Check Runs with explicit unmapped-change honesty.
            </p>
          </div>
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
        </div>
        {!publicOnlyMode && appReadiness && (
          <div className={`mt-4 pt-3 border-t ${isDark ? 'border-slate-800' : 'border-slate-200'} space-y-3`}>
            {isSandboxMode && (
              <div className={`rounded-xl border px-3 py-2 text-xs ${
                isDark
                  ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                  : 'border-amber-300 bg-amber-50 text-amber-900'
              }`}>
                <strong>Prerequisite:</strong> Sandbox accounts are isolated from live GitHub App installations. You can run local PR diff analysis right here, or register a workspace to connect your organization&apos;s GitHub App repositories.
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
              <div className="flex flex-wrap items-center gap-2">
                <span className={textMuted}>GitHub App:</span>
                <span className={`px-2 py-0.5 rounded border ${
                  appReadiness.webhook_secret_configured
                    ? isDark ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400' : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                    : isDark ? 'border-amber-500/40 bg-amber-500/10 text-amber-300' : 'border-amber-300 bg-amber-50 text-amber-800'
                }`}>
                  Webhook Secret {appReadiness.webhook_secret_configured ? 'Ready' : 'Missing'}
                </span>
                <span className={`px-2 py-0.5 rounded border ${
                  appReadiness.private_key_valid
                    ? isDark ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400' : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                    : isDark ? 'border-amber-500/40 bg-amber-500/10 text-amber-300' : 'border-amber-300 bg-amber-50 text-amber-800'
                }`}>
                  Private Key {appReadiness.private_key_valid ? 'Valid RSA' : appReadiness.private_key_configured ? 'Invalid PEM' : 'Missing'}
                </span>
                <span className={`px-2 py-0.5 rounded border ${
                  appReadiness.app_id_configured
                    ? isDark ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400' : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                    : isDark ? 'border-amber-500/40 bg-amber-500/10 text-amber-300' : 'border-amber-300 bg-amber-50 text-amber-800'
                }`}>
                  GITHUB_APP_ID {appReadiness.app_id_configured ? 'Ready' : 'Missing'}
                </span>
                <span className={`px-2 py-0.5 rounded border ${
                  appReadiness.oauth_callback_ready
                    ? isDark ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400' : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                    : isDark ? 'border-amber-500/40 bg-amber-500/10 text-amber-300' : 'border-amber-300 bg-amber-50 text-amber-800'
                }`}>
                  OAuth {appReadiness.oauth_callback_ready ? 'Ready' : appReadiness.client_secret_configured ? 'Needs Client ID' : 'Missing'}
                </span>
              </div>
              <button
                type="button"
                onClick={handleVerifyGitHubApp}
                disabled={verifyingApp}
                className={`px-2.5 py-1 rounded-lg border text-[11px] font-sans font-semibold flex items-center gap-1.5 transition-colors disabled:opacity-50 ${
                  isDark
                    ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300 hover:bg-cyan-500/20'
                    : 'border-cyan-300 bg-cyan-50 text-cyan-800 hover:bg-cyan-100'
                }`}
              >
                <RefreshCw className={`w-3 h-3 ${verifyingApp ? 'animate-spin' : ''}`} />
                <span>{verifyingApp ? 'Verifying...' : 'Verify Live GitHub App'}</span>
              </button>
            </div>
            <div className={`flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono ${textMuted}`}>
              <div className="break-all">
                Webhook URL: <code>{typeof window !== 'undefined' ? `${window.location.origin}/api/v1/github/webhook` : '/api/v1/github/webhook'}</code>
              </div>
              <button
                type="button"
                onClick={() => copyText(`${window.location.origin}/api/v1/github/webhook`, 'gh-webhook-url')}
                className="text-cyan-400 hover:underline flex items-center gap-1 font-sans font-semibold shrink-0"
              >
                {copiedKey === 'gh-webhook-url' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                <span>{copiedKey === 'gh-webhook-url' ? 'Copied' : 'Copy Webhook URL'}</span>
              </button>
            </div>
            {appVerification && (
              <div
                className={`p-3 rounded-xl border text-xs space-y-1.5 ${
                  appVerification.ok
                    ? isDark
                      ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-200'
                      : 'border-emerald-300 bg-emerald-50 text-emerald-900'
                    : isDark
                    ? 'border-rose-500/40 bg-rose-950/20 text-rose-200'
                    : 'border-rose-300 bg-rose-50 text-rose-900'
                }`}
              >
                {appVerification.ok ? (
                  <>
                    <div className="font-semibold flex flex-wrap items-center justify-between gap-2">
                      <span>
                        Connected Live: <span className="font-mono">{appVerification.name || appVerification.slug}</span> (#{appVerification.app_id})
                      </span>
                      <span className="font-mono text-[11px] tabular-nums">
                        Installations: {appVerification.installations_count ?? 0} · Events: {appVerification.events?.length ?? 0}
                      </span>
                    </div>
                    {((appVerification.events?.length ?? 0) === 0 || (appVerification.installations_count ?? 0) === 0) && (
                      <div className={`text-[11px] leading-relaxed ${isDark ? 'text-amber-300' : 'text-amber-800'}`}>
                        Action required in GitHub App settings:
                        {(appVerification.events?.length ?? 0) === 0 && ' Subscribe to "Pull request" & "Push" webhook events.'}
                        {(appVerification.installations_count ?? 0) === 0 && ' Install this GitHub App onto at least one repository to receive automatic PR Checks.'}
                      </div>
                    )}
                  </>
                ) : (
                  <div className="font-mono text-[11px]">{appVerification.error || 'GitHub App verification failed.'}</div>
                )}
              </div>
            )}
          </div>
        )}
        {shareError && (
          <div className={`mt-4 p-3 rounded-xl border text-xs flex items-center gap-2 ${
            isDark ? 'border-rose-500/40 bg-rose-500/10 text-rose-300' : 'border-rose-300 bg-rose-50 text-rose-800'
          }`}>
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{shareError}</span>
          </div>
        )}
      </div>

      {!publicOnlyMode && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 min-w-0">
          {/* Left: Least-Privilege GitHub Repo Connection */}
          <div className={`lg:col-span-5 min-w-0 rounded-2xl border p-5 space-y-4 ${bgCard}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-bold text-sm flex items-center gap-2">
                <Lock className="w-4 h-4 text-emerald-400" />
                <span>1. Connect Repository (Least-Privilege + HMAC)</span>
              </h2>
              {appReadiness?.jwt_signing_ready && (
                <button
                  type="button"
                  onClick={handleLoadInstalledRepos}
                  disabled={loadingRepos}
                  className={`px-2.5 py-1 rounded-lg border text-[11px] font-semibold flex items-center gap-1 disabled:opacity-50 ${
                    isDark
                      ? 'border-indigo-500/40 bg-indigo-500/10 text-indigo-300 hover:bg-indigo-500/20'
                      : 'border-indigo-300 bg-indigo-50 text-indigo-800 hover:bg-indigo-100'
                  }`}
                >
                  <RefreshCw className={`w-3 h-3 ${loadingRepos ? 'animate-spin' : ''}`} />
                  <span>{loadingRepos ? 'Loading...' : 'Load Installed Repos'}</span>
                </button>
              )}
            </div>
            {installedRepos.length > 0 && (
              <div className={`p-2.5 rounded-xl border space-y-1.5 ${bgSubtle}`}>
                <div className={`text-[10px] font-mono uppercase ${textMuted}`}>Installed via GitHub App (Click to Select)</div>
                <div className="flex flex-wrap gap-1.5">
                  {installedRepos.map((repo) => (
                    <button
                      key={`${repo.installation_id}-${repo.full_name}`}
                      type="button"
                      onClick={() => {
                        setRepoName(repo.full_name);
                        setAnalyzeRepo(repo.full_name);
                        setInstallationId(repo.installation_id);
                        setDiffText('');
                        onNotification(`Selected ${repo.full_name} (installation #${repo.installation_id}). Save connection to enable auto PR checks.`, 'info');
                      }}
                      className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono transition-colors ${
                        repoName === repo.full_name
                          ? 'border-cyan-500 bg-cyan-500/15 text-cyan-300'
                          : isDark
                          ? 'border-slate-700 bg-slate-900 text-slate-200 hover:border-cyan-500/50'
                          : 'border-slate-300 bg-white text-slate-800 hover:border-cyan-500'
                      }`}
                    >
                      {repo.full_name} {repo.private ? '(private)' : ''}
                    </button>
                  ))}
                </div>
              </div>
            )}
            <form onSubmit={handleConnectRepo} className="space-y-3 text-xs">
              <div>
                <label className={`block text-[11px] font-mono mb-1 ${textMuted}`}>Repository (owner/repo)</label>
                <input
                  type="text"
                  required
                  value={repoName}
                  onChange={(e) => setRepoName(e.target.value)}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`}
                />
              </div>
              <div>
                <label className={`block text-[11px] font-mono mb-1 ${textMuted}`}>GitHub App Installation ID (optional, auto-filled)</label>
                <input
                  type="text"
                  value={installationId}
                  onChange={(e) => setInstallationId(e.target.value)}
                  placeholder="Auto-filled from Load Installed Repos or webhook"
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`}
                />
              </div>
              <div>
                <label className={`block text-[11px] font-mono mb-1 ${textMuted}`}>
                  Webhook Secret (AES-256-GCM encrypted, min 16 chars)
                </label>
                <input
                  type="password"
                  value={webhookSecret}
                  onChange={(e) => setWebhookSecret(e.target.value)}
                  placeholder="Optional for manual diff; required for /api/v1/github/webhook"
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`}
                />
              </div>
              <div className="space-y-1.5">
                <div className={`text-[11px] font-mono ${textMuted}`}>Requested App Permissions</div>
                <div className="flex flex-wrap gap-2">
                  {['contents:read', 'pull_requests:write', 'checks:write', 'contents:write'].map((perm) => (
                    <label key={perm} className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border cursor-pointer font-mono text-[11px] ${bgSubtle}`}>
                      <input
                        type="checkbox"
                        checked={perms.includes(perm)}
                        onChange={() => togglePerm(perm)}
                      />
                      <span className={perm === 'contents:write' ? 'text-amber-400' : ''}>{perm}</span>
                    </label>
                  ))}
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <select
                  value={failOnSeverity}
                  onChange={(e) => setFailOnSeverity(e.target.value === 'HIGH' ? 'HIGH' : 'CRITICAL')}
                  className={`px-3 py-2 rounded-xl border font-mono text-xs ${inputCls}`}
                >
                  <option value="CRITICAL">Fail Check on CRITICAL</option>
                  <option value="HIGH">Fail Check on HIGH+</option>
                </select>
                <button
                  type="submit"
                  disabled={loading}
                  className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Save Connection</span>
                </button>
              </div>
            </form>

            {connections.length > 0 && (
              <div className={`pt-3 border-t ${isDark ? 'border-slate-800' : 'border-slate-200'} space-y-2`}>
                <div className="text-[11px] font-bold font-mono uppercase">Connected Repositories</div>
                {connections.map((c) => (
                  <div key={c.connection_id} className={`p-2.5 rounded-xl border text-xs space-y-1 ${bgSubtle}`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-cyan-400 truncate">{c.repository}</span>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className={`font-mono text-[10px] ${c.least_privilege_verified ? 'text-emerald-400' : 'text-amber-400'}`}>
                          {c.least_privilege_verified ? 'LEAST-PRIVILEGE OK' : 'OVER-PRIVILEGED'}
                        </span>
                        <button
                          type="button"
                          onClick={() => handleDisconnectRepo(c.connection_id, c.repository)}
                          aria-label={`Disconnect ${c.repository}`}
                          title="Disconnect repository"
                          className="p-1 rounded text-slate-400 hover:text-rose-400"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                    <div className={`font-mono text-[10px] ${textMuted}`}>
                      HMAC Secret: {c.webhook_secret_configured ? `Configured (${c.webhook_secret_hint})` : 'Not configured'} · PRs analyzed: {c.total_prs_analyzed}
                    </div>
                    {c.permission_warnings?.length > 0 && (
                      <div className="text-[11px] text-amber-400">{c.permission_warnings[0]}</div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Right: PR Diff Impact Analyzer */}
          <div className={`lg:col-span-7 min-w-0 rounded-2xl border p-5 space-y-4 ${bgCard}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-bold text-sm flex items-center gap-2">
                <FileCode2 className="w-4 h-4 text-cyan-400" />
                <span>2. Analyze Pull Request Diff &amp; Run Causal Regression</span>
              </h2>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setDiffText(SAMPLE_BENEFICIARY_DIFF)}
                  className="px-2.5 py-1 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-400 text-[11px] font-semibold"
                >
                  Load Payment Diff
                </button>
                <button
                  type="button"
                  onClick={() => setDiffText(SAMPLE_UNMAPPED_DIFF)}
                  className={`px-2.5 py-1 rounded-lg border text-[11px] font-semibold ${
                    isDark
                      ? 'border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700'
                      : 'border-slate-300 bg-slate-100 text-slate-800 hover:bg-slate-200'
                  }`}
                >
                  Load Unmapped Diff
                </button>
              </div>
            </div>

            {connections.length === 0 && (
              <div
                className={`p-3 rounded-xl border text-[11px] leading-relaxed flex items-start gap-2 ${
                  isDark
                    ? 'border-indigo-500/30 bg-indigo-950/20 text-indigo-200'
                    : 'border-indigo-200 bg-indigo-50 text-indigo-900'
                }`}
              >
                <AlertTriangle className="w-3.5 h-3.5 text-indigo-400 shrink-0 mt-0.5" />
                <span>
                  <strong>No repository connected yet:</strong> Manual PR diff analysis runs immediately below. Connect a
                  repository in step 1 to enable automated GitHub Check Runs and webhook triggers.
                </span>
              </div>
            )}

            <form onSubmit={handleAnalyzeDiff} className="space-y-3 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                <input
                  type="text"
                  value={analyzeRepo}
                  onChange={(e) => setAnalyzeRepo(e.target.value)}
                  placeholder="owner/repo"
                  className={`sm:col-span-2 px-3 py-1.5 rounded-xl border font-mono ${inputCls}`}
                />
                <input
                  type="text"
                  value={prNumber}
                  onChange={(e) => setPrNumber(e.target.value)}
                  placeholder="PR #"
                  className={`px-3 py-1.5 rounded-xl border font-mono ${inputCls}`}
                />
                <input
                  type="text"
                  value={headSha}
                  onChange={(e) => setHeadSha(e.target.value)}
                  placeholder="Head SHA"
                  className={`px-3 py-1.5 rounded-xl border font-mono ${inputCls}`}
                />
              </div>
              <textarea
                rows={7}
                value={diffText}
                onChange={(e) => setDiffText(e.target.value)}
                placeholder="Paste unified git diff (diff --git ...) OR leave empty to fetch PR # directly from an installed GitHub App repo"
                className={`w-full px-3 py-2 rounded-xl border font-mono text-[11px] ${inputCls}`}
              />
              <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
                <label className={`flex items-center gap-2 text-[11px] cursor-pointer ${textMuted}`}>
                  <input
                    type="checkbox"
                    checked={publishToGitHub}
                    onChange={(e) => setPublishToGitHub(e.target.checked)}
                  />
                  <span>Publish Check Run &amp; PR comment to GitHub (if connected)</span>
                </label>
                <button
                  type="submit"
                  disabled={loading}
                  className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
                >
                  <ShieldCheck className="w-4 h-4" />
                  <span>{loading ? 'Analyzing...' : 'Analyze PR Change Impact'}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Active Report */}
      {activeReport && (
        <div className={`rounded-2xl border p-5 space-y-5 ${bgCard}`}>
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`px-2.5 py-0.5 rounded border font-mono text-xs font-bold ${verdictColor(activeReport.verdict)}`}>
                  VERDICT: {activeReport.verdict}
                </span>
                <span className="font-mono text-xs text-cyan-400 font-semibold">
                  {activeReport.repository}
                  {activeReport.pr_number ? ` #${activeReport.pr_number}` : ''}
                </span>
                <span className={`font-mono text-[11px] px-2 py-0.5 rounded border ${
                  isDark ? 'border-slate-700 text-slate-300' : 'border-slate-300 bg-slate-100 text-slate-800'
                }`}>
                  Coverage: {activeReport.coverage_status}
                </span>
              </div>
              <div className={`font-mono text-[11px] ${textMuted}`}>
                Report ID: {activeReport.impact_report_id} · Check Conclusion: {activeReport.ci_conclusion} · Digest: {activeReport.report_digest_sha256.slice(0, 16)}
              </div>
            </div>
            {activeReport.sanitized_share_url && (
              <button
                type="button"
                onClick={() => copyText(`${window.location.origin}${activeReport.sanitized_share_url}`, 'impact-share')}
                className={`px-3 py-2 rounded-xl border text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                  isDark ? 'border-slate-700 bg-slate-800 text-slate-200' : 'border-slate-300 bg-slate-100 text-slate-800'
                }`}
              >
                {copiedKey === 'impact-share' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Share2 className="w-3.5 h-3.5 text-cyan-400" />}
                <span>{copiedKey === 'impact-share' ? 'Copied Share URL' : 'Share Sanitized Impact Report'}</span>
              </button>
            )}
          </div>

          {/* Unmapped Changes Honesty Warning */}
          {activeReport.unmapped_changes.length > 0 && (
            <div className={`p-3.5 rounded-xl border text-xs space-y-1 ${
              isDark ? 'border-amber-500/40 bg-amber-500/10' : 'border-amber-300 bg-amber-50'
            }`}>
              <div className={`font-bold flex items-center gap-1.5 ${isDark ? 'text-amber-300' : 'text-amber-900'}`}>
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Unmapped / Unanalyzed Changes Detected ({activeReport.unmapped_changes.length} file(s))</span>
              </div>
              {activeReport.unmapped_changes.map((u) => (
                <div key={u.file} className={`font-mono text-[11px] ${isDark ? 'text-amber-200' : 'text-amber-800'}`}>
                  [{u.status}] {u.file} — {u.reason}
                </div>
              ))}
            </div>
          )}

          {/* Grid: Affected Protected Actions & Regression Tests */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className={`p-4 rounded-xl border space-y-2.5 ${bgSubtle}`}>
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold uppercase font-mono">
                  Affected Protected Actions ({activeReport.affected_protected_actions.length})
                </h3>
                {onNavigateSection && (
                  <button
                    type="button"
                    onClick={() => onNavigateSection('contracts')}
                    className="text-[11px] text-cyan-400 hover:underline font-semibold"
                  >
                    Inspect Contracts &rarr;
                  </button>
                )}
              </div>
              {activeReport.affected_protected_actions.length === 0 ? (
                <p className={`text-xs ${textMuted}`}>
                  No tenant Effect Contracts or Dependency Graph preconditions matched symbols in this diff.
                </p>
              ) : (
                activeReport.affected_protected_actions.map((act, idx) => (
                  <div key={idx} className={`p-2.5 rounded-lg border ${isDark ? 'border-slate-800 bg-slate-900' : 'border-slate-200 bg-white'} text-xs space-y-1`}>
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-cyan-400">{act.capability}</span>
                      <span className="font-mono text-[10px] text-slate-400">{act.source}</span>
                    </div>
                    <p className={`text-[11px] ${textMuted}`}>{act.impact_reason}</p>
                  </div>
                ))
              )}
            </div>

            <div className={`p-4 rounded-xl border space-y-2.5 ${bgSubtle}`}>
              <h3 className="text-xs font-bold uppercase font-mono">
                Isolated Causal Regression Tests ({activeReport.regression_tests.length})
              </h3>
              {activeReport.regression_tests.length === 0 ? (
                <p className={`text-xs ${textMuted}`}>
                  No targeted causal regression triggers were needed for unmapped changes.
                </p>
              ) : (
                activeReport.regression_tests.map((rt) => (
                  <div key={rt.test_id} className={`p-2.5 rounded-lg border ${isDark ? 'border-slate-800 bg-slate-900' : 'border-slate-200 bg-white'} text-xs space-y-1`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold flex items-center gap-1.5">
                        {rt.passed ? (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        ) : (
                          <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                        )}
                        <span>{rt.name}</span>
                      </span>
                      <span className="font-mono text-[10px] text-cyan-400 shrink-0">
                        {rt.actual_decision} ({rt.execution_mode})
                      </span>
                    </div>
                    <p className={`text-[11px] ${textMuted}`}>{rt.detail}</p>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* GitHub PR Comment & Check Run Payload */}
          <div className={`p-4 rounded-xl border space-y-2 ${bgSubtle}`}>
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold font-mono flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-indigo-400" />
                <span>GitHub PR Comment &amp; Check Run Output</span>
              </span>
              <button
                type="button"
                onClick={() => copyText(activeReport.pr_comment_markdown, 'pr-md')}
                className="text-xs text-cyan-400 hover:underline flex items-center gap-1"
              >
                <Copy className="w-3 h-3" />
                <span>{copiedKey === 'pr-md' ? 'Copied Markdown' : 'Copy PR Comment'}</span>
              </button>
            </div>
            <pre className={`text-[11px] font-mono overflow-x-auto break-words whitespace-pre-wrap leading-relaxed ${textMuted}`}>
              {activeReport.pr_comment_markdown}
            </pre>
          </div>
        </div>
      )}

      {!publicOnlyMode && reports.length > 1 && (
        <div className={`rounded-2xl border p-5 space-y-2 ${bgCard}`}>
          <h3 className="text-xs font-bold font-mono uppercase">Recent PR Impact Reports</h3>
          <div className="space-y-1.5">
            {reports.slice(0, 8).map((r) => (
              <button
                key={r.impact_report_id}
                type="button"
                onClick={() => setActiveReport(r)}
                className={`w-full text-left p-2.5 rounded-xl border text-xs flex flex-wrap items-center justify-between gap-2 ${bgSubtle} hover:border-cyan-500/40`}
              >
                <span className="font-mono font-semibold">
                  {r.repository} {r.pr_number ? `#${r.pr_number}` : ''} · {r.verdict} ({r.coverage_status})
                </span>
                <span className={`font-mono text-[11px] ${textMuted}`}>{r.created_at}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
