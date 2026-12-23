import crypto from 'crypto';
import type { GitHubChangeImpactReport } from './change_impact.ts';

export interface GitHubAppRuntimeConfig {
  appId: string;
  privateKeyPem: string;
  privateKeyValid: boolean;
  privateKeyType?: string;
  privateKeyError?: string;
  clientId: string;
  clientSecret: string;
  webhookSecret: string;
  appSlug: string;
}

export interface GitHubAppReadiness {
  webhook_secret_configured: boolean;
  app_id_configured: boolean;
  private_key_configured: boolean;
  private_key_valid: boolean;
  private_key_type?: string;
  private_key_error?: string;
  client_id_configured: boolean;
  client_secret_configured: boolean;
  jwt_signing_ready: boolean;
  oauth_callback_ready: boolean;
  webhook_paths: string[];
  callback_path: string;
}

function isNonPlaceholderValue(val?: string): string {
  const clean = (val || '').trim();
  if (!clean) return '';
  const lower = clean.toLowerCase();
  if (lower.startsWith('my_') || lower.includes('change_me') || lower === 'placeholder') {
    return '';
  }
  return clean;
}

export function normalizePrivateKeyPem(raw?: string): string {
  let clean = isNonPlaceholderValue(raw);
  if (!clean) return '';
  if (
    (clean.startsWith('"') && clean.endsWith('"')) ||
    (clean.startsWith("'") && clean.endsWith("'"))
  ) {
    clean = clean.slice(1, -1);
  }
  clean = clean.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n').replace(/\r\n/g, '\n').trim();

  // Handle base64-encoded PEM payloads cleanly
  if (!clean.includes('-----BEGIN ') && /^[A-Za-z0-9+/=\s]+$/.test(clean) && clean.length >= 64) {
    try {
      const decoded = Buffer.from(clean.replace(/\s+/g, ''), 'base64').toString('utf8').trim();
      if (decoded.includes('-----BEGIN ')) {
        clean = decoded;
      }
    } catch {
      // keep clean as-is
    }
  }

  // Re-wrap PEM body into standard 64-character lines (fixes single-line Secrets inputs that strip newlines to spaces)
  const pemMatch = clean.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
  if (pemMatch) {
    const label = pemMatch[1].trim();
    const bodyBase64 = pemMatch[2].replace(/\s+/g, '');
    const wrapped = bodyBase64.match(/.{1,64}/g)?.join('\n') || bodyBase64;
    return `-----BEGIN ${label}-----\n${wrapped}\n-----END ${label}-----\n`;
  }

  return clean;
}

export function getGitHubAppRuntimeConfig(env: NodeJS.ProcessEnv = process.env): GitHubAppRuntimeConfig {
  const appId = isNonPlaceholderValue(env.GITHUB_APP_ID);
  const privateKeyPem = normalizePrivateKeyPem(
    env.GITHUB_APP_PRIVATE_KEY_BASE64 || env.GITHUB_PRIVATE_KEY || env.GITHUB_APP_PRIVATE_KEY,
  );
  const clientId = isNonPlaceholderValue(env.GITHUB_CLIENT_ID || env.GITHUB_APP_CLIENT_ID);
  const clientSecret = isNonPlaceholderValue(env.GITHUB_CLIENT_SECRET || env.GITHUB_APP_CLIENT_SECRET);
  const webhookSecret = isNonPlaceholderValue(env.GITHUB_WEBHOOK_SECRET);
  const appSlug = isNonPlaceholderValue(env.GITHUB_APP_SLUG);

  let privateKeyValid = false;
  let privateKeyType: string | undefined;
  let privateKeyError: string | undefined;

  if (privateKeyPem) {
    try {
      const keyObj = crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' });
      privateKeyType = keyObj.asymmetricKeyType || 'unknown';
      privateKeyValid = privateKeyType === 'rsa' || privateKeyType === 'rsa-pss';
      if (!privateKeyValid) {
        privateKeyError = `Unsupported key type "${privateKeyType}" for GitHub App RS256 JWT signing. Provide an RSA private key.`;
      }
    } catch (err) {
      privateKeyValid = false;
      privateKeyError = err instanceof Error ? err.message : 'Invalid PEM private key format.';
    }
  }

  return {
    appId,
    privateKeyPem,
    privateKeyValid,
    privateKeyType,
    privateKeyError,
    clientId,
    clientSecret,
    webhookSecret,
    appSlug,
  };
}

export function getGitHubAppReadiness(config: GitHubAppRuntimeConfig): GitHubAppReadiness {
  return {
    webhook_secret_configured: Boolean(config.webhookSecret),
    app_id_configured: Boolean(config.appId),
    private_key_configured: Boolean(config.privateKeyPem),
    private_key_valid: config.privateKeyValid,
    ...(config.privateKeyType ? { private_key_type: config.privateKeyType } : {}),
    ...(config.privateKeyError ? { private_key_error: config.privateKeyError } : {}),
    client_id_configured: Boolean(config.clientId),
    client_secret_configured: Boolean(config.clientSecret),
    jwt_signing_ready: Boolean(config.appId && config.privateKeyValid),
    oauth_callback_ready: Boolean(config.clientId && config.clientSecret),
    webhook_paths: ['/api/v1/github/webhook', '/api/integrations/github/webhook'],
    callback_path: '/auth/github/callback',
  };
}

export function createGitHubAppJwt(config: GitHubAppRuntimeConfig, nowSeconds = Math.floor(Date.now() / 1000)): string {
  if (!config.appId) {
    throw new Error('GITHUB_APP_ID is required to mint a GitHub App JWT.');
  }
  if (!config.privateKeyPem || !config.privateKeyValid) {
    throw new Error(config.privateKeyError || 'Valid GITHUB_PRIVATE_KEY PEM is required to mint a GitHub App JWT.');
  }

  const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const payloadB64 = Buffer.from(
    JSON.stringify({
      iat: nowSeconds - 60,
      exp: nowSeconds + 540,
      iss: config.appId,
    }),
  ).toString('base64url');

  const signingInput = `${headerB64}.${payloadB64}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingInput);
  signer.end();
  const signatureB64 = signer.sign(config.privateKeyPem).toString('base64url');
  return `${signingInput}.${signatureB64}`;
}

export async function exchangeGitHubOAuthCode(params: {
  config: GitHubAppRuntimeConfig;
  code: string;
  redirectUri?: string;
  customFetch?: typeof fetch;
}): Promise<{ ok: true; scope?: string; token_type?: string } | { ok: false; error: string }> {
  const { config, code, redirectUri, customFetch } = params;
  if (!config.clientId || !config.clientSecret) {
    return {
      ok: false,
      error: 'GITHUB_CLIENT_ID (or GITHUB_APP_CLIENT_ID) and GITHUB_CLIENT_SECRET (or GITHUB_APP_CLIENT_SECRET) are required for OAuth exchange.',
    };
  }
  const fetchFn = customFetch || fetch;
  try {
    const res = await fetchFn('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': 'CCK-Causal-Change-Firewall/0.1.0',
      },
      body: JSON.stringify({
        client_id: config.clientId,
        client_secret: config.clientSecret,
        code,
        ...(redirectUri ? { redirect_uri: redirectUri } : {}),
      }),
    });
    const data = (await res.json().catch(() => ({}))) as {
      access_token?: string;
      scope?: string;
      token_type?: string;
      error?: string;
      error_description?: string;
    };
    if (!res.ok || !data.access_token) {
      return {
        ok: false,
        error: data.error_description || data.error || `GitHub OAuth token exchange failed with HTTP ${res.status}.`,
      };
    }
    return {
      ok: true,
      scope: data.scope,
      token_type: data.token_type,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Network error during GitHub OAuth code exchange.',
    };
  }
}

export async function getGitHubInstallationToken(params: {
  config: GitHubAppRuntimeConfig;
  installationId: string | number;
  customFetch?: typeof fetch;
}): Promise<{ ok: true; token: string } | { ok: false; error: string }> {
  const { config, installationId, customFetch } = params;
  if (!config.appId || !config.privateKeyValid) {
    return {
      ok: false,
      error: 'GITHUB_APP_ID and valid GITHUB_PRIVATE_KEY are required.',
    };
  }
  const fetchFn = customFetch || fetch;
  try {
    const appJwt = createGitHubAppJwt(config);
    const tokenRes = await fetchFn(
      `https://api.github.com/app/installations/${encodeURIComponent(String(installationId))}/access_tokens`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${appJwt}`,
          Accept: 'application/vnd.github+json',
          'User-Agent': 'CCK-Causal-Change-Firewall/0.1.0',
          'X-GitHub-Api-Version': '2022-11-28',
        },
      },
    );
    const tokenJson = (await tokenRes.json().catch(() => ({}))) as { token?: string; message?: string };
    if (!tokenRes.ok || !tokenJson.token) {
      return {
        ok: false,
        error: tokenJson.message || `Failed to obtain installation token (HTTP ${tokenRes.status}).`,
      };
    }
    return { ok: true, token: tokenJson.token };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Unexpected error obtaining GitHub installation token.',
    };
  }
}

function parseRepositoryFullName(repositoryFullName: string): { owner: string; repo: string } | null {
  const parts = String(repositoryFullName || '').trim().split('/');
  if (parts.length !== 2) return null;
  const [owner, repo] = parts;
  if (!owner || !repo || !/^[a-zA-Z0-9._-]+$/.test(owner) || !/^[a-zA-Z0-9._-]+$/.test(repo)) {
    return null;
  }
  return { owner, repo };
}

export async function publishGitHubCheckRun(params: {
  config: GitHubAppRuntimeConfig;
  installationId: string | number;
  repositoryFullName: string;
  report: GitHubChangeImpactReport;
  customFetch?: typeof fetch;
}): Promise<{ published: boolean; check_run_id?: number; html_url?: string; error?: string }> {
  const { config, installationId, repositoryFullName, report, customFetch } = params;
  if (!config.appId || !config.privateKeyValid) {
    return {
      published: false,
      error: 'GITHUB_APP_ID and valid GITHUB_PRIVATE_KEY are required to publish GitHub Check Runs.',
    };
  }
  const parsedRepo = parseRepositoryFullName(repositoryFullName);
  if (!parsedRepo) {
    return { published: false, error: `Invalid repository name "${repositoryFullName}".` };
  }
  const { owner, repo } = parsedRepo;

  const fetchFn = customFetch || fetch;
  try {
    const tokenResult = await getGitHubInstallationToken({ config, installationId, customFetch: fetchFn });
    if (!tokenResult.ok) {
      return { published: false, error: tokenResult.error };
    }

    const checkRes = await fetchFn(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/check-runs`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokenResult.token}`,
          Accept: 'application/vnd.github+json',
          'Content-Type': 'application/json',
          'User-Agent': 'CCK-Causal-Change-Firewall/0.1.0',
          'X-GitHub-Api-Version': '2022-11-28',
        },
        body: JSON.stringify(report.check_run_payload),
      },
    );
    const checkJson = (await checkRes.json().catch(() => ({}))) as {
      id?: number;
      html_url?: string;
      message?: string;
    };
    if (!checkRes.ok) {
      return {
        published: false,
        error: checkJson.message || `GitHub Check Run creation failed (HTTP ${checkRes.status}).`,
      };
    }
    return {
      published: true,
      check_run_id: checkJson.id,
      html_url: checkJson.html_url,
    };
  } catch (err) {
    return {
      published: false,
      error: err instanceof Error ? err.message : 'Unexpected error while publishing GitHub Check Run.',
    };
  }
}

export async function listGitHubAppInstallationsAndRepos(
  config: GitHubAppRuntimeConfig,
  customFetch?: typeof fetch,
  allowedInstallationIds?: Set<string>,
): Promise<{
  ok: boolean;
  installations_count: number;
  repositories: Array<{
    installation_id: string;
    account_login?: string;
    full_name: string;
    private: boolean;
    default_branch?: string;
    html_url?: string;
  }>;
  error?: string;
}> {
  if (!config.appId || !config.privateKeyValid) {
    return {
      ok: false,
      installations_count: 0,
      repositories: [],
      error: 'GITHUB_APP_ID and valid GITHUB_PRIVATE_KEY are required.',
    };
  }
  const fetchFn = customFetch || fetch;
  try {
    const appJwt = createGitHubAppJwt(config);
    const instRes = await fetchFn('https://api.github.com/app/installations?per_page=50', {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${appJwt}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'CCK-Causal-Change-Firewall/0.1.0',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    });
    const instData = (await instRes.json().catch(() => [])) as Array<{
      id?: number;
      account?: { login?: string };
      message?: string;
    }> & { message?: string };
    if (!instRes.ok || !Array.isArray(instData)) {
      return {
        ok: false,
        installations_count: 0,
        repositories: [],
        error: instData?.message || `Failed to list GitHub App installations (HTTP ${instRes.status}).`,
      };
    }

    const repositories: Array<{
      installation_id: string;
      account_login?: string;
      full_name: string;
      private: boolean;
      default_branch?: string;
      html_url?: string;
    }> = [];

    for (const inst of instData) {
      if (!inst.id) continue;
      if (allowedInstallationIds && allowedInstallationIds.size > 0 && !allowedInstallationIds.has(String(inst.id))) {
        continue;
      }
      const tok = await getGitHubInstallationToken({ config, installationId: inst.id, customFetch: fetchFn });
      if (!tok.ok) continue;
      const reposRes = await fetchFn('https://api.github.com/installation/repositories?per_page=50', {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${tok.token}`,
          Accept: 'application/vnd.github+json',
          'User-Agent': 'CCK-Causal-Change-Firewall/0.1.0',
          'X-GitHub-Api-Version': '2022-11-28',
        },
      });
      const reposJson = (await reposRes.json().catch(() => ({}))) as {
        repositories?: Array<{
          full_name?: string;
          private?: boolean;
          default_branch?: string;
          html_url?: string;
        }>;
      };
      if (reposRes.ok && Array.isArray(reposJson.repositories)) {
        for (const r of reposJson.repositories) {
          if (!r.full_name) continue;
          repositories.push({
            installation_id: String(inst.id),
            account_login: inst.account?.login,
            full_name: r.full_name,
            private: Boolean(r.private),
            default_branch: r.default_branch,
            html_url: r.html_url,
          });
        }
      }
    }

    return {
      ok: true,
      installations_count: instData.length,
      repositories,
    };
  } catch (err) {
    return {
      ok: false,
      installations_count: 0,
      repositories: [],
      error: err instanceof Error ? err.message : 'Failed to fetch installed GitHub repositories.',
    };
  }
}

export async function fetchGitHubPullRequestFiles(params: {
  config: GitHubAppRuntimeConfig;
  installationId: string | number;
  repositoryFullName: string;
  prNumber: number;
  customFetch?: typeof fetch;
}): Promise<{
  ok: boolean;
  changed_files: string[];
  diff_text: string;
  base_sha?: string;
  head_sha?: string;
  error?: string;
}> {
  const { config, installationId, repositoryFullName, prNumber, customFetch } = params;
  const parsedRepo = parseRepositoryFullName(repositoryFullName);
  if (!parsedRepo || !Number.isFinite(prNumber) || prNumber <= 0) {
    return { ok: false, changed_files: [], diff_text: '', error: 'Invalid repository or PR number.' };
  }
  const { owner, repo } = parsedRepo;
  const fetchFn = customFetch || fetch;
  try {
    const tokenResult = await getGitHubInstallationToken({ config, installationId, customFetch: fetchFn });
    if (!tokenResult.ok) {
      return { ok: false, changed_files: [], diff_text: '', error: tokenResult.error };
    }
    const headers = {
      Authorization: `Bearer ${tokenResult.token}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'CCK-Causal-Change-Firewall/0.1.0',
      'X-GitHub-Api-Version': '2022-11-28',
    };
    const [prRes, filesRes] = await Promise.all([
      fetchFn(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${Math.floor(prNumber)}`, {
        method: 'GET',
        headers,
      }),
      fetchFn(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${Math.floor(prNumber)}/files?per_page=100`, {
        method: 'GET',
        headers,
      }),
    ]);
    const prJson = (await prRes.json().catch(() => ({}))) as {
      base?: { sha?: string };
      head?: { sha?: string };
    };
    const filesJson = (await filesRes.json().catch(() => [])) as Array<{
      filename?: string;
      previous_filename?: string;
      status?: string;
      patch?: string;
    }> & { message?: string };
    if (!filesRes.ok || !Array.isArray(filesJson)) {
      return {
        ok: false,
        changed_files: [],
        diff_text: '',
        error: filesJson?.message || `Failed to fetch PR #${prNumber} files (HTTP ${filesRes.status}).`,
      };
    }
    const changed_files: string[] = [];
    const diffChunks: string[] = [];
    for (const f of filesJson) {
      if (!f.filename) continue;
      changed_files.push(f.filename);
      const fromName = f.previous_filename || f.filename;
      diffChunks.push(`diff --git a/${fromName} b/${f.filename}`);
      diffChunks.push(`--- a/${fromName}`);
      diffChunks.push(`+++ b/${f.filename}`);
      if (f.patch) {
        diffChunks.push(f.patch);
      }
    }
    return {
      ok: true,
      changed_files,
      diff_text: diffChunks.join('\n'),
      base_sha: prJson.base?.sha,
      head_sha: prJson.head?.sha,
    };
  } catch (err) {
    return {
      ok: false,
      changed_files: [],
      diff_text: '',
      error: err instanceof Error ? err.message : 'Unexpected error fetching GitHub PR files.',
    };
  }
}

const CCK_PR_COMMENT_MARKER = '<!-- cck-causal-impact-report -->';

export async function postGitHubPullRequestComment(params: {
  config: GitHubAppRuntimeConfig;
  installationId: string | number;
  repositoryFullName: string;
  prNumber: number;
  markdownBody: string;
  customFetch?: typeof fetch;
}): Promise<{ posted: boolean; comment_id?: number; html_url?: string; updated?: boolean; error?: string }> {
  const { config, installationId, repositoryFullName, prNumber, markdownBody, customFetch } = params;
  const parsedRepo = parseRepositoryFullName(repositoryFullName);
  if (!parsedRepo || !Number.isFinite(prNumber) || prNumber <= 0) {
    return { posted: false, error: 'Invalid repository or PR number.' };
  }
  const { owner, repo } = parsedRepo;
  const fetchFn = customFetch || fetch;
  try {
    const tokenResult = await getGitHubInstallationToken({ config, installationId, customFetch: fetchFn });
    if (!tokenResult.ok) {
      return { posted: false, error: tokenResult.error };
    }
    const headers = {
      Authorization: `Bearer ${tokenResult.token}`,
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
      'User-Agent': 'CCK-Causal-Change-Firewall/0.1.0',
      'X-GitHub-Api-Version': '2022-11-28',
    };
    const bodyWithMarker = markdownBody.includes(CCK_PR_COMMENT_MARKER)
      ? markdownBody
      : `${CCK_PR_COMMENT_MARKER}\n${markdownBody}`;

    const existingRes = await fetchFn(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${Math.floor(prNumber)}/comments?per_page=50`,
      { method: 'GET', headers },
    );
    const existingList = (await existingRes.json().catch(() => [])) as Array<{ id?: number; body?: string }>;
    const existingComment = Array.isArray(existingList)
      ? existingList.find((c) => typeof c.body === 'string' && c.body.includes(CCK_PR_COMMENT_MARKER))
      : undefined;

    const targetUrl = existingComment?.id
      ? `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/comments/${existingComment.id}`
      : `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${Math.floor(prNumber)}/comments`;

    const res = await fetchFn(targetUrl, {
      method: existingComment?.id ? 'PATCH' : 'POST',
      headers,
      body: JSON.stringify({ body: bodyWithMarker }),
    });
    const data = (await res.json().catch(() => ({}))) as { id?: number; html_url?: string; message?: string };
    if (!res.ok) {
      return {
        posted: false,
        error: data.message || `Failed to post PR comment (HTTP ${res.status}).`,
      };
    }
    return {
      posted: true,
      updated: Boolean(existingComment?.id),
      comment_id: data.id,
      html_url: data.html_url,
    };
  } catch (err) {
    return {
      posted: false,
      error: err instanceof Error ? err.message : 'Unexpected error posting GitHub PR comment.',
    };
  }
}

export async function verifyGitHubAppConnection(
  config: GitHubAppRuntimeConfig,
  customFetch?: typeof fetch,
): Promise<{
  ok: boolean;
  app_id?: number;
  slug?: string;
  name?: string;
  installations_count?: number;
  permissions?: Record<string, string>;
  events?: string[];
  error?: string;
}> {
  if (!config.appId || !config.privateKeyValid) {
    return {
      ok: false,
      error: 'GITHUB_APP_ID and a valid RSA private key (GITHUB_APP_PRIVATE_KEY_BASE64 or GITHUB_PRIVATE_KEY) are required.',
    };
  }
  const fetchFn = customFetch || fetch;
  try {
    const appJwt = createGitHubAppJwt(config);
    const res = await fetchFn('https://api.github.com/app', {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${appJwt}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'CCK-Causal-Change-Firewall/0.1.0',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    });
    const data = (await res.json().catch(() => ({}))) as {
      id?: number;
      slug?: string;
      name?: string;
      installations_count?: number;
      permissions?: Record<string, string>;
      events?: string[];
      message?: string;
    };
    if (!res.ok) {
      return {
        ok: false,
        error: data.message || `GitHub App authentication failed (HTTP ${res.status}).`,
      };
    }
    return {
      ok: true,
      app_id: data.id,
      slug: data.slug,
      name: data.name,
      installations_count: data.installations_count,
      permissions: data.permissions,
      events: data.events,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Failed to reach GitHub App API.',
    };
  }
}

