import { createClient, type SupabaseClient } from '@supabase/supabase-js';

export interface SupabasePublicConfig {
  configured: boolean;
  url: string | null;
  anonKey: string | null;
}

let cachedConfigPromise: Promise<SupabasePublicConfig> | null = null;
let cachedClient: SupabaseClient | null = null;
let cachedClientKey = '';

const FALLBACK_URL =
  typeof import.meta !== 'undefined' && import.meta.env?.VITE_SUPABASE_URL
    ? String(import.meta.env.VITE_SUPABASE_URL).trim()
    : '';
const FALLBACK_ANON_KEY =
  typeof import.meta !== 'undefined' && import.meta.env?.VITE_SUPABASE_ANON_KEY
    ? String(import.meta.env.VITE_SUPABASE_ANON_KEY).trim()
    : '';

export async function getSupabasePublicConfig(): Promise<SupabasePublicConfig> {
  if (!cachedConfigPromise) {
    cachedConfigPromise = (async () => {
      try {
        const res = await fetch('/api/v1/auth/supabase-config', {
          credentials: 'include',
          headers: { 'X-Requested-With': 'CCK-Console' },
        });
        if (res.ok) {
          const data = (await res.json().catch(() => null)) as SupabasePublicConfig | null;
          if (data && typeof data.configured === 'boolean') {
            return {
              configured: Boolean(data.configured && data.url && data.anonKey),
              url: data.url || null,
              anonKey: data.anonKey || null,
            };
          }
        }
      } catch {
        // Fallback to Vite public env vars when server probe fails
      }
      const hasFallback = Boolean(FALLBACK_URL && FALLBACK_ANON_KEY);
      return {
        configured: hasFallback,
        url: hasFallback ? FALLBACK_URL : null,
        anonKey: hasFallback ? FALLBACK_ANON_KEY : null,
      };
    })();
  }
  return cachedConfigPromise;
}

export async function getSupabaseClient(): Promise<SupabaseClient | null> {
  const cfg = await getSupabasePublicConfig();
  if (!cfg.configured || !cfg.url || !cfg.anonKey) {
    return null;
  }
  const cacheKey = `${cfg.url}::${cfg.anonKey}`;
  if (cachedClient && cachedClientKey === cacheKey) {
    return cachedClient;
  }
  cachedClient = createClient(cfg.url, cfg.anonKey, {
    auth: {
      persistSession: true,
      storage: typeof window !== 'undefined' ? window.sessionStorage : undefined,
      autoRefreshToken: false,
      detectSessionInUrl: true,
    },
  });
  cachedClientKey = cacheKey;
  return cachedClient;
}

export function formatSupabaseAuthError(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err || 'Unknown authentication error');
  const lower = msg.toLowerCase();
  if (lower.includes('not configured')) {
    return 'Email delivery requires Supabase Auth configuration (SUPABASE_URL & NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY).';
  }
  if (lower.includes('invalid login credentials')) {
    return 'Invalid email or password.';
  }
  if (lower.includes('email not confirmed')) {
    return 'Please confirm your email address using the link sent to your inbox before signing in.';
  }
  if (lower.includes('user already registered') || lower.includes('already been registered')) {
    return 'An account with this email already exists. Please sign in or reset your password.';
  }
  if (
    lower.includes('over_email_send_rate_limit') ||
    lower.includes('rate limit') ||
    lower.includes('too many requests') ||
    lower.includes('can only request this after')
  ) {
    return 'Too many emails requested recently. Please wait 60 seconds and check your inbox or spam folder.';
  }
  if (lower.includes('email_address_invalid') || (lower.includes('email address') && lower.includes('invalid'))) {
    return 'Please enter a valid email address (reserved test domains such as example.com may be rejected).';
  }
  if (lower.includes('weak_password') || lower.includes('password should be at least')) {
    return 'Password is too weak. Please choose a stronger password (at least 6 characters, 8+ recommended).';
  }
  if (lower.includes('otp_expired') || lower.includes('token has expired') || lower.includes('invalid or has expired')) {
    return 'This verification or reset link has expired or was already used. Please request a new link below.';
  }
  if (lower.includes('network') || lower.includes('fetch')) {
    return 'Network error while reaching authentication service. Check your connection and retry.';
  }
  return msg;
}

export async function resendSupabaseSignupConfirmation(
  email: string,
  redirectTo?: string
): Promise<void> {
  const client = await getSupabaseClient();
  if (!client) {
    throw new Error('Supabase Auth is not configured on this server.');
  }
  const { error } = await client.auth.resend({
    type: 'signup',
    email,
    options: redirectTo ? { emailRedirectTo: redirectTo } : undefined,
  });
  if (error) {
    throw error;
  }
}

export async function updateSupabasePassword(newPassword: string): Promise<string | null> {
  const client = await getSupabaseClient();
  if (!client) {
    throw new Error('Supabase Auth is not configured on this server.');
  }
  const { data, error } = await client.auth.updateUser({ password: newPassword });
  if (error) {
    throw error;
  }
  const { data: sessData } = await client.auth.getSession();
  return sessData.session?.access_token ?? (data.user ? null : null);
}

export async function signOutSupabase(): Promise<void> {
  if (!cachedClient) {
    const client = await getSupabaseClient().catch(() => null);
    if (!client) return;
  }
  await cachedClient?.auth.signOut().catch(() => {});
}

export interface SupabaseAuthCallbackNotice {
  type: 'error' | 'confirmed' | 'recovery';
  message: string;
}

function cleanSupabaseAuthUrlParams(): void {
  if (typeof window === 'undefined') return;
  try {
    const url = new URL(window.location.href);
    const authParams = ['code', 'token_hash', 'type', 'error', 'error_code', 'error_description'];
    let changed = false;
    for (const p of authParams) {
      if (url.searchParams.has(p)) {
        url.searchParams.delete(p);
        changed = true;
      }
    }
    if (
      url.hash &&
      (url.hash.includes('access_token=') ||
        url.hash.includes('refresh_token=') ||
        url.hash.includes('error_description=') ||
        url.hash.includes('error='))
    ) {
      url.hash = '';
      changed = true;
    }
    if (changed) {
      const next = `${url.pathname}${url.search}${url.hash}`;
      window.history.replaceState({}, document.title, next || '/');
    }
  } catch {
    // ignore URL cleanup error
  }
}

export function subscribeToSupabaseAuth(
  callback: (accessToken: string | null, event?: string) => void,
  onCallbackNotice?: (notice: SupabaseAuthCallbackNotice) => void
): () => void {
  let active = true;
  let unsubscribeFn: (() => void) | null = null;

  void (async () => {
    let urlErrDesc: string | null = null;
    let urlTokenHash: string | null = null;
    let urlType: string | null = null;
    let hashIsRecovery = false;
    let urlIsSignupConfirm = false;

    if (typeof window !== 'undefined') {
      const searchParams = new URLSearchParams(window.location.search);
      const hashRaw = window.location.hash.startsWith('#') ? window.location.hash.slice(1) : window.location.hash;
      const hashParams = new URLSearchParams(hashRaw);

      urlErrDesc =
        searchParams.get('error_description') ||
        hashParams.get('error_description') ||
        searchParams.get('error') ||
        hashParams.get('error');
      urlTokenHash = searchParams.get('token_hash');
      urlType = searchParams.get('type') || hashParams.get('type');
      hashIsRecovery = urlType === 'recovery' || window.location.hash.includes('type=recovery') || window.location.search.includes('type=recovery');
      urlIsSignupConfirm = urlType === 'signup' || urlType === 'email' || urlType === 'magiclink';
    }

    const client = await getSupabaseClient().catch(() => null);
    if (!active) return;

    if (urlErrDesc) {
      onCallbackNotice?.({
        type: 'error',
        message: formatSupabaseAuthError(urlErrDesc),
      });
      cleanSupabaseAuthUrlParams();
    }

    if (!client) {
      callback(null);
      return;
    }

    if (
      urlTokenHash &&
      (urlType === 'signup' || urlType === 'email' || urlType === 'recovery' || urlType === 'magiclink')
    ) {
      const { error: otpError } = await client.auth
        .verifyOtp({
          token_hash: urlTokenHash,
          type: urlType,
        })
        .catch((err) => ({ error: err }));
      if (!active) return;
      cleanSupabaseAuthUrlParams();
      if (otpError) {
        onCallbackNotice?.({
          type: 'error',
          message: formatSupabaseAuthError(otpError),
        });
      } else if (urlType === 'recovery') {
        onCallbackNotice?.({
          type: 'recovery',
          message: 'Recovery link verified. Set your new password below.',
        });
      } else {
        onCallbackNotice?.({
          type: 'confirmed',
          message: 'Email address confirmed! Signing you into your workspace.',
        });
      }
    }

    const { data: sessionData } = await client.auth.getSession().catch(() => ({ data: { session: null } }));
    if (!active) return;

    if (sessionData.session?.access_token && urlIsSignupConfirm && !urlTokenHash) {
      onCallbackNotice?.({
        type: 'confirmed',
        message: 'Email address confirmed! Your workspace session is active.',
      });
      cleanSupabaseAuthUrlParams();
    }

    callback(sessionData.session?.access_token ?? null, hashIsRecovery ? 'PASSWORD_RECOVERY' : undefined);

    const { data: listener } = client.auth.onAuthStateChange((event, session) => {
      if (!active) return;
      callback(session?.access_token ?? null, event);
    });
    unsubscribeFn = () => listener.subscription.unsubscribe();
  })();

  return () => {
    active = false;
    unsubscribeFn?.();
  };
}
