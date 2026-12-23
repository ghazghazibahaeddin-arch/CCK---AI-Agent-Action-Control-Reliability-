/**
 * Transactional Email Provider Interface for Team Invitations.
 *
 * Security rule: Never log raw invitation tokens or one-time invite URLs.
 * - When RESEND_API_KEY and EMAIL_FROM are configured with non-placeholder values,
 *   CCK automatically uses ResendEmailProvider (HTTPS API via built-in fetch).
 * - Otherwise, CCK operates safely in manual copy-link mode while keeping the same
 *   honest delivery contract.
 */

export interface TeamInvitationEmailPayload {
  toEmail: string;
  recipientName: string;
  organizationName: string;
  role: string;
  expiresAtIso: string;
  inviteUrl: string;
}

export interface EmailDeliveryResult {
  delivered: boolean;
  mode: 'manual_copy_link' | 'transactional_provider';
  provider: string;
  configured: boolean;
  message: string;
}

export interface SupportInquiryEmailPayload {
  ticketId: string;
  fromEmail: string;
  category: string;
  subject: string;
  message: string;
  toEmail: string;
}

export interface TransactionalEmailProvider {
  readonly providerName: string;
  readonly configured: boolean;
  sendTeamInvitation(payload: TeamInvitationEmailPayload): Promise<EmailDeliveryResult>;
  sendSupportInquiry(payload: SupportInquiryEmailPayload): Promise<EmailDeliveryResult>;
}

function isConfiguredEnvValue(value: string | undefined): boolean {
  const clean = (value || '').trim();
  if (!clean) return false;
  const upper = clean.toUpperCase();
  return (
    !upper.startsWith('MY_') &&
    !upper.startsWith('YOUR_') &&
    !upper.startsWith('CHANGE_ME') &&
    upper !== 'PLACEHOLDER'
  );
}

function escapeHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function resolveAbsoluteInviteUrl(rawUrl: string, appUrlEnv?: string): string {
  const trimmed = (rawUrl || '').trim();
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (isConfiguredEnvValue(appUrlEnv)) {
    const base = appUrlEnv!.trim().replace(/\/+$/, '');
    return `${base}${trimmed.startsWith('/') ? '' : '/'}${trimmed}`;
  }
  return trimmed;
}

export class ManualCopyLinkEmailProvider implements TransactionalEmailProvider {
  readonly providerName = 'manual_copy_link';
  readonly configured = false;

  async sendTeamInvitation(_payload: TeamInvitationEmailPayload): Promise<EmailDeliveryResult> {
    // Deliberately does not log inviteUrl or token material.
    return {
      delivered: false,
      mode: 'manual_copy_link',
      provider: this.providerName,
      configured: false,
      message:
        'Automatic email delivery is not configured on this server. Share the one-time invite link manually with the recipient.',
    };
  }

  async sendSupportInquiry(_payload: SupportInquiryEmailPayload): Promise<EmailDeliveryResult> {
    return {
      delivered: false,
      mode: 'manual_copy_link',
      provider: this.providerName,
      configured: false,
      message:
        'Your ticket has been saved safely. Automatic email forwarding is not yet enabled on this server, so for urgent issues please also email bahaghazghazi@gmail.com directly.',
    };
  }
}

export interface ResendEmailProviderOptions {
  apiKey: string;
  fromEmail: string;
  appUrl?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export class ResendEmailProvider implements TransactionalEmailProvider {
  readonly providerName = 'resend';
  readonly configured = true;
  private readonly apiKey: string;
  private readonly fromEmail: string;
  private readonly appUrl?: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: ResendEmailProviderOptions) {
    this.apiKey = options.apiKey.trim();
    this.fromEmail = options.fromEmail.trim();
    this.appUrl = options.appUrl;
    this.fetchImpl = options.fetchImpl || fetch;
    this.timeoutMs = options.timeoutMs ?? 8000;
  }

  async sendTeamInvitation(payload: TeamInvitationEmailPayload): Promise<EmailDeliveryResult> {
    const inviteLink = resolveAbsoluteInviteUrl(payload.inviteUrl, this.appUrl);
    const orgSafe = escapeHtml(payload.organizationName || 'CCK Organization');
    const nameSafe = escapeHtml(payload.recipientName || payload.toEmail);
    const roleSafe = escapeHtml(payload.role || 'member');
    const expiresSafe = escapeHtml(payload.expiresAtIso);
    const linkSafe = escapeHtml(inviteLink);

    const subject = `You're invited to join ${payload.organizationName || 'CCK Organization'} on CCK`;
    const html = [
      `<p>Hi ${nameSafe},</p>`,
      `<p>You have been invited to join <strong>${orgSafe}</strong> on CCK with the role <code>${roleSafe}</code>.</p>`,
      `<p><a href="${linkSafe}">Accept Invitation</a></p>`,
      `<p>This one-time link expires at ${expiresSafe}.</p>`,
    ].join('\n');
    const text = [
      `Hi ${payload.recipientName || payload.toEmail},`,
      `You have been invited to join ${payload.organizationName || 'CCK Organization'} on CCK with the role ${payload.role}.`,
      `Accept your one-time invitation: ${inviteLink}`,
      `Expires at: ${payload.expiresAtIso}`,
    ].join('\n\n');

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const resp = await this.fetchImpl('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: this.fromEmail,
          to: [payload.toEmail],
          subject,
          html,
          text,
        }),
        signal: controller.signal,
      });

      if (!resp.ok) {
        // Deliberately do not include inviteUrl or provider secret material.
        return {
          delivered: false,
          mode: 'transactional_provider',
          provider: this.providerName,
          configured: true,
          message: `Email provider returned HTTP ${resp.status}. Share the one-time invite link manually if needed.`,
        };
      }

      return {
        delivered: true,
        mode: 'transactional_provider',
        provider: this.providerName,
        configured: true,
        message: 'Invitation email accepted for delivery via Resend.',
      };
    } catch {
      // Deliberately do not log inviteUrl, API key, or raw error payload containing headers.
      return {
        delivered: false,
        mode: 'transactional_provider',
        provider: this.providerName,
        configured: true,
        message: 'Email delivery request failed or timed out. Share the one-time invite link manually if needed.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async sendSupportInquiry(payload: SupportInquiryEmailPayload): Promise<EmailDeliveryResult> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const resp = await this.fetchImpl('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: this.fromEmail,
          to: [payload.toEmail],
          reply_to: payload.fromEmail,
          subject: `[CCK ${payload.category.toUpperCase()}] ${payload.subject} (${payload.ticketId})`,
          text: [
            `Ticket ID: ${payload.ticketId}`,
            `Category: ${payload.category}`,
            `From: ${payload.fromEmail}`,
            '',
            payload.message,
          ].join('\n'),
          html: [
            `<p><strong>Ticket ID:</strong> <code>${escapeHtml(payload.ticketId)}</code></p>`,
            `<p><strong>Category:</strong> ${escapeHtml(payload.category)}</p>`,
            `<p><strong>From:</strong> ${escapeHtml(payload.fromEmail)}</p>`,
            `<hr />`,
            `<pre style="white-space:pre-wrap;font-family:inherit">${escapeHtml(payload.message)}</pre>`,
          ].join('\n'),
        }),
        signal: controller.signal,
      });
      if (!resp.ok) {
        return {
          delivered: false,
          mode: 'transactional_provider',
          provider: this.providerName,
          configured: true,
          message: `Ticket saved safely; email notification returned HTTP ${resp.status}.`,
        };
      }
      return {
        delivered: true,
        mode: 'transactional_provider',
        provider: this.providerName,
        configured: true,
        message: 'Support team notified via email.',
      };
    } catch {
      return {
        delivered: false,
        mode: 'transactional_provider',
        provider: this.providerName,
        configured: true,
        message: 'Ticket saved safely; email notification could not be sent right now.',
      };
    } finally {
      clearTimeout(timer);
    }
  }
}

export function getActiveEmailProvider(
  env: NodeJS.ProcessEnv = process.env,
  fetchImpl?: typeof fetch,
): TransactionalEmailProvider {
  const apiKey = env.RESEND_API_KEY;
  const fromEmail = env.EMAIL_FROM;
  if (isConfiguredEnvValue(apiKey) && isConfiguredEnvValue(fromEmail)) {
    return new ResendEmailProvider({
      apiKey: apiKey!,
      fromEmail: fromEmail!,
      appUrl: env.APP_URL,
      fetchImpl,
    });
  }
  return new ManualCopyLinkEmailProvider();
}
