import React, { useEffect, useRef, useState } from 'react';
import { Check, Copy, LifeBuoy, Mail, ShieldCheck, X } from 'lucide-react';

export const CCK_SUPPORT_EMAIL = 'bahaghazghazi@gmail.com';

export const LEGAL_LINKS = [
  { href: '/privacy', label: 'Privacy Policy' },
  { href: '/terms', label: 'Terms of Service' },
  { href: '/policies', label: 'Policies' },
  { href: '/security-policy', label: 'Security Policy' },
  { href: '/acceptable-use', label: 'Acceptable Use' },
  { href: '/cookies', label: 'Cookies' },
  { href: '/support', label: 'Support & Issues' },
];

interface SupportModalProps {
  open: boolean;
  onClose: () => void;
  isDark?: boolean;
  defaultCategory?: 'bug' | 'inquiry' | 'billing' | 'privacy' | 'security';
}

export const SupportContactModal: React.FC<SupportModalProps> = ({
  open,
  onClose,
  isDark = true,
  defaultCategory = 'bug',
}) => {
  const [email, setEmail] = useState('');
  const [category, setCategory] = useState<'bug' | 'inquiry' | 'billing' | 'privacy' | 'security'>(defaultCategory);
  const [subject, setSubject] = useState('');
  const [message, setMessage] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [copied, setCopied] = useState(false);
  const [status, setStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (open) {
      setCategory(defaultCategory);
    }
  }, [open, defaultCategory]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  if (!open) return null;

  const surface = isDark ? 'bg-slate-900 border-slate-700 text-slate-100' : 'bg-white border-slate-200 text-slate-900';
  const inputCls = isDark
    ? 'bg-slate-950 border-slate-700 text-slate-100 placeholder-slate-500 focus:border-teal-400'
    : 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400 focus:border-teal-600';
  const muted = isDark ? 'text-slate-400' : 'text-slate-600';

  const handleCopyEmail = async () => {
    try {
      await navigator.clipboard.writeText(CCK_SUPPORT_EMAIL);
      setCopied(true);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard fallback ignored
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setStatus(null);
    try {
      const res = await fetch('/api/v1/support/inquiries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim(),
          category,
          subject: subject.trim(),
          message: message.trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || data.error || 'Could not submit inquiry.');
      }
      setStatus({
        ok: true,
        text: `Ticket ${data.ticket_id} recorded. ${data.message || ''} You can also email ${CCK_SUPPORT_EMAIL} directly.`,
      });
      setSubject('');
      setMessage('');
    } catch (err) {
      setStatus({
        ok: false,
        text: `${err instanceof Error ? err.message : 'Submission failed.'} Please email ${CCK_SUPPORT_EMAIL} directly.`,
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Contact CCK Support & Report an Issue"
    >
      <div className={`w-full max-w-lg rounded-xl border shadow-2xl overflow-hidden ${surface}`}>
        <div className={`flex items-center justify-between px-5 py-4 border-b ${isDark ? 'border-slate-800' : 'border-slate-200'}`}>
          <div className="flex items-center gap-2 font-semibold text-sm">
            <LifeBuoy className="w-4 h-4 text-teal-500" />
            <span>Support, Inquiries &amp; Issue Reporting</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close support dialog"
            className={`p-1 rounded-md hover:bg-slate-500/15 ${muted}`}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className={`rounded-lg border p-3 text-xs flex flex-wrap items-center justify-between gap-2 ${isDark ? 'bg-slate-950/70 border-slate-800' : 'bg-slate-50 border-slate-200'}`}>
            <div className="flex items-center gap-2">
              <Mail className="w-4 h-4 text-teal-500 shrink-0" />
              <div>
                <div className={`text-[11px] ${muted}`}>Direct Email (Inquiries, Bugs, Billing, Privacy &amp; Security)</div>
                <a href={`mailto:${CCK_SUPPORT_EMAIL}`} className="font-mono font-semibold text-teal-500 hover:underline">
                  {CCK_SUPPORT_EMAIL}
                </a>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void handleCopyEmail()}
              className={`px-2.5 py-1 rounded-md border text-[11px] font-medium flex items-center gap-1 ${isDark ? 'border-slate-700 hover:bg-slate-800' : 'border-slate-300 hover:bg-slate-100'}`}
            >
              {copied ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-3 text-xs">
            <div>
              <label className="block font-medium mb-1">Your Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className={`w-full rounded-lg border px-3 py-2 outline-none ${inputCls}`}
              />
            </div>

            <div>
              <label className="block font-medium mb-1">Category</label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as typeof category)}
                className={`w-full rounded-lg border px-3 py-2 outline-none ${inputCls}`}
              >
                <option value="bug">Technical Issue / Bug Report</option>
                <option value="inquiry">General Inquiry</option>
                <option value="billing">Billing &amp; Subscription (Whop)</option>
                <option value="privacy">Privacy / Data Export or Deletion</option>
                <option value="security">Security Concern</option>
              </select>
            </div>

            <div>
              <label className="block font-medium mb-1">Subject</label>
              <input
                type="text"
                required
                minLength={3}
                maxLength={160}
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="Short summary"
                className={`w-full rounded-lg border px-3 py-2 outline-none ${inputCls}`}
              />
            </div>

            <div>
              <label className="block font-medium mb-1">Message (never paste API keys or passwords)</label>
              <textarea
                required
                minLength={10}
                maxLength={4000}
                rows={4}
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="Describe the issue, question, or steps to reproduce..."
                className={`w-full rounded-lg border px-3 py-2 outline-none resize-y ${inputCls}`}
              />
            </div>

            {status && (
              <div
                className={`rounded-lg border px-3 py-2 text-xs ${
                  status.ok
                    ? isDark
                      ? 'bg-emerald-950/40 border-emerald-700/60 text-emerald-200'
                      : 'bg-emerald-50 border-emerald-300 text-emerald-900'
                    : isDark
                      ? 'bg-red-950/40 border-red-700/60 text-red-200'
                      : 'bg-red-50 border-red-300 text-red-900'
                }`}
              >
                {status.text}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <a href="/policies" target="_blank" rel="noreferrer" className={`inline-flex items-center gap-1 hover:underline ${muted}`}>
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>View Privacy &amp; Policies</span>
              </a>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  className={`px-3 py-1.5 rounded-lg border font-medium ${isDark ? 'border-slate-700 hover:bg-slate-800' : 'border-slate-300 hover:bg-slate-100'}`}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="px-4 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 text-white font-semibold disabled:opacity-60"
                >
                  {submitting ? 'Sending...' : 'Submit Ticket'}
                </button>
              </div>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
};
