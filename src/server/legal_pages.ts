export const SUPPORT_EMAIL = 'bahaghazghazi@gmail.com';
const EFFECTIVE_DATE = 'December 23, 2026';
const REPO_URL = 'https://github.com/ghazghazibahaeddin-arch/cck';

const NAV_LINKS = [
  { href: '/policies', label: 'All Policies' },
  { href: '/privacy', label: 'Privacy Policy' },
  { href: '/terms', label: 'Terms of Service' },
  { href: '/security-policy', label: 'Security Policy' },
  { href: '/acceptable-use', label: 'Acceptable Use' },
  { href: '/cookies', label: 'Cookies & Storage' },
  { href: '/support', label: 'Support & Contact' },
];

function renderLegalShell(activeHref: string, title: string, subtitle: string, bodyHtml: string): string {
  const navHtml = NAV_LINKS.map((item) => {
    const active = item.href === activeHref;
    return `<a href="${item.href}" class="${active ? 'nav-link active' : 'nav-link'}">${item.label}</a>`;
  }).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${title} — CCK</title>
  <meta name="description" content="${subtitle}" />
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-alt: #f1f5f9;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0f766e;
      --accent-soft: #ccfbf1;
      --accent-text: #115e59;
      --code-bg: #e2e8f0;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b1120;
        --surface: #0f172a;
        --surface-alt: #1e293b;
        --border: #1e293b;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --accent: #2dd4bf;
        --accent-soft: rgba(45, 212, 191, 0.14);
        --accent-text: #5eead4;
        --code-bg: #1e293b;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.65;
    }
    header {
      border-bottom: 1px solid var(--border);
      background: var(--surface);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .header-inner {
      max-width: 980px;
      margin: 0 auto;
      padding: 0.9rem 1.25rem;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
    }
    .brand {
      font-weight: 800;
      letter-spacing: -0.02em;
      color: var(--text);
      text-decoration: none;
      font-size: 0.95rem;
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
    }
    .brand-dot {
      width: 10px;
      height: 10px;
      border-radius: 3px;
      background: var(--accent);
      display: inline-block;
    }
    nav {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
    }
    .nav-link {
      color: var(--muted);
      text-decoration: none;
      font-size: 0.82rem;
      font-weight: 500;
      padding: 0.3rem 0.6rem;
      border-radius: 6px;
      border: 1px solid transparent;
    }
    .nav-link:hover {
      color: var(--text);
      background: var(--surface-alt);
    }
    .nav-link.active {
      color: var(--accent-text);
      background: var(--accent-soft);
      border-color: var(--accent);
    }
    main {
      max-width: 860px;
      margin: 2rem auto 4rem;
      padding: 0 1.25rem;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 2rem;
    }
    @media (max-width: 640px) {
      .card { padding: 1.25rem; }
    }
    h1 {
      margin: 0 0 0.5rem;
      font-size: 1.75rem;
      line-height: 1.25;
      letter-spacing: -0.02em;
    }
    .meta {
      color: var(--muted);
      font-size: 0.88rem;
      padding-bottom: 1.25rem;
      margin-bottom: 1.5rem;
      border-bottom: 1px solid var(--border);
    }
    h2 {
      margin: 1.85rem 0 0.6rem;
      font-size: 1.15rem;
      color: var(--text);
      border-left: 3px solid var(--accent);
      padding-left: 0.65rem;
    }
    h3 {
      margin: 1.15rem 0 0.4rem;
      font-size: 0.98rem;
    }
    p, li {
      font-size: 0.95rem;
      color: var(--text);
    }
    ul, ol {
      padding-left: 1.35rem;
    }
    li { margin-bottom: 0.35rem; }
    a { color: var(--accent-text); }
    code {
      background: var(--code-bg);
      padding: 0.12rem 0.35rem;
      border-radius: 4px;
      font-size: 0.86em;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin: 1rem 0;
      font-size: 0.88rem;
    }
    th, td {
      border: 1px solid var(--border);
      padding: 0.6rem 0.7rem;
      text-align: left;
      vertical-align: top;
    }
    th {
      background: var(--surface-alt);
      font-weight: 600;
    }
    .callout {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-left: 3px solid var(--accent);
      border-radius: 8px;
      padding: 0.9rem 1rem;
      margin: 1.1rem 0;
      font-size: 0.9rem;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
      gap: 0.9rem;
      margin: 1.1rem 0;
    }
    .tile {
      display: block;
      text-decoration: none;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem;
      color: var(--text);
      transition: border-color 0.15s ease;
    }
    .tile:hover { border-color: var(--accent); }
    .tile strong { display: block; margin-bottom: 0.25rem; font-size: 0.95rem; }
    .tile span { display: block; color: var(--muted); font-size: 0.85rem; }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      background: var(--accent);
      color: #ffffff;
      border: none;
      border-radius: 8px;
      padding: 0.55rem 1rem;
      font-size: 0.9rem;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
    }
    @media (prefers-color-scheme: dark) {
      .btn { color: #042f2e; }
    }
    form label {
      display: block;
      font-size: 0.85rem;
      font-weight: 600;
      margin: 0.85rem 0 0.25rem;
    }
    form input, form select, form textarea {
      width: 100%;
      padding: 0.55rem 0.7rem;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--bg);
      color: var(--text);
      font-family: inherit;
      font-size: 0.92rem;
    }
    form textarea { min-height: 120px; resize: vertical; }
    .form-status {
      margin-top: 0.85rem;
      padding: 0.75rem 0.9rem;
      border-radius: 8px;
      font-size: 0.88rem;
      display: none;
    }
    footer {
      border-top: 1px solid var(--border);
      margin-top: 2.5rem;
      padding-top: 1.25rem;
      color: var(--muted);
      font-size: 0.83rem;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.75rem;
    }
  </style>
</head>
<body>
  <header>
    <div class="header-inner">
      <a class="brand" href="/"><span class="brand-dot"></span>CCK — Causal Change Firewall</a>
      <nav>${navHtml}</nav>
    </div>
  </header>
  <main>
    <article class="card">
      <h1>${title}</h1>
      <div class="meta">
        <strong>Effective Date:</strong> ${EFFECTIVE_DATE} &middot;
        <strong>Product:</strong> CCK (Causal Continuity Kernel) &middot;
        <strong>Inquiries &amp; Support:</strong> <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a>
      </div>
      ${bodyHtml}
      <footer>
        <span>CCK — Decision Integrity Infrastructure for AI Agents</span>
        <span>Questions or issues? <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a> &middot; <a href="/">Back to App</a></span>
      </footer>
    </article>
  </main>
</body>
</html>`;
}

export const PRIVACY_POLICY_HTML = renderLegalShell(
  '/privacy',
  'Privacy Policy',
  'How CCK collects, processes, protects, retains, and deletes customer and workspace data.',
  `
  <div class="callout">
    <strong>Summary:</strong> CCK collects only the data required to authenticate your team, enforce causal decision integrity inside your isolated tenant workspace, process optional subscriptions via Whop, and respond to your support requests. We do not sell personal data or train shared models on customer payloads.
  </div>

  <h2>1. Who We Are &amp; Privacy Contact</h2>
  <p>CCK (Causal Continuity Kernel / Causal Change Firewall) provides decision-integrity and execution-control infrastructure for AI agents. For all privacy inquiries, access requests, data correction, deletion requests, or complaints, email us directly at <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a>.</p>

  <h2>2. Categories of Data We Process</h2>
  <ul>
    <li><strong>Account &amp; Workspace Information:</strong> Name, email address, hashed password (<code>scrypt</code> with per-user salt), assigned RBAC role, organization name, and unique <code>tenant_id</code>.</li>
    <li><strong>Authentication &amp; Access Credentials:</strong> Session identifiers (stored as HTTP-only cookies or Bearer tokens) and API keys stored strictly as cryptographic SHA-256 hashes plus short non-secret prefixes.</li>
    <li><strong>Agent Governance &amp; Operational Records:</strong> Registered agent metadata, entities, business facts, evidence records, dependency graphs, policies, contracts, mandates, approval decisions, causal leases, execution records, and SHA-256/Ed25519 decision receipts scoped strictly to your <code>tenant_id</code>.</li>
    <li><strong>Integration Metadata:</strong> Signed webhook delivery metadata, repository identifiers and PR check metadata (when GitHub App is connected), and optional encrypted vault secret entries managed inside your tenant.</li>
    <li><strong>Billing Metadata:</strong> Organization plan tier, subscription status, Whop membership/checkout identifiers, and billing history events. CCK <strong>never</strong> collects or stores raw payment card numbers or CVV codes.</li>
    <li><strong>Support &amp; Issue Submissions:</strong> Email address, inquiry category, subject, message body (automatically scrubbed for accidental secret patterns), and generated ticket reference ID when you contact support.</li>
    <li><strong>Optional Aggregate Analytics:</strong> If enabled in Organization Settings, privacy-preserving aggregate counts without tenant payloads, secrets, or personal content. You can disable this at any time in Settings.</li>
  </ul>

  <h2>3. How &amp; Why We Use Data (Legal Bases)</h2>
  <ul>
    <li><strong>Service Delivery (Contract):</strong> Authenticating users, isolating workspaces, evaluating action requests, issuing leases/receipts, and maintaining audit chains.</li>
    <li><strong>Security &amp; Integrity (Legitimate Interest / Legal Obligation):</strong> Preventing unauthorized access, cross-tenant probing, replay attacks, fraud, and maintaining tamper-evident audit trails.</li>
    <li><strong>Billing &amp; Support (Contract):</strong> Managing subscriptions via Whop and responding to inquiries sent to <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a>.</li>
  </ul>

  <h2>4. Secret Redaction &amp; Tenant Isolation</h2>
  <p>CCK enforces strict per-tenant isolation via server-side authorization checks and PostgreSQL Row-Level Security (RLS) under a non-privileged runtime role. Detected secret patterns in decision receipts, scanner outputs, support submissions, and public share links are redacted automatically before storage or sharing. Webhook HMAC secrets and signing keys are never echoed back in API responses.</p>

  <h2>5. Sub-Processors &amp; Third-Party Services</h2>
  <table>
    <thead>
      <tr><th>Provider</th><th>Purpose</th><th>Data Shared</th></tr>
    </thead>
    <tbody>
      <tr><td><strong>Supabase (PostgreSQL)</strong></td><td>Primary relational database &amp; optional authentication</td><td>Encrypted-in-transit tenant records, sessions, audit ledger, and schema state.</td></tr>
      <tr><td><strong>Whop</strong></td><td>Subscription checkout, recurring billing &amp; signed webhooks</td><td>Organization/user billing reference, plan ID, checkout &amp; membership identifiers.</td></tr>
      <tr><td><strong>GitHub</strong></td><td>Optional GitHub App / OAuth repository PR checks</td><td>Connected repository names, installation IDs, PR metadata, and check status.</td></tr>
      <tr><td><strong>Resend</strong></td><td>Optional transactional team invitation &amp; support emails (when configured)</td><td>Recipient email, organization name, role, and one-time link or ticket summary.</td></tr>
      <tr><td><strong>Google Gemini API</strong></td><td>Optional server-side AI-assisted analysis when explicitly triggered</td><td>Sanitized prompt context required for the requested feature.</td></tr>
    </tbody>
  </table>

  <h2>6. Data Retention &amp; Deletion</h2>
  <ul>
    <li><strong>Active Workspace Data:</strong> Retained for as long as your organization remains active.</li>
    <li><strong>Append-Only Audit &amp; Billing Records:</strong> Protected by database append-only triggers for tamper resistance and legal/financial compliance.</li>
    <li><strong>Sessions &amp; Leases:</strong> Expire automatically based on configured TTLs and are revoked upon sign-out or invalidation.</li>
    <li><strong>Deletion Requests:</strong> Organization owners may request export or account/data deletion by emailing <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a>. We respond within 14 business days and process verified deletion requests subject to mandatory financial or security-audit retention obligations.</li>
  </ul>

  <h2>7. Your Rights (GDPR, CCPA &amp; Similar Laws)</h2>
  <p>Depending on your jurisdiction, you may request access to your personal data, correction of inaccurate records, export/portability of your workspace records, restriction or objection to certain processing, withdrawal of consent for optional analytics, or deletion of your account data. Contact <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a> to exercise these rights.</p>

  <h2>8. Public Share Links</h2>
  <p>When you deliberately create a public share link (for example, an Action Playground report, CCK Doctor scan, GitHub Change Impact report, or read-only Causal Room), the generated sanitized snapshot becomes accessible to anyone with that link. Sensitive credentials and secrets are scrubbed automatically before publishing.</p>

  <h2>9. Security &amp; Changes to This Policy</h2>
  <p>We apply HTTPS/TLS transport encryption, hashed credentials, least-privilege RBAC, and SSRF egress protections. See our <a href="/security-policy">Security Policy</a> for details. Material updates to this policy will be reflected by updating the Effective Date at the top of this page.</p>
  `
);

export const TERMS_OF_SERVICE_HTML = renderLegalShell(
  '/terms',
  'Terms of Service',
  'Terms governing access to and use of the CCK platform, APIs, SDKs, MCP server, and paid plans.',
  `
  <h2>1. Acceptance of Terms</h2>
  <p>By creating an account, launching a sandbox workspace, connecting an agent, or calling CCK APIs, SDKs, or MCP endpoints, you agree to these Terms of Service, our <a href="/privacy">Privacy Policy</a>, and our <a href="/acceptable-use">Acceptable Use Policy</a>. If you use CCK on behalf of an organization, you represent that you are authorized to bind that organization.</p>

  <h2>2. Account Security &amp; Roles</h2>
  <ul>
    <li>Accounts require strong passwords (15–128 characters) and unique email addresses.</li>
    <li>You are responsible for safeguarding your API keys, session tokens, webhook secrets, and role assignments across your organization.</li>
    <li>If you suspect unauthorized access or a compromised credential, revoke the key immediately in your console and notify <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a>.</li>
  </ul>

  <h2>3. Scope of Decision Integrity Enforcement</h2>
  <div class="callout">
    <strong>Important Operational Boundary:</strong> CCK governs only actions routed through its protected enforcement boundaries (Action Gate, CCK Gateway <code>/api/v1/gateway/execute</code>, SDK guards, or MCP Runtime Gateway). Evaluation calls (<code>/api/v1/actions/evaluate</code>) are advisory unless followed by execution through the Gateway. Actions that bypass CCK and call external systems directly cannot be blocked or guaranteed by CCK.
  </div>

  <h2>4. Plans, Billing &amp; Cancellation</h2>
  <ul>
    <li><strong>Free Plan ($0):</strong> Includes 1 isolated organization with documented capacity limits (projects, agents, custom policies, vault secrets, webhooks, simulations, and team members).</li>
    <li><strong>Pro Monthly ($19 / month per organization):</strong> Applies strictly to the subscribed organization and unlocks higher/unlimited operational quotas, compliance export bundles, and batch verification tools.</li>
    <li><strong>Payment Processing:</strong> Subscriptions and renewals are processed via Whop. Prices exclude applicable taxes unless stated at checkout.</li>
    <li><strong>Cancellation &amp; Refunds:</strong> You may cancel renewal at any time from Billing Settings; access continues until the end of the current paid period. Billing disputes or refund inquiries can be sent to <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a>.</li>
  </ul>

  <h2>5. Intellectual Property &amp; Open-Source Core</h2>
  <p>The CCK open-source core is licensed under the Apache 2.0 License (see repository <a href="${REPO_URL}">LICENSE</a>). You retain full ownership of your business facts, evidence, policies, and application code processed through CCK.</p>

  <h2>6. Service Availability &amp; Warranties</h2>
  <p>CCK is provided on an &ldquo;as is&rdquo; and &ldquo;as available&rdquo; basis without warranties of uninterrupted availability or fitness for a particular regulatory regime. When external downstream systems time out, CCK marks outcomes as <code>UNKNOWN</code> rather than silently retrying to reduce double-execution risk.</p>

  <h2>7. Limitation of Liability</h2>
  <p>To the maximum extent permitted by applicable law, CCK and its operators shall not be liable for indirect, incidental, consequential, special, or punitive damages, or loss of profits, data, or goodwill arising from use of the service or actions executed outside CCK&rsquo;s protected boundaries.</p>

  <h2>8. Suspension &amp; Termination</h2>
  <p>We may suspend or terminate access for material violation of these Terms or the <a href="/acceptable-use">Acceptable Use Policy</a>, non-payment, or activity that threatens platform security. You may export your workspace records prior to termination or contact <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a> for assistance.</p>

  <h2>9. Contact</h2>
  <p>Questions about these Terms should be directed to <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a>.</p>
  `
);

export const POLICIES_HUB_HTML = renderLegalShell(
  '/policies',
  'Policies & Legal Center',
  'Complete directory of CCK privacy, security, terms, acceptable use, cookies, and support policies.',
  `
  <p>Transparency and clear operational boundaries are central to CCK. Review all active policies governing your workspace, data handling, billing, security, and support channels below.</p>
  <div class="grid">
    <a class="tile" href="/privacy">
      <strong>Privacy Policy</strong>
      <span>Data categories, sub-processors (Supabase, Whop, GitHub, Resend, Gemini), retention, GDPR/CCPA rights, and deletion requests.</span>
    </a>
    <a class="tile" href="/terms">
      <strong>Terms of Service</strong>
      <span>Account responsibilities, enforcement boundaries, Free &amp; Pro Monthly ($19/org) Whop billing, cancellation, and liability terms.</span>
    </a>
    <a class="tile" href="/security-policy">
      <strong>Security Policy</strong>
      <span>Tenant isolation, PostgreSQL RLS, SHA-256/Ed25519 signing, append-only ledger, secret redaction, and vulnerability reporting.</span>
    </a>
    <a class="tile" href="/acceptable-use">
      <strong>Acceptable Use Policy</strong>
      <span>Prohibited probing, credential abuse, billing fraud, malicious automation, and enforcement/appeal procedures.</span>
    </a>
    <a class="tile" href="/cookies">
      <strong>Cookies &amp; Local Storage</strong>
      <span>Exact breakdown of strictly necessary session cookies, UI preferences, and optional aggregate analytics (no ad tracking).</span>
    </a>
    <a class="tile" href="/support">
      <strong>Support &amp; Issue Reporting</strong>
      <span>Report bugs, billing issues, security findings, or privacy requests directly to ${SUPPORT_EMAIL} or via our ticket form.</span>
    </a>
  </div>
  <div class="callout">
    <strong>Direct Contact for Inquiries &amp; Issues:</strong> <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a><br />
    <strong>Open-Source Repository:</strong> <a href="${REPO_URL}">${REPO_URL}</a>
  </div>
  `
);

export const SECURITY_POLICY_HTML = renderLegalShell(
  '/security-policy',
  'Security & Data Handling Policy',
  'CCK security architecture, fail-closed guarantees, cryptographic controls, and private vulnerability disclosure.',
  `
  <h2>1. Reporting Security Vulnerabilities</h2>
  <p>If you discover a security vulnerability—such as an Action Gate bypass, cross-tenant data leak, audit hash-chain issue, webhook forgery, or credential exposure—please <strong>do not</strong> open a public GitHub issue.</p>
  <p>Report privately via:</p>
  <ul>
    <li><strong>Email:</strong> <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a> (use subject prefix <code>[SECURITY]</code>)</li>
    <li><strong>GitHub Private Advisory:</strong> <a href="${REPO_URL}/security/advisories/new">${REPO_URL}/security/advisories/new</a></li>
  </ul>
  <p>Please include steps to reproduce, affected endpoint/component, estimated impact, and any relevant non-secret Decision Receipt IDs. We aim to acknowledge verified security reports within 72 hours.</p>

  <h2>2. Core Technical Controls</h2>
  <ul>
    <li><strong>Fail-Closed Enforcement:</strong> Missing dependencies, expired facts, broken signatures, invalid tenant context, or internal evaluation errors default unconditionally to <code>BLOCK</code>.</li>
    <li><strong>Multi-Tenant Isolation:</strong> Server-side principal verification on every route combined with PostgreSQL Row-Level Security (RLS) under a non-privileged runtime role.</li>
    <li><strong>Credential Protection:</strong> Passwords use salted <code>scrypt</code>; API keys are persisted only as SHA-256 hashes + short prefixes; HMAC and signing secrets are redacted from outputs and logs.</li>
    <li><strong>Tamper-Evident Audit Ledger:</strong> Tenant-scoped SHA-256 hash chains and Ed25519-signed decision receipts protected by append-only PostgreSQL triggers that block <code>UPDATE</code>/<code>DELETE</code>.</li>
    <li><strong>Webhook &amp; Egress Security:</strong> Raw-body HMAC verification, timestamp replay windows (300s), durable PostgreSQL idempotency locks, and outbound SSRF/loopback egress controls.</li>
    <li><strong>Multi-Instance Quota Locking:</strong> In-process FIFO mutexes layered with transaction-scoped PostgreSQL advisory locks (<code>pg_advisory_xact_lock</code>).</li>
  </ul>

  <h2>3. Explicit Boundaries</h2>
  <p>CCK secures actions routed through its APIs, SDKs, MCP server, and Gateway. It does not intercept direct external calls that bypass CCK, and it complements—rather than replaces—your own application firewalls, IAM policies, and backup governance.</p>
  `
);

export const ACCEPTABLE_USE_POLICY_HTML = renderLegalShell(
  '/acceptable-use',
  'Acceptable Use Policy',
  'Rules prohibiting abuse, unauthorized cross-tenant testing, malware, and credential misuse on CCK.',
  `
  <p>To keep CCK safe and reliable for all customers, you agree not to misuse the platform, APIs, SDKs, MCP endpoints, public share links, or sandbox environments.</p>
  <h2>Prohibited Activities</h2>
  <ul>
    <li>Attempting to access, probe, enumerate, modify, or extract data belonging to another tenant or user without explicit written authorization.</li>
    <li>Sharing accounts, bypassing organization quota limits through abusive account creation, or circumventing Whop subscription controls.</li>
    <li>Uploading malware, exploiting SSRF/injection vectors against CCK or third-party downstream systems, or running denial-of-service floods.</li>
    <li>Using public share links (Playground, CCK Doctor, GitHub Impact, Causal Rooms) to host phishing, unlawful content, or deliberately exposed third-party credentials.</li>
    <li>Misrepresenting automated security findings or bypassing CCK&rsquo;s fail-closed safeguards to perform unlawful or fraudulent transactions.</li>
  </ul>
  <h2>Reporting Abuse &amp; Appeals</h2>
  <p>To report policy violations, abuse, or appeal an enforcement action, contact <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a> with relevant URLs or ticket/receipt IDs.</p>
  `
);

export const COOKIES_POLICY_HTML = renderLegalShell(
  '/cookies',
  'Cookies & Local Storage Policy',
  'Transparent list of strictly necessary cookies and browser storage used by CCK.',
  `
  <p>CCK uses minimal browser storage solely to operate the application securely and remember your interface preferences. <strong>We do not use third-party advertising cookies or cross-site ad trackers.</strong></p>
  <table>
    <thead>
      <tr><th>Storage Key / Cookie</th><th>Type</th><th>Purpose</th><th>Duration</th></tr>
    </thead>
    <tbody>
      <tr><td><code>cck_session</code></td><td>Strictly Necessary (HTTP-only Cookie)</td><td>Authenticates your signed-in workspace session safely against CSRF/XSS.</td><td>Session / configured expiry</td></tr>
      <tr><td>Theme &amp; UI Preferences</td><td>Functional (<code>localStorage</code>)</td><td>Stores dark/light theme preference and sidebar layout state.</td><td>Until cleared</td></tr>
      <tr><td>Optional Sandbox Token</td><td>Strictly Necessary (<code>localStorage</code> / memory)</td><td>Preserves your isolated trial workspace while testing before signup.</td><td>Until converted or signed out</td></tr>
    </tbody>
  </table>
  <h2>Managing Cookies &amp; Analytics</h2>
  <p>You can clear cookies or <code>localStorage</code> at any time in your browser settings. Organization supervisors can also opt out of aggregate adoption analytics inside <strong>Settings &rarr; Privacy</strong>. Questions? Email <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a>.</p>
  `
);

export const SUPPORT_PAGE_HTML = renderLegalShell(
  '/support',
  'Support, Inquiries & Issue Reporting',
  'Contact CCK support directly at bahaghazghazi@gmail.com or submit a sanitized issue ticket.',
  `
  <div class="callout">
    <strong>Direct Email:</strong> <a href="mailto:${SUPPORT_EMAIL}"><strong>${SUPPORT_EMAIL}</strong></a><br />
    Use this address for general questions, technical issues, bug reports, billing/Whop inquiries, privacy/GDPR deletion requests, and private security reports.
  </div>

  <div class="grid">
    <a class="tile" href="mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent('[CCK Inquiry] General Question')}">
      <strong>General Inquiries</strong>
      <span>Product questions, onboarding, architecture, or partnerships &rarr; ${SUPPORT_EMAIL}</span>
    </a>
    <a class="tile" href="mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent('[CCK Bug] Technical Issue Report')}">
      <strong>Technical Issues &amp; Bugs</strong>
      <span>Report errors, broken integrations, or API/MCP issues &rarr; ${SUPPORT_EMAIL}</span>
    </a>
    <a class="tile" href="mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent('[CCK Billing] Subscription / Whop Help')}">
      <strong>Billing &amp; Plans</strong>
      <span>Pro Monthly ($19/org), Whop invoices, cancellations, or refunds &rarr; ${SUPPORT_EMAIL}</span>
    </a>
    <a class="tile" href="mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent('[SECURITY] Vulnerability Report')}">
      <strong>Security &amp; Privacy</strong>
      <span>Private vulnerability disclosures or data deletion requests &rarr; ${SUPPORT_EMAIL}</span>
    </a>
  </div>

  <h2>Submit an Issue or Inquiry Directly</h2>
  <p>Do <strong>not</strong> paste API keys, passwords, or private webhook secrets. Messages are automatically redacted for common secret patterns before saving.</p>
  <form id="support-form">
    <label for="sup-email">Your Email *</label>
    <input id="sup-email" name="email" type="email" required placeholder="you@company.com" />

    <label for="sup-category">Category *</label>
    <select id="sup-category" name="category" required>
      <option value="bug">Technical Issue / Bug Report</option>
      <option value="inquiry">General Inquiry</option>
      <option value="billing">Billing &amp; Subscription (Whop)</option>
      <option value="privacy">Privacy / Data Export or Deletion</option>
      <option value="security">Security Concern</option>
    </select>

    <label for="sup-subject">Subject *</label>
    <input id="sup-subject" name="subject" type="text" required minlength="3" maxlength="160" placeholder="Short summary of your question or issue" />

    <label for="sup-message">Message *</label>
    <textarea id="sup-message" name="message" required minlength="10" maxlength="4000" placeholder="Describe the issue, steps to reproduce, or your question..."></textarea>

    <div style="margin-top:1rem;display:flex;flex-wrap:wrap;gap:0.75rem;align-items:center;">
      <button type="submit" class="btn">Submit Ticket</button>
      <a href="mailto:${SUPPORT_EMAIL}" style="font-size:0.88rem;">Or email ${SUPPORT_EMAIL} directly</a>
    </div>
    <div id="sup-status" class="form-status"></div>
  </form>

  <script>
    (function () {
      var form = document.getElementById('support-form');
      var statusEl = document.getElementById('sup-status');
      if (!form || !statusEl) return;
      form.addEventListener('submit', async function (e) {
        e.preventDefault();
        statusEl.style.display = 'block';
        statusEl.style.background = 'var(--surface-alt)';
        statusEl.style.border = '1px solid var(--border)';
        statusEl.textContent = 'Submitting...';
        try {
          var payload = {
            email: document.getElementById('sup-email').value.trim(),
            category: document.getElementById('sup-category').value,
            subject: document.getElementById('sup-subject').value.trim(),
            message: document.getElementById('sup-message').value.trim(),
          };
          var res = await fetch('/api/v1/support/inquiries', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          var data = await res.json();
          if (!res.ok) {
            throw new Error(data.detail || data.error || 'Submission failed');
          }
          statusEl.textContent = 'Received (Ticket ' + data.ticket_id + '). ' + (data.message || '') + ' Direct email: ' + data.contact_email;
          statusEl.style.borderColor = 'var(--accent)';
          form.reset();
        } catch (err) {
          statusEl.textContent = (err && err.message ? err.message : 'Unable to submit right now.') + ' Please email ${SUPPORT_EMAIL} directly.';
          statusEl.style.borderColor = '#ef4444';
        }
      });
    })();
  </script>
  `
);
