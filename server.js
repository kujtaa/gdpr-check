const express = require('express');
const path = require('path');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const session = require('express-session');

const app = express();
const PORT = process.env.PORT || 3000;

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data.sqlite');
const db = new Database(DB_FILE);

db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS fix_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    name TEXT,
    email TEXT NOT NULL,
    company TEXT,
    website TEXT NOT NULL,
    lang TEXT,
    score REAL,
    message TEXT
  );
`);

const findAdminByEmailStmt = db.prepare('SELECT * FROM admins WHERE email = ?');
const findAdminByIdStmt = db.prepare('SELECT id, email FROM admins WHERE id = ?');
const insertFixRequestStmt = db.prepare(
  `INSERT INTO fix_requests
   (created_at, name, email, company, website, lang, score, message)
   VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
);
const listFixRequestsStmt = db.prepare(
  'SELECT * FROM fix_requests ORDER BY created_at DESC',
);
const countFixRequestsStmt = db.prepare(
  'SELECT COUNT(*) as cnt FROM fix_requests',
);

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));

app.use(
  session({
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    name: '__gdpr_sid',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      maxAge: 1000 * 60 * 60 * 8, // 8 hours
    },
  }),
);

app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

function requireAuth(req, res, next) {
  if (req.session && req.session.adminId) {
    const admin = findAdminByIdStmt.get(req.session.adminId);
    if (admin) {
      req.admin = admin;
      return next();
    }
  }
  return res.redirect('/admin/login');
}

const loginAttempts = new Map();
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 15 * 60 * 1000; // 15 min

function rateLimitLogin(req, res, next) {
  const ip = req.ip;
  const now = Date.now();
  const record = loginAttempts.get(ip);

  if (record && record.count >= MAX_ATTEMPTS && now - record.first < WINDOW_MS) {
    const retryAfter = Math.ceil((WINDOW_MS - (now - record.first)) / 1000);
    return res.status(429).send(loginPage({
      error: `Too many attempts. Try again in ${Math.ceil(retryAfter / 60)} minutes.`,
    }));
  }

  if (!record || now - record.first >= WINDOW_MS) {
    loginAttempts.set(ip, { count: 1, first: now });
  } else {
    record.count++;
  }

  next();
}

function csrfToken(req) {
  if (!req.session._csrf) {
    req.session._csrf = crypto.randomBytes(24).toString('hex');
  }
  return req.session._csrf;
}

function verifyCsrf(req) {
  const token = req.body._csrf || '';
  return token && token === req.session._csrf;
}

// ---------------------------------------------------------------------------
// Shared HTML shell used by login & dashboard
// ---------------------------------------------------------------------------

function adminShell({ title, body }) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${title} — GDPR Check</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <style>
    :root {
      --bg: #020617;
      --surface: #0f172a;
      --border: rgba(148, 163, 184, 0.25);
      --accent: #4f46e5;
      --accent-glow: rgba(79, 70, 229, 0.35);
      --text: #e5e7eb;
      --muted: #94a3b8;
      --danger: #ef4444;
      --success: #22c55e;
    }
    * { box-sizing: border-box; margin: 0; }
    body {
      font-family: system-ui, -apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif;
      min-height: 100vh;
      color: var(--text);
      background:
        radial-gradient(circle at 20% 20%, rgba(79, 70, 229, 0.15), transparent 50%),
        radial-gradient(circle at 80% 80%, rgba(14, 165, 233, 0.1), transparent 50%),
        var(--bg);
    }
    a { color: #93c5fd; }
    .admin-wrap {
      max-width: 960px;
      margin: 0 auto;
      padding: 40px 20px;
    }
    .admin-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 28px 28px 24px;
      box-shadow: 0 20px 50px rgba(0,0,0,0.5);
    }
    .admin-card h1 {
      font-size: 1.3rem;
      letter-spacing: -0.03em;
      margin-bottom: 4px;
    }
    .admin-card .subtitle {
      font-size: 0.84rem;
      color: var(--muted);
      margin-bottom: 20px;
    }
    .field { margin-bottom: 14px; }
    .field label {
      display: block;
      font-size: 0.76rem;
      font-weight: 500;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.08em;
      margin-bottom: 5px;
    }
    .field input {
      width: 100%;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 0.88rem;
      outline: none;
      transition: border-color 160ms, box-shadow 160ms;
    }
    .field input:focus {
      border-color: rgba(129, 140, 248, 0.8);
      box-shadow: 0 0 0 3px var(--accent-glow);
    }
    .btn-primary {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 10px 22px;
      border-radius: 999px;
      border: none;
      font-size: 0.84rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.12em;
      background: linear-gradient(135deg, #4f46e5, #7c3aed);
      color: var(--text);
      cursor: pointer;
      box-shadow: 0 10px 25px rgba(67, 56, 202, 0.55), 0 0 0 1px rgba(129, 140, 248, 0.6);
      transition: transform 120ms, box-shadow 120ms;
      width: 100%;
    }
    .btn-primary:hover {
      transform: translateY(-1px);
      box-shadow: 0 14px 30px rgba(67, 56, 202, 0.7), 0 0 0 1px rgba(129, 140, 248, 0.8);
    }
    .alert {
      padding: 8px 12px;
      border-radius: 10px;
      font-size: 0.82rem;
      margin-bottom: 14px;
    }
    .alert-error {
      background: rgba(239, 68, 68, 0.12);
      border: 1px solid rgba(239, 68, 68, 0.5);
      color: #fecaca;
    }
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 20px;
      flex-wrap: wrap;
      gap: 8px;
    }
    .topbar-left { display: flex; align-items: center; gap: 10px; }
    .topbar-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 9px;
      border-radius: 999px;
      background: var(--bg);
      border: 1px solid var(--border);
      font-size: 0.7rem;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.12em;
    }
    .topbar-badge .dot {
      width: 6px; height: 6px; border-radius: 999px;
      background: var(--success);
      box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.3);
    }
    .topbar-user {
      font-size: 0.78rem;
      color: var(--muted);
    }
    .topbar-actions { display: flex; gap: 8px; align-items: center; }
    .btn-ghost {
      padding: 5px 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--muted);
      font-size: 0.76rem;
      cursor: pointer;
      text-decoration: none;
    }
    .btn-ghost:hover { border-color: rgba(148, 163, 184, 0.6); color: var(--text); }
    .stat-row {
      display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap;
    }
    .stat-card {
      flex: 1; min-width: 120px;
      padding: 10px 14px;
      border-radius: 12px;
      background: var(--bg);
      border: 1px solid var(--border);
    }
    .stat-value { font-size: 1.4rem; font-weight: 800; }
    .stat-label { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.1em; }
    table { border-collapse: collapse; width: 100%; font-size: 0.82rem; margin-top: 8px; }
    th, td { border-bottom: 1px solid rgba(51, 65, 85, 0.6); padding: 8px 10px; text-align: left; vertical-align: top; }
    th { color: var(--muted); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.1em; font-weight: 600; }
    tr:hover td { background: rgba(15, 23, 42, 0.5); }
    .score-cell { font-weight: 700; }
    .score-low { color: var(--danger); }
    .score-mid { color: #eab308; }
    .score-high { color: var(--success); }
    .empty-state { text-align: center; padding: 32px 0; color: var(--muted); font-size: 0.88rem; }
    .table-wrap { overflow-x: auto; }
  </style>
</head>
<body>
  <div class="admin-wrap">${body}</div>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// Login page builder
// ---------------------------------------------------------------------------

function loginPage({ error, csrf } = {}) {
  return adminShell({
    title: 'Admin Login',
    body: `
      <div style="max-width:400px;margin:60px auto 0">
        <div class="admin-card">
          <div style="text-align:center;margin-bottom:18px">
            <div style="display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;background:var(--bg);border:1px solid var(--border);font-size:0.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.12em;margin-bottom:10px">
              <span style="width:6px;height:6px;border-radius:999px;background:var(--accent);box-shadow:0 0 0 3px var(--accent-glow)"></span>
              GDPR Check Admin
            </div>
            <h1>Sign in to dashboard</h1>
            <p class="subtitle">Access the admin panel to manage fix requests.</p>
          </div>
          ${error ? `<div class="alert alert-error">${error}</div>` : ''}
          <form method="post" action="/admin/login">
            <input type="hidden" name="_csrf" value="${csrf || ''}" />
            <div class="field">
              <label for="email">Email address</label>
              <input id="email" name="email" type="email" placeholder="admin@example.com" required autofocus />
            </div>
            <div class="field">
              <label for="password">Password</label>
              <input id="password" name="password" type="password" placeholder="Enter your password" required />
            </div>
            <button type="submit" class="btn-primary">Sign in</button>
          </form>
        </div>
      </div>`,
  });
}

// ---------------------------------------------------------------------------
// URL normalizer & HTML analyzer (unchanged logic)
// ---------------------------------------------------------------------------

function normalizeUrl(input) {
  if (!input) return null;
  let url = input.trim();
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  try { return new URL(url).toString(); } catch { return null; }
}

function analyzeHtml(html, targetUrl) {
  const lower = html.toLowerCase();
  const hasHttps = targetUrl.startsWith('https://');
  const hasPrivacyPolicyLink = /href=["']([^"']*privacy[^"']*)["']/i.test(html) || /privacy policy/i.test(html);
  const mentionsCookies = /cookie/i.test(html);
  const hasCookiePolicyLink = /href=["']([^"']*cookie[^"']*policy[^"']*)["']/i.test(html) || /cookies policy|cookie policy/i.test(lower);
  const hasCookieBannerHints = /cookiebot|onetrust|cookieyes|cookie-script|cookie consent/i.test(html) || /id=["']cookie-banner["']|class=["'][^"']*cookie-banner[^"']*["']/i.test(html);
  const mentionsLegalBases = /legal basis|lawful basis|legitimate interest|consent|contractual necessity/i.test(html);
  const mentionsDataSubjectRights = /right to access|right of access|right to erasure|right to be forgotten|right to rectification|right to data portability|right to object/i.test(lower);
  const mentionsDPOOrContact = /data protection officer|dpo\b|privacy[@]/i.test(html) || (/contact/i.test(html) && /privacy|data protection/i.test(html));

  const checks = [
    { id: 'https', label: 'Site is served over HTTPS', passed: hasHttps, details: hasHttps ? 'The URL uses HTTPS.' : 'The URL does not use HTTPS. Your live site should enforce HTTPS for all pages.', requirement: 'GDPR requires appropriate security for personal data, including encryption in transit where appropriate.', category: 'Security' },
    { id: 'privacy-policy', label: 'Privacy policy is clearly available', passed: hasPrivacyPolicyLink, details: hasPrivacyPolicyLink ? 'A link or text mentioning a privacy policy was found.' : 'No obvious link to a privacy policy was found on the scanned page.', requirement: 'Controllers must provide clear, complete and easily accessible privacy information.', category: 'Transparency' },
    { id: 'cookies-policy', label: 'Cookies policy / information on cookies', passed: hasCookiePolicyLink || (mentionsCookies && hasPrivacyPolicyLink), details: (hasCookiePolicyLink || (mentionsCookies && hasPrivacyPolicyLink)) ? 'Cookie-related information appears present.' : 'No dedicated cookies policy link or clear cookie information was detected.', requirement: 'Websites using cookies must provide clear information about cookie use, categories, purposes, and retention.', category: 'Cookies' },
    { id: 'cookie-banner', label: 'Cookie consent banner / tool detected', passed: hasCookieBannerHints, details: hasCookieBannerHints ? 'Known cookie banner tooling or elements detected.' : 'No clear signs of a cookie consent banner were detected on the initial HTML.', requirement: 'For non-essential cookies, consent must be obtained in advance in a freely given, specific, informed and unambiguous manner.', category: 'Cookies' },
    { id: 'legal-basis', label: 'Legal basis for processing is described', passed: mentionsLegalBases, details: mentionsLegalBases ? 'The page mentions legal bases such as consent, legitimate interest, or contractual necessity.' : 'No explicit reference to legal bases for processing was detected.', requirement: 'You must explain the lawful basis for each processing activity.', category: 'Transparency' },
    { id: 'data-subject-rights', label: 'Data subject rights are explained', passed: mentionsDataSubjectRights, details: mentionsDataSubjectRights ? 'The page references data subject rights.' : 'No detailed explanation of data subject rights was detected.', requirement: 'You must inform users about their rights and how to exercise them.', category: 'Rights' },
    { id: 'contact', label: 'Contact method for privacy / DPO', passed: mentionsDPOOrContact, details: mentionsDPOOrContact ? 'Privacy-related contact information appears present.' : 'No clear privacy or DPO contact information was detected.', requirement: 'Your privacy information should include contact details and, where applicable, the Data Protection Officer.', category: 'Transparency' },
  ];

  const passedCount = checks.filter((c) => c.passed).length;
  const score = Math.round((passedCount / checks.length) * 100);
  let status;
  if (score >= 80) status = 'Good baseline transparency detected (manual legal review still required).';
  else if (score >= 50) status = 'Partial transparency detected – improvements strongly recommended.';
  else status = 'High risk of non-compliance with transparency and cookie information duties.';

  return { url: targetUrl, score, passedCount, totalChecks: checks.length, status, checks };
}

// ---------------------------------------------------------------------------
// Public API routes
// ---------------------------------------------------------------------------

app.post('/api/analyze', async (req, res) => {
  const rawUrl = (req.body && req.body.url) || '';
  const targetUrl = normalizeUrl(rawUrl);
  if (!targetUrl) {
    return res.status(400).json({ error: 'Please provide a valid website URL (e.g. example.com or https://example.com).' });
  }
  try {
    const response = await fetch(targetUrl, { method: 'GET', headers: { 'User-Agent': 'GDPR-Check-Tool/1.0' } });
    const contentType = response.headers.get('content-type') || '';
    if (!contentType.includes('text/html')) {
      return res.status(400).json({ error: `The URL does not appear to return HTML content (content-type: ${contentType}).` });
    }
    const html = await response.text();
    const result = analyzeHtml(html, targetUrl);
    res.json({ ok: true, result, disclaimer: 'This tool provides an automated heuristic check. It is not legal advice.' });
  } catch (err) {
    console.error('Error fetching URL', err);
    res.status(500).json({ error: 'The site could not be reached. Please verify the URL is accessible.' });
  }
});

app.post('/api/fix-request', (req, res) => {
  const { name, email, company, website, message, score, lang } = req.body || {};
  if (!email || !website) {
    return res.status(400).json({ error: 'Email and website are required to submit a request.' });
  }
  const now = new Date().toISOString();
  insertFixRequestStmt.run(now, name || '', email, company || '', website, lang || 'sq', typeof score === 'number' ? score : Number(score) || null, message || '');
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Admin auth
// ---------------------------------------------------------------------------

app.get('/admin/login', (req, res) => {
  if (req.session && req.session.adminId) return res.redirect('/dashboard');
  res.send(loginPage({ csrf: csrfToken(req) }));
});

app.post('/admin/login', rateLimitLogin, (req, res) => {
  if (!verifyCsrf(req)) {
    return res.status(403).send(loginPage({ error: 'Invalid session. Please try again.', csrf: csrfToken(req) }));
  }

  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.send(loginPage({ error: 'Email and password are required.', csrf: csrfToken(req) }));
  }

  const admin = findAdminByEmailStmt.get(email);
  if (!admin || !bcrypt.compareSync(password, admin.password_hash)) {
    return res.send(loginPage({ error: 'Invalid email or password.', csrf: csrfToken(req) }));
  }

  // Reset rate limit on success
  loginAttempts.delete(req.ip);

  req.session.regenerate((err) => {
    if (err) {
      console.error('Session regeneration error', err);
      return res.send(loginPage({ error: 'Internal error. Please try again.', csrf: csrfToken(req) }));
    }
    req.session.adminId = admin.id;
    res.redirect('/dashboard');
  });
});

app.get('/admin/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/admin/login');
  });
});

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

function esc(str) {
  return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function scoreClass(score) {
  if (score == null) return '';
  if (score < 40) return 'score-low';
  if (score < 70) return 'score-mid';
  return 'score-high';
}

app.get('/dashboard', requireAuth, (req, res) => {
  const rows = listFixRequestsStmt.all();
  const total = countFixRequestsStmt.get().cnt;

  const tableRows = rows.map((r) => `
    <tr>
      <td>${esc(r.created_at.replace('T', ' ').slice(0, 19))}</td>
      <td><strong>${esc(r.website)}</strong></td>
      <td>${esc(r.email)}</td>
      <td>${esc(r.name)}</td>
      <td>${esc(r.company)}</td>
      <td class="score-cell ${scoreClass(r.score)}">${r.score != null ? r.score + '%' : '—'}</td>
      <td>${esc(r.message)}</td>
    </tr>`).join('');

  const body = `
    <div class="admin-card">
      <div class="topbar">
        <div class="topbar-left">
          <div class="topbar-badge"><span class="dot"></span> Dashboard</div>
          <span class="topbar-user">${esc(req.admin.email)}</span>
        </div>
        <div class="topbar-actions">
          <a href="/" class="btn-ghost">Public site</a>
          <a href="/admin/logout" class="btn-ghost">Sign out</a>
        </div>
      </div>

      <div class="stat-row">
        <div class="stat-card">
          <div class="stat-value">${total}</div>
          <div class="stat-label">Total requests</div>
        </div>
      </div>

      ${total === 0
        ? '<div class="empty-state">No fix requests yet. They will appear here once users submit the form.</div>'
        : `<div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Website</th>
                  <th>Email</th>
                  <th>Name</th>
                  <th>Company</th>
                  <th>Score</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>${tableRows}</tbody>
            </table>
          </div>`
      }
    </div>`;

  res.send(adminShell({ title: 'Dashboard', body }));
});

// ---------------------------------------------------------------------------
// Health & start
// ---------------------------------------------------------------------------

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`GDPR check app listening on http://localhost:${PORT}`);
});
