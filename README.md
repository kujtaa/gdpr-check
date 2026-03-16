# GDPR Transparency & Cookie Check

A web application that scans any website for basic GDPR transparency compliance — privacy policy, cookie notices, consent tooling, legal basis descriptions, and data subject rights.

## Requirements

- Node.js 18+

## Quick start

```bash
npm install
npm start          # http://localhost:3000
```

## Admin dashboard

The admin dashboard at `/dashboard` displays all "FIX IT" requests submitted by users. It is protected by session-based authentication.

### Create the first admin (CLI only)

Admin accounts are created exclusively from the terminal — there is no public registration URL.

```bash
npm run seed-admin
```

You will be prompted for an email and password (min 8 characters). You can run this command multiple times to create additional admins.

### Login

Navigate to `/admin/login` and sign in with the credentials you created.

### Security features

- **No public setup route** — admin creation is CLI-only.
- **Bcrypt password hashing** (cost factor 12).
- **CSRF tokens** on the login form.
- **Rate limiting** — 5 failed login attempts per IP, then a 15-minute cooldown.
- **Session regeneration** on successful login to prevent session fixation.
- **8-hour session expiry** with httpOnly, sameSite cookies.

### Environment variables (optional)

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3000` | Server port |
| `SESSION_SECRET` | Random per-boot | Stable secret recommended for production |
| `DB_FILE` | `./data.sqlite` | Path to the SQLite database |

### Database

All data is stored in a single SQLite file (`data.sqlite`). Tables:

- **admins** — id, email, password_hash, created_at
- **fix_requests** — id, created_at, name, email, company, website, lang, score, message
