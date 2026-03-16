#!/usr/bin/env node

const path = require('path');
const readline = require('readline');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

const DB_FILE = process.env.DB_FILE || path.join(__dirname, '..', 'data.sqlite');
const db = new Database(DB_FILE);

db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
`);

function createAdmin(email, password) {
  if (!email || !email.includes('@')) {
    console.error('\n  Error: A valid email is required.\n');
    process.exit(1);
  }

  const existing = db.prepare('SELECT id FROM admins WHERE email = ?').get(email);
  if (existing) {
    console.error(`\n  Error: An admin with email "${email}" already exists.\n`);
    process.exit(1);
  }

  if (!password || password.length < 8) {
    console.error('\n  Error: Password must be at least 8 characters.\n');
    process.exit(1);
  }

  const hash = bcrypt.hashSync(password, 12);
  const now = new Date().toISOString();
  db.prepare('INSERT INTO admins (email, password_hash, created_at) VALUES (?, ?, ?)').run(email, hash, now);

  console.log(`\n  Admin "${email}" created successfully.`);
  console.log('  You can now log in at /admin/login\n');
  db.close();
}

// Non-interactive: npm run seed-admin -- --email admin@example.com --password secret123
const args = process.argv.slice(2);
const emailIdx = args.indexOf('--email');
const passIdx = args.indexOf('--password');

if (emailIdx !== -1 && passIdx !== -1) {
  createAdmin(args[emailIdx + 1], args[passIdx + 1]);
} else {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = (q) => new Promise((r) => rl.question(q, r));

  (async () => {
    console.log('\n  GDPR Check — Create admin user\n');
    const email = (await ask('  Email: ')).trim();
    const password = (await ask('  Password (min 8 chars): ')).trim();
    rl.close();
    createAdmin(email, password);
  })();
}
