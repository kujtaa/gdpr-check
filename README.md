## GDPR Transparency & Cookie Checker

Simple Node.js web app that performs a **heuristic check** of a public website homepage against key transparency and cookie information points from GDPR and from the Information and Privacy Agency (IPA) warning you shared.

### What it does

- Asks you for a website URL.
- Fetches the public HTML of the homepage.
- Looks for:
  - A visible privacy policy link or mention.
  - A cookies policy / cookie information.
  - Signs of a cookie consent banner / consent tool.
  - Mentions of legal bases for processing (consent, legitimate interest, contract, etc.).
  - Mentions of data subject rights (access, erasure, rectification, portability, objection).
  - Privacy / DPO contact information.
- Returns a simple score and a checklist of findings.

> **Important:** This tool only looks at public HTML and simple text signals. It **cannot** guarantee GDPR compliance and is **not legal advice**. It is intended as an internal helper to quickly see if you are missing the most basic transparency elements highlighted in the IPA warning.

### Requirements

- Node.js **18 or newer** (for built‑in `fetch`).

### Install & run

```bash
cd gdpr-check
npm install
npm start
```

Then open `http://localhost:3000` in your browser.

### Extending checks

You can safely add more rules in `server.js` in the `analyzeHtml` function, for example:

- Parse and follow the privacy policy link and run additional checks there.
- Add specific checks for national law requirements (age of consent, language, etc.).
- Scan for mentions of specific third‑party tools you use (analytics, pixels, etc.).

