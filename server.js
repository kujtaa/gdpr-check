const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '1mb' }));

const publicDir = path.join(__dirname, 'public');
app.use(express.static(publicDir));

function normalizeUrl(input) {
  if (!input) return null;
  let url = input.trim();
  if (!/^https?:\/\//i.test(url)) {
    url = 'https://' + url;
  }
  try {
    return new URL(url).toString();
  } catch {
    return null;
  }
}

function analyzeHtml(html, targetUrl) {
  const lower = html.toLowerCase();

  const hasHttps = targetUrl.startsWith('https://');

  const hasPrivacyPolicyLink =
    /href=["']([^"']*privacy[^"']*)["']/i.test(html) ||
    /privacy policy/i.test(html);

  const mentionsCookies = /cookie/i.test(html);

  const hasCookiePolicyLink =
    /href=["']([^"']*cookie[^"']*policy[^"']*)["']/i.test(html) ||
    /cookies policy|cookie policy/i.test(lower);

  const hasCookieBannerHints =
    /cookiebot|onetrust|cookieyes|cookie-script|cookie consent/i.test(html) ||
    /id=["']cookie-banner["']|class=["'][^"']*cookie-banner[^"']*["']/i.test(html);

  const mentionsLegalBases =
    /legal basis|lawful basis|legitimate interest|consent|contractual necessity/i.test(
      html,
    );

  const mentionsDataSubjectRights =
    /right to access|right of access|right to erasure|right to be forgotten|right to rectification|right to data portability|right to object/i.test(
      lower,
    );

  const mentionsDPOOrContact =
    /data protection officer|dpo\b|privacy[@]/i.test(html) ||
    /contact/i.test(html) && /privacy|data protection/i.test(html);

  const checks = [
    {
      id: 'https',
      label: 'Site is served over HTTPS',
      passed: hasHttps,
      details: hasHttps
        ? 'The URL uses HTTPS.'
        : 'The URL does not use HTTPS. Your live site should enforce HTTPS for all pages.',
      requirement: 'GDPR requires appropriate security for personal data, including encryption in transit where appropriate.',
      category: 'Security'
    },
    {
      id: 'privacy-policy',
      label: 'Privacy policy is clearly available',
      passed: hasPrivacyPolicyLink,
      details: hasPrivacyPolicyLink
        ? 'A link or text mentioning a privacy policy was found.'
        : 'No obvious link to a privacy policy was found on the scanned page.',
      requirement: 'Controllers must provide clear, complete and easily accessible privacy information.',
      category: 'Transparency'
    },
    {
      id: 'cookies-policy',
      label: 'Cookies policy / information on cookies',
      passed: hasCookiePolicyLink || (mentionsCookies && hasPrivacyPolicyLink),
      details:
        hasCookiePolicyLink || (mentionsCookies && hasPrivacyPolicyLink)
          ? 'Cookie-related information appears present (policy link or cookie information combined with a privacy policy).'
          : 'No dedicated cookies policy link or clear cookie information was detected.',
      requirement:
        'Websites using cookies must provide clear information about cookie use, categories, purposes, and retention.',
      category: 'Cookies'
    },
    {
      id: 'cookie-banner',
      label: 'Cookie consent banner / tool detected',
      passed: hasCookieBannerHints,
      details: hasCookieBannerHints
        ? 'Known cookie banner tooling or elements that look like a cookie banner were detected.'
        : 'No clear signs of a cookie consent banner were detected on the initial HTML. Note: banners rendered dynamically by JavaScript may not be visible to this static scanner.',
      requirement:
        'For non-essential cookies, consent must be obtained in advance in a freely given, specific, informed and unambiguous manner.',
      category: 'Cookies'
    },
    {
      id: 'legal-basis',
      label: 'Legal basis for processing is described',
      passed: mentionsLegalBases,
      details: mentionsLegalBases
        ? 'The page mentions legal bases such as consent, legitimate interest, or contractual necessity.'
        : 'No explicit reference to legal bases for processing was detected.',
      requirement:
        'You must explain the lawful basis for each processing activity (e.g. consent, legitimate interest, contract).',
      category: 'Transparency'
    },
    {
      id: 'data-subject-rights',
      label: 'Data subject rights are explained',
      passed: mentionsDataSubjectRights,
      details: mentionsDataSubjectRights
        ? 'The page appears to reference data subject rights (access, erasure, rectification, portability, objection).'
        : 'No detailed explanation of data subject rights was detected on the scanned page.',
      requirement:
        'You must inform users about their rights (access, rectification, erasure, restriction, portability, objection) and how to exercise them.',
      category: 'Rights'
    },
    {
      id: 'contact',
      label: 'Contact method for privacy / DPO',
      passed: mentionsDPOOrContact,
      details: mentionsDPOOrContact
        ? 'Some privacy-related contact information appears to be present.'
        : 'No clear privacy or DPO contact information was detected on the scanned page.',
      requirement:
        'Your privacy information should include contact details and, where applicable, the Data Protection Officer.',
      category: 'Transparency'
    }
  ];

  const passedCount = checks.filter((c) => c.passed).length;
  const score = Math.round((passedCount / checks.length) * 100);

  let status;
  if (score >= 80) status = 'Good baseline transparency detected (manual legal review still required).';
  else if (score >= 50) status = 'Partial transparency detected – improvements strongly recommended.';
  else status = 'High risk of non-compliance with transparency and cookie information duties.';

  return {
    url: targetUrl,
    score,
    passedCount,
    totalChecks: checks.length,
    status,
    checks
  };
}

app.post('/api/analyze', async (req, res) => {
  const rawUrl = (req.body && req.body.url) || '';
  const targetUrl = normalizeUrl(rawUrl);

  if (!targetUrl) {
    return res.status(400).json({
      error: 'Please provide a valid website URL (e.g. example.com or https://example.com).'
    });
  }

  try {
    const response = await fetch(targetUrl, {
      method: 'GET',
      headers: {
        'User-Agent': 'GDPR-Check-Tool/1.0 (+https://example.com)'
      }
    });

    const contentType = response.headers.get('content-type') || '';
    if (!contentType.includes('text/html')) {
      return res.status(400).json({
        error: `The URL does not appear to return HTML content (content-type: ${contentType}).`,
      });
    }

    const html = await response.text();
    const result = analyzeHtml(html, targetUrl);

    res.json({
      ok: true,
      result,
      disclaimer:
        'This tool provides an automated heuristic check based on the publicly visible HTML. It is not legal advice and does not guarantee GDPR compliance.',
    });
  } catch (err) {
    console.error('Error fetching URL', err);
    res.status(500).json({
      error:
        'The site could not be reached or returned an error. Please verify that the URL is accessible from the public internet.',
    });
  }
});

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`GDPR check app listening on http://localhost:${PORT}`);
});

