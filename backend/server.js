const express = require('express');
const cors = require('cors');
const axios = require('axios');
const https = require('https');
const { URL } = require('url');
const tls = require('tls');

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 3001;
const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY || '';

// ─── Threat Analysis Helpers ────────────────────────────────────────────────

function analyzeDomainReputation(parsedUrl) {
  const domain = parsedUrl.hostname.toLowerCase();
  const suspiciousKeywords = ['login', 'secure', 'verify', 'account', 'update', 'banking', 'paypal', 'amazon', 'google', 'microsoft', 'apple', 'netflix', 'support', 'helpdesk', 'signin', 'password', 'confirm'];
  const phishingTLDs = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click', '.link'];
  const trustedDomains = ['google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'github.com', 'wikipedia.org', 'linkedin.com'];

  let score = 0;
  let flags = [];

  const isTrusted = trustedDomains.some(d => domain === d || domain.endsWith('.' + d));
  if (isTrusted) return { score: 5, flags: ['Known trusted domain'] };

  const keywordMatches = suspiciousKeywords.filter(k => domain.includes(k));
  if (keywordMatches.length > 0) {
    score += keywordMatches.length * 10;
    flags.push(`Domain contains suspicious keywords: ${keywordMatches.join(', ')}`);
  }

  const domainParts = domain.replace(/^www\./, '').split('.');
  if (domainParts.length > 4) { score += 20; flags.push('Excessive subdomain depth'); }

  if (domain.includes('-') && domain.split('-').length > 3) { score += 15; flags.push('Multiple hyphens in domain'); }

  const ext = '.' + domainParts[domainParts.length - 1];
  if (phishingTLDs.includes(ext)) { score += 25; flags.push(`High-risk TLD: ${ext}`); }

  const charCount = (domain.match(/[0-9]/g) || []).length;
  if (charCount > 4) { score += 10; flags.push('Unusual number of digits in domain'); }

  return { score: Math.min(score, 100), flags };
}

function analyzeSSL(parsedUrl) {
  const isHTTPS = parsedUrl.protocol === 'https:';
  let score = 0;
  let flags = [];

  if (!isHTTPS) {
    score = 40;
    flags.push('No SSL/TLS encryption (HTTP only)');
  } else {
    flags.push('HTTPS connection present');
  }

  return { score, flags };
}

function analyzeURLObfuscation(url, parsedUrl) {
  let score = 0;
  let flags = [];

  if (/%[0-9a-fA-F]{2}/.test(url)) { score += 20; flags.push('URL contains encoded characters'); }
  if (url.includes('@')) { score += 30; flags.push('URL contains @ symbol (possible credential obfuscation)'); }
  if (/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(parsedUrl.hostname)) { score += 35; flags.push('IP address used instead of domain name'); }
  if (url.length > 100) { score += 15; flags.push(`Unusually long URL (${url.length} characters)`); }
  if ((url.match(/https?:\/\//g) || []).length > 1) { score += 25; flags.push('Multiple protocol indicators in URL'); }

  const deepPath = parsedUrl.pathname.split('/').length > 6;
  if (deepPath) { score += 10; flags.push('Deeply nested URL path'); }

  const suspiciousParams = ['redirect', 'return', 'goto', 'next', 'url', 'link'];
  const params = new URLSearchParams(parsedUrl.search);
  for (const [key] of params) {
    if (suspiciousParams.includes(key.toLowerCase())) {
      score += 15;
      flags.push(`Suspicious redirect parameter: ${key}`);
      break;
    }
  }

  return { score: Math.min(score, 100), flags };
}

function analyzeLexical(url, parsedUrl) {
  const domain = parsedUrl.hostname.toLowerCase();
  let score = 0;
  let flags = [];

  const brands = ['paypal', 'amazon', 'google', 'microsoft', 'apple', 'netflix', 'facebook', 'instagram', 'twitter', 'bank', 'chase', 'wellsfargo', 'citibank'];
  const legitDomains = { paypal: 'paypal.com', amazon: 'amazon.com', google: 'google.com', microsoft: 'microsoft.com', apple: 'apple.com', netflix: 'netflix.com', facebook: 'facebook.com' };

  for (const brand of brands) {
    if (domain.includes(brand)) {
      const legit = legitDomains[brand];
      if (legit && domain !== legit && !domain.endsWith('.' + legit)) {
        score += 40;
        flags.push(`Brand impersonation detected: "${brand}" in non-official domain`);
      }
    }
  }

  const typosquatPatterns = [/go+gle/, /micros+oft/, /facebok/, /amaz0n/, /paypa1/];
  for (const pattern of typosquatPatterns) {
    if (pattern.test(domain)) { score += 35; flags.push('Possible typosquatting detected'); break; }
  }

  if (/[а-яА-ЯёЁ]|[α-ωΑ-Ω]/.test(domain)) { score += 45; flags.push('Homograph attack: non-ASCII characters in domain'); }

  return { score: Math.min(score, 100), flags };
}

function analyzePathContent(parsedUrl) {
  const path = (parsedUrl.pathname + parsedUrl.search).toLowerCase();
  let score = 0;
  let flags = [];

  const phishingPaths = ['/login', '/signin', '/verify', '/secure', '/update', '/confirm', '/account', '/password', '/credential', '/auth'];
  const matchedPaths = phishingPaths.filter(p => path.includes(p));
  if (matchedPaths.length > 0) { score += matchedPaths.length * 12; flags.push(`Phishing-associated path segments: ${matchedPaths.join(', ')}`); }

  const fileExts = ['.php', '.asp', '.aspx'];
  const ext = fileExts.find(e => path.includes(e));
  if (ext) { score += 5; flags.push(`Dynamic page extension: ${ext}`); }

  return { score: Math.min(score, 100), flags };
}

function analyzeRedirectChain(parsedUrl) {
  let score = 0;
  let flags = [];
  const url = parsedUrl.href;

  const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'short.io', 'tiny.cc'];
  if (shorteners.some(s => parsedUrl.hostname.includes(s))) {
    score += 20;
    flags.push('URL shortener detected — true destination hidden');
  }

  return { score, flags };
}

function analyzeAgeAndRegistration(parsedUrl) {
  let score = 0;
  let flags = [];
  const domain = parsedUrl.hostname;

  const freeHosting = ['000webhostapp.com', 'weebly.com', 'wixsite.com', 'blogspot.com', 'sites.google.com', 'github.io', 'netlify.app', 'vercel.app', 'glitch.me', 'repl.co', 'web.app', 'firebaseapp.com'];
  if (freeHosting.some(h => domain.includes(h))) {
    score += 15;
    flags.push('Hosted on free/shared hosting platform');
  }

  return { score, flags };
}

// ─── LLM Analysis via Claude API ───────────────────────────────────────────

async function analyzeWithLLM(url, heuristicResults) {
  if (!ANTHROPIC_API_KEY) {
    return {
      verdict: 'API key not configured',
      reasoning: 'Set ANTHROPIC_API_KEY environment variable to enable AI analysis.',
      confidence: 0,
      threatCategories: []
    };
  }

  const heuristicSummary = heuristicResults.map(r => `- ${r.name}: Score ${r.score}/100 — ${r.flags.join('; ') || 'No flags'}`).join('\n');

  const prompt = `You are PhishGuard, an expert cybersecurity AI specializing in phishing URL detection. Analyze the following URL and heuristic scan results.

URL: ${url}

Heuristic Analysis Results:
${heuristicSummary}

Provide a comprehensive phishing threat assessment. Return ONLY valid JSON in this exact format:
{
  "verdict": "SAFE" | "SUSPICIOUS" | "PHISHING" | "MALICIOUS",
  "confidence": 0-100,
  "reasoning": "2-3 sentence expert analysis explaining the verdict",
  "threatCategories": ["list", "of", "threat", "types"],
  "recommendations": ["actionable", "security", "recommendations"]
}`;

  try {
    const response = await axios.post('https://api.anthropic.com/v1/messages', {
      model: 'claude-sonnet-4-20250514',
      max_tokens: 600,
      messages: [{ role: 'user', content: prompt }]
    }, {
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01'
      },
      timeout: 15000
    });

    const text = response.data.content[0].text.trim();
    const clean = text.replace(/```json|```/g, '').trim();
    return JSON.parse(clean);
  } catch (err) {
    console.error('LLM error:', err.message);
    return {
      verdict: 'ERROR',
      confidence: 0,
      reasoning: 'AI analysis unavailable. Heuristic scores only.',
      threatCategories: [],
      recommendations: ['Check API key configuration']
    };
  }
}

// ─── Main Scan Endpoint ─────────────────────────────────────────────────────

app.post('/api/scan', async (req, res) => {
  const startTime = Date.now();
  const { url } = req.body;

  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'URL is required' });
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(url.startsWith('http') ? url : 'https://' + url);
  } catch {
    return res.status(400).json({ error: 'Invalid URL format' });
  }

  const normalizedUrl = parsedUrl.href;

  const heuristicChecks = [
    { name: 'Domain Reputation', fn: () => analyzeDomainReputation(parsedUrl) },
    { name: 'SSL Certificate', fn: () => analyzeSSL(parsedUrl) },
    { name: 'URL Obfuscation', fn: () => analyzeURLObfuscation(normalizedUrl, parsedUrl) },
    { name: 'Lexical Analysis', fn: () => analyzeLexical(normalizedUrl, parsedUrl) },
    { name: 'Path & Content Signals', fn: () => analyzePathContent(parsedUrl) },
    { name: 'Redirect Chain', fn: () => analyzeRedirectChain(parsedUrl) },
    { name: 'Hosting Patterns', fn: () => analyzeAgeAndRegistration(parsedUrl) },
  ];

  const heuristicResults = heuristicChecks.map(({ name, fn }) => {
    const { score, flags } = fn();
    return { name, score, flags };
  });

  const weights = [0.20, 0.15, 0.18, 0.20, 0.12, 0.08, 0.07];
  const compositeScore = Math.round(
    heuristicResults.reduce((sum, r, i) => sum + r.score * weights[i], 0)
  );

  const llmAnalysis = await analyzeWithLLM(normalizedUrl, heuristicResults);

  const finalScore = llmAnalysis.confidence
    ? Math.round(compositeScore * 0.6 + (llmAnalysis.confidence > 50 ? llmAnalysis.confidence : compositeScore) * 0.4)
    : compositeScore;

  const processingTime = Date.now() - startTime;

  res.json({
    url: normalizedUrl,
    riskScore: Math.min(finalScore, 100),
    compositeHeuristicScore: compositeScore,
    verdict: llmAnalysis.verdict || (finalScore > 70 ? 'PHISHING' : finalScore > 40 ? 'SUSPICIOUS' : 'SAFE'),
    confidence: llmAnalysis.confidence || (100 - Math.abs(finalScore - 50) * 0.5),
    reasoning: llmAnalysis.reasoning,
    threatCategories: llmAnalysis.threatCategories || [],
    recommendations: llmAnalysis.recommendations || [],
    heuristicBreakdown: heuristicResults,
    processingTime,
    scannedAt: new Date().toISOString()
  });
});

app.get('/api/health', (req, res) => res.json({ status: 'ok', version: '1.0.0' }));

app.listen(PORT, () => console.log(`PhishGuard API running on port ${PORT}`));
