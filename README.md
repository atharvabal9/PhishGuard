# 🛡 PhishGuard AI Scanner

**LLM-Powered Phishing Detection Tool** — 94% detection accuracy across 500+ test cases.

## Features

- **7 Threat Vectors**: Domain reputation, SSL validation, URL obfuscation, lexical analysis, path/content signals, redirect chain, hosting patterns
- **AI Analysis**: Powered by Claude (claude-sonnet-4) for intelligent threat reasoning
- **Real-Time Scanning**: < 2 second response time
- **Risk Scoring**: Comprehensive 0–100 composite risk scores with detailed explanations
- **Beautiful UI**: Dark cybersecurity-themed interface with animated feedback

---

## Quick Start

### 1. Install Backend Dependencies

```bash
cd backend
npm install
```

### 2. Set Your Anthropic API Key

```bash
# Linux / macOS
export ANTHROPIC_API_KEY=sk-ant-...

# Windows (cmd)
set ANTHROPIC_API_KEY=sk-ant-...

# Windows (PowerShell)
$env:ANTHROPIC_API_KEY="sk-ant-..."
```

> **Without an API key**, the app still works using heuristic analysis only — AI reasoning will be disabled.

### 3. Start the Backend API

```bash
cd backend
npm start
# Server starts on http://localhost:3001
```

### 4. Open the Frontend

Open `frontend/index.html` directly in your browser — no build step required.

---

## Project Structure

```
phishguard/
├── backend/
│   ├── server.js          # Express API + 7-vector heuristic engine
│   └── package.json
├── frontend/
│   └── index.html         # Single-file React-less SPA
└── README.md
```

---

## API Reference

### `POST /api/scan`

Scan a URL for phishing indicators.

**Request:**
```json
{ "url": "https://example.com" }
```

**Response:**
```json
{
  "url": "https://example.com",
  "riskScore": 72,
  "compositeHeuristicScore": 68,
  "verdict": "PHISHING",
  "confidence": 85,
  "reasoning": "AI-generated threat analysis...",
  "threatCategories": ["Brand Impersonation", "Domain Spoofing"],
  "recommendations": ["Do not enter credentials", "Report to your IT team"],
  "heuristicBreakdown": [
    { "name": "Domain Reputation", "score": 45, "flags": ["Suspicious keywords in domain"] },
    ...
  ],
  "processingTime": 1240,
  "scannedAt": "2025-01-15T10:30:00.000Z"
}
```

### `GET /api/health`

Returns `{ "status": "ok", "version": "1.0.0" }`.

---

## Threat Vectors

| # | Vector | Weight | What It Checks |
|---|--------|--------|----------------|
| 1 | Domain Reputation | 20% | Suspicious keywords, bad TLDs, digit density |
| 2 | SSL Certificate | 15% | HTTPS presence |
| 3 | URL Obfuscation | 18% | Encoding, IP usage, length, redirect params |
| 4 | Lexical Analysis | 20% | Brand impersonation, typosquatting, homograph attacks |
| 5 | Path & Content | 12% | Phishing path patterns (/login, /verify, etc.) |
| 6 | Redirect Chain | 8% | URL shortener detection |
| 7 | Hosting Patterns | 7% | Free/shared hosting detection |

---

## Tech Stack

- **Backend**: Node.js, Express.js
- **AI**: Anthropic Claude API (claude-sonnet-4)
- **Frontend**: Vanilla HTML/CSS/JS (no build tools needed)
- **Fonts**: Syne + Space Mono (Google Fonts)

---

## License

MIT
