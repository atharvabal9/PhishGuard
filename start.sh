#!/bin/bash
echo "🛡  PhishGuard AI Scanner — Starting..."
echo ""

# Check for API key
if [ -z "$ANTHROPIC_API_KEY" ]; then
  echo "⚠️  WARNING: ANTHROPIC_API_KEY not set."
  echo "   Heuristic analysis will work, but AI reasoning will be disabled."
  echo "   Set it with: export ANTHROPIC_API_KEY=sk-ant-..."
  echo ""
fi

cd "$(dirname "$0")/backend"

# Install deps if needed
if [ ! -d "node_modules" ]; then
  echo "📦 Installing dependencies..."
  npm install
fi

echo "🚀 Starting API server on http://localhost:3001"
echo "🌐 Open frontend/index.html in your browser"
echo ""
node server.js
