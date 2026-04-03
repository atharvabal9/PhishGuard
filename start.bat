@echo off
echo PhishGuard AI Scanner - Starting...
echo.

if "%ANTHROPIC_API_KEY%"=="" (
  echo WARNING: ANTHROPIC_API_KEY not set.
  echo Heuristic analysis will work, but AI reasoning will be disabled.
  echo Set it with: set ANTHROPIC_API_KEY=sk-ant-...
  echo.
)

cd /d "%~dp0backend"

if not exist "node_modules" (
  echo Installing dependencies...
  npm install
)

echo Starting API server on http://localhost:3001
echo Open frontend\index.html in your browser
echo.
node server.js
