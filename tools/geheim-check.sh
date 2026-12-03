#!/usr/bin/env bash
# Sicherheits-Checkliste Punkt 21: Keine Geheimnisse im Browser-Code.
# Läuft in der GitHub Action (und lokal: bash tools/geheim-check.sh bzw. .github/geheim-check.sh).
#  1. Kein echter Schlüssel in Dateien des Repos (Anthropic, OpenAI, Google, GitHub, fal, Slack, Discord-Webhook, AWS, SendGrid, …).
#  2. Kein Browser-Code, der Umgebungsvariablen einliest (NEXT_PUBLIC_/VITE_/REACT_APP_/EXPO_PUBLIC_, import.meta.env.<NAME>, process.env).
#  3. Mit BUILD_CMD: Bauen mit Lockvogel-Werten in typischen Schlüssel-Variablen (auch mit VITE_/NEXT_PUBLIC_-Präfix),
#     danach im fertigen Bundle (BUILD_DIR) nach Lockvögeln und Schlüssel-Mustern suchen.
# Einstellungen (Umgebung): CLIENT_DIRS="src public" BUILD_CMD="npm run build" BUILD_DIR="dist"
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
fail=0
err() { echo "::error::$*"; fail=1; }

KEYS='sk-ant-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|sk-(proj-)?[A-Za-z0-9_-]{32,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{32}|xox[baprs]-[A-Za-z0-9-]{10,}|discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|r8_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{30,}'

# 1. Schlüssel im Repo
hits=$(git grep -nIE "$KEYS" -- ':!package-lock.json' ':!*.lock' ':!*geheim-check.sh' 2>/dev/null | cut -c1-160)
[ -n "$hits" ] && err "Möglicher Schlüssel im Repo:" && echo "$hits"
envs=$(git ls-files | grep -iE '(^|/)\.env($|\.)' | grep -viE 'example|sample|template')
[ -n "$envs" ] && err ".env-Datei im Repo: $envs"

# 2. Browser-Code liest Umgebungsvariablen
CLIENT_DIRS=${CLIENT_DIRS:-}
if [ -n "$CLIENT_DIRS" ]; then
  # shellcheck disable=SC2086
  pub=$(git grep -nIP 'NEXT_PUBLIC_|VITE_[A-Z]|REACT_APP_|EXPO_PUBLIC_|process\.env|import\.meta\.env\.(?!MODE|DEV|PROD|SSR|BASE_URL)' -- $CLIENT_DIRS 2>/dev/null | cut -c1-160)
  [ -n "$pub" ] && err "Browser-Code liest Umgebungsvariablen (landen beim Bauen fest im JavaScript):" && echo "$pub"
fi
for cfg in vite.config.* next.config.* webpack.config.*; do
  [ -f "$cfg" ] || continue
  grep -nE 'process\.env|loadEnv|envPrefix|EnvironmentPlugin|DefinePlugin' "$cfg" | grep -vE 'NODE_ENV' \
    && err "$cfg reicht Umgebungsvariablen an den Browser-Code durch – nur Version/Datum erlaubt."
done

# 3. Bauen mit Lockvögeln und das Ergebnis durchsuchen
if [ -n "${BUILD_CMD:-}" ]; then
  C="LECKCANARY$(date +%s)$RANDOM"
  names="ANTHROPIC_API_KEY CLAUDE_API_KEY OPENAI_API_KEY FAL_KEY FAL_API_KEY GEMINI_API_KEY GOOGLE_API_KEY GOOGLE_CLIENT_SECRET API_KEY SECRET_KEY SESSION_SECRET JWT_SECRET SMTP_PASSWORD SMTP_PASS MAIL_PASSWORD DISCORD_WEBHOOK DISCORD_WEBHOOK_URL STRIPE_SECRET_KEY PAYPAL_SECRET DATABASE_URL PASSWORD ADMIN_PASSWORD TOKEN GITHUB_TOKEN"
  envs=()
  for n in $names; do envs+=("$n=$C-$n" "VITE_$n=$C-VITE_$n" "NEXT_PUBLIC_$n=$C-NEXT_PUBLIC_$n" "REACT_APP_$n=$C-REACT_APP_$n"); done
  echo "Baue mit Lockvögeln: $BUILD_CMD"
  if ! env "${envs[@]}" bash -c "$BUILD_CMD" >/tmp/geheim-build.log 2>&1; then
    tail -40 /tmp/geheim-build.log; err "Bauen fehlgeschlagen"
  fi
  dir=${BUILD_DIR:-dist}
  if [ -d "$dir" ]; then
    leak=$(grep -rlaF "$C" "$dir" 2>/dev/null)
    [ -n "$leak" ] && err "Lockvogel-Wert im fertigen Bundle:" && for f in $leak; do grep -oaE "$C-[A-Z_]+" "$f" | sort -u | sed "s|^|  $f: |"; done
    k=$(grep -rnaoE "$KEYS" "$dir" 2>/dev/null | cut -c1-160)
    [ -n "$k" ] && err "Schlüssel-Muster im fertigen Bundle:" && echo "$k"
    map=$(find "$dir" -name '*.map' | head -5)
    [ -n "$map" ] && err "Source-Maps im Bundle (verraten den Quellcode): $map"
  else
    err "Bundle-Ordner $dir fehlt nach dem Bauen"
  fi
fi

[ $fail = 0 ] && echo "OK – Geheimnis-Prüfung bestanden (Checkliste Punkt 21)."
exit $fail
