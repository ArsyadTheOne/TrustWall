#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DASHBOARD_DIR="$PROJECT_ROOT/dashboard"

if [[ ! -f "$DASHBOARD_DIR/package-lock.json" ]]; then
    echo "package-lock.json tidak ditemukan. Build dihentikan agar dependency tetap reproducible." >&2
    exit 1
fi

if [[ ! -d "$DASHBOARD_DIR/node_modules" ]]; then
    echo "Dependency frontend belum tersedia. Menjalankan npm ci..."
    (cd "$DASHBOARD_DIR" && npm ci)
fi

echo "[1/3] Menjalankan lint frontend..."
(cd "$DASHBOARD_DIR" && npm run lint)

echo "[2/3] Membuat production build..."
(cd "$DASHBOARD_DIR" && npm run build)

echo "[3/3] Memvalidasi artefak..."
test -s "$DASHBOARD_DIR/dist/index.html"
test -d "$DASHBOARD_DIR/dist/assets"
if grep -R -nE 'localhost:5173|127\.0\.0\.1:5173|vite/client' "$DASHBOARD_DIR/dist"; then
    echo "Build masih memuat referensi development server." >&2
    exit 1
fi

printf '\nProduction frontend siap: %s\n' "$DASHBOARD_DIR/dist"
