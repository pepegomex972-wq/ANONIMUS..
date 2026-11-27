#!/data/data/com.termux/files/usr/bin/bash
set -e
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "Instala Node.js: pkg install nodejs"
  exit 1
fi
npm install
npm start
