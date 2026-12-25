#!/usr/bin/env bash
# Installe la mémoire partagée MCP dans son propre venv (.venv).
set -euo pipefail
cd "$(dirname "$0")"

PYTHON_BIN="${PYTHON_BIN:-}"
if [ -z "$PYTHON_BIN" ]; then
  for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
    if command -v "$candidate" >/dev/null 2>&1; then
      version="$("$candidate" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || true)"
      case "$version" in
        3.10|3.11|3.12|3.13|3.14) PYTHON_BIN="$(command -v "$candidate")"; break ;;
      esac
    fi
  done
fi
if [ -z "$PYTHON_BIN" ]; then
  echo "Erreur : Python 3.10+ introuvable." >&2
  exit 1
fi
echo "→ Python utilisé : $PYTHON_BIN ($("$PYTHON_BIN" --version 2>&1))"
if [ ! -x .venv/bin/python ]; then
  "$PYTHON_BIN" -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip >/dev/null
.venv/bin/python -m pip install -r requirements.txt
mkdir -p "$HOME/.local/share/opencode"
echo "→ Installation terminée."
echo "  Base par défaut : $HOME/.local/share/opencode/memoire_partagee.db"
echo "  Test CLI : .venv/bin/python memoire.py add 'Fait de test' --kind note"
echo "  Serveur MCP (stdio) : $(pwd)/.venv/bin/python $(pwd)/mcp_server.py"
echo "  Exemple de config OpenCode : $(pwd)/opencode.mcp.example.json"
