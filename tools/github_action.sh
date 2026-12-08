#!/usr/bin/env bash
# Runs `mcpaudit config` (and optionally `mcpaudit lock --check`) for action.yml. Inputs arrive as environment
# variables, never interpolated into this script. mcpaudit is installed from the action's own checkout, so the
# code that runs is the code at the ref the workflow pinned.
set -uo pipefail
export PYTHONUTF8=1 PYTHONIOENCODING=utf-8  # Windows runners read our output as UTF-8

note() { printf '%s\n' "$*"; }
fail_setup() { note "::error title=mcpaudit::$*"; exit 2; }

case "${MCPAUDIT_FAIL_ON:-high}" in
  low|medium|high|critical|none) ;;
  *) fail_setup "fail-on must be low, medium, high, critical or none (got '${MCPAUDIT_FAIL_ON}')" ;;
esac

# ---- install into a private virtual environment ------------------------------------------------------------------
PY=""
for candidate in python3 python; do  # on Windows, python3 can be a Store stub that does not run: test each
  if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then PY="$candidate"; break; fi
done
[ -n "$PY" ] || fail_setup "Python 3.10 or later is needed on the runner (add actions/setup-python before this step)"
VENV="${RUNNER_TEMP:-/tmp}/mcpaudit-venv"
"$PY" -m venv "$VENV" || fail_setup "could not create a virtual environment with $PY"
BIN="$VENV/bin"
[ -d "$VENV/Scripts" ] && BIN="$VENV/Scripts"  # Windows runners
SPEC="$GITHUB_ACTION_PATH"
[ -n "${MCPAUDIT_LOCK:-}" ] && SPEC="$GITHUB_ACTION_PATH[http]"
"$BIN/python" -m pip install --quiet --disable-pip-version-check "$SPEC" || fail_setup "could not install mcpaudit"
MCPAUDIT="$BIN/mcpaudit"

# ---- which files ----------------------------------------------------------------------------------------------------
files=()
if [ -n "${MCPAUDIT_PATHS:-}" ]; then
  while IFS= read -r line; do
    line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
    [ -n "$line" ] && files+=("$line")
  done <<< "$MCPAUDIT_PATHS"
else
  while IFS= read -r -d '' f; do files+=("$f"); done < <(git ls-files -z -- \
    ':(glob)**/.mcp.json' ':(glob)**/.cursor/mcp.json' ':(glob)**/.vscode/mcp.json' ':(glob)**/.vscode/settings.json' \
    ':(glob)**/.gemini/settings.json' ':(glob)**/claude_desktop_config.json' ':(glob)**/mcp_config.json' \
    ':(glob)**/cline_mcp_settings.json' 2>/dev/null)
fi

out="${GITHUB_OUTPUT:-/dev/null}"
if [ "${#files[@]}" -eq 0 ]; then
  note "::notice title=mcpaudit::No MCP config files found in this repository; nothing to check."
  { echo "findings=0"; echo "sarif="; } >> "$out"
  exit 0
fi
note "Checking ${#files[@]} file(s): ${files[*]}"

# ---- config check ---------------------------------------------------------------------------------------------------
report="${RUNNER_TEMP:-/tmp}/mcpaudit-config.json"
args=(config --json "$report")
[ "${MCPAUDIT_FAIL_ON:-high}" != "none" ] && args+=(--fail-on "${MCPAUDIT_FAIL_ON:-high}")
[ -n "${MCPAUDIT_SARIF:-}" ] && args+=(--sarif "$MCPAUDIT_SARIF")
[ "${MCPAUDIT_ANNOTATIONS:-true}" = "true" ] && args+=(--annotations)
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && args+=(--markdown "$GITHUB_STEP_SUMMARY")

"$MCPAUDIT" "${args[@]}" -- "${files[@]}"
status=$?

count=0
if [ -f "$report" ]; then
  count=$("$BIN/python" -c 'import json, sys; print(len(json.load(open(sys.argv[1], encoding="utf-8"))["findings"]))' "$report")
fi
{ echo "findings=$count"; if [ -n "${MCPAUDIT_SARIF:-}" ] && [ -f "$MCPAUDIT_SARIF" ]; then echo "sarif=$MCPAUDIT_SARIF"; else echo "sarif="; fi; } >> "$out"

# ---- optional lock check -----------------------------------------------------------------------------------------------
if [ -n "${MCPAUDIT_LOCK:-}" ]; then
  [ -f "$MCPAUDIT_LOCK" ] || { note "::error title=mcpaudit lock::No lockfile at $MCPAUDIT_LOCK. Make one with: mcpaudit lock -o $MCPAUDIT_LOCK"; exit 2; }
  "$MCPAUDIT" lock --check -o "$MCPAUDIT_LOCK" -- "${files[@]}"
  lock_status=$?
  [ "$lock_status" -gt "$status" ] && status=$lock_status
fi

exit "$status"
