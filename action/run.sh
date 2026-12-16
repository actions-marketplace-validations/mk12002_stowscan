#!/usr/bin/env bash
# Entry point of action.yml. Every input arrives through the environment, so
# nothing a pull request controls is ever pasted into this script.
set -euo pipefail

py=python3
command -v "$py" >/dev/null || py=python
if ! "$py" -I -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
  echo "::error::Stowscan needs Python 3.11 or newer. Add actions/setup-python before this step."
  exit 2
fi

# Run straight from the action's own files: no install, no download.
# PYTHONSAFEPATH keeps Python from importing modules out of the scanned project.
export PYTHONSAFEPATH=1 PYTHONPATH="$GITHUB_ACTION_PATH/src"
out="${RUNNER_TEMP:-/tmp}/stowscan-report"
rm -rf "$out"

options=(--format "text,markdown,sarif,json" --out "$out")
[ -n "${INPUT_FAIL_ON:-}" ] && options+=(--fail-on "$INPUT_FAIL_ON")
[ -n "${INPUT_CONFIG:-}" ] && options+=(--config "$INPUT_CONFIG")
while IFS= read -r argument; do
  [ -n "$argument" ] && options+=("$argument")
done <<<"${INPUT_ARGS:-}"

path="${INPUT_PATH:-.}"
if [ -n "${INPUT_BASE:-}" ]; then
  if ! git -C "$path" cat-file -e "$INPUT_BASE^{commit}" 2>/dev/null; then
    # actions/checkout fetches a single commit by default.
    git -C "$path" fetch --quiet --depth=1 origin -- "$INPUT_BASE" || true
    git -C "$path" cat-file -e "$INPUT_BASE^{commit}" 2>/dev/null || INPUT_BASE=FETCH_HEAD
  fi
  command=(diff "${options[@]}" -- "$INPUT_BASE" "$path")
else
  command=(scan "${options[@]}" -- "$path")
fi

code=0
"$py" -m stowscan "${command[@]}" || code=$?

report="$out/stowscan-report.md"
echo "exit-code=$code" >>"$GITHUB_OUTPUT"
if [ ! -f "$report" ]; then
  exit "$code"
fi
{
  echo "sarif-file=$out/stowscan-report.sarif"
  echo "json-file=$out/stowscan-report.json"
  echo "markdown-file=$report"
} >>"$GITHUB_OUTPUT"
cat "$report" >>"$GITHUB_STEP_SUMMARY"

if [ "${INPUT_COMMENT:-false}" = "true" ] && [ -n "${PR_NUMBER:-}" ]; then
  marker='<!-- stowscan-report -->'
  # GitHub rejects comments over 65,536 characters.
  { echo "$marker"; head -c 60000 "$report"; } >"$out/comment.md"
  previous=$(gh api --paginate "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" \
    --jq ".[] | select(.user.type == \"Bot\" and (.body | startswith(\"$marker\"))) | .id" | head -n 1) || previous=""
  if [ -n "$previous" ]; then
    gh api -X PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$previous" -F "body=@$out/comment.md" >/dev/null ||
      echo "::warning::Could not update the pull request comment."
  else
    gh api "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" -F "body=@$out/comment.md" >/dev/null ||
      echo "::warning::Could not comment. The job needs 'pull-requests: write', which forks do not get."
  fi
fi
exit "$code"
