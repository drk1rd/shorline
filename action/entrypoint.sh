#!/bin/sh
# GitHub Action entrypoint. Args: path fail-on sarif sarif-file extra-args
set -u
path="${1:-.}"
fail_on="${2:-high}"
sarif="${3:-false}"
sarif_file="${4:-shorline.sarif}"
extra="${5:-}"

if [ -n "${GITHUB_WORKSPACE:-}" ]; then
  git config --global --add safe.directory "$GITHUB_WORKSPACE" 2>/dev/null || true
fi

# shellcheck disable=SC2086
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  shorline scan "$path" --format markdown --output "$GITHUB_STEP_SUMMARY.shorline" $extra || true
  cat "$GITHUB_STEP_SUMMARY.shorline" >> "$GITHUB_STEP_SUMMARY" 2>/dev/null || true
  rm -f "$GITHUB_STEP_SUMMARY.shorline"
fi

if [ "$sarif" = "true" ]; then
  # shellcheck disable=SC2086
  shorline scan "$path" --format sarif --output "$sarif_file" $extra || true
  echo "sarif-file=$sarif_file" >> "${GITHUB_OUTPUT:-/dev/null}"
fi

# shellcheck disable=SC2086
shorline scan "$path" --format terminal --output /dev/stdout --fail-on "$fail_on" $extra
