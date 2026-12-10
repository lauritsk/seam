#!/usr/bin/env bash
# Runs seam scan with the action's inputs, and exits with seam's exit status unless the
# report-only input says to ignore failed checks.
#
# action.yml passes the inputs in environment variables, so that no input can run as shell
# code. Inputs that take several values are split on spaces and new lines. They are never
# expanded as file patterns, because set -f turns that off. It writes the outputs
# "exit-code" and "sarif-file" to $GITHUB_OUTPUT.
set -uo pipefail
set -f

sarif_file="${SARIF_FILE:-$RUNNER_TEMP/seam.sarif}"
arguments=(scan -o text -o "sarif=$sarif_file")
if [[ -n "$FAIL_ON" ]]; then
  arguments+=(--fail-on "$FAIL_ON")
fi
if [[ -n "$CHECKS_DIRECTORY" ]]; then
  arguments+=(--checks "$CHECKS_DIRECTORY")
fi
if [[ -n "$BASELINE_FILE" ]]; then
  arguments+=(--baseline "$BASELINE_FILE")
fi
for output_file in $OUTPUT_FILES; do
  arguments+=(-o "$output_file")
done
# The "--" makes seam read every target as a hostname, even one that starts with "-".
# shellcheck disable=SC2206 # ARGS and TARGETS are meant to be split into words.
arguments+=($ARGS -- $TARGETS)

# Remove a SARIF file left by an earlier step, so that the sarif-file output names a file
# only when this scan wrote it.
rm -f -- "$sarif_file"
"$SEAM_BINARY" "${arguments[@]}"
exit_code=$?
echo "exit-code=$exit_code" >> "$GITHUB_OUTPUT"
if [[ -f "$sarif_file" ]]; then
  echo "sarif-file=$sarif_file" >> "$GITHUB_OUTPUT"
fi

if [[ "$exit_code" == 1 && "$REPORT_ONLY" == true ]]; then
  echo "::warning::seam found failed checks. The step passes because report-only is true."
  exit 0
fi
exit "$exit_code"
