#!/usr/bin/env bash
# Runs the real entrypoint.sh the way GitHub runs a Docker action.
# Regression test for the GitHub Action: runs the real entrypoint.sh the way GitHub runs a Docker
# action (hyphenated INPUT_* variables) and checks exit code, outputs, reports and step summary.
# Needs: bash, git, python3 and `aysal-scan` on PATH. Exit 0 only if every scenario passes.
set -u
FAILS=0
ENTRY="$(cd "$(dirname "$0")/.." && pwd)/entrypoint.sh"
AY="$(dirname "$(command -v aysal-scan)")"
K="sk_live_""a1B2c3D4a1B2c3D4a1B2c3D4"
mk() { W=$(mktemp -d); cd "$W"; git init -q -b main; git config user.email a@b.c; git config user.name t
       echo "hello" > README.md; [ "${1:-}" = leak ] && echo "STRIPE=$K" > .env
       git add -A; git commit -qm init; echo "x" > two.txt; git add -A; git commit -qm two; }
run() { # name, expected_exit, expected_count_or_-, env...
  local name="$1" want="$2" cnt="$3"; shift 3
  O=$(mktemp); S=$(mktemp)
  out=$(env -i PATH="$AY:/usr/bin:/bin" HOME=/tmp/h GITHUB_WORKSPACE="$W" GITHUB_OUTPUT="$O" GITHUB_STEP_SUMMARY="$S" "$@" bash "$ENTRY" 2>&1); code=$?
  got=$(sed -n 's/^findings-count=//p' "$O")
  ok=PASS; [ "$code" != "$want" ] && ok="FAIL(exit $code)"; [ "$cnt" != "-" ] && [ "$got" != "$cnt" ] && ok="FAIL(count '$got')"
  files=""; for f in aysal-scan-report.html aysal-scan-report.json aysal-scan-results.sarif aysal-scan-report.md; do [ -s "$W/$f" ] && files="$files+"; done
  printf "%-46s exit=%s count=%s reports=%s summary=%sB  %s\n" "$name" "$code" "${got:-none}" "${#files}/4" "$(wc -c <"$S")" "$ok"
  [ "$ok" != PASS ] && FAILS=$((FAILS+1))
  [ "$ok" != PASS ] && echo "$out" | tail -4 | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-140
}
mk leak
run "leak, defaults (offline)"            1 1  INPUT_NO-BLAST-RADIUS=true
run "leak, fail-on-findings=false"        0 1  INPUT_NO-BLAST-RADIUS=true INPUT_FAIL-ON-FINDINGS=false
run "leak, fail-on=NONE"                  0 1  INPUT_NO-BLAST-RADIUS=true INPUT_FAIL-ON=NONE
run "leak, min-severity=CRITICAL still 1" 1 1  INPUT_NO-BLAST-RADIUS=true INPUT_MIN-SEVERITY=CRITICAL
run "leak, history=full"                  1 1  INPUT_NO-BLAST-RADIUS=true INPUT_HISTORY=full
run "leak, history=1 (older leak not in range)" 0 0  INPUT_NO-BLAST-RADIUS=true INPUT_HISTORY=1
run "leak, history=abc is an error"       2 -  INPUT_NO-BLAST-RADIUS=true INPUT_HISTORY=abc
run "leak, fail-on=BOGUS is an error"     2 -  INPUT_NO-BLAST-RADIUS=true INPUT_FAIL-ON=BOGUS
run "leak, missing path is an error"        2 -  INPUT_NO-BLAST-RADIUS=true INPUT_PATH=nonexistent_dir_x
run "leak, since=HEAD~1 (leak is older)"     0 0  INPUT_NO-BLAST-RADIUS=true INPUT_SINCE=HEAD~1
run "leak, since=HEAD~2 is an error (no such)" 2 -  INPUT_NO-BLAST-RADIUS=true INPUT_SINCE=HEAD~2
run "leak, since + history is an error"      2 -  INPUT_NO-BLAST-RADIUS=true INPUT_SINCE=HEAD~1 INPUT_HISTORY=full
mk clean
(cd "$W" && python3 - <<'PY'
import zipfile
zipfile.ZipFile("rel.zip","w").writestr("conf/.env","STRIPE="+"sk_live_"+"a1B2c3D4a1B2c3D4a1B2c3D4\n")
PY
git add -A; git commit -qm zip)
run "archives=false ignores the zip"         0 0  INPUT_NO-BLAST-RADIUS=true
run "archives=true finds the zip secret"     1 1  INPUT_NO-BLAST-RADIUS=true INPUT_ARCHIVES=true
run "clean repo"                          0 0  INPUT_NO-BLAST-RADIUS=true
run "clean repo, history=full"            0 0  INPUT_NO-BLAST-RADIUS=true INPUT_HISTORY=full
[ "$FAILS" -eq 0 ] && echo "ALL SCENARIOS PASSED" || { echo "$FAILS scenario(s) FAILED"; exit 1; }
