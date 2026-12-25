#!/usr/bin/env bash
# Check, test and build HexBridge, logging everything to hexbridge-test.log.
#   ./run_tests.sh                  run all checks and build
#   ./run_tests.sh --install-deps   install Kali/Debian packages first
#   ./run_tests.sh --fix-format     let cargo fmt rewrite the sources first
#   ./run_tests.sh --clean          remove build outputs first
set -u -o pipefail
cd "$(dirname "$(readlink -f "$0")")" || exit 2
ROOT=$PWD LOG=$PWD/hexbridge-test.log BUILD=$PWD/build
CRATES="engine cli core_engine"
DEPS="build-essential cmake git cargo rustc rust-clippy rustfmt qt6-base-dev libgl1-mesa-dev"
INSTALL=0 FIX=0 CLEAN=0
for a in "$@"; do case $a in
  --install-deps) INSTALL=1 ;; --fix-format) FIX=1 ;; --clean) CLEAN=1 ;;
  *) echo "Unknown option: $a"; exit 2 ;;
esac; done

: > "$LOG"
SUMMARY=() PASS=0 FAIL=0 SKIP=0 START=$SECONDS
say()  { echo "$*" | tee -a "$LOG"; }
note() { SUMMARY+=("$(printf '%-5s %5ss  %s' "$1" "$2" "$3")"); }
skip() { SKIP=$((SKIP+1)); note SKIP 0 "$1 ($2)"; say "SKIP  $1 ($2)"; }
# step NAME EXPECTED_EXIT COMMAND...
step() {
  local name=$1 want=$2 t=$SECONDS rc; shift 2
  printf '\n===== %s =====\n$ %s\n' "$name" "$*" >> "$LOG"
  echo "RUN   $name"
  "$@" >> "$LOG" 2>&1; rc=$?
  t=$((SECONDS-t))
  echo "exit=$rc expected=$want time=${t}s" >> "$LOG"
  if [ "$rc" -eq "$want" ]; then PASS=$((PASS+1)); note PASS $t "$name"; return 0; fi
  FAIL=$((FAIL+1)); note FAIL $t "$name (exit $rc)"; echo "FAIL  $name"; return 1
}

[ $INSTALL = 1 ] && { sudo apt-get update && sudo apt-get install -y $DEPS || say "Dependency install failed"; }
[ $CLEAN = 1 ] && rm -rf "$BUILD" engine/target cli/target core_engine/target

say "HexBridge test run: $(date -Is)"
{
  echo "===== system ====="; uname -a; cat /etc/os-release; nproc; free -h; df -h .
  echo "===== tools ====="
  for t in cargo rustc cmake g++ git qmake6; do echo "-- $t"; $t --version 2>&1 | head -3; done
  echo "Qt: $(qmake6 -query QT_VERSION 2>/dev/null || echo not found)"
} >> "$LOG" 2>&1

missing=""
for t in cargo cmake g++ git; do command -v $t >/dev/null || missing="$missing $t"; done
[ -n "$missing" ] && say "Missing tools:$missing  ->  run: ./run_tests.sh --install-deps"

if command -v cargo >/dev/null; then
  for c in $CRATES; do
    m="$c/Cargo.toml"
    [ $FIX = 1 ] && step "$c: apply format" 0 cargo fmt --manifest-path $m
    step "$c: format" 0 cargo fmt --manifest-path $m --check
    step "$c: clippy" 0 cargo clippy --manifest-path $m --all-targets
    step "$c: tests" 0 cargo test --manifest-path $m --no-fail-fast
  done
else skip "Rust checks" "cargo missing"; fi

if command -v g++ >/dev/null; then
  tmp=$(mktemp -d)
  step "shellquote: compile" 0 g++ -std=c++17 -Wall -Wextra -o "$tmp/sq" ui_layer/tests/shellquote_test.cpp &&
    step "shellquote: run" 0 "$tmp/sq"
  rm -rf "$tmp"
else skip "shellquote" "g++ missing"; fi

if command -v desktop-file-validate >/dev/null; then
  step "desktop entry" 0 desktop-file-validate packaging/linux/hexbridge.desktop
else skip "desktop entry" "desktop-file-validate missing"; fi
if command -v appstreamcli >/dev/null; then
  step "appstream data" 0 appstreamcli validate --no-net packaging/linux/org.sceneitnow.hexbridge.metainfo.xml
else skip "appstream data" "appstreamcli missing"; fi

BUILT=0
if command -v cmake >/dev/null && command -v cargo >/dev/null; then
  if step "cmake: configure" 0 cmake -S . -B "$BUILD" -DCMAKE_BUILD_TYPE=Release &&
     step "cmake: build" 0 cmake --build "$BUILD" --parallel; then
    BUILT=1
    step "ctest" 0 ctest --test-dir "$BUILD" --output-on-failure
  fi
else skip "cmake build" "cmake or cargo missing"; fi

APP="$BUILD/ui_layer/HexBridge" HXB="$BUILD/ui_layer/hxb-cli"
if [ $BUILT = 1 ] && [ -x "$HXB" ]; then
  w=$(mktemp -d)
  printf 'hello HexBridge\n' > "$w/a.bin"; cp "$w/a.bin" "$w/orig.bin"
  step "hxb-cli: version" 0 "$HXB" --version
  step "hxb-cli: help lists syntax" 0 sh -c '"$1" help | grep -q "hxb-cli patch FILE OFFSET BYTES"' _ "$HXB"
  step "hxb-cli: dump" 0 "$HXB" dump "$w/a.bin"
  step "hxb-cli: find hit" 0 "$HXB" find "$w/a.bin" Hex
  step "hxb-cli: find miss" 1 "$HXB" find "$w/a.bin" zzz
  step "hxb-cli: info" 0 "$HXB" info "$w/a.bin"
  step "hxb-cli: strings" 0 "$HXB" strings "$w/a.bin"
  step "hxb-cli: hash" 0 "$HXB" hash "$w/a.bin"
  step "hxb-cli: dry run" 0 "$HXB" patch "$w/a.bin" 0 "4a" --dry-run
  step "hxb-cli: dry run wrote nothing" 0 cmp "$w/a.bin" "$w/orig.bin"
  step "hxb-cli: patch with backup" 0 "$HXB" patch "$w/a.bin" 0 "4a" --backup
  step "hxb-cli: backup matches original" 0 cmp "$w/a.bin.bak" "$w/orig.bin"
  step "hxb-cli: diff sees change" 1 "$HXB" diff "$w/a.bin" "$w/orig.bin"
  step "hxb-cli: -o same file, other spelling" 0 "$HXB" patch "$w/a.bin" 1 "45" -o "$w/./a.bin"
  step "hxb-cli: file kept its size" 0 test "$(stat -c %s "$w/a.bin")" -eq 16
  step "hxb-cli: no temp files left" 1 compgen -G "$w/*.hexbridge.tmp"
  rm -rf "$w"
else skip "hxb-cli smoke tests" "no built hxb-cli"; fi

if [ $BUILT = 1 ]; then
  step "app: icons compiled in" 0 sh -c 'find "$1" -name "qrc_hexbridge*" | grep -q .' _ "$BUILD"
fi

# The app should still be running when the 5 second timeout stops it (exit 124).
if [ $BUILT = 1 ] && [ -x "$APP" ]; then
  cfg=$(mktemp -d)
  step "app: starts headless" 124 env QT_QPA_PLATFORM=offscreen XDG_CONFIG_HOME="$cfg" timeout 5 "$APP" "$ROOT/README.md"
  rm -rf "$cfg"
else skip "app start" "app not built"; fi

{
  echo; echo "===== SUMMARY ====="
  printf '%s\n' "${SUMMARY[@]}"
  echo "passed=$PASS failed=$FAIL skipped=$SKIP total_time=$((SECONDS-START))s"
  echo "warnings in log: $(grep -cE '^warning|: warning:' "$LOG")"
} | tee "$LOG.summary"
cat "$LOG.summary" >> "$LOG"; rm -f "$LOG.summary"
echo "Full log: $LOG"
[ $BUILT = 1 ] && echo "Start the app:  $APP [file]"
[ $FAIL -eq 0 ] && [ $BUILT = 1 ]
