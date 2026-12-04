#!/usr/bin/env bash
# android-spyware-check.sh - runs inside WSL (Linux), started by "Android Spyware Check.ps1".
# Checks an AndroidQF collection of YOUR OWN phone with Amnesty International's Mobile
# Verification Toolkit (MVT). It only reads the collection: nothing on the phone is changed.
# Arguments: <AndroidQF folder or .zip (Linux path)> <results folder (Linux path)>
set -u
SRC="$1"
OUT="$2"
export PATH="$HOME/.local/bin:$PATH"

if ! command -v mvt-android >/dev/null 2>&1; then
  echo "MVT is not installed in WSL. Close this and start the check again to install it."
  exit 3
fi

WORK="$(mktemp -d "$HOME/pcst-mvt.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
mkdir -p "$OUT"

echo
echo "== Step 1 of 2: updating the list of known spyware signs (needs internet) =="
mvt-android download-iocs || echo "(Could not update the list - continuing with the one already installed.)"

if [ -f "$SRC" ] && [[ "$SRC" == *.zip ]]; then
  # Unzip to a temporary folder inside Linux (deleted at the end).
  python3 -m zipfile -e "$SRC" "$WORK/acq" || { echo "Could not open the collection zip."; exit 4; }
  FOUND="$(find "$WORK/acq" -name acquisition.json -o -name packages.json | head -n 1)"
  if [ -n "$FOUND" ]; then SRC="$(dirname "$FOUND")"; else SRC="$WORK/acq"; fi
fi

echo
echo "== Step 2 of 2: checking the collection for signs of known spyware =="
mvt-android check-androidqf --output "$OUT" "$SRC" 2>&1 | tee "$OUT/check-log.txt"

HITS="$(find "$OUT" -name '*_detected*' -type f | wc -l)"
echo
echo "=================================================================="
if [ "$HITS" -gt 0 ]; then
  echo "  WARNING: $HITS result file(s) matched known spyware signs:"
  find "$OUT" -name '*_detected*' -type f -printf '   - %f\n'
  echo "  This needs expert follow-up. Contact Amnesty Tech's Security Lab or Access Now's"
  echo "  Digital Security Helpline (accessnow.org/help). Keep the whole results folder."
else
  echo "  No known spyware signs were found."
  echo "  This is good news, but it can't prove the phone is 100% clean: Android keeps less"
  echo "  evidence than an iPhone, and MVT only recognises spyware it has signs for."
  echo "  Also check the toolkit's Android checklist (Accessibility, Device admin apps)."
fi
echo "=================================================================="
