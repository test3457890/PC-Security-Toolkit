#!/usr/bin/env bash
# apple-spyware-check.sh - runs inside WSL (Linux), started by "Apple Spyware Check.ps1".
# Checks YOUR OWN iPhone/iPad backup with Amnesty International's Mobile Verification
# Toolkit (MVT). It only reads the backup: nothing on the phone is changed.
# If the backup is encrypted, MVT itself asks for the backup password; the toolkit never
# sees or stores it. The decrypted copy is made inside Linux and deleted at the end.
# Arguments: <backup folder (Linux path)> <results folder (Linux path)>
set -u
BACKUP="$1"
OUT="$2"
export PATH="$HOME/.local/bin:$PATH"

if ! command -v mvt-ios >/dev/null 2>&1; then
  echo "MVT is not installed in WSL. Close this and start the check again to install it."
  exit 3
fi

WORK="$(mktemp -d "$HOME/pcst-mvt.XXXXXX")"
cleanup() { rm -rf "$WORK"; echo "Deleted the temporary decrypted copy."; }
trap cleanup EXIT
mkdir -p "$OUT"

echo
echo "== Step 1 of 3: updating the list of known spyware signs (needs internet) =="
mvt-ios download-iocs || echo "(Could not update the list - continuing with the one already installed.)"

SRC="$BACKUP"
echo
read -r -p "Is this backup encrypted (protected with a backup password)? [y/n] " ENC
if [[ "$ENC" =~ ^[Yy] ]]; then
  echo
  echo "== Step 2 of 3: decrypting a temporary copy. MVT will ask for the backup password. =="
  if ! mvt-ios decrypt-backup -d "$WORK/decrypted" "$BACKUP"; then
    echo "Could not decrypt the backup (wrong password?). Nothing was checked."
    exit 4
  fi
  SRC="$WORK/decrypted"
else
  echo "== Step 2 of 3: skipped (not encrypted). Tip: encrypted backups include more data, so the check finds more. =="
fi

echo
echo "== Step 3 of 3: checking the backup for signs of known spyware =="
mvt-ios check-backup --output "$OUT" "$SRC" 2>&1 | tee "$OUT/check-log.txt"

HITS="$(find "$OUT" -name '*_detected*' -type f | wc -l)"
echo
echo "=================================================================="
if [ "$HITS" -gt 0 ]; then
  echo "  WARNING: $HITS result file(s) matched known spyware signs:"
  find "$OUT" -name '*_detected*' -type f -printf '   - %f\n'
  echo "  This needs expert follow-up. Contact Amnesty Tech's Security Lab or Access Now's"
  echo "  Digital Security Helpline (accessnow.org/help). Keep the results folder."
else
  echo "  No known spyware signs were found in this backup."
  echo "  This is good news, but it can't prove the device is 100% clean: MVT only"
  echo "  recognises spyware it has signs for. Keep iOS updated and use Safety Check."
fi
echo "=================================================================="
