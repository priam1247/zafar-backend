#!/usr/bin/env bash
# Prove a running stream service against the real contract, without the frontend.
#
# Usage:
#   STREAM_URL=http://127.0.0.1:8090 STREAM_DL_SECRET=s3cret FILE_ID=file-123 \
#     TICKET=tok-abc ./stream_service/contract_check.sh
#
# Every check prints PASS or FAIL and the script exits non-zero if any fail.
set -uo pipefail

STREAM_URL="${STREAM_URL:?set STREAM_URL, e.g. http://127.0.0.1:8090}"
SECRET="${STREAM_DL_SECRET:?set STREAM_DL_SECRET to the same value as DOWNLOAD_SIGNING_SECRET}"
FILE_ID="${FILE_ID:-file-123}"
TICKET="${TICKET:-contract-check-ticket}"

failures=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then
    echo "PASS  $1"
  else
    echo "FAIL  $1 (expected $2, got $3)"
    failures=$((failures + 1))
  fi
}

sign() { # source file_id expiry ticket -> urlsafe-b64 hmac
  python3 - "$1" "$2" "$3" "$4" "$SECRET" <<'PY'
import base64, hashlib, hmac, sys
source, file_id, expiry, ticket, secret = sys.argv[1:6]
message = f"{source}.{file_id}.{expiry}.{ticket}".encode()
print(base64.urlsafe_b64encode(
    hmac.new(secret.encode(), message, hashlib.sha256).digest()
).decode().rstrip("="))
PY
}

EXP=$(( $(date +%s) + 300 ))
SIG=$(sign google "$FILE_ID" "$EXP" "$TICKET")
URL="$STREAM_URL/dl/google/$FILE_ID?exp=$EXP&sig=$SIG&name=contract.pdf&ticket=$TICKET"

status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

echo "== against $STREAM_URL (file $FILE_ID) =="

check "health"                       200 "$(status "$STREAM_URL/healthz")"
check "valid ticket streams"         200 "$(status "$URL")"
check "range returns 206"            206 "$(status -H 'Range: bytes=0-9' "$URL")"
check "stripped ticket is refused"   403 "$(status "$STREAM_URL/dl/google/$FILE_ID?exp=$EXP&sig=$SIG&name=c.pdf")"
check "wrong signature is refused"   403 "$(status "$STREAM_URL/dl/google/$FILE_ID?exp=$EXP&sig=AAAA&name=c.pdf&ticket=$TICKET")"
check "unknown source is 404"        404 "$(status "$STREAM_URL/dl/dropbox/$FILE_ID?exp=$EXP&sig=$SIG&name=c.pdf&ticket=$TICKET")"

EXPIRED=$(( $(date +%s) - 10 ))
ESIG=$(sign google "$FILE_ID" "$EXPIRED" "$TICKET")
check "expired link is refused"      403 "$(status "$STREAM_URL/dl/google/$FILE_ID?exp=$EXPIRED&sig=$ESIG&name=c.pdf&ticket=$TICKET")"

echo
if [ "$failures" -eq 0 ]; then
  echo "all checks passed"
else
  echo "$failures check(s) failed"
fi
exit "$failures"
