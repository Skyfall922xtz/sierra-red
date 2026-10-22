#!/usr/bin/env bash
# Fetch the Samba 4.5.9 source tarball into the m08 build context.
#
# The m08 image vendors its source instead of downloading it at build time,
# because build containers on the lab host have no egress (the proxy is
# host-level; download.samba.org resolves to 198.18.0.73, the RFC-2544
# benchmarking range, which is a black hole inside a container netns).
#
# Run this ON THE HOST once before `docker compose build`. It is idempotent and
# verifies the pinned sha256, so a truncated or swapped tarball is rejected
# here rather than inside the image build.
#
#   bash scripts/fetch_samba_source.sh

set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$REPO/sandbox/images/samba-4.5.9"
OUT="$DIR/samba-4.5.9.tar.gz"
URL="https://download.samba.org/pub/samba/stable/samba-4.5.9.tar.gz"
SHA="e7b04b5d7ce10ed1205cc552200958e3c487ecf9647ea4c7b8c5f049f97c6be4"

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }

if [[ -f "$OUT" ]] && echo "$SHA  $OUT" | sha256sum -c --status - 2>/dev/null; then
  say "already present and verified: $OUT"
  exit 0
fi

say "downloading $URL"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

if command -v curl >/dev/null; then
  curl -fL --retry 3 -o "$tmp" "$URL"
elif command -v wget >/dev/null; then
  wget -q --no-check-certificate -O "$tmp" "$URL"
else
  echo "need curl or wget" >&2; exit 1
fi

say "verifying sha256"
echo "$SHA  $tmp" | sha256sum -c -

mv "$tmp" "$OUT"
trap - EXIT
say "ok: $OUT ($(du -h "$OUT" | cut -f1))"
