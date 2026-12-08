#!/bin/sh
# Tests the verifier installer's refusals without any download: a missing or
# malformed tag, and a machine without cosign, are refused before anything is
# fetched or installed.
set -u
here=$(cd "$(dirname "$0")" && pwd)
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
failures=0

expect_refusal() {
  label=$1
  shift
  if "$@" >/dev/null 2>&1; then
    echo "FAIL: $label was not refused"
    failures=$((failures + 1))
  elif [ -e "$folder/verdifax-verify" ]; then
    echo "FAIL: $label installed something"
    failures=$((failures + 1))
  else
    echo "ok: $label is refused"
  fi
}

expect_refusal "no tag" sh "$here/install-verifier.sh"
expect_refusal "the word latest" sh "$here/install-verifier.sh" latest "$folder"
expect_refusal "a tag with a shell character" sh "$here/install-verifier.sh" 'v1.2.3;rm' "$folder"
expect_refusal "a tag with a path" sh "$here/install-verifier.sh" 'v1.2.3/../x' "$folder"
nocosign=$(mktemp -d)
for tool in sh uname cut mktemp rm curl; do
  path=$(command -v "$tool") && ln -s "$path" "$nocosign/$tool"
done
expect_refusal "a machine without cosign" env PATH="$nocosign" sh "$here/install-verifier.sh" v0.0.1 "$folder"
rm -rf "$nocosign"

# E-mcp-inst-16: the Sigstore check accepts only the verifier repository's
# release workflow run for the requested tag. Stand-ins for curl and cosign
# serve a well-formed download whose signing identity is FAKE_SAN; the
# stand-in cosign applies the identity flags the installer passes, as cosign
# does. Nothing is downloaded.
fakes=$(mktemp -d)
cat > "$fakes/curl" <<'FAKE'
#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    *) url=$1 ;;
  esac
  shift
done
case "$url" in
  *.sha256) printf '#!/bin/sh\necho "verdifax-verify version 0.0.1 (stand-in)"\n' > "$out.bin"
            if command -v sha256sum >/dev/null 2>&1; then sha256sum "$out.bin" > "$out"; else shasum -a 256 "$out.bin" > "$out"; fi
            cp "$out.bin" "${out%.sha256}" ;;
  *.bundle) echo '{}' > "$out" ;;
  *) [ -e "$out" ] || printf '#!/bin/sh\necho "verdifax-verify version 0.0.1 (stand-in)"\n' > "$out" ;;
esac
FAKE
cat > "$fakes/cosign" <<'FAKE'
#!/bin/sh
identity="" regexp=""
while [ $# -gt 0 ]; do
  case "$1" in
    --certificate-identity) identity=$2; shift ;;
    --certificate-identity-regexp) regexp=$2; shift ;;
  esac
  shift
done
if [ -n "$identity" ]; then [ "$identity" = "$FAKE_SAN" ] && exit 0; exit 1; fi
if [ -n "$regexp" ]; then printf '%s\n' "$FAKE_SAN" | grep -Eq "$regexp" && exit 0; exit 1; fi
exit 1
FAKE
chmod +x "$fakes/curl" "$fakes/cosign"
signed_by() {
  rm -f "$folder/verdifax-verify"
  FAKE_SAN=$1 PATH="$fakes:$PATH" sh "$here/install-verifier.sh" v0.0.1 "$folder" >/dev/null 2>&1
}
repo=https://github.com/Verdifax/verdifax-verify
for san in "$repo/.github/workflows/test.yml@refs/heads/main" \
           "$repo/.github/workflows/dependabot-merge.yml@refs/pull/12/merge" \
           "$repo/.github/workflows/release.yml@refs/heads/main" \
           "$repo/.github/workflows/release.yml@refs/tags/v9.9.9"; do
  if signed_by "$san" || [ -e "$folder/verdifax-verify" ]; then
    echo "FAIL: E-mcp-inst-16: a binary signed by $san was installed"
    failures=$((failures + 1))
  else
    echo "ok: E-mcp-inst-16: a binary signed by $san is refused"
  fi
done
if signed_by "$repo/.github/workflows/release.yml@refs/tags/v0.0.1" && [ -e "$folder/verdifax-verify" ]; then
  echo "ok: E-mcp-inst-16: a binary signed by the release workflow for the tag is installed"
else
  echo "FAIL: E-mcp-inst-16: the release workflow's own signature was refused"
  failures=$((failures + 1))
fi
rm -rf "$fakes" "$folder/verdifax-verify"

[ "$failures" -eq 0 ] || exit 1
echo "all installer refusals hold"
