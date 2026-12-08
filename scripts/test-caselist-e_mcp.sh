#!/bin/sh
# Case list E (group e_mcp): the verifier installer's cases E-mcp-inst-06 to
# E-mcp-inst-15, plus the MCP page's environment variable table (E-int-10).
# E-mcp-inst-16 (the Sigstore identity is pinned to the release workflow for
# the tag) is tested in scripts/test-install-verifier.sh.
#
# No download and no network: the installer runs on a PATH built here, with
# stand-ins for uname, curl, cosign, sha256sum and shasum. Every temporary
# folder is removed on exit.
set -u
here=$(cd "$(dirname "$0")" && pwd)
installer="$here/install-verifier.sh"
root=$(mktemp -d)
trap 'chmod -R u+w "$root" 2>/dev/null; rm -rf "$root"' EXIT
failures=0
real_sha256sum=$(command -v sha256sum || true)
real_shasum=$(command -v shasum || true)

ok() { echo "ok: $*"; }
bad() { echo "FAIL: $*"; failures=$((failures + 1)); }

# The stand-in binary the stand-in curl serves, and its true checksum.
payload="$root/payload"
printf '#!/bin/sh\necho "verdifax-verify version 9.9.9 (stand-in)"\n' > "$payload"
if [ -n "$real_shasum" ]; then
  good_sum=$("$real_shasum" -a 256 "$payload" | cut -d ' ' -f 1)
else
  good_sum=$("$real_sha256sum" "$payload" | cut -d ' ' -f 1)
fi

# make_bin DIR [tools...]: a PATH folder holding the base tools the installer
# needs, then the stand-ins named.
make_bin() {
  dir=$1
  shift
  mkdir -p "$dir"
  for tool in sh mktemp rm cut mkdir cp chmod cat; do
    p=$(command -v "$tool") && ln -sf "$p" "$dir/$tool"
  done
  for stand in "$@"; do
    case "$stand" in
      uname)
        cat > "$dir/uname" <<'FAKE'
#!/bin/sh
case "$1" in
  -s) echo "${FAKE_OS:-Darwin}" ;;
  -m) echo "${FAKE_ARCH:-arm64}" ;;
esac
FAKE
        ;;
      curl)
        cat > "$dir/curl" <<FAKE
#!/bin/sh
[ -n "\${FAKE_CURL_FAIL:-}" ] && { echo "curl: (22) The requested URL returned error: 404" >&2; exit 22; }
out="" url=""
while [ \$# -gt 0 ]; do
  case "\$1" in
    -o) out=\$2; shift ;;
    -*) ;;
    *) url=\$1 ;;
  esac
  shift
done
case "\$url" in
  https://github.com/Verdifax/verdifax-verify/releases/download/*) ;;
  *) echo "stand-in curl: unexpected URL \$url" >&2; exit 9 ;;
esac
echo "\$url" >> "$root/curl.log"
case "\$url" in
  *.sha256)
    case "\${FAKE_SUM:-good}" in
      good) echo "$good_sum  verdifax-verify-x" > "\$out" ;;
      bad) echo "0000000000000000000000000000000000000000000000000000000000000000  verdifax-verify-x" > "\$out" ;;
      empty) : > "\$out" ;;
    esac ;;
  *.bundle) echo '{}' > "\$out" ;;
  *) cp "$payload" "\$out" ;;
esac
FAKE
        ;;
      cosign)
        cat > "$dir/cosign" <<FAKE
#!/bin/sh
echo "cosign \$*" >> "$root/cosign.log"
[ -n "\${FAKE_COSIGN_FAIL:-}" ] && exit 1
exit 0
FAKE
        ;;
      sha256sum)
        cat > "$dir/sha256sum" <<FAKE
#!/bin/sh
echo sha256sum >> "$root/hash.log"
if [ -n "$real_sha256sum" ]; then exec "$real_sha256sum" "\$@"; fi
exec "$real_shasum" -a 256 "\$@"
FAKE
        ;;
      shasum)
        cat > "$dir/shasum" <<FAKE
#!/bin/sh
echo shasum >> "$root/hash.log"
if [ -n "$real_shasum" ]; then exec "$real_shasum" "\$@"; fi
shift 2
exec "$real_sha256sum" "\$@"
FAKE
        ;;
    esac
    [ -e "$dir/$stand" ] && chmod +x "$dir/$stand"
  done
}

# run_installer BIN FOLDER [env...]: runs the installer with only BIN on PATH.
# Sets out (stdout and stderr together) and code.
run_installer() {
  bin=$1 folder=$2
  shift 2
  out=$(env -i HOME="$root/home" PATH="$bin" "$@" sh "$installer" v9.9.9 "$folder" 2>&1)
  code=$?
}

expect_refused() {
  id=$1 label=$2 want=$3 folder=$4
  if [ "$code" -eq 0 ]; then
    bad "$id: $label was not refused: $out"
  elif [ -e "$folder/verdifax-verify" ]; then
    bad "$id: $label installed something"
  else
    case "$out" in
      *"$want"*) ok "$id: $label is refused: $out" ;;
      *) bad "$id: $label refused with the wrong reason: $out (want \"$want\")" ;;
    esac
  fi
}

full="$root/bin-full"
make_bin "$full" uname curl cosign sha256sum shasum

# E-mcp-inst-06: curl not installed.
nocurl="$root/bin-nocurl"
make_bin "$nocurl" uname cosign sha256sum shasum
dest="$root/dest-06"
run_installer "$nocurl" "$dest"
expect_refused E-mcp-inst-06 "a machine without curl" "curl is needed" "$dest"

# E-mcp-inst-07: an unsupported operating system, with the go install hint.
dest="$root/dest-07"
: > "$root/curl.log"
run_installer "$full" "$dest" FAKE_OS=FreeBSD
expect_refused E-mcp-inst-07 "FreeBSD" "go install github.com/Verdifax/verdifax-verify@v9.9.9" "$dest"
[ -s "$root/curl.log" ] && bad "E-mcp-inst-07: something was fetched before the refusal"

# E-mcp-inst-08: an unsupported processor.
dest="$root/dest-08"
run_installer "$full" "$dest" FAKE_ARCH=ppc64le
expect_refused E-mcp-inst-08 "a ppc64le processor" "no pre-built verifier for this processor" "$dest"

# E-mcp-inst-09: network down, or the tag has no release.
dest="$root/dest-09"
run_installer "$full" "$dest" FAKE_CURL_FAIL=1
expect_refused E-mcp-inst-09 "a failed download" "could not download https://github.com/Verdifax/verdifax-verify/releases/download/v9.9.9/verdifax-verify-darwin-arm64" "$dest"

# E-mcp-inst-10: the checksum does not match.
dest="$root/dest-10"
run_installer "$full" "$dest" FAKE_SUM=bad
expect_refused E-mcp-inst-10 "a checksum that does not match" "SHA-256 check failed: nothing was installed" "$dest"

# E-mcp-inst-11: an empty checksum file.
dest="$root/dest-11"
run_installer "$full" "$dest" FAKE_SUM=empty
expect_refused E-mcp-inst-11 "an empty checksum file" "SHA-256 check failed: nothing was installed" "$dest"

# E-mcp-inst-12: shasum is used where sha256sum is missing.
noshasum256="$root/bin-shasum-only"
make_bin "$noshasum256" uname curl cosign shasum
dest="$root/dest-12"
: > "$root/hash.log"
run_installer "$noshasum256" "$dest"
if [ "$code" -eq 0 ] && [ -x "$dest/verdifax-verify" ] && grep -qx shasum "$root/hash.log" && ! grep -qx sha256sum "$root/hash.log"; then
  ok "E-mcp-inst-12: shasum checks the download when sha256sum is missing, and it installs"
else
  bad "E-mcp-inst-12: exit $code, hash tools used: $(cat "$root/hash.log"), output: $out"
fi

# E-mcp-inst-13: a Sigstore bundle from another signer.
dest="$root/dest-13"
run_installer "$full" "$dest" FAKE_COSIGN_FAIL=1
expect_refused E-mcp-inst-13 "a bundle from another signer" "Sigstore check failed: nothing was installed" "$dest"

# E-mcp-inst-14: every check passes: installed in $HOME/.local/bin, mode
# 0755, and the version printed. The default folder is used (no folder given).
mkdir -p "$root/home"
: > "$root/cosign.log"
out=$(env -i HOME="$root/home" PATH="$full" sh "$installer" v9.9.9 2>&1)
code=$?
target="$root/home/.local/bin/verdifax-verify"
mode=$(stat -f '%Lp' "$target" 2>/dev/null || stat -c '%a' "$target" 2>/dev/null)
case "$out" in
  *"installed verdifax-verify version 9.9.9 (stand-in) at $target"*"both checks passed"*) printed=yes ;;
  *) printed=no ;;
esac
if [ "$code" -eq 0 ] && [ -x "$target" ] && [ "$mode" = "755" ] && [ "$printed" = yes ] \
   && grep -q -- "--certificate-identity https://github.com/Verdifax/verdifax-verify/.github/workflows/release.yml@refs/tags/v9.9.9" "$root/cosign.log"; then
  ok "E-mcp-inst-14: installed at \$HOME/.local/bin/verdifax-verify, mode $mode, version printed"
else
  bad "E-mcp-inst-14: exit $code, mode $mode, output: $out"
fi

# E-mcp-inst-15: the install folder is not writable: refused, nothing
# half-installed.
dest="$root/dest-15"
mkdir -p "$dest"
chmod 0555 "$dest"
run_installer "$full" "$dest"
if [ "$code" -eq 0 ]; then
  bad "E-mcp-inst-15: an unwritable folder was not refused: $out"
elif [ -e "$dest/verdifax-verify" ]; then
  bad "E-mcp-inst-15: a file was left in the unwritable folder"
else
  ok "E-mcp-inst-15: an unwritable folder is refused and nothing is installed (exit $code)"
fi
chmod 0755 "$dest"

# E-int-10: the MCP page's environment variable table. Each variable the page
# lists is read as listed: shown by the Go server's startup refusals, which
# need no network. The server binary is built from the working tree.
gobin="$root/verdifax-mcp"
if (cd "$here/../go" && GOWORK=off go build -o "$gobin" ./cmd/verdifax-mcp) 2>"$root/build.log"; then
  int10() {
    label=$1 want=$2
    shift 2
    o=$(env -i HOME="$root/home" PATH=/usr/bin:/bin "$@" "$gobin" </dev/null 2>&1)
    c=$?
    case "$o" in
      *"$want"*) [ "$c" -eq 1 ] && ok "E-int-10: $label: $o" || bad "E-int-10: $label exited $c: $o" ;;
      *) bad "E-int-10: $label: $o (want \"$want\", exit 1)" ;;
    esac
  }
  # Loopback port 1 refuses the connection, so no request leaves this machine.
  local=http://127.0.0.1:1
  int10 "VERDIFAX_API_KEY is read and checked at start" "VERDIFAX_API_KEY could not be checked" VERDIFAX_BASE_URL=$local VERDIFAX_API_KEY=vfx_member_aaaaaaaaaaaaaaaa
  int10 "VERDIFAX_FEED_KEY is read and checked at start" "VERDIFAX_FEED_KEY could not be checked" VERDIFAX_BASE_URL=$local VERDIFAX_FEED_KEY=vfx_feed_bbbbbbbbbbbbbbbbbb
  int10 "VERDIFAX_API_KEY and VERDIFAX_FEED_KEY are two slots" "VERDIFAX_API_KEY and VERDIFAX_FEED_KEY hold the same key" VERDIFAX_BASE_URL=$local VERDIFAX_API_KEY=vfx_same_cccccccccccccccc VERDIFAX_FEED_KEY=vfx_same_cccccccccccccccc
  int10 "VERDIFAX_REQUEST_KEY_FILE is read" "VERDIFAX_REQUEST_KEY_FILE is set but VERDIFAX_API_KEY is not" VERDIFAX_REQUEST_KEY_FILE=/nonexistent
  int10 "VERDIFAX_MCP_WORKDIR is read" "VERDIFAX_MCP_WORKDIR must be an absolute path" VERDIFAX_MCP_WORKDIR=relative/folder
  int10 "VERDIFAX_VERIFY_PATH is read" "VERDIFAX_VERIFY_PATH must be an absolute path" VERDIFAX_VERIFY_PATH=relative/verdifax-verify
else
  bad "E-int-10: the Go server did not build: $(cat "$root/build.log")"
fi

[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
echo "all case list e_mcp installer and page cases hold"
