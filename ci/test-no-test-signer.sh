#!/usr/bin/env bash
# Tests ci/no-test-signer.sh on a stand-in cargo whose trees are files.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/bin" "$tmp/trees"
cat > "$tmp/bin/cargo" << STUB
#!/usr/bin/env bash
# cargo tree --locked -p CRATE ...: the crate's file, or cargo's failure.
exec cat "$tmp/trees/\$4"
STUB
chmod +x "$tmp/bin/cargo"

clean() {
  local crate
  for crate in daemon cli decrypt net; do
    printf '%s\n' "licketysync-$crate v0.0.1" 'aws-lc-rs v1.20.0' > "$tmp/trees/licketysync-$crate"
  done
  printf '%s\n' 'licketysync-sim v0.0.1' 'ml-dsa v0.1.3' > "$tmp/trees/licketysync-sim"
}

# expect STATUS TEXT: the script's exit status and a line of its output.
expect() {
  local out status=0
  out=$(PATH="$tmp/bin:$PATH" ci/no-test-signer.sh 2>&1) || status=$?
  if [[ $status -ne $1 ]] || ! grep -qF -- "$2" <<< "$out"; then
    echo "expected exit $1 and '$2'; got exit $status:" >&2
    echo "$out" >&2
    exit 1
  fi
}

clean
expect 0 'build no ml-dsa'
for crate in daemon cli decrypt net; do
  clean
  echo 'ml-dsa v0.1.3' >> "$tmp/trees/licketysync-$crate"
  expect 1 "licketysync-$crate builds ml-dsa"
  # A crate cargo cannot list is no crate without ml-dsa.
  clean
  rm "$tmp/trees/licketysync-$crate"
  expect 1 'No such file'
done
clean
echo 'licketysync-sim v0.0.1' > "$tmp/trees/licketysync-sim"
expect 1 'no longer sees the crate'
echo "== ci/no-test-signer.sh passes its tests"
