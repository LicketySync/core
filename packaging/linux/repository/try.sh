# What try-repository.sh runs as root on each system.
set -euo pipefail
me=$(awk -v name="$HOSTNAME" '$2 == name { print $1; exit }' /etc/hosts)
offer() { echo "$1" > "/work/choice/$me"; }
fail() { echo "FAILED: $*"; exit 1; }
version_is() { [ "$(/usr/bin/licketysync)" = "licketysync $1" ] || fail "$(licketysync) and not $1"; }
says() { # says WHY COMMAND...: whether it fails or not, it gives this reason
  local why=$1 said
  shift
  said=$("$@" 2>&1) || true
  echo "$said"
  grep -qiE -- "$why" <<< "$said" || fail "$* does not say: $why"
}
echo "== $(. /etc/os-release && echo "$PRETTY_NAME")"

if command -v apt-get; then
  export DEBIAN_FRONTEND=noninteractive
  cp /work/ca.crt /usr/local/share/ca-certificates/trial.crt
  update-ca-certificates
  # Only ours answers here.
  rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/*
  apt-get --version
  file=/etc/apt/sources.list.d/licketysync.sources
  quiet_update() {
    local said
    said=$(apt-get update 2>&1) || fail "apt-get update: $said"
    echo "$said"
    ! grep -E '^(W|E|N|Warning|Error|Notice):' <<< "$said" || fail "apt has something to say"
  }
  upgrade() { apt-get --yes upgrade; }
  dpkg --add-architecture i386
  dpkg --install /work/signed-0.1.0-rc.1/licketysync_0.1.0-rc.1-1_amd64.deb
  version_is 0.1.0-rc.1
  offer old
  quiet_update
  upgrade
  version_is 0.1.0
  for bad in stranger relisted; do
    offer "$bad"
    rm -rf /var/lib/apt/lists/*
    ! apt-get update || [ "$bad" = relisted ] || fail "a $bad repository is taken"
    upgrade || true
    version_is 0.1.0
  done
  offer expired
  rm -rf /var/lib/apt/lists/*
  says "expired|not valid (yet|anymore)" apt-get update
  offer changed
  rm -rf /var/lib/apt/lists/*
  quiet_update
  ! upgrade || fail "a changed package is installed"
  version_is 0.1.0
  # Only LicketySync may come from there.
  offer greedy
  rm -rf /var/lib/apt/lists/*
  quiet_update
  grep -q hello-thief /var/lib/apt/lists/*Packages* || fail "the trial has no other package"
  ! apt-get --yes install hello-thief || fail "another package is installed from there"
  apt-cache policy hello-thief
  offer spare
  rm -rf /var/lib/apt/lists/*
  quiet_update
  upgrade
  version_is 0.1.1
  # Once removed, apt neither complains nor asks; back again, it does ask.
  apt-get --yes remove licketysync
  asked() { grep -c "^$me " /work/asked || true; }
  before=$(asked)
  [ "$before" -gt 0 ] || fail "the server does not say who asks"
  quiet_update
  [ "$(asked)" = "$before" ] || fail "a removed package still asks for updates"
  offer good
  dpkg --install /work/signed-0.1.0/licketysync_0.1.0-1_amd64.deb
  [ -f "$file" ] && [ ! -e "$file.dpkg-removed" ] || fail "the source did not come back"
  quiet_update
  upgrade
  version_is 0.1.1
  # Switched off, or taken away, it stays so when the package is replaced.
  sed -i 's/^Enabled: yes/Enabled: no/' "$file"
  before=$(asked)
  dpkg --install /work/signed-0.1.0/licketysync_0.1.0-1_amd64.deb
  dpkg --install /work/signed-0.1.1/licketysync_0.1.1-1_amd64.deb
  grep -qx 'Enabled: no' "$file" || fail "it was switched on again"
  apt-get --yes remove licketysync
  dpkg --install /work/signed-0.1.1/licketysync_0.1.1-1_amd64.deb
  grep -qx 'Enabled: no' "$file" || fail "it was switched on again by coming back"
  quiet_update
  [ "$(asked)" = "$before" ] || fail "switched off, it still asks"
  rm "$file"
  dpkg --install /work/signed-0.1.1/licketysync_0.1.1-1_amd64.deb
  [ ! -e "$file" ] || fail "it was put back"
  apt-get --yes purge licketysync
  left=$(find /etc/apt /usr/share/keyrings -name '*licketysync*')
  [ -z "$left" ] || fail "left behind: $left"
  # The version with a new key no longer takes what the old one signs.
  dpkg --install /work/signed-0.1.1/licketysync_0.1.1-1_amd64.deb
  offer good
  quiet_update
  offer replaced
  quiet_update
  upgrade
  version_is 0.1.2
  offer stolen
  says "NO_PUBKEY|signature|not signed|key" apt-get update
  upgrade || true
  version_is 0.1.2
else
  cp /work/ca.crt /etc/pki/ca-trust/source/anchors/trial.crt
  update-ca-trust
  rm -f /etc/yum.repos.d/* /usr/share/dnf5/repos.d/*
  dnf --version
  file=/etc/yum.repos.d/licketysync.repo
  rpmkeys --import /work/release-keys/licketysync.asc
  rpm --install /work/signed-0.1.0-rc.1/licketysync-0.1.0-rc.1-1.x86_64.rpm
  rpm --erase "$(rpm -q gpg-pubkey | tail -n 1)" || true
  version_is 0.1.0-rc.1
  offer old
  # With nobody to ask, it says what is missing and changes nothing.
  echo n | dnf --refresh upgrade || true
  version_is 0.1.0-rc.1
  echo "NOTE without an answer nothing is changed"
  dnf --assumeyes --refresh upgrade
  version_is 0.1.0
  for bad in stranger relisted changed; do
    offer "$bad"
    dnf clean all
    dnf --assumeyes --refresh upgrade || true
    version_is 0.1.0
  done
  offer greedy
  dnf clean all
  ! dnf --assumeyes --refresh install hello-thief || fail "another package is installed from there"
  # dnf knows no end of a list's validity.
  offer expired
  dnf clean all
  dnf --assumeyes --refresh upgrade
  version_is 0.1.1
  rpm --upgrade --oldpackage /work/signed-0.1.0/licketysync-0.1.0-1.x86_64.rpm
  offer spare
  dnf clean all
  dnf --assumeyes --refresh upgrade
  version_is 0.1.1
  sed -i 's/^enabled=1/enabled=0/' "$file"
  rpm --upgrade --oldpackage /work/signed-0.1.0/licketysync-0.1.0-1.x86_64.rpm
  rpm --upgrade /work/signed-0.1.1/licketysync-0.1.1-1.x86_64.rpm
  grep -qx enabled=0 "$file" || fail "it was switched on again"
  rpm --erase licketysync
  [ ! -e "$file" ] || fail "the address stays"
  left=$(find /etc/yum.repos.d /etc/pki -name '*licketysync*')
  echo "NOTE left behind: ${left:-nothing}"
  # The version with a new key no longer takes what the old one signs, though
  # dnf keeps a key that it once took.
  for edited in no yes; do
    rm -f /etc/yum.repos.d/*
    dnf clean all
    rpm --install /work/signed-0.1.1/licketysync-0.1.1-1.x86_64.rpm
    [ "$edited" = no ] || echo "# mine" >> "$file"
    offer good
    dnf --assumeyes --refresh upgrade
    offer replaced
    dnf --assumeyes --refresh upgrade
    version_is 0.1.2
    [ "$edited" = no ] || grep -qx "# mine" "$file" || fail "the person's change is gone"
    rpm --verify licketysync || [ "$edited" = yes ] || fail "the package changed its own file"
    offer stolen
    dnf --assumeyes --refresh upgrade || true
    version_is 0.1.2
    dnf clean all
    dnf --assumeyes --refresh upgrade || true
    version_is 0.1.2
    rpm --erase licketysync
  done
fi
echo "== ok"
