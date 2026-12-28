#!/bin/bash
# UNTESTED TEMPLATE (L0). Copies the lab unit files, the cs-runc wrapper, the cs-tool-v1 AppArmor
# profile, the start-up ordering files and example configs into place. Dry run by default: it prints what it would do. It never creates accounts, never enables or
# starts a unit, never edits daemon.json and never overwrites an existing file. Needs root --apply.
set -eu
set -o pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
apply=0
case "${1:-}" in
  "") ;;
  --apply) apply=1 ;;
  *) echo "usage: $0 [--apply]" >&2; exit 2 ;;
esac

if [ "$apply" = 1 ] && [ "$(id -u)" != 0 ]; then
  echo "refused: --apply needs root" >&2
  exit 3
fi

# Accounts must already exist (this script does not create them).
for acct in cybersentinel cybersentinel-creator cybersentinel-reaper cybersentinel-forwarder; do
  if ! getent passwd "$acct" >/dev/null; then
    echo "refused: account $acct does not exist" >&2
    exit 4
  fi
done

run() {
  if [ "$apply" = 1 ]; then
    "$@"
  else
    printf 'DRY RUN:'
    printf ' %q' "$@"
    printf '\n'
  fi
}

put() { # put <mode> <src> <dst>: never overwrites
  if [ -e "$3" ] || [ -L "$3" ]; then
    echo "skip (exists): $3"
    return 0
  fi
  run install -o root -g root -m "$1" "$2" "$3"
}

run install -d -o root -g root -m 0755 /etc/cybersentinel /etc/cybersentinel/pins
for u in cybersentinel-forwarder.socket cybersentinel-forwarder.service \
         cybersentinel-phase-switch.socket cybersentinel-phase-switch.service \
         cybersentinel-creation-broker.socket cybersentinel-creation-broker.service \
         cybersentinel-reaper-backend.socket cybersentinel-reaper-broker.socket \
         cybersentinel-reaper.service; do
  put 0644 "$here/units/$u" "/etc/systemd/system/$u"
done
put 0755 "$here/cs-runc/cs-runc" /usr/local/sbin/cs-runc
# Start-up ordering: the reaper's runtime directory must exist before the rootless daemon starts.
put 0644 "$here/etc/cybersentinel-reaper-runtime.tmpfiles.conf" /etc/tmpfiles.d/cybersentinel-reaper-runtime.conf
run install -d -o root -g root -m 0755 /etc/systemd/system/user@999.service.d
put 0644 "$here/dropins/user@999.service.d/10-cybersentinel-reaper-dir.conf" /etc/systemd/system/user@999.service.d/10-cybersentinel-reaper-dir.conf
# The reviewed tool profile (copied only; loading it is a separate, deliberate step).
put 0644 "$here/../../execution/policies/apparmor/cs-tool-v1" /etc/apparmor.d/cs-tool-v1
put 0644 "$here/etc/forwarder.json.example" /etc/cybersentinel/forwarder.json.example
put 0644 "$here/etc/phase-switch.json.example" /etc/cybersentinel/phase-switch.json.example
put 0644 "$here/etc/creation-broker.json.example" /etc/cybersentinel/creation-broker.json.example
put 0644 "$here/etc/reaper.json.example" /etc/cybersentinel/reaper.json.example
put 0644 "$here/etc/apparmor-profiles.list.example" /etc/cybersentinel/apparmor-profiles.list.example

cat <<'MSG'
Next, by hand (see deploy/lab/README.md): fill in the real configs from the examples, generate and
pin keys with cybersentinel-keys, register cs-runc in the rootless daemon.json, load the profile
(apparmor_parser -r /etc/apparmor.d/cs-tool-v1), run systemd-tmpfiles --create
/etc/tmpfiles.d/cybersentinel-reaper-runtime.conf, then systemctl daemon-reload and enable the
sockets. If the rootless daemon is already running, restart it after the directory exists. Nothing
was enabled, loaded or started by this script.
MSG
