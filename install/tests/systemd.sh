#!/usr/bin/env bash
# install/tests/systemd.sh: the service under a real systemd, in a container that boots one, with the
# real helper: BMA_TEST_HELPER is its path. The install script sets it up; then it is started, killed,
# stopped, and the machine is started again with nobody signed in.
#
# The one org is an empty folder: the helper runs, and has nothing it could connect to.
#
# The container is not a privileged one: in that, systemd would set the kernel of the machine under it.
# It may mount, which systemd needs, and /proc/sys and /sys stay read-only.
#
# shellcheck disable=SC2016 # what is in single quotes is for the shell in the container
set -euo pipefail
# shellcheck source=install/tests/lib.sh
. "$(dirname "$0")/lib.sh"
[ -n "${BMA_TEST_HELPER:-}" ] || {
  echo 'BMA_TEST_HELPER names no helper' >&2
  exit 2
}

machine="bma-install-test-systemd-$$"
stop_machine() {
  docker rm -f "$machine" >/dev/null 2>&1 || true
  cleanup
}
trap stop_machine EXIT

docker build -q -t bma-install-test-systemd - >/dev/null <<'DOCKER'
FROM debian:12-slim
RUN apt-get update -q && apt-get install -yq curl systemd systemd-sysv dbus-user-session libpam-systemd
RUN useradd -m -u 1000 person && mkdir -p /var/lib/systemd/linger && touch /var/lib/systemd/linger/person
# The container's own cgroups, and no others, are what is made writable here.
CMD ["sh", "-c", "mount -o remount,rw /sys/fs/cgroup && exec /sbin/init"]
DOCKER

# Shell code $1 as the person, in a session like theirs.
as_person() {
  docker exec -u person -w /home/person -e HOME=/home/person -e XDG_RUNTIME_DIR=/run/user/1000 \
    -e PATH=/home/person/.local/bin:/usr/bin:/bin "$machine" sh -c "$1" 2>&1 </dev/null
}

# The person's own systemd is up a moment after the machine is.
booted() {
  for _ in $(seq 100); do
    if as_person 'systemctl --user is-active default.target' >/dev/null; then return; fi
    sleep 0.2
  done
  echo 'the machine did not start' >&2
  exit 1
}

# state <property>...: what systemd says of the service, sorted, as its own order is not the same in
# every version.
state() {
  local property names=''
  for property in "$@"; do names+=" -p $property"; done
  echo "systemctl --user show$names buffmyagent | sort"
}

# expect <what> <shell code> <words in what it says>
expect() {
  local said
  said="$(as_person "$2" || true)"
  if [[ "$said" == *"$3"* ]]; then pass "$1"; else fault "$1" "$said"; fi
}

# Runs shell code $2 until it says $3, for ten seconds.
within() {
  local said=''
  for _ in $(seq 50); do
    said="$(as_person "$2" || true)"
    if [[ "$said" == *"$3"* ]]; then
      pass "$1"
      return
    fi
    sleep 0.2
  done
  fault "$1" "$said"
}

serve
publish
chmod -R a+rX "$site/helper-stable"
docker run -d --name "$machine" --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
  --security-opt seccomp=unconfined --cgroupns private --network host --tmpfs /run --tmpfs /tmp \
  -v "$site/helper-stable:/release:ro" bma-install-test-systemd >/dev/null
booted

expect 'the script installs the program and the service' 'sh /release/install.sh' 'The service is installed'
expect 'nothing is enrolled, so nothing runs' 'buffmyagent service status' 'does not run'
as_person 'install -d -m 700 .config/buffmyagent .config/buffmyagent/enrolments .config/buffmyagent/enrolments/acme' >/dev/null
expect 'it starts' 'buffmyagent service start' 'The helper runs.'
expect 'and runs as the person, from their own unit' "$(state FragmentPath ActiveState)" \
  $'ActiveState=active\nFragmentPath=/home/person/.config/systemd/user/buffmyagent.service'
pid="$(as_person 'systemctl --user show -p MainPID --value buffmyagent')"
as_person "kill -9 $pid" >/dev/null
within 'killed, it is started again' "$(state NRestarts ActiveState)" $'ActiveState=active\nNRestarts=1'
expect 'told to stop, it stops' "buffmyagent service stop && $(state ActiveState Result)" \
  $'ActiveState=inactive\nResult=success'
sleep 6
expect 'and stays down' 'buffmyagent service status' 'does not run'

docker restart "$machine" >/dev/null
booted
within 'after a restart it runs, with nobody signed in' 'buffmyagent service status' 'and the helper runs'
as_person 'rm -r .config/buffmyagent/enrolments/acme && systemctl --user restart buffmyagent' >/dev/null
within 'with nothing enrolled any more it ends, and is not started again' \
  "$(state ActiveState Result NRestarts)" $'ActiveState=inactive\nNRestarts=0\nResult=success'

# A path with all that means something to systemd or to a shell.
odd='it'"'"'s 50%h "$HOME" a\b'
docker exec -i -u person -w /home/person "$machine" sh <<SH
mkdir -p "\$(cat <<'ODD'
$odd
ODD
)" .config/buffmyagent/enrolments/acme
chmod -R go= .config/buffmyagent
cp .local/bin/buffmyagent it*/
SH
# The one folder of that name: whatever is in it, this shell does not read it.
there='./it*/buffmyagent'
expect 'set up from a folder with an odd name' "$there service install" 'The service is installed'
expect 'it starts from there' "$there service start" 'The helper runs.'
expect 'and it is that program' \
  'tr "\0" " " <"/proc/$(systemctl --user show -p MainPID --value buffmyagent)/cmdline"' \
  "/home/person/$odd/buffmyagent run --service"
as_person "$there service uninstall && rm -r it*/ && .local/bin/buffmyagent service install" >/dev/null

# A disk that is full, for the folder of the definition alone.
as_person 'cp -r .config/systemd/user kept' >/dev/null
docker exec "$machine" mount -t tmpfs -o size=16k,mode=700,uid=1000,gid=1000 tmpfs /home/person/.config/systemd/user
as_person 'cp -r kept/. .config/systemd/user/; dd if=/dev/zero of=.config/systemd/user/full bs=4k 2>/dev/null' >/dev/null || true
expect 'on a full disk the service is not set up again' 'LANG=other buffmyagent service install' 'could not be written'
expect 'and stays as it was' 'cmp kept/buffmyagent.service .config/systemd/user/buffmyagent.service && ls .config/systemd/user | tr "\n" " "' \
  'buffmyagent.service default.target.wants full '
docker exec "$machine" umount /home/person/.config/systemd/user
as_person 'rm -r kept' >/dev/null

# This machine has no keystore. Keys that may be in one are not given up, and what says where the
# folders are stays until they are gone.
expect 'with keys out of reach it is not removed' 'buffmyagent uninstall --yes' 'the keystore cannot be reached'
expect 'and the service is still there' 'ls .config/systemd/user' 'buffmyagent.service'
as_person 'rm -r .config/buffmyagent/enrolments/acme' >/dev/null
# The sign-in of `buffmyagent mcp` would be in the keystore too.
expect 'it is removed' 'buffmyagent uninstall --yes' 'the keystore did not answer'
expect 'and nothing of it is left' \
  'echo start; find .local .config ! -type d 2>/dev/null; find . -name "*buffmyagent*"; echo end' $'start\nend'
verdict
