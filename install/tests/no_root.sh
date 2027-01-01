#!/usr/bin/env bash
# install/tests/no_root.sh: the install script on systems as they come, in containers, as a user who is
# nobody there: no root, no sudo, no capability, and a disk that is read-only but for the home folder.
# So a script that wrote anywhere else would fail, whatever it wrote.
#
# With BMA_TEST_HELPER the program is the real one, which then also has to run on each system.
set -euo pipefail
# shellcheck source=install/tests/lib.sh
. "$(dirname "$0")/lib.sh"

# build <name> <image> <command that adds what the image has not>. The person is a user of the system:
# ssh-keygen does nothing for a number without a name.
build() {
  docker build -q -t "bma-install-test-$1" - >/dev/null <<DOCKER
FROM $2
RUN $3
RUN grep -q ':1000:1000:' /etc/passwd || echo 'person:x:1000:1000::/home/person:/bin/sh' >>/etc/passwd
DOCKER
}

# Runs shell code $2 as the person, on system $1. The container shares this machine's network, where
# the release is served.
on() {
  docker run --rm --network host --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges \
    --read-only --tmpfs /home/person:uid=1000,gid=1000,exec -e HOME=/home/person -w /home/person \
    -v "$site/helper-stable:/release:ro" "bma-install-test-$1" sh -c "$2" 2>&1 </dev/null
}

# The service is left out: a container has no service manager.
after='set -e
BMA_NO_SERVICE=1 sh /release/install.sh
ls -A .
ls -A .local/bin
.local/bin/bma version'
# A container has no keystore, and the self-test says so: it fails, and the rest of it has to hold.
tests=''
if [ -n "${BMA_TEST_HELPER:-}" ]; then
  after+='
.local/bin/buffmyagent self-test --without-daemon || true'
  tests='ok    seal and open a canary'
fi

installs() {
  local said
  if said="$(on "$1" "$after")" &&
    [[ "$said" == *$'\n.local\nbma\nbuffmyagent\nbuffmyagent '"$version"*"$tests"* ]]; then
    pass "$2"
  else
    fault "$2" "$said"
  fi
}

refuses() {
  local said
  if said="$(on "$1" 'sh /release/install.sh')"; then
    fault "$2: it was installed" "$said"
  elif [[ "$said" != *'no tool that can check'* ]]; then
    fault "$2: refused for another reason" "$said"
  elif [ -n "$(on "$1" 'sh /release/install.sh 2>/dev/null; ls -A .')" ]; then
    fault "$2: something was written"
  else
    pass "$2"
  fi
}

serve
publish
chmod -R a+rX "$site/helper-stable"
build debian debian:12-slim 'apt-get update -q && apt-get install -yq curl'
installs debian 'Debian 12 with curl, which brings OpenSSL 3'
build ubuntu ubuntu:24.04 'apt-get update -q && apt-get install -yq curl openssh-client'
installs ubuntu 'Ubuntu 24.04 with curl and openssh-client'
build old ubuntu:20.04 'apt-get update -q && apt-get install -yq curl openssh-client'
installs old 'Ubuntu 20.04, whose OpenSSL is too old and whose ssh-keygen is not'
build fedora fedora:43 'dnf install -yq openssh'
installs fedora 'Fedora 43 with openssh'
build alpine alpine:3.22 'apk add -q openssh-keygen'
installs alpine 'Alpine 3.22 with openssh-keygen, and the wget of BusyBox'

build bare-fedora fedora:43 true
refuses bare-fedora 'Fedora 43 with neither tool'
build bare-alpine alpine:3.22 true
refuses bare-alpine 'Alpine 3.22 with neither tool'
build bare-ubuntu ubuntu:20.04 'apt-get update -q && apt-get install -yq curl'
refuses bare-ubuntu 'Ubuntu 20.04 with curl: its OpenSSL is too old'

verdict
