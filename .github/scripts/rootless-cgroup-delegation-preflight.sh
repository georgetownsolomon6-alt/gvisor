#!/usr/bin/env bash
# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

# This script runs inside a delegated cgroup and creates a cgroup namespace
# rooted at that delegation. The caller must place this process in the
# delegated cgroup before executing it.
mount --make-rprivate /
cgroup_root="$(mktemp -d /tmp/gvisor-cgroup2.XXXXXX)"
mount -t cgroup2 -o nsdelegate cgroup2 "${cgroup_root}"

echo "=== Delegated cgroup namespace ==="
id
awk '/^CapEff:/ { print "Effective capabilities: " $2 }' /proc/self/status
cat /proc/self/cgroup
findmnt -no FSTYPE,FSROOT,TARGET,OPTIONS "${cgroup_root}"
cat "${cgroup_root}/cgroup.controllers"

# The delegated root must have no internal processes before it can
# distribute domain controllers. Move every process from this systemd service
# into a child cgroup, not just the helper shell.
mkdir "${cgroup_root}/runner"
mapfile -t root_pids < "${cgroup_root}/cgroup.procs"
echo "Moving delegated service processes into runner child: ${root_pids[*]}"
for pid in "${root_pids[@]}"; do
  if [[ -e "/proc/${pid}" ]]; then
    printf '%s\n' "${pid}" > "${cgroup_root}/runner/cgroup.procs"
  fi
done
if [[ -s "${cgroup_root}/cgroup.procs" ]]; then
  echo "Delegated cgroup root still contains processes:" >&2
  cat "${cgroup_root}/cgroup.procs" >&2
  exit 1
fi

# Leave cpuset.cpus and cpuset.mems empty so child groups inherit the
# effective masks. The runtime has no explicit cpuset request in this test.
controllers="$(cat "${cgroup_root}/cgroup.controllers")"
for controller in ${controllers}; do
  echo "Enabling delegated controller: ${controller}"
  printf '+%s\n' "${controller}" > "${cgroup_root}/cgroup.subtree_control"
done

# Give a nonzero mapped UID ownership of the delegated root, then verify
# that the rootless runtime identity can create a sandbox cgroup.
chown 1:1 "${cgroup_root}"
# The GID-map setup requires /proc/<pid>/setgroups=deny. Preserve the
# inherited supplementary groups with --keep-groups: --clear-groups invokes
# setgroups(2), which the kernel denies. The primary GID can still be mapped.
setpriv --reuid=1 --regid=1 --keep-groups /usr/bin/bash -euo pipefail -c '
  set -euo pipefail
  echo "=== Non-root identity inside user namespace ==="
  id
  test "$(id -u)" = "1"
  test "$(id -g)" = "1"
  mkdir "$1/sandbox"
  test -e "$1/sandbox/memory.swap.max"
  echo "PASS: nonzero UID created sandbox cgroup and sees memory.swap.max."
' _ "${cgroup_root}"
printf 'DELEGATED_CGROUP_PARENT=%s\n' "$(cat /proc/self/cgroup)"
printf 'SANDBOX_SWAP_CONTROL=%s\n' "${cgroup_root}/sandbox/memory.swap.max"

# Exercise this delegation contract on every branch update touching this script.
