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
mkdir -p /sys/fs/cgroup
if mountpoint -q /sys/fs/cgroup; then
  umount /sys/fs/cgroup
fi
mount -t cgroup2 -o nsdelegate cgroup2 /sys/fs/cgroup

echo "=== Delegated cgroup namespace ==="
cat /proc/self/cgroup
findmnt -no FSTYPE,FSROOT,TARGET,OPTIONS /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers

# The delegated root must be empty before it can distribute domain controllers.
mkdir /sys/fs/cgroup/runner
echo "$$" > /sys/fs/cgroup/runner/cgroup.procs

controllers="$(cat /sys/fs/cgroup/cgroup.controllers)"
enable=""
for controller in ${controllers}; do
  enable="${enable}+${controller} "
done
printf '%s\n' "${enable}" > /sys/fs/cgroup/cgroup.subtree_control

# This is the same sibling layout runsc uses when its CgroupsPath is relative
# to the current cgroup namespace root.
mkdir /sys/fs/cgroup/sandbox
test -e /sys/fs/cgroup/sandbox/memory.swap.max
printf 'DELEGATED_CGROUP_PARENT=%s\n' "$(cat /proc/self/cgroup)"
printf 'SANDBOX_SWAP_CONTROL=%s\n' "/sys/fs/cgroup/sandbox/memory.swap.max"
