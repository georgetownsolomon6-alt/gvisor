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
cat /proc/self/cgroup
findmnt -no FSTYPE,FSROOT,TARGET,OPTIONS "${cgroup_root}"
cat "${cgroup_root}/cgroup.controllers"

# The delegated root must be empty before it can distribute domain controllers.
mkdir "${cgroup_root}/runner"
echo "$$" > "${cgroup_root}/runner/cgroup.procs"

# cpuset delegation requires the parent masks to be initialized before
# enabling the controller. Copy the effective CPU and memory-node masks.
if [[ -e "${cgroup_root}/cpuset.cpus" ]]; then
  cpus="$(cat "${cgroup_root}/cpuset.cpus.effective")"
  mems="$(cat "${cgroup_root}/cpuset.mems.effective")"
  echo "Delegated cpuset CPUs: ${cpus}; memory nodes: ${mems}"
  [[ -z "${cpus}" ]] || printf '%s\n' "${cpus}" > "${cgroup_root}/cpuset.cpus"
  [[ -z "${mems}" ]] || printf '%s\n' "${mems}" > "${cgroup_root}/cpuset.mems"
fi

controllers="$(cat "${cgroup_root}/cgroup.controllers")"
for controller in ${controllers}; do
  echo "Enabling delegated controller: ${controller}"
  printf '+%s\n' "${controller}" > "${cgroup_root}/cgroup.subtree_control"
done

# This is the same sibling layout runsc uses when its CgroupsPath is relative
# to the current cgroup namespace root.
mkdir "${cgroup_root}/sandbox"
test -e "${cgroup_root}/sandbox/memory.swap.max"
printf 'DELEGATED_CGROUP_PARENT=%s\n' "$(cat /proc/self/cgroup)"
printf 'SANDBOX_SWAP_CONTROL=%s\n' "${cgroup_root}/sandbox/memory.swap.max"
