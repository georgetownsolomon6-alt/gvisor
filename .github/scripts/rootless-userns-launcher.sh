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

helper="$1"
user="$(id -un)"
uid="$(id -u)"
gid="$(id -g)"
subuid="$(awk -F: -v user="$user" '$1 == user { print $2; exit }' /etc/subuid)"
subgid="$(awk -F: -v user="$user" '$1 == user { print $2; exit }' /etc/subgid)"

if [[ -z "$subuid" || -z "$subgid" ]]; then
  echo "Missing subordinate UID/GID range for $user." >&2
  exit 1
fi

sync_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/gvisor-userns-map.XXXXXX")"
chmod 0777 "$sync_dir"
pid_file="$sync_dir/pid"
continue_file="$sync_dir/continue"

# Keep the parent in the initial user namespace so it can install the child
# mapping with newuidmap/newgidmap while the child waits.
unshare --user --fork /usr/bin/bash -c '
  set -euo pipefail
  pid_file="$1"
  continue_file="$2"
  helper="$3"
  printf "%s\\n" "$BASHPID" > "$pid_file"
  while [[ ! -e "$continue_file" ]]; do
    /bin/sleep 0.01
  done
  exec /usr/bin/unshare --cgroup --mount /usr/bin/bash "$helper"
' _ "$pid_file" "$continue_file" "$helper" &
unshare_parent_pid=$!

cleanup() {
  rm -rf "$sync_dir"
}
trap cleanup EXIT

for _ in $(seq 1 500); do
  [[ -s "$pid_file" ]] && break
  /bin/sleep 0.01
done
if [[ ! -s "$pid_file" ]]; then
  echo "User-namespace child did not publish its PID." >&2
  kill "$unshare_parent_pid" 2>/dev/null || true
  wait "$unshare_parent_pid" 2>/dev/null || true
  exit 1
fi

child_pid="$(cat "$pid_file")"
echo "Installing user namespace mappings for PID $child_pid:"
echo "0 $uid 1; 1 $subuid 65535"
echo "0 $gid 1; 1 $subgid 65535"

printf 'deny' > "/proc/$child_pid/setgroups"
newuidmap "$child_pid" 0 "$uid" 1 1 "$subuid" 65535
newgidmap "$child_pid" 0 "$gid" 1 1 "$subgid" 65535
touch "$continue_file"

wait "$unshare_parent_pid"
