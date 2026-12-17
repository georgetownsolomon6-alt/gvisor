// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cgroup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	systemdDbus "github.com/coreos/go-systemd/v22/dbus"
)

// TestSystemdMemorySwapMaxIntegration exercises the real systemd D-Bus
// property update and verifies that systemd applies it to the kernel cgroup.
// It is opt-in because most unit-test environments do not run systemd as PID 1.
// CI enables it explicitly on a privileged host.
func TestSystemdMemorySwapMaxIntegration(t *testing.T) {
	if os.Getenv("GVISOR_TEST_SYSTEMD_CGROUP") != "1" {
		t.Skip("set GVISOR_TEST_SYSTEMD_CGROUP=1 to run the live systemd test")
	}
	if os.Geteuid() != 0 {
		t.Fatal("live systemd cgroup test must run as root")
	}
	if !IsOnlyV2() {
		t.Fatal("live systemd cgroup test requires cgroup v2")
	}
	if !isRunningSystemd() {
		t.Fatal("systemd is not running on the host")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := systemdDbus.NewWithContext(ctx)
	if err != nil {
		t.Fatalf("connecting to systemd D-Bus: %v", err)
	}
	defer conn.Close()
	version, err := systemdVersion(conn)
	if err != nil {
		t.Fatalf("reading systemd version: %v", err)
	}
	if version < 244 {
		t.Fatalf("systemd version %d is below the supported minimum 244", version)
	}

	parent := "system.slice"
	parentPath := filepath.Join(cgroupRoot(), expandSlice(parent))
	subtreeControl, err := os.ReadFile(filepath.Join(parentPath, "cgroup.subtree_control"))
	if err != nil {
		t.Fatalf("reading system.slice cgroup.subtree_control: %v", err)
	}
	if !strings.Contains(" "+string(subtreeControl)+" ", " memory ") {
		t.Fatalf("memory controller is not enabled below %s: %q", parent, subtreeControl)
	}

	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting scope member: %v", err)
	}

	scopePrefix := "gvisor-noswap-integration"
	scopeID := strconv.Itoa(os.Getpid())
	cg := &cgroupSystemd{
		Name:        scopeID,
		Parent:      parent,
		ScopePrefix: scopePrefix,
		cgroupV2: cgroupV2{
			Mountpoint: cgroupRoot(),
			Path:       filepath.Join(expandSlice(parent), scopePrefix+"-"+scopeID+".scope"),
		},
	}
	unitName := cg.unitName()
	started := false
	defer func() {
		if started {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer stopCancel()
			status := make(chan string, 1)
			if _, err := conn.StopUnitContext(stopCtx, unitName, "replace", status); err != nil {
				t.Errorf("stopping transient systemd scope %q: %v", unitName, err)
			} else {
				select {
				case result := <-status:
					if result != "done" {
						t.Errorf("stopping transient systemd scope %q returned %q, want done", unitName, result)
					}
				case <-stopCtx.Done():
					t.Errorf("timed out waiting for systemd to stop scope %q", unitName)
				}
			}
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	props := []systemdDbus.Property{
		systemdDbus.PropSlice(parent),
		systemdDbus.PropDescription("gVisor NoSwap MemorySwapMax integration test"),
		systemdDbus.PropPids(uint32(cmd.Process.Pid)),
		newProp("MemoryAccounting", true),
		newProp("Delegate", true),
	}
	status := make(chan string, 1)
	if _, err := conn.StartTransientUnitContext(ctx, unitName, "replace", props, status); err != nil {
		t.Fatalf("starting transient systemd scope %q: %v", unitName, err)
	}
	select {
	case result := <-status:
		if result != "done" {
			t.Fatalf("starting transient systemd scope %q returned %q, want done", unitName, result)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for systemd to start scope %q", unitName)
	}
	started = true

	swapPath := filepath.Join(cg.MakePath(""), memorySwapMaxCgroup)
	for _, tc := range []struct {
		value int64
		want  string
	}{
		{value: 0, want: "0"},
		{value: 4 << 20, want: "4194304"},
		{value: -1, want: "max"},
	} {
		if err := cg.SetMemorySwapMax(tc.value); err != nil {
			t.Fatalf("SetMemorySwapMax(%d): %v", tc.value, err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			got, readErr := os.ReadFile(swapPath)
			if readErr == nil && strings.TrimSpace(string(got)) == tc.want {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("memory.swap.max after SetMemorySwapMax(%d) = %q (read error %v), want %q; systemd version %d; scope %q",
					tc.value, got, readErr, tc.want, version, unitName)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	t.Logf("systemd %d applied MemorySwapMax updates to %s", version, swapPath)
}
