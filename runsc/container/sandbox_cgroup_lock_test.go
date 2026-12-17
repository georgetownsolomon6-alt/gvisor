// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package container

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/runsc/config"
)

func TestSandboxCgroupResourceLockSerializesProcesses(t *testing.T) {
	const (
		helperEnv = "GVISOR_SANDBOX_CGROUP_LOCK_HELPER"
		rootEnv   = "GVISOR_SANDBOX_CGROUP_LOCK_ROOT"
	)
	if os.Getenv(helperEnv) == "1" {
		fmt.Fprintln(os.Stdout, "attempting")
		unlock, err := lockSandboxCgroupResources(os.Getenv(rootEnv), "shared-sandbox")
		if err != nil {
			t.Fatalf("lockSandboxCgroupResources(): %v", err)
		}
		fmt.Fprintln(os.Stdout, "locked")
		scanner := bufio.NewScanner(os.Stdin)
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				t.Fatalf("reading release signal: %v", err)
			}
			t.Fatal("stdin closed before release signal")
		}
		if scanner.Text() != "release" {
			t.Fatalf("unexpected release signal %q", scanner.Text())
		}
		if err := unlock(); err != nil {
			t.Fatalf("unlock(): %v", err)
		}
		return
	}

	rootDir := t.TempDir()
	parentUnlock, err := lockSandboxCgroupResources(rootDir, "shared-sandbox")
	if err != nil {
		t.Fatalf("parent lock: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSandboxCgroupResourceLockSerializesProcesses$")
	cmd.Env = append(os.Environ(), helperEnv+"=1", rootEnv+"="+rootDir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		parentUnlock()
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		parentUnlock()
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		parentUnlock()
		t.Fatalf("start helper: %v", err)
	}

	reader := bufio.NewReader(stdout)
	type readResult struct {
		line string
		err  error
	}
	firstLine := make(chan readResult, 1)
	go func() {
		line, err := reader.ReadString('\n')
		firstLine <- readResult{line: line, err: err}
	}()
	select {
	case got := <-firstLine:
		if got.err != nil || got.line != "attempting\n" {
			parentUnlock()
			cmd.Process.Kill()
			cmd.Wait()
			t.Fatalf("helper first output=%q err=%v stderr=%s", got.line, got.err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		parentUnlock()
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatal("helper did not start")
	}

	lockedLine := make(chan readResult, 1)
	go func() {
		line, err := reader.ReadString('\n')
		lockedLine <- readResult{line: line, err: err}
	}()
	select {
	case got := <-lockedLine:
		parentUnlock()
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatalf("child crossed lock before release: line=%q err=%v", got.line, got.err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := parentUnlock(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatalf("release parent lock: %v", err)
	}
	select {
	case got := <-lockedLine:
		if got.err != nil || got.line != "locked\n" {
			cmd.Process.Kill()
			cmd.Wait()
			t.Fatalf("child lock output=%q err=%v stderr=%s", got.line, got.err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatal("child did not acquire lock after parent release")
	}
	if _, err := fmt.Fprintln(stdin, "release"); err != nil {
		cmd.Process.Kill()
		t.Fatalf("send release: %v", err)
	}
	stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper process: %v stderr=%s", err, stderr.String())
	}
}

func TestSandboxCgroupResourcePendingMarker(t *testing.T) {
	rootDir := t.TempDir()
	const sandboxID = "pending-marker-sandbox"
	unlock, err := lockSandboxCgroupResources(rootDir, sandboxID)
	if err != nil {
		t.Fatalf("lockSandboxCgroupResources(): %v", err)
	}
	defer func() {
		if err := unlock(); err != nil {
			t.Errorf("unlock(): %v", err)
		}
	}()

	marker := sandboxCgroupResourcesPendingPath(rootDir, sandboxID)
	if err := markSandboxCgroupResourcesPending(rootDir, sandboxID); err != nil {
		t.Fatalf("markSandboxCgroupResourcesPending(): %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("pending marker not durable: %v", err)
	}
	// Re-marking is idempotent while a prior operation remains pending.
	if err := markSandboxCgroupResourcesPending(rootDir, sandboxID); err != nil {
		t.Fatalf("second markSandboxCgroupResourcesPending(): %v", err)
	}
	if err := clearSandboxCgroupResourcesPending(rootDir, sandboxID); err != nil {
		t.Fatalf("clearSandboxCgroupResourcesPending(): %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("pending marker still exists, stat error = %v", err)
	}
}

func TestPreserveRootSandboxStateAfterStopError(t *testing.T) {
	stopErr := errors.New("sandbox stop failed")
	statusErr := errors.New("sandbox liveness could not be checked")

	for _, tc := range []struct {
		name        string
		isRunning   func() (bool, error)
		wantErr     bool
		wantMessage string
	}{
		{
			name: "running sandbox preserves root state",
			isRunning: func() (bool, error) {
				return true, nil
			},
			wantErr:     true,
			wantMessage: "sandbox remains running",
		},
		{
			name: "unknown sandbox state preserves root state",
			isRunning: func() (bool, error) {
				return false, statusErr
			},
			wantErr:     true,
			wantMessage: "cannot verify sandbox termination",
		},
		{
			name: "stopped sandbox allows cleanup",
			isRunning: func() (bool, error) {
				return false, nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := preserveRootSandboxStateAfterStopError(tc.isRunning, stopErr)
			if (got != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error=%t", got, tc.wantErr)
			}
			if got != nil {
				if !errors.Is(got, stopErr) {
					t.Errorf("error %v does not wrap stop error", got)
				}
				if !strings.Contains(got.Error(), tc.wantMessage) {
					t.Errorf("error = %q, want message containing %q", got, tc.wantMessage)
				}
			}
		})
	}
}

func TestSandboxCgroupMissingSwapControl(t *testing.T) {
	existingCgroup := t.TempDir()
	if unsupported, err := sandboxCgroupMissingSwapControl(existingCgroup, os.ErrNotExist); err != nil || !unsupported {
		t.Fatalf("existing cgroup with missing control: unsupported=%t err=%v, want true, nil", unsupported, err)
	}

	missingCgroup := filepath.Join(t.TempDir(), "removed-sandbox-cgroup")
	if unsupported, err := sandboxCgroupMissingSwapControl(missingCgroup, os.ErrNotExist); err == nil || unsupported {
		t.Fatalf("missing cgroup directory: unsupported=%t err=%v, want false and error", unsupported, err)
	}

	if unsupported, err := sandboxCgroupMissingSwapControl(existingCgroup, errors.New("permission denied")); err != nil || unsupported {
		t.Fatalf("non-ENOENT write error: unsupported=%t err=%v, want false, nil", unsupported, err)
	}
}

// TestStopRootSandboxBeforeDestroy verifies the stop-before-state-delete
// sequencing used by Container.Destroy. State deletion must not run while the
// sandbox is running or when its liveness cannot be established.
func TestStopRootSandboxBeforeDestroy(t *testing.T) {
	stopErr := errors.New("sandbox stop failed")
	statusErr := errors.New("sandbox liveness unavailable")

	for _, tc := range []struct {
		name          string
		isRunning     func() (bool, error)
		wantPreserve  bool
		wantDestroyed bool
	}{
		{
			name:         "running sandbox preserves state and pending marker",
			isRunning:    func() (bool, error) { return true, nil },
			wantPreserve: true,
		},
		{
			name:         "unknown sandbox state preserves state and pending marker",
			isRunning:    func() (bool, error) { return false, statusErr },
			wantPreserve: true,
		},
		{
			name:          "confirmed termination allows state cleanup",
			isRunning:     func() (bool, error) { return false, nil },
			wantDestroyed: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			const sandboxID = "root-sandbox"
			if err := markSandboxCgroupResourcesPending(rootDir, sandboxID); err != nil {
				t.Fatalf("mark pending: %v", err)
			}
			marker := sandboxCgroupResourcesPendingPath(rootDir, sandboxID)
			statePath := filepath.Join(rootDir, "root-state")
			if err := os.WriteFile(statePath, []byte("state"), 0600); err != nil {
				t.Fatalf("write root state: %v", err)
			}

			destroyCalls := 0
			stopGot, destroyGot, preserveGot := stopRootSandboxBeforeDestroy(
				func() error { return stopErr },
				tc.isRunning,
				func() error {
					destroyCalls++
					return os.Remove(statePath)
				},
			)
			if !errors.Is(stopGot, stopErr) {
				t.Errorf("stop error = %v, want %v", stopGot, stopErr)
			}
			if tc.wantPreserve {
				if preserveGot == nil {
					t.Fatal("preservation error = nil, want an error")
				}
				if destroyCalls != 0 {
					t.Fatalf("state destruction called %d times, want 0", destroyCalls)
				}
				if _, err := os.Stat(statePath); err != nil {
					t.Errorf("root state was not preserved: %v", err)
				}
				if _, err := os.Stat(marker); err != nil {
					t.Errorf("pending marker was not preserved: %v", err)
				}
				if destroyGot != nil {
					t.Errorf("state destruction error = %v, want nil", destroyGot)
				}
				return
			}
			if preserveGot != nil {
				t.Fatalf("preservation error = %v, want nil", preserveGot)
			}
			if !tc.wantDestroyed || destroyCalls != 1 {
				t.Fatalf("state destruction calls = %d, want 1", destroyCalls)
			}
			if _, err := os.Stat(statePath); !os.IsNotExist(err) {
				t.Errorf("root state still exists or stat failed unexpectedly: %v", err)
			}
		})
	}
}


func TestStartWithSandboxSwapLimit(t *testing.T) {
	startFailure := errors.New("workload startup failed")
	for _, tc := range []struct {
		name       string
		rootless   bool
		apply      bool
		applyErr   error
		startErr   error
		wantStart  bool
		wantErr    error
	}{
		{
			name:      "rootless permission error continues startup",
			rootless:  true,
			apply:     true,
			applyErr:  os.ErrPermission,
			wantStart: true,
		},
		{
			name:      "rootless read-only error continues startup",
			rootless:  true,
			apply:     true,
			applyErr:  unix.EROFS,
			wantStart: true,
		},
		{
			name:     "rootless unexpected error blocks startup",
			rootless: true,
			apply:    true,
			applyErr: errors.New("unexpected cgroup failure"),
			wantErr:  errors.New("configuring sandbox swap limit: unexpected cgroup failure"),
		},
		{
			name:     "rootful permission error blocks startup",
			apply:    true,
			applyErr: os.ErrPermission,
			wantErr:  errors.New("configuring sandbox swap limit: permission denied"),
		},
		{
			name:      "no sandbox swap update still starts workload",
			wantStart: true,
		},
		{
			name:      "startup error is preserved after tolerated rootless cgroup error",
			rootless:  true,
			apply:     true,
			applyErr:  os.ErrPermission,
			startErr:  startFailure,
			wantStart: true,
			wantErr:   startFailure,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &config.Config{Rootless: tc.rootless}
			started := false
			var applySwapLimit func() error
			if tc.apply {
				applySwapLimit = func() error { return tc.applyErr }
			}
			err := startWithSandboxSwapLimit(conf, applySwapLimit, func() error {
				started = true
				return tc.startErr
			})
			if started != tc.wantStart {
				t.Errorf("start callback called = %t, want %t", started, tc.wantStart)
			}
			if tc.wantErr == nil {
				if err != nil {
					t.Errorf("startWithSandboxSwapLimit() error = %v, want nil", err)
				}
			} else if err == nil || err.Error() != tc.wantErr.Error() {
				t.Errorf("startWithSandboxSwapLimit() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
