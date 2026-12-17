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
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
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
