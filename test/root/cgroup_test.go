// Copyright 2018 The gVisor Authors.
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

package root

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/docker/docker/api/types/container"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/dockerutil"
	"gvisor.dev/gvisor/pkg/test/sandboxposture"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	runsccontainer "gvisor.dev/gvisor/runsc/container"
	"gvisor.dev/gvisor/runsc/sandbox"
)

// procPath returns a path in procfs. This is usually just `/proc + path components`, but may be
// different if HOST_PROCFS_MOUNTPOINT is set.
func procPath(components ...string) string {
	return filepath.Join(append([]string{"/proc"}, components...)...)
}

// cgroupPath returns a path in cgroupfs. This is usually just `/sys/fs/cgroup + path components`,
// but may be different if HOST_CGROUPFS_MOUNTPOINT is set.
func cgroupPath(components ...string) string {
	return filepath.Join(append([]string{"/sys/fs/cgroup"}, components...)...)
}

func verifyPid(pid int, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var gots []int
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		got, err := strconv.Atoi(scanner.Text())
		if err != nil {
			return err
		}
		if got == pid {
			return nil
		}
		gots = append(gots, got)
	}
	if scanner.Err() != nil {
		return scanner.Err()
	}
	wholeContents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("got: %v, want: %d (and cannot read %s: %v)", gots, pid, path, err)
	}
	return fmt.Errorf("got: %v, want: %d; contents of %s:\n\n%s", gots, pid, path, string(wholeContents))
}

func TestMemCgroup(t *testing.T) {
	ctx := context.Background()
	d := dockerutil.MakeContainer(ctx, t)
	defer d.CleanUp(ctx)

	// Start a new container and allocate the specified about of memory.
	allocMemSize := 128 << 20
	allocMemLimit := 2 * allocMemSize

	if err := d.Spawn(ctx, dockerutil.RunOpts{
		Image:  "basic/ubuntu",
		Memory: allocMemLimit, // Must be in bytes.
	}, "python3", "-c", fmt.Sprintf("import time; s = 'a' * %d; time.sleep(100)", allocMemSize)); err != nil {
		t.Fatalf("docker run failed: %v", err)
	}

	// Extract the ID to lookup the cgroup.
	gid := d.ID()
	t.Logf("cgroup ID: %s", gid)

	useSystemd, err := dockerutil.UsingSystemdCgroup()
	if err != nil {
		t.Fatalf("docker run failed: %v", err)
	}
	parent := "system.slice"
	if cgroup.IsOnlyV2() && !useSystemd {
		parent, err = dockerutil.CgroupfsParent()
		if err != nil {
			t.Fatalf("Docker cgroup parent: %v", err)
		}
	}
	// Wait when the container will allocate memory.
	memUsage := 0
	start := time.Now()
	for time.Since(start) < 30*time.Second {
		// Sleep for a brief period of time after spawning the
		// container (so that Docker can create the cgroup etc.
		// or after looping below (so the application can start).
		time.Sleep(100 * time.Millisecond)

		// Read the cgroup memory limit.
		path := cgroupPath("memory/docker", gid, "memory.limit_in_bytes")
		if cgroup.IsOnlyV2() {
			path = cgroupPath(parent, gid, "memory.max")
			if useSystemd {
				path = cgroupPath("system.slice/docker-"+gid+".scope", "memory.max")
			}
		}
		// Read the cgroup memory limit.
		outRaw, err := os.ReadFile(path)
		if err != nil {
			// It's possible that the container does not exist yet.
			continue
		}
		out := strings.TrimSpace(string(outRaw))
		memLimit, err := strconv.Atoi(out)
		if err != nil {
			t.Fatalf("Atoi(%v): %v", out, err)
		}
		if memLimit != allocMemLimit {
			// The group may not have had the correct limit set yet.
			continue
		}

		path = cgroupPath("memory/docker", gid, "memory.max_usage_in_bytes")
		if cgroup.IsOnlyV2() {
			// v2 does not have max_usage_in_bytes equivalent, so memory.current is the
			// next best thing that we can use
			path = cgroupPath(parent, gid, "memory.current")
			if useSystemd {
				path = cgroupPath("system.slice/docker-"+gid+".scope", "memory.current")
			}
		}
		// Read the cgroup memory usage.
		outRaw, err = os.ReadFile(path)
		if err != nil {
			t.Fatalf("error reading usage: %v", err)
		}
		out = strings.TrimSpace(string(outRaw))
		memUsage, err = strconv.Atoi(out)
		if err != nil {
			t.Fatalf("Atoi(%v): %v", out, err)
		}
		t.Logf("read usage: %v, wanted: %v", memUsage, allocMemSize)

		// Are we done?
		if memUsage >= allocMemSize {
			return
		}
	}

	t.Fatalf("%vMB is less than %vMB", memUsage>>20, allocMemSize>>20)
}

// TestCgroup sets cgroup options and checks that cgroup was properly configured.
func TestCgroupV1(t *testing.T) {
	if cgroup.IsOnlyV2() {
		t.Skip("skipping cgroupv1 attribute testing in cgroupv2 setup")
	}
	ctx := context.Background()
	d := dockerutil.MakeContainer(ctx, t)
	defer d.CleanUp(ctx)

	const memoryReservation = 500 << 20
	const softLimitFile = "memory.soft_limit_in_bytes"
	// Linux a3417097f made soft-limit writes inert and reads return the
	// maximum. Compare runsc with a native write on this host.
	// https://github.com/torvalds/linux/commit/a3417097f
	probe, err := os.MkdirTemp(cgroupPath("memory"), "gvisor-soft-limit-")
	if err != nil {
		t.Fatalf("create native memory cgroup: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(probe); err != nil {
			t.Errorf("remove native memory cgroup: %v", err)
		}
	})
	probeFile := filepath.Join(probe, softLimitFile)
	requested := strconv.Itoa(memoryReservation)
	if err := os.WriteFile(probeFile, []byte(requested), 0); err != nil {
		t.Fatalf("set native memory reservation: %v", err)
	}
	readback, err := os.ReadFile(probeFile)
	if err != nil {
		t.Fatalf("read native memory reservation: %v", err)
	}
	wantReservation := strings.TrimSpace(string(readback))
	t.Logf("native memory reservation after writing %s: %s", requested, wantReservation)

	// This is not a comprehensive list of attributes.
	//
	// Note that we are specifically missing cpusets, which fail if specified.
	// In any case, it's unclear if cpusets can be reliably tested here: these
	// are often run on a single core virtual machine, and there is only a single
	// CPU available in our current set, and every container's set.
	attrs := []struct {
		field          string
		value          int64
		ctrl           string
		file           string
		want           string
		skipIfNotFound bool
	}{
		{
			field: "cpu-shares",
			value: 1000,
			ctrl:  "cpu",
			file:  "cpu.shares",
			want:  "1000",
		},
		{
			field: "cpu-period",
			value: 2000,
			ctrl:  "cpu",
			file:  "cpu.cfs_period_us",
			want:  "2000",
		},
		{
			field: "cpu-quota",
			value: 3000,
			ctrl:  "cpu",
			file:  "cpu.cfs_quota_us",
			want:  "3000",
		},
		{
			field: "memory",
			value: 1 << 30,
			ctrl:  "memory",
			file:  "memory.limit_in_bytes",
			want:  "1073741824",
		},
		{
			field: "memory-reservation",
			value: memoryReservation,
			ctrl:  "memory",
			file:  softLimitFile,
			want:  wantReservation,
		},
		{
			field:          "memory-swap",
			value:          2 << 30,
			ctrl:           "memory",
			file:           "memory.memsw.limit_in_bytes",
			want:           "2147483648",
			skipIfNotFound: true, // swap may be disabled on the machine.
		},
		{
			field: "memory-swappiness",
			value: 5,
			ctrl:  "memory",
			file:  "memory.swappiness",
			want:  "5",
		},
		{
			field:          "blkio-weight",
			value:          750,
			ctrl:           "blkio",
			file:           "blkio.weight",
			want:           "750",
			skipIfNotFound: true, // blkio groups may not be available.
		},
		{
			field: "pids-limit",
			value: 1000,
			ctrl:  "pids",
			file:  "pids.max",
			want:  "1000",
		},
	}

	// Make configs.
	conf, hostconf, _, err := d.ConfigsFrom(ctx, dockerutil.RunOpts{
		Image: "basic/alpine",
	}, "sleep", "10000")
	if err != nil {
		t.Fatalf("Cannot get container config: %v", err)
	}

	// Add Cgroup arguments to configs.
	for _, attr := range attrs {
		switch attr.field {
		case "cpu-shares":
			hostconf.Resources.CPUShares = attr.value
		case "cpu-period":
			hostconf.Resources.CPUPeriod = attr.value
		case "cpu-quota":
			hostconf.Resources.CPUQuota = attr.value
		case "memory":
			hostconf.Resources.Memory = attr.value
		case "memory-reservation":
			hostconf.Resources.MemoryReservation = attr.value
		case "memory-swap":
			hostconf.Resources.MemorySwap = attr.value
		case "memory-swappiness":
			val := attr.value
			hostconf.Resources.MemorySwappiness = &val
		case "blkio-weight":
			hostconf.Resources.BlkioWeight = uint16(attr.value)
		case "pids-limit":
			val := attr.value
			hostconf.Resources.PidsLimit = &val
		}
	}

	// Create container.
	if err := d.CreateFrom(ctx, "basic/alpine", conf, hostconf, nil); err != nil {
		t.Fatalf("create failed with: %v", err)
	}

	// Start container.
	if err := d.Start(ctx); err != nil {
		t.Fatalf("start failed with: %v", err)
	}

	// Lookup the relevant cgroup ID.
	gid := d.ID()
	t.Logf("cgroup ID: %s", gid)

	checkAttrs := func() {
		// Check list of attributes defined above.
		for _, attr := range attrs {
			path := cgroupPath(attr.ctrl, "docker", gid, attr.file)
			out, err := os.ReadFile(path)
			if err != nil {
				if os.IsNotExist(err) && attr.skipIfNotFound {
					t.Logf("skipped %s/%s", attr.ctrl, attr.file)
					continue
				}
				t.Fatalf("failed to read %q: %v", path, err)
			}
			if got := strings.TrimSpace(string(out)); got != attr.want {
				t.Errorf("field: %q, cgroup attribute %s/%s, got: %q, want: %q", attr.field, attr.ctrl, attr.file, got, attr.want)
			}
		}
	}

	checkAttrs()

	// Lower the limit while keeping it above the 500 MiB reservation.
	updatedMemory := struct {
		field          string
		value          int64
		ctrl           string
		file           string
		want           string
		skipIfNotFound bool
	}{
		field: "memory",
		value: 512 << 20,
		ctrl:  "memory",
		file:  "memory.limit_in_bytes",
		want:  "536870912",
	}
	attrs[3] = updatedMemory
	if err := d.Update(ctx, container.UpdateConfig{
		Resources: container.Resources{
			Memory: updatedMemory.value,
		},
	}); err != nil {
		t.Fatalf("failed to update container: %v", err)
	}

	checkAttrs()

	// Check that sandbox is inside cgroup.
	controllers := []string{
		"blkio",
		"cpu",
		"cpuset",
		"memory",
		"net_cls",
		"net_prio",
		"devices",
		"freezer",
		"perf_event",
		"pids",
		"systemd",
	}
	pid, err := d.SandboxPid(ctx)
	if err != nil {
		t.Fatalf("SandboxPid: %v", err)
	}
	for _, ctrl := range controllers {
		path := cgroupPath(ctrl, "docker", gid, "cgroup.procs")
		if err := verifyPid(pid, path); err != nil {
			t.Errorf("cgroup control %q processes (%s): %v", ctrl, path, err)
		}
	}
}

// TestCgroupV2 sets cgroup options and checks that cgroup was properly configured with
// cgroupv2 setup
func TestCgroupV2(t *testing.T) {
	if !cgroup.IsOnlyV2() {
		t.Skip("skipping cgroupv2 attribute testing in cgroupv1 setup")
	}
	ctx := context.Background()
	d := dockerutil.MakeContainer(ctx, t)
	defer d.CleanUp(ctx)
	defaultTestCPUQuota := int64(100000)

	// This is not a comprehensive list of attributes.
	//
	// Note that we are specifically missing cpusets, which fail if specified.
	// In any case, it's unclear if cpusets can be reliably tested here: these
	// are often run on a single core virtual machine, and there is only a single
	// CPU available in our current set, and every container's set.
	attrs := []struct {
		field          string
		value          int64
		file           string
		want           string
		skipIfNotFound bool
	}{
		{
			field: "cpu-shares",
			value: 3333,
			file:  "cpu.weight",
			want:  "128",
		},
		{
			field: "cpu-period",
			value: 2000,
			file:  "cpu.max",
			want:  fmt.Sprintf("%d 2000", defaultTestCPUQuota),
		},
		{
			field: "memory",
			value: 1 << 30,
			file:  "memory.max",
			want:  "1073741824",
		},
		{
			field: "memory-reservation",
			value: 500 << 20,
			file:  "memory.low",
			want:  "524288000",
		},
		{
			field: "memory-swap",
			value: 1 << 31,
			file:  "memory.swap.max",
			// memory.swap.max is only the swap value, unlike cgroupv1
			want:           fmt.Sprintf("%d", 1<<31-1<<30),
			skipIfNotFound: true, // swap may be disabled on the machine.
		},
		{
			field:          "blkio-weight",
			value:          750,
			file:           "io.bfq.weight",
			want:           fmt.Sprintf("default %d", 750),
			skipIfNotFound: true, // blkio groups may not be available.
		},
		{
			field: "pids-limit",
			value: 1000,
			file:  "pids.max",
			want:  "1000",
		},
	}

	useSystemd, err := dockerutil.UsingSystemdCgroup()
	if err != nil {
		t.Fatalf("docker run failed: %v", err)
	}
	parent := "system.slice"
	if !useSystemd {
		parent, err = dockerutil.CgroupfsParent()
		if err != nil {
			t.Fatalf("Docker cgroup parent: %v", err)
		}
	}
	baseCgroupPath := cgroupPath(parent)
	// Make configs.
	conf, hostconf, _, err := d.ConfigsFrom(ctx, dockerutil.RunOpts{
		Image: "basic/alpine",
	}, "sleep", "10000")
	if err != nil {
		t.Fatalf("Cannot get container config: %v", err)
	}

	// Add Cgroup arguments to configs.
	for _, attr := range attrs {
		switch attr.field {
		case "cpu-shares":
			hostconf.Resources.CPUShares = attr.value
		case "cpu-period":
			hostconf.Resources.CPUPeriod = attr.value
			// systemd throws out the period if quota is not also set.
			hostconf.Resources.CPUQuota = defaultTestCPUQuota
		case "cpu-quota":
			hostconf.Resources.CPUQuota = attr.value
		case "memory":
			hostconf.Resources.Memory = attr.value
		case "memory-reservation":
			hostconf.Resources.MemoryReservation = attr.value
		case "memory-swap":
			hostconf.Resources.MemorySwap = attr.value
		case "memory-swappiness":
			val := attr.value
			hostconf.Resources.MemorySwappiness = &val
		case "blkio-weight":
			// detect existence of io.bfq.weight as this is not always loaded
			_, err := os.ReadFile(filepath.Join(baseCgroupPath, attr.file))
			if err == nil || !attr.skipIfNotFound {
				hostconf.Resources.BlkioWeight = uint16(attr.value)
			}
		case "pids-limit":
			val := attr.value
			hostconf.Resources.PidsLimit = &val
		}
	}

	// Create container.
	if err := d.CreateFrom(ctx, "basic/alpine", conf, hostconf, nil); err != nil {
		t.Fatalf("create failed with: %v", err)
	}

	// Start container.
	if err := d.Start(ctx); err != nil {
		t.Fatalf("start failed with: %v", err)
	}

	// Lookup the relevant cgroup ID.
	gid := d.ID()
	t.Logf("cgroup ID: %s", gid)

	checkAttrs := func() {
		// Check list of attributes defined above.
		for _, attr := range attrs {
			path := filepath.Join(baseCgroupPath, gid, attr.file)
			if useSystemd {
				path = filepath.Join(baseCgroupPath, "docker-"+gid+".scope", attr.file)
			}
			out, err := os.ReadFile(path)
			if err != nil {
				if os.IsNotExist(err) && attr.skipIfNotFound {
					t.Logf("skipped %s", attr.file)
					continue
				}
				t.Fatalf("failed to read %q: %v", path, err)
			}
			if got := strings.TrimSpace(string(out)); got != attr.want {
				t.Errorf("field: %q, cgroup attribute %s, got: %q, want: %q", attr.field, attr.file, got, attr.want)
			}
		}
	}

	checkAttrs()

	// Update pids-limit.
	updatedPidsLimit := struct {
		field          string
		value          int64
		file           string
		want           string
		skipIfNotFound bool
	}{
		field: "pids-limit",
		value: 1500,
		file:  "pids.max",
		want:  "1500",
	}
	attrs[len(attrs)-1] = updatedPidsLimit
	if err := d.Update(ctx, container.UpdateConfig{
		Resources: container.Resources{
			PidsLimit: &updatedPidsLimit.value,
		},
	}); err != nil {
		t.Fatalf("failed to update container: %v", err)
	}

	checkAttrs()

	// Check that sandbox is inside cgroup.
	pid, err := d.SandboxPid(ctx)
	if err != nil {
		t.Fatalf("SandboxPid: %v", err)
	}
	path := filepath.Join(baseCgroupPath, gid, "cgroup.procs")
	if useSystemd {
		path = filepath.Join(baseCgroupPath, "docker-"+gid+".scope", "cgroup.procs")
	}
	if err := verifyPid(pid, path); err != nil {
		t.Errorf("cgroup control processes (%s): %v", path, err)
	}
}

// TestCgroupDevicesShared checks that rules allowed on a cgroup extend the
// rules allowed before, as when several sandboxes share a cgroup, and leave
// the filters that others attached to it in place.
func TestCgroupDevicesShared(t *testing.T) {
	cg, err := cgroup.NewFromPath("/"+testutil.RandomID("devices"), false /* useSystemd */)
	if err != nil {
		t.Fatalf("cgroup.NewFromPath: %v", err)
	}
	if err := cg.Install(&specs.LinuxResources{}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	defer cg.Uninstall()

	var dir *os.File
	var foreign ebpf.ProgramID
	if cgroup.IsOnlyV2() {
		dir, err = os.Open(cg.MakePath(""))
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
			Type:         ebpf.CGroupDevice,
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 1), asm.Return()},
			License:      "Apache",
		})
		if err != nil {
			t.Fatalf("ebpf.NewProgram: %v", err)
		}
		defer prog.Close()
		info, err := prog.Info()
		if err != nil {
			t.Fatalf("Program.Info: %v", err)
		}
		foreign, _ = info.ID()
		if err := link.RawAttachProgram(link.RawAttachProgramOptions{Target: int(dir.Fd()), Program: prog, Attach: ebpf.AttachCGroupDevice, Flags: unix.BPF_F_ALLOW_MULTI}); err != nil {
			t.Fatalf("attaching a device filter: %v", err)
		}
	}

	for _, rules := range [][]cgroup.DeviceRule{
		{{Type: "c", Major: 1, Minor: 3, Access: "rw"}, {Type: "c", Major: 195, Minor: cgroup.DeviceAny, Access: "rwm"}},
		{{Type: "c", Major: 1, Minor: 3, Access: "rw"}, {Type: "c", Major: 10, Minor: 232, Access: "rwm"}},
	} {
		if err := cg.AllowDevices(rules); err != nil {
			t.Fatalf("AllowDevices(%v): %v", rules, err)
		}
	}

	restore, err := cg.Join()
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	defer restore()
	for _, tc := range []struct {
		major, minor uint32
		want         error
	}{
		{195, 255, nil},
		{10, 232, nil},
		{199, 0, unix.EPERM},
	} {
		path := filepath.Join(t.TempDir(), "dev")
		if err := unix.Mknod(path, unix.S_IFCHR|0600, int(unix.Mkdev(tc.major, tc.minor))); !errors.Is(err, tc.want) {
			t.Errorf("mknod c %d:%d: got %v, want %v", tc.major, tc.minor, err, tc.want)
		}
	}

	if !cgroup.IsOnlyV2() {
		return
	}
	res, err := link.QueryPrograms(link.QueryOptions{Target: int(dir.Fd()), Attach: ebpf.AttachCGroupDevice})
	if err != nil {
		t.Fatalf("querying device filters: %v", err)
	}
	var ids []ebpf.ProgramID
	for _, p := range res.Programs {
		ids = append(ids, p.ID)
	}
	if len(ids) != 2 || !slices.Contains(ids, foreign) {
		t.Errorf("got device filters %v attached, want %d and one for the rules", ids, foreign)
	}
}

// TestCgroupDevicesAtCreate checks that the sandbox is confined once
// `runsc create` returns, before the container can be started.
func TestCgroupDevicesAtCreate(t *testing.T) {
	conf := postureConfig(t)
	runsc, err := dockerutil.RuntimePath()
	if err != nil {
		t.Fatalf("Cannot find the runsc binary: %v", err)
	}
	rootDir, cleanupRoot, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupRoot()
	bundleDir, cleanupBundle, err := testutil.SetupBundleDir(testutil.NewSpecWithArgs("sleep", "1000"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupBundle()
	id := testutil.RandomContainerID()
	run := func(args ...string) ([]byte, error) {
		args = append([]string{"--root", rootDir, "--network=none", "--platform=" + conf.Platform}, args...)
		return exec.Command(runsc, args...).CombinedOutput()
	}
	// The sandbox inherits the stdio of `runsc create`, which must outlive it.
	stdio, err := os.Create(filepath.Join(rootDir, "stdio"))
	if err != nil {
		t.Fatal(err)
	}
	defer stdio.Close()
	create := exec.Command(runsc, "--root", rootDir, "--network=none", "--platform="+conf.Platform, "create", "--bundle", bundleDir, id)
	create.Stdin, create.Stdout, create.Stderr = stdio, stdio, stdio
	if err := create.Run(); err != nil {
		out, _ := os.ReadFile(stdio.Name())
		t.Fatalf("runsc create: %v: %s", err, out)
	}
	defer run("delete", "--force", id)
	out, err := run("state", id)
	if err != nil {
		t.Fatalf("runsc state: %v: %s", err, out)
	}
	var state struct {
		Pid int `json:"pid"`
	}
	if err := json.Unmarshal(out, &state); err != nil {
		t.Fatalf("parsing %q: %v", out, err)
	}
	got, err := sandboxposture.DeviceCgroupOf(state.Pid, procPath())
	if err != nil {
		t.Fatalf("Sandbox after create, state %s: %v", out, err)
	}
	if got != sandboxposture.DeviceCgroupConfined {
		t.Errorf("Sandbox %d after create: device cgroup is %s, want %s", state.Pid, got, sandboxposture.DeviceCgroupConfined)
	}
	checkCgroupNamespaceRoot(t, "Sandbox", state.Pid)
}

// pidCgroupPath returns the path of pid's cgroup in the given controller's
// hierarchy, or in the unified hierarchy if controller is empty.
func pidCgroupPath(pid int, controller string) (string, error) {
	data, err := os.ReadFile(procPath(strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		// Format: hierarchy-ID:controller-list:cgroup-path
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 && slices.Contains(strings.Split(fields[1], ","), controller) {
			return cgroupPath(controller, fields[2]), nil
		}
	}
	return "", fmt.Errorf("no %q cgroup for pid %d", controller, pid)
}

// TestCgroupParent sets the "CgroupParent" option and checks that the child and
// parent's cgroups are created correctly relative to each other.
func TestCgroupParent(t *testing.T) {
	ctx := context.Background()
	d := dockerutil.MakeContainer(ctx, t)
	defer d.CleanUp(ctx)
	useSystemd, err := dockerutil.UsingSystemdCgroup()
	if err != nil {
		t.Fatalf("docker run failed: %v", err)
	}

	// Construct a known cgroup name.
	parent := testutil.RandomID("runsc-")
	if useSystemd {
		parent = "system-runsc.slice"
	}
	conf, hostconf, _, err := d.ConfigsFrom(ctx, dockerutil.RunOpts{
		Image: "basic/alpine",
	}, "sleep", "10000")
	if err != nil {
		t.Fatalf("Cannot get container config: %v", err)
	}
	hostconf.Resources.CgroupParent = parent

	if err := d.CreateFrom(ctx, "basic/alpine", conf, hostconf, nil); err != nil {
		t.Fatalf("create failed with: %v", err)
	}

	if err := d.Start(ctx); err != nil {
		t.Fatalf("start failed with: %v", err)
	}

	// Extract the ID to look up the cgroup.
	gid := d.ID()
	t.Logf("cgroup ID: %s", gid)

	// Check that sandbox is inside cgroup.
	pid, err := d.SandboxPid(ctx)
	if err != nil {
		t.Fatalf("SandboxPid: %v", err)
	}

	// Finds cgroup for the sandbox's parent process to check that cgroup is
	// created in the right location relative to the parent.
	ppid, err := getParentPID(pid)
	if err != nil {
		t.Fatalf("cannot get parent of %d: %v", pid, err)
	}
	cgroups, err := cgroup.NewFromPid(ppid, false /* useSystemd */)
	if err != nil {
		t.Fatalf("cgroup.NewFromPid(%d): %v", ppid, err)
	}
	path := filepath.Join(cgroups.MakePath("cpuacct"), parent, gid, "cgroup.procs")
	if useSystemd {
		path = filepath.Join(cgroups.MakePath("cpuacct"), parent, "docker-"+gid+".scope", "cgroup.procs")
	}
	if err := verifyPid(pid, path); err != nil {
		t.Errorf("cgroup control %q processes (%s): %v", "cpuacct", path, err)
	}
}

func TestSystemdCgroupJoinTwice(t *testing.T) {
	ctx := context.Background()
	d := dockerutil.MakeContainer(ctx, t)
	defer d.CleanUp(ctx)
	useSystemd, err := dockerutil.UsingSystemdCgroup()
	if err != nil {
		t.Fatalf("docker run failed: %v", err)
	}
	if !useSystemd {
		t.Skip()
	}

	// Construct a known cgroup name.
	parent := "system-runsc.slice"
	conf, hostconf, _, err := d.ConfigsFrom(ctx, dockerutil.RunOpts{
		Image: "basic/alpine",
	}, "sleep", "10000")
	if err != nil {
		t.Fatalf("Cannot get container config: %v", err)
	}
	hostconf.Resources.CgroupParent = parent

	if err := d.CreateFrom(ctx, "basic/alpine", conf, hostconf, nil); err != nil {
		t.Fatalf("create failed with: %v", err)
	}

	if err := d.Start(ctx); err != nil {
		t.Fatalf("start failed with: %v", err)
	}

	// Extract the ID to look up the cgroup.
	gid := d.ID()
	t.Logf("cgroup ID: %s", gid)

	cgroups, err := cgroup.NewFromPath(parent+":docker:"+gid, true /* useSystemd */)
	if err != nil {
		t.Fatalf("cgroup.NewFromPath: %v", err)
	}
	// On cgroup v2, the systemd Join callback cleans up the scope.
	// Restore the test process before Docker removes the scope it joined.
	unified := cgroup.IsOnlyV2()
	if unified {
		original, err := pidCgroupPath(os.Getpid(), "" /* controller */)
		if err != nil {
			t.Fatalf("Finding the test process cgroup: %v", err)
		}
		defer func() {
			if err := os.WriteFile(filepath.Join(original, "cgroup.procs"), []byte("0"), 0); err != nil {
				t.Errorf("Restoring the test process cgroup: %v", err)
			}
		}()
	}
	// Joining a cgroup twice should not produce an error.
	restore, err := cgroups.Join()
	if err != nil {
		t.Fatalf("Join(): got error rejoining cgroup: %v", err)
	}
	if !unified {
		defer restore()
	}
}

func TestGoferGOMAXPROCS(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name      string
		cpuQuota  int64
		cpuPeriod int64
		wantCap   int
	}{
		{
			name:    "unlimited",
			wantCap: 8,
		},
		{
			name:      "cpu_quota",
			cpuQuota:  25000,
			cpuPeriod: 100000,
			wantCap:   2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := dockerutil.MakeContainer(ctx, t)
			defer d.CleanUp(ctx)

			conf, hostconf, _, err := d.ConfigsFrom(ctx, dockerutil.RunOpts{
				Image: "basic/alpine",
			}, "sleep", "10000")
			if err != nil {
				t.Fatalf("Cannot get container config: %v", err)
			}
			hostconf.Resources.CPUQuota = tc.cpuQuota
			hostconf.Resources.CPUPeriod = tc.cpuPeriod

			if err := d.CreateFrom(ctx, "basic/alpine", conf, hostconf, nil); err != nil {
				t.Fatalf("create failed with: %v", err)
			}
			if err := d.Start(ctx); err != nil {
				t.Fatalf("start failed with: %v", err)
			}

			// The gofer runs under Docker's cgroup hierarchy, not the test's.
			sandPID, err := d.SandboxPid(ctx)
			if err != nil {
				t.Fatalf("SandboxPid: %v", err)
			}
			parentCgPID := sandPID
			if !cgroup.IsOnlyV2() {
				parentCgPID, err = getParentPID(sandPID)
				if err != nil {
					t.Fatalf("cannot get parent of %d: %v", sandPID, err)
				}
			}
			parentCg, _ := cgroup.NewFromPid(parentCgPID, false /* useSystemd */)
			baseCPUs, _ := sandbox.CalculateCPUNum(parentCg, nil, true /* cpuNumFromQuota */)
			wantProcsStr := strconv.Itoa(max(1, min(baseCPUs, tc.wantCap)))
			for _, goferPID := range findGoferPIDs(ctx, t, d) {
				checkGoferMaxProcsEnv(t, goferPID, wantProcsStr)
			}
		})
	}
}

// checkGoferMaxProcsEnv checks the GOMAXPROCS and GODEBUG set in the
// environment of gofer process pid.
func checkGoferMaxProcsEnv(t *testing.T, pid int, wantProcs string) {
	t.Helper()
	rawEnv, err := os.ReadFile(procPath(strconv.Itoa(pid), "environ"))
	if err != nil {
		t.Fatalf("reading environ of gofer %d: %v", pid, err)
	}
	var gomaxprocsVals, godebugVals []string
	for _, entry := range strings.Split(strings.TrimSuffix(string(rawEnv), "\x00"), "\x00") {
		if v, ok := strings.CutPrefix(entry, "GOMAXPROCS="); ok {
			gomaxprocsVals = append(gomaxprocsVals, v)
		}
		if v, ok := strings.CutPrefix(entry, "GODEBUG="); ok {
			godebugVals = append(godebugVals, v)
		}
	}
	if len(gomaxprocsVals) != 1 || gomaxprocsVals[0] != wantProcs {
		t.Errorf("gofer %d GOMAXPROCS = %v, want [%s]", pid, gomaxprocsVals, wantProcs)
	}
	if len(godebugVals) != 1 || !strings.HasSuffix(godebugVals[0], "containermaxprocs=0,updatemaxprocs=0") {
		t.Errorf("gofer %d GODEBUG = %v, want single entry ending with containermaxprocs=0,updatemaxprocs=0", pid, godebugVals)
	}
}

const mib = 1 << 20

func swapRes(v string) *specs.LinuxResources {
	return &specs.LinuxResources{Unified: map[string]string{"memory.swap.max": v}}
}

// newFailingSwapCgroup creates a filesystem-backed cgroup v2 object whose
// memory.swap.max control is deliberately a directory. The real cgroup v2
// writer therefore returns EISDIR, while CgroupJSON remains serializable.
func newFailingSwapCgroup(t *testing.T) (cgroup.CgroupJSON, string) {
	t.Helper()
	root := t.TempDir()
	groupPath := filepath.Join(root, "sandbox")
	if err := os.Mkdir(groupPath, 0755); err != nil {
		t.Fatalf("creating fake cgroup directory: %v", err)
	}
	swapPath := filepath.Join(groupPath, "memory.swap.max")
	if err := os.Mkdir(swapPath, 0755); err != nil {
		t.Fatalf("creating failing memory.swap.max control: %v", err)
	}
	data := []byte(fmt.Sprintf(
		`{"cgroupv2":{"mountpoint":%q,"path":"sandbox"}}`,
		root,
	))
	var cg cgroup.CgroupJSON
	if err := json.Unmarshal(data, &cg); err != nil {
		t.Fatalf("creating fake cgroup JSON: %v", err)
	}
	return cg, swapPath
}

func makeSwapCgroupWritable(t *testing.T, swapPath string) {
	t.Helper()
	if err := os.Remove(swapPath); err != nil {
		t.Fatalf("removing failing swap control: %v", err)
	}
	if err := os.WriteFile(swapPath, []byte("max"), 0644); err != nil {
		t.Fatalf("creating writable swap control: %v", err)
	}
}

// swapPod represents a CRI pod whose application containers all run in the
// sandbox cgroup.
type swapPod struct {
	t          *testing.T
	conf       *config.Config
	containers []*runsccontainer.Container
	swapFile   string
}

// startSwapPod creates the pod cgroup as kubelet does, then starts the
// sandbox and application containers against it. The pod uses a cgroup v2
// parent so that memory.swap.max can be read from the shared sandbox cgroup.
func startSwapPod(t *testing.T, podSpecs []*specs.Spec, ids []string, noRootContainer bool) *swapPod {
	t.Helper()
	if !cgroup.IsOnlyV2() {
		t.Skip("pod swap limits are only applied on cgroup v2")
	}

	// Most hosts expose writable cgroup v2 controllers below a delegated
	// systemd slice rather than at the cgroup mount root. CI can select such a
	// parent with GVISOR_TEST_CGROUP_PARENT; the value is a path relative to
	// /sys/fs/cgroup and is also passed to runsc in the OCI cgroups path.
	podCgroupParent := os.Getenv("GVISOR_TEST_CGROUP_PARENT")
	podCgroup := filepath.Join(podCgroupParent, testutil.RandomID("runsc-pod"))
	if !filepath.IsAbs(podCgroup) {
		podCgroup = "/" + podCgroup
	}
	podCgroupPath := cgroupPath(podCgroup)
	if err := os.Mkdir(podCgroupPath, 0o755); err != nil {
		t.Fatalf("creating pod cgroup: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(podCgroupPath); err != nil {
			t.Errorf("removing pod cgroup: %v", err)
		}
	})

	if !noRootContainer {
		podSpecs[0].Annotations["dev.gvisor.spec.cgroup-parent"] = podCgroup
	}
	for i, spec := range podSpecs {
		if spec.Linux == nil {
			spec.Linux = &specs.Linux{}
		}
		spec.Linux.CgroupsPath = filepath.Join(podCgroup, ids[i])
	}

	rootDir, clean, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("creating runtime root: %v", err)
	}
	t.Cleanup(clean)
	p := &swapPod{t: t, conf: testutil.TestConfig(t)}
	p.conf.RootDir = rootDir

	for i, spec := range podSpecs {
		bundleDir, clean, err := testutil.SetupBundleDir(spec)
		if err != nil {
			t.Fatalf("setting up bundle %d: %v", i, err)
		}
		t.Cleanup(clean)

		c, err := runsccontainer.New(p.conf, runsccontainer.Args{
			ID:              ids[i],
			Spec:            spec,
			BundleDir:       bundleDir,
			NoRootContainer: i == 0 && noRootContainer,
		})
		if err != nil {
			t.Fatalf("creating container %d: %v", i, err)
		}
		p.containers = append(p.containers, c)
		t.Cleanup(func() {
			if err := c.Destroy(); err != nil {
				t.Errorf("destroying container %q: %v", c.ID, err)
			}
		})
		if err := c.Start(p.conf); err != nil {
			t.Fatalf("starting container %q: %v", c.ID, err)
		}

		if i == 0 {
			sandboxCgroup := c.Sandbox.CgroupJSON.Cgroup.MakePath("")
			wantSuffix := filepath.Join(podCgroup, ids[0])
			if !strings.HasSuffix(sandboxCgroup, wantSuffix) {
				t.Fatalf("sandbox cgroup = %q, want suffix %q", sandboxCgroup, wantSuffix)
			}
			p.swapFile = filepath.Join(sandboxCgroup, "memory.swap.max")
			if _, err := os.Stat(p.swapFile); errors.Is(err, os.ErrNotExist) {
				t.Skipf("%q does not exist: host has no swap accounting", p.swapFile)
			}
		}
	}
	return p
}

func (p *swapPod) checkSwap(when, want string) {
	p.t.Helper()
	data, err := os.ReadFile(p.swapFile)
	if err != nil {
		p.t.Fatalf("reading %q: %v", p.swapFile, err)
	}
	if got := strings.TrimSpace(string(data)); got != want {
		p.t.Errorf("memory.swap.max %s = %q, want %q", when, got, want)
	}
}

func (p *swapPod) update(i int, res *specs.LinuxResources) {
	p.t.Helper()
	if err := p.containers[i].Update(p.conf, res); err != nil {
		p.t.Fatalf("updating container %d: %v", i, err)
	}
}

func (p *swapPod) destroy(i int) {
	p.t.Helper()
	if err := p.containers[i].Destroy(); err != nil {
		p.t.Fatalf("destroying container %d: %v", i, err)
	}
}

// TestPodMemorySwap verifies NoSwap and LimitedSwap aggregation, resource
// updates, invalid updates, deletion, and the sandbox-spec upper bound.
func TestPodMemorySwap(t *testing.T) {
	podSpecs, ids := createSpecs([]string{"sleep", "1000"}, []string{"sleep", "1000"}, []string{"sleep", "1000"})
	podSpecs[1].Linux = &specs.Linux{Resources: swapRes("0")}
	podSpecs[2].Linux = &specs.Linux{Resources: swapRes(fmt.Sprint(2 * mib))}
	p := startSwapPod(t, podSpecs, ids, false /* noRootContainer */)

	p.checkSwap("after all containers start", fmt.Sprint(2*mib))
	p.update(1, swapRes(fmt.Sprint(1*mib)))
	p.checkSwap("after updating the NoSwap container", fmt.Sprint(3*mib))

	limit, swap := int64(256*mib), int64(128*mib)
	bad := &specs.LinuxResources{Memory: &specs.LinuxMemory{Limit: &limit, Swap: &swap}}
	if err := p.containers[1].Update(p.conf, bad); err == nil {
		t.Error("Update() with memory+swap below memory succeeded, want error")
	}
	p.checkSwap("after a failed update", fmt.Sprint(3*mib))

	p.update(2, swapRes(fmt.Sprint(2*mib)))
	p.checkSwap("after updating the other container", fmt.Sprint(3*mib))
	p.destroy(2)
	p.checkSwap("after destroying a container", fmt.Sprint(1*mib))

	p.update(0, swapRes(fmt.Sprint(10*mib)))
	p.checkSwap("after raising sandbox ceiling above the sum", fmt.Sprint(1*mib))
	p.update(1, &specs.LinuxResources{})
	p.checkSwap("after removing an application swap limit", fmt.Sprint(10*mib))
}

// TestNoRootPodMemorySwap verifies that a sandbox without a CRI root container
// still clamps the aggregate application swap budget to the sandbox spec.
func TestNoRootPodMemorySwap(t *testing.T) {
	podSpecs, ids := createSpecs(nil, []string{"sleep", "1000"}, []string{"sleep", "1000"})
	podSpecs[0] = &specs.Spec{
		Version: specs.Version,
		Linux:   &specs.Linux{Resources: swapRes(fmt.Sprint(2 * mib))},
	}
	podSpecs[1].Linux = &specs.Linux{Resources: swapRes("0")}
	podSpecs[2].Linux = &specs.Linux{Resources: swapRes(fmt.Sprint(1 * mib))}
	p := startSwapPod(t, podSpecs, ids, true /* noRootContainer */)

	p.checkSwap("after all containers start", fmt.Sprint(1*mib))
	p.update(1, swapRes(fmt.Sprint(4*mib)))
	p.checkSwap("after aggregate exceeds sandbox ceiling", fmt.Sprint(2*mib))
	p.update(1, &specs.LinuxResources{})
	p.checkSwap("after removing one application swap limit", fmt.Sprint(2*mib))
	p.destroy(1)
	p.checkSwap("after destroying a container", fmt.Sprint(1*mib))
	p.update(0, swapRes(fmt.Sprint(8*mib)))
	p.checkSwap("after raising sandbox ceiling", fmt.Sprint(1*mib))
}

func TestPodMemorySwapConcurrentUpdates(t *testing.T) {
	podSpecs, ids := createSpecs([]string{"sleep", "1000"}, []string{"sleep", "1000"}, []string{"sleep", "1000"})
	podSpecs[1].Linux = &specs.Linux{Resources: swapRes("0")}
	podSpecs[2].Linux = &specs.Linux{Resources: swapRes("0")}
	p := startSwapPod(t, podSpecs, ids, false /* noRootContainer */)

	for round := int64(1); round <= 10; round++ {
		limits := []int64{round * mib, (round + 1) * mib}
		start := make(chan struct{})
		errs := make(chan error, 2)
		for i := range 2 {
			go func(i int) {
				<-start
				errs <- p.containers[i+1].Update(p.conf, swapRes(fmt.Sprint(limits[i])))
			}(i)
		}
		close(start)
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatalf("round %d: concurrent Update failed: %v", round, err)
			}
		}
		p.checkSwap(
			fmt.Sprintf("after concurrent update round %d", round),
			fmt.Sprint((limits[0] + limits[1])),
		)
	}
}

// TestPodMemorySwapReconcilesFailedUpdate verifies that a failed cgroup write
// does not erase evidence that persisted metadata needs reconciliation, and
// that a later update repairs the aggregate.
func TestPodMemorySwapReconcilesFailedUpdate(t *testing.T) {
	podSpecs, ids := createSpecs([]string{"sleep", "1000"}, []string{"sleep", "1000"}, []string{"sleep", "1000"})
	podSpecs[1].Linux = &specs.Linux{Resources: swapRes("0")}
	podSpecs[2].Linux = &specs.Linux{Resources: swapRes(fmt.Sprint(2 * mib))}
	p := startSwapPod(t, podSpecs, ids, false /* noRootContainer */)

	app := p.containers[1]
	originalCgroup := app.Sandbox.CgroupJSON
	failingCgroup, fakeSwapPath := newFailingSwapCgroup(t)
	app.Sandbox.CgroupJSON = failingCgroup
	newResources := swapRes(fmt.Sprint(4 * mib))
	updateErr := app.Update(p.conf, newResources)
	if updateErr == nil {
		t.Fatal("Update() succeeded despite injected cgroup write failure")
	}
	if !strings.Contains(updateErr.Error(), "is a directory") {
		t.Fatalf("Update() failed for an unexpected reason: %v", updateErr)
	}

	// State is committed first, but the durable marker records that cgroup
	// enforcement still needs to catch up.
	saved, err := runsccontainer.Load(
		app.Saver.RootDir,
		runsccontainer.FullID{SandboxID: p.containers[0].ID, ContainerID: app.ID},
		runsccontainer.LoadOpts{Exact: true, ReadOnly: true},
	)
	if err != nil {
		t.Fatalf("loading committed container state: %v", err)
	}
	if got := saved.Spec.Linux.Resources.Unified["memory.swap.max"]; got != fmt.Sprint(4*mib) {
		var savedResource any
		if saved.Spec.Linux != nil {
			savedResource = saved.Spec.Linux.Resources
		}
		t.Fatalf("persisted memory.swap.max = %q, want %d; Update() error=%v; loaded sandbox=%q container=%q resources=%#v; in-memory resources=%#v",
			got, 4*mib, updateErr, saved.Sandbox.ID, saved.ID, savedResource, app.Spec.Linux.Resources)
	}

	marker := filepath.Join(
		app.Saver.RootDir,
		".sandbox-cgroup-locks",
		hex.EncodeToString([]byte(p.containers[0].ID))+".pending",
	)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("pending reconciliation marker missing after failed write: %v", err)
	}

	// A subsequent update retries reconciliation against the authoritative
	// saved state and removes the marker only after the write succeeds.
	makeSwapCgroupWritable(t, fakeSwapPath)
	if err := app.Update(p.conf, newResources); err != nil {
		t.Fatalf("retrying Update() after restoring cgroup writes: %v", err)
	}
	if data, err := os.ReadFile(fakeSwapPath); err != nil {
		t.Fatalf("reading recovered fake swap control: %v", err)
	} else if got := strings.TrimSpace(string(data)); got != fmt.Sprint(6*mib) {
		t.Fatalf("recovered fake memory.swap.max = %q, want %d", got, 6*mib)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("pending reconciliation marker still exists, stat error = %v", err)
	}

	// Restore the real sandbox cgroup in both memory and persisted state.
	app.Sandbox.CgroupJSON = originalCgroup
	if err := app.Update(p.conf, newResources); err != nil {
		t.Fatalf("restoring real sandbox cgroup state: %v", err)
	}
	p.checkSwap("after restoring real sandbox cgroup", fmt.Sprint(6*mib))
}

func TestPodMemorySwapConcurrentProcesses(t *testing.T) {
	const (
		helperEnv    = "GVISOR_SWAP_UPDATE_HELPER"
		rootEnv      = "GVISOR_SWAP_UPDATE_ROOT"
		sandboxEnv   = "GVISOR_SWAP_UPDATE_SANDBOX"
		containerEnv = "GVISOR_SWAP_UPDATE_CONTAINER"
		valueEnv     = "GVISOR_SWAP_UPDATE_VALUE"
		readyEnv     = "GVISOR_SWAP_UPDATE_READY"
		releaseEnv   = "GVISOR_SWAP_UPDATE_RELEASE"
	)
	if os.Getenv(helperEnv) == "1" {
		rootDir := os.Getenv(rootEnv)
		readyPath := os.Getenv(readyEnv)
		releasePath := os.Getenv(releaseEnv)
		conf := testutil.TestConfig(t)
		conf.RootDir = rootDir
		c, err := runsccontainer.Load(
			rootDir,
			runsccontainer.FullID{
				SandboxID:   os.Getenv(sandboxEnv),
				ContainerID: os.Getenv(containerEnv),
			},
			runsccontainer.LoadOpts{Exact: true, SkipCheck: true},
		)
		if err != nil {
			t.Fatalf("loading container in helper process: %v", err)
		}
		// Signal readiness only after the independent process has loaded its
		// own container state and is immediately ready to update it.
		if err := os.WriteFile(readyPath, []byte("ready"), 0600); err != nil {
			t.Fatalf("writing ready marker: %v", err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			if _, err := os.Stat(releasePath); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for parent release")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := c.Update(conf, swapRes(os.Getenv(valueEnv))); err != nil {
			t.Fatalf("updating container in helper process: %v", err)
		}
		return
	}

	podSpecs, ids := createSpecs([]string{"sleep", "1000"}, []string{"sleep", "1000"}, []string{"sleep", "1000"})
	podSpecs[1].Linux = &specs.Linux{Resources: swapRes("0")}
	podSpecs[2].Linux = &specs.Linux{Resources: swapRes("0")}
	p := startSwapPod(t, podSpecs, ids, false /* noRootContainer */)

	readyDir := t.TempDir()
	releasePath := filepath.Join(readyDir, "release")
	type child struct {
		cmd    *exec.Cmd
		stdout bytes.Buffer
		stderr bytes.Buffer
	}
	children := make([]*child, 0, 2)
	values := []string{fmt.Sprint(3 * mib), fmt.Sprint(5 * mib)}
	for i, value := range values {
		c := &child{}
		// Preserve the runsc test configuration flags (notably --runtime) used
		// by the parent test process, but replace Go's test flags so this helper
		// process runs only the helper branch of this test.
		childArgs := make([]string, 0, len(os.Args))
		for _, arg := range os.Args[1:] {
			if strings.HasPrefix(arg, "-test.") {
				continue
			}
			childArgs = append(childArgs, arg)
		}
		childArgs = append(childArgs, "-test.run=^TestPodMemorySwapConcurrentProcesses$")
		c.cmd = exec.Command(os.Args[0], childArgs...)
		c.cmd.Stdout = &c.stdout
		c.cmd.Stderr = &c.stderr
		readyPath := filepath.Join(readyDir, fmt.Sprintf("ready-%d", i))
		c.cmd.Env = append(os.Environ(),
			helperEnv+"=1",
			rootEnv+"="+p.containers[0].Saver.RootDir,
			sandboxEnv+"="+p.containers[0].ID,
			containerEnv+"="+p.containers[i+1].ID,
			valueEnv+"="+value,
			readyEnv+"="+readyPath,
			releaseEnv+"="+releasePath,
		)
		if err := c.cmd.Start(); err != nil {
			t.Fatalf("starting helper process %d: %v", i, err)
		}
		children = append(children, c)
	}

	// Wait until both independent test processes are ready before allowing
	// either one to update its container.
	deadline := time.Now().Add(15 * time.Second)
	for {
		childrenReady := true
		for i := range children {
			if _, err := os.Stat(filepath.Join(readyDir, fmt.Sprintf("ready-%d", i))); err != nil {
				childrenReady = false
				break
			}
		}
		if childrenReady {
			break
		}
		if time.Now().After(deadline) {
			var diagnostics strings.Builder
			for i, c := range children {
				_ = c.cmd.Process.Kill()
				waitErr := c.cmd.Wait()
				fmt.Fprintf(&diagnostics, "helper %d wait=%v stdout=%s stderr=%s\\n",
					i, waitErr, c.stdout.String(), c.stderr.String())
			}
			t.Fatalf("timed out waiting for independent update processes: %s", diagnostics.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(releasePath, []byte("release"), 0600); err != nil {
		for _, c := range children {
			_ = c.cmd.Process.Kill()
			_ = c.cmd.Wait()
		}
		t.Fatalf("releasing update processes: %v", err)
	}
	for i, c := range children {
		if err := c.cmd.Wait(); err != nil {
			t.Fatalf("helper process %d failed: %v; stdout=%s stderr=%s", i, err, c.stdout.String(), c.stderr.String())
		}
	}
	p.checkSwap("after concurrent independent-process updates", fmt.Sprint(8*mib))
}

func TestPodMemorySwapReconcilesFailedDestroy(t *testing.T) {
	podSpecs, ids := createSpecs([]string{"sleep", "1000"}, []string{"sleep", "1000"}, []string{"sleep", "1000"})
	podSpecs[1].Linux = &specs.Linux{Resources: swapRes(fmt.Sprint(2 * mib))}
	podSpecs[2].Linux = &specs.Linux{Resources: swapRes(fmt.Sprint(3 * mib))}
	p := startSwapPod(t, podSpecs, ids, false /* noRootContainer */)

	app := p.containers[1]
	originalCgroup := app.Sandbox.CgroupJSON
	failingCgroup, _ := newFailingSwapCgroup(t)
	app.Sandbox.CgroupJSON = failingCgroup
	if err := app.Destroy(); err == nil {
		t.Fatal("Destroy() succeeded despite failed sandbox swap reconciliation")
	} else if !strings.Contains(err.Error(), "is a directory") {
		t.Fatalf("Destroy() failed for an unexpected reason: %v", err)
	}
	app.Sandbox.CgroupJSON = originalCgroup

	if _, err := runsccontainer.Load(
		app.Saver.RootDir,
		runsccontainer.FullID{SandboxID: p.containers[0].ID, ContainerID: app.ID},
		runsccontainer.LoadOpts{Exact: true, ReadOnly: true},
	); !os.IsNotExist(err) {
		t.Fatalf("destroyed container state still exists, load error = %v", err)
	}
	marker := filepath.Join(
		app.Saver.RootDir,
		".sandbox-cgroup-locks",
		hex.EncodeToString([]byte(p.containers[0].ID))+".pending",
	)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("pending reconciliation marker missing after failed destroy update: %v", err)
	}

	// The remaining application container performs the next reconciliation.
	remaining := p.containers[2]
	if err := remaining.Update(p.conf, swapRes(fmt.Sprint(3*mib))); err != nil {
		t.Fatalf("reconciling aggregate after failed destroy update: %v", err)
	}
	p.checkSwap("after reconciling failed destroy update", fmt.Sprint(3*mib))
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("pending reconciliation marker still exists, stat error = %v", err)
	}
}
