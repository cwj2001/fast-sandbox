//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"fast-sandbox/internal/artifacts"
	fastletnetwork "fast-sandbox/internal/fastlet/network"
	actionapi "fast-sandbox/internal/protocol/action"
	fastletapi "fast-sandbox/internal/protocol/fastlet"
)

type nativeTestNetworkDriver struct {
	fakeNetworkDriver
	guestIP string
}

func (d nativeTestNetworkDriver) Prepare(ctx context.Context, slot *fastletnetwork.Slot) error {
	if err := d.fakeNetworkDriver.Prepare(ctx, slot); err != nil {
		return err
	}
	slot.GuestIP = d.guestIP
	return nil
}

func TestResolveVMMVsockPath(t *testing.T) {
	stateRoot := "/var/lib/fast-sandbox/firecracker"
	directBase := filepath.Join(stateRoot, sandboxStateDir, "sb-1")
	jailBase := jailerRoot(filepath.Join(stateRoot, jailerChrootBaseDir), "firecracker", "sb-1")
	for _, tc := range []struct {
		name, baseDir, rawPath, wantHost, wantRel string
		jailed, wantErr                           bool
	}{
		{"direct_relative", directBase, "vsock.sock", filepath.Join(directBase, "vsock.sock"), "vsock.sock", false, false},
		{"direct_abs_inside", directBase, filepath.Join(directBase, "run", "vsock.sock"), filepath.Join(directBase, "run", "vsock.sock"), filepath.Join("run", "vsock.sock"), false, false},
		{"direct_abs_outside", directBase, filepath.Join(stateRoot, sandboxStateDir, "sb-2", "vsock.sock"), "", "", false, true},
		{"direct_traversal", directBase, "../sb-2/vsock.sock", "", "", false, true},
		{"jailer_chroot_abs", jailBase, "/vsock.sock", filepath.Join(jailBase, "vsock.sock"), "vsock.sock", true, false},
		{"jailer_relative", jailBase, "sub/vsock.sock", filepath.Join(jailBase, "sub", "vsock.sock"), filepath.Join("sub", "vsock.sock"), true, false},
		{"jailer_traversal", jailBase, "/../escape.sock", "", "", true, true},
		{"jailer_root", jailBase, "/", "", "", true, true},
		{"empty_path", directBase, "", "", "", false, true},
		{"base_outside_root", "/tmp/outside", "vsock.sock", "", "", false, true},
	} {
		gotHost, gotRel, err := resolveVMMVsockPath(tc.baseDir, stateRoot, tc.rawPath, tc.jailed)
		if tc.wantErr {
			require.Error(t, err, tc.name)
			continue
		}
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.wantHost, gotHost, tc.name)
		require.Equal(t, tc.wantRel, gotRel, tc.name)
	}
}

func serveUnixHTTP(t *testing.T, socketPath string, h http.HandlerFunc) {
	t.Helper()
	ln, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func startLocalUnix(t *testing.T, socketPath string, vsock *VSockRequest) {
	t.Helper()
	if vsock != nil {
		serveUnixHTTP(t, socketPath, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"vsock": vsock})
		})
		return
	}
	ln, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for conn, err := ln.Accept(); err == nil; conn, err = ln.Accept() {
			_ = conn.Close()
		}
	}()
}

func TestVerifyVMMAPIAndNetNSRejectionsLinux(t *testing.T) {
	stateRoot := t.TempDir()
	for _, jailed := range []bool{false, true} {
		mode := map[bool]string{false: "direct", true: "jailer"}[jailed]
		sbDir := filepath.Join(stateRoot, sandboxStateDir, "sb-"+mode)
		baseDir, cfgPath := sbDir, "vsock.sock"
		if jailed {
			baseDir, cfgPath = jailerRoot(filepath.Join(stateRoot, jailerChrootBaseDir), "firecracker", "sb-"+mode), "/vsock.sock"
		}
		require.NoError(t, os.MkdirAll(sbDir, 0o700))
		require.NoError(t, os.MkdirAll(baseDir, 0o700))
		apiSock, vsockSock := filepath.Join(baseDir, "api.sock"), filepath.Join(baseDir, "vsock.sock")
		startLocalUnix(t, apiSock, &VSockRequest{GuestCID: 3, UDSPath: cfgPath})
		startLocalUnix(t, vsockSock, nil)
		var wantSt unix.Stat_t
		require.NoError(t, unix.Stat(vsockSock, &wantSt))
		procID, nat, err := verifyVMMAPIAndVsock(t.Context(), stateRoot, sbDir, baseDir, "api.sock", os.Getpid(), false)
		require.NoError(t, err)
		require.NotEmpty(t, procID)
		require.Equal(t, &actionapi.NativeAttachment{VsockUDSPath: vsockSock, VsockUDSDev: uint64(wantSt.Dev), VsockUDSInode: wantSt.Ino, VsockCID: 3}, nat)
		_, _, err = verifyVMMAPIAndVsock(t.Context(), stateRoot, sbDir, baseDir, "api.sock", os.Getpid()+99999, false)
		require.ErrorContains(t, err, "peer PID")
	}

	sbDir := filepath.Join(stateRoot, sandboxStateDir, "sb-bad")
	require.NoError(t, os.MkdirAll(sbDir, 0o700))
	outsideSock := filepath.Join(t.TempDir(), "outside.sock")
	startLocalUnix(t, outsideSock, nil)
	require.NoError(t, os.Symlink(outsideSock, filepath.Join(sbDir, "sym.sock")))
	require.NoError(t, os.WriteFile(filepath.Join(sbDir, "reg.sock"), nil, 0o600))
	_, _, err := verifyVMMAPIAndVsock(t.Context(), stateRoot, sbDir, sbDir, "sym.sock", os.Getpid(), false)
	require.ErrorContains(t, err, "not a Unix socket")
	for _, tc := range []struct {
		name, wantErr string
		vsock         *VSockRequest
	}{
		{"symlink", "not a Unix socket", &VSockRequest{GuestCID: 3, UDSPath: "sym.sock"}},
		{"regular", "not a Unix socket", &VSockRequest{GuestCID: 3, UDSPath: "reg.sock"}},
		{"cid_low", "no valid virtio-vsock", &VSockRequest{GuestCID: 2, UDSPath: "reg.sock"}},
		{"cid_any", "no valid virtio-vsock", &VSockRequest{GuestCID: ^uint32(0), UDSPath: "reg.sock"}},
		{"traversal", "invalid Firecracker vsock socket path", &VSockRequest{GuestCID: 3, UDSPath: "../escape.sock"}},
	} {
		apiName := "api-" + tc.name + ".sock"
		startLocalUnix(t, filepath.Join(sbDir, apiName), tc.vsock)
		_, _, err = verifyVMMAPIAndVsock(t.Context(), stateRoot, sbDir, sbDir, apiName, os.Getpid(), false)
		require.ErrorContains(t, err, tc.wantErr)
	}
	nonNS, symNS := filepath.Join(t.TempDir(), "slot-reg"), filepath.Join(t.TempDir(), "slot-sym")
	require.NoError(t, os.WriteFile(nonNS, nil, 0o600))
	require.NoError(t, os.Symlink("/proc/self/ns/net", symNS))
	for _, tc := range []struct{ path, want string }{{nonNS, "not nsfs"}, {symNS, "not a regular nsfs file"}, {"/proc/self/ns/net", "not a regular nsfs file"}} {
		_, err = verifyVMMNetNS(tc.path, os.Getpid())
		require.ErrorContains(t, err, tc.want)
	}
}

func TestResolveNativeAttachmentEndToEndLinux(t *testing.T) {
	if os.Getenv("FSB_TEST_NATIVE_ATTACHMENT_NS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestResolveNativeAttachmentEndToEndLinux$", "-test.v")
		cmd.Env = append(os.Environ(), "FSB_TEST_NATIVE_ATTACHMENT_NS=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			if os.IsPermission(err) || len(out) == 0 {
				t.Skipf("unprivileged userns unavailable: %v", err)
			}
			t.Fatalf("userns child failed: %v\n%s", err, string(out))
		}
		return
	}
	root := t.TempDir()
	netnsRoot := filepath.Join(root, "netns")
	require.NoError(t, os.MkdirAll(netnsRoot, 0o700))
	nm, err := fastletnetwork.NewManager(fastletnetwork.Config{
		Capacity: 1, PodUID: "pod-a", PrivateCIDR: "172.30.0.0/24", StateRoot: root, NetNSRoot: netnsRoot, HostNetNSRoot: netnsRoot,
		IDGenerator: func() (string, error) { return "slot-1", nil }, Now: func() time.Time { return time.Unix(1720000000, 0) },
	}, nativeTestNetworkDriver{guestIP: "172.30.0.3"}, newMemoryStateStore())
	require.NoError(t, err)
	require.NoError(t, nm.Initialize(t.Context()))
	t.Cleanup(func() { _ = nm.Stop(context.Background()) })

	driver := &Driver{config: firecrackerConfigForTest(t, root), networkManager: nm, newClient: NewClient, probeProcess: func(int) error { return nil }}
	id := fastletapi.SandboxIdentity{
		SandboxUID: "sb-native", Namespace: "default", Name: "sb-native", FastletPodUID: "pod-a",
		RuntimeInstanceID: "rt-1", InstanceGeneration: 1, AssignmentAttempt: 1, RouteGeneration: 1,
	}
	spec := fastletapi.RuntimeSandboxConfig{Identity: id}
	slot, err := nm.Acquire(t.Context(), driver.networkOwner(&spec))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.NetNSPath, nil, 0o600))
	require.NoError(t, unix.Mount("/proc/self/ns/net", slot.NetNSPath, "", unix.MS_BIND, ""))
	t.Cleanup(func() { _ = unix.Unmount(slot.NetNSPath, unix.MNT_DETACH) })

	sbDir, err := ensureSandboxDir(root, id.SandboxUID)
	require.NoError(t, err)
	apiSock, vsockSock := filepath.Join(sbDir, "api.sock"), filepath.Join(sbDir, "vsock.sock")
	var vmState atomic.Value
	vmState.Store(vmRunning)
	var failState503 atomic.Bool
	var stateHits atomic.Int32
	serveUnixHTTP(t, apiSock, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			stateHits.Add(1)
			if failState503.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"state":"` + vmState.Load().(string) + `"}`))
		case r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"firecracker_version":"1.17.0"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/vm":
			vmState.Store(vmRunning)
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/vm/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"vsock": &VSockRequest{GuestCID: 3, UDSPath: "vsock.sock"}})
		default:
			http.NotFound(w, r)
		}
	})
	startLocalUnix(t, vsockSock, nil)
	procID, err := captureProcessIdentity(t.Context(), apiSock, os.Getpid())
	require.NoError(t, err)
	state := &SandboxState{
		Config: spec, Allocation: fastletapi.RuntimeAllocation{Network: fastletapi.NetworkAllocation{SlotID: slot.ID, NamespacePath: slot.NetNSPath}},
		Phase: PhaseRunning, PID: os.Getpid(), VMMProcessID: procID, APIAddress: apiSock,
	}
	require.NoError(t, saveState(sbDir, state))
	var procNS, vsockSt unix.Stat_t
	require.NoError(t, unix.Stat("/proc/"+strconv.Itoa(os.Getpid())+"/ns/net", &procNS))
	require.NoError(t, unix.Stat(vsockSock, &vsockSt))
	wantNat := &actionapi.NativeAttachment{
		NetNSPath: slot.NetNSPath, NetNSInode: procNS.Ino, GuestIP: "172.30.0.3",
		VsockUDSPath: vsockSock, VsockUDSDev: uint64(vsockSt.Dev), VsockUDSInode: vsockSt.Ino, VsockCID: 3,
	}

	got, err := driver.ResolveNativeAttachment(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, wantNat, got)
	require.Zero(t, stateHits.Load(), "PhaseRunning fast path must not query GET /")

	// Ordinary PhaseStarting + VMMProcessID: requires live GET / == Running (including after baseline resumePausedVM and transient 503 retry).
	state.Phase = PhaseStarting
	require.NoError(t, saveState(sbDir, state))
	for _, nonRunning := range []string{"Not started", vmPaused} {
		vmState.Store(nonRunning)
		_, err = driver.ResolveNativeAttachment(t.Context(), id)
		require.ErrorContains(t, err, "not running")
	}
	require.NoError(t, driver.RecoverRuntimeResources(t.Context(), nil, nil))
	got, err = driver.ResolveNativeAttachment(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, wantNat, got)
	failState503.Store(true)
	_, err = driver.ResolveNativeAttachment(t.Context(), id)
	require.ErrorContains(t, err, "status 503")
	failState503.Store(false)
	got, err = driver.ResolveNativeAttachment(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, wantNat, got)

	// Pinned PhaseStarting stays rejected even when VMMProcessID != "" and live GET / == Running.
	state.Config.Desired.RootfsBootDigest = "pinned"
	require.NoError(t, saveState(sbDir, state))
	_, err = driver.ResolveNativeAttachment(t.Context(), id)
	require.ErrorContains(t, err, "not active")
	state.Config.Desired.RootfsBootDigest = ""

	for _, tc := range []struct {
		phase   VMPhase
		vmmID   string
		route   int64
		wantErr string
	}{
		{PhaseStarting, "", 1, "recreate Sandbox"},
		{PhaseRunning, "", 1, "recreate Sandbox"},
		{PhaseRunning, "other-boot/1/1", 1, "process identity changed"},
		{PhaseRunning, procID, 2, "not active"},
	} {
		state.Phase, state.VMMProcessID = tc.phase, tc.vmmID
		require.NoError(t, saveState(sbDir, state))
		reqID := id
		reqID.RouteGeneration = tc.route
		_, err = driver.ResolveNativeAttachment(t.Context(), reqID)
		require.ErrorContains(t, err, tc.wantErr)
	}
}

func TestCaptureVMMProcessIdentityRetryAndFailClosed(t *testing.T) {
	delayedSock := filepath.Join(t.TempDir(), "delayed.sock")
	go func() {
		time.Sleep(25 * time.Millisecond)
		ln, err := net.Listen("unix", delayedSock)
		if err != nil {
			return
		}
		defer ln.Close()
		if conn, err := ln.Accept(); err == nil {
			_ = conn.Close()
		}
	}()
	procID, err := captureVMMProcessIdentity(t.Context(), delayedSock, os.Getpid(), time.Second)
	require.NoError(t, err)
	require.NotEmpty(t, procID)

	liveSock := filepath.Join(t.TempDir(), "live.sock")
	startLocalUnix(t, liveSock, nil)
	_, err = captureVMMProcessIdentity(t.Context(), liveSock, os.Getpid()+99999, time.Second)
	require.ErrorIs(t, err, errCaptureIdentityMismatch)
	realDriver := &Driver{launcher: ExecProcessRunner{}}
	shortCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	_, err = realDriver.captureLaunchProcessIdentity(shortCtx, filepath.Join(t.TempDir(), "missing.sock"), os.Getpid())
	require.Error(t, err)
}

func TestRecoverRootfsAdoptionCapturesVMMProcessID(t *testing.T) {
	wantID, err := capturePIDIdentity(os.Getpid())
	require.NoError(t, err)
	for _, tc := range []struct {
		name, wantID string
		pid          int
		wantPhase    VMPhase
	}{
		{"captures_matching_pid", wantID, os.Getpid(), PhaseRunning},
		{"rejects_mismatched_pid", "", os.Getpid() + 99999, PhaseStarting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDriverFixture(t)
			f.sandboxSpec.Desired.RootfsBootDigest = "pinned"
			f.driver.launcher, f.driver.newClient = ExecProcessRunner{}, NewClient
			dir, err := ensureSandboxDir(f.stateRoot, f.sandboxSpec.Identity.SandboxUID)
			require.NoError(t, err)
			api := filepath.Join(t.TempDir(), "api.sock")
			serveUnixHTTP(t, api, func(w http.ResponseWriter, r *http.Request) {
				resp := map[string]string{"/": `{"state":"Running"}`, "/version": `{"firecracker_version":"1.17.0"}`, "/machine-config": `{"vcpu_count":1,"mem_size_mib":384}`}[r.URL.Path]
				_, _ = w.Write([]byte(resp))
			})
			require.NoError(t, saveState(dir, &SandboxState{Config: f.sandboxSpec, Phase: PhaseStarting, PID: tc.pid, APIAddress: api, BootMachine: &artifacts.VMMachine{VCPUCount: 1, MemoryMiB: 384}}))
			require.NoError(t, f.driver.RecoverRuntimeResources(t.Context(), nil, nil))
			f.driver.metadataPublication.Wait()
			state, err := loadState(dir)
			require.NoError(t, err)
			require.Equal(t, tc.wantPhase, state.Phase)
			require.Equal(t, tc.wantID, state.VMMProcessID)
			if tc.wantID == "" {
				require.Contains(t, state.BootRecoveryError, "recorded VMM PID")
			} else {
				require.Empty(t, state.BootRecoveryError)
			}
		})
	}
}

type selfPIDLauncher struct{ onStart func(apiSock string) }

func (l selfPIDLauncher) Start(_ context.Context, _ string, args []string, _ string) (Process, error) {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--api-sock" && l.onStart != nil {
			l.onStart(args[i+1])
		}
	}
	return &fakeProcess{pid: os.Getpid()}, nil
}

func TestLaunchPersistsVMMProcessIDBeforeConfigure(t *testing.T) {
	f := newDriverFixture(t)
	f.prepareCachedImage(t, f.sandboxSpec.Desired.Image)
	wantID, err := capturePIDIdentity(os.Getpid())
	require.NoError(t, err)
	sbDir := filepath.Join(f.stateRoot, sandboxStateDir, f.sandboxSpec.Identity.SandboxUID)
	var seenPhase VMPhase
	var seenID string
	f.driver.newClient = NewClient
	f.driver.launcher = selfPIDLauncher{onStart: func(apiSock string) {
		serveUnixHTTP(t, apiSock, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/snapshot/load" {
				if st, sErr := loadState(sbDir); sErr == nil {
					seenPhase, seenID = st.Phase, st.VMMProcessID
				}
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}}
	_, err = f.driver.EnsureSandbox(t.Context(), ensureInput(&f.sandboxSpec))
	require.Error(t, err)
	require.Equal(t, PhaseStarting, seenPhase)
	require.Equal(t, wantID, seenID)
}
