//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	fastletnetwork "fast-sandbox/internal/fastlet/network"
	actionapi "fast-sandbox/internal/protocol/action"
	fastletapi "fast-sandbox/internal/protocol/fastlet"
	runtimecontract "fast-sandbox/internal/runtime/contract"
)

const resolveAnchoredSafe = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

func (d *Driver) captureLaunchProcessIdentity(ctx context.Context, socket string, pid int) (string, error) {
	if _, realProc := d.launcher.(ExecProcessRunner); !realProc {
		procID, _ := captureProcessIdentity(ctx, socket, pid)
		return procID, nil
	}
	return captureVMMProcessIdentity(ctx, socket, pid, firecrackerSocketWaitTimeout)
}

func captureVMMProcessIdentity(ctx context.Context, socket string, pid int, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for interval := socketPollInitialInterval; ; interval = min(interval*2, socketPollMaxInterval) {
		procID, err := captureProcessIdentity(ctx, socket, pid)
		if err == nil || errors.Is(err, errCaptureIdentityMismatch) {
			return procID, err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return "", fmt.Errorf("capture Firecracker VMM process identity: %w", err)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(min(interval, rem)):
		}
	}
}

// ResolveNativeAttachment verifies the live Firecracker VMM, netns, and vsock UDS for identity; pre-upgrade VMs without VMMProcessID fail closed.
func (d *Driver) ResolveNativeAttachment(ctx context.Context, identity fastletapi.SandboxIdentity) (*actionapi.NativeAttachment, error) {
	if identity.SandboxUID == "" || identity.FastletPodUID == "" || identity.RuntimeInstanceID == "" ||
		identity.InstanceGeneration <= 0 || identity.AssignmentAttempt <= 0 || identity.RouteGeneration <= 0 || validateSandboxID(identity.SandboxUID) != nil {
		return nil, errors.New("incomplete or invalid Sandbox identity for native attachment")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, firecrackerSocketWaitTimeout)
		defer cancel()
	}
	d.mu.RLock()
	stateRoot, nm := d.config.StateRoot, d.networkManager
	d.mu.RUnlock()
	release, err := lockSandboxLifecycle(ctx, stateRoot, identity.SandboxUID)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := checkSandboxCaptureFence(stateRoot, identity.SandboxUID); err != nil {
		return nil, err
	}
	dir := filepath.Join(stateRoot, sandboxStateDir, identity.SandboxUID)
	state, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	ordinaryStarting := state.Phase == PhaseStarting && state.Config.Desired.RootfsBootDigest == ""
	if !runtimecontract.SameRuntimeIdentity(state.Config.Identity, identity) ||
		(state.Phase != PhaseRunning && !ordinaryStarting) || state.BootRecoveryError != "" || state.PID <= 0 || state.APIAddress == "" {
		return nil, errors.New("Firecracker runtime is not active for this Sandbox identity")
	}
	if state.VMMProcessID == "" {
		return nil, errors.New("Firecracker VMM process identity is not recorded; recreate Sandbox to attach native handlers")
	}
	apiAddr, baseDir := filepath.Clean(state.APIAddress), filepath.Dir(filepath.Clean(state.APIAddress))
	if !filepath.IsAbs(apiAddr) || !isPathWithinDir(baseDir, stateRoot) || baseDir == filepath.Clean(stateRoot) {
		return nil, errors.New("Firecracker API socket escapes sandbox runtime root")
	}
	slot, err := d.validateNativeAttachmentSlot(nm, state, identity)
	if err != nil {
		return nil, err
	}
	procID, nat, err := verifyVMMAPIAndVsock(ctx, stateRoot, dir, baseDir, filepath.Base(apiAddr), state.PID, ordinaryStarting)
	if err != nil {
		return nil, err
	} else if procID != state.VMMProcessID {
		return nil, errors.New("Firecracker VMM process identity changed")
	}
	if nsIno, err := verifyVMMNetNS(slot.NetNSPath, state.PID); err != nil {
		return nil, err
	} else if afterID, err := capturePIDIdentity(state.PID); err != nil || afterID != procID {
		return nil, errors.New("Firecracker VMM process exited during native attachment verification")
	} else {
		nat.NetNSPath, nat.NetNSInode, nat.GuestIP = slot.NetNSPath, nsIno, slot.GuestIP
	}
	return nat, nil
}

func (d *Driver) validateNativeAttachmentSlot(nm *fastletnetwork.Manager, state *SandboxState, identity fastletapi.SandboxIdentity) (*fastletnetwork.Slot, error) {
	if nm == nil {
		return nil, errors.New("network manager is not initialized")
	}
	slot, ok := nm.Lookup(identity.SandboxUID)
	if !ok || slot == nil || slot.Phase != fastletnetwork.SlotPhaseBound || slot.ID != state.Allocation.Network.SlotID ||
		!slot.Owner.Equal(d.networkOwner(&state.Config)) || (slot.OwnerPodUID != "" && slot.OwnerPodUID != identity.FastletPodUID) {
		return nil, errors.New("network slot is not bound to this Sandbox identity")
	}
	if ip, ipErr := netip.ParseAddr(slot.GuestIP); !filepath.IsAbs(slot.NetNSPath) || filepath.Clean(slot.NetNSPath) != slot.NetNSPath || ipErr != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return nil, errors.New("invalid slot netns path or baked guest IP for native attachment")
	}
	return slot, nil
}

func verifyVMMNetNS(netnsPath string, pid int) (uint64, error) {
	base := filepath.Base(netnsPath)
	if base == "" || base == "." || base == "/" || base == ".." {
		return 0, errors.New("invalid slot netns path")
	}
	parentFD, err := unix.Open(filepath.Dir(netnsPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open netns root: %w", err)
	}
	defer unix.Close(parentFD)
	pathFD, err := unix.Openat2(parentFD, base, &unix.OpenHow{Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: resolveAnchoredSafe})
	if err != nil {
		return 0, fmt.Errorf("pin slot netns: %w", err)
	}
	defer unix.Close(pathFD)
	var pathSt, nsSt, procNS unix.Stat_t
	var fsSt unix.Statfs_t
	if err := unix.Fstat(pathFD, &pathSt); err != nil || pathSt.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, errors.New("slot netns entry is not a regular nsfs file")
	} else if err := unix.Fstatfs(pathFD, &fsSt); err != nil || fsSt.Type != unix.NSFS_MAGIC {
		return 0, errors.New("slot netns entry is not nsfs")
	}
	nsFD, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", pathFD), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open slot netns: %w", err)
	}
	defer unix.Close(nsFD)
	if err := unix.Fstat(nsFD, &nsSt); err != nil || nsSt.Dev != pathSt.Dev || nsSt.Ino != pathSt.Ino {
		return 0, errors.New("slot netns identity changed while opening")
	} else if nsType, err := unix.IoctlRetInt(nsFD, unix.NS_GET_NSTYPE); err != nil || nsType != unix.CLONE_NEWNET {
		return 0, errors.New("slot namespace entry is not a network namespace")
	} else if err := unix.Stat(fmt.Sprintf("/proc/%d/ns/net", pid), &procNS); err != nil || procNS.Dev != nsSt.Dev || procNS.Ino != nsSt.Ino {
		return 0, errors.New("Firecracker VMM is not running in the Sandbox network namespace")
	}
	return nsSt.Ino, nil
}

func openPinnedSocket(baseFD int, rel string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	if rel == "" || rel == "." || rel == "/" || rel == ".." {
		return -1, st, errors.New("invalid relative socket path")
	}
	fd, err := unix.Openat2(baseFD, rel, &unix.OpenHow{Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: resolveAnchoredSafe})
	if err != nil {
		return -1, st, err
	}
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		_ = unix.Close(fd)
		return -1, st, errors.New("path is not a Unix socket")
	}
	return fd, st, nil
}

func verifyVMMAPIAndVsock(ctx context.Context, stateRoot, sandboxDir, baseDir, apiBase string, pid int, requireRunning bool) (string, *actionapi.NativeAttachment, error) {
	baseFD, err := unix.Open(baseDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", nil, fmt.Errorf("open VMM runtime dir: %w", err)
	}
	defer unix.Close(baseFD)
	apiFD, _, err := openPinnedSocket(baseFD, apiBase)
	if err != nil {
		return "", nil, fmt.Errorf("pin VMM API socket: %w", err)
	}
	defer unix.Close(apiFD)
	dials, maxDials := 0, 1
	if requireRunning {
		maxDials = 2
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			if dials >= maxDials {
				return nil, errors.New("unexpected redial on Firecracker API socket")
			}
			dials++
			conn, err := (&net.Dialer{}).DialContext(dialCtx, "unix", fmt.Sprintf("/proc/self/fd/%d", apiFD))
			if err != nil {
				return nil, err
			}
			var cred *unix.Ucred
			var credErr error
			if raw, err := conn.(*net.UnixConn).SyscallConn(); err != nil || raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || credErr != nil || cred == nil || int(cred.Pid) != pid {
				_ = conn.Close()
				return nil, errors.New("Firecracker API socket peer PID does not match recorded VMM")
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	getJSON := func(path string, out any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+path, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out) != nil {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}
	if requireRunning {
		var info instanceInfoResponse
		if err := getJSON("/", &info); err != nil {
			return "", nil, fmt.Errorf("query Firecracker VM state: %w", err)
		} else if info.State != vmRunning {
			return "", nil, fmt.Errorf("Firecracker VMM is not running (state %q)", info.State)
		}
	}
	var cfg struct {
		VSock *VSockRequest `json:"vsock"`
	}
	if err := getJSON("/vm/config", &cfg); err != nil {
		return "", nil, fmt.Errorf("query Firecracker VM config: %w", err)
	} else if dials != maxDials {
		return "", nil, errors.New("unexpected Firecracker API dial count")
	}
	procID, err := capturePIDIdentity(pid)
	if err != nil {
		return "", nil, fmt.Errorf("capture Firecracker VMM process identity: %w", err)
	}
	if cfg.VSock == nil || cfg.VSock.GuestCID < 3 || cfg.VSock.GuestCID == ^uint32(0) || cfg.VSock.UDSPath == "" {
		return "", nil, errors.New("Firecracker VMM has no valid virtio-vsock device")
	}
	vsockPath, rel, err := resolveVMMVsockPath(baseDir, stateRoot, cfg.VSock.UDSPath, baseDir != filepath.Clean(sandboxDir))
	if err != nil {
		return "", nil, err
	}
	vsockFD, st, err := openPinnedSocket(baseFD, rel)
	if err != nil {
		return "", nil, fmt.Errorf("pin VMM vsock socket: %w", err)
	}
	defer unix.Close(vsockFD)
	if peerPID, err := captureSocketPID(ctx, fmt.Sprintf("/proc/self/fd/%d", vsockFD)); err != nil || peerPID != pid {
		return "", nil, errors.New("Firecracker vsock socket peer PID does not match recorded VMM")
	}
	return procID, &actionapi.NativeAttachment{VsockUDSPath: vsockPath, VsockUDSDev: uint64(st.Dev), VsockUDSInode: st.Ino, VsockCID: cfg.VSock.GuestCID}, nil
}

func resolveVMMVsockPath(baseDir, stateRoot, rawPath string, jailed bool) (string, string, error) {
	if rawPath == "" || strings.ContainsRune(rawPath, 0) || slices.Contains(strings.Split(rawPath, "/"), "..") {
		return "", "", errors.New("invalid Firecracker vsock socket path")
	}
	hostPath := filepath.Clean(rawPath)
	if !filepath.IsAbs(rawPath) {
		hostPath = filepath.Join(baseDir, rawPath)
	} else if jailed {
		hostPath = filepath.Join(baseDir, strings.TrimPrefix(hostPath, "/"))
	}
	rel, err := filepath.Rel(baseDir, hostPath)
	if err != nil || !isPathWithinDir(hostPath, stateRoot) || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", errors.New("Firecracker vsock socket escapes sandbox runtime root")
	}
	return hostPath, rel, nil
}
