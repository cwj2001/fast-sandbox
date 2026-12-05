//go:build !linux

package firecracker

import (
	"context"
	"errors"

	actionapi "fast-sandbox/internal/protocol/action"
	fastletapi "fast-sandbox/internal/protocol/fastlet"
)

func (*Driver) captureLaunchProcessIdentity(context.Context, string, int) (string, error) {
	return "", nil
}

// ResolveNativeAttachment requires Linux nsfs and Firecracker /proc inspection.
func (*Driver) ResolveNativeAttachment(context.Context, fastletapi.SandboxIdentity) (*actionapi.NativeAttachment, error) {
	return nil, errors.New("Firecracker native attachment resolution requires Linux")
}
