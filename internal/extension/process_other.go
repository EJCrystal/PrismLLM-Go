//go:build !unix && !windows

package extension

import (
	"errors"
	"os/exec"
)

// runPlugin refuses execution on platforms without process-tree containment.
func runPlugin(cmd *exec.Cmd) error {
	return errors.New("process plugins are unavailable on this platform")
}
