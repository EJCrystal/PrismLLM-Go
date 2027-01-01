//go:build unix

package extension

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// runPlugin keeps the plugin and ordinary descendants in a dedicated process
// group. Cancellation and completion both kill the group, including children
// that outlive the wrapper or keep its stdout pipe open past WaitDelay.
func runPlugin(cmd *exec.Cmd) error {
	attributes := syscall.SysProcAttr{}
	if cmd.SysProcAttr != nil {
		attributes = *cmd.SysProcAttr
	}
	attributes.Setpgid, attributes.Pgid = true, 0
	cmd.SysProcAttr = &attributes
	cmd.Cancel = func() error { return killPluginGroup(cmd.Process.Pid) }
	if err := cmd.Start(); err != nil {
		return err
	}
	// Wait joins os/exec's cancellation watcher before returning, so cleanup
	// cannot race a late Cancel call that targets a recycled process group.
	err := cmd.Wait()
	cleanup := killPluginGroup(cmd.Process.Pid)
	if errors.Is(cleanup, os.ErrProcessDone) {
		cleanup = nil
	}
	return errors.Join(err, cleanup)
}

// killPluginGroup signals only the group created for a successfully started
// plugin. Missing groups use os/exec's already-finished cancellation sentinel.
func killPluginGroup(pid int) error {
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}
