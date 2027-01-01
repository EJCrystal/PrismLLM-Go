//go:build unix

package extension

import (
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// pluginTestProcessAlive excludes Linux zombies, which await system-parent
// reaping after the plugin's own parent has already exited.
func pluginTestProcessAlive(pid int) bool {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return false
	}
	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
			_, state, ok := strings.Cut(string(raw), ") ")
			if ok && strings.HasPrefix(state, "Z") {
				return false
			}
		}
	}
	return true
}
