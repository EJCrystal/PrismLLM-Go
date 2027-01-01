//go:build unix || windows

package extension

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPluginProcessHelper supplies wrappers and descendants without a shell or
// environment switch, matching the registry's empty-environment execution.
func TestPluginProcessHelper(t *testing.T) {
	separator := -1
	for i, arg := range os.Args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator == -1 {
		return
	}
	args := os.Args[separator+1:]
	if args[0] == "hold" {
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	executable, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	childArgs := []string{"-test.run=^TestPluginProcessHelper$", "--", "hold"}
	if args[0] == "relay" {
		childArgs = []string{"-test.run=^TestPluginProcessHelper$", "--", "return", args[1]}
	}
	child := exec.Command(executable, childArgs...)
	if args[0] == "pipe" {
		child.Stdout = os.Stdout
	}
	if err := child.Start(); err != nil {
		os.Exit(3)
	}
	if args[0] == "relay" {
		if child.Wait() != nil {
			os.Exit(4)
		}
	} else if os.WriteFile(args[1], []byte(strconv.Itoa(child.Process.Pid)), 0600) != nil {
		os.Exit(5)
	}
	if args[0] == "wait" {
		time.Sleep(30 * time.Second)
	}
	os.Stdout.WriteString(`{"status":"ok"}`)
	os.Exit(0)
}

// pluginTestCommand creates a helper whose descendants inherit process-group
// or job containment exactly as real JVM and interpreter wrappers do.
func pluginTestCommand(t *testing.T, ctx context.Context, mode, pidFile string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPluginProcessHelper$", "--", mode, pidFile)
	cmd.Env = []string{}
	cmd.WaitDelay = 80 * time.Millisecond
	var output bytes.Buffer
	cmd.Stdout = &output
	return cmd, &output
}

// pluginTestPID waits for a descendant started by the helper, registering a
// fallback cleanup so a regression cannot leave the test's helper running.
func pluginTestPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(path); err == nil {
			pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err == nil {
				t.Cleanup(func() {
					if t.Failed() && pluginTestProcessAlive(pid) {
						if process, err := os.FindProcess(pid); err == nil {
							_ = process.Kill()
							_ = process.Release()
						}
					}
				})
				return pid
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("plugin descendant did not start")
	return 0
}

// assertPluginDescendantExited accepts reaped processes and Unix zombies, which
// no longer execute or retain connections and are reaped by the system parent.
func assertPluginDescendantExited(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !pluginTestProcessAlive(pid) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("plugin descendant %d survived the call", pid)
}

// TestPluginCancellationReapsDescendants covers explicit cancellation and
// request deadlines after the wrapper has already started another process.
func TestPluginCancellationReapsDescendants(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var ctx context.Context
			var cancel context.CancelFunc
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			pidFile := filepath.Join(t.TempDir(), "child.pid")
			cmd, _ := pluginTestCommand(t, ctx, "wait", pidFile)
			done := make(chan error, 1)
			go func() { done <- runPlugin(cmd) }()
			pid := pluginTestPID(t, pidFile)
			if mode == "cancel" {
				cancel()
			}
			select {
			case err := <-done:
				if err == nil || ctx.Err() == nil {
					t.Fatalf("cancellation returned %v (context %v)", err, ctx.Err())
				}
			case <-time.After(4 * time.Second):
				t.Fatal("plugin did not stop after cancellation")
			}
			assertPluginDescendantExited(t, pid)
		})
	}
}

// TestPluginWrapperExitReapsDescendants exercises successful wrappers, inherited
// stdout keeping WaitDelay active, and an already-exited intermediate process.
func TestPluginWrapperExitReapsDescendants(t *testing.T) {
	for _, mode := range []string{"return", "pipe", "relay"} {
		t.Run(mode, func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "child.pid")
			cmd, output := pluginTestCommand(t, t.Context(), mode, pidFile)
			err := runPlugin(cmd)
			if mode == "pipe" {
				if !errors.Is(err, exec.ErrWaitDelay) {
					t.Fatalf("inherited stdout returned %v, want WaitDelay", err)
				}
			} else if err != nil || output.String() != `{"status":"ok"}` {
				t.Fatalf("wrapper returned %v, output %q", err, output.String())
			}
			assertPluginDescendantExited(t, pluginTestPID(t, pidFile))
		})
	}
}

// TestPluginStartupFailureReleasesSlot verifies startup and pre-start
// cancellation do not consume the registry's bounded process capacity.
func TestPluginStartupFailureReleasesSlot(t *testing.T) {
	registry := Registry{slots: make(chan struct{}, 1)}
	plugin := Plugin{path: filepath.Join(t.TempDir(), "missing")}
	for range 2 {
		if err := registry.Call(t.Context(), plugin, nil, new(any)); err == nil {
			t.Fatal("missing plugin started")
		}
		if len(registry.slots) != 0 {
			t.Fatal("failed plugin retained its process slot")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd, _ := pluginTestCommand(t, ctx, "return", filepath.Join(t.TempDir(), "never.pid"))
	if err := runPlugin(cmd); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled startup returned %v", err)
	}
}
