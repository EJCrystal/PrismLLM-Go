package extension

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// runPlugin contains the complete plugin process tree in a private Windows job.
// The initial thread stays suspended until assignment, so even a short-lived
// wrapper cannot spawn descendants before kill-on-close containment is active.
func runPlugin(cmd *exec.Cmd) (err error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closePluginJob(job)) }()
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return err
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	cmd.SysProcAttr.HideWindow = true
	var startup sync.Mutex
	attached := false
	cmd.Cancel = func() error {
		startup.Lock()
		defer startup.Unlock()
		if attached {
			return windows.TerminateJobObject(job, 1)
		}
		return cmd.Process.Kill()
	}
	// CommandContext starts its cancellation watcher inside Start. Hold this lock
	// until assignment and resumption to keep cancellation from racing startup.
	startup.Lock()
	err = cmd.Start()
	if err != nil {
		startup.Unlock()
		return err
	}
	process, openErr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if openErr == nil {
		err = windows.AssignProcessToJobObject(job, process)
		windows.CloseHandle(process)
		attached = err == nil
	} else {
		err = openErr
	}
	if err == nil {
		err = resumePluginProcess(uint32(cmd.Process.Pid))
	}
	startup.Unlock()
	if err != nil {
		// A setup failure must also reap the suspended process and the stdio
		// goroutines before the process budget can be released.
		_ = cmd.Cancel()
		return errors.Join(err, cmd.Wait())
	}
	return cmd.Wait()
}

// resumePluginProcess reopens the initial thread, whose original handle is
// closed by os.StartProcess, and releases exactly the CREATE_SUSPENDED hold.
func resumePluginProcess(pid uint32) error {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}
		thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
		if err != nil {
			return err
		}
		previous, resumeErr := windows.ResumeThread(thread)
		windows.CloseHandle(thread)
		if resumeErr != nil {
			return resumeErr
		}
		if previous != 1 {
			return fmt.Errorf("unexpected plugin thread suspension count %d", previous)
		}
		return nil
	}
	return fmt.Errorf("plugin initial thread unavailable: %w", err)
}

// pluginJobAccounting follows JOBOBJECT_BASIC_ACCOUNTING_INFORMATION.
type pluginJobAccounting struct {
	totalUser, totalKernel, periodUser, periodKernel int64
	pageFaults, total, active, terminated            uint32
}

// closePluginJob terminates descendants on every return path and waits briefly
// for termination before the registry releases its process budget. Closing the
// non-inherited handle remains a final kill-on-close fallback if querying fails.
func closePluginJob(job windows.Handle) error {
	defer windows.CloseHandle(job)
	if err := windows.TerminateJobObject(job, 1); err != nil {
		return err
	}
	deadline := time.Now().Add(time.Second)
	for {
		var accounting pluginJobAccounting
		err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil)
		if err != nil || accounting.active == 0 {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("plugin process tree did not exit")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
