// Package daemon provide functions to control execution of deamons
package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gravitl/netclient/config"
	"golang.org/x/exp/slog"
)

// isDaemonProcess is set to true when the current process is the long-running
// daemon (as opposed to a short-lived CLI invocation like "netclient join").
// This lets restart logic choose between self-signalling (safe inside the
// daemon) and going through the service manager (required from CLI).
var isDaemonProcess bool

// SetDaemonMode marks the current process as the running daemon.
func SetDaemonMode() {
	isDaemonProcess = true
}

// IsDaemonProcess reports whether this process is the long-running daemon.
func IsDaemonProcess() bool {
	return isDaemonProcess
}

var (
	inProcessResetMu sync.Mutex
	inProcessResetFn func(done chan struct{})
	// resetBusy counts queued + in-flight in-process resets. Connect must wait
	// until this is 0 so closeRoutines cannot Close() an adapter Connect just created.
	resetBusy atomic.Int32
)

// SetInProcessReset registers the function the daemon uses to rebuild its
// goroutines without exiting. The callback receives a channel to close when
// the rebuild has finished. A Windows service restart drops the desktop API.
func SetInProcessReset(fn func(done chan struct{})) {
	inProcessResetMu.Lock()
	inProcessResetFn = fn
	inProcessResetMu.Unlock()
}

// BeginInProcessReset marks a reset as busy (queued or running). Pair with
// EndInProcessReset when the rebuild finishes. SIGHUP uses this around
// resetDaemonInProcess; RequestInProcessReset uses it from enqueue until done.
func BeginInProcessReset() {
	resetBusy.Add(1)
}

// EndInProcessReset clears one BeginInProcessReset. Unmatched Ends are a
// no-op: never go negative and never Store(0), which could wipe a concurrent
// BeginInProcessReset that landed between Add(-1) and the clamp.
func EndInProcessReset() {
	for {
		n := resetBusy.Load()
		if n <= 0 {
			return
		}
		if resetBusy.CompareAndSwap(n, n-1) {
			return
		}
	}
}

// InProcessResetBusy reports whether a daemon rebuild is queued or running.
func InProcessResetBusy() bool {
	return resetBusy.Load() > 0
}

// WaitInProcessResetIdle blocks until no in-process reset is queued/running,
// or until timeout. Used by Connect so enroll reset cannot tear down the iface.
func WaitInProcessResetIdle(timeout time.Duration) error {
	if !InProcessResetBusy() {
		return nil
	}
	slog.Info("waiting for daemon in-process reset before continuing",
		"timeout", timeout.String())
	deadline := time.Now().Add(timeout)
	for InProcessResetBusy() {
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for daemon reset")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

// RequestInProcessReset asks the daemon to rebuild in place and reports when
// that rebuild has finished. Nil means no daemon is listening.
func RequestInProcessReset() <-chan struct{} {
	inProcessResetMu.Lock()
	fn := inProcessResetFn
	inProcessResetMu.Unlock()
	if fn == nil {
		return nil
	}
	done := make(chan struct{})
	// Busy from enqueue until the daemon closes done after resetDaemonInProcess,
	// covering the gap before the daemon loop picks up the request.
	BeginInProcessReset()
	fn(done)
	out := make(chan struct{})
	go func() {
		<-done
		EndInProcessReset()
		close(out)
	}()
	return out
}

// Install - Calls the correct function to install the netclient as a daemon service on the given operating system.
func Install() error {
	return install()
}

// Restart - restarts a system daemon
func Restart() error {
	logRestartRequest("restart")
	return restart()
}

// Start - starts system daemon using signals (unix) or init system (windows)
func Start() error {
	return start()
}

// HardRestart - restarts system daemon using init system
func HardRestart() error {
	logRestartRequest("hard restart")
	return hardRestart()
}

// logRestartRequest names the caller. On Windows, soft Restart keeps uiapi up;
// HardRestart / CLI Restart still bounce WinSW and drop :61820.
func logRestartRequest(kind string) {
	caller := "unknown"
	if pc, file, line, ok := runtime.Caller(2); ok {
		name := "unknown"
		if fn := runtime.FuncForPC(pc); fn != nil {
			name = fn.Name()
		}
		caller = fmt.Sprintf("%s (%s:%d)", name, filepath.Base(file), line)
	}
	note := ""
	if runtime.GOOS == "windows" {
		if kind == "hard restart" || !IsDaemonProcess() {
			note = " (Windows: WinSW stop/start; uiapi :61820 will drop)"
		} else {
			note = " (Windows: soft in-process reset; uiapi stays up)"
		}
	}
	slog.Debug("daemon", "kind", kind, "requested by", caller+note)
}

// Stop - stops a system daemon
func Stop() error {
	return stop()
}

func CleanUp() error {
	return cleanUp()
}

// RemoveAllLockFiles - removes all lock files used by netclient
func RemoveAllLockFiles() {
	// remove config lockfile
	lockfile := filepath.Join(os.TempDir(), config.ConfigLockfile)
	err := os.Remove(lockfile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("failed to remove config lockfile", "err", err)
	}

	// remove node lockfile
	lockfile = filepath.Join(os.TempDir(), config.NodeLockfile)
	err = os.Remove(lockfile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("failed to remove node lockfile", "err", err)
	}

	// remove server lockfile
	lockfile = filepath.Join(os.TempDir(), config.ServerLockfile)
	err = os.Remove(lockfile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("failed to remove server lockfile", "err", err)
	}

	// remove netclient lock file
	lockfile = filepath.Join(os.TempDir(), "netclient-lock")
	err = os.Remove(lockfile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("failed to remove netclient lockfile", "err", err)
	}
}
