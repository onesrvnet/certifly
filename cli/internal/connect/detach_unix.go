//go:build !windows

package connect

import (
	"os/exec"
	"syscall"
)

// detach gives ssh a session of its own, so it can neither read from nor write to the terminal
// behind the screen, and Ctrl+C reaches only the TUI.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// kill ends a detached program and what it started. ssh leaves the talking to a YubiKey to a helper,
// which would keep the key blinking and busy.
func kill(cmd *exec.Cmd) {
	if syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) != nil {
		_ = cmd.Process.Kill()
	}
}
