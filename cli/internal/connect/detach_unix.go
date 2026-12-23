//go:build !windows

package connect

import (
	"os/exec"
	"syscall"
)

// detach gives ssh a session of its own, so it can neither read from nor write to the terminal
// behind the screen, and Ctrl+C reaches only the TUI.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
