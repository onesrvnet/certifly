package tui

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/onesrvnet/certifly/cli/internal/api"
)

// The shell gets an empty screen, and nothing that was on it is erased.
func TestShellStartsOnAnEmptyScreen(t *testing.T) {
	var out bytes.Buffer
	c := &cleanShell{Cmd: exec.Command("/bin/echo", "welcome"), height: 30}
	c.SetStdout(&out)
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.HasSuffix(got, "\x1b[Hwelcome\n") || strings.Count(got, "\n") != 31 || strings.Contains(got, "\x1b[2J") {
		t.Fatalf("wrote %q", got)
	}
}

// When the gateway says why there is no shell, that is what the TUI shows afterwards.
func TestEndingSaysWhatTheGatewaySaid(t *testing.T) {
	for _, c := range []struct{ name, script, want string }{
		{"refused by the host", `printf '\r\ncertifly: The host web1.corp did not accept the login root.\r\n' >&2; exit 255`, "web1.corp did not accept the login root"},
		{"cut off", `printf 'certifly: this session is recorded\r\n' >&2; exit 255`, "Lost the connection to web1.corp"},
		{"last command failed", `printf 'certifly: this session is recorded\r\n' >&2; exit 3`, "web1.corp, "},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out, errs bytes.Buffer
			sh := &cleanShell{Cmd: exec.Command("/bin/sh", "-c", c.script), height: 5}
			sh.SetStdout(&out)
			sh.SetStderr(&errs)
			err := sh.Run()
			msg := shellMsg{to: connectTarget{host: api.ReachableHost{Name: "web1.corp"}}, started: time.Now(), err: err, problem: sh.said.problem()}
			if got, _ := msg.ending(); !strings.HasPrefix(got, c.want) {
				t.Errorf("ending %q", got)
			}
			if !strings.Contains(errs.String(), "certifly: ") {
				t.Error("the message is missing from the terminal")
			}
		})
	}
}
