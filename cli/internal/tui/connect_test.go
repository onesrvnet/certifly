package tui

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

// The shell gets an empty screen, and nothing that was on it is erased.
func TestShellStartsOnAnEmptyScreen(t *testing.T) {
	var out bytes.Buffer
	c := &cleanShell{exec.Command("/bin/echo", "welcome"), 30}
	c.SetStdout(&out)
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.HasSuffix(got, "\x1b[Hwelcome\n") || strings.Count(got, "\n") != 31 || strings.Contains(got, "\x1b[2J") {
		t.Fatalf("wrote %q", got)
	}
}
