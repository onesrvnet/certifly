package tui

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/onesrvnet/certifly/cli/internal/connect"
	"github.com/onesrvnet/certifly/cli/internal/fake"
)

func TestMain(m *testing.M) {
	// The stand-in for ssh-keygen starts this program to ask for the PIN.
	if code, ran := connect.Askpass(); ran {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// yubiKeygen puts a stand-in for ssh-keygen in place. It finds a YubiKey once the file "plugged"
// is in the returned folder, takes the PIN 1234, and waits for the file "touched".
func yubiKeygen(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var blob []byte
	point := make([]byte, 32)
	_, _ = rand.Read(point)
	for _, part := range [][]byte{[]byte("sk-ssh-ed25519@openssh.com"), point, []byte("ssh:certifly")} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(part)))
		blob = append(blob, part...)
	}
	script := fmt.Sprintf(`#!/bin/sh
cd %q
echo $$ > pid
if [ ! -e plugged ]; then echo "Key enrollment failed: device not found" >&2; exit 255; fi
for try in 1 2 3; do
  pin=$("$SSH_ASKPASS" "Enter PIN for authenticator: ") || exit 255
  [ "$pin" = 1234 ] && break
done
while [ ! -e touched ]; do /bin/sleep 0.05; done
for path; do :; done
echo handle > "$path"
echo "sk-ssh-ed25519@openssh.com %s certifly:sk" > "$path.pub"
`, dir, base64.StdEncoding.EncodeToString(blob))
	if err := os.WriteFile(filepath.Join(dir, "ssh-keygen"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERTIFLY_OPENSSH_DIR", dir)
	return dir
}

// screen runs the TUI's commands for real, timers included, until the frame shows a text.
type screen struct {
	t    *testing.T
	m    tea.Model
	msgs chan tea.Msg
}

func (s *screen) run(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	go func() {
		switch msg := cmd().(type) {
		case nil:
		case tea.BatchMsg:
			for _, c := range msg {
				s.run(c)
			}
		default:
			s.msgs <- msg
		}
	}()
}

func (s *screen) press(k string) {
	var cmd tea.Cmd
	s.m, cmd = s.m.Update(key(k))
	s.run(cmd)
}

func (s *screen) until(text string) string {
	s.t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		if out := frame(s.m); strings.Contains(out, text) {
			s.t.Log("\n" + out)
			return out
		}
		select {
		case msg := <-s.msgs:
			var cmd tea.Cmd
			s.m, cmd = s.m.Update(msg)
			s.run(cmd)
		case <-timeout:
			s.t.Fatalf("%q never came up in\n%s", text, frame(s.m))
		}
	}
}

func put(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRegisteringStaysOnScreenUntilTheKeyIsMade(t *testing.T) {
	if !connect.Supported() {
		t.Skip("ssh-keygen gets the terminal here")
	}
	srv := fake.New()
	defer srv.Close()
	m, _ := signedIn(t, srv, 100, 30)
	dir := yubiKeygen(t)
	s := &screen{t, m, make(chan tea.Msg, 100)}
	s.press("3")
	s.press("y")
	s.until("No YubiKey found")
	put(t, dir, "plugged")
	s.until("Enter the PIN of your YubiKey")
	for _, c := range "99" {
		s.press(string(c))
	}
	if strings.Contains(frame(s.m), "99") {
		t.Fatal("the PIN is readable")
	}
	s.press("enter")
	s.until("That PIN was wrong")
	for _, c := range "1234" {
		s.press(string(c))
	}
	s.press("enter")
	s.until("Touch the gold disc")
	put(t, dir, "touched")
	s.until("K X T P - M Z R L")
	s.until("Added the key")
	if _, err := os.Stat(filepath.Join(os.Getenv("CERTIFLY_CONFIG_DIR"), "id_ed25519_sk")); err != nil {
		t.Fatal(err)
	}
}

func TestCancellingARegistrationEndsKeygenAndLeavesNoFiles(t *testing.T) {
	if !connect.Supported() {
		t.Skip("ssh-keygen gets the terminal here")
	}
	srv := fake.New()
	defer srv.Close()
	m, _ := signedIn(t, srv, 100, 30)
	dir := yubiKeygen(t)
	put(t, dir, "plugged")
	s := &screen{t, m, make(chan tea.Msg, 100)}
	s.press("3")
	s.press("y")
	s.until("Enter the PIN")
	pid, _ := os.ReadFile(filepath.Join(dir, "pid"))
	s.press("esc")
	s.until("Registered")
	if left, _ := filepath.Glob(filepath.Join(os.Getenv("CERTIFLY_CONFIG_DIR"), "id_ed25519_sk*")); len(left) > 0 {
		t.Fatalf("left behind: %v", left)
	}
	if alive(strings.TrimSpace(string(pid))) {
		t.Fatal("ssh-keygen still runs")
	}
}

// alive reports whether a process with this id runs.
func alive(pid string) bool { return exec.Command("/bin/ps", "-p", pid).Run() == nil }

func TestYubiKeyDrawings(t *testing.T) {
	u := &ui{theme: NewTheme(true), motion: true, started: time.Now()}
	for ms := 0; ms < 4000; ms += 100 {
		u.now = u.started.Add(time.Duration(ms) * time.Millisecond)
		for i, line := range u.yubiKey(false) {
			if at := strings.IndexAny(ansi.Strip(line), "┌│▯└"); at < 0 || ansiWidth(ansi.Strip(line)[:at]) != yubiPort {
				t.Fatalf("%d ms: the port is not in its place on line %d: %q", ms, i, ansi.Strip(line))
			}
		}
		if w := ansiWidth(u.smallYubiKey(false)); w != 18 {
			t.Fatalf("%d ms: the small drawing is %d wide", ms, w)
		}
	}
	for _, ms := range []int{0, 700, 1500} {
		u.now = u.started.Add(time.Duration(ms) * time.Millisecond)
		t.Log("\n" + ansi.Strip(strings.Join(append(u.yubiKey(false), u.smallYubiKey(false), u.smallYubiKey(true)), "\n")))
	}
}
