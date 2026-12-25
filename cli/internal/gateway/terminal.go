package gateway

import (
	"io"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/tui"
)

// terminal is what a client asked for on a channel before the host gets the channel. In the
// meantime the gateway can show something there itself.
type terminal struct {
	// pty is nil when the client has no terminal.
	pty *ptyRequest
	env []*ssh.Request
	// vars are the variables that say what the terminal can show.
	vars []string
	// start is the request for the shell, the command or the subsystem.
	start *ssh.Request
}

// gather answers the client's requests up to the one that starts something, which it leaves open. It reports false when
// the client closed the channel first.
func gather(requests <-chan *ssh.Request) (*terminal, bool) {
	t := &terminal{}
	for req := range requests {
		reply := false
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			if reply = t.pty == nil && ssh.Unmarshal(req.Payload, &p) == nil; reply {
				t.pty = &p
			}
		case "env":
			// The host decides itself which of these it takes.
			if len(t.env) < 100 {
				reply = true
				t.env = append(t.env, &ssh.Request{Type: "env", Payload: req.Payload})
				if v := terminalVar(req.Payload); v != "" {
					t.vars = append(t.vars, v)
				}
			}
		case "window-change":
			t.resize(req)
		case "shell", "exec", "subsystem":
			t.start = req
			return t, true
		}
		if req.WantReply {
			_ = req.Reply(reply, nil)
		}
	}
	return nil, false
}

// use tells the client that its request goes through, before the gateway writes to it.
func (t *terminal) use() {
	if t.start.WantReply {
		_ = t.start.Reply(true, nil)
		t.start.WantReply = false
	}
}

// interactive reports whether someone can read and answer there.
func (t *terminal) interactive() bool { return t.pty != nil && t.start.Type != "subsystem" }

func (t *terminal) resize(req *ssh.Request) bool {
	var w windowChange
	if t.pty == nil || ssh.Unmarshal(req.Payload, &w) != nil {
		return false
	}
	t.pty.Cols, t.pty.Rows, t.pty.Width, t.pty.Height = w.Cols, w.Rows, w.Width, w.Height
	return true
}

func (t *terminal) size() (cols, rows int) {
	return int(orDefault(t.pty.Cols, 80)), int(orDefault(t.pty.Rows, 24))
}

// hold follows size changes while the gateway shows something on the terminal, until settle is
// called. gone is called when the client closes the channel. The screen still needs its input.
func (t *terminal) hold(requests <-chan *ssh.Request, out io.Writer, gone func()) (screen tui.Screen, settle func()) {
	resized := make(chan [2]int, 1)
	screen = tui.Screen{Output: out, Env: append(t.vars[:len(t.vars):len(t.vars)], "TERM="+t.pty.Term), Resized: resized}
	screen.Width, screen.Height = t.size()
	settled, watching := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watching)
		for {
			select {
			case <-settled:
				return
			case req, open := <-requests:
				if !open {
					gone()
					return
				}
				if req.Type == "window-change" && t.resize(req) {
					cols, rows := t.size()
					// Only the newest size counts.
					select {
					case <-resized:
					default:
					}
					resized <- [2]int{cols, rows}
				}
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()
	return screen, sync.OnceFunc(func() { close(settled); <-watching })
}

// replay is what the host has to be asked for.
func (t *terminal) replay() []*ssh.Request {
	var out []*ssh.Request
	if t.pty != nil {
		out = append(out, &ssh.Request{Type: "pty-req", Payload: ssh.Marshal(*t.pty)})
	}
	return append(append(out, t.env...), t.start)
}

// terminalVar is the variable of an env request as NAME=value, if it says what the terminal can show.
func terminalVar(payload []byte) string {
	var v struct{ Name, Value string }
	if ssh.Unmarshal(payload, &v) != nil || v.Name != "COLORTERM" && v.Name != "NO_COLOR" {
		return ""
	}
	return v.Name + "=" + v.Value
}

// knownTerm replaces the names of newer terminals. Most hosts have no terminfo entry for them, and
// programs like clear and top then stop with "unknown terminal type". These terminals all
// understand what xterm-256color does.
func knownTerm(term string) string {
	switch term {
	case "xterm-ghostty", "ghostty", "xterm-kitty", "wezterm", "alacritty", "alacritty-direct", "foot", "foot-extra", "contour", "rio":
		return "xterm-256color"
	}
	return term
}
