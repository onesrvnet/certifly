package connect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/onesrvnet/certifly/cli/internal/safetext"
)

// askpassEnv names the socket for the helper; when it is set, certifly runs as ssh's askpass program.
const askpassEnv = "CERTIFLY_ASKPASS_SOCKET"

// Question is something ssh wants from the person.
type Question struct {
	Text string
	// Touch means the YubiKey waits for a touch; there is nothing to type.
	Touch bool
	// Confirm takes yes or no instead of a text.
	Confirm bool
	// Done is closed when ssh stopped asking.
	Done   <-chan struct{}
	answer chan answer
}

type question struct {
	Text string `json:"text"`
	Kind string `json:"kind"`
}

type answer struct {
	Text string `json:"text"`
	OK   bool   `json:"ok"`
}

// Answer replies to ssh; ok false gives up. Only the first answer counts.
func (q *Question) Answer(text string, ok bool) {
	select {
	case q.answer <- answer{text, ok}:
	default:
	}
}

// serveAskpass takes ssh's questions on a socket and returns the environment that sends them there.
func serveAskpass(ctx context.Context, path string, ask func(*Question)) ([]string, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveQuestion(ctx, conn, ask)
		}
	}()
	return []string{askpassEnv + "=" + path, "SSH_ASKPASS=" + self, "SSH_ASKPASS_REQUIRE=force"}, nil
}

// RunAsking runs an OpenSSH tool without a terminal, so a screen can stay while it works. Its
// questions go to ask. The tool ends when ctx does.
func RunAsking(ctx context.Context, cmd *exec.Cmd, ask func(*Question)) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	dir, err := socketDir()
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	env, err := serveAskpass(ctx, filepath.Join(dir, "a"), ask)
	if err != nil {
		return err
	}
	cmd.Env = append(os.Environ(), env...)
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { kill(cmd) })()
	return cmd.Wait()
}

func serveQuestion(ctx context.Context, conn net.Conn, ask func(*Question)) {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	in := bufio.NewReader(conn)
	line, err := in.ReadBytes('\n')
	var asked question
	if err != nil || json.Unmarshal(line, &asked) != nil {
		return
	}
	done := make(chan struct{})
	q := &Question{Text: strings.TrimSpace(safetext.Clean(asked.Text)), Touch: asked.Kind == "none", Confirm: asked.Kind == "confirm", Done: done, answer: make(chan answer, 1)}
	go func() {
		// The helper sends nothing more: this returns when ssh stopped it.
		_, _ = io.Copy(io.Discard, in)
		close(done)
	}()
	ask(q)
	select {
	case a := <-q.answer:
		_ = json.NewEncoder(conn).Encode(a)
	case <-done:
	case <-ctx.Done():
	}
}

// Askpass runs this process as ssh's askpass helper if ssh started it as one.
func Askpass() (code int, ran bool) {
	path := os.Getenv(askpassEnv)
	if path == "" {
		return 0, false
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		return 1, true
	}
	defer conn.Close()
	text := ""
	if len(os.Args) > 1 {
		text = os.Args[1]
	}
	if json.NewEncoder(conn).Encode(question{Text: text, Kind: os.Getenv("SSH_ASKPASS_PROMPT")}) != nil {
		return 1, true
	}
	var a answer
	if json.NewDecoder(conn).Decode(&a) != nil || !a.OK {
		return 1, true
	}
	fmt.Println(a.Text)
	return 0, true
}
