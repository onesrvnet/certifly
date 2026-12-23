package gateway

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

// feed writes data in pieces of every small size, because the network cuts it anywhere.
func feed(t *testing.T, piece int, to io.Writer, data string) {
	t.Helper()
	for len(data) > 0 {
		n := min(piece, len(data))
		if _, err := to.Write([]byte(data[:n])); err != nil {
			t.Fatal(err)
		}
		data = data[n:]
	}
}

func TestScpLog(t *testing.T) {
	secret := "C0600 fake\nSECRET"
	for piece := 1; piece < 40; piece += 3 {
		var notes []string
		var other bytes.Buffer
		log := &scpLog{verb: "downloaded", note: func(s string) error { notes = append(notes, s); return nil }, other: &other}
		feed(t, piece, log, fmt.Sprintf("T1700000000 0 1700000000 0\nD0755 0 dir\nC0644 %d a b.txt\n%s\x00C0600 0 empty\n\x00E\n\x01scp: no\x1b[2J: denied\n", len(secret), secret))
		want := []string{"directory dir", fmt.Sprintf("downloaded a b.txt (%d bytes)", len(secret)), "downloaded empty (0 bytes)", `"scp: no\x1b[2J: denied"`}
		if !slices.Equal(notes, want) || other.Len() > 0 {
			t.Fatalf("pieces of %d: %q, other %q", piece, notes, other.String())
		}
		// What is not scp is recorded like any other output.
		feed(t, piece, log, "Commands\nand C0644 5 x\nmore")
		if other.String() != "Commands\nand C0644 5 x\nmore" {
			t.Fatalf("pieces of %d: other %q", piece, other.String())
		}
	}
}

func TestScpCommand(t *testing.T) {
	for command, want := range map[string]bool{
		"scp -f /etc/hosts": true, "scp -r -p -t .": true, "scp -t -- 'a; b'": true, `scp -f a\ b`: true, "scp -r -f ~/x*": true,
		"scp -f x; cat secret": false, "scp -f $(id)": false, "scp -f x\nid": false, "scp a b": false, "xscp -f x": false, "scp -f x|id": false, "scp -f 'x' `id`": false,
	} {
		if scpCommand.MatchString(command) != want {
			t.Errorf("%q: want %v", command, want)
		}
	}
}

type packet struct{ bytes.Buffer }

func msg(kind byte, id uint32) *packet {
	p := &packet{}
	p.WriteByte(kind)
	return p.n(id)
}
func (p *packet) n(v uint32) *packet {
	_ = binary.Write(p, binary.BigEndian, v)
	return p
}
func (p *packet) s(v string) *packet {
	p.n(uint32(len(v)))
	p.WriteString(v)
	return p
}
func (p *packet) frame() string {
	return string(binary.BigEndian.AppendUint32(nil, uint32(p.Len()))) + p.String()
}

func TestSftpLog(t *testing.T) {
	big := strings.Repeat("SECRET", 5000)
	for _, piece := range []int{1, 7, 1000, 100_000} {
		var notes []string
		log := &sftpLog{note: func(s string) error { notes = append(notes, s); return nil }, asked: map[uint32]sftpRequest{}, open: map[string]*sftpFile{}}
		in, out := &sftpFrames{handle: log.request}, &sftpFrames{handle: log.answer}
		ask := func(p *packet) { feed(t, piece, in, p.frame()) }
		answer := func(p *packet) { feed(t, piece, out, p.frame()) }
		status := func(id, code uint32) { answer(msg(sftpStatus, id).n(code).s("").s("")) }

		ask(msg(1, 3))
		answer(msg(2, 3))
		ask(msg(sftpOpen, 1).s("/etc/passwd").n(1).n(0))
		answer(msg(sftpHandle, 1).s("h1"))
		// The close overtakes the data, but the data still counts.
		ask(msg(sftpRead, 2).s("h1").n(0).n(0).n(32768))
		ask(msg(sftpClose, 3).s("h1"))
		answer(msg(sftpData, 2).s(big))
		status(3, 0)
		ask(msg(sftpOpen, 4).s("up\nload").n(0x1a).n(0))
		answer(msg(sftpHandle, 4).s("h1"))
		ask(msg(sftpWrite, 5).s("h1").n(0).n(0).s(big))
		status(5, 0)
		ask(msg(sftpClose, 6).s("h1"))
		status(6, 0)
		ask(msg(sftpRemove, 7).s("gone"))
		status(7, 0)
		ask(msg(sftpRename, 8).s("a").s("b"))
		status(8, 3)
		ask(msg(sftpExtended, 9).s("posix-rename@openssh.com").s("a").s("b"))
		status(9, 0)
		ask(msg(sftpOpen, 10).s("/etc/shadow").n(1).n(0))
		status(10, 3)
		ask(msg(sftpSetstat, 11).s("x").n(4).n(0o777))
		status(11, 0)
		ask(msg(sftpOpen, 12).s("left").n(1).n(0))
		answer(msg(sftpHandle, 12).s("h2"))
		log.finish()
		want := []string{
			"downloaded /etc/passwd (30000 bytes)", `uploaded "up\nload" (30000 bytes)`, "deleted gone", "failed: renamed a to b", "renamed a to b",
			"could not open /etc/shadow", "changed owner or permissions of x", "downloaded left (0 bytes), not closed",
		}
		if !slices.Equal(notes, want) {
			t.Fatalf("pieces of %d:\n%s", piece, strings.Join(notes, "\n"))
		}
	}
}

func TestSftpLogRefusesWhatItCannotFollow(t *testing.T) {
	for what, data := range map[string]string{
		"too large":   "\x7f\xff\xff\xff",
		"empty":       "\x00\x00\x00\x00",
		"cut path":    string([]byte{0, 0, 0, 9, sftpRemove, 0, 0, 0, 1, 0, 0, 0, 9}),
		"same number": msg(sftpRemove, 1).s("a").frame() + msg(sftpRemove, 1).s("b").frame(),
	} {
		log := &sftpLog{note: func(string) error { return nil }, asked: map[uint32]sftpRequest{}, open: map[string]*sftpFile{}}
		if _, err := (&sftpFrames{handle: log.request}).Write([]byte(data)); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

func TestBlocksAddressesWithManyFailures(t *testing.T) {
	g := &Gateway{failures: map[string]*failures{}, pending: map[string]int{}, log: slog.New(slog.DiscardHandler)}
	for range maxFailures - 1 {
		g.countFailure("2001:db8::1")
	}
	if g.admit("2001:db8::2") == nil {
		t.Fatal("blocked too early")
	}
	g.countFailure("2001:db8::3")
	if g.admit("2001:db8::4") != nil {
		t.Error("another address of the same network got in")
	}
	if g.admit("2001:db8:0:1::1") == nil || g.admit("192.0.2.1") == nil {
		t.Error("a different network was blocked")
	}
	if g.blocked(network("2001:db8::1"), time.Now().Add(blockTime+time.Second)) {
		t.Error("blocked for too long")
	}
	for range maxFailures - 1 {
		g.countFailure("192.0.2.1")
	}
	g.forgive("::ffff:192.0.2.1")
	g.countFailure("192.0.2.1")
	if g.admit("192.0.2.1") == nil {
		t.Error("a sign-in did not reset the count")
	}
}
