package gateway

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/onesrvnet/certifly/cli/internal/safetext"
)

// watcher sees what goes through a channel. Writers that are nil see nothing.
type watcher struct {
	input, output, errors io.Writer
	done                  func()
}

// scpCommand matches what `scp -O` runs on the host: nothing but scp, sending or receiving. A
// command with anything else in it is recorded like every other one.
var scpCommand = regexp.MustCompile(`^(?:/usr/bin/)?scp(?: -[a-zA-Z]+)* -([ft])(?: --)? (?:[^;|&` + "`" + `$()<>\n"'\\]|'[^']*'|\\[^\n])+$`)

// watch decides what of a channel is recorded: everything shown, but for file transfers only
// names and sizes, because the files themselves can hold secrets.
func watch(rec *recorder, kind, command string) watcher {
	if rec == nil {
		return watcher{}
	}
	shown := &stream{r: rec}
	if kind == "subsystem" {
		t := &sftpLog{note: rec.note, asked: map[uint32]sftpRequest{}, open: map[string]*sftpFile{}}
		return watcher{input: &sftpFrames{handle: t.request}, output: &sftpFrames{handle: t.answer}, errors: shown, done: t.finish}
	}
	if match := scpCommand.FindStringSubmatch(command); kind == "exec" && match != nil {
		if match[1] == "f" {
			return watcher{output: &scpLog{verb: "downloaded", note: rec.note, other: shown}, errors: &stream{r: rec}}
		}
		return watcher{input: &scpLog{verb: "uploaded", note: rec.note, other: io.Discard}, output: withoutNUL{shown}, errors: &stream{r: rec}}
	}
	return watcher{output: shown, errors: &stream{r: rec}}
}

// name makes a file name safe to print on one line.
func name(s string) string {
	if safetext.Has(s) || !utf8.ValidString(s) {
		return strconv.QuoteToASCII(s)
	}
	return s
}

// withoutNUL drops the zero bytes with which scp confirms each step.
type withoutNUL struct{ to io.Writer }

func (w withoutNUL) Write(p []byte) (int, error) {
	if text := bytes.ReplaceAll(p, []byte{0}, nil); len(text) > 0 {
		if _, err := w.to.Write(text); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// scpLog follows the sending side of the old scp protocol. When something else than that comes
// along, it goes to `other` from there on, so nothing slips past the recording that way.
type scpLog struct {
	verb  string
	note  func(string) error
	other io.Writer
	line  []byte
	left  int64
	// end is set until the zero byte after a file arrived.
	end   bool
	plain bool
}

const maxScpLine = 8 << 10

func (l *scpLog) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if l.plain {
			if _, err := l.other.Write(p); err != nil {
				return 0, err
			}
			return total, nil
		}
		if l.left > 0 {
			n := min(int64(len(p)), l.left)
			l.left -= n
			p = p[n:]
			continue
		}
		if l.end {
			l.end = false
			if p[0] == 0 {
				p = p[1:]
				continue
			}
		}
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			l.line = append(l.line, p...)
			if len(l.line) > maxScpLine || !strings.ContainsRune("CDTE\x01\x02", rune(l.line[0])) {
				p, l.line, l.plain = l.line, nil, true
				continue
			}
			return total, nil
		}
		line := append(l.line, p[:i+1]...)
		p, l.line = p[i+1:], nil
		ok, err := l.step(string(line[:len(line)-1]))
		if err != nil {
			return 0, err
		}
		if !ok {
			l.plain = true
			if _, err := l.other.Write(line); err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

// step reads one line of the protocol and reports whether it was one.
func (l *scpLog) step(line string) (bool, error) {
	if line == "" {
		return false, nil
	}
	switch line[0] {
	case 'C', 'D':
		parts := strings.SplitN(line[1:], " ", 3)
		if len(parts) != 3 {
			return false, nil
		}
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || size < 0 {
			return false, nil
		}
		if line[0] == 'D' {
			return true, l.note("directory " + name(parts[2]))
		}
		l.left, l.end = size, true
		return true, l.note(fmt.Sprintf("%s %s (%d bytes)", l.verb, name(parts[2]), size))
	case 'E':
		return line == "E", nil
	case 'T':
		return len(strings.Fields(line)) == 4, nil
	case 1, 2:
		return true, l.note(name(line[1:]))
	}
	return false, nil
}

// Message types of SFTP version 3 (draft-ietf-secsh-filexfer-02), which OpenSSH speaks.
const (
	sftpOpen     = 3
	sftpClose    = 4
	sftpRead     = 5
	sftpWrite    = 6
	sftpSetstat  = 9
	sftpFsetstat = 10
	sftpOpendir  = 11
	sftpRemove   = 13
	sftpMkdir    = 14
	sftpRmdir    = 15
	sftpRename   = 18
	sftpSymlink  = 20
	sftpStatus   = 101
	sftpHandle   = 102
	sftpData     = 103
	sftpExtended = 200

	// What a file is opened for.
	sftpFlagWrite = 0x02
	// Attributes worth a line: owner and permissions.
	sftpAttrOwner = 0x02
	sftpAttrPerms = 0x04

	// maxSftpPacket is what OpenSSH takes at most.
	maxSftpPacket  = 256 << 10
	maxSftpPending = 100_000
)

var errSftp = errors.New("malformed SFTP")

// sftpFrames cuts a stream into messages. Of those that carry file contents only the start is
// kept.
type sftpFrames struct {
	handle func(msg []byte, length int) error
	head   []byte
	buf    []byte
	left   int
	size   int
}

func (f *sftpFrames) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if len(f.head) < 4 {
			n := min(4-len(f.head), len(p))
			f.head = append(f.head, p[:n]...)
			p = p[n:]
			if len(f.head) < 4 {
				break
			}
			f.size = int(binary.BigEndian.Uint32(f.head))
			if f.size < 1 || f.size > maxSftpPacket {
				return 0, errSftp
			}
			f.left, f.buf = f.size, f.buf[:0]
			continue
		}
		n := min(f.left, len(p))
		kind := p[0]
		if len(f.buf) > 0 {
			kind = f.buf[0]
		}
		keep := maxSftpPacket
		if kind == sftpWrite || kind == sftpData {
			// Type, id, a handle of at most 256 bytes, offset and length.
			keep = 1024
		}
		f.buf = append(f.buf, p[:min(n, max(keep-len(f.buf), 0))]...)
		f.left -= n
		p = p[n:]
		if f.left == 0 {
			f.head = f.head[:0]
			if err := f.handle(f.buf, f.size); err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

// sftpReader takes a message apart. After the first mistake everything reads as empty.
type sftpReader struct {
	b   []byte
	bad bool
}

func (r *sftpReader) uint32() uint32 {
	if len(r.b) < 4 {
		r.bad, r.b = true, nil
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *sftpReader) string() string {
	n := r.uint32()
	if r.bad || uint64(n) > uint64(len(r.b)) {
		r.bad, r.b = true, nil
		return ""
	}
	s := string(r.b[:n])
	r.b = r.b[n:]
	return s
}

type sftpFile struct {
	path          string
	write, dir    bool
	read, written int64
}

// sftpRequest is a request the host has not answered yet.
type sftpRequest struct {
	kind byte
	file *sftpFile
	size int64
	// handle is the one to close.
	handle string
	// text is what to write down when it works.
	text string
}

// sftpLog writes down which files an SFTP session touched.
type sftpLog struct {
	note func(string) error

	mu    sync.Mutex
	asked map[uint32]sftpRequest
	open  map[string]*sftpFile
}

func (l *sftpLog) request(msg []byte, _ int) error {
	kind := msg[0]
	r := &sftpReader{b: msg[1:]}
	id := r.uint32()
	l.mu.Lock()
	defer l.mu.Unlock()
	req := sftpRequest{kind: kind}
	path := func() string { return name(r.string()) }
	attributes := func(what string) {
		if r.uint32()&(sftpAttrOwner|sftpAttrPerms) != 0 {
			req.text = "changed owner or permissions of " + what
		}
	}
	// A handle nobody opened has no file; the host will refuse it.
	file := func() *sftpFile { return l.open[r.string()] }
	switch kind {
	case sftpOpen:
		req.file = &sftpFile{path: path()}
		req.file.write = r.uint32()&sftpFlagWrite != 0
	case sftpOpendir:
		req.file = &sftpFile{path: path(), dir: true}
	case sftpClose:
		// Written down with the answer, once everything read before it has been counted.
		req.handle = r.string()
		req.file = l.open[req.handle]
	case sftpRead:
		req.file = file()
	case sftpWrite:
		req.file = file()
		r.uint32() // the offset, eight bytes
		r.uint32()
		req.size = int64(r.uint32())
	case sftpRemove:
		req.text = "deleted " + path()
	case sftpMkdir:
		req.text = "created directory " + path()
	case sftpRmdir:
		req.text = "deleted directory " + path()
	case sftpRename:
		req.text = "renamed " + path()
		req.text += " to " + path()
	case sftpSymlink:
		// OpenSSH sends the target first, unlike the draft.
		target := path()
		req.text = "linked " + path() + " to " + target
	case sftpSetstat:
		attributes(path())
	case sftpFsetstat:
		if f := file(); f != nil {
			attributes(f.path)
		}
	case sftpExtended:
		switch r.string() {
		case "posix-rename@openssh.com":
			req.text = "renamed " + path()
			req.text += " to " + path()
		case "hardlink@openssh.com":
			target := path()
			req.text = "linked " + path() + " to " + target
		case "lsetstat@openssh.com":
			attributes(path())
		case "copy-data":
			from := file()
			r.uint32() // offset and length, eight bytes each
			r.uint32()
			r.uint32()
			r.uint32()
			if to := file(); from != nil && to != nil {
				req.text = "copied " + from.path + " to " + to.path
			}
		}
	}
	if kind == 1 {
		// The greeting has no id and gets no numbered answer.
		return nil
	}
	// Reusing the number of an open request would make its answer count for the wrong file.
	if _, taken := l.asked[id]; taken || r.bad || len(l.asked) >= maxSftpPending {
		return errSftp
	}
	l.asked[id] = req
	return nil
}

func (l *sftpLog) answer(msg []byte, _ int) error {
	if msg[0] == 2 {
		return nil
	}
	r := &sftpReader{b: msg[1:]}
	id := r.uint32()
	l.mu.Lock()
	defer l.mu.Unlock()
	req, ok := l.asked[id]
	delete(l.asked, id)
	if r.bad || !ok {
		return errSftp
	}
	switch msg[0] {
	case sftpHandle:
		if handle := r.string(); req.file != nil && !r.bad {
			l.open[handle] = req.file
		}
	case sftpData:
		if req.file != nil {
			req.file.read += int64(r.uint32())
		}
	case sftpStatus:
		worked := r.uint32() == 0
		switch {
		case req.kind == sftpClose && req.file != nil:
			if l.open[req.handle] == req.file {
				delete(l.open, req.handle)
				return l.closed(req.file, "")
			}
		case req.kind == sftpWrite && worked && req.file != nil:
			req.file.written += req.size
		case req.kind == sftpOpen && !worked:
			return l.note("could not open " + req.file.path)
		case req.text != "" && worked:
			return l.note(req.text)
		case req.text != "":
			return l.note("failed: " + req.text)
		}
	}
	return nil
}

func (l *sftpLog) closed(f *sftpFile, suffix string) error {
	switch {
	case f.dir:
		return nil
	case f.read > 0 && f.written > 0:
		return l.note(fmt.Sprintf("read and changed %s (%d bytes read, %d bytes written)%s", f.path, f.read, f.written, suffix))
	case f.write:
		return l.note(fmt.Sprintf("uploaded %s (%d bytes)%s", f.path, f.written, suffix))
	default:
		return l.note(fmt.Sprintf("downloaded %s (%d bytes)%s", f.path, f.read, suffix))
	}
}

// finish writes down the files that were still open when the channel closed.
func (l *sftpLog) finish() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, f := range l.open {
		_ = l.closed(f, ", not closed")
	}
	l.open = nil
}
