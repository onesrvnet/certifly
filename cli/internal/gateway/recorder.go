package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// chunkBytes is how much of a recording goes into one request; certifly takes 512 KiB.
	chunkBytes = 384 << 10
	// maxWaiting bounds what may wait for certifly. Beyond it, output to the person waits too.
	maxWaiting = 4 << 20
	// plainLimit is how much output of a command without a terminal is recorded. Such commands
	// carry backups and file copies, not something to look at.
	plainLimit = 16 << 20
	// readBytes is the largest piece of output handled at once. Escaped as JSON it grows up to
	// six times and must still fit into a chunk.
	readBytes = 32 << 10
)

var (
	flushEvery = 2 * time.Second
	// uploadPatience is how long certifly may be unreachable before a recorded session ends.
	uploadPatience = 30 * time.Second
)

// recorder turns what a channel shows into an asciicast (version 2) and sends it to certifly
// while it happens. What people type is not recorded, because that includes passwords.
type recorder struct {
	api   *certifly
	id    string
	began time.Time
	limit int
	// failed is called once when the recording cannot go on.
	failed func(error)

	mu      sync.Mutex
	changed *sync.Cond
	lines   [][]byte
	waiting int
	total   int
	cut     bool
	closed  bool
	err     error

	wake chan struct{}
	done chan struct{}
}

type recordingInfo struct {
	// kind is shell, command, sftp or port_forwarding.
	kind       string
	term       string
	cols, rows uint32
	command    string
	terminal   bool
}

// startRecording returns once certifly is ready to store the recording.
func startRecording(ctx context.Context, api *certifly, sessionID string, info recordingInfo, failed func(error)) (*recorder, error) {
	var out struct {
		Data struct {
			RecordingID string `json:"recording_id"`
		} `json:"data"`
	}
	if err := api.call(ctx, "ssh_gateway_recordings.create", map[string]string{"session_id": sessionID, "kind": info.kind}, &out); err != nil {
		return nil, err
	}
	r := &recorder{api: api, id: out.Data.RecordingID, began: time.Now(), failed: failed, wake: make(chan struct{}, 1), done: make(chan struct{})}
	r.changed = sync.NewCond(&r.mu)
	if !info.terminal {
		r.limit = plainLimit
	}
	header := map[string]any{"version": 2, "width": orDefault(info.cols, 80), "height": orDefault(info.rows, 24), "timestamp": r.began.Unix()}
	if info.command != "" {
		header["command"] = info.command
	}
	if info.term != "" {
		header["env"] = map[string]string{"TERM": info.term}
	}
	r.add(jsonLine(header))
	go r.upload()
	return r, nil
}

func orDefault(v, fallback uint32) uint32 {
	if v == 0 || v > 10_000 {
		return fallback
	}
	return v
}

func jsonLine(v any) []byte {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	// Only strings, numbers and maps of them come in here; none of these can fail.
	_ = enc.Encode(v)
	return out.Bytes()
}

func (r *recorder) event(kind, data string) error {
	at := float64(time.Since(r.began).Microseconds()) / 1e6
	return r.add(jsonLine([]any{at, kind, data}))
}

// add queues a line, waiting while certifly is too far behind.
func (r *recorder) add(line []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.waiting > maxWaiting && r.err == nil && !r.closed {
		r.changed.Wait()
	}
	if r.err != nil {
		return r.err
	}
	if r.closed || r.cut {
		return nil
	}
	if r.limit > 0 && r.total+len(line) > r.limit {
		r.cut = true
		line = jsonLine([]any{float64(time.Since(r.began).Microseconds()) / 1e6, "o", "\r\n[certifly: the rest of the output was not recorded]\r\n"})
	}
	r.lines = append(r.lines, line)
	r.waiting += len(line)
	r.total += len(line)
	if r.waiting >= chunkBytes {
		r.nudge()
	}
	return nil
}

func (r *recorder) nudge() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *recorder) resize(cols, rows uint32) {
	_ = r.event("r", fmt.Sprintf("%dx%d", orDefault(cols, 80), orDefault(rows, 24)))
}

// stream is one of the two outputs of a channel. Each keeps the start of a character that was
// split between two reads until the rest arrives.
type stream struct {
	r    *recorder
	rest []byte
}

func (s *stream) Write(p []byte) (int, error) {
	text := append(s.rest, p...)
	keep := partialRune(text)
	s.rest = bytes.Clone(text[len(text)-keep:])
	text = text[:len(text)-keep]
	if len(text) == 0 {
		return len(p), nil
	}
	return len(p), s.r.event("o", string(text))
}

// partialRune is how many bytes at the end begin a character without finishing it.
func partialRune(p []byte) int {
	for n := 1; n < utf8.UTFMax && n <= len(p); n++ {
		if tail := p[len(p)-n:]; utf8.RuneStart(tail[0]) {
			if utf8.FullRune(tail) {
				return 0
			}
			return n
		}
	}
	return 0
}

// take returns the next chunk and whether it is the last one.
func (r *recorder) take() (chunk []byte, last bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, size := 0, 0
	for n < len(r.lines) && (n == 0 || size+len(r.lines[n]) <= chunkBytes) {
		size += len(r.lines[n])
		n++
	}
	chunk = bytes.Join(r.lines[:n], nil)
	r.lines = r.lines[n:]
	r.waiting -= size
	r.changed.Broadcast()
	return chunk, r.closed && len(r.lines) == 0
}

func (r *recorder) upload() {
	defer close(r.done)
	timer := time.NewTicker(flushEvery)
	defer timer.Stop()
	for index := 0; ; {
		chunk, last := r.take()
		if len(chunk) > 0 || last {
			if err := r.send(index, chunk, last); err != nil {
				r.mu.Lock()
				r.err = err
				r.changed.Broadcast()
				r.mu.Unlock()
				r.failed(err)
				return
			}
			index++
			if last {
				return
			}
		}
		r.mu.Lock()
		more := r.waiting >= chunkBytes || r.closed
		r.mu.Unlock()
		if !more {
			select {
			case <-timer.C:
			case <-r.wake:
			}
		}
	}
}

// send repeats one chunk until certifly has it. certifly accepts the same one twice.
func (r *recorder) send(index int, chunk []byte, last bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), uploadPatience)
	defer cancel()
	in := map[string]any{"recording_id": r.id, "index": index, "data": base64.StdEncoding.EncodeToString(chunk), "last": last}
	for {
		err := r.api.call(ctx, "ssh_gateway_recordings.append", in, nil)
		if err == nil || !temporary(err) || errors.Is(err, context.DeadlineExceeded) || !sleep(ctx, time.Second) {
			return err
		}
	}
}

// note records a line of its own, for what has no output to show.
func (r *recorder) note(text string) error { return r.event("o", text+"\r\n") }

// finish sends what is left and waits for it.
func (r *recorder) finish() {
	r.mu.Lock()
	r.closed = true
	r.changed.Broadcast()
	r.mu.Unlock()
	r.nudge()
	<-r.done
}
