package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"

	"golang.org/x/crypto/ssh"
)

// tunnel carries one forwarded connection (ssh -L, -D or -W). The host opens it, not the
// gateway, so it reaches what the host reaches. Of its content nothing is recorded, only where
// it went and how much.
func (s *session) tunnel(ctx context.Context, incoming ssh.NewChannel) {
	var to struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(incoming.ExtraData(), &to); err != nil {
		_ = incoming.Reject(ssh.ConnectionFailed, "malformed request")
		return
	}
	select {
	case <-s.ready:
	default:
		if s.choosing {
			_ = incoming.Reject(ssh.Prohibited, "choose a host first")
			return
		}
		select {
		case <-s.ready:
		case <-ctx.Done():
			return
		}
	}
	if s.upstream == nil {
		_ = incoming.Reject(ssh.ConnectionFailed, s.problem)
		return
	}
	if !s.target.PortForwarding {
		_ = incoming.Reject(ssh.Prohibited, "port forwarding is not allowed for this host")
		return
	}
	address := name(net.JoinHostPort(to.Host, strconv.Itoa(int(to.Port))))
	note := func(string) error { return nil }
	if s.target.Recorded {
		rec, err := s.activityLog(ctx)
		if err != nil {
			_ = incoming.Reject(ssh.ConnectionFailed, "the connection could not be recorded")
			s.recordingFailed(err)
			return
		}
		note = rec.note
	}
	up, upRequests, err := s.upstream.OpenChannel("direct-tcpip", incoming.ExtraData())
	if err != nil {
		reason, text := ssh.ConnectionFailed, "the host did not open the connection"
		var refused *ssh.OpenChannelError
		if errors.As(err, &refused) {
			reason, text = refused.Reason, refused.Message
		}
		_ = note("forwarding to " + address + " failed")
		_ = incoming.Reject(reason, text)
		return
	}
	defer up.Close()
	go ssh.DiscardRequests(upRequests)
	if note("forwarding to "+address) != nil {
		_ = incoming.Reject(ssh.ConnectionFailed, "the connection could not be recorded")
		return
	}
	ch, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(requests)

	var sent, received int64
	var both sync.WaitGroup
	both.Go(func() {
		sent, _ = io.Copy(up, ch)
		_ = up.CloseWrite()
	})
	both.Go(func() {
		received, _ = io.Copy(ch, up)
		_ = ch.CloseWrite()
	})
	both.Wait()
	_ = note(fmt.Sprintf("closed %s, %d bytes sent, %d bytes received", address, sent, received))
}

// activityLog is the recording of what a session forwarded, started with the first connection.
func (s *session) activityLog(ctx context.Context) (*recorder, error) {
	s.logging.Lock()
	defer s.logging.Unlock()
	if s.activity != nil {
		return s.activity, nil
	}
	rec, err := startRecording(ctx, s.gateway.api, s.id, recordingInfo{kind: "port_forwarding", command: "port forwarding", terminal: true}, s.recordingFailed)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.activity = rec
	s.mu.Unlock()
	return rec, nil
}
