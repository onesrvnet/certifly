package gateway

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// hostKeyAlgorithms are the kinds of host keys certifly can save.
var hostKeyAlgorithms = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
}

// describeKey is the kind and fingerprint of a key: ED25519 SHA256:…
func describeKey(key ssh.PublicKey) string {
	kind := key.Type()
	switch {
	case kind == ssh.KeyAlgoED25519:
		kind = "ED25519"
	case kind == ssh.KeyAlgoRSA:
		kind = "RSA"
	case strings.HasPrefix(kind, "ecdsa-"):
		kind = "ECDSA"
	}
	return kind + " " + ssh.FingerprintSHA256(key)
}

// shownKey asks a host for its key when it has none of the kinds certifly knows it by.
func shownKey(ctx context.Context, address string) (key ssh.PublicKey) {
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	_, _, _, _ = ssh.NewClientConn(raw, address, &ssh.ClientConfig{
		ClientVersion:     "SSH-2.0-certifly",
		HostKeyAlgorithms: hostKeyAlgorithms,
		HostKeyCallback: func(_ string, _ net.Addr, shown ssh.PublicKey) error {
			key = shown
			return errors.New("only looking")
		},
	})
	return key
}
