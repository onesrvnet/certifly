// Package gateway is the SSH gateway: it takes people's SSH connections, asks certifly whether
// they may go on, has them approve in the browser, and carries the session to the host with a
// certificate that lasts minutes. It keeps no list of people, hosts or rules of its own.
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// state is what the gateway keeps between starts, next to its two keys.
type state struct {
	// TokenHash names the setup token this state belongs to. A new token means a new setup.
	TokenHash string `json:"token_hash"`
	Server    string `json:"server"`
	// Identity is the file with the key the gateway signs in with. Each setup makes its own.
	Identity  string `json:"identity"`
	GatewayID string `json:"gateway_id,omitempty"`
	// Audience is how certifly names itself in what the gateway signs.
	Audience string `json:"audience,omitempty"`
}

const (
	stateFile   = "gateway.json"
	hostKeyFile = "host_key"
)

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func loadState(dir string) (state, error) {
	var s state
	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("%s: %w", filepath.Join(dir, stateFile), err)
	}
	return s, nil
}

func saveState(dir string, s state) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, stateFile), data)
}

// writeFile replaces a file in one step, readable only by the gateway.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// loadKey reads an Ed25519 key, making it first when there is none.
func loadKey(dir, name string) (ssh.Signer, error) {
	path := filepath.Join(dir, name)
	data, err := os.ReadFile(path)
	if err == nil {
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return signer, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(key, "certifly-gateway")
	if err != nil {
		return nil, err
	}
	if err := writeFile(path, pem.EncodeToMemory(block)); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}
