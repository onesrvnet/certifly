// Package keys finds the SSH key to sign in to gateways with, and registers YubiKeys.
package keys

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/config"
	"github.com/onesrvnet/certifly/cli/internal/safetext"
	"github.com/onesrvnet/certifly/cli/internal/sshbin"
)

// Errors when there is no key to connect with.
var (
	ErrNoKey     = errors.New("none of the SSH keys on this computer is registered in certifly")
	ErrNeedsYubi = errors.New("this host group only accepts YubiKeys, and none registered in certifly is set up here")
)

// Key is an SSH key on this computer.
type Key struct {
	// Identity is what ssh gets with -i: the private key, or the public one when only the agent has it.
	Identity string
	// Public is the line for authorized_keys, without the comment.
	Public      string
	Fingerprint string
	SK          bool
	// Registered is set when certifly knows the key; Name is what it is called there.
	Registered bool
	Name       string
}

// Label is how the key is called on screen.
func (k Key) Label() string {
	if k.Name != "" {
		return safetext.Clean(k.Name)
	}
	home, _ := os.UserHomeDir()
	if rest, ok := strings.CutPrefix(k.Identity, home+string(filepath.Separator)); ok && home != "" {
		return "~/" + filepath.ToSlash(rest)
	}
	return k.Identity
}

// Registered is what certifly knows about the person's keys.
type Registered struct {
	Security []api.SecurityKey
	User     []api.UserKey
}

// Load asks the server for the person's registered keys.
func Load(ctx context.Context, c *api.Client) (Registered, error) {
	var r Registered
	var err error
	if r.Security, err = c.SecurityKeys(ctx); err != nil {
		return r, err
	}
	r.User, err = c.UserKeys(ctx)
	return r, err
}

// Local lists the keys on this computer that can sign: certifly's own YubiKey key, the ones in
// ~/.ssh and those in the ssh-agent. The best one to connect with comes first: registered before
// unregistered, YubiKeys before others.
func Local(cfg config.Config, reg Registered) []Key {
	held := agentKeys()
	var out []Key
	seen := map[string]bool{}
	add := func(line, identity string, usable bool) {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return
		}
		if _, isCert := pub.(*ssh.Certificate); isCert {
			return
		}
		k := Key{Identity: identity, Public: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Fingerprint: ssh.FingerprintSHA256(pub), SK: strings.HasPrefix(pub.Type(), "sk-")}
		if seen[k.Fingerprint] || !usable && !slices.Contains(held, k.Public) {
			return
		}
		seen[k.Fingerprint] = true
		for _, s := range reg.Security {
			if s.Fingerprint == k.Fingerprint && s.RevokedAt == nil {
				k.Registered, k.Name = true, s.Name
			}
		}
		for _, u := range reg.User {
			if u.Fingerprint == k.Fingerprint && u.RevokedAt == nil {
				k.Registered, k.Name = true, u.Name
			}
		}
		out = append(out, k)
	}
	files := []string{cfg.SKKey + ".pub"}
	if home, err := os.UserHomeDir(); err == nil {
		found, _ := filepath.Glob(filepath.Join(home, ".ssh", "*.pub"))
		files = append(files, found...)
	}
	for _, file := range files {
		line, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		private := strings.TrimSuffix(file, ".pub")
		if _, err := os.Stat(private); err == nil {
			add(string(line), private, true)
		} else {
			add(string(line), file, false)
		}
	}
	for _, line := range held {
		// ssh picks a key from the agent by its public half, which has to be in a file.
		add(line, "", true)
	}
	slices.SortStableFunc(out, func(a, b Key) int { return rank(a) - rank(b) })
	return out
}

func rank(k Key) int {
	switch {
	case k.Registered && k.SK:
		return 0
	case k.Registered:
		return 1
	default:
		return 2
	}
}

// Pick returns the registered key to connect with. needsSK is for host groups that only take YubiKeys.
func Pick(local []Key, needsSK bool) (Key, error) {
	missing := false
	for _, k := range local {
		if !k.Registered || needsSK && !k.SK {
			continue
		}
		if k.SK && !fidoCapable() {
			missing = true
			continue
		}
		if k.Identity == "" {
			path, err := writePublic(k)
			if err != nil {
				return Key{}, err
			}
			k.Identity = path
		}
		return k, nil
	}
	switch {
	case missing:
		return Key{}, sshbin.ErrNoFIDO
	case needsSK:
		return Key{}, ErrNeedsYubi
	default:
		return Key{}, ErrNoKey
	}
}

// writePublic puts the public half of a key that only the agent has into certifly's folder.
func writePublic(k Key) (string, error) {
	if err := os.MkdirAll(config.Dir(), 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(config.Dir(), "agent_key.pub")
	return path, config.WriteFileAtomic(path, []byte(k.Public+"\n"), 0o600)
}

func agentKeys() []string {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil
	}
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	list, err := agent.NewClient(conn).List()
	if err != nil {
		return nil
	}
	var out []string
	for _, k := range list {
		if pub, err := ssh.ParsePublicKey(k.Blob); err == nil {
			out = append(out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))))
		}
	}
	return out
}
