// Package legacy removes what older versions of the CLI left behind, when they loaded
// certificates into an ssh-agent and wired themselves into ~/.ssh/config.
package legacy

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/onesrvnet/certifly/cli/internal/config"
)

// CleanUp takes certifly's Include line out of ~/.ssh/config and deletes the files and
// certificates of the old setup. Without any, it does nothing.
func CleanUp() {
	dir := config.Dir()
	old := filepath.Join(dir, "ssh_config")
	if removeInclude(old) != nil {
		// The Include still points at the file, so leave it for the next start.
		return
	}
	_ = os.Remove(old)
	_ = os.Remove(filepath.Join(dir, "known_hosts"))
	// The certificates of the host groups; the folder stays if something else is in it.
	certs := filepath.Join(dir, "certs")
	found, _ := filepath.Glob(filepath.Join(certs, "*-cert.pub"))
	for _, cert := range found {
		_ = os.Remove(cert)
		_ = os.Remove(strings.TrimSuffix(cert, "-cert.pub") + ".pub")
	}
	_ = os.Remove(certs)
	sock := filepath.Join(dir, "agent.sock")
	if conn, err := net.DialTimeout("unix", sock, time.Second); err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_ = agent.NewClient(conn).RemoveAll()
		conn.Close()
	}
	_ = os.Remove(sock)
}

func removeInclude(file string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	path := filepath.Join(home, ".ssh", "config")
	// The config is often a link into a dotfiles folder; write the file behind it.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(data), "\n")
	kept := slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Include ")
		return ok && strings.Trim(strings.TrimSpace(rest), `"`) == file
	})
	if len(kept) == len(lines) {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(path, []byte(strings.TrimLeft(strings.Join(kept, ""), "\n")), info.Mode().Perm())
}
