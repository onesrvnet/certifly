package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/fake"
	"github.com/onesrvnet/certifly/cli/internal/keys"
)

// withYubiKey is the keys page with a registered key that certifly made on this computer.
func withYubiKey(t *testing.T, srv *fake.Server) (*screen, string) {
	t.Helper()
	m, _ := signedIn(t, srv, 100, 30)
	put(t, yubiKeygen(t), "plugged")
	put(t, os.Getenv("CERTIFLY_OPENSSH_DIR"), "touched")
	s := &screen{t, m, make(chan tea.Msg, 100)}
	s.press("3")
	s.press("y")
	s.until("Enter the PIN")
	for _, c := range "1234" {
		s.press(string(c))
	}
	s.press("enter")
	s.until("Added the key")
	s.until("on this computer")
	return s, keys.Made()
}

func madeFiles() []string {
	left, _ := filepath.Glob(filepath.Join(os.Getenv("CERTIFLY_CONFIG_DIR"), "id_ed25519_sk*"))
	return left
}

func TestKeysPageWithTheKeyboard(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	s, _ := withYubiKey(t, srv)
	want(t, s.m, " Remove ")
	s.press("down")
	if row := s.m.(Model).keys.selected(); row.kind != rowRegister {
		t.Fatalf("selected %+v", row)
	}
	s.press("down")
	want(t, s.m, " Add ")
	s.press("down")
	if row := s.m.(Model).keys.selected(); row.kind != rowLocal {
		t.Fatalf("selected %+v", row)
	}
	s.press("up")
	s.press("enter")
	s.until("Register a YubiKey")
	s.press("esc")
	s.press("up")
	s.press("enter")
	want(t, s.m, "Remove laptop?")
	// Cancel is selected at first.
	s.press("enter")
	want(t, s.m, "Registered", "laptop")
}

func TestRemovingAKeyWaitsForTheRevocationAndDeletesItsFiles(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	s, fingerprint := withYubiKey(t, srv)
	own := filepath.Join(os.Getenv("HOME"), ".ssh", "id_ed25519")
	s.press("x")
	want(t, s.m, "Its files on this", "This cannot be undone.")
	s.press("right")
	s.press("enter")
	want(t, s.m, "/ssh/access?revoke=k-1", "Waiting for your browser")
	if len(madeFiles()) != 2 {
		t.Fatalf("files before the revocation: %v", madeFiles())
	}
	srv.Revoke(fingerprint)
	s.until("Removed the key laptop")
	if left := madeFiles(); len(left) > 0 {
		t.Fatalf("left behind: %v", left)
	}
	if _, err := os.Stat(own); err != nil {
		t.Fatal("the person's own key is gone")
	}
	if s.m.(Model).app.Config.SKKey != "" {
		t.Fatal("the settings still name the key")
	}
}

// A key that was revoked without this page leaves files, which can be deleted later.
func TestCleaningUpARevokedKey(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	s, fingerprint := withYubiKey(t, srv)
	srv.Revoke(fingerprint)
	var cmd tea.Cmd
	s.m, cmd = s.m.Update(key("ctrl+r"))
	s.run(cmd)
	s.until("revoked, its files are still here")
	for range 3 {
		s.press("down")
	}
	s.press("x")
	if strings.Contains(frame(s.m), "no longer connect") {
		t.Fatal("it could not connect before either")
	}
	s.press("y")
	s.until("Removed the key laptop")
	if left := madeFiles(); len(left) > 0 {
		t.Fatalf("left behind: %v", left)
	}
}
