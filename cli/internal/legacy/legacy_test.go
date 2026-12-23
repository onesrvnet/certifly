package legacy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCleanUpRemovesOnlyItsOwnInclude(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "cfg")
	t.Setenv("HOME", home)
	t.Setenv("CERTIFLY_CONFIG_DIR", dir)
	config := filepath.Join(home, ".ssh", "config")
	for _, d := range []string{dir, filepath.Dir(config)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rest := "Include ~/.ssh/work\n\nHost *\n  User me"
	write := func(text string) {
		if err := os.WriteFile(config, []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	old := filepath.Join(dir, "ssh_config")
	_ = os.WriteFile(old, nil, 0o600)
	for _, line := range []string{"Include " + old, `Include "` + old + `"`} {
		write(line + "\n\n" + rest)
		CleanUp()
		got, _ := os.ReadFile(config)
		if string(got) != rest {
			t.Fatalf("left %q", got)
		}
	}
	if info, _ := os.Stat(config); info.Mode().Perm() != 0o640 {
		t.Fatalf("the mode changed to %v", info.Mode())
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("the old file is still there")
	}
	before, _ := os.Stat(config)
	CleanUp()
	if after, _ := os.Stat(config); !os.SameFile(before, after) {
		t.Fatal("rewrote a config without the line")
	}
}
