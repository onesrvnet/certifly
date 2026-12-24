package gateway

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

//go:embed certifly-gateway.service
var unit []byte

const (
	binaryPath = "/opt/certifly-gateway/certifly-gateway"
	// Where earlier versions put the program.
	oldBinaryPath = "/usr/local/bin/certifly-gateway"
	envPath       = "/etc/certifly-gateway.env"
	unitPath      = "/etc/systemd/system/certifly-gateway.service"
)

// Install sets the gateway up as a systemd service on this machine and starts it.
func Install(server, token, listen string, out io.Writer) error {
	if runtime.GOOS != "linux" {
		return errors.New("installing the service works on Linux with systemd; elsewhere, start `certifly-gateway run` yourself")
	}
	if os.Geteuid() != 0 {
		return errors.New("run this as root")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd was not found; start `certifly-gateway run` with your own service manager")
	}
	env, err := environment(server, token, listen)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if self != binaryPath {
		dir := filepath.Dir(binaryPath)
		// The service runs as a user of its own and has to get in, whatever the umask.
		if err := errors.Join(os.MkdirAll(dir, 0o755), os.Chmod(dir, 0o755)); err != nil {
			return err
		}
		program, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := place(binaryPath, program, 0o755); err != nil {
			return err
		}
	}
	// The setup token works once. systemd reads the file as root; the gateway cannot.
	if err := place(envPath, []byte(env), 0o600); err != nil {
		return err
	}
	if err := place(unitPath, unit, 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "certifly-gateway"}, {"restart", "certifly-gateway"}} {
		cmd := exec.Command("systemctl", args...)
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
		}
	}
	// The service runs from the new place now. Without the old program, nobody starts it by mistake.
	_ = os.Remove(oldBinaryPath)
	fmt.Fprintln(out, "The gateway is installed. Follow its log with: journalctl -fu certifly-gateway")
	return nil
}

func environment(server, token, listen string) (string, error) {
	var b strings.Builder
	for _, v := range [][2]string{{"CERTIFLY_SERVER", server}, {"CERTIFLY_SETUP_TOKEN", token}, {"CERTIFLY_GATEWAY_LISTEN", listen}} {
		if strings.ContainsAny(v[1], "\r\n\"'\\ \t") {
			return "", fmt.Errorf("%s has a character that does not belong there", v[0])
		}
		if v[1] != "" {
			fmt.Fprintf(&b, "%s=%s\n", v[0], v[1])
		}
	}
	return b.String(), nil
}

func place(path string, data []byte, mode os.FileMode) error {
	if err := writeFile(path, data); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}
