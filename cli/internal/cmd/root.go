// Package cmd holds the certifly commands. Without arguments, certifly opens the TUI.
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/config"
	"github.com/onesrvnet/certifly/cli/internal/keys"
	"github.com/onesrvnet/certifly/cli/internal/legacy"
	"github.com/onesrvnet/certifly/cli/internal/session"
	"github.com/onesrvnet/certifly/cli/internal/tui"
)

// Execute runs the command line.
func Execute() int {
	if err := root().Execute(); err != nil {
		var code exitCode
		if errors.As(err, &code) {
			return int(code)
		}
		fmt.Fprintln(os.Stderr, "certifly:", err)
		return 1
	}
	return 0
}

func interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func ctx() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

func root() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "certifly",
		Short:         "SSH access through a certifly gateway",
		Long:          "certifly signs you in with your browser (passkey, YubiKey or OIDC), lets you pick a host and connects you to it through its gateway.\n\nRun it without arguments for the interactive TUI.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       app.Version,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !interactive() {
				return cmd.Help()
			}
			return runTUI()
		},
	}
	cmd.PersistentFlags().BoolVar(&insecureHTTP, "insecure-http", false, "allow a plain-http server (the session token travels unprotected)")
	cmd.AddCommand(loginCmd(), logoutCmd(), statusCmd(), lsCmd(), sshCmd(), configCmd(), yubikeyCmd(), updateCmd())
	return cmd
}

// insecureHTTP is the --insecure-http flag: plain http to the server is refused without it.
var insecureHTTP bool

func loadApp() (*app.App, error) {
	a, err := app.Load()
	if err != nil {
		return nil, err
	}
	a.InsecureHTTP = insecureHTTP
	legacy.CleanUp()
	return a, nil
}

func runTUI() error {
	a, err := loadApp()
	if err != nil {
		return err
	}
	_, err = tea.NewProgram(tui.New(a)).Run()
	return err
}

func loginCmd() *cobra.Command {
	var server string
	var plain bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in with your browser",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp()
			if err != nil {
				return err
			}
			if server != "" {
				if err := a.SetServer(server); err != nil {
					return err
				}
			}
			if a.Config.Server == "" && !interactive() {
				return errors.New("no server set: use --server certifly.example.com")
			}
			if interactive() && !plain {
				a.Session = nil
				_, err := tea.NewProgram(tui.New(a)).Run()
				return err
			}
			return plainLogin(a)
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "certifly server, e.g. certifly.example.com")
	cmd.Flags().BoolVar(&plain, "plain", false, "no TUI: print the code and link, for scripts and headless machines")
	return cmd
}

func plainLogin(a *app.App) error {
	c, cancel := ctx()
	defer cancel()
	client := a.Client()
	client.Token = ""
	p, err := session.Start(c, client)
	if err != nil {
		return err
	}
	opened := session.OpenBrowser(p.BrowserURL)
	if opened {
		fmt.Println("Opened your browser. Approve this code there:")
	} else {
		fmt.Println("Open this link on any device and approve this code:")
	}
	fmt.Printf("\n    %s\n\n    %s\n\nWaiting for approval …\n", p.UserCode, p.BrowserURL)
	waitCtx, waitCancel := context.WithDeadline(c, p.ExpiresAt)
	defer waitCancel()
	s, err := p.Wait(waitCtx, client)
	if err != nil {
		return err
	}
	where, err := a.SaveSession(s)
	if err != nil {
		return err
	}
	fmt.Printf("✓ Signed in as %s (%s); session kept in the %s for 12 h\n", s.User.Name, s.User.Email, where)
	ov, err := a.Fetch(c)
	if err != nil {
		return err
	}
	if key, err := keys.Pick(ov.Keys, false); err != nil {
		fmt.Printf("! %v. Add one at %s/ssh/access\n", err, a.Config.Server)
	} else {
		fmt.Printf("✓ SSH key: %s\n", key.Label())
	}
	return nil
}

func logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Sign out; open SSH sessions keep running",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp()
			if err != nil {
				return err
			}
			c, cancel := ctx()
			defer cancel()
			if err := a.Logout(c); err != nil {
				return err
			}
			fmt.Println("Signed out.")
			return nil
		},
	}
}

func statusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show who is signed in, the SSH key in use and running sessions",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, ov, err := fetch()
			if err != nil {
				return err
			}
			running := []api.SSHSession{}
			for _, s := range ov.Sessions {
				if s.Status == "active" {
					running = append(running, s)
				}
			}
			key, keyErr := keys.Pick(ov.Keys, false)
			if asJSON {
				out := map[string]any{"server": a.Config.Server, "user": a.Session.User, "session_expires_at": a.Session.ExpiresAt, "host_groups": ov.Access.HostGroups, "ssh_sessions": running, "ssh_key": nil}
				if keyErr == nil {
					out["ssh_key"] = map[string]any{"name": key.Name, "fingerprint": key.Fingerprint, "security_key": key.SK}
				}
				return json.NewEncoder(os.Stdout).Encode(out)
			}
			fmt.Printf("%s as %s, signed in for another %s\n", a.Config.Server, a.Session.User.Email, time.Until(a.Session.ExpiresAt).Round(time.Minute))
			if keyErr != nil {
				fmt.Printf("SSH key: %v\n", keyErr)
			} else {
				fmt.Printf("SSH key: %s\n", key.Label())
			}
			if len(running) == 0 {
				fmt.Println("No running sessions")
				return nil
			}
			fmt.Println()
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "HOST\tLOGIN\tRUNNING FOR\tFROM")
			for _, s := range running {
				since := s.CreatedAt
				if s.StartedAt != nil {
					since = *s.StartedAt
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Host.Name, s.Login, time.Since(since).Round(time.Minute), s.SourceIP)
			}
			return w.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// fetch loads the app and everything it shows from the server.
func fetch() (*app.App, app.Overview, error) {
	a, err := loadApp()
	if err != nil {
		return nil, app.Overview{}, err
	}
	if !a.SignedIn() {
		return nil, app.Overview{}, app.ErrNotSignedIn
	}
	c, cancel := ctx()
	defer cancel()
	ov, err := a.Fetch(c)
	return a, ov, err
}

func lsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "ls [filter]",
		Short: "List the hosts you can reach",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp()
			if err != nil {
				return err
			}
			if !a.SignedIn() {
				return app.ErrNotSignedIn
			}
			c, cancel := ctx()
			defer cancel()
			hosts, err := a.Client().ReachableHosts(c)
			if err != nil {
				return err
			}
			if len(args) == 1 {
				q := strings.ToLower(args[0])
				var kept []api.ReachableHost
				for _, h := range hosts {
					if strings.Contains(strings.ToLower(h.Name+" "+strings.Join(h.Hostnames, " ")+" "+h.HostGroup.Slug), q) {
						kept = append(kept, h)
					}
				}
				hosts = kept
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(hosts)
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "HOST\tGROUP\tLOGINS")
			for _, h := range hosts {
				name := h.Name
				if len(h.Hostnames) > 0 {
					name = h.Hostnames[0]
				}
				fmt.Fprintf(w, "%s\t%s\t%s\n", name, h.HostGroup.Slug, strings.Join(h.Logins, ", "))
			}
			return w.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func sshCmd() *cobra.Command {
	var login string
	cmd := &cobra.Command{
		Use:   "ssh <host> [-- command]",
		Short: "Connect to a host through its gateway",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, ov, err := fetch()
			if err != nil {
				return err
			}
			i := slices.IndexFunc(ov.Hosts, func(h api.ReachableHost) bool { return h.Name == args[0] || slices.Contains(h.Hostnames, args[0]) })
			if i < 0 {
				return fmt.Errorf("%s is not among the hosts you can reach (see `certifly ls`)", args[0])
			}
			host, history := ov.Hosts[i], app.LoadHistory()
			if login == "" {
				login = a.Login(host, history)
			}
			if !slices.Contains(host.Logins, login) {
				return fmt.Errorf("you cannot log in to %s as %s; allowed: %s", args[0], login, strings.Join(host.Logins, ", "))
			}
			target, _, err := ov.Target(host, login)
			if err != nil {
				return err
			}
			ssh, err := target.Direct(args[1:]...)
			if err != nil {
				return err
			}
			history.Visited(host.ID, login, time.Now())
			_ = history.Save()
			ssh.Stdin, ssh.Stdout, ssh.Stderr = os.Stdin, os.Stdout, os.Stderr
			err = ssh.Run()
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				// ssh has said what went wrong; scripts want the exit code of the command.
				return exitCode(exit.ExitCode())
			}
			return err
		},
	}
	cmd.Flags().StringVarP(&login, "login", "l", "", "local user to log in as")
	return cmd
}

// exitCode ends certifly with a code and no message of its own.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit code %d", int(e)) }

func configCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Read or change settings (also in the TUI under Settings)"}
	keysHelp := "server, theme (" + strings.Join(config.Themes, "|") + "), colors (" + strings.Join(config.ColorSchemes, "|") + "), animations (true|false), mouse (true|false), default_login.<host group>"
	cmd.AddCommand(&cobra.Command{
		Use:   "get [key]",
		Short: "Print one setting or all of them",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := config.Load()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				return json.NewEncoder(os.Stdout).Encode(c)
			}
			v, err := getSetting(c, args[0])
			if err != nil {
				return err
			}
			fmt.Println(v)
			return nil
		},
	}, &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Change a setting: " + keysHelp,
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := config.Load()
			if err != nil {
				return err
			}
			if err := setSetting(&c, args[0], args[1]); err != nil {
				return err
			}
			return c.Save()
		},
	})
	return cmd
}

func getSetting(c config.Config, key string) (string, error) {
	switch {
	case key == "server":
		return c.Server, nil
	case key == "theme":
		return c.Theme, nil
	case key == "colors":
		return c.Colors, nil
	case key == "animations":
		return fmt.Sprint(c.Animations), nil
	case key == "mouse":
		return fmt.Sprint(c.Mouse), nil
	case strings.HasPrefix(key, "default_login."):
		return c.DefaultLogins[strings.TrimPrefix(key, "default_login.")], nil
	}
	return "", fmt.Errorf("unknown setting %q", key)
}

func setSetting(c *config.Config, key, value string) error {
	boolean := func() (bool, error) {
		switch value {
		case "true", "on", "yes":
			return true, nil
		case "false", "off", "no":
			return false, nil
		}
		return false, fmt.Errorf("%s takes true or false", key)
	}
	var err error
	switch {
	case key == "server":
		c.Server = config.NormalizeServer(value)
	case key == "theme":
		if !slices.Contains(config.Themes, value) {
			return errors.New("theme takes " + strings.Join(config.Themes, ", "))
		}
		c.Theme = value
	case key == "colors":
		if !slices.Contains(config.ColorSchemes, value) {
			return errors.New("colors takes " + strings.Join(config.ColorSchemes, ", "))
		}
		c.Colors = value
	case key == "animations":
		c.Animations, err = boolean()
	case key == "mouse":
		c.Mouse, err = boolean()
	case strings.HasPrefix(key, "default_login."):
		if c.DefaultLogins == nil {
			c.DefaultLogins = map[string]string{}
		}
		c.DefaultLogins[strings.TrimPrefix(key, "default_login.")] = value
	default:
		return fmt.Errorf("unknown setting %q", key)
	}
	return err
}

func yubikeyCmd() *cobra.Command {
	var name string
	cmd := &cobra.Command{
		Use:   "yubikey",
		Short: "Register a YubiKey to connect with: makes a key on it and approves it in your browser",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp()
			if err != nil {
				return err
			}
			if !a.SignedIn() {
				return app.ErrNotSignedIn
			}
			c, cancel := ctx()
			defer cancel()
			client := a.Client()
			reg, keygen, err := keys.StartRegistration(c, client)
			if err != nil {
				return err
			}
			fmt.Println("Touch your YubiKey when it blinks (ssh-keygen may ask for its PIN).")
			keygen.Stdin, keygen.Stdout, keygen.Stderr = os.Stdin, os.Stdout, os.Stderr
			if err := keygen.Run(); err != nil {
				reg.Discard()
				return fmt.Errorf("ssh-keygen: %w", err)
			}
			if err := reg.Submit(c, client, name); err != nil {
				reg.Discard()
				return err
			}
			fmt.Println("✓ Key created on the YubiKey")
			if model := reg.Model(); model != "" {
				fmt.Println("✓ Genuine " + model)
			} else {
				fmt.Println("! Not attested: only for host groups that accept any security key")
			}
			if session.OpenBrowser(reg.BrowserURL) {
				fmt.Println("\nApprove it in your browser:")
			} else {
				fmt.Println("\nOpen this link on any device and approve this code:")
			}
			fmt.Printf("\n    %s\n\n    %s\n\nWaiting for approval …\n", reg.UserCode, reg.BrowserURL)
			waitCtx, waitCancel := context.WithDeadline(c, reg.ExpiresAt)
			defer waitCancel()
			key, path, err := reg.Wait(waitCtx, client)
			if err != nil {
				return err
			}
			a.Config.SKKey = path
			if err := a.Config.Save(); err != nil {
				return err
			}
			fmt.Printf("✓ YubiKey registered as %s (%s)\n", key.Name, key.Fingerprint)
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "name for the key in certifly (default: this machine's host name)")
	return cmd
}
