// Package app ties the CLI's pieces together for both the commands and the TUI.
package app

import (
	"context"
	"errors"
	"slices"
	"sort"
	"sync"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/config"
	"github.com/onesrvnet/certifly/cli/internal/connect"
	"github.com/onesrvnet/certifly/cli/internal/keys"
	"github.com/onesrvnet/certifly/cli/internal/session"
)

// Version is set at build time with -ldflags.
var Version = "dev"

// ErrNotSignedIn means there is no valid CLI session for the configured server.
var ErrNotSignedIn = errors.New("not signed in: run `certifly login`")

// App is the CLI's state: settings, the session and a client for the server.
type App struct {
	Config  config.Config
	Session *session.Session
	// InsecureHTTP allows a plain-http server (--insecure-http).
	InsecureHTTP bool
}

// Load reads the settings and the session for the configured server.
func Load() (*App, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	a := &App{Config: cfg}
	if cfg.Server != "" {
		if s, err := session.Load(cfg.Server); err == nil {
			a.Session = s
		}
	}
	return a, nil
}

// SignedIn reports whether the session is still good.
func (a *App) SignedIn() bool { return a.Config.Server != "" && a.Session.Valid() }

// Client is a client for the server, with the session token when there is one.
func (a *App) Client() *api.Client {
	c := api.New(a.Config.Server, "")
	if a.Session != nil {
		c.Token = a.Session.Token
	}
	c.UserAgent = "certifly-cli/" + Version
	c.AllowHTTP = a.InsecureHTTP
	return c
}

// SetServer switches to another server; the session of the old one stays stored.
func (a *App) SetServer(server string) error {
	a.Config.Server = config.NormalizeServer(server)
	a.Session = nil
	if s, err := session.Load(a.Config.Server); err == nil {
		a.Session = s
	}
	return a.Config.Save()
}

// SaveSession stores a new session and returns where.
func (a *App) SaveSession(s session.Session) (string, error) {
	a.Session = &s
	return session.Save(s)
}

// Logout revokes the session on the server and forgets it here.
func (a *App) Logout(ctx context.Context) error {
	if a.Session != nil {
		_ = a.Client().Logout(ctx)
	}
	a.Session = nil
	return session.Delete(a.Config.Server)
}

// Overview is what the TUI and `status` show.
type Overview struct {
	Access   api.Access
	Hosts    []api.ReachableHost
	Sessions []api.SSHSession
	// Registered are the keys certifly knows; Keys the ones on this computer, the best first.
	Registered keys.Registered
	Keys       []keys.Key
}

// Group is the person's access to a host group.
func (o Overview) Group(id string) (api.HostGroupAccess, bool) {
	for _, g := range o.Access.HostGroups {
		if g.ID == id {
			return g, true
		}
	}
	return api.HostGroupAccess{}, false
}

// recentSessions is how many sessions the TUI lists.
const recentSessions = 50

// Fetch loads access, reachable hosts, sessions and registered keys from the server.
func (a *App) Fetch(ctx context.Context) (Overview, error) {
	if !a.SignedIn() {
		return Overview{}, ErrNotSignedIn
	}
	c := a.Client()
	var o Overview
	parts := []func() error{
		func() (err error) { o.Access, err = c.Access(ctx); return },
		func() (err error) { o.Hosts, err = c.ReachableHosts(ctx); return },
		func() (err error) { o.Sessions, err = c.Sessions(ctx, recentSessions); return },
		func() (err error) { o.Registered, err = keys.Load(ctx, c); return },
	}
	errs := make([]error, len(parts))
	var wg sync.WaitGroup
	for i, load := range parts {
		wg.Go(func() { errs[i] = load() })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return Overview{}, err
		}
	}
	sort.Slice(o.Hosts, func(i, j int) bool { return o.Hosts[i].Name < o.Hosts[j].Name })
	o.Keys = keys.Local(a.Config, o.Registered)
	return o, nil
}

// Login is the login to start with on a host: the last one used there, else the default of its
// host group, else the first.
func (a *App) Login(h api.ReachableHost, history History) string {
	for _, r := range history.Recent {
		if r.HostID == h.ID && slices.Contains(h.Logins, r.Login) {
			return r.Login
		}
	}
	if d := a.Config.DefaultLogins[h.HostGroup.Slug]; slices.Contains(h.Logins, d) {
		return d
	}
	if len(h.Logins) > 0 {
		return h.Logins[0]
	}
	return ""
}

// Target is how to connect to a host with a login, with the best key for its host group.
func (o Overview) Target(h api.ReachableHost, login string) (connect.Target, keys.Key, error) {
	g, ok := o.Group(h.HostGroup.ID)
	if !ok {
		return connect.Target{}, keys.Key{}, errors.New("you no longer have access to this host")
	}
	if g.Gateway == nil {
		return connect.Target{}, keys.Key{}, connect.ErrNoGateway
	}
	key, err := keys.Pick(o.Keys, g.NeedsSK())
	if err != nil {
		return connect.Target{}, keys.Key{}, err
	}
	return connect.Target{Gateway: g.Gateway, Host: HostName(h), Login: login, Identity: key.Identity}, key, nil
}

// HostName is the name to show and to connect with.
func HostName(h api.ReachableHost) string {
	if len(h.Hostnames) > 0 {
		return h.Hostnames[0]
	}
	return h.Name
}
