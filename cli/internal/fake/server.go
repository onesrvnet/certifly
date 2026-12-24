// Package fake is an in-memory certifly server speaking docs/ssh-cli-api.md, for tests and for
// trying the TUI without a real server (`go run ./internal/fake/cmd`).
package fake

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"golang.org/x/crypto/ssh"
)

// Server is the fake. Logins and YubiKey registrations are approved automatically unless Deny
// or DenyKey is set.
type Server struct {
	*httptest.Server
	mu sync.Mutex
	// HostKey is the gateway's.
	HostKey    ssh.Signer
	Groups     []api.HostGroupAccess
	Hosts      []api.ReachableHost
	User       api.User
	Deny       bool
	Sessions   []api.SSHSession
	UserKeys   []api.UserKey
	pollsUntil int
	DenyKey    bool
	// Registered holds the fingerprints of approved YubiKeys; the prod host group accepts only these.
	Registered map[string]bool
	// Revoked holds those of them that were revoked again.
	Revoked   map[string]bool
	keyUpload string
	keyPolls  int
}

// New starts a fake with a prod (YubiKey required) and a staging host group and a few hosts.
func New() *Server {
	s := &Server{
		User: api.User{ID: "u-1", Name: "Flex Usma", Email: "flexusma@corp.example", Username: "flexusma"},
		Groups: []api.HostGroupAccess{
			{ID: "hg-prod", Slug: "prod", Name: "Production", Logins: []string{"ops", "root"}, KeyPolicy: api.KeyPolicySK, Extensions: []string{"permit-pty"}, HostPatterns: []string{"*.prod.corp"}},
			{ID: "hg-staging", Slug: "staging", Name: "Staging", Logins: []string{"deploy", "flexusma"}, KeyPolicy: api.KeyPolicyAny, Extensions: []string{"permit-pty", "permit-port-forwarding"}, HostPatterns: []string{"*.staging.corp"}},
		},
		pollsUntil: 1,
		Registered: map[string]bool{},
		Revoked:    map[string]bool{},
	}
	add := func(name, group string, logins ...string) {
		gid := "hg-" + group
		s.Hosts = append(s.Hosts, api.ReachableHost{ID: "h-" + name, Name: name, Hostnames: []string{name}, HostGroup: api.HostGroupRef{ID: gid, Slug: group, Name: group}, Logins: logins})
	}
	for _, n := range []string{"web-01", "web-02", "db-01", "queue-01"} {
		add(n+".prod.corp", "prod", "ops", "root")
	}
	for _, n := range []string{"web-01", "webhook", "db-01"} {
		add(n+".staging.corp", "staging", "deploy", "flexusma")
	}
	started, ended := time.Now().Add(-12*time.Minute), time.Now().Add(-2*time.Hour)
	running := api.SSHSession{ID: "s-1", Status: "active", Login: "ops", SourceIP: "192.0.2.10", Recorded: true, StartedAt: &started, CreatedAt: started}
	running.Host.ID, running.Host.Name = s.Hosts[0].ID, s.Hosts[0].Name
	earlier := ended.Add(-34 * time.Minute)
	over := api.SSHSession{ID: "s-2", Status: "ended", Login: "deploy", SourceIP: "192.0.2.10", StartedAt: &earlier, EndedAt: &ended, EndReason: "closed", CreatedAt: earlier}
	over.Host.ID, over.Host.Name = s.Hosts[4].ID, s.Hosts[4].Name
	s.Sessions, s.UserKeys = []api.SSHSession{running, over}, []api.UserKey{}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s.HostKey, _ = ssh.NewSignerFromKey(priv)
	gateway := &api.Gateway{Name: "Jump host", PublicHost: "ssh.corp.example", PublicPort: 2222, HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.HostKey.PublicKey())))}
	for i := range s.Groups {
		s.Groups[i].Gateway = gateway
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

func (s *Server) group(id string) *api.HostGroupAccess {
	for i := range s.Groups {
		if s.Groups[i].ID == id {
			return &s.Groups[i]
		}
	}
	return nil
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": code}})
}

func ok(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, ".krl") {
		_, _ = w.Write([]byte("SSHKRL\n\x00"))
		return
	}
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	method := strings.Replace(strings.TrimPrefix(r.URL.Path, "/api/v2/"), "/", ".", 1)
	authed := r.Header.Get("Authorization") == "Bearer cfc_test"
	switch method {
	case "cli_logins.start":
		ok(w, api.LoginStart{LoginID: "l-1", DeviceCode: "dev-1", UserCode: "WDJB-MJHT", BrowserURL: s.URL + "/cli/login/l-1", IntervalSeconds: 1, ExpiresAt: time.Now().Add(10 * time.Minute)})
	case "cli_logins.poll":
		if s.Deny {
			fail(w, 403, "cli_login_denied")
			return
		}
		if s.pollsUntil > 0 {
			s.pollsUntil--
			ok(w, map[string]string{"status": "pending"})
			return
		}
		ok(w, api.LoginPoll{Status: "approved", Token: "cfc_test", ExpiresAt: time.Now().Add(12 * time.Hour), User: s.User})
	case "cli_sessions.delete":
		ok(w, map[string]any{})
	case "ssh_access.get":
		if !authed {
			fail(w, 401, "unauthorized")
			return
		}
		out := map[string]any{"user": map[string]string{"id": s.User.ID, "username": s.User.Username}, "host_groups": s.Groups}
		ok(w, out)
	case "ssh_hosts.reachable":
		if !authed {
			fail(w, 401, "unauthorized")
			return
		}
		ok(w, map[string]any{"data": s.Hosts, "next_cursor": nil})
	case "ssh_sessions.list", "ssh_sessions.end", "ssh_user_keys.list", "ssh_security_keys.list":
		if !authed {
			fail(w, 401, "unauthorized")
			return
		}
		now := time.Now()
		switch method {
		case "ssh_sessions.list":
			ok(w, map[string]any{"data": s.Sessions, "next_cursor": nil})
		case "ssh_sessions.end":
			for i := range s.Sessions {
				if s.Sessions[i].ID == in["id"] {
					s.Sessions[i].Status, s.Sessions[i].EndedAt, s.Sessions[i].EndReason = "ended", &now, "ended_by_user"
					ok(w, map[string]any{"data": s.Sessions[i]})
					return
				}
			}
			fail(w, 404, "not_found")
		case "ssh_user_keys.list":
			ok(w, map[string]any{"data": s.UserKeys})
		default:
			list := []api.SecurityKey{}
			for fingerprint := range s.Registered {
				k := api.SecurityKey{ID: "k-1", Name: "laptop", Fingerprint: fingerprint, Model: "YubiKey 5 Series", Attested: true}
				if s.Revoked[fingerprint] {
					now := time.Now()
					k.RevokedAt = &now
				}
				list = append(list, k)
			}
			ok(w, map[string]any{"data": list})
		}
	case "ssh_security_key_enrollments.start":
		if !authed {
			fail(w, 401, "unauthorized")
			return
		}
		s.keyUpload, s.keyPolls = "", 1
		challenge := make([]byte, 32)
		_, _ = rand.Read(challenge)
		ok(w, api.SecurityKeyEnrollment{EnrollmentID: "e-1", Challenge: base64.StdEncoding.EncodeToString(challenge), UserCode: "KXTP-MZRL", BrowserURL: s.URL + "/cli/security-key/e-1", IntervalSeconds: 1, ExpiresAt: time.Now().Add(10 * time.Minute)})
	case "ssh_security_key_enrollments.submit":
		if !authed {
			fail(w, 401, "unauthorized")
			return
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fmt.Sprint(in["public_key"])))
		if err != nil || !strings.HasPrefix(pub.Type(), "sk-") {
			fail(w, 400, "ssh_key_type")
			return
		}
		s.keyUpload = ssh.FingerprintSHA256(pub)
		_, attested := in["attestation"]
		model := ""
		if attested {
			model = "YubiKey 5 Series"
		}
		ok(w, map[string]any{"data": api.SecurityKeyUpload{ID: "e-1", Status: "pending", UserCode: "KXTP-MZRL", Machine: api.Machine{Hostname: "laptop", OS: "darwin"}, Name: "laptop", PublicKey: fmt.Sprint(in["public_key"]), Fingerprint: s.keyUpload, Model: model, Attested: attested, ExpiresAt: time.Now().Add(10 * time.Minute)}})
	case "ssh_security_key_enrollments.poll":
		switch {
		case !authed:
			fail(w, 401, "unauthorized")
		case s.DenyKey:
			fail(w, 403, "ssh_key_enrollment_denied")
		case s.keyUpload == "":
			fail(w, 410, "ssh_key_enrollment_expired")
		case s.keyPolls > 0:
			s.keyPolls--
			ok(w, map[string]string{"status": "pending"})
		default:
			s.Registered[s.keyUpload] = true
			ok(w, map[string]any{"status": "approved", "key": api.SecurityKey{ID: "k-1", Name: "laptop", Fingerprint: s.keyUpload, Model: "YubiKey 5 Series", Attested: true}})
		}
	default:
		fail(w, 404, "not_found")
	}
}

// Revoke revokes a registered YubiKey, as the person does in the browser.
func (s *Server) Revoke(fingerprint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Revoked[fingerprint] = true
}
