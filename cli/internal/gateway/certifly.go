package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/sshsig"
)

// Namespace of the signatures a gateway makes for certifly.
const Namespace = "certifly-gateway@certifly"

// renewBefore is how long before the access token runs out the gateway signs in again.
const renewBefore = 5 * time.Minute

// certifly is the gateway's side of the API. It signs in by itself, whenever it has to.
type certifly struct {
	client    *api.Client
	identity  ssh.Signer
	gatewayID string
	audience  string

	mu        sync.Mutex
	token     string
	expires   time.Time
	statement int64
}

func newAPIClient(server, version string, allowHTTP bool) *api.Client {
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	c := api.New(server, "")
	c.UserAgent = "certifly-gateway/" + version
	c.AllowHTTP = allowHTTP
	// Every waiting person and every recording asks on its own; the default keeps only two
	// connections open and would make a new TLS handshake for most requests.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 64
	c.HTTP.Transport = transport
	return c
}

// refused reports that certifly no longer knows this gateway: it was removed or set up again.
func refused(err error) bool { return api.IsCode(err, "gateway_not_verified") }

// temporary reports whether trying again can help.
func temporary(err error) bool {
	var answer *api.Error
	if errors.As(err, &answer) {
		return answer.Status >= 500 || answer.Status == http.StatusTooManyRequests
	}
	return err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, api.ErrInsecureHTTP)
}

func (c *certifly) call(ctx context.Context, method string, in, out any) error {
	token, err := c.signIn(ctx, "")
	if err != nil {
		return err
	}
	if err = c.with(token).Call(ctx, method, in, out); !api.IsCode(err, "gateway_not_signed_in") {
		return err
	}
	if token, err = c.signIn(ctx, token); err != nil {
		return err
	}
	return c.with(token).Call(ctx, method, in, out)
}

func (c *certifly) with(token string) *api.Client {
	client := *c.client
	client.Token = token
	return &client
}

// signIn returns an access token, a new one if the current one runs out soon or is `stale`.
func (c *certifly) signIn(ctx context.Context, stale string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.token != stale && time.Until(c.expires) > renewBefore {
		return c.token, nil
	}
	// Each statement must be newer than the last one.
	c.statement = max(time.Now().UnixMilli(), c.statement+1)
	signature, err := sshsig.Sign(c.identity, Namespace, fmt.Appendf(nil, "certifly gateway sign-in\n%s\n%s\n%d", c.audience, c.gatewayID, c.statement))
	if err != nil {
		return "", err
	}
	var out struct {
		AccessToken string    `json:"access_token"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	in := map[string]any{"gateway_id": c.gatewayID, "timestamp": c.statement, "signature": signature}
	if err := c.client.Call(ctx, "ssh_gateways.sign_in", in, &out); err != nil {
		return "", err
	}
	c.token, c.expires = out.AccessToken, out.ExpiresAt
	return c.token, nil
}

type owner struct {
	User struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"user"`
	SecurityKey bool `json:"security_key"`
}

// identify returns whose key this is, or nil.
func (c *certifly) identify(ctx context.Context, key ssh.PublicKey) (*owner, error) {
	var out struct {
		Data *owner `json:"data"`
	}
	err := c.call(ctx, "ssh_gateway_sessions.identify", map[string]string{"public_key": keyLine(key)}, &out)
	return out.Data, err
}

type startedSession struct {
	SessionID string `json:"session_id"`
	Status    string `json:"status"`
	// GatewayName is empty from an older certifly.
	GatewayName string `json:"gateway_name"`
	HostName    string `json:"host_name"`
	Login       string `json:"login"`
	Approval    *struct {
		URL             string `json:"url"`
		UserCode        string `json:"user_code"`
		IntervalSeconds int    `json:"interval_seconds"`
	} `json:"approval"`
	ExpiresAt time.Time `json:"expires_at"`
}

type startInput struct {
	PublicKey     string `json:"public_key"`
	Host          string `json:"host"`
	Login         string `json:"login,omitempty"`
	SourceIP      string `json:"source_ip"`
	ClientVersion string `json:"client_version,omitempty"`
}

func (c *certifly) start(ctx context.Context, in startInput) (startedSession, error) {
	var out struct {
		Data startedSession `json:"data"`
	}
	err := c.call(ctx, "ssh_gateway_sessions.start", in, &out)
	return out.Data, err
}

// hosts lists what the owner of a key can reach through this gateway.
func (c *certifly) hosts(ctx context.Context, key ssh.PublicKey, source string) ([]api.ReachableHost, error) {
	var out struct {
		Data []api.ReachableHost `json:"data"`
	}
	err := c.call(ctx, "ssh_gateway_hosts.list", map[string]string{"public_key": keyLine(key), "source_ip": source}, &out)
	return out.Data, err
}

func (c *certifly) poll(ctx context.Context, sessionID string) (string, error) {
	var out struct {
		Status string `json:"status"`
	}
	err := c.call(ctx, "ssh_gateway_sessions.poll", map[string]string{"session_id": sessionID}, &out)
	return out.Status, err
}

// target is where an approved session goes and how to get in.
type target struct {
	Login          string   `json:"login"`
	Recorded       bool     `json:"recorded"`
	Certificate    string   `json:"certificate"`
	Address        string   `json:"address"`
	Port           int      `json:"port"`
	HostPublicKeys []string `json:"host_public_keys"`
	PortForwarding bool     `json:"port_forwarding"`
	// CanAcceptHostKey is set when the person may save a new key for the host.
	CanAcceptHostKey bool `json:"can_accept_host_key"`
}

// sign gets the certificate of an approved session, or another one when the host was not reached.
func (c *certifly) sign(ctx context.Context, sessionID string, key ssh.PublicKey, retry bool) (target, error) {
	var out struct {
		Data target `json:"data"`
	}
	err := c.call(ctx, "ssh_gateway_sessions.sign", map[string]any{"session_id": sessionID, "public_key": keyLine(key), "retry": retry}, &out)
	return out.Data, err
}

// acceptHostKey saves the key a host showed as its only one, after the person accepted it.
func (c *certifly) acceptHostKey(ctx context.Context, sessionID string, hostKey, key ssh.PublicKey) (target, error) {
	var out struct {
		Data target `json:"data"`
	}
	in := map[string]string{"session_id": sessionID, "host_public_key": keyLine(hostKey), "public_key": keyLine(key)}
	err := c.call(ctx, "ssh_gateway_hosts.update", in, &out)
	return out.Data, err
}

// keyExchanges reports how both connections of a session agreed on their keys. An older certifly
// does not know the call, and the session does not depend on it.
func (c *certifly) keyExchanges(ctx context.Context, sessionID, client, host string) error {
	var err error
	for try := range 3 {
		if try > 0 && !sleep(ctx, time.Duration(try)*time.Second) {
			break
		}
		in := map[string]string{"session_id": sessionID, "client_key_exchange": client, "host_key_exchange": host}
		if err = c.call(ctx, "ssh_gateway_sessions.update", in, nil); !temporary(err) {
			break
		}
	}
	return err
}

// end reports that a session is over. certifly would find out by itself, later and without the
// reason, so after a few tries the gateway leaves it at that.
func (c *certifly) end(ctx context.Context, sessionID, reason string) error {
	var err error
	for try := range 4 {
		if try > 0 && !sleep(ctx, time.Duration(try)*time.Second) {
			break
		}
		if err = c.call(ctx, "ssh_gateway_sessions.end", map[string]string{"session_id": sessionID, "reason": reason}, nil); !temporary(err) {
			break
		}
	}
	return err
}

type ending struct {
	SessionID string `json:"session_id"`
	Reason    string `json:"reason"`
}

func (c *certifly) sync(ctx context.Context, sessionIDs []string, version string) ([]ending, time.Duration, error) {
	var out struct {
		End             []ending `json:"end"`
		IntervalSeconds int      `json:"interval_seconds"`
	}
	err := c.call(ctx, "ssh_gateway_sessions.sync", map[string]any{"session_ids": sessionIDs, "version": version}, &out)
	return out.End, time.Duration(out.IntervalSeconds) * time.Second, err
}

func keyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// sleep waits and reports false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
