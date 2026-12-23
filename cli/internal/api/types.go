package api

import (
	"context"
	"time"
)

// The shapes of docs/ssh-cli-api.md.

type Machine struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
}

type User struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Username string `json:"username"`
}

type LoginStart struct {
	LoginID         string    `json:"login_id"`
	DeviceCode      string    `json:"device_code"`
	UserCode        string    `json:"user_code"`
	BrowserURL      string    `json:"browser_url"`
	IntervalSeconds int       `json:"interval_seconds"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type LoginPoll struct {
	Status    string    `json:"status"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	User      User      `json:"user"`
}

// Key policies a host group can set.
const (
	KeyPolicyAny        = "any"
	KeyPolicySK         = "sk"
	KeyPolicySKAttested = "sk_attested"
)

type HostGroupAccess struct {
	ID           string   `json:"id"`
	Slug         string   `json:"slug"`
	Name         string   `json:"name"`
	Logins       []string `json:"logins"`
	KeyPolicy    string   `json:"key_policy"`
	Extensions   []string `json:"extensions"`
	HostPatterns []string `json:"host_patterns"`
	// Gateway is where people connect; nil until an admin picked one.
	Gateway *Gateway `json:"gateway"`
}

// Gateway is the public side of an SSH gateway. HostPublicKey is empty until it is set up.
type Gateway struct {
	Name          string `json:"name"`
	PublicHost    string `json:"public_host"`
	PublicPort    int    `json:"public_port"`
	HostPublicKey string `json:"host_public_key"`
}

// SSHSession is one connection through a gateway.
type SSHSession struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Host   struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"host"`
	Gateway struct {
		Name string `json:"name"`
	} `json:"gateway"`
	Login          string     `json:"login"`
	SourceIP       string     `json:"source_ip"`
	Recorded       bool       `json:"recorded"`
	StartedAt      *time.Time `json:"started_at"`
	EndRequestedAt *time.Time `json:"end_requested_at"`
	EndedAt        *time.Time `json:"ended_at"`
	EndReason      string     `json:"end_reason"`
	CreatedAt      time.Time  `json:"created_at"`
}

// UserKey is a registered ordinary SSH key.
type UserKey struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Fingerprint string     `json:"fingerprint"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
}

// NeedsSK reports whether this host group only signs keys held on a security key.
func (g HostGroupAccess) NeedsSK() bool {
	return g.KeyPolicy == KeyPolicySK || g.KeyPolicy == KeyPolicySKAttested
}

type Access struct {
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	} `json:"user"`
	HostGroups []HostGroupAccess `json:"host_groups"`
}

type HostGroupRef struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type ReachableHost struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	Hostnames  []string     `json:"hostnames"`
	HostGroup  HostGroupRef `json:"host_group"`
	Logins     []string     `json:"logins"`
	LastSeenAt *time.Time   `json:"last_seen_at"`
}

// SecurityKeyEnrollment is a started security key registration: the challenge for ssh-keygen and
// what the person approves in the browser.
type SecurityKeyEnrollment struct {
	EnrollmentID string `json:"enrollment_id"`
	// Challenge is base64 of 32 bytes for `ssh-keygen -O challenge=`.
	Challenge       string    `json:"challenge"`
	UserCode        string    `json:"user_code"`
	BrowserURL      string    `json:"browser_url"`
	IntervalSeconds int       `json:"interval_seconds"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// SecurityKeyUpload is the uploaded key as the server checked it, waiting for approval.
type SecurityKeyUpload struct {
	ID          string  `json:"id"`
	Status      string  `json:"status"`
	UserCode    string  `json:"user_code"`
	Machine     Machine `json:"machine"`
	Name        string  `json:"name"`
	PublicKey   string  `json:"public_key"`
	Fingerprint string  `json:"fingerprint"`
	// Model is the YubiKey model, empty without a genuine attestation.
	Model     string    `json:"model"`
	Attested  bool      `json:"attested"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SecurityKey is a registered security key.
type SecurityKey struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	Model       string `json:"model"`
	Attested    bool   `json:"attested"`

	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

type SecurityKeyPoll struct {
	Status string      `json:"status"`
	Key    SecurityKey `json:"key"`
}

// --- calls ---

func (c *Client) StartLogin(ctx context.Context, codeChallenge string, machine Machine) (LoginStart, error) {
	var out LoginStart
	err := c.Call(ctx, "cli_logins.start", map[string]any{"code_challenge": codeChallenge, "machine": machine}, &out)
	return out, err
}

func (c *Client) PollLogin(ctx context.Context, deviceCode, codeVerifier string) (LoginPoll, error) {
	var out LoginPoll
	err := c.Call(ctx, "cli_logins.poll", map[string]any{"device_code": deviceCode, "code_verifier": codeVerifier}, &out)
	return out, err
}

func (c *Client) Logout(ctx context.Context) error {
	return c.Call(ctx, "cli_sessions.delete", nil, nil)
}

func (c *Client) Access(ctx context.Context) (Access, error) {
	var out Access
	err := c.Call(ctx, "ssh_access.get", nil, &out)
	return out, err
}

// ReachableHosts follows the cursor to the end.
func (c *Client) ReachableHosts(ctx context.Context) ([]ReachableHost, error) {
	var all []ReachableHost
	cursor := ""
	for {
		in := map[string]any{"limit": 500}
		if cursor != "" {
			in["cursor"] = cursor
		}
		var page struct {
			Data       []ReachableHost `json:"data"`
			NextCursor *string         `json:"next_cursor"`
		}
		if err := c.Call(ctx, "ssh_hosts.reachable", in, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if page.NextCursor == nil || *page.NextCursor == "" {
			return all, nil
		}
		cursor = *page.NextCursor
	}
}

// Sessions returns the person's newest sessions.
func (c *Client) Sessions(ctx context.Context, limit int) ([]SSHSession, error) {
	var out struct {
		Data []SSHSession `json:"data"`
	}
	err := c.Call(ctx, "ssh_sessions.list", map[string]any{"limit": limit}, &out)
	return out.Data, err
}

// EndSession asks the gateway to close a session; it does so within seconds.
func (c *Client) EndSession(ctx context.Context, id string) error {
	return c.Call(ctx, "ssh_sessions.end", map[string]any{"id": id}, nil)
}

func (c *Client) UserKeys(ctx context.Context) ([]UserKey, error) {
	var out struct {
		Data []UserKey `json:"data"`
	}
	err := c.Call(ctx, "ssh_user_keys.list", nil, &out)
	return out.Data, err
}

func (c *Client) SecurityKeys(ctx context.Context) ([]SecurityKey, error) {
	var out struct {
		Data []SecurityKey `json:"data"`
	}
	err := c.Call(ctx, "ssh_security_keys.list", nil, &out)
	return out.Data, err
}

func (c *Client) StartSecurityKey(ctx context.Context) (SecurityKeyEnrollment, error) {
	var out SecurityKeyEnrollment
	err := c.Call(ctx, "ssh_security_key_enrollments.start", nil, &out)
	return out, err
}

// SubmitSecurityKey uploads the key made with the enrollment's challenge; attestation is the
// base64 of the attestation file, or empty without one. An empty name lets the server pick one.
func (c *Client) SubmitSecurityKey(ctx context.Context, enrollmentID, publicKey, attestation, name string) (SecurityKeyUpload, error) {
	in := map[string]any{"enrollment_id": enrollmentID, "public_key": publicKey}
	if attestation != "" {
		in["attestation"] = attestation
	}
	if name != "" {
		in["name"] = name
	}
	var out struct {
		Data SecurityKeyUpload `json:"data"`
	}
	err := c.Call(ctx, "ssh_security_key_enrollments.submit", in, &out)
	return out.Data, err
}

func (c *Client) PollSecurityKey(ctx context.Context, enrollmentID string) (SecurityKeyPoll, error) {
	var out SecurityKeyPoll
	err := c.Call(ctx, "ssh_security_key_enrollments.poll", map[string]any{"enrollment_id": enrollmentID}, &out)
	return out, err
}
