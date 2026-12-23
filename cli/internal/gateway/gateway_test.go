package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSplitUser(t *testing.T) {
	for in, want := range map[string][2]string{"web1": {"", "web1"}, "root+web1": {"root", "web1"}, "a+b+web1": {"a+b", "web1"}, "+web1": {"", "web1"}, "": {"", ""}} {
		if login, host := splitUser(in); login != want[0] || host != want[1] {
			t.Errorf("splitUser(%q) = %q, %q", in, login, host)
		}
	}
}

func TestPartialRune(t *testing.T) {
	for in, want := range map[string]int{"": 0, "abc": 0, "ü": 0, "a\xc3": 1, "a\xe2\x82": 2, "\xf0\x9f\x98": 3, "\xff": 0, "\x80\x80\x80\x80": 0} {
		if got := partialRune([]byte(in)); got != want {
			t.Errorf("partialRune(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestEnvironment(t *testing.T) {
	got, err := environment("https://pki.example.com", "cfgs_x", "")
	if err != nil || got != "CERTIFLY_SERVER=https://pki.example.com\nCERTIFLY_SETUP_TOKEN=cfgs_x\n" {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := environment("https://a\nLD_PRELOAD=x", "t", ""); err == nil {
		t.Fatal("a line break got into the environment file")
	}
}

// fakeCertifly signs gateways in and hands other calls to answer.
func fakeCertifly(t *testing.T, answer func(method string, in map[string]any) (int, any)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		method := strings.ReplaceAll(strings.TrimPrefix(r.URL.Path, "/api/v2/"), "/", ".")
		status, out := http.StatusOK, any(map[string]any{"access_token": "cfga_x", "expires_at": time.Now().Add(time.Hour)})
		if method != "ssh_gateways.sign_in" {
			status, out = answer(method, in)
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func failure(code string) any {
	return map[string]any{"error": map[string]string{"code": code, "message": code}}
}

func testAPI(t *testing.T, url string) *certifly {
	t.Helper()
	key, err := loadKey(t.TempDir(), "identity")
	if err != nil {
		t.Fatal(err)
	}
	return &certifly{client: newAPIClient(url, "test", false), identity: key, gatewayID: "g", audience: url}
}

func TestRecordingSurvivesLostAnswersAndKeepsCharactersWhole(t *testing.T) {
	var got bytes.Buffer
	next, tries, last := 0, 0, false
	srv := fakeCertifly(t, func(method string, in map[string]any) (int, any) {
		if method == "ssh_gateway_recordings.create" {
			return 200, map[string]any{"data": map[string]string{"recording_id": "r"}}
		}
		if index := int(in["index"].(float64)); index == next {
			data, _ := base64.StdEncoding.DecodeString(in["data"].(string))
			got.Write(data)
			next++
			last = in["last"].(bool)
		} else if index != next-1 {
			t.Errorf("chunk %d after %d", index, next-1)
		}
		// Stored, but the first answer gets lost.
		if tries++; tries == 1 {
			return 502, failure("bad_gateway")
		}
		return 200, map[string]bool{"success": true}
	})
	rec, err := startRecording(context.Background(), testAPI(t, srv.URL), "s", recordingInfo{terminal: true, cols: 100, rows: 30, term: "xterm"}, func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	out := &stream{r: rec}
	for _, part := range []string{"gr\xc3", "\xbc\xc3\x9fe <&>", strings.Repeat("x", 600_000)} {
		for len(part) > readBytes {
			_, _ = out.Write([]byte(part[:readBytes]))
			part = part[readBytes:]
		}
		_, _ = out.Write([]byte(part))
	}
	rec.resize(120, 40)
	rec.finish()
	if !last {
		t.Error("the recording was not closed")
	}
	var text strings.Builder
	lines := strings.Split(strings.TrimSpace(got.String()), "\n")
	for _, line := range lines[1:] {
		var event []any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if event[1] == "o" {
			text.WriteString(event[2].(string))
		}
	}
	if want := "grüße <&>" + strings.Repeat("x", 600_000); text.String() != want {
		t.Errorf("recorded %d bytes, want %d", text.Len(), len(want))
	}
	if !strings.Contains(lines[0], `"width":100`) || !strings.HasSuffix(lines[len(lines)-1], `"r","120x40"]`) {
		t.Errorf("%s ... %s", lines[0], lines[len(lines)-1])
	}
}

func TestRecordingFailsWhenCertiflyRefuses(t *testing.T) {
	srv := fakeCertifly(t, func(method string, _ map[string]any) (int, any) {
		if method == "ssh_gateway_recordings.create" {
			return 200, map[string]any{"data": map[string]string{"recording_id": "r"}}
		}
		return 409, failure("recording_closed")
	})
	failed := make(chan error, 1)
	rec, err := startRecording(context.Background(), testAPI(t, srv.URL), "s", recordingInfo{}, func(err error) { failed <- err })
	if err != nil {
		t.Fatal(err)
	}
	<-failed
	if _, err := (&stream{r: rec}).Write([]byte("unseen")); err == nil {
		t.Error("output went on without a recording")
	}
	rec.finish()
}

func TestSignsInAgainOnceTheTokenIsReplaced(t *testing.T) {
	var calls atomic.Int32
	srv := fakeCertifly(t, func(string, map[string]any) (int, any) {
		if calls.Add(1) == 1 {
			return 401, failure("gateway_not_signed_in")
		}
		return 200, map[string]any{"end": []any{}, "interval_seconds": 5}
	})
	if _, _, err := testAPI(t, srv.URL).sync(context.Background(), []string{}, "test"); err != nil {
		t.Fatal(err)
	}
}

func TestSetupKeepsTheOldRegistrationUntilTheNewOneWorked(t *testing.T) {
	enrolled := map[string]string{}
	srv := fakeCertifly(t, func(_ string, in map[string]any) (int, any) {
		token, key := in["token"].(string), in["public_key"].(string)
		if !strings.HasPrefix(token, "good") || (enrolled[token] != "" && enrolled[token] != key) {
			return 401, failure("invalid_token")
		}
		enrolled[token] = key
		return 200, map[string]string{"gateway_id": "g-" + token, "audience": "https://pki.example.com"}
	})
	dir := t.TempDir()
	setup := func(token string) (*Gateway, error) {
		return Setup(context.Background(), Config{Server: srv.URL, Token: token, StateDir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	}
	if _, err := setup(""); err == nil {
		t.Fatal("started without a setup token")
	}
	first, err := setup("good-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setup("bad"); err == nil {
		t.Fatal("a wrong token was accepted")
	}
	same, err := setup("good-1")
	if err != nil || keyLine(same.api.identity.PublicKey()) != keyLine(first.api.identity.PublicKey()) {
		t.Fatalf("the registration was lost: %v", err)
	}
	next, err := setup("good-2")
	if err != nil {
		t.Fatal(err)
	}
	if keyLine(next.api.identity.PublicKey()) == keyLine(first.api.identity.PublicKey()) {
		t.Error("a new setup kept the old key")
	}
	if next.HostKeyFingerprint() != first.HostKeyFingerprint() {
		t.Error("the host key changed, so everyone would get a warning")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range files {
		if info, _ := os.Stat(f); info.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v", f, info.Mode().Perm())
		}
	}
}
