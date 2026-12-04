package main

// What the publish endpoint must do, and the one thing it must never do.
//
// The file it writes is served to the public and is built from a seat's
// /status, so the interesting cases are not "does it write" but: an unauthorized
// caller cannot write; a snapshot that is BEHIND never replaces one that is
// ahead (or the page rolls back when a lagging seat posts last); and the file
// is replaced in one step, so a reader never sees half of it.

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newTestPublisher(t *testing.T) (*publisher, string) {
	t.Helper()
	dir := t.TempDir()
	return newPublisher(dir, []byte("a-token-long-enough-to-be-real")), dir
}

// signedPost is the real thing: HMAC over "timestamp.body", no token on the
// wire. httptest's request comes from 192.0.2.1 (not loopback), so this is the
// only shape a network peer has.
func signedPost(t *testing.T, p *publisher, body string) *httptest.ResponseRecorder {
	t.Helper()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := hex.EncodeToString(signPublish(p.token, ts, []byte(body)))
	req := httptest.NewRequest(http.MethodPost, "/publish", strings.NewReader(body))
	req.Header.Set("X-B10-Timestamp", ts)
	req.Header.Set("X-B10-Signature", sig)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	return rec
}

// bearerPost is the loopback convenience path.
func bearerPost(p *publisher, token, body string, loopbackAddr bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/publish", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if loopbackAddr {
		req.RemoteAddr = "127.0.0.1:54321"
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	return rec
}

func readHeight(t *testing.T, dir string) (uint64, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, publishFileName))
	if err != nil {
		return 0, false
	}
	var snap struct {
		Height uint64 `json:"height"`
	}
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatalf("the stored snapshot is not JSON: %v", err)
	}
	return snap.Height, true
}

const goodToken = "a-token-long-enough-to-be-real"

func TestPublishStoresTheSnapshot(t *testing.T) {
	p, dir := newTestPublisher(t)
	rec := signedPost(t, p, `{"chain_id":"b10coin-simnet-3","height":19000000,"blocks":[]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if h, ok := readHeight(t, dir); !ok || h != 19000000 {
		t.Fatalf("stored height = %d (present %v), want 19000000", h, ok)
	}
	// Atomic means no leftovers beside the file.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != publishFileName {
			t.Fatalf("left a file behind: %s", e.Name())
		}
	}
}

func TestPublishRefusesWithoutTheToken(t *testing.T) {
	p, dir := newTestPublisher(t)
	for _, tc := range []struct{ name, token string }{
		{"no token", ""},
		{"wrong token", "not-the-token-but-same-length!!"},
		{"prefix only", "Bearer "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := bearerPost(p, tc.token, `{"height":19000000}`, false)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if _, ok := readHeight(t, dir); ok {
				t.Fatal("an unauthorized request wrote the file")
			}
		})
	}
}

func TestPublishRejectsOtherMethods(t *testing.T) {
	p, _ := newTestPublisher(t)
	req := httptest.NewRequest(http.MethodGet, "/publish", nil)
	req.Header.Set("Authorization", "Bearer "+goodToken)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if rec.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("Allow = %q, want POST", rec.Header().Get("Allow"))
	}
}

func TestPublishRejectsBadBodies(t *testing.T) {
	p, dir := newTestPublisher(t)
	cases := map[string]string{
		"not json":   `{"height":`,
		"no height":  `{"chain_id":"b10coin-simnet-3"}`,
		"zero":       `{"height":0}`,
		"array":      `[1,2,3]`,
		"oversize":   `{"height":19000000,"pad":"` + strings.Repeat("x", publishMaxBody) + `"}`,
		"not object": `"19000000"`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			want := http.StatusBadRequest
			if name == "oversize" {
				want = http.StatusRequestEntityTooLarge
			}
			rec := signedPost(t, p, body)
			if rec.Code != want {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, want, rec.Body.String())
			}
			if _, ok := readHeight(t, dir); ok {
				t.Fatal("a rejected body wrote the file")
			}
		})
	}
}

// The guard that keeps the public record monotonic. A seat replaying is honest
// about a height far behind the chain's; without this, the page would roll back
// whenever that seat happened to be the last to post.
func TestPublishIgnoresASnapshotBehindThePublishedOne(t *testing.T) {
	p, dir := newTestPublisher(t)
	if rec := signedPost(t, p, `{"height":19203000}`); rec.Code != http.StatusOK {
		t.Fatalf("seed publish: %d", rec.Code)
	}
	rec := signedPost(t, p, `{"height":18108770}`) // the Mac's replaying height
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; a behind snapshot is ignored, not an error", rec.Code)
	}
	var answer struct {
		OK       bool   `json:"ok"`
		Reason   string `json:"reason"`
		Received uint64 `json:"received"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("answer is not JSON: %v (%q)", err, rec.Body.String())
	}
	if answer.OK || answer.Reason != "behind" || answer.Received != 18108770 {
		t.Fatalf("answer = %+v, want ok:false reason:behind received:18108770", answer)
	}
	if h, _ := readHeight(t, dir); h != 19203000 {
		t.Fatalf("the file is at %d; a behind snapshot replaced it", h)
	}
}

func TestPublishAcceptsTheSameOrAHigherHeight(t *testing.T) {
	p, dir := newTestPublisher(t)
	if rec := signedPost(t, p, `{"height":19203000}`); rec.Code != http.StatusOK {
		t.Fatal("seed publish failed")
	}
	// Equal: two seats level at the tip may both publish, and the newer file
	// (with newer block details) is the better one.
	if rec := signedPost(t, p, `{"height":19203000,"marker":"second"}`); rec.Code != http.StatusOK {
		t.Fatalf("equal height refused: %d", rec.Code)
	}
	if rec := signedPost(t, p, `{"height":19203100}`); rec.Code != http.StatusOK {
		t.Fatalf("higher height refused: %d", rec.Code)
	}
	if h, _ := readHeight(t, dir); h != 19203100 {
		t.Fatalf("height = %d, want 19203100", h)
	}
	data, _ := os.ReadFile(filepath.Join(dir, publishFileName))
	if !strings.Contains(string(data), `"height":19203100`) {
		t.Fatal("the file does not hold the published snapshot")
	}
}

// A corrupt file must not freeze the page forever: it reads as "nothing
// published", so the next snapshot wins and the operator's repair is optional.
func TestPublishRecoversFromACorruptPublishedFile(t *testing.T) {
	p, dir := newTestPublisher(t)
	if err := os.WriteFile(filepath.Join(dir, publishFileName), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rec := signedPost(t, p, `{"height":5}`); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if h, _ := readHeight(t, dir); h != 5 {
		t.Fatalf("height = %d, want 5", h)
	}
}

func TestPublishNeedsATokenAndADirectory(t *testing.T) {
	dir := t.TempDir()
	if err := validatePublish(dir, nil); err == nil {
		t.Fatal("a publish endpoint with no token was accepted")
	}
	if err := validatePublish("", []byte("a-token-long-enough")); err == nil {
		t.Fatal("a publish endpoint with no directory was accepted")
	}
	if err := validatePublish(filepath.Join(dir, "live"), []byte("a-token-long-enough")); err != nil {
		t.Fatalf("a valid configuration was refused: %v", err)
	}
}

// The two properties that make the signature worth having: a captured request
// cannot be replayed later, and a signature cannot be moved to another body.
func TestPublishSignatureIsBoundToTheBodyAndToTime(t *testing.T) {
	p, dir := newTestPublisher(t)

	t.Run("stale timestamp", func(t *testing.T) {
		ts := strconv.FormatInt(time.Now().Add(-publishClockSkew-time.Minute).Unix(), 10)
		body := `{"height":41}`
		req := httptest.NewRequest(http.MethodPost, "/publish", strings.NewReader(body))
		req.Header.Set("X-B10-Timestamp", ts)
		req.Header.Set("X-B10-Signature", hex.EncodeToString(signPublish(p.token, ts, []byte(body))))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("a %s-old signature was accepted (%d)", publishClockSkew, rec.Code)
		}
	})

	t.Run("signature moved to another body", func(t *testing.T) {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		sig := hex.EncodeToString(signPublish(p.token, ts, []byte(`{"height":41}`)))
		req := httptest.NewRequest(http.MethodPost, "/publish", strings.NewReader(`{"height":41000000}`))
		req.Header.Set("X-B10-Timestamp", ts)
		req.Header.Set("X-B10-Signature", sig)
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("a signature over a different body was accepted (%d)", rec.Code)
		}
	})
	if _, ok := readHeight(t, dir); ok {
		t.Fatal("a refused request wrote the file")
	}
}

// The loopback convenience path: an operator with curl and the token file can
// test the endpoint without writing a signature - and nobody else can.
func TestPublishBearerWorksOnlyFromLoopback(t *testing.T) {
	p, dir := newTestPublisher(t)
	if rec := bearerPost(p, goodToken, `{"height":77}`, true); rec.Code != http.StatusOK {
		t.Fatalf("loopback bearer was refused: %d (%s)", rec.Code, rec.Body.String())
	}
	if h, _ := readHeight(t, dir); h != 77 {
		t.Fatalf("height = %d, want 77", h)
	}
	if rec := bearerPost(p, goodToken, `{"height":78}`, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a bearer token from a network address was accepted: %d", rec.Code)
	}
}
