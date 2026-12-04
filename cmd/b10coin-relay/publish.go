package main

// The publish endpoint: how a SEAT tells the world where the chain is.
//
// WHY THIS EXISTS. The public page needs a fresh chain.json, and the only host
// that can read a validator's state is the validator itself: every node binds
// its RPC to 127.0.0.1 because its write endpoints carry no authentication, and
// the seats sit behind NAT, so the VPS can neither dial them nor be dialled. The
// old arrangement had one Mac push the file over SSH to the website directory,
// which made the page depend on that particular Mac being switched on, and put
// an SSH key to the website directory on a laptop.
//
// So the direction is reversed: every seat POSTs its snapshot to the relay - the
// one component that is always up and that every seat already reaches - and the
// VPS owns the file. The rules for accepting a snapshot are deliberately
// narrow:
//
//	POST /publish signed with the relay's own access token
//	at most 256 KiB of JSON naming a height
//	only if that height is NOT BELOW the height already published
//
// The last rule is the interesting one. Three seats publish, and a seat that is
// replaying is honest about a height far behind the chain's; without the guard,
// whichever seat posted last would decide what the page says, and a lagging
// seat's 18.1M could overwrite a 19.2M snapshot - a rollback in the only public
// record of the chain. With the guard, the page only ever moves forward, and a
// seat that falls behind simply stops being the writer.
//
// The endpoint is OFF unless the relay is started with --publish-addr, and it
// refuses to start without a token: an unauthenticated endpoint that writes a
// served file is a defacement primitive.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// publishClockSkew bounds how far a signed request's timestamp may be from this
// host's clock. A snapshot is worthless a few minutes late, so the window can be
// tight, and a tight window is what makes a captured signature useless.
const publishClockSkew = 5 * time.Minute

// publishMaxBody bounds a snapshot. The real file is a few kilobytes; a cap is
// what stops the endpoint from being a place to park a large upload.
const publishMaxBody = 256 << 10

// publishFileName is the file the endpoint owns inside --publish-dir.
const publishFileName = "chain.json"

type publisher struct {
	dir   string
	token []byte
	mu    sync.Mutex // serialises read-guard-write: two seats may publish at once
}

func newPublisher(dir string, token []byte) *publisher {
	return &publisher{dir: dir, token: token}
}

func (p *publisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "publish: POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, publishMaxBody+1))
	if err != nil {
		http.Error(w, "publish: cannot read body", http.StatusBadRequest)
		return
	}
	if len(body) > publishMaxBody {
		log.Printf("publish: refused %s: body over %d bytes", r.RemoteAddr, publishMaxBody)
		http.Error(w, "publish: snapshot too large", http.StatusRequestEntityTooLarge)
		return
	}
	// Authenticate the BODY, not the request (see authorize). The body has to
	// be read first, which is why the size cap precedes this and the method
	// check precedes everything.
	if ok, why := p.authorize(r, body); !ok {
		// Say nothing about the token itself; the status code is the whole
		// answer, and the log line names the peer without the secret.
		log.Printf("publish: refused %s: %s", r.RemoteAddr, why)
		http.Error(w, "publish: unauthorized", http.StatusUnauthorized)
		return
	}
	var snap struct {
		Height  uint64 `json:"height"`
		ChainID string `json:"chain_id"`
	}
	if err := json.Unmarshal(body, &snap); err != nil {
		log.Printf("publish: refused %s: not a JSON snapshot (%v)", r.RemoteAddr, err)
		http.Error(w, "publish: body must be a JSON snapshot", http.StatusBadRequest)
		return
	}
	if snap.Height == 0 {
		log.Printf("publish: refused %s: snapshot names height 0", r.RemoteAddr)
		http.Error(w, "publish: snapshot must name a height", http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	path := filepath.Join(p.dir, publishFileName)
	if cur, ok := publishedHeight(path); ok && snap.Height < cur {
		// Not an error for the seat - it is simply not the writer any more.
		log.Printf("publish: ignored %s: height %d is behind the published %d", r.RemoteAddr, snap.Height, cur)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":false,"reason":"behind","published":%d,"received":%d}`+"\n", cur, snap.Height)
		return
	}
	if err := writeAtomically(path, body); err != nil {
		log.Printf("publish: could not write %s: %v", path, err)
		http.Error(w, "publish: cannot store snapshot", http.StatusInternalServerError)
		return
	}
	log.Printf("publish: stored height %d from %s (%d bytes)", snap.Height, r.RemoteAddr, len(body))
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"ok":true,"height":%d}`+"\n", snap.Height)
}

// authorize accepts a request in one of two ways, and the first is the one
// that matters.
//
// SIGNED (any peer): the caller sends X-B10-Timestamp and X-B10-Signature, the
// latter being HMAC-SHA-256(token, timestamp + "." + body). The token itself
// never travels. That is the same property the relay's gate has, and it is not
// decoration: this endpoint sits behind a proxy whose origin leg may be plain
// HTTP, so a bearer token would be a secret in the clear on some hops. The
// timestamp bounds replay to a few minutes.
//
// BEARER (loopback only): the raw token in an Authorization header, accepted
// only from 127.0.0.1/::1, so an operator with curl and the token file can test
// the endpoint without writing a signature. It cannot be used from the network.
func (p *publisher) authorize(r *http.Request, body []byte) (bool, string) {
	if len(p.token) == 0 {
		return false, "the endpoint has no token configured"
	}
	if ts, sig := r.Header.Get("X-B10-Timestamp"), r.Header.Get("X-B10-Signature"); sig != "" && ts != "" {
		when, err := strconv.ParseInt(ts, 10, 64)
		if err != nil {
			return false, "unparsable timestamp"
		}
		if d := time.Since(time.Unix(when, 0)); d > publishClockSkew || d < -publishClockSkew {
			return false, "timestamp outside the replay window"
		}
		want := signPublish(p.token, ts, body)
		got, err := hex.DecodeString(sig)
		if err != nil {
			return false, "signature is not hex"
		}
		if hmac.Equal(got, want) {
			return true, ""
		}
		return false, "signature does not match the body"
	}
	if loopback(r.RemoteAddr) {
		const prefix = "Bearer "
		h := r.Header.Get("Authorization")
		if len(h) > len(prefix) && h[:len(prefix)] == prefix {
			got := []byte(h[len(prefix):])
			if len(got) == len(p.token) && subtle.ConstantTimeCompare(got, p.token) == 1 {
				return true, ""
			}
			return false, "bad bearer token"
		}
	}
	return false, "no signature, and no bearer token from a loopback client"
}

// signPublish is the signature over a snapshot: timestamp, a dot, then the body.
// The dot is there so a timestamp cannot be extended into a body ("1700" + "." +
// "123" is unambiguous, "1700123" is not).
func signPublish(token []byte, ts string, body []byte) []byte {
	m := hmac.New(sha256.New, token)
	m.Write([]byte(ts))
	m.Write([]byte("."))
	m.Write(body)
	return m.Sum(nil)
}

func loopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// publishedHeight returns the height in the file already published. A missing
// or unreadable file is "nothing published yet" - the first snapshot wins -
// because refusing to publish until someone repairs a file would make a
// corrupt snapshot permanent.
func publishedHeight(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	var snap struct {
		Height uint64 `json:"height"`
	}
	if err := json.Unmarshal(data, &snap); err != nil || snap.Height == 0 {
		return 0, false
	}
	return snap.Height, true
}

// writeAtomically replaces the file in one step: a reader (nginx) sees either
// the previous snapshot or the new one, never a half-written file.
func writeAtomically(path string, body []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".publish-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The rename is durable only once its directory entry is on disk.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// servePublish starts the endpoint and blocks until the listener fails. It is
// started only when the operator asked for it, and it refuses to run without a
// token: the file it writes is served to the public.
func validatePublish(dir string, token []byte) error {
	if len(token) == 0 {
		return fmt.Errorf("the publish endpoint needs --access-token-file: an unauthenticated writer of a served file is a defacement primitive")
	}
	if dir == "" {
		return fmt.Errorf("the publish endpoint needs --publish-dir")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("publish dir %q: %w", dir, err)
	}
	return nil
}

func servePublish(addr, dir string, token []byte) error {
	if err := validatePublish(dir, token); err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           newPublisher(dir, token),
		ReadHeaderTimeout: 5 * time.Second, // a client that cannot send headers is not a seat
	}
	log.Printf("publish endpoint on %s, writing %s", addr, filepath.Join(dir, publishFileName))
	return srv.ListenAndServe()
}
