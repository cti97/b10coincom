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
//	POST /publish with the relay's own access token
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
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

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
	if !p.authorized(r) {
		// Say nothing about the token itself; the status code is the whole
		// answer, and the log line names the peer without the secret.
		log.Printf("publish: refused %s: bad or missing token", r.RemoteAddr)
		http.Error(w, "publish: unauthorized", http.StatusUnauthorized)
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

// authorized compares the bearer token in constant time. Length is checked
// first because subtle.ConstantTimeCompare returns 0 for unequal lengths, but
// the early return keeps the comparison itself unambiguous.
func (p *publisher) authorized(r *http.Request) bool {
	if len(p.token) == 0 {
		return false
	}
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || h[:len(prefix)] != prefix {
		return false
	}
	got := []byte(h[len(prefix):])
	return len(got) == len(p.token) && subtle.ConstantTimeCompare(got, p.token) == 1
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
