package rpc

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
)

// The checkpoint endpoint is how a wiped seat gets its file without an operator
// copying it out of another node's data directory. On a chain that has pruned
// nothing there is no horizon to serve, and the endpoint must say exactly that
// rather than hand out a genesis checkpoint that would restore nothing.
func TestCheckpointEndpointWithoutAHorizonSaysSo(t *testing.T) {
	_, ts := testServer(t)

	for _, path := range []string{"/checkpoint", "/checkpoint?at=0"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404 (%s)", path, resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "no pruned history") {
			t.Fatalf("GET %s says %q, want it to name the missing history", path, body)
		}
	}
}

func TestCheckpointEndpointRefusesAMalformedHeight(t *testing.T) {
	_, ts := testServer(t)
	resp, err := http.Get(ts.URL + "/checkpoint?at=nineteen")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("GET /checkpoint?at=nineteen = %d, want 400", resp.StatusCode)
	}
}

// POST is not how a checkpoint is fetched; the method guard keeps the endpoint
// from looking like something that accepts an upload.
func TestCheckpointEndpointRejectsPost(t *testing.T) {
	_, ts := testServer(t)
	resp, err := http.Post(ts.URL+"/checkpoint", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /checkpoint = %d, want 405", resp.StatusCode)
	}
}

// /status must say where this node's history starts, because that is the
// number an operator compares across seats before a restore: a checkpoint file
// whose height is below any peer's base is already unusable (bug 2026-12-06).
func TestStatusReportsTheBaseEveryRestoreDependsOn(t *testing.T) {
	_, ts := testServer(t)
	resp, err := http.Get(ts.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["base"]; !ok {
		t.Fatalf("/status carries no base: an operator cannot check a checkpoint against a peer's horizon before the stop (got keys %v)", sortedKeys(body))
	}
	if v, ok := body["base"].(float64); !ok || v != 0 {
		t.Fatalf("/status base = %v, want 0 on a chain that has pruned nothing", body["base"])
	}
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
