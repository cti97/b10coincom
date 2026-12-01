package rpc

// /status's consensus block. The audit of the 2026-11-30 stalls (F-5) had to
// reconstruct "which seat is at which round, and who is locked" from
// rounds.log and locks.log on three hosts, by hand, after the fact. These
// tests pin the replacement: one GET returns the seat's own round, step, lock
// and the heights of the peers it hears from.

import (
	"encoding/json"
	"net/http"
	"testing"
)

func statusOf(t *testing.T, url string) statusResponse {
	t.Helper()
	resp, err := http.Get(url + "/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body statusResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode /status: %v", err)
	}
	return body
}

// A server that runs no consensus omits the block entirely: "this node is not
// a seat" must be distinguishable from "this seat is at round 0 with no lock",
// and an omitted field is that distinction.
func TestStatusOmitsConsensusWhenTheNodeHasNone(t *testing.T) {
	_, ts := testServer(t)
	body := statusOf(t, ts.URL)
	if body.Consensus != nil {
		t.Fatalf("/status reported consensus state on a non-validating server: %+v", body.Consensus)
	}
}

func TestStatusCarriesTheSeatsRoundStepLockAndPeers(t *testing.T) {
	srv, ts := testServer(t)
	srv.SetConsensusStatus(func() *ConsensusStatus {
		return &ConsensusStatus{
			Height: 4200,
			Round:  17,
			Step:   "prevote",
			Lock:   &ConsensusLock{Height: 4200, Round: 15, Block: "c08363b5"},
			Peers: []ConsensusPeer{
				{Seat: 0, Height: 4200},
				{Seat: 1, Height: 4199},
			},
		}
	})
	body := statusOf(t, ts.URL)
	if body.Consensus == nil {
		t.Fatal("/status dropped the consensus block a validator installed")
	}
	c := body.Consensus
	if c.Height != 4200 || c.Round != 17 || c.Step != "prevote" {
		t.Fatalf("consensus = %+v, want height 4200 round 17 step prevote", c)
	}
	if c.Lock == nil || c.Lock.Round != 15 || c.Lock.Block != "c08363b5" {
		t.Fatalf("lock = %+v, want round 15 block c08363b5", c.Lock)
	}
	if len(c.Peers) != 2 || c.Peers[1].Seat != 1 || c.Peers[1].Height != 4199 {
		t.Fatalf("peers = %+v, want seat 0 at 4200 and seat 1 at 4199", c.Peers)
	}
}

// The reporter is called per request, never cached: a reader polling once a
// second must see the round move, or the field is worse than absent.
func TestStatusReadsTheConsensusStateFreshEachRequest(t *testing.T) {
	srv, ts := testServer(t)
	round := uint32(0)
	srv.SetConsensusStatus(func() *ConsensusStatus {
		return &ConsensusStatus{Height: 1, Round: round, Step: "propose"}
	})
	if got := statusOf(t, ts.URL).Consensus.Round; got != 0 {
		t.Fatalf("first read round = %d, want 0", got)
	}
	round = 9
	if got := statusOf(t, ts.URL).Consensus.Round; got != 9 {
		t.Fatalf("second read round = %d, want 9: the reporter is being cached", got)
	}
}
