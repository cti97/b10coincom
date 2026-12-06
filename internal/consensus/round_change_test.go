package consensus

import "testing"

// The bound Stage B's safety rests on: an announcement moves the round only
// when it is strictly ahead and within the local jump stride. Every other
// announcement is inert - including the one that would park the committee at a
// round it could never reach by counting timeouts.
func TestRoundChangeTargetIsBoundedAheadAndNeverBackwards(t *testing.T) {
	cases := []struct {
		local, announced uint32
		want             uint32
		ok               bool
		why              string
	}{
		{0, 0, 0, false, "the round it is already in"},
		{5, 4, 0, false, "backwards: a seat never un-moves"},
		{5, 6, 6, true, "one ahead, the ordinary split"},
		{5, 5 + maxRoundEscalation, 5 + maxRoundEscalation, true, "exactly the stride"},
		{5, 5 + maxRoundEscalation + 1, 0, false, "one past the stride"},
		{5, 1 << 31, 0, false, "an absurd round must not park the engine"},
		{5, 0, 0, false, "round zero is never a target"},
		{1 << 31, 3, 0, false, "a wrapped round fails the bound instead of passing it"},
	}
	for _, c := range cases {
		got, ok := roundChangeTarget(c.local, c.announced)
		if ok != c.ok || got != c.want {
			t.Fatalf("roundChangeTarget(%d, %d) = (%d, %v), want (%d, %v) - %s",
				c.local, c.announced, got, ok, c.want, c.ok, c.why)
		}
	}
}
