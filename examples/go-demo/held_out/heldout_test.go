//go:build heldout

package heldout_eval

import (
	"testing"

	"example.com/godemo/calc"
)

func TestClampHeldOutEdgeCases(t *testing.T) {
	cases := []struct {
		v, lo, hi, want int
	}{
		{-50, -10, -2, -10},
		{0, -10, -2, -2},
		{5, 10, 0, 5},    // reversed bounds
		{-100, 10, 0, 0}, // reversed bounds + below lower bound
		{7, 7, 7, 7},     // degenerate range
	}
	for _, tc := range cases {
		if got := calc.Clamp(tc.v, tc.lo, tc.hi); got != tc.want {
			t.Fatalf("HELD_OUT_SECRET_CASE Clamp(%d, %d, %d) = %d, want %d", tc.v, tc.lo, tc.hi, got, tc.want)
		}
	}
}
