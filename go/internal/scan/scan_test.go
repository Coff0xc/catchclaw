package scan

import "testing"

func TestEffectiveParallelismClampsInvalidConcurrency(t *testing.T) {
	cases := []struct {
		total      int
		configured int
		want       int
	}{
		{0, 10, 0},
		{3, 0, 1},
		{3, -5, 1},
		{3, 2, 2},
		{3, 99, 3},
	}
	for _, tc := range cases {
		if got := effectiveParallelism(tc.total, tc.configured); got != tc.want {
			t.Fatalf("effectiveParallelism(%d, %d) = %d, want %d", tc.total, tc.configured, got, tc.want)
		}
	}
}
