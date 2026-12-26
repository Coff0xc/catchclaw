//go:build !windows

package workbench

import "time"

func newScaleClock() func() int64 {
	base := time.Now()
	return func() int64 { return time.Since(base).Nanoseconds() }
}
