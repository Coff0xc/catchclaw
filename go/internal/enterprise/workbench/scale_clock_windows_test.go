package workbench

import (
	"syscall"
	"unsafe"
)

// Go's timer on this Windows host returned zero durations for many short
// handler calls. Use the system monotonic performance counter for timings
// only. Production clocks, evidence times and authorization are untouched.
func newScaleClock() func() int64 {
	lib := syscall.NewLazyDLL("kernel32.dll")
	counter := lib.NewProc("QueryPerformanceCounter")
	read := func(proc *syscall.LazyProc) int64 {
		var ticks int64
		if ok, _, err := proc.Call(uintptr(unsafe.Pointer(&ticks))); ok == 0 {
			panic(err)
		}
		return ticks
	}
	freq := read(lib.NewProc("QueryPerformanceFrequency"))
	start := read(counter)
	return func() int64 {
		elapsed := read(counter) - start
		return elapsed/freq*1_000_000_000 + (elapsed%freq)*1_000_000_000/freq
	}
}
