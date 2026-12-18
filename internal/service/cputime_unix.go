//go:build !windows

package service

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func readProcessCPUTime() (time.Duration, bool) {
	// Prefer /proc/self/stat on Linux for exact utime+stime.
	if raw, err := os.ReadFile("/proc/self/stat"); err == nil {
		s := string(raw)
		if end := strings.LastIndexByte(s, ')'); end > 0 && end+2 < len(s) {
			fields := strings.Fields(s[end+2:])
			if len(fields) >= 13 {
				utime, e1 := strconv.ParseUint(fields[11], 10, 64)
				stime, e2 := strconv.ParseUint(fields[12], 10, 64)
				if e1 == nil && e2 == nil {
					const userHz = 100
					ns := (utime + stime) * uint64(time.Second) / userHz
					return time.Duration(ns), true
				}
			}
		}
	}
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err == nil {
		u := time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond
		sys := time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond
		return u + sys, true
	}
	return 0, false
}
