//go:build windows

package service

import (
	"syscall"
	"time"
)

func readProcessCPUTime() (time.Duration, bool) {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, false
	}
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	kNs := time.Duration(kernel.Nanoseconds())
	uNs := time.Duration(user.Nanoseconds())
	return kNs + uNs, true
}
