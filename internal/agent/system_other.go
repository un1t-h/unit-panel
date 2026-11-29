//go:build !linux

package agent

import "runtime"

// diskUsage на неподдерживаемых платформах не измеряется.
func diskUsage(string) (int64, int64) { return 0, 0 }

// kernelVersion на неподдерживаемых платформах неизвестна.
func kernelVersion() string { return runtime.GOOS }
