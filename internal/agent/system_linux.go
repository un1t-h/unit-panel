//go:build linux

package agent

import (
	"strings"

	"golang.org/x/sys/unix"
)

// diskUsage возвращает общий и занятый объём файловой системы (в байтах).
func diskUsage(path string) (total, used int64) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bs := int64(st.Bsize)
	total = int64(st.Blocks) * bs
	free := int64(st.Bavail) * bs
	return total, total - free
}

// kernelVersion читает версию ядра из uname.
func kernelVersion() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return strings.TrimRight(string(u.Release[:]), "\x00")
}
