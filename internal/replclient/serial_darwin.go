//go:build darwin || freebsd || openbsd || netbsd

package replclient

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// clearHUPCL is the BSD-flavored twin of the linux one (serial_linux.go,
// which carries the full rationale): strip HUPCL so a port close cannot
// hang up the live session of a no-reset open, via a separate
// short-lived fd the tty's own reference keeps from triggering the
// hangup it prevents. Failures are reported, never fatal to the dial.
func clearHUPCL(path string) error {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	t, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return fmt.Errorf("tiocgeta: %w", err)
	}
	if t.Cflag&unix.HUPCL == 0 {
		return nil // already clear — no rewrite needed
	}
	t.Cflag &^= unix.HUPCL
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, t); err != nil {
		return fmt.Errorf("tiocseta: %w", err)
	}
	return nil
}
