//go:build darwin || freebsd || openbsd

package replclient

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// clearHUPCL is the BSD-style termios twin of the linux one
// (serial_linux.go, which carries the full rationale): strip HUPCL so
// a port close cannot hang up the live session of a no-reset open,
// via a separate short-lived fd that closes BEFORE the serial
// library's TIOCEXCL-exclusive open — the already-cleared bit is what
// keeps that close from hanging up, and the open that follows
// inherits the ~HUPCL termios. Failures are reported, never
// fatal to the dial. netbsd is deliberately outside the tag: the
// serial library (go.bug.st/serial) has no netbsd backend for its
// unix core, so USB dialing is unreachable there and netbsd's
// clearHUPCL resolves to serial_other.go's no-op.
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
