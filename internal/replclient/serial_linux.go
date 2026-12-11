//go:build linux

package replclient

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// clearHUPCL strips HUPCL from the tty's termios so closing the last
// file descriptor cannot drop DTR/RTS and hang up the line — with a
// no-reset open the board's live session must survive port closes. It
// opens a SEPARATE short-lived fd for the ioctl: the serial.Port
// already holds the tty open, so closing this fd cannot take the tty's
// reference count to zero and trigger the very hangup it prevents.
// A failure is reported, never fatal to the dial: ptys and virtual
// ports have no HUPCL worth clearing (the caller logs and continues).
func clearHUPCL(path string) error {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return fmt.Errorf("tcgets: %w", err)
	}
	if t.Cflag&unix.HUPCL == 0 {
		return nil // already clear — no rewrite needed
	}
	t.Cflag &^= unix.HUPCL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, t); err != nil {
		return fmt.Errorf("tcsets: %w", err)
	}
	return nil
}
