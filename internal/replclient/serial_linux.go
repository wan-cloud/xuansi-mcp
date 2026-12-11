//go:build linux

package replclient

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// clearHUPCL strips HUPCL from the tty's termios so closing the last
// file descriptor cannot drop DTR/RTS and hang up the line — with a
// no-reset open the board's live session must survive port closes. It
// opens a SEPARATE short-lived fd for the ioctl and must be called
// BEFORE the serial library's exclusive open: serial.Open takes the
// tty's TIOCEXCL lock, so a later reopen here would hit EBUSY. Closing
// this fd is safe exactly because the bit is already clear — a close
// on a ~HUPCL tty cannot hang up — and the serial.Open that follows
// inherits the ~HUPCL termios. A failure is reported, never fatal to
// the dial: ptys and virtual ports have no HUPCL worth clearing (the
// caller logs and continues).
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
