//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd

package replclient

// clearHUPCL is the no-op twin for platforms without POSIX termios
// (windows among them): there is no HUPCL bit to clear, and the
// platform's serial driver does not hang up the line on close. The
// no-reset open stays portable by calling this and ignoring failure.
func clearHUPCL(string) error { return nil }
