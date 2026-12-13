//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package soft

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"coffer/internal/secmem"
)

// readTTYCancellable reads one passphrase line from the terminal f with
// echo off, and gives up when ctx ends without leaving anything behind
// (V-CDE-01). It never blocks in read(2): it waits on the terminal and on
// a cancel pipe together (poll(2); select(2) on macOS, whose poll does not
// support devices), and reads only what is ready, on the calling
// goroutine, with the descriptor non-blocking. So when it returns, no
// reader is left on the terminal to steal the next prompt's input or to
// turn echo back on later, and no OS thread stays blocked. The terminal
// mode (and blocking mode) is put back on every return, after the read
// has ended.
func readTTYCancellable(ctx context.Context, f *os.File) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fd := int(f.Fd()) // Fd puts the descriptor in blocking mode
	old, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return nil, err
	}
	noEcho := *old
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	noEcho.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &noEcho); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, ioctlWriteTermios, old)
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	defer unix.SetNonblock(fd, false)

	var p [2]int
	syscall.ForkLock.RLock() // no child inherits the pipe
	err = unix.Pipe(p[:])
	if err == nil {
		unix.CloseOnExec(p[0])
		unix.CloseOnExec(p[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("cancel pipe: %w", err)
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(fired)
		unix.Write(p[1], []byte{0})
	})
	defer func() {
		if !stop() {
			<-fired // the write is done: the pipe can be closed (no fd reuse race)
		}
		unix.Close(p[0])
		unix.Close(p[1])
	}()

	var line lineBuf
	defer line.wipe()
	var buf [64]byte
	defer secmem.Wipe(buf[:])
	for {
		ready, err := waitReadable(fd, p[0])
		if err != nil {
			return nil, err
		}
		if !ready {
			return nil, ctx.Err()
		}
		n, err := unix.Read(fd, buf[:])
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EIO): // the terminal hung up
			return nil, io.EOF
		case err != nil:
			return nil, err
		case n == 0:
			if line.n > 0 {
				return line.take(), nil
			}
			return nil, io.EOF
		}
		for _, c := range buf[:n] {
			done, err := line.add(c)
			if err != nil {
				return nil, err
			}
			if done {
				return line.take(), nil
			}
		}
		secmem.Wipe(buf[:n])
	}
}
