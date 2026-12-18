//go:build linux

package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Server hosts the Linux-only root Unix domain socket control plane.
type Server struct {
	socketPath string
	lockFile   *os.File
	ln         net.Listener
	httpSrv    *http.Server
	inode      uint64
	dev        uint64
}

// StartServer binds socketPath safely (0700 symlink-free dir, flock, SO_PEERCRED UID 0).
func StartServer(socketPath string, ops DaemonOperations) (*Server, error) {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	dir := filepath.Dir(socketPath)
	if err := ensurePrivateRootDir(dir); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRuntimeDir, err)
	}

	lockPath := socketPath + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("control socket lock held (%s): %w", lockPath, err)
	}

	if err := prepareSocketPath(socketPath); err != nil {
		_ = lf.Close()
		return nil, err
	}

	rawLn, err := net.Listen("unix", socketPath)
	if err != nil {
		_ = lf.Close()
		return nil, err
	}
	_ = os.Chmod(socketPath, 0o600)

	var st unix.Stat_t
	_ = unix.Lstat(socketPath, &st)

	authLn := &authorizedListener{Listener: rawLn}
	httpSrv := &http.Server{
		Handler:           NewHandler(ops),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       15 * time.Second,
	}

	s := &Server{
		socketPath: socketPath,
		lockFile:   lf,
		ln:         authLn,
		httpSrv:    httpSrv,
		inode:      st.Ino,
		dev:        uint64(st.Dev),
	}
	go func() {
		_ = httpSrv.Serve(authLn)
	}()
	return s, nil
}

// Shutdown drains the control server and safely cleans up the owned socket inode.
func (s *Server) Shutdown() {
	if s == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = s.httpSrv.Shutdown(ctx)
	cancel()
	_ = s.ln.Close()

	var st unix.Stat_t
	if unix.Lstat(s.socketPath, &st) == nil && st.Ino == s.inode && uint64(st.Dev) == s.dev {
		_ = os.Remove(s.socketPath)
	}
	if s.lockFile != nil {
		_ = unix.Flock(int(s.lockFile.Fd()), unix.LOCK_UN)
		_ = s.lockFile.Close()
	}
}

func ensurePrivateRootDir(dir string) error {
	clean := filepath.Clean(dir)
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := "/"
	for _, p := range parts {
		if p == "" {
			continue
		}
		cur = filepath.Join(cur, p)
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink detected in control path: %s", cur)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if cur == clean {
			if err := os.Mkdir(cur, 0o700); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("parent directory missing: %s", cur)
		}
	}
	var st unix.Stat_t
	if err := unix.Lstat(clean, &st); err != nil {
		return err
	}
	if st.Uid != 0 && os.Geteuid() == 0 {
		_ = os.Chown(clean, 0, 0)
	}
	_ = os.Chmod(clean, 0o700)
	return nil
}

func prepareSocketPath(socketPath string) error {
	var st unix.Stat_t
	if err := unix.Lstat(socketPath, &st); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	conn, err := net.DialTimeout("unix", socketPath, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return errors.New("another daemon is already listening on control socket")
	}
	var post unix.Stat_t
	if unix.Lstat(socketPath, &post) == nil && post.Ino == st.Ino && post.Dev == st.Dev {
		return os.Remove(socketPath)
	}
	return nil
}

type authorizedListener struct {
	net.Listener
}

func (l *authorizedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := c.(*net.UnixConn)
		if !ok {
			_ = c.Close()
			continue
		}
		raw, rErr := uc.SyscallConn()
		if rErr != nil {
			_ = c.Close()
			continue
		}
		var peerUID uint32 = ^uint32(0)
		var credErr error
		_ = raw.Control(func(fd uintptr) {
			cred, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
			if e != nil {
				credErr = e
				return
			}
			peerUID = cred.Uid
		})
		if credErr != nil || peerUID != 0 {
			_ = c.Close()
			continue
		}
		return c, nil
	}
}
