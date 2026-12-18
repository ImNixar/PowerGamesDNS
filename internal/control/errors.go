package control

import "errors"

var (
	ErrUnsupported = errors.New("control socket is only supported on Linux")
	ErrRuntimeDir  = errors.New("unable to prepare private runtime directory")
	ErrUnavailable = errors.New("daemon control socket is not reachable")
)
