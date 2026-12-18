//go:build !linux

package control

// Server is a stub off Linux because Unix SO_PEERCRED control sockets are Linux-only.
type Server struct{}

func StartServer(_ string, _ DaemonOperations) (*Server, error) {
	return nil, ErrUnsupported
}

func (s *Server) Shutdown() {}
