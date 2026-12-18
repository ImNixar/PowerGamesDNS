package netutil

import (
	"errors"
	"fmt"
	"net"
	"strconv"
)

var (
	ErrInvalidPort = errors.New("port must be between 1 and 65535")
	ErrPortInUse   = errors.New("port collides with another active listener")
)

// PortOwner identifies a configured daemon listener port.
type PortOwner struct {
	Name string
	Port int
	Live bool
}

// ValidatePort checks bounds and checks collisions against existing listeners.
func ValidatePort(port int, owners []PortOwner) (warnings []string, err error) {
	if port < 1 || port > 65535 {
		return nil, ErrInvalidPort
	}
	for _, o := range owners {
		if o.Port != port {
			continue
		}
		if o.Live {
			return nil, fmt.Errorf("%w: %s already uses port %d", ErrPortInUse, o.Name, port)
		}
		warnings = append(warnings, fmt.Sprintf("port %d is reserved by disabled service %s", port, o.Name))
	}
	if port < 1024 {
		warnings = append(warnings, fmt.Sprintf("port %d requires CAP_NET_BIND_SERVICE or root privileges", port))
	}
	return warnings, nil
}

// ProbeBind tests whether bindHost:port can currently be bound on TCP.
func ProbeBind(bindHost string, port int) error {
	if port < 1 || port > 65535 {
		return ErrInvalidPort
	}
	if bindHost == "" || bindHost == "0.0.0.0" {
		bindHost = "::"
	}
	addr := net.JoinHostPort(bindHost, strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return ln.Close()
}
