package main

import (
	"errors"
	"log"

	"github.com/ImNixar/PowerGamesDNS/internal/control"
)

func startDaemonControl(ops control.DaemonOperations) (*control.Server, error) {
	srv, err := control.StartServer(control.DefaultSocketPath, ops)
	if err != nil {
		if errors.Is(err, control.ErrUnsupported) || errors.Is(err, control.ErrRuntimeDir) {
			log.Printf("[CONTROL] Unix control socket disabled: %v", err)
			return nil, nil
		}
		return nil, err
	}
	log.Printf("[CONTROL] Listening on %s", control.DefaultSocketPath)
	return srv, nil
}
