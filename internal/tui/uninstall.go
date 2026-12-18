package tui

import (
	"fmt"
	"os"
	"os/exec"
)

// UninstallPowerGamesDNS delegates to /opt/powergamesdns/scripts/uninstall.sh when present,
// or prints safe manual uninstall instructions.
func UninstallPowerGamesDNS(assumeYes bool) error {
	script := "/opt/powergamesdns/scripts/uninstall.sh"
	if _, err := os.Stat(script); err == nil {
		args := []string{script}
		if assumeYes {
			args = append(args, "-y")
		}
		cmd := exec.Command("bash", args...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	return fmt.Errorf("uninstaller script not found at %s; run scripts/uninstall.sh from your repository", script)
}
