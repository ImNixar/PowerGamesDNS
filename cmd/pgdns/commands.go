package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/control"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/doctor"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
	"github.com/ImNixar/PowerGamesDNS/internal/tui"
	"github.com/ImNixar/PowerGamesDNS/internal/version"
)

func dispatchPreDBCommand(args []string, daemonMode, serverMode bool, configPath string) (handled bool, err error) {
	if len(args) == 0 && !daemonMode && !serverMode {
		ctl := control.NewClient(control.DefaultSocketPath)
		return true, tui.Run(ctl, tui.ExecSystemController{})
	}
	if len(args) == 0 {
		return false, nil
	}

	switch args[0] {
	case "version", "-v", "--version":
		fmt.Println(version.Display())
		return true, nil
	case "help", "-h", "--help":
		printCLIHelp()
		return true, nil
	case "status":
		return true, runStatusCommand(configPath)
	case "doctor":
		return true, runDoctorCommand(configPath)
	case "flush":
		ctl := control.NewClient(control.DefaultSocketPath)
		if err := ctl.FlushCache(); err != nil {
			return true, err
		}
		fmt.Println("DNS cache flushed.")
		return true, nil
	case "update":
		return true, runSelfUpdateCommand()
	case "uninstall":
		return true, tui.UninstallPowerGamesDNS(false)
	}
	return false, nil
}

func printCLIHelp() {
	fmt.Printf(`%s

Usage:
  pgdns                 Open interactive TUI console
  pgdns -daemon         Run server daemon (used by systemd / Docker)
  pgdns status          Show service, listeners, DNS, and TLS certificate status
  pgdns doctor          Run full host/network/port diagnostic audit
  pgdns update          Check GitHub Releases, verify SHA-256, update & auto-rollback on fail
  pgdns flush           Flush the running daemon's DNS cache
  pgdns uninstall       Uninstall PowerGamesDNS (creates backup first)
  pgdns version         Print build version information
`, version.Display())
}

func runDoctorCommand(configPath string) error {
	fmt.Println("Running PowerGamesDNS Doctor...")
	srv := database.ServerSettings{WebPort: 8080}
	dnsCfg := database.DNSSettings{Port: 53}
	sniCfg := database.SNIProxySettings{}
	tlsCfg := database.TLSSettings{}
	accCfg := database.AccessConfig{}
	_, _ = applyConfigFile(configPath, &srv, &dnsCfg, &sniCfg, &tlsCfg, &accCfg)

	if st, err := control.NewClient(control.DefaultSocketPath).Status(); err == nil && st.WebPort > 0 {
		srv.WebPort = st.WebPort
		if st.Domain != "" {
			tlsCfg.Domain = st.Domain
		}
	}

	certFile := ""
	if tlsCfg.Domain != "" {
		certFile = filepath.Join(filepath.Dir(configPath), "certs", tlsCfg.Domain+".crt")
	}

	checks := doctor.Run(dnsCfg.Port, srv.WebPort, certFile)
	allOK := true
	for _, c := range checks {
		tag := "[PASS]"
		if !c.OK {
			tag = "[FAIL]"
			allOK = false
		}
		fmt.Printf("  %s %-24s %s\n", tag, c.Name, c.Detail)
	}
	if !allOK {
		return fmt.Errorf("one or more diagnostic checks failed")
	}
	return nil
}

func runSelfUpdateCommand() error {
	fmt.Printf("Checking updates from https://github.com/%s ...\n", service.DefaultGitHubRepo)
	chk, err := service.CheckForUpdate(service.DefaultGitHubRepo)
	if err != nil {
		return err
	}
	fmt.Printf("  Current : %s\n  Latest  : %s\n", chk.CurrentVersion, chk.LatestVersion)
	if !chk.UpdateAvailable {
		fmt.Println("Already up to date.")
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if realExe, err := filepath.EvalSymlinks(exe); err == nil {
		exe = realExe
	}

	fmt.Println("Downloading binary and verifying SHA-256 checksum...")
	bakPath, err := service.ApplySelfUpdate(exe, chk)
	if err != nil {
		return err
	}
	fmt.Printf("Updated binary (%s). Backup kept at %s\n", chk.LatestVersion, bakPath)

	if runtime.GOOS == "linux" {
		if err := exec.Command("systemctl", "restart", "powergamesdns").Run(); err == nil {
			time.Sleep(2 * time.Second)
			if out, stErr := exec.Command("systemctl", "is-active", "powergamesdns").Output(); stErr != nil || string(out) != "active\n" {
				fmt.Println("Health check failed after restart; rolling back to previous binary...")
				if rbBytes, rErr := os.ReadFile(bakPath); rErr == nil {
					_ = os.WriteFile(exe, rbBytes, 0o755)
					_ = exec.Command("systemctl", "restart", "powergamesdns").Run()
				}
				return fmt.Errorf("update rolled back because service failed to stay active")
			}
			fmt.Println("Service restarted and verified active.")
		}
	}
	return nil
}
