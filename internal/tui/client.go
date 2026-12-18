package tui

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/ImNixar/PowerGamesDNS/internal/control"
	"github.com/ImNixar/PowerGamesDNS/internal/doctor"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
	"github.com/ImNixar/PowerGamesDNS/internal/version"
)

// SystemController abstracts systemd & uninstallation for testability.
type SystemController interface {
	ServiceAction(action string) error
	Uninstall() error
}

// ExecSystemController invokes real Linux systemctl and uninstall.sh.
type ExecSystemController struct{}

func (ExecSystemController) ServiceAction(action string) error {
	cmd := exec.Command("systemctl", action, "powergamesdns")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (ExecSystemController) Uninstall() error {
	return UninstallPowerGamesDNS(true)
}

// Run launches the interactive numbered-menu console backed by the daemon control socket.
func Run(ctl *control.Client, sys SystemController) error {
	p := NewPalette()
	reader := bufio.NewReader(os.Stdin)

	prompt := func(label string) (string, bool) {
		fmt.Print(label)
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", false
		}
		return strings.TrimSpace(line), true
	}

	pause := func() {
		_, _ = prompt("\nPress Enter to continue...")
	}

	for {
		p.ClearScreen()
		fmt.Println(p.Cyan("========================================================"))
		fmt.Printf("  ⚡ %s — Interactive Console\n", p.Bold(version.Display()))
		fmt.Println(p.Cyan("========================================================"))

		status, stErr := ctl.Status()
		if stErr == nil {
			scheme := "http"
			host := "127.0.0.1"
			if status.Domain != "" {
				scheme = "https"
				host = status.Domain
			}
			fmt.Printf("  State    : %s | Uptime: %ds | QPS: %.1f\n", p.Green("RUNNING"), status.Stats.UptimeSeconds, status.Stats.QPS)
			fmt.Printf("  PublicIP : %s | API Bind: %s\n", Sanitize(status.PublicIP), Sanitize(status.APIBind))
			fmt.Printf("  Panel URL: %s://%s:%d/%s/login\n", scheme, Sanitize(host), status.WebPort, Sanitize(status.AdminPath))
		} else {
			fmt.Printf("  State    : %s (%v)\n", p.Yellow("STOPPED / UNREACHABLE"), stErr)
		}

		fmt.Println(p.Cyan("--------------------------------------------------------"))
		fmt.Println("  [1]  Live Telemetry & Upstreams    [10] Flush DNS Cache")
		fmt.Println("  [2]  Run Doctor Diagnostics        [11] Benchmark Upstreams")
		fmt.Println("  [3]  Restart Service               [12] Toggle Policy Presets")
		fmt.Println("  [4]  Stop Service                  [13] Change Panel Port")
		fmt.Println("  [5]  Start Service                 [14] View / Rotate API Key")
		fmt.Println("  [6]  List Subscribers              [15] Clear Login Lockouts")
		fmt.Println("  [7]  Add Subscriber                [16] Change Admin / Emergency Reset")
		fmt.Println("  [8]  Delete Subscriber             [17] Check & Apply Update")
		fmt.Println("  [9]  Export Encrypted Backup       [18] Uninstall PowerGamesDNS")
		fmt.Println("  [0]  Exit Console")
		fmt.Println(p.Cyan("--------------------------------------------------------"))

		choice, ok := prompt("Select option: ")
		if !ok || choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "exit") {
			return nil
		}

		switch choice {
		case "1":
			st, err := ctl.Status()
			if err != nil {
				fmt.Println(p.Red("Error:"), err)
			} else {
				fmt.Printf("Total Queries: %d | Cache Hit: %.1f%% (%d entries)\n",
					st.Stats.TotalQueries, st.Stats.Cache.HitRatePercent, st.Stats.Cache.Size)
				fmt.Printf("Active Relays: %d | Latency P50/P95: %.2f / %.2f ms\n",
					st.Stats.Proxy.ActiveRelays, st.Stats.Latency.P50Ms, st.Stats.Latency.P95Ms)
				for _, u := range st.Stats.Upstreams {
					fmt.Printf("  - %-28s [%s] %.1fms hits=%d err=%d healthy=%v\n",
						u.Address, u.Protocol, u.LatencyMs, u.Hits, u.Errors, u.Healthy)
				}
			}
			pause()

		case "2":
			port := 8080
			if stErr == nil && status.WebPort > 0 {
				port = status.WebPort
			}
			checks := doctor.Run(53, port, "")
			for _, c := range checks {
				badge := p.Green("[PASS]")
				if !c.OK {
					badge = p.Red("[FAIL]")
				}
				fmt.Printf("  %s %-22s %s\n", badge, c.Name, c.Detail)
			}
			pause()

		case "3":
			if err := sys.ServiceAction("restart"); err != nil {
				fmt.Println(p.Red("Restart failed:"), err)
			} else {
				fmt.Println(p.Green("Service restarted."))
			}
			pause()

		case "4":
			if err := sys.ServiceAction("stop"); err != nil {
				fmt.Println(p.Red("Stop failed:"), err)
			} else {
				fmt.Println(p.Yellow("Service stopped."))
			}
			pause()

		case "5":
			if err := sys.ServiceAction("start"); err != nil {
				fmt.Println(p.Red("Start failed:"), err)
			} else {
				fmt.Println(p.Green("Service started."))
			}
			pause()

		case "6":
			list, err := ctl.ListClients()
			if err != nil {
				fmt.Println(p.Red("Error:"), err)
			} else if len(list) == 0 {
				fmt.Println("No subscribers.")
			} else {
				for _, c := range list {
					fmt.Printf("  %-16s | %-18s | IPs: %-20s | %.2f/%.1f GB | enabled=%v\n",
						c.ID, Truncate(c.Name, 18), Truncate(strings.Join(c.AllowedIPs, ","), 20),
						float64(c.UsedBytes)/float64(1<<30), c.TrafficLimitGB, c.Enabled)
				}
			}
			pause()

		case "7":
			name, _ := prompt("Subscriber name: ")
			daysStr, _ := prompt("Days (0 = lifetime) [30]: ")
			if daysStr == "" {
				daysStr = "30"
			}
			days, _ := strconv.Atoi(daysStr)
			limitStr, _ := prompt("Traffic limit GB (0 = unlimited) [0]: ")
			limitGB, _ := strconv.ParseFloat(limitStr, 64)
			ipStr, _ := prompt("Initial IP/CIDR (optional): ")
			var ips []string
			if ipStr != "" {
				ips = []string{ipStr}
			}
			c, err := ctl.CreateClient(control.CreateClientRequest{
				Name:       name,
				Days:       days,
				LimitGB:    limitGB,
				AllowedIPs: ips,
			})
			if err != nil {
				fmt.Println(p.Red("Create failed:"), err)
			} else {
				fmt.Println(p.Green("Created subscriber:"), c.Name)
				fmt.Printf("  Portal Token   : %s\n", c.Token)
				fmt.Printf("  Register Secret: %s\n", c.RegisterSecret)
			}
			pause()

		case "8":
			id, _ := prompt("Subscriber ID to delete: ")
			if err := ctl.DeleteClient(id); err != nil {
				fmt.Println(p.Red("Delete failed:"), err)
			} else {
				fmt.Println(p.Green("Deleted."))
			}
			pause()

		case "9":
			outPath := "/root/powergamesdns-backup-tui.tar.gz"
			fmt.Println("Run `pgdns backup` from shell for full tar.gz export, or use Web UI for .pgdnsbak.")
			fmt.Println("Suggested path:", outPath)
			pause()

		case "10":
			if err := ctl.FlushCache(); err != nil {
				fmt.Println(p.Red("Flush failed:"), err)
			} else {
				fmt.Println(p.Green("DNS cache flushed."))
			}
			pause()

		case "11":
			if err := ctl.StartBenchmark(); err != nil {
				fmt.Println(p.Red("Benchmark failed:"), err)
			} else {
				fmt.Println(p.Green("Upstream benchmark started in background."))
			}
			pause()

		case "12":
			policies, err := ctl.ListPolicies()
			if err != nil {
				fmt.Println(p.Red("Error:"), err)
				pause()
				continue
			}
			for i, pol := range policies {
				state := p.Red("OFF")
				if pol.Enabled {
					state = p.Green("ON ")
				}
				fmt.Printf("  [%2d] %s %s (%s)\n", i+1, state, pol.Name, pol.Key)
			}
			idxStr, _ := prompt("Enter number to toggle (or Enter to cancel): ")
			if n, err := strconv.Atoi(idxStr); err == nil && n >= 1 && n <= len(policies) {
				target := policies[n-1]
				updated, tErr := ctl.TogglePolicy(target.Key, !target.Enabled)
				if tErr != nil {
					fmt.Println(p.Red("Toggle failed:"), tErr)
				} else {
					fmt.Printf("Updated %s -> enabled=%v\n", updated.Name, updated.Enabled)
				}
			}
			pause()

		case "13":
			portStr, _ := prompt("New panel port (1-65535): ")
			port, err := strconv.Atoi(portStr)
			if err != nil {
				fmt.Println(p.Red("Invalid port"))
			} else if err := ctl.SetPanelPort(port); err != nil {
				fmt.Println(p.Red("Failed:"), err)
			} else {
				fmt.Println(p.Green("Panel port persisted; restart service to bind new port."))
			}
			pause()

		case "14":
			set, err := ctl.GetSettings()
			if err != nil {
				fmt.Println(p.Red("Error:"), err)
				pause()
				continue
			}
			fmt.Println("Current Master API Key:", p.Yellow(set.APIKey))
			rot, _ := prompt("Rotate API key? (yes/no): ")
			if strings.EqualFold(rot, "yes") {
				curPwd, _ := prompt("Current admin password: ")
				totp := ""
				if set.TOTPEnabled {
					totp, _ = prompt("Current 6-digit 2FA code: ")
				}
				newKey, rErr := ctl.RotateAPIKey(curPwd, totp)
				if rErr != nil {
					fmt.Println(p.Red("Rotation failed:"), rErr)
				} else {
					fmt.Println(p.Green("New API Key:"), newKey)
				}
			}
			pause()

		case "15":
			ip, _ := prompt("IP to clear (blank = clear ALL lockouts): ")
			if err := ctl.ClearLockouts(ip); err != nil {
				fmt.Println(p.Red("Unlock failed:"), err)
			} else {
				fmt.Println(p.Green("Lockouts cleared."))
			}
			pause()

		case "16":
			mode, _ := prompt("Type 'change' for normal update or 'RESET' for emergency reset: ")
			if mode == "RESET" {
				np, _ := prompt("New strong admin password: ")
				if err := ctl.EmergencyResetAdmin(np); err != nil {
					fmt.Println(p.Red("Reset failed:"), err)
				} else {
					fmt.Println(p.Green("Admin password reset and 2FA disabled."))
				}
			} else if strings.EqualFold(mode, "change") {
				curPwd, _ := prompt("Current password: ")
				nu, _ := prompt("New username (blank to keep): ")
				np, _ := prompt("New password: ")
				totp := ""
				if set, gErr := ctl.GetSettings(); gErr == nil && set.TOTPEnabled {
					totp, _ = prompt("Current 6-digit 2FA code: ")
				}
				if err := ctl.ChangeAdmin(curPwd, nu, np, totp); err != nil {
					fmt.Println(p.Red("Update failed:"), err)
				} else {
					fmt.Println(p.Green("Admin credentials updated."))
				}
			}
			pause()

		case "17":
			fmt.Println("Checking GitHub Releases for", service.DefaultGitHubRepo, "...")
			chk, err := service.CheckForUpdate(service.DefaultGitHubRepo)
			if err != nil {
				fmt.Println(p.Red("Update check failed:"), err)
				pause()
				continue
			}
			fmt.Printf("Current: %s | Latest: %s\n", chk.CurrentVersion, chk.LatestVersion)
			if !chk.UpdateAvailable {
				fmt.Println(p.Green("Already running the latest version."))
				pause()
				continue
			}
			ans, _ := prompt("Download, verify SHA-256, and update binary now? (yes/no): ")
			if strings.EqualFold(ans, "yes") {
				exe, _ := os.Executable()
				bak, uErr := service.ApplySelfUpdate(exe, chk)
				if uErr != nil {
					fmt.Println(p.Red("Update failed:"), uErr)
				} else {
					fmt.Printf("%s (previous binary saved at %s)\n", p.Green("Binary updated! Restarting service..."), bak)
					_ = sys.ServiceAction("restart")
				}
			}
			pause()

		case "18":
			confirm, _ := prompt("Type UNINSTALL to completely remove PowerGamesDNS: ")
			if confirm == "UNINSTALL" {
				if err := sys.Uninstall(); err != nil {
					fmt.Println(p.Red("Uninstall failed:"), err)
				} else {
					fmt.Println(p.Green("Uninstalled."))
					return nil
				}
			}
			pause()
		}
	}
}
