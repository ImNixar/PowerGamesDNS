package doctor

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// CheckResult represents one automated diagnostic audit item.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Run audits the host environment, ports, systemd-resolved, DNS loopback resolution, and TLS cert.
func Run(dnsPort, webPort int, certPath string) []CheckResult {
	var out []CheckResult

	out = append(out, CheckResult{
		Name:   "Platform",
		OK:     runtime.GOOS == "linux",
		Detail: fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
	})

	if runtime.GOOS == "linux" {
		if cmdOut, err := exec.Command("systemctl", "is-active", "systemd-resolved").Output(); err == nil {
			state := strings.TrimSpace(string(cmdOut))
			if state == "active" {
				// Check if stub listener still occupies 127.0.0.53:53
				c, dErr := net.DialTimeout("tcp", "127.0.0.53:53", 300*time.Millisecond)
				if dErr == nil {
					_ = c.Close()
					out = append(out, CheckResult{
						Name:   "systemd-resolved Stub",
						OK:     false,
						Detail: "127.0.0.53:53 is occupied; set DNSStubListener=no in /etc/systemd/resolved.conf.d/",
					})
				} else {
					out = append(out, CheckResult{Name: "systemd-resolved Stub", OK: true, Detail: "Stub listener disabled (port 53 free)"})
				}
			} else {
				out = append(out, CheckResult{Name: "systemd-resolved", OK: true, Detail: "inactive"})
			}
		}

		if cmdOut, err := exec.Command("systemctl", "is-active", "powergamesdns").Output(); err == nil {
			state := strings.TrimSpace(string(cmdOut))
			out = append(out, CheckResult{Name: "Service Status", OK: state == "active", Detail: state})
		} else {
			out = append(out, CheckResult{Name: "Service Status", OK: false, Detail: "powergamesdns unit not active"})
		}
	}

	if dnsPort <= 0 {
		dnsPort = 53
	}
	m := new(dns.Msg)
	m.SetQuestion("cloudflare.com.", dns.TypeA)
	c := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}
	resp, rtt, err := c.Exchange(m, net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort)))
	if err != nil {
		out = append(out, CheckResult{Name: "Local DNS Query", OK: false, Detail: err.Error()})
	} else {
		out = append(out, CheckResult{
			Name:   "Local DNS Query",
			OK:     resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeRefused,
			Detail: fmt.Sprintf("rcode=%s rtt=%s", dns.RcodeToString[resp.Rcode], rtt.Round(time.Microsecond)),
		})
	}

	if webPort > 0 {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(webPort)), time.Second)
		if err != nil {
			out = append(out, CheckResult{Name: "Panel Port", OK: false, Detail: fmt.Sprintf("127.0.0.1:%d unreachable", webPort)})
		} else {
			_ = conn.Close()
			out = append(out, CheckResult{Name: "Panel Port", OK: true, Detail: fmt.Sprintf("listening on :%d", webPort)})
		}
	}

	if certPath != "" {
		_, err := os.Stat(certPath)
		out = append(out, CheckResult{
			Name:   "TLS Certificate File",
			OK:     err == nil,
			Detail: certPath,
		})
	}
	return out
}
