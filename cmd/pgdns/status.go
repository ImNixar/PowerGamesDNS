package main

import (
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/version"
)

func runStatusCommand(configPath string) error {
	fmt.Printf("⚡ %s\n", version.Display())

	srv := database.ServerSettings{BindHost: "0.0.0.0", WebPort: 8080}
	dnsCfg := database.DNSSettings{Enabled: true, Port: 53, DOTPort: 853, DOHPort: 8443}
	sniCfg := database.SNIProxySettings{Enabled: true, HTTPPort: 80, HTTPSPort: 443}
	tlsCfg := database.TLSSettings{}
	accCfg := database.AccessConfig{}
	_, _ = applyConfigFile(configPath, &srv, &dnsCfg, &sniCfg, &tlsCfg, &accCfg)

	if runtime.GOOS == "linux" {
		out, err := exec.Command("systemctl", "is-active", "powergamesdns").Output()
		state := strings.TrimSpace(string(out))
		if err != nil && state == "" {
			state = "inactive"
		}
		fmt.Printf("Service   : %s\n", state)
	}

	probe := func(label string, port int) {
		if port <= 0 {
			return
		}
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
		if err != nil {
			fmt.Printf("  %-14s :%d [CLOSED]\n", label, port)
			return
		}
		_ = c.Close()
		fmt.Printf("  %-14s :%d [LISTENING]\n", label, port)
	}

	fmt.Println("Listeners:")
	probe("DNS TCP", dnsCfg.Port)
	probe("DoT", dnsCfg.DOTPort)
	probe("DoH", dnsCfg.DOHPort)
	probe("Panel Web", srv.WebPort)
	probe("SNI HTTP", sniCfg.HTTPPort)
	probe("SNI HTTPS", sniCfg.HTTPSPort)

	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	c := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}
	if resp, rtt, err := c.Exchange(m, net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsCfg.Port))); err == nil {
		fmt.Printf("DNS Probe : %s (%s)\n", dns.RcodeToString[resp.Rcode], rtt.Round(time.Microsecond))
	} else {
		fmt.Printf("DNS Probe : failed (%v)\n", err)
	}
	return nil
}
