package qr

import (
	"strings"
	"testing"
)

func TestGenerateSVG(t *testing.T) {
	svg, err := GenerateSVG("https://dns.example.com:8443/dns-query", 180)
	if err != nil {
		t.Fatalf("GenerateSVG: %v", err)
	}
	if !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, "</svg>") || !strings.Contains(svg, "<path ") {
		t.Fatalf("unexpected SVG output: %s", svg)
	}
}
