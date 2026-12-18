package tui

import (
	"os"
	"strings"
)

// Palette handles ANSI colors and escape-sequence sanitization for terminal rendering.
type Palette struct {
	Enabled bool
}

// NewPalette detects TTY and honors NO_COLOR / TERM=dumb.
func NewPalette() Palette {
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return Palette{Enabled: false}
	}
	fi, err := os.Stdout.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return Palette{Enabled: false}
	}
	return Palette{Enabled: true}
}

func (p Palette) Cyan(s string) string {
	if !p.Enabled {
		return s
	}
	return "\033[36m" + s + "\033[0m"
}

func (p Palette) Green(s string) string {
	if !p.Enabled {
		return s
	}
	return "\033[32m" + s + "\033[0m"
}

func (p Palette) Yellow(s string) string {
	if !p.Enabled {
		return s
	}
	return "\033[33m" + s + "\033[0m"
}

func (p Palette) Red(s string) string {
	if !p.Enabled {
		return s
	}
	return "\033[31m" + s + "\033[0m"
}

func (p Palette) Bold(s string) string {
	if !p.Enabled {
		return s
	}
	return "\033[1m" + s + "\033[0m"
}

func (p Palette) ClearScreen() {
	if p.Enabled {
		_, _ = os.Stdout.WriteString("\033[H\033[2J")
	}
}

// Sanitize strips control characters and ESC sequences from untrusted strings before printing.
func Sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Truncate trims s to max runes with "..." if needed.
func Truncate(s string, max int) string {
	s = Sanitize(s)
	runes := []rune(s)
	if max <= 3 || len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}
