package qr

import (
	"fmt"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code Model 2 SVG generator (Byte mode, EC Level L, Versions 1..8).
// Supports payloads up to 192 UTF-8 bytes with zero external dependencies.

type versionSpec struct {
	version    int
	size       int
	dataCodews int
	ecPerBlock int
	blocks     int
	alignPos   []int
}

var versions = []versionSpec{
	{1, 21, 19, 7, 1, nil},
	{2, 25, 34, 10, 1, []int{6, 18}},
	{3, 29, 55, 15, 1, []int{6, 22}},
	{4, 33, 80, 20, 1, []int{6, 26}},
	{5, 37, 108, 26, 1, []int{6, 30}},
	{6, 41, 136, 18, 2, []int{6, 34}},
	{7, 45, 156, 20, 2, []int{6, 22, 38}},
	{8, 49, 194, 24, 2, []int{6, 24, 42}},
}

var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfExp[i+255] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(deg int) []byte {
	poly := []byte{1}
	for i := 0; i < deg; i++ {
		next := make([]byte, len(poly)+1)
		factor := gfExp[i]
		for j, p := range poly {
			next[j] ^= p
			next[j+1] ^= gfMul(p, factor)
		}
		poly = next
	}
	return poly
}

func rsRemainder(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, len(data)+ecLen)
	copy(rem, data)
	for i := 0; i < len(data); i++ {
		coef := rem[i]
		if coef == 0 {
			continue
		}
		for j := 0; j < len(gen); j++ {
			rem[i+j] ^= gfMul(gen[j], coef)
		}
	}
	return rem[len(data):]
}

// GenerateSVG renders text as an offline crisp SVG QR code.
func GenerateSVG(text string, pixelSize int) (string, error) {
	if pixelSize <= 0 {
		pixelSize = 200
	}
	raw := []byte(text)
	var spec *versionSpec
	for i := range versions {
		// Byte mode header: 4-bit mode (0100) + 8-bit length + payload + 4-bit terminator
		neededBytes := 2 + len(raw)
		if neededBytes <= versions[i].dataCodews {
			spec = &versions[i]
			break
		}
	}
	if spec == nil {
		return "", fmt.Errorf("qr payload too long (%d bytes)", len(raw))
	}

	codewords := encodeCodewords(raw, spec)
	matrix := buildMatrix(spec, codewords)

	quiet := 2
	total := spec.size + quiet*2
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges">`,
		total, total, pixelSize, pixelSize)
	fmt.Fprintf(&sb, `<rect width="%d" height="%d" fill="#ffffff"/>`, total, total)
	sb.WriteString(`<path fill="#0b0f19" d="`)
	for r := 0; r < spec.size; r++ {
		for c := 0; c < spec.size; c++ {
			if matrix[r][c] {
				fmt.Fprintf(&sb, "M%d,%dh1v1h-1z", c+quiet, r+quiet)
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	return sb.String(), nil
}

func encodeCodewords(raw []byte, spec *versionSpec) []byte {
	bits := make([]byte, 0, spec.dataCodews*8)
	appendBits := func(val, count int) {
		for i := count - 1; i >= 0; i-- {
			if (val>>i)&1 == 1 {
				bits = append(bits, 1)
			} else {
				bits = append(bits, 0)
			}
		}
	}
	appendBits(0b0100, 4) // Byte mode
	appendBits(len(raw), 8)
	for _, b := range raw {
		appendBits(int(b), 8)
	}
	capBits := spec.dataCodews * 8
	for i := 0; i < 4 && len(bits) < capBits; i++ {
		bits = append(bits, 0)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	data := make([]byte, 0, spec.dataCodews)
	for i := 0; i < len(bits); i += 8 {
		var v byte
		for j := 0; j < 8; j++ {
			v = (v << 1) | bits[i+j]
		}
		data = append(data, v)
	}
	pads := [2]byte{0xEC, 0x11}
	for i := 0; len(data) < spec.dataCodews; i++ {
		data = append(data, pads[i%2])
	}

	// Split into blocks and interleave data + EC codewords.
	bSize := spec.dataCodews / spec.blocks
	dataBlocks := make([][]byte, spec.blocks)
	ecBlocks := make([][]byte, spec.blocks)
	for i := 0; i < spec.blocks; i++ {
		block := data[i*bSize : (i+1)*bSize]
		dataBlocks[i] = block
		ecBlocks[i] = rsRemainder(block, spec.ecPerBlock)
	}

	out := make([]byte, 0, spec.dataCodews+spec.blocks*spec.ecPerBlock)
	for col := 0; col < bSize; col++ {
		for b := 0; b < spec.blocks; b++ {
			out = append(out, dataBlocks[b][col])
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < spec.blocks; b++ {
			out = append(out, ecBlocks[b][col])
		}
	}
	return out
}

func buildMatrix(spec *versionSpec, codewords []byte) [][]bool {
	n := spec.size
	mod := make([][]bool, n)
	fn := make([][]bool, n)
	for i := range mod {
		mod[i] = make([]bool, n)
		fn[i] = make([]bool, n)
	}

	setFn := func(r, c int, dark bool) {
		if r >= 0 && r < n && c >= 0 && c < n {
			mod[r][c] = dark
			fn[r][c] = true
		}
	}
	drawFinder := func(r0, c0 int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				r, c := r0+dr, c0+dc
				if r < 0 || r >= n || c < 0 || c >= n {
					continue
				}
				dark := false
				if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
					if dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) {
						dark = true
					}
				}
				setFn(r, c, dark)
			}
		}
	}

	drawFinder(0, 0)
	drawFinder(0, n-7)
	drawFinder(n-7, 0)

	for i := 8; i < n-8; i++ {
		dark := i%2 == 0
		setFn(6, i, dark)
		setFn(i, 6, dark)
	}
	setFn(n-8, 8, true) // Dark module

	for _, r0 := range spec.alignPos {
		for _, c0 := range spec.alignPos {
			if fn[r0][c0] {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					dark := dr == -2 || dr == 2 || dc == -2 || dc == 2 || (dr == 0 && dc == 0)
					setFn(r0+dr, c0+dc, dark)
				}
			}
		}
	}

	// Reserve format info + version info (for v >= 7)
	for i := 0; i < 9; i++ {
		if i != 6 {
			fn[8][i] = true
			fn[i][8] = true
		}
	}
	for i := n - 8; i < n; i++ {
		fn[8][i] = true
	}
	for i := n - 7; i < n; i++ {
		fn[i][8] = true
	}
	if spec.version >= 7 {
		vInfo := versionBCH(spec.version)
		for i := 0; i < 18; i++ {
			bit := (vInfo>>i)&1 == 1
			r := i / 3
			c := n - 11 + (i % 3)
			setFn(r, c, bit)
			setFn(c, r, bit)
		}
	}

	// Place data bits in zig-zag order
	bitIdx := 0
	totalBits := len(codewords) * 8
	up := true
	for col := n - 1; col > 0; col -= 2 {
		if col == 6 {
			col--
		}
		for step := 0; step < n; step++ {
			r := n - 1 - step
			if !up {
				r = step
			}
			for dc := 0; dc < 2; dc++ {
				c := col - dc
				if fn[r][c] {
					continue
				}
				var bit bool
				if bitIdx < totalBits {
					b := codewords[bitIdx/8]
					bit = ((b >> (7 - (bitIdx % 8))) & 1) == 1
					bitIdx++
				}
				mod[r][c] = bit
			}
		}
		up = !up
	}

	// Apply mask 0 (or pick lowest penalty across 8 standard masks)
	bestMask := 0
	bestScore := int(^uint(0) >> 1)
	for m := 0; m < 8; m++ {
		cand := cloneAndMask(mod, fn, m)
		applyFormatBits(cand, m)
		sc := penaltyScore(cand)
		if sc < bestScore {
			bestScore = sc
			bestMask = m
		}
	}
	final := cloneAndMask(mod, fn, bestMask)
	applyFormatBits(final, bestMask)
	return final
}

func cloneAndMask(mod, fn [][]bool, mask int) [][]bool {
	n := len(mod)
	out := make([][]bool, n)
	for r := 0; r < n; r++ {
		out[r] = make([]bool, n)
		for c := 0; c < n; c++ {
			v := mod[r][c]
			if !fn[r][c] && maskBit(mask, r, c) {
				v = !v
			}
			out[r][c] = v
		}
	}
	return out
}

func maskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return (r*c)%2+(r*c)%3 == 0
	case 6:
		return ((r*c)%2+(r*c)%3)%2 == 0
	default:
		return ((r+c)%2+(r*c)%3)%2 == 0
	}
}

func applyFormatBits(mat [][]bool, mask int) {
	// EC Level L = 01
	data := (0b01 << 3) | mask
	rem := data << 10
	gen := 0b10100110111
	for i := 14; i >= 10; i-- {
		if (rem>>i)&1 == 1 {
			rem ^= gen << (i - 10)
		}
	}
	fmtBits := ((data << 10) | rem) ^ 0b101010000010010

	n := len(mat)
	for i := 0; i <= 5; i++ {
		mat[8][i] = ((fmtBits >> (14 - i)) & 1) == 1
	}
	mat[8][7] = ((fmtBits >> 8) & 1) == 1
	mat[8][8] = ((fmtBits >> 7) & 1) == 1
	mat[7][8] = ((fmtBits >> 6) & 1) == 1
	for i := 0; i <= 5; i++ {
		mat[5-i][8] = ((fmtBits >> (5 - i)) & 1) == 1
	}

	for i := 0; i <= 6; i++ {
		mat[n-1-i][8] = ((fmtBits >> (14 - i)) & 1) == 1
	}
	for i := 0; i <= 7; i++ {
		mat[8][n-8+i] = ((fmtBits >> (7 - i)) & 1) == 1
	}
}

func versionBCH(ver int) int {
	rem := ver << 12
	gen := 0b1111100100101
	for i := 17; i >= 12; i-- {
		if (rem>>i)&1 == 1 {
			rem ^= gen << (i - 12)
		}
	}
	return (ver << 12) | rem
}

func penaltyScore(m [][]bool) int {
	n := len(m)
	score := 0
	for r := 0; r < n; r++ {
		run := 1
		for c := 1; c < n; c++ {
			if m[r][c] == m[r][c-1] {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				run = 1
			}
		}
	}
	for c := 0; c < n; c++ {
		run := 1
		for r := 1; r < n; r++ {
			if m[r][c] == m[r-1][c] {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				run = 1
			}
		}
	}
	for r := 0; r < n-1; r++ {
		for c := 0; c < n-1; c++ {
			v := m[r][c]
			if m[r+1][c] == v && m[r][c+1] == v && m[r+1][c+1] == v {
				score += 3
			}
		}
	}
	return score
}
