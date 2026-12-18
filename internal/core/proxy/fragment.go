package proxy

import (
	"net"
	"time"
)

const (
	maxFragments      = 64
	maxFragmentBudget = 2 * time.Second
)

// SendFragmented splits initial TLS ClientHello bytes into small TCP chunks to evade DPI inspection.
func SendFragmented(conn net.Conn, data []byte, chunkSize, delayMs int) error {
	if len(data) == 0 {
		return nil
	}
	if chunkSize <= 0 {
		chunkSize = 2
	}
	if minChunk := (len(data) + maxFragments - 1) / maxFragments; chunkSize < minChunk {
		chunkSize = minChunk
	}
	delay := time.Duration(delayMs) * time.Millisecond
	if delay < 0 {
		delay = 0
	}
	numChunks := (len(data) + chunkSize - 1) / chunkSize
	if numChunks > 1 && delay > 0 {
		totalSleep := delay * time.Duration(numChunks-1)
		if totalSleep > maxFragmentBudget {
			delay = maxFragmentBudget / time.Duration(numChunks-1)
		}
	}

	for off := 0; off < len(data); off += chunkSize {
		end := off + chunkSize
		if end > len(data) {
			end = len(data)
		}
		if _, err := conn.Write(data[off:end]); err != nil {
			return err
		}
		if end < len(data) && delay > 0 {
			time.Sleep(delay)
		}
	}
	return nil
}
