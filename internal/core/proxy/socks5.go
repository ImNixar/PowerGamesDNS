package proxy

import (
	"context"
	"net"

	xproxy "golang.org/x/net/proxy"
)

func dialTargetAddr(ctx context.Context, addr, socks5Addr string, baseDialer *net.Dialer) (net.Conn, error) {
	if socks5Addr == "" {
		return baseDialer.DialContext(ctx, "tcp", addr)
	}
	d, err := xproxy.SOCKS5("tcp", socks5Addr, nil, baseDialer)
	if err != nil {
		return nil, err
	}
	if cd, ok := d.(xproxy.ContextDialer); ok {
		return cd.DialContext(ctx, "tcp", addr)
	}
	return d.Dial("tcp", addr)
}
