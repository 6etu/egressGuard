package proxy

import (
	"context"
	"fmt"
	"net"
	"time"
)

// blockedNets are the ranges an egress proxy must never reach: loopback,
// RFC1918, CGNAT, link-local (incl. 169.254.169.254 metadata), TEST-NET,
// benchmarking, multicast and reserved space, plus the IPv6 equivalents.
var blockedNets = mustCIDRs(
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"255.255.255.255/32",
	"::/128",
	"::1/128",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/32",
	"2001:2::/48",
	"2001:20::/28",
	"2002::/16",
	"192.88.99.0/24",
	"2001:db8::/32",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
)

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(fmt.Sprintf("egressguard: bad CIDR %q: %v", c, err))
		}
		out = append(out, n)
	}
	return out
}

// isBlockedIP reports whether ip is in a range the proxy must never dial.
// IPv4-mapped IPv6 is normalised to IPv4 first so ::ffff:127.0.0.1 cannot slip
// through the v6 branch.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// resolvePinned resolves host, rejects every address in a blocked range, and
// returns the surviving IPs. The caller dials one of these literals directly,
// which closes the TOCTOU/DNS-rebinding window: the name is never resolved a
// second time between validation and connect.
func resolvePinned(ctx context.Context, host string, allowPrivate bool) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !allowPrivate && isBlockedIP(ip) {
			return nil, fmt.Errorf("egressguard: refusing literal IP %s (private/reserved range)", ip)
		}
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("egressguard: resolve %s: %w", host, err)
	}
	valid := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if allowPrivate || !isBlockedIP(a.IP) {
			valid = append(valid, a.IP)
		}
	}
	if len(valid) == 0 {
		return nil, fmt.Errorf("egressguard: refusing %s: all resolved addresses are private/reserved (SSRF guard)", host)
	}
	return valid, nil
}

// dialPinned resolves, validates and connects to a pinned IP literal.
func dialPinned(ctx context.Context, network, addr string, allowPrivate bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("egressguard: bad address %q: %w", addr, err)
	}
	ips, err := resolvePinned(ctx, host, allowPrivate)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("egressguard: dial %s: %w", addr, lastErr)
}
