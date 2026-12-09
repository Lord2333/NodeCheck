package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var (
	blockedIPv4Prefixes = []struct {
		prefix netip.Prefix
		reason string
	}{
		{netip.MustParsePrefix("0.0.0.0/8"), "IPv4 unspecified network (0.0.0.0/8)"},
		{netip.MustParsePrefix("10.0.0.0/8"), "IPv4 private network (10.0.0.0/8)"},
		{netip.MustParsePrefix("100.64.0.0/10"), "IPv4 CGNAT network (100.64.0.0/10)"},
		{netip.MustParsePrefix("127.0.0.0/8"), "IPv4 loopback network (127.0.0.0/8)"},
		{netip.MustParsePrefix("169.254.0.0/16"), "IPv4 link-local/metadata network (169.254.0.0/16)"},
		{netip.MustParsePrefix("172.16.0.0/12"), "IPv4 private network (172.16.0.0/12)"},
		{netip.MustParsePrefix("192.0.0.0/24"), "IPv4 IETF protocol range (192.0.0.0/24)"},
		{netip.MustParsePrefix("192.168.0.0/16"), "IPv4 private network (192.168.0.0/16)"},
		{netip.MustParsePrefix("198.18.0.0/15"), "IPv4 benchmark range (198.18.0.0/15)"},
		{netip.MustParsePrefix("224.0.0.0/4"), "IPv4 multicast network (224.0.0.0/4)"},
		{netip.MustParsePrefix("240.0.0.0/4"), "IPv4 reserved/broadcast network (240.0.0.0/4)"},
	}

	blockedIPv6Prefixes = []struct {
		prefix netip.Prefix
		reason string
	}{
		{netip.MustParsePrefix("::/128"), "IPv6 unspecified address (::)"},
		{netip.MustParsePrefix("::1/128"), "IPv6 loopback address (::1)"},
		{netip.MustParsePrefix("::/96"), "IPv6 IPv4-compatible range (::/96)"},
		{netip.MustParsePrefix("::ffff:0:0:0/96"), "IPv4-translated IPv6 range (::ffff:0:0:0/96)"},
		{netip.MustParsePrefix("64:ff9b:1::/48"), "IPv6 local-use NAT64 range (64:ff9b:1::/48)"},
		{netip.MustParsePrefix("100::/64"), "IPv6 discard-only range (100::/64)"},
		{netip.MustParsePrefix("fc00::/7"), "IPv6 ULA private network (fc00::/7)"},
		{netip.MustParsePrefix("fe80::/10"), "IPv6 link-local network (fe80::/10)"},
		{netip.MustParsePrefix("fec0::/10"), "IPv6 site-local network (fec0::/10)"},
		{netip.MustParsePrefix("ff00::/8"), "IPv6 multicast network (ff00::/8)"},
	}

	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")

	errSSRFBlocked = errors.New("ssrf_blocked")
)

// AssertPublicIP rejects nil, loopback, RFC1918 private, link-local/metadata, CGNAT,
// unspecified, multicast, reserved, IPv6 ULA/link-local, IPv4-mapped IPv6 private,
// NAT64-embedded private, and 6to4-embedded private IP addresses.
func AssertPublicIP(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("%w: nil IP address", errSSRFBlocked)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: invalid IP address length", errSSRFBlocked)
	}
	return assertPublicAddr(addr)
}

func assertPublicAddr(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", errSSRFBlocked)
	}

	// Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4 and check IPv4 rules.
	unmapped := addr.Unmap()
	if unmapped.Is4() {
		for _, rule := range blockedIPv4Prefixes {
			if rule.prefix.Contains(unmapped) {
				return fmt.Errorf("%w: %s", errSSRFBlocked, rule.reason)
			}
		}
		return nil
	}

	// Inspect NAT64 well-known prefix (64:ff9b::/96) embedded IPv4 address.
	if nat64WellKnownPrefix.Contains(unmapped) {
		b := unmapped.As16()
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		if err := assertPublicAddr(embedded); err != nil {
			return fmt.Errorf("%w: NAT64 embedded %v", errSSRFBlocked, err)
		}
	}

	// Inspect 6to4 prefix (2002::/16) embedded IPv4 address.
	if sixToFourPrefix.Contains(unmapped) {
		b := unmapped.As16()
		embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		if err := assertPublicAddr(embedded); err != nil {
			return fmt.Errorf("%w: 6to4 embedded %v", errSSRFBlocked, err)
		}
	}

	for _, rule := range blockedIPv6Prefixes {
		if rule.prefix.Contains(unmapped) {
			return fmt.Errorf("%w: %s", errSSRFBlocked, rule.reason)
		}
	}
	return nil
}

// AssertPublicHostname rejects internal/local hostnames before DNS resolution.
func AssertPublicHostname(rawHost string) error {
	host := strings.ToLower(strings.TrimSpace(rawHost))
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return fmt.Errorf("%w: empty target host", errSSRFBlocked)
	}
	if strings.ContainsAny(host, " \t\r\n/@%") || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return fmt.Errorf("%w: malformed target hostname", errSSRFBlocked)
	}
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".localdomain") ||
		strings.HasSuffix(host, ".home.arpa") {
		return fmt.Errorf("%w: disallowed internal hostname %q", errSSRFBlocked, host)
	}
	if !strings.Contains(host, ".") {
		return fmt.Errorf("%w: disallowed single-label hostname %q", errSSRFBlocked, host)
	}
	return nil
}
