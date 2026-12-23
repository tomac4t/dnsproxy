package upstream

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/AdguardTeam/dnsproxy/internal/bootstrap"
	"github.com/AdguardTeam/golibs/netutil"
	"golang.org/x/net/proxy"
)

const (
	// socks5Scheme is the URL scheme of a SOCKS5 proxy.
	socks5Scheme = "socks5"

	// socks5hScheme is the URL scheme of a SOCKS5 proxy that resolves target
	// hostnames remotely.  The dialer used here always resolves hostnames on
	// the proxy side, so it is accepted as an alias of [socks5Scheme].
	socks5hScheme = "socks5h"

	// defaultSOCKS5Port is the default port of a SOCKS5 proxy.
	defaultSOCKS5Port uint16 = 1080
)

// splitSOCKS5Addr splits addr into the upstream address and the optional SOCKS5
// proxy URL specified with the `<socks5://...>` or `<socks5h://...>` suffix.
// If addr has no such suffix, proxyURL is nil and upstreamAddr is addr.
func splitSOCKS5Addr(addr string) (upstreamAddr string, proxyURL *url.URL, err error) {
	i := strings.LastIndexByte(addr, '<')
	if i < 0 {
		return addr, nil, nil
	}

	upstreamAddr = addr[:i]
	if upstreamAddr == "" {
		return "", nil, fmt.Errorf(
			"invalid upstream address %q: missing upstream before socks5 suffix",
			addr,
		)
	}

	suffix := addr[i:]
	if !strings.HasSuffix(suffix, ">") {
		return "", nil, fmt.Errorf("invalid socks5 suffix: missing closing '>'")
	}

	rawProxy := strings.TrimSuffix(strings.TrimPrefix(suffix, "<"), ">")
	redactedProxy := redactSOCKS5Proxy(rawProxy)
	proxyURL, err = url.Parse(rawProxy)
	if err != nil {
		return "", nil, fmt.Errorf("invalid socks5 proxy %q: malformed URL", redactedProxy)
	}

	if proxyURL.Scheme != socks5Scheme && proxyURL.Scheme != socks5hScheme {
		return "", nil, fmt.Errorf(
			"invalid socks5 proxy %q: unsupported scheme %q",
			redactedProxy,
			proxyURL.Scheme,
		)
	}

	if proxyURL.Host == "" {
		return "", nil, fmt.Errorf("invalid socks5 proxy %q: missing host", redactedProxy)
	}

	if proxyURL.Path != "" && proxyURL.Path != "/" {
		return "", nil, fmt.Errorf("invalid socks5 proxy %q: unexpected path", redactedProxy)
	}

	if proxyURL.RawQuery != "" || proxyURL.Fragment != "" {
		return "", nil, fmt.Errorf(
			"invalid socks5 proxy %q: unexpected query or fragment",
			redactedProxy,
		)
	}

	if _, _, err = net.SplitHostPort(proxyURL.Host); err != nil {
		proxyURL.Host = netutil.JoinHostPort(proxyURL.Host, defaultSOCKS5Port)
	}

	if _, _, err = netutil.SplitHostPort(proxyURL.Host); err != nil {
		return "", nil, fmt.Errorf("invalid socks5 proxy %q: %w", redactedProxy, err)
	}

	return upstreamAddr, proxyURL, nil
}

// redactSOCKS5Proxy returns raw with the password, if any, replaced.  It is
// used in error messages to avoid leaking credentials.
func redactSOCKS5Proxy(raw string) (redacted string) {
	u, err := url.Parse(raw)
	if err != nil {
		// Best-effort redaction: remove everything between the scheme and the
		// last '@'.
		if i := strings.Index(raw, "://"); i >= 0 {
			rest := raw[i+len("://"):]
			if at := strings.LastIndexByte(rest, '@'); at >= 0 {
				return raw[:i+len("://")] + rest[at+1:]
			}
		}

		return raw
	}

	return u.Redacted()
}

// validateSOCKS5Upstream returns an error if an upstream with the given URL
// cannot be used through a SOCKS5 proxy.  The dialer only supports TCP
// connections, so upstreams that use UDP are rejected.
func validateSOCKS5Upstream(u *url.URL) (err error) {
	switch u.Scheme {
	case "tcp", "tls", "https", "sdns":
		// Go on.  DNS stamps are validated in parseStamp.
		return nil
	case "udp":
		return fmt.Errorf(
			"socks5 proxy is not supported for udp:// upstreams; use tcp:// instead",
		)
	default:
		return fmt.Errorf("socks5 proxy is not supported for %s:// upstreams", u.Scheme)
	}
}

// newSOCKS5DialHandler returns a dial handler that connects to target through
// the SOCKS5 proxy specified by proxyURL.  target must be in host:port form and
// may contain a hostname, which is then resolved by the proxy.  Only the TCP
// network is supported.
func newSOCKS5DialHandler(
	proxyURL *url.URL,
	timeout time.Duration,
	target string,
	l *slog.Logger,
) (h bootstrap.DialHandler, err error) {
	var auth *proxy.Auth
	if u := proxyURL.User; u != nil {
		password, _ := u.Password()
		auth = &proxy.Auth{
			User:     u.Username(),
			Password: password,
		}
	}

	d, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, &net.Dialer{Timeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("creating socks5 dialer: %w", err)
	}

	ctxDialer, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("socks5 dialer %T does not support context", d)
	}

	return func(ctx context.Context, network bootstrap.Network, _ string) (conn net.Conn, err error) {
		if network != bootstrap.NetworkTCP {
			return nil, fmt.Errorf("socks5 proxy: unsupported network %q", network)
		}

		dialCtx := ctx
		if timeout > 0 {
			var cancel context.CancelFunc
			dialCtx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}

		conn, err = ctxDialer.DialContext(dialCtx, networkTCP, target)
		if err != nil {
			return nil, fmt.Errorf(
				"dialing %s via socks5 proxy %s: %w",
				target,
				proxyURL.Redacted(),
				err,
			)
		}

		l.DebugContext(
			ctx,
			"connected via socks5 proxy",
			"target", target,
			"proxy", proxyURL.Redacted(),
		)

		return conn, nil
	}, nil
}
