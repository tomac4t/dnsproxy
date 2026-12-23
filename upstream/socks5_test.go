package upstream

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/AdguardTeam/golibs/testutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestSplitSOCKS5Addr(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		addr      string
		wantAddr  string
		wantProxy string
		wantErr   bool
	}{{
		name:      "doh",
		addr:      "https://1.1.1.1/dns-query<socks5://127.0.0.1:1080>",
		wantAddr:  "https://1.1.1.1/dns-query",
		wantProxy: "socks5://127.0.0.1:1080",
	}, {
		name:      "dot",
		addr:      "tls://8.8.8.8<socks5://127.0.0.1:1080>",
		wantAddr:  "tls://8.8.8.8",
		wantProxy: "socks5://127.0.0.1:1080",
	}, {
		name:      "tcp",
		addr:      "tcp://8.8.4.4<socks5://127.0.0.1:1080>",
		wantAddr:  "tcp://8.8.4.4",
		wantProxy: "socks5://127.0.0.1:1080",
	}, {
		name:      "socks5h_default_port",
		addr:      "tcp://8.8.4.4<socks5h://user:pass@127.0.0.1>",
		wantAddr:  "tcp://8.8.4.4",
		wantProxy: "socks5h://user:pass@127.0.0.1:1080",
	}, {
		name:      "ipv6_default_port",
		addr:      "tcp://8.8.4.4<socks5://[::1]>",
		wantAddr:  "tcp://8.8.4.4",
		wantProxy: "socks5://[::1]:1080",
	}, {
		name:      "no_suffix",
		addr:      "https://1.1.1.1/dns-query",
		wantAddr:  "https://1.1.1.1/dns-query",
		wantProxy: "",
	}, {
		name:    "missing_closing_angle",
		addr:    "tcp://8.8.4.4<socks5://127.0.0.1:1080",
		wantErr: true,
	}, {
		name:    "missing_upstream",
		addr:    "<socks5://127.0.0.1:1080>",
		wantErr: true,
	}, {
		name:    "missing_host",
		addr:    "tcp://8.8.4.4<socks5://>",
		wantErr: true,
	}, {
		name:    "unsupported_scheme",
		addr:    "tcp://8.8.4.4<http://127.0.0.1:1080>",
		wantErr: true,
	}, {
		name:    "invalid_port",
		addr:    "tcp://8.8.4.4<socks5://127.0.0.1:99999>",
		wantErr: true,
	}, {
		name:    "unexpected_path",
		addr:    "tcp://8.8.4.4<socks5://127.0.0.1:1080/path>",
		wantErr: true,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			addr, proxyURL, err := splitSOCKS5Addr(tc.addr)
			if tc.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.wantAddr, addr)

			if tc.wantProxy == "" {
				require.Nil(t, proxyURL)

				return
			}

			require.NotNil(t, proxyURL)
			require.Equal(t, tc.wantProxy, proxyURL.String())
		})
	}
}

func TestAddressToUpstream_SOCKS5Unsupported(t *testing.T) {
	t.Parallel()

	const proxySuffix = "<socks5://127.0.0.1:1080>"

	unsupported := []string{
		"udp://8.8.8.8" + proxySuffix,
		"8.8.8.8" + proxySuffix,
		"quic://8.8.8.8" + proxySuffix,
		"h3://1.1.1.1/dns-query" + proxySuffix,
	}

	for _, addr := range unsupported {
		t.Run(addr, func(t *testing.T) {
			t.Parallel()

			_, err := AddressToUpstream(addr, &Options{Logger: testLogger})
			require.Error(t, err)
		})
	}

	supported := []string{
		"tcp://8.8.8.8" + proxySuffix,
		"tls://8.8.8.8" + proxySuffix,
		"https://1.1.1.1/dns-query" + proxySuffix,
	}

	for _, addr := range supported {
		t.Run(addr, func(t *testing.T) {
			t.Parallel()

			u, err := AddressToUpstream(addr, &Options{Logger: testLogger})
			require.NoError(t, err)
			testutil.CleanupAndRequireSuccess(t, u.Close)
		})
	}
}

func TestSplitSOCKS5Addr_noPasswordLeak(t *testing.T) {
	t.Parallel()

	_, _, err := splitSOCKS5Addr("tcp://8.8.4.4<socks5://user:secret@127.0.0.1:99999>")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
}

func TestSOCKS5_plainTCP(t *testing.T) {
	t.Parallel()

	dnsSrv := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		require.NoError(t, w.WriteMsg(respondToTestMessage(m)))
	})
	testutil.CleanupAndRequireSuccess(t, dnsSrv.Close)

	proxySrv := startTestSOCKS5Server(t, dnsSrv.tcpListener.Addr().String())

	// nonexistent.invalid cannot be resolved locally, so the only way to
	// connect is to send the hostname to the proxy.
	addr := fmt.Sprintf("tcp://nonexistent.invalid:53<socks5://%s>", proxySrv.addr())
	u, err := AddressToUpstream(addr, &Options{
		Logger:  testLogger,
		Timeout: testTimeout,
	})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	req := createTestMessage()
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	resp, err := u.Exchange(ctx, req)
	require.NoError(t, err)
	requireResponse(t, req, resp)
	require.Equal(t, []string{"nonexistent.invalid:53"}, proxySrv.requests())
}

func TestSOCKS5_DoT(t *testing.T) {
	t.Parallel()

	dnsSrv := startDoTServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		require.NoError(t, w.WriteMsg(respondToTestMessage(m)))
	})

	proxySrv := startTestSOCKS5Server(t, dnsSrv.srv.Listener.Addr().String())

	addr := fmt.Sprintf("tls://nonexistent.invalid:853<socks5://%s>", proxySrv.addr())
	u, err := AddressToUpstream(addr, &Options{
		Logger:             testLogger,
		Timeout:            testTimeout,
		InsecureSkipVerify: true,
	})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	req := createTestMessage()
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	resp, err := u.Exchange(ctx, req)
	require.NoError(t, err)
	requireResponse(t, req, resp)
	require.Equal(t, []string{"nonexistent.invalid:853"}, proxySrv.requests())
}

func TestSOCKS5_DoH(t *testing.T) {
	t.Parallel()

	dnsSrv := startDoHServer(t, testDoHServerOptions{})

	proxySrv := startTestSOCKS5Server(t, dnsSrv.addr)

	addr := fmt.Sprintf(
		"https://nonexistent.invalid/dns-query<socks5://%s>",
		proxySrv.addr(),
	)
	u, err := AddressToUpstream(addr, &Options{
		Logger:             testLogger,
		Timeout:            testTimeout,
		InsecureSkipVerify: true,
	})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	req := createTestMessage()
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	resp, err := u.Exchange(ctx, req)
	require.NoError(t, err)
	requireResponse(t, req, resp)
	require.Equal(t, []string{"nonexistent.invalid:443"}, proxySrv.requests())
}

func TestSOCKS5_auth(t *testing.T) {
	t.Parallel()

	dnsSrv := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		require.NoError(t, w.WriteMsg(respondToTestMessage(m)))
	})
	testutil.CleanupAndRequireSuccess(t, dnsSrv.Close)

	proxySrv := startTestSOCKS5ServerWithAuth(
		t,
		dnsSrv.tcpListener.Addr().String(),
		"user",
		"pass",
	)

	addr := fmt.Sprintf(
		"tcp://nonexistent.invalid:53<socks5://user:pass@%s>",
		proxySrv.addr(),
	)
	u, err := AddressToUpstream(addr, &Options{
		Logger:  testLogger,
		Timeout: testTimeout,
	})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	req := createTestMessage()
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	resp, err := u.Exchange(ctx, req)
	require.NoError(t, err)
	requireResponse(t, req, resp)
	require.Equal(t, []string{"nonexistent.invalid:53"}, proxySrv.requests())
}

// testSOCKS5Server is a minimal SOCKS5 server that supports the CONNECT command
// without authentication.  It forwards all connections to target and records
// the addresses requested by the clients.
type testSOCKS5Server struct {
	ln       net.Listener
	target   string
	user     string
	pass     string
	mu       sync.Mutex
	recorded []string
}

// startTestSOCKS5Server starts a new testSOCKS5Server that forwards connections
// to target.
func startTestSOCKS5Server(tb testing.TB, target string) (s *testSOCKS5Server) {
	return startTestSOCKS5ServerWithAuth(tb, target, "", "")
}

// startTestSOCKS5ServerWithAuth starts a new testSOCKS5Server that forwards
// connections to target and requires the given username and password.
func startTestSOCKS5ServerWithAuth(
	tb testing.TB,
	target string,
	user string,
	pass string,
) (s *testSOCKS5Server) {
	tb.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(tb, err)
	testutil.CleanupAndRequireSuccess(tb, ln.Close)

	s = &testSOCKS5Server{
		ln:     ln,
		target: target,
		user:   user,
		pass:   pass,
	}

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}

			go s.handle(conn)
		}
	}()

	return s
}

// addr returns the address of the SOCKS5 server.
func (s *testSOCKS5Server) addr() (addr string) {
	return s.ln.Addr().String()
}

// requests returns the addresses requested by the clients.
func (s *testSOCKS5Server) requests() (reqs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.recorded...)
}

// handle serves a single SOCKS5 connection.
func (s *testSOCKS5Server) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	br := bufio.NewReader(conn)

	// Read the greeting: VER, NMETHODS, METHODS.
	ver, err := br.ReadByte()
	if err != nil || ver != 5 {
		return
	}

	methodsNum, err := br.ReadByte()
	if err != nil {
		return
	}

	methods := make([]byte, methodsNum)
	if _, err = io.ReadFull(br, methods); err != nil {
		return
	}

	if s.user == "" {
		// Reply with the "no authentication" method.
		if _, err = conn.Write([]byte{5, 0}); err != nil {
			return
		}
	} else {
		// Reply with the username/password authentication method.
		if !bytes.Contains(methods, []byte{2}) {
			return
		}

		if _, err = conn.Write([]byte{5, 2}); err != nil {
			return
		}

		// Read the authentication request: VER, ULEN, UNAME, PLEN, PASSWD.
		authHdr := make([]byte, 2)
		if _, err = io.ReadFull(br, authHdr); err != nil || authHdr[0] != 1 {
			return
		}

		userBuf := make([]byte, authHdr[1])
		if _, err = io.ReadFull(br, userBuf); err != nil {
			return
		}

		passLen, readErr := br.ReadByte()
		if readErr != nil {
			return
		}

		passBuf := make([]byte, passLen)
		if _, err = io.ReadFull(br, passBuf); err != nil {
			return
		}

		if string(userBuf) != s.user || string(passBuf) != s.pass {
			_, _ = conn.Write([]byte{1, 1})

			return
		}

		if _, err = conn.Write([]byte{1, 0}); err != nil {
			return
		}
	}

	// Read the request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT.
	hdr := make([]byte, 4)
	if _, err = io.ReadFull(br, hdr); err != nil || hdr[0] != 5 || hdr[1] != 1 {
		return
	}

	host, err := readTestSOCKS5Addr(br, hdr[3])
	if err != nil {
		return
	}

	portBuf := make([]byte, 2)
	if _, err = io.ReadFull(br, portBuf); err != nil {
		return
	}

	port := binary.BigEndian.Uint16(portBuf)
	s.mu.Lock()
	s.recorded = append(s.recorded, net.JoinHostPort(host, strconv.Itoa(int(port))))
	s.mu.Unlock()

	// Reply with success and a zero bound address.
	if _, err = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	out, err := net.Dial("tcp", s.target)
	if err != nil {
		return
	}
	defer func() { _ = out.Close() }()

	go func() {
		// Copy from the buffered reader since it may have already consumed
		// some of the client's data.
		_, _ = io.Copy(out, br)
		_ = out.Close()
	}()

	_, _ = io.Copy(conn, out)
}

// readTestSOCKS5Addr reads the destination address of a SOCKS5 request.
func readTestSOCKS5Addr(r *bufio.Reader, atyp byte) (host string, err error) {
	switch atyp {
	case 1:
		buf := make([]byte, net.IPv4len)
		if _, err = io.ReadFull(r, buf); err != nil {
			return "", err
		}

		return net.IP(buf).String(), nil
	case 3:
		var l byte
		if l, err = r.ReadByte(); err != nil {
			return "", err
		}

		buf := make([]byte, l)
		if _, err = io.ReadFull(r, buf); err != nil {
			return "", err
		}

		return string(buf), nil
	case 4:
		buf := make([]byte, net.IPv6len)
		if _, err = io.ReadFull(r, buf); err != nil {
			return "", err
		}

		return net.IP(buf).String(), nil
	default:
		return "", fmt.Errorf("unsupported address type: %d", atyp)
	}
}
