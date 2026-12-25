// Package netcloak provides transport-layer antiforensics: domain fronting
// (TLS SNI != HTTP Host), uTLS ClientHello rotation (JA3 variation), User-Agent
// rotation, request-body bucket padding, and DNS-over-HTTPS resolution.
package netcloak

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	dnsmessage "golang.org/x/net/dns/dnsmessage"
	utls "github.com/refraction-networking/utls"
)

// Transport is an HTTP round tripper that can be closed.
type Transport interface {
	RoundTrip(ctx context.Context, req *http.Request) (*http.Response, error)
	Close() error
}

var defaultProfiles = []utls.ClientHelloID{
	utls.HelloChrome_Auto,
	utls.HelloFirefox_Auto,
	utls.HelloSafari_Auto,
}

var defaultUA = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
}

func randIndex(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// frontendTransport implements domain fronting: the TCP connection goes to
// the front domain (fakeSNI), the TLS ClientHello carries SNI=fakeSNI, and
// the HTTP request carries Host=baseHost (the real target).
//
// The TLS handshake is done with uTLS so the ClientHello (extension order,
// cipher list, curves, ALPN) matches the selected browser profile; rotating
// the profile changes the JA3 fingerprint. DialTLSContext explicitly sets
// ServerName to fakeSNI; without that assignment crypto/tls would derive SNI
// from the dial address and the fronting would collapse to SNI == Host.
type frontendTransport struct {
	baseHost string // HTTP Host header: the real target behind the CDN
	fakeSNI  string // TLS SNI and dial target: the front domain / CDN edge

	mu        sync.Mutex
	profiles  []utls.ClientHelloID
	profileIx int
	uaPool    []string
	dialAddr  string // test override; empty = derive from fakeSNI
	insecure  bool   // test-only: self-signed local listener
	transport *http.Transport
}

// NewFrontendTransport creates a domain-fronting transport. baseHost is the
// real target placed in the HTTP Host header; fakeSNI is the CDN domain used
// for both the TCP dial and the TLS ServerName. fakeHost is accepted for
// backwards compatibility and ignored: Host must be the real target.
func NewFrontendTransport(baseHost, fakeSNI, fakeHost string) *frontendTransport {
	_ = fakeHost
	ft := &frontendTransport{
		baseHost: baseHost,
		fakeSNI:  fakeSNI,
		profiles: defaultProfiles,
		uaPool:   defaultUA,
	}
	ft.transport = &http.Transport{
		// A fresh handshake per request is required for per-request ClientHello
		// rotation; pooled connections would reuse the first fingerprint.
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DialTLSContext:        ft.dialTLS,
	}
	return ft
}

// dialTLS dials the front domain and performs a uTLS handshake whose
// ServerName is explicitly ft.fakeSNI.
func (ft *frontendTransport) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	ft.mu.Lock()
	profile := ft.profiles[ft.profileIx%len(ft.profiles)]
	sni := ft.fakeSNI
	dialAddr := ft.dialAddr
	insecure := ft.insecure
	ft.mu.Unlock()

	if dialAddr == "" {
		dialAddr = addr
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := d.DialContext(ctx, network, dialAddr)
	if err != nil {
		return nil, err
	}
	cfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: insecure,
		MinVersion:         tls.VersionTLS12,
	}
	uconn := utls.UClient(raw, cfg, profile)
	if err := uconn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("utls handshake (SNI=%s profile=%s): %w", sni, profile.Str(), err)
	}
	return uconn, nil
}

func hostPort(host, defaultPort string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, defaultPort)
}

// RoundTrip sends the request to the front domain over TLS while keeping the
// HTTP Host header pointing at the real target.
func (ft *frontendTransport) RoundTrip(ctx context.Context, req *http.Request) (*http.Response, error) {
	clone := req.Clone(ctx)
	clone.URL.Scheme = "https"
	// URL.Host is what http.Transport dials; the TCP connection and SNI go to
	// the front domain. clone.Host is the Host header sent inside TLS.
	clone.URL.Host = hostPort(ft.fakeSNI, "443")
	clone.Host = ft.baseHost
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	return ft.transport.RoundTrip(clone)
}

func (ft *frontendTransport) Close() error {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	if ft.transport != nil {
		ft.transport.CloseIdleConnections()
	}
	return nil
}

// setProfile selects the next ClientHello profile and UA for the next dial.
func (ft *frontendTransport) setProfile(profile utls.ClientHelloID, ua string) {
	ft.mu.Lock()
	ft.profileIx++
	if len(ft.profiles) == 0 {
		ft.profiles = defaultProfiles
	}
	ft.profiles[ft.profileIx%len(ft.profiles)] = profile
	ft.mu.Unlock()
}

// rotatorTransport rotates the uTLS ClientHello profile and User-Agent per
// request and pads request bodies to 512/1024/2048/4096/8192-byte buckets.
//
// When wrapping a *frontendTransport it rotates that transport's profile, so
// domain fronting (SNI != Host) is preserved. When used alone it owns an
// http.Transport whose dial uses uTLS with ServerName taken from the request
// host.
type rotatorTransport struct {
	base     Transport
	mu       sync.Mutex
	profiles []utls.ClientHelloID
	uaPool   []string
	own      *http.Transport
	profileIx int
}

// NewRotator wraps base. Passing a nil base makes the rotator dial directly
// with its own uTLS transport.
func NewRotator(base Transport, uaPool []string) *rotatorTransport {
	rt := &rotatorTransport{base: base, profiles: defaultProfiles, uaPool: uaPool}
	if len(rt.uaPool) == 0 {
		rt.uaPool = defaultUA
	}
	if base == nil {
		rt.own = &http.Transport{
			DisableKeepAlives: true,
			ForceAttemptHTTP2: false,
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				rt.mu.Lock()
				profile := rt.profiles[rt.profileIx%len(rt.profiles)]
				rt.mu.Unlock()
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					host = addr
				}
				d := &net.Dialer{Timeout: 10 * time.Second}
				raw, err := d.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				uconn := utls.UClient(raw, &utls.Config{ServerName: host, MinVersion: tls.VersionTLS12}, profile)
				if err := uconn.HandshakeContext(ctx); err != nil {
					raw.Close()
					return nil, err
				}
				return uconn, nil
			},
		}
	}
	return rt
}

var padBuckets = []int{512, 1024, 2048, 4096, 8192}

func padBody(body []byte) []byte {
	for _, b := range padBuckets {
		if len(body) <= b {
			if len(body) == b {
				return body
			}
			out := make([]byte, b)
			copy(out, body)
			return out
		}
	}
	return body
}

func (rt *rotatorTransport) RoundTrip(ctx context.Context, req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.profileIx++
	profile := rt.profiles[rt.profileIx%len(rt.profiles)]
	ua := rt.uaPool[randIndex(len(rt.uaPool))]
	rt.mu.Unlock()

	clone := req.Clone(ctx)
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	clone.Header.Set("User-Agent", ua)
	if clone.Body != nil {
		body, err := io.ReadAll(clone.Body)
		clone.Body.Close()
		if err != nil {
			return nil, err
		}
		padded := padBody(body)
		clone.Body = io.NopCloser(bytes.NewReader(padded))
		clone.ContentLength = int64(len(padded))
		clone.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(padded)), nil
		}
	}

	switch b := rt.base.(type) {
	case *frontendTransport:
		b.mu.Lock()
		b.profiles[b.profileIx%len(b.profiles)] = profile
		b.mu.Unlock()
		return b.RoundTrip(ctx, clone)
	case nil:
		if clone.URL.Scheme == "" {
			clone.URL.Scheme = "https"
		}
		return rt.own.RoundTrip(clone)
	default:
		return b.RoundTrip(ctx, clone)
	}
}

func (rt *rotatorTransport) Close() error {
	if rt.base != nil {
		return rt.base.Close()
	}
	if rt.own != nil {
		rt.own.CloseIdleConnections()
	}
	return nil
}

// dohTransport resolves hostnames with DNS-over-HTTPS (RFC 8484) and dials
// the returned address. The DoH query itself travels as an HTTPS GET with
// Accept: application/dns-message.
type dohTransport struct {
	resolvers []string
	client    *http.Client
	inner     *http.Transport
	mu        sync.Mutex
	rr        int
}

// NewDoHTransport creates a transport that resolves names via the given DoH
// resolver URLs (defaults to dns.google and cloudflare-dns).
func NewDoHTransport(resolvers ...string) *dohTransport {
	if len(resolvers) == 0 {
		resolvers = []string{"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"}
	}
	dt := &dohTransport{
		resolvers: resolvers,
		client:    &http.Client{Timeout: 10 * time.Second},
	}
	dt.inner = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := dt.resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				c, derr := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return c, nil
				}
				lastErr = derr
			}
			return nil, fmt.Errorf("DoH dial %s: %w", host, lastErr)
		},
	}
	return dt
}

func (dt *dohTransport) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	var msg dnsmessage.Message
	id, _ := rand.Int(rand.Reader, big.NewInt(65535))
	msg.Header.ID = uint16(id.Int64())
	msg.Header.RecursionDesired = true
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, err
	}
	msg.Questions = []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	packed, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	dt.mu.Lock()
	resolver := dt.resolvers[dt.rr%len(dt.resolvers)]
	dt.rr++
	dt.mu.Unlock()

	u := resolver + "?dns=" + base64.RawURLEncoding.EncodeToString(packed)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := dt.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH %s: HTTP %d", resolver, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	var ans dnsmessage.Message
	if err := ans.Unpack(body); err != nil {
		return nil, err
	}
	var ips []net.IP
	for _, a := range ans.Answers {
		if r, ok := a.Body.(*dnsmessage.AResource); ok {
			ip := make(net.IP, 4)
			copy(ip, r.A[:])
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("DoH %s: no A records for %s", resolver, host)
	}
	return ips, nil
}

// RoundTrip resolves and sends the request through the DoH-backed dialer.
func (dt *dohTransport) RoundTrip(ctx context.Context, req *http.Request) (*http.Response, error) {
	clone := req.Clone(ctx)
	if clone.URL.Scheme == "" {
		clone.URL.Scheme = "https"
	}
	return dt.inner.RoundTrip(clone)
}

func (dt *dohTransport) Close() error {
	dt.inner.CloseIdleConnections()
	return nil
}

var _ = strings.TrimSpace
var _ = strconv.Itoa
