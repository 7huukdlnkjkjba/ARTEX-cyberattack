package netcloak

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Proxy is a local HTTP proxy that forwards requests through domain-fronting
// frontendTransports. It exists because go-mitmproxy (traffic) only accepts an
// upstream proxy URL, while netcloak is an HTTP Transport.
//
// For plain HTTP proxy requests to mapped hosts it forwards through the fronted
// transport. For CONNECT to a mapped host it terminates the client-side TLS
// itself, then forwards each decrypted HTTP request through the fronted
// transport. Unmapped hosts fall back to ordinary direct proxying (HTTP via a
// direct RoundTripper, CONNECT via a raw bidirectional tunnel).
//
// PRECONDITION for the CONNECT path: the upstream client must skip certificate
// verification for this proxy's self-signed certificate. The in-process MITM
// (traffic.Open) currently sets go-mitmproxy Options.SslInsecure=true, which is
// what makes this work. If SslInsecure is ever set to false, CONNECT to mapped
// hosts will fail the TLS handshake.
type Proxy struct {
	ln     net.Listener
	srv    *http.Server
	fronts map[string]string
	cert   tls.Certificate
	direct *http.Transport

	mu         sync.Mutex
	transports map[string]*frontendTransport

	// dialAddrOverride is test-only: makes fronted transports dial a local
	// listener instead of front:443 while keeping SNI/Host unchanged.
	dialAddrOverride string
}

// StartProxy listens on 127.0.0.1:0 and returns a running proxy. fronts maps
// the real target hostname to the CDN front domain used for SNI and dialing.
func StartProxy(fronts map[string]string) (*Proxy, error) {
	if len(fronts) == 0 {
		return nil, fmt.Errorf("netcloak proxy: empty front map")
	}
	cert, err := proxyCert()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{ln: ln, fronts: make(map[string]string, len(fronts)), cert: cert, direct: &http.Transport{}, transports: map[string]*frontendTransport{}}
	for k, v := range fronts {
		p.fronts[strings.ToLower(k)] = v
	}
	p.srv = &http.Server{Handler: http.HandlerFunc(p.handle)}
	go p.srv.Serve(ln)
	return p, nil
}

func proxyCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "netcloak-local-proxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// URL returns the proxy address in http://host:port form.
func (p *Proxy) URL() string { return "http://" + p.ln.Addr().String() }

// Close stops the listener and releases all fronted transports.
func (p *Proxy) Close() error {
	err := p.srv.Close()
	p.mu.Lock()
	for _, t := range p.transports {
		t.Close()
	}
	p.transports = map[string]*frontendTransport{}
	p.mu.Unlock()
	if p.direct != nil {
		p.direct.CloseIdleConnections()
	}
	return err
}

func (p *Proxy) transportFor(host, front string) *frontendTransport {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := p.transports[host]; t != nil {
		return t
	}
	t := NewFrontendTransport(host, front, "")
	if p.dialAddrOverride != "" {
		t.dialAddr = p.dialAddrOverride
		t.insecure = true
	}
	p.transports[host] = t
	return t
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.Trim(hostport, "[]"))
}

func (p *Proxy) roundTrip(req *http.Request) (*http.Response, error) {
	host := hostOnly(req.Host)
	front, ok := p.fronts[host]
	if !ok {
		// Unmapped target: fall back to a normal direct request so enabling the
		// cloak proxy does not break every other host.
		if req.URL.Scheme == "" {
			req.URL.Scheme = "https"
		}
		if req.URL.Host == "" {
			req.URL.Host = req.Host
		}
		return p.direct.RoundTrip(req)
	}
	ft := p.transportFor(host, front)
	if req.URL.Scheme == "" {
		req.URL.Scheme = "https"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	return ft.RoundTrip(req.Context(), req)
}

func (p *Proxy) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	resp, err := p.roundTrip(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, ok := p.fronts[hostOnly(r.Host)]; !ok {
		p.rawTunnel(conn, r.Host)
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{p.cert},
		NextProtos:   []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.URL.Scheme = "https"
		req.URL.Host = req.Host
		resp, err := p.roundTrip(req)
		if err != nil {
			body := "netcloak: " + err.Error()
			fmt.Fprintf(tlsConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			return
		}
		if err := resp.Write(tlsConn); err != nil {
			resp.Body.Close()
			return
		}
		resp.Body.Close()
	}
}

// rawTunnel is the ordinary CONNECT passthrough for hosts without a front
// mapping.
func (p *Proxy) rawTunnel(client net.Conn, target string) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	up, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		msg := "netcloak: dial " + target + ": " + err.Error()
		fmt.Fprintf(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
		return
	}
	defer up.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		io.Copy(up, client)
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		close(done)
	}()
	io.Copy(client, up)
	<-done
}
