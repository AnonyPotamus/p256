package main

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"syscall"
	"time"
)

// buildResult is the outcome of building chains for one served certificate list.
type buildResult struct {
	Chains  [][]*x509.Certificate
	Fetched map[string]bool // fingerprints of intermediates downloaded via AIA
	Notes   []string
}

// buildChains finds every chain from the served leaf to a trust anchor in the
// store. Like Chrome, it downloads missing intermediates (AIA) only when no
// chain can be built from what the server sent.
func buildChains(store *Store, host string, served []*x509.Certificate, aia *aiaFetcher, now time.Time) (*buildResult, error) {
	if len(served) == 0 {
		return nil, errors.New("server sent no certificates")
	}
	res := &buildResult{Fetched: map[string]bool{}}
	leaf := served[0]

	inter := x509.NewCertPool()
	for _, c := range served[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Roots:         store.Roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	chains, err := leaf.Verify(opts)
	var unknown x509.UnknownAuthorityError
	if err != nil && errors.As(err, &unknown) && aia != nil {
		fetched, notes := aia.fetchMissing(served)
		res.Notes = append(res.Notes, notes...)
		for _, c := range fetched {
			inter.AddCert(c)
			res.Fetched[fingerprint(c)] = true
		}
		if len(fetched) > 0 {
			chains, err = leaf.Verify(opts)
		}
	}
	if err != nil {
		return res, fmt.Errorf("no trusted chain could be built: %w", err)
	}

	if host != "" {
		if herr := leaf.VerifyHostname(host); herr != nil {
			res.Notes = append(res.Notes, "hostname mismatch: "+herr.Error())
		}
	}

	res.Chains = dedupeChains(chains)
	return res, nil
}

func dedupeChains(chains [][]*x509.Certificate) [][]*x509.Certificate {
	seen := map[string]bool{}
	var out [][]*x509.Certificate
	for _, ch := range chains {
		key := ""
		for _, c := range ch {
			key += fingerprint(c) + "/"
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, ch)
		}
	}
	return out
}

// aiaFetcher downloads issuer certificates from the "CA Issuers" URLs embedded
// in certificates. The URLs come from the server, so requests are locked down:
// http/https only, public addresses only, no redirects, small bodies, short
// timeouts, no proxy.
type aiaFetcher struct {
	client   *http.Client
	maxDepth int
	mu       sync.Mutex
	cache    map[string][]*x509.Certificate
}

const aiaMaxBody = 64 << 10

func newAIAFetcher(timeout time.Duration) *aiaFetcher {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || !isPublicIP(ip) {
				return fmt.Errorf("refusing to fetch from non-public address %s", host)
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
	}
	return &aiaFetcher{
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxDepth: 4,
		cache:    map[string][]*x509.Certificate{},
	}
}

// fetchMissing follows CA Issuers URLs from the served certificates, and from
// anything it downloads, up to maxDepth levels.
func (f *aiaFetcher) fetchMissing(served []*x509.Certificate) ([]*x509.Certificate, []string) {
	var fetched []*x509.Certificate
	var notes []string
	have := map[string]bool{}
	for _, c := range served {
		have[fingerprint(c)] = true
	}
	frontier := served
	for depth := 0; depth < f.maxDepth && len(frontier) > 0; depth++ {
		var next []*x509.Certificate
		for _, c := range frontier {
			for _, u := range c.IssuingCertificateURL {
				certs, err := f.get(u)
				if err != nil {
					notes = append(notes, fmt.Sprintf("AIA fetch %s failed: %v", u, err))
					continue
				}
				for _, nc := range certs {
					if fp := fingerprint(nc); !have[fp] {
						have[fp] = true
						fetched = append(fetched, nc)
						next = append(next, nc)
					}
				}
			}
		}
		frontier = next
	}
	if len(fetched) > 0 {
		notes = append(notes, fmt.Sprintf("server did not send a complete chain; downloaded %d intermediate(s) via AIA, as Chrome would", len(fetched)))
	}
	return fetched, notes
}

func (f *aiaFetcher) get(raw string) ([]*x509.Certificate, error) {
	f.mu.Lock()
	if c, ok := f.cache[raw]; ok {
		f.mu.Unlock()
		return c, nil
	}
	f.mu.Unlock()

	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("not an http(s) URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), f.client.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, aiaMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > aiaMaxBody {
		return nil, errors.New("response too large")
	}
	certs, err := parseCertBundle(body)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.cache[raw] = certs
	f.mu.Unlock()
	return certs, nil
}

// parseCertBundle accepts DER, PEM, or a certs-only PKCS#7 bundle (.p7c), the
// formats CAs publish at AIA URLs.
func parseCertBundle(b []byte) ([]*x509.Certificate, error) {
	if c, err := x509.ParseCertificate(b); err == nil {
		return []*x509.Certificate{c}, nil
	}
	var out []*x509.Certificate
	rest := b
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) > 0 {
		return out, nil
	}
	if certs, err := parsePKCS7Certs(b); err == nil && len(certs) > 0 {
		return certs, nil
	}
	return nil, errors.New("response is not a certificate (DER, PEM or PKCS#7)")
}

type pkcs7ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type pkcs7SignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue
}

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

func parsePKCS7Certs(b []byte) ([]*x509.Certificate, error) {
	var ci pkcs7ContentInfo
	if _, err := asn1.Unmarshal(b, &ci); err != nil {
		return nil, err
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, errors.New("not PKCS#7 signed data")
	}
	var sd pkcs7SignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, err
	}
	if len(sd.Certificates.Bytes) == 0 {
		return nil, errors.New("PKCS#7 bundle has no certificates")
	}
	return x509.ParseCertificates(sd.Certificates.Bytes)
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func isPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil && cgnat.Contains(ip4) {
		return false
	}
	return true
}
