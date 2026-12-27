package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Target is a host and port to check.
type Target struct {
	Input string `json:"input"`
	Host  string `json:"host"`
	Port  string `json:"port"`
}

// parseTarget accepts "host", "host:port", "[v6]:port", a bare IP, or a URL.
func parseTarget(in string) (Target, error) {
	s := strings.TrimSpace(in)
	if s == "" {
		return Target{}, errors.New("empty target")
	}
	t := Target{Input: s, Port: "443"}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return Target{}, fmt.Errorf("invalid URL %q", s)
		}
		t.Host = u.Hostname()
		if p := u.Port(); p != "" {
			t.Port = p
		}
	} else if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		t.Host = ip.String()
	} else if h, p, err := net.SplitHostPort(s); err == nil {
		t.Host, t.Port = h, p
	} else if strings.Count(s, ":") > 0 {
		return Target{}, fmt.Errorf("invalid target %q (write IPv6 with a port as [addr]:port)", s)
	} else {
		t.Host = s
	}
	t.Host = strings.TrimSuffix(strings.ToLower(t.Host), ".")
	if n, err := strconv.Atoi(t.Port); err != nil || n < 1 || n > 65535 {
		return Target{}, fmt.Errorf("invalid port in %q", s)
	}
	return t, nil
}

func (t Target) String() string { return net.JoinHostPort(t.Host, t.Port) }

// Handshake profiles. "default" offers both ECDSA and RSA like a browser, so
// the server picks the certificate Chrome would most likely get. "rsa-only"
// limits the client to TLS 1.2 RSA key exchange, which makes dual-certificate
// servers reveal their RSA chain.
type profile struct {
	Name   string
	config func(serverName string) *tls.Config
}

var profiles = []profile{
	{"default", func(sn string) *tls.Config {
		return &tls.Config{ServerName: sn, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} //nolint:gosec // chains are verified separately against the chosen root store
	}},
	{"rsa-only", func(sn string) *tls.Config {
		return &tls.Config{
			ServerName:         sn,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // chains are verified separately
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
		}
	}},
}

// Endpoint is the result for one IP address and handshake profile.
type Endpoint struct {
	IP         string      `json:"ip"`
	Profile    string      `json:"profile"`
	TLSVersion string      `json:"tls_version,omitempty"`
	Verdict    Verdict     `json:"verdict"`
	Chains     []ChainInfo `json:"chains,omitempty"`
	Served     []CertInfo  `json:"served_chain,omitempty"`
	Notes      []string    `json:"notes,omitempty"`
	Error      string      `json:"error,omitempty"`
	dialFailed bool
}

// HostResult is the combined result for one target.
type HostResult struct {
	Target    Target     `json:"target"`
	Verdict   Verdict    `json:"verdict"`
	Summary   string     `json:"summary"`
	Endpoints []Endpoint `json:"endpoints"`
	Notes     []string   `json:"notes,omitempty"`
}

type checker struct {
	store    *Store
	aia      *aiaFetcher
	timeout  time.Duration
	ipv4Only bool
	rsaProbe bool
	now      func() time.Time
}

func (ck *checker) check(t Target) HostResult {
	hr := HostResult{Target: t}

	ips, err := ck.resolve(t.Host)
	if err != nil {
		hr.Verdict = Error
		hr.Summary = "DNS lookup failed: " + err.Error()
		return hr
	}

	for _, ip := range ips {
		for _, p := range profiles {
			if p.Name == "rsa-only" && !ck.rsaProbe {
				continue
			}
			hr.Endpoints = append(hr.Endpoints, ck.probe(t, ip, p))
		}
	}
	ck.summarize(&hr)
	return hr
}

func (ck *checker) resolve(host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), ck.timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		if ck.ipv4Only && a.IP.To4() == nil {
			continue
		}
		s := a.IP.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no usable addresses")
	}
	return out, nil
}

func (ck *checker) probe(t Target, ip string, p profile) Endpoint {
	ep := Endpoint{IP: ip, Profile: p.Name}

	serverName := t.Host
	if net.ParseIP(t.Host) != nil {
		serverName = "" // no SNI for IP literals
	}
	dialer := &net.Dialer{Timeout: ck.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(ip, t.Port), p.config(serverName))
	if err != nil {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			ep.dialFailed = true
		}
		if p.Name == "rsa-only" && !ep.dialFailed {
			ep.Verdict = Skipped
			ep.Notes = append(ep.Notes, "server refused a TLS 1.2 RSA-only handshake (no RSA certificate, or TLS 1.3 only): "+err.Error())
			return ep
		}
		ep.Verdict = Error
		ep.Error = "TLS handshake failed: " + err.Error()
		return ep
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	ep.TLSVersion = tls.VersionName(state.Version)

	served := map[string]bool{}
	for i, c := range state.PeerCertificates {
		served[fingerprint(c)] = true
		key, _ := keyDescription(c.PublicKey)
		role := "intermediate"
		if i == 0 {
			role = "leaf"
		}
		ep.Served = append(ep.Served, CertInfo{
			Role:     role,
			Subject:  shortName(c.Subject.CommonName, c.Subject.Organization, c.Subject.String()),
			Issuer:   shortName(c.Issuer.CommonName, c.Issuer.Organization, c.Issuer.String()),
			Key:      key,
			NotAfter: c.NotAfter.UTC(),
			SHA256:   fingerprint(c),
			Source:   []string{"sent by server"},
		})
	}

	res, err := buildChains(ck.store, t.Host, state.PeerCertificates, ck.aia, ck.now())
	if res != nil {
		ep.Notes = append(ep.Notes, res.Notes...)
	}
	if err != nil {
		ep.Verdict = Error
		ep.Error = err.Error()
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			top := state.PeerCertificates[len(state.PeerCertificates)-1]
			ep.Notes = append(ep.Notes, fmt.Sprintf(
				"the chain ends at %q, which is not in the %s root store. If that name is a firewall, proxy or antivirus product, your network is inspecting TLS and replacing the real chain; run from a network without inspection",
				shortName(top.Issuer.CommonName, top.Issuer.Organization, top.Issuer.String()), ck.store.Name))
		}
		return ep
	}
	for _, ch := range res.Chains {
		ep.Chains = append(ep.Chains, describeChain(ch, ck.store, served, res.Fetched))
	}
	ep.Verdict = assessChains(ep.Chains)
	if leaf := state.PeerCertificates[0]; leaf != nil {
		if key, isP256 := keyDescription(leaf.PublicKey); isP256 {
			ep.Notes = append(ep.Notes, "server's own key is "+key+" (not covered by the rule; Google recommends moving off P-256)")
		}
	}
	return ep
}

// summarize sets the host verdict. The default handshake decides it, because
// that is the certificate Chrome is served. A weak RSA chain on a
// dual-certificate server lifts a PASS to AT RISK. Unreachable IPv6 addresses
// are skipped when another address answered.
func (ck *checker) summarize(hr *HostResult) {
	anyOK := false
	for _, ep := range hr.Endpoints {
		if ep.Verdict != Error && ep.Verdict != Skipped {
			anyOK = true
		}
	}
	for i := range hr.Endpoints {
		ep := &hr.Endpoints[i]
		if ep.Verdict == Error && ep.dialFailed && anyOK && net.ParseIP(ep.IP).To4() == nil {
			ep.Verdict = Skipped
			ep.Notes = append(ep.Notes, "IPv6 address unreachable from this computer; skipped because another address answered")
		}
	}

	verdict := Skipped
	for _, ep := range hr.Endpoints {
		if ep.Profile == "default" && ep.Verdict != Skipped {
			verdict = worst(verdict, ep.Verdict)
		}
	}
	if verdict == Skipped {
		verdict = Error
	}
	for _, ep := range hr.Endpoints {
		if ep.Profile == "rsa-only" && (ep.Verdict == Fail || ep.Verdict == AtRisk) && verdict < AtRisk {
			verdict = AtRisk
			hr.Notes = append(hr.Notes, "the server's RSA certificate chain contains a P-256 CA key; clients that get the RSA certificate are affected")
		}
	}
	hr.Verdict = verdict

	switch verdict {
	case Pass:
		hr.Summary = "no chain Chrome can build contains a P-256 CA key"
	case AtRisk:
		hr.Summary = "some chains are clean and some contain a P-256 CA key; the result depends on which path the client builds"
	case Fail:
		hr.Summary = "every chain Chrome can build contains a P-256 CA key; replace the certificate before 15 March 2027"
	case Error:
		hr.Summary = "could not complete the check; see errors below (an error is never a pass)"
	}
}
