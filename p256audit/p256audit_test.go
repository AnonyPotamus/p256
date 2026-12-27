package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// ---- helpers ---------------------------------------------------------------

type issued struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serial int64 = 1

func newKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var k crypto.Signer
	var err error
	switch kind {
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		t.Fatalf("unknown key kind %s", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// makeCert issues a certificate for subjectKey, signed by parent (or self-signed
// when parent is nil).
func makeCert(t *testing.T, cn string, subjectKey crypto.Signer, parent *issued, isCA bool, dns ...string) *issued {
	t.Helper()
	serial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              dns,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	signerCert, signerKey := tmpl, subjectKey
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, subjectKey.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{cert: c, key: subjectKey}
}

func testStore(roots ...*issued) *Store {
	s := &Store{Name: "test", Description: "test roots", Roots: x509.NewCertPool(), anchors: map[string]bool{}, constraints: map[string]AnchorConstraint{}}
	for _, r := range roots {
		s.Roots.AddCert(r.cert)
		s.anchors[fingerprint(r.cert)] = true
	}
	return s
}

func verdictFor(t *testing.T, store *Store, served ...*issued) Verdict {
	t.Helper()
	var certs []*x509.Certificate
	servedSet := map[string]bool{}
	for _, s := range served {
		certs = append(certs, s.cert)
		servedSet[fingerprint(s.cert)] = true
	}
	res, err := buildChains(store, "example.test", certs, nil, time.Now())
	if err != nil {
		return Error
	}
	var infos []ChainInfo
	for _, ch := range res.Chains {
		infos = append(infos, describeChain(ch, store, servedSet, res.Fetched))
	}
	return assessChains(infos)
}

// ---- verdict rules ---------------------------------------------------------

func TestP256IntermediateFails(t *testing.T) {
	root := makeCert(t, "Root P384", newKey(t, "p384"), nil, true)
	inter := makeCert(t, "Inter P256", newKey(t, "p256"), root, true)
	leaf := makeCert(t, "leaf", newKey(t, "p256"), inter, false, "example.test")
	if v := verdictFor(t, testStore(root), leaf, inter); v != Fail {
		t.Fatalf("got %s, want FAIL", v)
	}
}

func TestP256RootFails(t *testing.T) {
	root := makeCert(t, "Root P256", newKey(t, "p256"), nil, true)
	inter := makeCert(t, "Inter P384", newKey(t, "p384"), root, true)
	leaf := makeCert(t, "leaf", newKey(t, "p384"), inter, false, "example.test")
	if v := verdictFor(t, testStore(root), leaf, inter); v != Fail {
		t.Fatalf("got %s, want FAIL (P-256 anchor key)", v)
	}
}

func TestCleanChainsPass(t *testing.T) {
	for _, kinds := range [][2]string{{"p384", "p384"}, {"rsa", "rsa"}, {"rsa", "p384"}} {
		root := makeCert(t, "Root", newKey(t, kinds[0]), nil, true)
		inter := makeCert(t, "Inter", newKey(t, kinds[1]), root, true)
		// A P-256 leaf key is allowed: the rule only covers CA keys.
		leaf := makeCert(t, "leaf", newKey(t, "p256"), inter, false, "example.test")
		if v := verdictFor(t, testStore(root), leaf, inter); v != Pass {
			t.Fatalf("%v: got %s, want PASS", kinds, v)
		}
	}
}

func TestCrossSignedMixedIsAtRisk(t *testing.T) {
	rootGood := makeCert(t, "Root Good P384", newKey(t, "p384"), nil, true)
	rootWeak := makeCert(t, "Root Weak P256", newKey(t, "p256"), nil, true)
	interKey := newKey(t, "p384")
	interA := makeCert(t, "Inter", interKey, rootGood, true)
	interB := makeCert(t, "Inter", interKey, rootWeak, true) // same subject+key, cross-signed
	leaf := makeCert(t, "leaf", newKey(t, "p256"), interA, false, "example.test")
	if v := verdictFor(t, testStore(rootGood, rootWeak), leaf, interA, interB); v != AtRisk {
		t.Fatalf("got %s, want AT RISK", v)
	}
}

func TestUntrustedChainIsError(t *testing.T) {
	root := makeCert(t, "Root", newKey(t, "p384"), nil, true)
	other := makeCert(t, "Other Root", newKey(t, "p384"), nil, true)
	leaf := makeCert(t, "leaf", newKey(t, "p256"), root, false, "example.test")
	if v := verdictFor(t, testStore(other), leaf); v != Error {
		t.Fatalf("got %s, want ERROR", v)
	}
}

func TestKeyDescription(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		key  crypto.Signer
		want string
		p256 bool
	}{
		{newKey(t, "p256"), "ECDSA P-256", true},
		{newKey(t, "p384"), "ECDSA P-384", false},
		{newKey(t, "rsa"), "RSA 2048", false},
		{edPriv, "Ed25519", false},
	}
	for _, c := range cases {
		got, isP256 := keyDescription(c.key.Public())
		if got != c.want || isP256 != c.p256 {
			t.Errorf("got %q,%v want %q,%v", got, isP256, c.want, c.p256)
		}
	}
}

// ---- inputs and safety -----------------------------------------------------

func TestParseTarget(t *testing.T) {
	ok := map[string][2]string{
		"gmail.com":                {"gmail.com", "443"},
		"Gmail.COM.":               {"gmail.com", "443"},
		"example.com:8443":         {"example.com", "8443"},
		"https://example.com/path": {"example.com", "443"},
		"https://example.com:9443": {"example.com", "9443"},
		"192.0.2.1":                {"192.0.2.1", "443"},
		"2001:db8::1":              {"2001:db8::1", "443"},
		"[2001:db8::1]:8443":       {"2001:db8::1", "8443"},
	}
	for in, want := range ok {
		got, err := parseTarget(in)
		if err != nil || got.Host != want[0] || got.Port != want[1] {
			t.Errorf("parseTarget(%q) = %+v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "example.com:0", "example.com:99999", "a:b:c"} {
		if _, err := parseTarget(bad); err == nil {
			t.Errorf("parseTarget(%q) should fail", bad)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fc00::1", "0.0.0.0"} {
		if isPublicIP(net.ParseIP(s)) {
			t.Errorf("%s should not be public", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "142.250.1.1", "2001:4860:4860::8888"} {
		if !isPublicIP(net.ParseIP(s)) {
			t.Errorf("%s should be public", s)
		}
	}
}

func TestParsePKCS7Bundle(t *testing.T) {
	root := makeCert(t, "Root", newKey(t, "p384"), nil, true)
	inter := makeCert(t, "Inter", newKey(t, "p384"), root, true)
	certsField, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true,
		Bytes: append(append([]byte{}, inter.cert.Raw...), root.cert.Raw...)})
	if err != nil {
		t.Fatal(err)
	}
	emptySet, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true})
	dataCI, _ := asn1.Marshal(struct{ OID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}})
	version, _ := asn1.Marshal(1)
	sdBody := bytes.Join([][]byte{version, emptySet, dataCI, certsField, emptySet}, nil)
	sd, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: sdBody})
	// Build ContentInfo by hand: encoding/asn1 drops the explicit [0] wrapper
	// when given pre-encoded FullBytes.
	oid, _ := asn1.Marshal(oidSignedData)
	wrapped, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd})
	p7, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(oid, wrapped...)})
	if err != nil {
		t.Fatal(err)
	}
	certs, err := parseCertBundle(p7)
	if err != nil || len(certs) != 2 {
		t.Fatalf("got %d certs, err %v; want 2", len(certs), err)
	}
}

// ---- end to end against a local TLS server ---------------------------------

func startServer(t *testing.T, chain ...*issued) string {
	t.Helper()
	cert := tls.Certificate{PrivateKey: chain[0].key}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.cert.Raw)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestEndToEndFail(t *testing.T) {
	root := makeCert(t, "Root P384", newKey(t, "p384"), nil, true)
	inter := makeCert(t, "Inter P256", newKey(t, "p256"), root, true)
	leaf := makeCert(t, "leaf", newKey(t, "p256"), inter, false)
	addr := startServer(t, leaf, inter)

	tgt, _ := parseTarget(addr)
	ck := &checker{store: testStore(root), timeout: 5 * time.Second, now: time.Now}
	hr := ck.check(tgt)
	if hr.Verdict != Fail {
		t.Fatalf("got %s (%s), want FAIL; endpoints: %+v", hr.Verdict, hr.Summary, hr.Endpoints)
	}
	if _, err := json.Marshal(hr); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	printText(&out, []HostResult{hr}, ck.store, true)
	if !strings.Contains(out.String(), "<-- P-256 CA KEY") || !strings.Contains(out.String(), "FAIL") {
		t.Fatalf("report missing expected markers:\n%s", out.String())
	}
}

func TestEndToEndPass(t *testing.T) {
	root := makeCert(t, "Root P384", newKey(t, "p384"), nil, true)
	inter := makeCert(t, "Inter P384", newKey(t, "p384"), root, true)
	leaf := makeCert(t, "leaf", newKey(t, "p256"), inter, false)
	addr := startServer(t, leaf, inter)
	tgt, _ := parseTarget(addr)
	ck := &checker{store: testStore(root), timeout: 5 * time.Second, now: time.Now}
	if hr := ck.check(tgt); hr.Verdict != Pass {
		t.Fatalf("got %s (%s), want PASS", hr.Verdict, hr.Summary)
	}
}

func TestAIARefusesPrivateAddressAndErrors(t *testing.T) {
	root := makeCert(t, "Root", newKey(t, "p384"), nil, true)
	interKey := newKey(t, "p384")
	inter := makeCert(t, "Inter", interKey, root, true)
	// Leaf points its AIA at a loopback address; the server omits the intermediate.
	serial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{"http://127.0.0.1:9/inter.der"},
	}
	leafKey := newKey(t, "p256")
	der, err := x509.CreateCertificate(rand.Reader, tmpl, inter.cert, leafKey.Public(), interKey)
	if err != nil {
		t.Fatal(err)
	}
	lc, _ := x509.ParseCertificate(der)
	addr := startServer(t, &issued{cert: lc, key: leafKey})

	tgt, _ := parseTarget(addr)
	ck := &checker{store: testStore(root), aia: newAIAFetcher(2 * time.Second), timeout: 5 * time.Second, now: time.Now}
	hr := ck.check(tgt)
	if hr.Verdict != Error {
		t.Fatalf("got %s, want ERROR", hr.Verdict)
	}
	found := false
	for _, ep := range hr.Endpoints {
		for _, n := range ep.Notes {
			if strings.Contains(n, "non-public address") {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("expected AIA fetch to be refused for a private address; endpoints: %+v", hr.Endpoints)
	}
}

func TestBundledChromeStoreLoads(t *testing.T) {
	s, err := loadChromeStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.anchors) < 50 {
		t.Fatalf("only %d anchors in bundled store", len(s.anchors))
	}
}
