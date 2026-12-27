package main

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
	"time"
)

//go:embed roots/chrome_roots.pem
var chromeRootsPEM []byte

//go:embed roots/VERSION
var chromeRootsVersion string

// AnchorConstraint records a Chrome Root Store constraint on a trust anchor:
// from the given Chrome version on, certificates whose SCTs are later than
// NotAfter are no longer trusted under that anchor.
type AnchorConstraint struct {
	SCTNotAfter time.Time
	FromChrome  string
}

// Store is the set of trust anchors chains are built against.
type Store struct {
	Name        string
	Description string
	Roots       *x509.CertPool
	anchors     map[string]bool // SHA-256 of anchor DER
	constraints map[string]AnchorConstraint
}

func loadChromeStore() (*Store, error) {
	s := &Store{
		Name:        "chrome",
		Description: strings.TrimSpace(chromeRootsVersion),
		Roots:       x509.NewCertPool(),
		anchors:     map[string]bool{},
		constraints: map[string]AnchorConstraint{},
	}
	rest := chromeRootsPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("bundled Chrome root store is corrupt: %w", err)
		}
		fp := fingerprint(cert)
		s.Roots.AddCert(cert)
		s.anchors[fp] = true
		if v := block.Headers["SCT-Not-After"]; v != "" {
			secs, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("bundled Chrome root store has a bad SCT-Not-After value %q", v)
			}
			s.constraints[fp] = AnchorConstraint{
				SCTNotAfter: time.Unix(secs, 0).UTC(),
				FromChrome:  block.Headers["Constraint-From-Chrome"],
			}
		}
	}
	if len(s.anchors) == 0 {
		return nil, fmt.Errorf("bundled Chrome root store is empty")
	}
	return s, nil
}

func loadSystemStore() (*Store, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("cannot load this computer's trusted roots: %w", err)
	}
	return &Store{
		Name:        "system",
		Description: "this computer's trusted root certificates",
		Roots:       pool,
	}, nil
}

// isAnchor reports whether c is one of the bundled Chrome trust anchors.
func (s *Store) isAnchor(c *x509.Certificate) bool {
	if s.anchors == nil {
		return false
	}
	return s.anchors[fingerprint(c)]
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}
