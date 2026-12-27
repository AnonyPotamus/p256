package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Verdict is the outcome for an endpoint or host. Higher values are worse;
// the numeric value is also the process exit code.
type Verdict int

const (
	Pass    Verdict = 0
	AtRisk  Verdict = 1
	Fail    Verdict = 2
	Error   Verdict = 3
	Skipped Verdict = -1 // endpoint not counted (e.g. no RSA certificate, no IPv6 route)
)

func (v Verdict) String() string {
	switch v {
	case Pass:
		return "PASS"
	case AtRisk:
		return "AT RISK"
	case Fail:
		return "FAIL"
	case Error:
		return "ERROR"
	case Skipped:
		return "SKIPPED"
	}
	return "UNKNOWN"
}

func (v Verdict) MarshalJSON() ([]byte, error) { return json.Marshal(v.String()) }

func worst(a, b Verdict) Verdict {
	if a > b {
		return a
	}
	return b
}

// CertInfo describes one certificate in a chain.
type CertInfo struct {
	Role     string    `json:"role"` // leaf, intermediate, anchor
	Subject  string    `json:"subject"`
	Issuer   string    `json:"issuer"`
	Key      string    `json:"key"`
	P256CA   bool      `json:"p256_ca_key"`
	NotAfter time.Time `json:"not_after"`
	SHA256   string    `json:"sha256"`
	Source   []string  `json:"source"`
}

// ChainInfo is one complete chain from leaf to trust anchor.
type ChainInfo struct {
	Certs     []CertInfo `json:"certificates"`
	HasP256CA bool       `json:"has_p256_ca_key"`
	Notes     []string   `json:"notes,omitempty"`
}

// keyDescription returns a readable key type and whether it is ECDSA P-256.
// The curve comes from the parsed key, never from tool text output.
func keyDescription(pub any) (string, bool) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		return "ECDSA " + name, name == "P-256"
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen()), false
	case ed25519.PublicKey:
		return "Ed25519", false
	default:
		return fmt.Sprintf("other (%T)", pub), false
	}
}

// describeChain turns a verified chain into ChainInfo. Every certificate after
// the leaf is a CA in a verified chain, so CA status comes from the chain's
// structure rather than from any single extension.
func describeChain(chain []*x509.Certificate, store *Store, served, fetched map[string]bool) ChainInfo {
	var ci ChainInfo
	for i, c := range chain {
		key, isP256 := keyDescription(c.PublicKey)
		role := "intermediate"
		switch {
		case i == 0:
			role = "leaf"
		case i == len(chain)-1:
			role = "anchor"
		}
		fp := fingerprint(c)
		var src []string
		if served[fp] {
			src = append(src, "sent by server")
		}
		if fetched[fp] {
			src = append(src, "downloaded via AIA")
		}
		if i == len(chain)-1 {
			if store.Name == "chrome" {
				src = append(src, "Chrome Root Store")
			} else {
				src = append(src, "system trust store")
			}
		}
		info := CertInfo{
			Role:     role,
			Subject:  shortName(c.Subject.CommonName, c.Subject.Organization, c.Subject.String()),
			Issuer:   shortName(c.Issuer.CommonName, c.Issuer.Organization, c.Issuer.String()),
			Key:      key,
			P256CA:   i > 0 && isP256,
			NotAfter: c.NotAfter.UTC(),
			SHA256:   fp,
			Source:   src,
		}
		if info.P256CA {
			ci.HasP256CA = true
		}
		ci.Certs = append(ci.Certs, info)
	}
	anchor := chain[len(chain)-1]
	if con, ok := store.constraints[fingerprint(anchor)]; ok {
		ci.Notes = append(ci.Notes, fmt.Sprintf(
			"anchor is constrained in the Chrome Root Store: from Chrome %s, certificates with SCTs after %s are not trusted under it",
			con.FromChrome, con.SCTNotAfter.Format("2006-01-02")))
	}
	return ci
}

func shortName(cn string, org []string, full string) string {
	switch {
	case cn != "" && len(org) > 0:
		return fmt.Sprintf("%s (%s)", cn, strings.Join(org, ", "))
	case cn != "":
		return cn
	case len(org) > 0:
		return strings.Join(org, ", ")
	}
	return full
}

// assessChains applies the rule: a chain fails if any CA certificate in it
// (intermediate or anchor) has an ECDSA P-256 key.
//
//	no chains            -> ERROR
//	no chain has P-256   -> PASS
//	every chain has it   -> FAIL
//	some do, some don't  -> AT RISK (depends on which path Chrome picks)
func assessChains(chains []ChainInfo) Verdict {
	if len(chains) == 0 {
		return Error
	}
	weak := 0
	for _, c := range chains {
		if c.HasP256CA {
			weak++
		}
	}
	switch {
	case weak == 0:
		return Pass
	case weak == len(chains):
		return Fail
	default:
		return AtRisk
	}
}
