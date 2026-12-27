// Command updateroots regenerates roots/chrome_roots.pem from the Chrome Root
// Store files published in the Chromium source tree.
//
// Usage (from the repository root):
//
//	go run ./tools/updateroots
//	go run ./tools/updateroots -textproto root_store.textproto -certs root_store.certs
//
// Only TLS trust anchors are kept: every "trust_anchors" entry, plus any
// "additional_certs" entry marked "tls_trust_anchor: true". Other additional
// certificates (for example EU trust list entries) are not TLS anchors and are
// skipped.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const chromiumBase = "https://raw.githubusercontent.com/chromium/chromium/main/net/data/ssl/chrome_root_store/"

var (
	blockRe      = regexp.MustCompile(`(?ms)^(trust_anchors|additional_certs) \{(.*?)^\}`)
	shaRe        = regexp.MustCompile(`sha256_hex:\s*"([0-9a-f]{64})"`)
	constraintRe = regexp.MustCompile(`(?s)constraints:\s*\{(.*?)\}`)
	sctRe        = regexp.MustCompile(`sct_not_after_sec:\s*(\d+)`)
	minVerRe     = regexp.MustCompile(`min_version:\s*"([^"]+)"`)
	versionRe    = regexp.MustCompile(`(?m)^version_major:\s*(\d+)`)
)

type anchor struct {
	sha         string
	sctNotAfter string
	fromChrome  string
}

func main() {
	textprotoPath := flag.String("textproto", "", "local root_store.textproto (default: download from Chromium)")
	certsPath := flag.String("certs", "", "local root_store.certs (default: download from Chromium)")
	additionalPath := flag.String("additional", "", "local additional.certs (default: download from Chromium)")
	outDir := flag.String("out", "roots", "output directory")
	flag.Parse()

	textproto, src1, err := load(*textprotoPath, "root_store.textproto")
	if err != nil {
		fail(err)
	}
	certsFile, src2, err := load(*certsPath, "root_store.certs")
	if err != nil {
		fail(err)
	}
	additionalFile, _, err := load(*additionalPath, "additional.certs")
	if err != nil {
		fail(err)
	}

	byHash := map[string]*x509.Certificate{}
	// Join with a newline: the files may not end with one, which would glue the
	// last END line of the first file to the start of the second.
	rest := bytes.Join([][]byte{certsFile, additionalFile}, []byte("\n"))
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			fail(fmt.Errorf("parsing certificate in root_store.certs: %w", err))
		}
		sum := sha256.Sum256(block.Bytes)
		byHash[hex.EncodeToString(sum[:])] = cert
	}

	var anchors []anchor
	for _, m := range blockRe.FindAllStringSubmatch(string(textproto), -1) {
		kind, body := m[1], m[2]
		if kind == "additional_certs" && !strings.Contains(body, "tls_trust_anchor: true") {
			continue
		}
		sm := shaRe.FindStringSubmatch(body)
		if sm == nil {
			fail(fmt.Errorf("entry without sha256_hex:\n%s", body))
		}
		a := anchor{sha: sm[1]}
		for _, c := range constraintRe.FindAllStringSubmatch(body, -1) {
			if s := sctRe.FindStringSubmatch(c[1]); s != nil {
				a.sctNotAfter = s[1]
				if v := minVerRe.FindStringSubmatch(c[1]); v != nil {
					a.fromChrome = v[1]
				}
			}
		}
		anchors = append(anchors, a)
	}

	var out bytes.Buffer
	missing := 0
	for _, a := range anchors {
		cert, ok := byHash[a.sha]
		if !ok {
			fmt.Fprintf(os.Stderr, "warning: no certificate for anchor %s\n", a.sha)
			missing++
			continue
		}
		headers := map[string]string{"SHA256": a.sha, "Subject": cert.Subject.String()}
		if a.sctNotAfter != "" {
			headers["SCT-Not-After"] = a.sctNotAfter
			if a.fromChrome != "" {
				headers["Constraint-From-Chrome"] = a.fromChrome
			}
		}
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Headers: headers, Bytes: cert.Raw}); err != nil {
			fail(err)
		}
	}
	if missing > 0 {
		fail(fmt.Errorf("%d anchors had no matching certificate; refusing to write a partial store", missing))
	}

	version := "unknown"
	if v := versionRe.FindSubmatch(textproto); v != nil {
		version = string(v[1])
	}
	info := fmt.Sprintf("Chrome Root Store version_major %s, %d TLS trust anchors, generated %s from %s",
		version, len(anchors), time.Now().UTC().Format("2006-01-02"), describe(src1, src2))

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fail(err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "chrome_roots.pem"), out.Bytes(), 0o644); err != nil {
		fail(err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "VERSION"), []byte(info+"\n"), 0o644); err != nil {
		fail(err)
	}
	fmt.Println(info)
}

func load(path, name string) ([]byte, string, error) {
	if path != "" {
		b, err := os.ReadFile(path)
		return b, "local files", err
	}
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(chromiumBase + name)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("downloading %s: HTTP %d", name, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	return b, "chromium/chromium main", err
}

func describe(a, b string) string {
	if a == b {
		return a
	}
	return a + " + " + b
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "updateroots:", err)
	os.Exit(1)
}
