// Command p256audit checks whether a site's TLS certificate chains contain a
// CA key on the ECDSA P-256 curve, which Chrome stops trusting on
// 15 March 2027.
//
// It performs the TLS handshake itself, then builds every chain Chrome could
// build against the bundled Chrome Root Store (downloading missing
// intermediates like Chrome does), and inspects the parsed key of every CA
// certificate in those chains.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

var version = "dev"

const usageText = `p256audit - check TLS certificate chains for ECDSA P-256 CA keys
(Chrome stops trusting P-256 CA keys on 15 March 2027)

Usage:
  p256audit [options] target [target ...]
  p256audit [options] -f targets.txt

Targets: host, host:port, [ipv6]:port, an IP address, or an https:// URL.
Port defaults to 443.

Exit codes: 0 PASS, 1 AT RISK, 2 FAIL, 3 ERROR (worst across all targets),
            4 bad usage.

Options:
`

type options struct {
	roots       string
	timeout     time.Duration
	jsonOut     bool
	file        string
	concurrency int
	delay       time.Duration
	noAIA       bool
	noRSA       bool
	ipv4Only    bool
	verbose     bool
	showVersion bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var o options
	fs := flag.NewFlagSet("p256audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.roots, "roots", "chrome", "trust anchors to build chains against: chrome (bundled Chrome Root Store) or system (this computer's store)")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "timeout for each DNS lookup, connection and AIA download")
	fs.BoolVar(&o.jsonOut, "json", false, "print results as JSON")
	fs.StringVar(&o.file, "f", "", "read targets from a file, one per line (# starts a comment)")
	fs.IntVar(&o.concurrency, "concurrency", 4, "number of hosts checked at the same time")
	fs.DurationVar(&o.delay, "delay", 250*time.Millisecond, "pause between starting checks of different hosts")
	fs.BoolVar(&o.noAIA, "no-aia", false, "never download missing intermediates from AIA URLs")
	fs.BoolVar(&o.noRSA, "no-rsa-probe", false, "skip the extra TLS 1.2 RSA-only handshake")
	fs.BoolVar(&o.ipv4Only, "4", false, "check IPv4 addresses only")
	fs.BoolVar(&o.verbose, "v", false, "also show the chain exactly as the server sent it")
	fs.BoolVar(&o.showVersion, "version", false, "print version and bundled root store information")
	fs.Usage = func() {
		fmt.Fprint(stderr, usageText)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 4
	}

	if o.showVersion {
		fmt.Fprintf(stdout, "p256audit %s\n%s\n", version, strings.TrimSpace(chromeRootsVersion))
		return 0
	}

	inputs := fs.Args()
	if o.file != "" {
		fromFile, err := readTargetFile(o.file)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 4
		}
		inputs = append(inputs, fromFile...)
	}
	if len(inputs) == 0 {
		fs.Usage()
		return 4
	}
	var targets []Target
	for _, in := range inputs {
		t, err := parseTarget(in)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 4
		}
		targets = append(targets, t)
	}
	if o.concurrency < 1 {
		o.concurrency = 1
	}

	var store *Store
	var err error
	switch o.roots {
	case "chrome":
		store, err = loadChromeStore()
	case "system":
		store, err = loadSystemStore()
	default:
		fmt.Fprintf(stderr, "error: -roots must be chrome or system, not %q\n", o.roots)
		return 4
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 3
	}

	ck := &checker{
		store:    store,
		timeout:  o.timeout,
		ipv4Only: o.ipv4Only,
		rsaProbe: !o.noRSA,
		now:      time.Now,
	}
	if !o.noAIA {
		ck.aia = newAIAFetcher(o.timeout)
	}

	results := make([]HostResult, len(targets))
	sem := make(chan struct{}, o.concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		if i > 0 && o.delay > 0 {
			time.Sleep(o.delay)
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = ck.check(t)
		}(i, t)
	}
	wg.Wait()

	exit := Pass
	for _, r := range results {
		exit = worst(exit, r.Verdict)
	}

	if o.jsonOut {
		out := struct {
			Tool      string       `json:"tool"`
			Version   string       `json:"version"`
			RootStore string       `json:"root_store"`
			CheckedAt time.Time    `json:"checked_at"`
			Results   []HostResult `json:"results"`
		}{"p256audit", version, store.Name + ": " + store.Description, time.Now().UTC(), results}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 3
		}
	} else {
		printText(stdout, results, store, o.verbose)
	}
	return int(exit)
}

func readTargetFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}
