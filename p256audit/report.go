package main

import (
	"fmt"
	"io"
	"strings"
)

// printText writes the human-readable report. Endpoints that returned the
// same chains are grouped so a host behind many addresses stays readable.
func printText(w io.Writer, results []HostResult, store *Store, verbose bool) {
	fmt.Fprintf(w, "Root store: %s (%s)\n", store.Name, store.Description)

	for _, hr := range results {
		fmt.Fprintf(w, "\n%s\n", strings.Repeat("=", 72))
		fmt.Fprintf(w, "%s  ->  %s\n", hr.Target, hr.Verdict)
		fmt.Fprintf(w, "  %s\n", hr.Summary)
		for _, n := range hr.Notes {
			fmt.Fprintf(w, "  NOTE: %s\n", n)
		}

		for _, g := range groupEndpoints(hr.Endpoints) {
			ep := g.first
			fmt.Fprintf(w, "\n  [%s handshake", ep.Profile)
			if ep.TLSVersion != "" {
				fmt.Fprintf(w, ", %s", ep.TLSVersion)
			}
			fmt.Fprintf(w, "] %s\n", strings.Join(g.ips, ", "))
			fmt.Fprintf(w, "  Result: %s\n", ep.Verdict)
			if ep.Error != "" {
				fmt.Fprintf(w, "  ERROR: %s\n", ep.Error)
			}
			for _, n := range ep.Notes {
				fmt.Fprintf(w, "  NOTE: %s\n", n)
			}
			for i, ch := range ep.Chains {
				mark := "clean"
				if ch.HasP256CA {
					mark = "contains P-256 CA key"
				}
				fmt.Fprintf(w, "    Chain %d of %d (%s):\n", i+1, len(ep.Chains), mark)
				for _, c := range ch.Certs {
					printCert(w, c, true)
				}
				for _, n := range ch.Notes {
					fmt.Fprintf(w, "      note: %s\n", n)
				}
			}
			if (verbose || ep.Verdict == Error) && len(ep.Served) > 0 {
				fmt.Fprintf(w, "    As sent by the server:\n")
				for _, c := range ep.Served {
					printCert(w, c, false)
				}
			}
		}
	}

	if len(results) > 1 {
		fmt.Fprintf(w, "\n%s\nSummary\n", strings.Repeat("=", 72))
		for _, hr := range results {
			fmt.Fprintf(w, "  %-8s %s\n", hr.Verdict, hr.Target)
		}
	}
	fmt.Fprintln(w)
}

func printCert(w io.Writer, c CertInfo, showSource bool) {
	flag := ""
	if c.P256CA {
		flag = "   <-- P-256 CA KEY"
	}
	fmt.Fprintf(w, "      %-12s %s\n", c.Role, c.Subject)
	line := fmt.Sprintf("      %-12s key %s, expires %s", "", c.Key, c.NotAfter.Format("2006-01-02"))
	if showSource && len(c.Source) > 0 {
		line += ", " + strings.Join(c.Source, " + ")
	}
	fmt.Fprintf(w, "%s%s\n", line, flag)
}

type endpointGroup struct {
	first Endpoint
	ips   []string
}

func groupEndpoints(eps []Endpoint) []endpointGroup {
	var groups []endpointGroup
	index := map[string]int{}
	for _, ep := range eps {
		key := groupKey(ep)
		if i, ok := index[key]; ok {
			groups[i].ips = append(groups[i].ips, ep.IP)
			continue
		}
		index[key] = len(groups)
		groups = append(groups, endpointGroup{first: ep, ips: []string{ep.IP}})
	}
	return groups
}

func groupKey(ep Endpoint) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%s|%d|%s|%s|", ep.Profile, ep.TLSVersion, ep.Error, ep.Verdict, strings.Join(ep.Notes, ";"), "")
	for _, ch := range ep.Chains {
		for _, c := range ch.Certs {
			b.WriteString(c.SHA256[:16])
			b.WriteString(",")
		}
		b.WriteString("/")
	}
	for _, c := range ep.Served {
		b.WriteString(c.SHA256[:16])
	}
	return b.String()
}
