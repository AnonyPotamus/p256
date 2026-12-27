# p256audit

Checks whether a website's TLS certificate chains contain a CA key on the
ECDSA **P-256** curve.

Chrome has announced that from **15 March 2027** it will stop trusting
Certification Authority keys that use ECDSA P-256 (secp256r1), and will show a
full-page warning on sites whose certificates chain to one.
Announcement: https://blog.google/security/keeping-https-connections-safe-in-chrome/

`p256audit` is a single program with no dependencies. It runs on Windows,
macOS and Linux and does not need OpenSSL.

## Usage

```
p256audit gmail.com
p256audit example.com:8443 https://intranet.example.com/login
p256audit -f hosts.txt -json > report.json
```

Targets can be `host`, `host:port`, `[ipv6]:port`, an IP address, or an
`https://` URL. The port defaults to 443. In a `-f` file, put one target per
line; `#` starts a comment.

| Option | Meaning |
|---|---|
| `-roots chrome` | Build chains against the bundled Chrome Root Store (default) |
| `-roots system` | Use this computer's trusted roots instead (for private CAs) |
| `-json` | Machine-readable output |
| `-v` | Also show the chain exactly as the server sent it |
| `-4` | IPv4 addresses only |
| `-no-rsa-probe` | Skip the extra RSA-only handshake |
| `-no-aia` | Never download missing intermediates |
| `-timeout 10s` | Per-step timeout |
| `-concurrency 4`, `-delay 250ms` | How fast multiple hosts are checked |
| `-version` | Program version and bundled root store version |

## Verdicts and exit codes

| Verdict | Exit | Meaning |
|---|---|---|
| PASS | 0 | No chain Chrome can build contains a P-256 CA key |
| AT RISK | 1 | Some chains are clean and some are not; the outcome depends on which path the client builds |
| FAIL | 2 | Every chain contains a P-256 CA key: replace the certificate before 15 March 2027 |
| ERROR | 3 | The check could not be completed. An error is never reported as a pass |
| (usage) | 4 | Bad arguments |

With several targets, the exit code is the worst verdict across all of them,
so the tool can be used in CI or a scheduled job.

## How it works

1. Resolves every IPv4 and IPv6 address of the host. CDNs and load balancers
   can serve different chains from different addresses.
2. Performs the TLS handshake with each address twice:
   - **default**: offers ECDSA and RSA like a browser, so the server returns
     the certificate Chrome would most likely get. This decides the verdict.
   - **rsa-only**: TLS 1.2 with RSA key exchange only, which makes servers
     holding both an ECDSA and an RSA certificate reveal the RSA chain. If that
     chain is weak, a PASS becomes AT RISK.
3. Builds **every** chain from the server's certificate to a trust anchor in
   the bundled Chrome Root Store, not just the chain the server sent. If the
   server sent an incomplete chain, missing intermediates are downloaded from
   the certificate's AIA "CA Issuers" URL, as Chrome does.
4. Reads the public key of every CA certificate in each chain (intermediates
   and the trust anchor) from the parsed certificate. A chain is weak if any of
   them is ECDSA P-256. The server's own (leaf) key is not covered by the rule;
   if it is P-256 the report notes it, because Google recommends moving off it.

Identical results from different addresses are grouped in the report.

## What it cannot promise

- Google has not published Chrome's implementation. When more than one valid
  chain exists, the tool cannot know for certain which one Chrome will use;
  that case is reported as AT RISK rather than guessed.
- Certificate revocation and Certificate Transparency are not checked; they
  do not affect this question.
- If a corporate proxy, firewall or antivirus inspects TLS, it replaces the
  site's real chain. The tool reports ERROR and names the certificate that
  replaced it. Run the check from a network without inspection.
- Some Chrome Root Store anchors carry date constraints from a future Chrome
  version. They are treated as trusted and the report notes the constraint.
- HTTPS-style TLS only (any port). STARTTLS services such as SMTP are not
  supported.

## Safety

- Read-only. It changes nothing on the computer running it, needs no admin
  rights and never touches private keys.
- Against servers it completes a TLS handshake and disconnects. No HTTP
  request is sent, about two handshakes are made per address, and hosts are
  checked a few at a time with a pause in between. Only check hosts you own or
  are authorised to test.
- AIA downloads are restricted: http/https URLs only, public IP addresses only
  (no loopback, private, link-local or carrier-grade NAT ranges), no
  redirects, at most 64 KB, short timeouts, and no proxy. This stops a crafted
  certificate from using the tool to reach your internal network.
- Only the Go standard library is used.

## Building

Prebuilt binaries need nothing installed. To build from source, install Go
1.22 or later:

```
go test ./...
go build -trimpath -ldflags "-s -w" -o p256audit .
```

Cross-compiling, for example a Windows build from macOS or Linux:

```
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o p256audit-windows-amd64.exe .
```

### Unsigned binaries

The binaries are not code-signed. On macOS, a downloaded copy is blocked the
first time: right-click it and choose Open, or run
`xattr -d com.apple.quarantine p256audit-darwin-arm64`. On Windows,
SmartScreen may show "Windows protected your PC": choose More info, then Run
anyway. Verify downloads against `SHA256SUMS`.

## Updating the Chrome Root Store

The trust anchors are embedded from `roots/chrome_roots.pem`, generated from
the Chrome Root Store files in the Chromium source tree
(`net/data/ssl/chrome_root_store/`). To refresh them and rebuild:

```
go run ./tools/updateroots
go test ./...
```

`roots/VERSION` records the root store version and the date it was generated.
Refresh it before relying on results, as Chrome updates its root store
regularly.
