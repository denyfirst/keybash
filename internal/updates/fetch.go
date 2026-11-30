package updates

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/keybash/internal/sshsig"
)

// Where the latest release's files are. GitHub answers with a redirect to
// the release's own address, then to its file store.
const latestBase = "https://github.com/denyfirst/keybash/releases/latest/download/"

const (
	fetchTimeout = 20 * time.Second
	maxRedirects = 5
	userAgent    = "keybash"
)

// allowedHosts are the only hosts a fetch may be redirected to.
var allowedHosts = map[string]bool{
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
}

// pinned is the release's own address that "latest" redirects to. The
// signature is fetched from there, so a release published between the two
// requests cannot pair one release's list with another's signature.
var pinned = regexp.MustCompile(`^/denyfirst/keybash/releases/download/(v\d{1,4}\.\d{1,4}\.\d{1,4})/SHA256SUMS$`)

// Fetcher fetches the latest release's list and signature. It runs in the
// checker, never in the gateway.
type Fetcher struct {
	// Client is used for every request. Nil builds one that connects only to
	// public addresses on port 443 (Public), with the system's roots.
	Client *http.Client
	// Roots judges the certificates for a nil Client. Nil: the system's.
	Roots *x509.CertPool
	// Base is where "latest" is. Empty: GitHub's; tests point it elsewhere.
	Base string
}

// Fetch returns both files with Fetched, or how it failed. It checks no
// signature: the gateway does.
func (f *Fetcher) Fetch(ctx context.Context) (Status, []byte, []byte) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	client := f.Client
	if client == nil {
		client = f.client()
	}
	base := f.Base
	if base == "" {
		base = latestBase
	}
	sums, last, status := get(ctx, client, base+"SHA256SUMS", MaxSums)
	if status != Fetched {
		return status, nil, nil
	}
	sigURL := base + "SHA256SUMS.sig"
	if tag, origin, ok := pinnedRelease(last); ok {
		sigURL = origin + "/denyfirst/keybash/releases/download/" + tag + "/SHA256SUMS.sig"
	}
	sig, _, status := get(ctx, client, sigURL, sshsig.MaxArmored)
	if status == NoRelease {
		// The list was there and its signature is not: not a release.
		status = Unreachable
	}
	if status != Fetched {
		return status, nil, nil
	}
	return Fetched, sums, sig
}

func (f *Fetcher) client() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: publicOnly}
	return &http.Client{
		Timeout:       fetchTimeout,
		CheckRedirect: checkRedirect,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{RootCAs: f.Roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConnsPerHost: 1,
			IdleConnTimeout:     5 * time.Second,
			ForceAttemptHTTP2:   true,
		},
	}
}

// checkRedirect follows GitHub's redirects and nothing else: HTTPS, to a
// host on the list, a few times at most.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects || !allowedURL(req.URL) {
		return errRedirect
	}
	return nil
}

var errRedirect = errors.New("updates: a redirect off GitHub")

func allowedURL(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && allowedHosts[strings.ToLower(u.Hostname())] &&
		(u.Port() == "" || u.Port() == "443")
}

// errNotPublic refuses a connection before it is made.
var errNotPublic = errors.New("updates: not a public address on port 443")

// publicOnly runs after the name is resolved and before each connection, so
// it judges the address really dialled, whatever DNS said.
func publicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || ap.Port() != 443 || !Public(ap.Addr()) {
		return errNotPublic
	}
	return nil
}

// reserved are ranges no public server is in, beyond what netip names.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // this network
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space (carrier NAT)
	netip.MustParsePrefix("192.0.0.0/24"),    // protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, and broadcast
	netip.MustParsePrefix("100::/64"),        // discard
	netip.MustParsePrefix("2001::/32"),       // Teredo, which carries an IPv4 address
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4, which carries an IPv4 address
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local NAT64
	netip.MustParsePrefix("fec0::/10"),       // site-local, deprecated
}

// nat64 is the well-known NAT64 prefix. An address in it is judged by the
// IPv4 address it carries, so an IPv6-only host can still reach GitHub and
// nothing private.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Public reports whether a is a global unicast address that is not private,
// loopback, link-local, shared, reserved or documentation space.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is6() && nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if !a.IsValid() || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// get reads one file, refusing anything over limit rather than cutting it: a
// cut list would fail the signature and read as tampering. It returns the
// last request made, after redirects.
func get(ctx context.Context, client *http.Client, raw string, limit int) ([]byte, *http.Request, Status) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, nil, Unreachable
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) {
			return nil, nil, NoName
		}
		return nil, nil, Unreachable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, nil, NoRelease
	default:
		return nil, nil, Unreachable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, nil, Unreachable
	}
	if len(body) > limit {
		return nil, nil, TooLarge
	}
	if len(body) == 0 {
		return nil, nil, Unreachable
	}
	return body, resp.Request, Fetched
}

// pinnedRelease finds, among the addresses a request went through, the
// release's own address on the first request's host, and returns its tag
// and that origin.
func pinnedRelease(last *http.Request) (string, string, bool) {
	var chain []*url.URL
	for req := last; req != nil; {
		chain = append(chain, req.URL)
		if req.Response == nil {
			break
		}
		req = req.Response.Request
	}
	if len(chain) < 2 {
		return "", "", false
	}
	first := chain[len(chain)-1]
	for _, u := range chain[:len(chain)-1] {
		if u.Scheme != first.Scheme || u.Host != first.Host || u.RawQuery != "" {
			continue
		}
		if m := pinned.FindStringSubmatch(u.EscapedPath()); m != nil {
			return m[1], first.Scheme + "://" + first.Host, true
		}
	}
	return "", "", false
}
