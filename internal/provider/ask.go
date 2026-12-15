package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/updates"
)

// Socket is where keybash-provider.socket listens. The gateway's group may
// connect; nobody else but root.
const Socket = "/run/keybash-provider/ask.sock"

const (
	// askTimeout bounds one request inside the helper; systemd stops it
	// after 15 seconds whatever it is doing (ADR 0025).
	askTimeout = 12 * time.Second
	// readTimeout bounds how long the helper waits for the request.
	readTimeout = 2 * time.Second
	// callTimeout bounds a whole request from the gateway's side.
	callTimeout = 20 * time.Second
)

// ErrUnavailable: the helper is not installed, refused the gateway, or
// ended without an answer.
var ErrUnavailable = errors.New("provider: the helper did not answer")

// Ask has the helper ask the provider r, and returns how that ended. An
// error means no answer came back: the helper could not be asked, or
// answered in another shape.
func Ask(ctx context.Context, socket string, r Request) (Answer, error) {
	if r.Check() != nil {
		return Answer{Status: Invalid}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return Answer{}, ErrUnavailable
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return Answer{}, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if WriteRequest(conn, r) != nil {
		return Answer{}, ErrUnavailable
	}
	if u, ok := conn.(*net.UnixConn); !ok || u.CloseWrite() != nil {
		return Answer{}, ErrUnavailable
	}
	return ReadAnswer(conn, r.Op)
}

// Activated is the listening socket systemd started the helper with, and
// only that: exactly one, passed to this process.
func Activated() (net.Listener, error) {
	return updates.ActivatedBy("keybash-provider.socket")
}

// Serve answers one waiting request and returns; systemd starts the helper
// again for the next. A request that fails its checks is answered Invalid
// and never asked.
func Serve(ctx context.Context, l net.Listener) error {
	return serve(ctx, l, &helper{dial: dialPublic})
}

func serve(ctx context.Context, l net.Listener, h *helper) error {
	if u, ok := l.(*net.UnixListener); ok {
		if err := u.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
	}
	conn, err := l.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(readTimeout)); err != nil {
		return err
	}
	req, err := ReadRequest(conn)
	answer := Answer{Status: Invalid}
	if err == nil {
		if err := conn.SetDeadline(time.Now().Add(askTimeout + 2*time.Second)); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		answer = h.ask(ctx, req)
	}
	return WriteAnswer(conn, answer)
}

// helper asks one checked request. Its fields are set here and, for tests,
// inside this package only: production always dials public addresses with
// the system's authorities.
type helper struct {
	// dial connects to host:port, judging every address the name resolves
	// to before connecting.
	dial func(ctx context.Context, host string, port int) (net.Conn, error)
	// roots verifies certificates; nil is the system's.
	roots *x509.CertPool
}

func (h *helper) ask(ctx context.Context, r Request) Answer {
	if r.Check() != nil {
		return Answer{Status: Invalid}
	}
	host, port, _ := Target(r.URL)
	var req *http.Request
	var err error
	switch r.Op {
	case Fetch:
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	case Exchange:
		req, err = exchangeRequest(ctx, r)
	}
	if err != nil {
		return Answer{Status: Invalid}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "keybash")
	resp, err := h.client(host, port).Do(req)
	if err != nil {
		return Answer{Status: connectStatus(err)}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxDocument+1))
	if err != nil {
		return Answer{Status: Unreachable}
	}
	if len(data) > MaxDocument {
		return Answer{Status: TooLarge}
	}
	if r.Op == Fetch {
		return fetched(resp.StatusCode, data)
	}
	return exchanged(resp.StatusCode, data)
}

// client reaches host:port alone, whatever an address says, over verified
// TLS, and follows no redirect: the answer to the one request decides. A
// redirect would otherwise carry a POST's body, secret included, wherever
// it points.
func (h *helper) client(host string, port int) *http.Client {
	want := net.JoinHostPort(host, strconv.Itoa(port))
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			if address != want {
				return nil, errNotPublic
			}
			return h.dial(ctx, host, port)
		},
		Proxy:                  nil,
		TLSClientConfig:        &tls.Config{ServerName: host, RootCAs: h.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       askTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// exchangeRequest is the token request for one code (RFC 6749 4.1.3, RFC
// 7636), proving the client the way r.Auth says, and only that way.
func exchangeRequest(ctx context.Context, r Request) (*http.Request, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {r.Code},
		"redirect_uri":  {r.Redirect},
		"code_verifier": {r.Verifier},
	}
	switch r.Auth {
	case Post:
		form.Set("client_id", r.ClientID)
		form.Set("client_secret", r.Secret)
	case Assertion:
		form.Set("client_id", r.ClientID)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", r.Secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r.Auth == Basic {
		// Each part form-encoded first, as RFC 6749 2.3.1 says.
		pair := url.QueryEscape(r.ClientID) + ":" + url.QueryEscape(r.Secret)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(pair)))
	}
	return req, nil
}

// fetched judges a fetch's answer: a JSON document, or how it failed.
func fetched(code int, data []byte) Answer {
	switch {
	case code == http.StatusOK:
		if len(data) == 0 || !json.Valid(data) || data[0] != '{' {
			return Answer{Status: Unreachable}
		}
		return Answer{Status: OK, Body: data}
	case code == http.StatusTooManyRequests || code >= 500:
		return Answer{Status: Busy}
	}
	return Answer{Status: Refused}
}

// exchanged judges a token answer: the ID token alone, or how it failed.
// The access token and anything else in the answer go nowhere.
func exchanged(code int, data []byte) Answer {
	var answer struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	parsed := json.Unmarshal(data, &answer) == nil
	switch {
	case code == http.StatusOK:
		if !parsed || answer.IDToken == "" || len(answer.IDToken) > MaxIDToken || !jwsForm.MatchString(answer.IDToken) {
			return Answer{Status: Unreachable}
		}
		return Answer{Status: OK, Body: []byte(answer.IDToken)}
	case code == http.StatusTooManyRequests || code >= 500:
		return Answer{Status: Busy}
	case parsed && (answer.Error == "invalid_client" || answer.Error == "unauthorized_client"), code == http.StatusUnauthorized:
		return Answer{Status: ClientRefused}
	case parsed && answer.Error == "invalid_grant":
		return Answer{Status: GrantRefused}
	}
	return Answer{Status: Refused}
}
