package identity

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/denyfirst/keybash/internal/sessionlimits"
)

func capacityOwner(t *testing.T, l *Lab, store *Store, name, record string) (*custodyClient, string) {
	t.Helper()
	if _, e := store.CreateAccount(name, alicePassword); e != nil {
		t.Fatal("capacity account fixture failed")
	}
	enrollFixture(t, store, name, time.Now())
	account, err := store.lookup(name)
	if err != nil {
		t.Fatal("capacity owner missing")
	}
	// They are put on the same account, as an administrator would.
	alice, _ := store.lookup("alice")
	if store.setAccountPerson(alice.ID, strings.Repeat("a", 32), record, account.ID, true, false, time.Now()) != nil {
		t.Fatal("capacity account fixture failed")
	}
	l.mu.Lock()
	if l.reloadServersLocked() != nil {
		l.mu.Unlock()
		t.Fatal("capacity reload failed")
	}
	if !l.refreshLocked(name) {
		l.mu.Unlock()
		t.Fatal("capacity account refresh failed")
	}
	raw, err := l.issueLocked(name, "", testPage, "")
	if err != nil {
		l.mu.Unlock()
		t.Fatal("capacity session fixture failed")
	}
	id, _ := tokenID(raw)
	l.sessions[id].stage = "ready"
	l.sessions[id].reauthUntil = l.now().Add(2 * time.Minute)
	csrf := l.csrf(id)
	l.mu.Unlock()
	return &custodyClient{t: t, l: l, cookie: sessionCookie(raw, 3600), csrf: csrf}, record
}

func TestRemoteCapacityConfiguredOwnersGlobalAndReturn(t *testing.T) {
	limits := sessionlimits.Limits{Total: 10, PerOwner: 4}
	l, store, alice, record, worker := remoteFixtureWithLimits(t, "https://127.0.0.1:8443", limits)
	bob, bobRecord := capacityOwner(t, l, store, "bob", record)
	carol, carolRecord := capacityOwner(t, l, store, "carol", record)
	limits.Total, limits.PerOwner = 1, 1 // caller mutation cannot change admitted policy
	var described sessionlimits.Limits
	if json.Unmarshal(alice.expect("GET", "/api/remote/capacity", "", 200).Body.Bytes(), &described) != nil || described != (sessionlimits.Limits{Total: 10, PerOwner: 4}) {
		t.Fatal("configured remote capacity ignored or mutated")
	}
	for i := 0; i < 4; i++ {
		grantFixture(t, alice, record)
	}
	busy := alice.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": record}), 503)
	if busy.Header().Get("X-Keybash-Capacity") != "full" || busy.Header().Get("Retry-After") != "5" {
		t.Fatal("capacity refusal lost truthful busy response")
	}
	for i := 0; i < 4; i++ {
		grantFixture(t, bob, bobRecord)
	}
	for i := 0; i < 2; i++ {
		grantFixture(t, carol, carolRecord)
	}
	carol.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": carolRecord}), 503)
	l.mu.Lock()
	if len(l.remote.leases) != 10 {
		l.mu.Unlock()
		t.Fatal("global capacity overflowed or valid slots refused")
	}
	l.mu.Unlock()
	alice.expect("DELETE", "/api/session", "{}", 204)
	grantFixture(t, carol, carolRecord)
	if worker.calls.Load() != 0 {
		t.Fatal("capacity admission started a worker")
	}
}

func TestRemoteCapacityConcurrentAdmissionAndExpiry(t *testing.T) {
	l, _, c, record, _ := remoteFixtureWithLimits(t, "https://127.0.0.1:8443", sessionlimits.Limits{Total: 3, PerOwner: 3})
	now := time.Now()
	l.mu.Lock()
	l.now = func() time.Time { return now }
	l.mu.Unlock()
	id, _ := tokenID(c.cookie.Value)
	var wg sync.WaitGroup
	for range remoteAttempts {
		wg.Go(func() { l.mu.Lock(); defer l.mu.Unlock(); _, _ = l.grantRemoteLocked(id, record) })
	}
	wg.Wait()
	rate := c.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": record}), 429)
	if rate.Header().Get("Retry-After") != "60" || rate.Header().Get("X-Keybash-Capacity") != "" {
		t.Fatal("attempt budget confused with capacity")
	}
	l.mu.Lock()
	if len(l.remote.leases) != 3 {
		l.mu.Unlock()
		t.Fatal("concurrent capacity overbooked or refused valid slots")
	}
	l.mu.Unlock()
	advance(l, &now, 61*time.Second)
	grantFixture(t, c, record)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.remote.leases) != 1 {
		t.Fatal("expired pending capacity was not returned")
	}
}

func TestRemoteCapacityPreProofSocketsAndLiveLease(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	l, store, alice, record, _ := remoteFixtureWithLimits(t, origin, sessionlimits.Limits{Total: 4, PerOwner: 2})
	bob, bobs := capacityOwner(t, l, store, "bob", record)
	carol, carols := capacityOwner(t, l, store, "carol", record)
	server.Config.Handler = l
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	raw := grantFixture(t, alice, record)
	id, _ := tokenID(alice.cookie.Value)
	l.mu.Lock()
	_, _, _, active, e := l.redeemRemoteLocked(id, raw)
	owner := l.sessions[id].owner
	l.mu.Unlock()
	if e != nil {
		t.Fatal("live capacity lease fixture refused")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const open, full, refused = 101, 503, 403
	dial := func(c *custodyClient, want int) *websocket.Conn {
		t.Helper()
		socket, response, err := websocket.Dial(ctx, strings.Replace(origin, "https:", "wss:", 1)+"/api/remote/socket", &websocket.DialOptions{HTTPClient: server.Client(), HTTPHeader: http.Header{"Origin": []string{origin}, "Cookie": []string{c.cookie.String()}}})
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if want == open {
			if err != nil {
				t.Fatal("valid configured pre-proof socket refused")
			}
			return socket
		}
		if socket != nil {
			socket.CloseNow()
		}
		if err == nil || response == nil || response.StatusCode != want || (response.Header.Get("X-Keybash-Capacity") == "full") != (want == full) {
			t.Fatal("excess pre-proof socket accepted or busy state lost")
		}
		return nil
	}
	// Her one lease is in use, so nothing of hers waits for a socket: the
	// cookie alone takes no place.
	dial(alice, refused)
	grantFixture(t, alice, record)
	first := dial(alice, open)
	defer first.CloseNow()
	defer dial(alice, open).CloseNow()
	dial(alice, full)
	dial(bob, refused)
	grantFixture(t, bob, bobs)
	grantFixture(t, carol, carols)
	defer dial(bob, open).CloseNow()
	defer dial(bob, open).CloseNow()
	dial(carol, full)
	select {
	case <-active.Done():
		t.Fatal("capacity refusal canceled a live lease")
	default:
	}
	first.CloseNow()
	for deadline := time.Now().Add(time.Second); ; {
		l.mu.Lock()
		released := l.remote.sockets[owner] == 1
		l.mu.Unlock()
		if released {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("closed socket capacity not returned")
		}
		time.Sleep(time.Millisecond)
	}
	defer dial(carol, open).CloseNow()
}

func TestRemoteCapacityRejectsInvalidConstructorAndBrowserOverrides(t *testing.T) {
	store, _, _ := bootstrapped(t)
	target := remoteTargetFixture(t)
	for _, limits := range []sessionlimits.Limits{{}, {Total: 129, PerOwner: 1}, {Total: 1, PerOwner: 2}} {
		if l, err := NewRemoteLabWithLimits("https://127.0.0.1:8443", store, []RemoteTarget{target}, nil, &fixtureRDPWorker{}, limits); err == nil {
			l.Close()
			t.Fatal("invalid capacity constructor accepted")
		}
	}
	l, _, c, record, _ := remoteFixtureWithLimits(t, "https://127.0.0.1:8443", sessionlimits.Limits{Total: 1, PerOwner: 1})
	c.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": record, "total": "100"}), 400)
	c.expect("POST", "/api/remote/capacity", `{"total":100,"per_owner":100}`, 404)
	var result sessionlimits.Limits
	if json.Unmarshal(c.expect("GET", "/api/remote/capacity", "", 200).Body.Bytes(), &result) != nil || result.Total != 1 || l.remote.limits.PerOwner != 1 {
		t.Fatal("browser changed operator capacity")
	}
}

// A socket opens only for a lease the session itself was given, has not used
// and still has time for (ADR 0032).
func TestOnlyAWaitingLeaseOpensASocket(t *testing.T) {
	l := fixture(t)
	now := time.Now()
	own, other := [32]byte{1}, [32]byte{2}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = func() time.Time { return now }
	for what, one := range map[string]struct {
		lease *remoteLease
		opens bool
	}{
		"a waiting lease": {&remoteLease{session: own, expires: now.Add(time.Second)}, true},
		"no lease":        {nil, false},
		"another's lease": {&remoteLease{session: other, expires: now.Add(time.Second)}, false},
		"a used lease":    {&remoteLease{session: own, expires: now.Add(time.Second), active: true}, false},
		"a lease run out": {&remoteLease{session: own, expires: now}, false},
	} {
		leases := map[[32]byte]*remoteLease{}
		if one.lease != nil {
			leases[[32]byte{3}] = one.lease
		}
		l.remote = &remoteConfig{leases: leases}
		if l.leaseWaitingLocked(own) != one.opens {
			t.Errorf("%s: a socket opens is not %v", what, one.opens)
		}
	}
	l.remote = nil
}
