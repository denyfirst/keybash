package alerts

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Telegram gets one sendMessage for the chat, with the text as given and
// link previews off, at api.telegram.org on 443 and nowhere else.
func TestTelegramSendsOneMessageToTheChat(t *testing.T) {
	ca := newAuthority(t)
	fake := newFakeTelegram(t, ca.issue(t, telegramHost))
	route := &routed{routes: map[string]string{telegramHost + ":443": fake.server.Listener.Addr().String()}}
	for _, chat := range []string{"-1001234567890", "@keybash_alerts"} {
		r := telegramRequest()
		r.Chat = chat
		if got := route.sender(ca.roots).deliver(context.Background(), r); got != Sent {
			t.Fatalf("%s: %c", chat, got)
		}
	}
	paths, bodies := fake.seen()
	if len(paths) != 2 || paths[0] != "POST /bot"+testToken+"/sendMessage application/json" || paths[1] != paths[0] {
		t.Fatalf("requests %q", paths)
	}
	if bodies[0]["chat_id"] != json.Number("-1001234567890") && bodies[0]["chat_id"] != float64(-1001234567890) {
		t.Errorf("a numbered chat went as %#v", bodies[0]["chat_id"])
	}
	if bodies[1]["chat_id"] != "@keybash_alerts" {
		t.Errorf("a named chat went as %#v", bodies[1]["chat_id"])
	}
	for _, body := range bodies {
		preview, _ := body["link_preview_options"].(map[string]any)
		if body["text"] != wordsOf(telegramRequest()) || preview["is_disabled"] != true || len(body) != 3 {
			t.Errorf("body %v", body)
		}
	}
	for _, address := range route.dialled() {
		if address != telegramHost+":443" {
			t.Errorf("dialled %s", address)
		}
	}
}

// Every way Telegram can refuse ends in a status, never in its words, and no
// redirect is followed.
func TestTelegramSaysHowItFailed(t *testing.T) {
	ca := newAuthority(t)
	fake := newFakeTelegram(t, ca.issue(t, telegramHost))
	route := &routed{routes: map[string]string{telegramHost + ":443": fake.server.Listener.Addr().String()}}
	answer := func(code int, body string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}
	}
	redirected := false
	for name, c := range map[string]struct {
		answer func(http.ResponseWriter, *http.Request)
		want   Status
	}{
		"an unknown bot":      {answer(401, `{"ok":false,"error_code":401,"description":"Unauthorized"}`), SignInRefused},
		"a token not found":   {answer(404, `{"ok":false,"error_code":404,"description":"Not Found"}`), SignInRefused},
		"no such chat":        {answer(400, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`), RecipientRefused},
		"a bot not in a chat": {answer(403, `{"ok":false,"error_code":403,"description":"Forbidden: bot was kicked"}`), RecipientRefused},
		"too many":            {answer(429, `{"ok":false,"error_code":429,"parameters":{"retry_after":30}}`), Busy},
		"a bad gateway":       {answer(502, `<html>bad gateway</html>`), Busy},
		"an odd code":         {answer(418, `{}`), Refused},
		"ok false":            {answer(200, `{"ok":false}`), Unreachable},
		"not JSON":            {answer(200, `<html>ok</html>`), Unreachable},
		"a huge answer":       {answer(200, `{"ok":true,"x":"`+strings.Repeat("a", maxTelegramAnswer)+`"}`), Unreachable},
		"a redirect": {func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/elsewhere") {
				redirected = true
			}
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, Refused},
	} {
		fake.mu.Lock()
		fake.answer = c.answer
		fake.mu.Unlock()
		if got := route.sender(ca.roots).deliver(context.Background(), telegramRequest()); got != c.want {
			t.Errorf("%s: %c, want %c", name, got, c.want)
		}
	}
	if redirected {
		t.Error("a redirect was followed")
	}
	paths, _ := fake.seen()
	for _, path := range paths {
		if !strings.HasSuffix(path, "/sendMessage application/json") {
			t.Errorf("asked %q", path)
		}
	}
}

// A certificate that does not verify for api.telegram.org stops the send
// before the token is written: another authority's, or this authority's
// for another name.
func TestTelegramGoesOnlyOverVerifiedTLS(t *testing.T) {
	ca := newAuthority(t)
	for name, cert := range map[string]tls.Certificate{
		"another authority": newAuthority(t).issue(t, telegramHost),
		"another name":      ca.issue(t, "api.telegram.org.example.test"),
	} {
		fake := newFakeTelegram(t, cert)
		route := &routed{routes: map[string]string{telegramHost + ":443": fake.server.Listener.Addr().String()}}
		if got := route.sender(ca.roots).deliver(context.Background(), telegramRequest()); got != Untrusted {
			t.Errorf("%s: %c", name, got)
		}
		if paths, _ := fake.seen(); len(paths) != 0 {
			t.Errorf("%s: the token reached it: %q", name, paths)
		}
	}
	// Nothing listening ends in Unreachable; a name not routed is refused
	// like a private address.
	if got := (&routed{routes: map[string]string{telegramHost + ":443": "127.0.0.1:1"}}).sender(ca.roots).deliver(context.Background(), telegramRequest()); got != Unreachable {
		t.Errorf("nothing listening: %c", got)
	}
	if got := (&routed{}).sender(ca.roots).deliver(context.Background(), telegramRequest()); got != NotPublic {
		t.Errorf("not routed: %c", got)
	}
}
