package identity

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// anyID is an ID nothing has. Every route is asked with it and with a body no
// route accepts, so that asking changes nothing.
var anyID = strings.Repeat("ab", 16)

// routeRoles says who gets past the check of the role on every route of the
// API, {id} standing for an ID. It is written by hand and not made from the
// code: a role that is let in somewhere new has to be let in here as well.
// Nobody signed out, or with a password alone, is let in to any of them.
var routeRoles = []struct {
	who    string
	routes []string
}{
	// Everyone's own account: how it looks, its password, phone and passkeys.
	{"user approver admin auditor", []string{
		"POST /api/preferences", "POST /api/preferences/picture", "POST /api/preferences/servers", "POST /api/preferences/text", "POST /api/preferences/zoom",
		"POST /api/reauth", "POST /api/reauth/alerts", "POST /api/reauth/passkey/options", "POST /api/reauth/passkey", "POST /api/reauth/passkey/alerts",
		"GET /api/passkeys", "POST /api/passkeys", "POST /api/passkeys/options", "POST /api/passkeys/remove", "POST /api/passkeys/only",
		"POST /api/password", "POST /api/mfa/recovery", "POST /api/mfa/reset",
		// Only one's own request is found.
		"POST /api/requests/{id}/withdraw",
	}},
	// Reaching servers: everyone but an auditor.
	{"user approver admin", []string{
		"GET /api/access", "GET /api/remote/capacity", "POST /api/remote/open", "POST /api/remote/files", "POST /api/requests",
	}},
	// Reading the requests, and answering them.
	{"approver admin auditor", []string{"GET /api/requests"}},
	{"approver admin", []string{"POST /api/requests/{id}/approve", "POST /api/requests/{id}/deny", "POST /api/requests/{id}/end"}},
	// What an auditor reads beside the administrators.
	{"admin auditor", []string{"GET /api/servers", "GET /api/sessions", "POST /api/activity"}},
	{"admin", []string{
		"GET /api/users", "POST /api/users", "DELETE /api/users/{id}",
		"POST /api/users/{id}/role", "POST /api/users/{id}/block", "POST /api/users/{id}/unblock", "POST /api/users/{id}/reset", "POST /api/users/{id}/password", "POST /api/users/{id}/restart",
		"POST /api/servers", "POST /api/servers/scan", "DELETE /api/servers/{id}",
		"POST /api/servers/{id}/name", "POST /api/servers/{id}/system", "POST /api/servers/{id}/files", "POST /api/servers/{id}/scan", "POST /api/servers/{id}/key", "POST /api/servers/{id}/address", "POST /api/servers/{id}/address-scan", "POST /api/servers/{id}/folder",
		"POST /api/servers/folders", "POST /api/servers/folders/{id}", "DELETE /api/servers/folders/{id}",
		"POST /api/servers/{id}/accounts", "DELETE /api/servers/{id}/accounts/{id}",
		"POST /api/accounts", "DELETE /api/accounts/{id}", "POST /api/accounts/{id}/servers", "DELETE /api/accounts/{id}/next",
		"POST /api/sessions/{id}/end", "POST /api/sessions/{id}/block",
		"GET /api/installation", "GET /api/updates", "POST /api/updates/check", "POST /api/updates/daily",
		"GET /api/certificate", "POST /api/certificate/request", "POST /api/certificate/replace", "POST /api/certificate/keep", "POST /api/certificate/forget",
		"GET /api/backups", "POST /api/backups/now", "POST /api/backups/schedule", "POST /api/backups/keybash-20261201T031500Z.backup/download",
		"GET /api/alerts", "POST /api/alerts/telegram", "POST /api/alerts/mail", "POST /api/alerts/off", "POST /api/alerts/groups", "POST /api/alerts/test",
		"POST /api/mode/choose", "POST /api/mode/change",
	}},
	// Setting up a phone and the second factor belong to a session that is not
	// signed in yet, and a socket opens for a waiting lease alone.
	{"", []string{"POST /api/mfa/enrollment", "GET /api/remote/socket", "GET /api/remote/desktop", "GET /api/remote/files-socket"}},
}

// accountActions change an account, on one server and wherever it is.
var accountActions = []string{"grant", "revoke", "approval-require", "approval-lift", "block", "unblock", "until", "approver-grant", "approver-revoke", "longest", "password", "use-password", "next", "switch"}

// openRoutes answer before anyone is signed in, or belong to a session that is
// still on its way; their own tests say what they answer.
var openRoutes = []string{"GET /api/setup", "POST /api/bootstrap", "POST /api/invite", "POST /api/password-reset", "POST /api/passkey/sign-in", "POST /api/passkey/sign-in/options", "GET /api/session", "POST /api/session", "DELETE /api/session", "POST /api/session/use", "POST /api/mfa/confirm", "POST /api/mfa/verify"}

// rolesByRoute is routeRoles by route, with every action on an account.
func rolesByRoute(t *testing.T) map[string]string {
	t.Helper()
	all := map[string]string{}
	add := func(route, who string) {
		if _, twice := all[route]; twice {
			t.Fatalf("%s is listed twice", route)
		}
		all[route] = who
	}
	for _, group := range routeRoles {
		for _, route := range group.routes {
			add(route, group.who)
		}
	}
	for _, action := range accountActions {
		add("POST /api/servers/{id}/accounts/{id}/"+action, "admin")
		add("POST /api/accounts/{id}/"+action, "admin")
	}
	return all
}

// Every route of the API is asked by everyone who could ask it: each role with
// a factor just proved, somebody signed out, a password without its second
// factor, the cookie in another browser, and a page of another session. Who is
// let in is exactly what routeRoles says.
func TestEveryRouteLetsInOnlyItsRoles(t *testing.T) {
	f := adminFixture(t)
	roles := map[string]*custodyClient{}
	for word, role := range map[string]string{"user": roleUser, "approver": roleApprover, "admin": roleAdmin, "auditor": roleAuditor} {
		roles[word], _ = f.person("some-"+word, role)
	}
	nobody := &custodyClient{t: t, l: f.l}
	half := &custodyClient{t: t, l: f.l}
	half.login()
	half.session("challenge")
	elsewhere, otherPage := *roles["admin"], *roles["admin"]
	elsewhere.page = "Synthetic-page-key-of-one-browser-000000009"
	otherPage.csrf = roles["user"].csrf
	ask := func(c *custodyClient, route string) int {
		method, path, _ := strings.Cut(route, " ")
		body := ""
		if method != "GET" {
			body = `{"no-such-field":"1"}`
		}
		f.l.mu.Lock()
		clear(f.l.attempts)
		f.l.mu.Unlock()
		return c.call(method, strings.ReplaceAll(path, "{id}", anyID), body).Code
	}
	for route, who := range rolesByRoute(t) {
		allowed := strings.Fields(who)
		for word, c := range roles {
			// Refused for the role itself, and not by what stands behind it.
			code := ask(c, route)
			if in := code != 401 && code != 403; in != slices.Contains(allowed, word) || !in && code != 403 {
				t.Errorf("%s as %s: %d", route, word, code)
			}
		}
		// A socket says no more than that it does not open.
		signedOut, wrongPage := 401, 403
		if strings.HasPrefix(route, "GET ") {
			wrongPage = 401
		}
		if strings.HasSuffix(route, "socket") || strings.HasSuffix(route, "/desktop") {
			signedOut, wrongPage = 403, 403
		}
		for name, c := range map[string]struct {
			client *custodyClient
			want   int
		}{
			"signed out":                  {nobody, signedOut},
			"a password alone":            {half, 403},
			"the cookie alone":            {&elsewhere, signedOut},
			"a page of another session's": {&otherPage, wrongPage},
		} {
			if code := ask(c.client, route); code != c.want {
				t.Errorf("%s with %s: %d, want %d", route, name, code, c.want)
			}
		}
	}
	// Everyone is still who they were: no route above changed a session.
	for word, c := range roles {
		if roleOf(t, c) != word {
			t.Errorf("%s is somebody else now", word)
		}
	}
	half.session("challenge")
	// A session's page names nothing to anybody who may not open it.
	for _, kind := range []string{"ssh", "rdp", "files"} {
		page := "GET /remote/" + kind + "/{id}"
		for word, c := range roles {
			if code := ask(c, page); code != 404 {
				t.Errorf("%s as %s: %d", page, word, code)
			}
		}
		if a, b := ask(nobody, page), ask(half, page); a != 303 || b != 403 {
			t.Errorf("%s: %d signed out, %d with a password alone", page, a, b)
		}
	}
}

// The table above names every route the code names, so that a new one is
// asked too.
func TestEveryRouteIsInTheTable(t *testing.T) {
	var paths []string
	for route := range rolesByRoute(t) {
		_, path, _ := strings.Cut(route, " ")
		paths = append(paths, path)
	}
	for _, route := range openRoutes {
		_, path, _ := strings.Cut(route, " ")
		paths = append(paths, path)
	}
	// What a handler calls an action that is no word of a path.
	inside := []string{"", "account", "accounts-new", "folder-new", "folder-change"}
	files, e := os.ReadDir(".")
	if e != nil {
		t.Fatal(e)
	}
	routes, actions := 0, 0
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".go") || strings.HasSuffix(file.Name(), "_test.go") {
			continue
		}
		parsed, e := parser.ParseFile(gotoken.NewFileSet(), file.Name(), nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		action := func(e ast.Expr) {
			word, ok := literal(e)
			if !ok || slices.Contains(inside, word) || strings.Contains(word, "/") {
				return
			}
			actions++
			word = strings.TrimPrefix(word, "account-")
			if !slices.ContainsFunc(paths, func(path string) bool { return strings.HasSuffix(path, "/"+word) }) {
				t.Errorf("%s: no route of the table ends with /%s", file.Name(), word)
			}
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				word, ok := literal(n)
				if _, path, method := strings.Cut(word, " /api/"); method {
					word = "/api/" + path
				}
				if !ok || !strings.HasPrefix(word, "/api/") {
					return true
				}
				routes++
				if !slices.ContainsFunc(paths, func(path string) bool {
					return path == word || strings.HasSuffix(word, "/") && strings.HasPrefix(path, word)
				}) {
					t.Errorf("%s: %s is not in the table", file.Name(), word)
				}
			case *ast.BinaryExpr:
				if name, ok := n.X.(*ast.Ident); ok && name.Name == "action" {
					action(n.Y)
				}
			case *ast.SwitchStmt:
				if name, ok := n.Tag.(*ast.Ident); ok && name.Name == "action" {
					for _, clause := range n.Body.List {
						for _, e := range clause.(*ast.CaseClause).List {
							action(e)
						}
					}
				}
			}
			return true
		})
	}
	if routes < 80 || actions < 40 {
		t.Fatalf("only %d routes and %d actions were found in the code", routes, actions)
	}
}

func literal(e ast.Expr) (string, bool) {
	l, ok := e.(*ast.BasicLit)
	if !ok || l.Kind != gotoken.STRING {
		return "", false
	}
	word, err := strconv.Unquote(l.Value)
	return word, err == nil
}
