package oidc

import (
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestIssuersAreHTTPSAddressesKeybashReaches(t *testing.T) {
	for _, s := range []string{
		"https://accounts.google.com",
		"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
		"https://auth.example.com/application/o/keybash/",
		"https://id.example.com:8443/realms/main",
	} {
		if !ValidIssuer(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{
		"", "http://login.example.com", "https://login.example.com/?tenant=a", "https://login.example.com/?",
		"https://login.example.com/#top", "https://10.0.0.1/", "https://LOGIN.example.com", "https://localhost/",
		"https://user@login.example.com", "https://login.example.com:0", "https://login.example.com /x",
	} {
		if ValidIssuer(s) {
			t.Errorf("%q taken", s)
		}
	}
	for issuer, want := range map[string]string{
		"https://accounts.google.com":                     "https://accounts.google.com/.well-known/openid-configuration",
		"https://auth.example.com/application/o/keybash/": "https://auth.example.com/application/o/keybash/.well-known/openid-configuration",
	} {
		if got := DiscoveryURL(issuer); got != want {
			t.Errorf("%s: %s", issuer, got)
		}
	}
}

// document is a valid discovery document for the tests' issuer.
func document() map[string]any {
	return map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                "https://login.example.com/tenant/oauth2/v2.0/authorize",
		"token_endpoint":                        "https://login.example.com/tenant/oauth2/v2.0/token",
		"jwks_uri":                              "https://login.example.com/tenant/discovery/v2.0/keys",
		"userinfo_endpoint":                     "https://graph.example.com/oidc/userinfo",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"response_types_supported":              []string{"code", "id_token"},
	}
}

func TestADiscoveryDocumentIsReadOnlyForItsIssuer(t *testing.T) {
	p, err := ReadDiscovery(marshal(document()), issuer)
	if err != nil || p.Issuer != issuer || p.Token != "https://login.example.com/tenant/oauth2/v2.0/token" ||
		p.Keys != "https://login.example.com/tenant/discovery/v2.0/keys" || p.Authorization != "https://login.example.com/tenant/oauth2/v2.0/authorize" ||
		!slices.Equal(p.Algorithms, []string{"RS256"}) || !slices.Equal(p.AuthMethods, []string{"client_secret_basic"}) || p.SendsIss {
		t.Fatalf("valid document: %+v %v", p, err)
	}
	changed := func(change func(map[string]any)) []byte {
		d := document()
		change(d)
		return marshal(d)
	}
	// What Keybash keeps: its own order, only what it has.
	p, err = ReadDiscovery(changed(func(d map[string]any) {
		d["id_token_signing_alg_values_supported"] = []string{"HS256", "EdDSA", "ES256", "RS256", "none"}
		d["token_endpoint_auth_methods_supported"] = []string{"client_secret_post", "tls_client_auth", "private_key_jwt"}
		d["authorization_response_iss_parameter_supported"] = true
	}), issuer)
	if err != nil || !slices.Equal(p.Algorithms, []string{"RS256", "ES256", "EdDSA"}) ||
		!slices.Equal(p.AuthMethods, []string{"private_key_jwt", "client_secret_post"}) || !p.SendsIss {
		t.Fatalf("what is kept: %+v %v", p, err)
	}
	// A key is a way only when the provider takes the assertions Keybash
	// signs, or lists no algorithm for them.
	for _, c := range []struct {
		listed []string
		want   []string
	}{
		{[]string{"ES256", "RS256"}, []string{"private_key_jwt", "client_secret_post"}},
		{[]string{"ES256", "PS256", "HS256"}, []string{"client_secret_post"}},
		{[]string{"rs256"}, []string{"client_secret_post"}},
		{[]string{}, []string{"client_secret_post"}},
	} {
		p, err = ReadDiscovery(changed(func(d map[string]any) {
			d["token_endpoint_auth_methods_supported"] = []string{"client_secret_post", "private_key_jwt"}
			d["token_endpoint_auth_signing_alg_values_supported"] = c.listed
		}), issuer)
		if err != nil || !slices.Equal(p.AuthMethods, c.want) {
			t.Errorf("assertions signed with %v: %v %v, want %v", c.listed, p.AuthMethods, err, c.want)
		}
	}
	for _, c := range []struct {
		name   string
		doc    []byte
		issuer string
		want   error
	}{
		{"a trailing slash more", changed(func(d map[string]any) { d["issuer"] = issuer + "/" }), issuer, ErrOtherIssuer},
		{"another case", changed(func(d map[string]any) { d["issuer"] = strings.ToUpper(issuer) }), issuer, ErrOtherIssuer},
		{"no issuer", changed(func(d map[string]any) { delete(d, "issuer") }), issuer, ErrOtherIssuer},
		{"a token endpoint over HTTP", changed(func(d map[string]any) { d["token_endpoint"] = "http://login.example.com/token" }), issuer, ErrEndpoint},
		{"keys at an address", changed(func(d map[string]any) { d["jwks_uri"] = "https://192.0.2.7/keys" }), issuer, ErrEndpoint},
		{"no authorization endpoint", changed(func(d map[string]any) { delete(d, "authorization_endpoint") }), issuer, ErrEndpoint},
		{"another endpoint over HTTP", changed(func(d map[string]any) { d["userinfo_endpoint"] = "http://graph.example.com/userinfo" }), issuer, ErrEndpoint},
		{"another endpoint not text", changed(func(d map[string]any) { d["userinfo_endpoint"] = 7 }), issuer, ErrUnreadable},
		{"another endpoint with no host", changed(func(d map[string]any) { d["end_session_endpoint"] = "https:///logout" }), issuer, ErrEndpoint},
		{"HMAC and none alone", changed(func(d map[string]any) { d["id_token_signing_alg_values_supported"] = []string{"HS256", "none"} }), issuer, ErrNoAlgorithm},
		{"no algorithms", changed(func(d map[string]any) { delete(d, "id_token_signing_alg_values_supported") }), issuer, ErrNoAlgorithm},
		{"no client proof Keybash has", changed(func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = []string{"tls_client_auth"} }), issuer, ErrNoClientAuth},
		{"an empty list of client proofs", changed(func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = []string{} }), issuer, ErrNoClientAuth},
		{"a key only, for assertions Keybash does not sign", changed(func(d map[string]any) {
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
			d["token_endpoint_auth_signing_alg_values_supported"] = []string{"ES256", "PS256"}
		}), issuer, ErrNoClientAuth},
		{"a key only, with an empty list for assertions", changed(func(d map[string]any) {
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
			d["token_endpoint_auth_signing_alg_values_supported"] = []string{}
		}), issuer, ErrNoClientAuth},
		{"assertion algorithms not a list", changed(func(d map[string]any) { d["token_endpoint_auth_signing_alg_values_supported"] = "RS256" }), issuer, ErrUnreadable},
		{"assertion algorithms too many", changed(func(d map[string]any) {
			d["token_endpoint_auth_signing_alg_values_supported"] = slices.Repeat([]string{"RS256"}, 33)
		}), issuer, ErrUnreadable},
		{"an issuer not text", changed(func(d map[string]any) { d["issuer"] = 7 }), issuer, ErrUnreadable},
		{"a list too long", changed(func(d map[string]any) {
			d["id_token_signing_alg_values_supported"] = slices.Repeat([]string{"RS256"}, 33)
		}), issuer, ErrUnreadable},
		{"a list", []byte(`["issuer"]`), issuer, ErrUnreadable},
		{"null", []byte(`null`), issuer, ErrUnreadable},
		{"cut short", marshal(document())[:40], issuer, ErrUnreadable},
		{"too large", changed(func(d map[string]any) { d["service_documentation"] = strings.Repeat("a", 64<<10) }), issuer, ErrUnreadable},
		{"an issuer typed with a query", changed(func(d map[string]any) { d["issuer"] = issuer + "?a" }), issuer + "?a", ErrUnreadable},
	} {
		if _, err := ReadDiscovery(c.doc, c.issuer); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// Documents shaped as Google, Entra ID and Keycloak write theirs.
func TestRealProvidersDocumentsAreRead(t *testing.T) {
	google := `{"issuer":"https://accounts.google.com","authorization_endpoint":"https://accounts.google.com/o/oauth2/v2/auth",
"device_authorization_endpoint":"https://oauth2.googleapis.com/device/code","token_endpoint":"https://oauth2.googleapis.com/token",
"userinfo_endpoint":"https://openidconnect.googleapis.com/v1/userinfo","revocation_endpoint":"https://oauth2.googleapis.com/revoke",
"jwks_uri":"https://www.googleapis.com/oauth2/v3/certs","response_types_supported":["code","token","id_token"],
"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],"scopes_supported":["openid","email","profile"],
"token_endpoint_auth_methods_supported":["client_secret_post","client_secret_basic"],"code_challenge_methods_supported":["plain","S256"]}`
	entra := `{"token_endpoint":"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/token",
"token_endpoint_auth_methods_supported":["client_secret_post","private_key_jwt","client_secret_basic"],
"jwks_uri":"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/discovery/v2.0/keys",
"response_modes_supported":["query","fragment","form_post"],"id_token_signing_alg_values_supported":["RS256"],
"issuer":"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0","request_uri_parameter_supported":false,
"userinfo_endpoint":"https://graph.microsoft.com/oidc/userinfo",
"authorization_endpoint":"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/authorize",
"device_authorization_endpoint":"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/devicecode",
"end_session_endpoint":"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/logout",
"kerberos_endpoint":"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/kerberos","tenant_region_scope":"EU"}`
	keycloak := `{"issuer":"https://id.example.com/realms/main","authorization_endpoint":"https://id.example.com/realms/main/protocol/openid-connect/auth",
"token_endpoint":"https://id.example.com/realms/main/protocol/openid-connect/token","jwks_uri":"https://id.example.com/realms/main/protocol/openid-connect/certs",
"id_token_signing_alg_values_supported":["PS384","RS384","EdDSA","ES384","HS256","HS512","ES256","RS256","HS384","ES512","PS256","PS512","RS512"],
"token_endpoint_auth_methods_supported":["private_key_jwt","client_secret_basic","client_secret_post","tls_client_auth","client_secret_jwt"],
"token_endpoint_auth_signing_alg_values_supported":["PS384","RS384","EdDSA","ES384","HS256","HS512","ES256","RS256","HS384","ES512","PS256","PS512","RS512"],
"authorization_response_iss_parameter_supported":true,"backchannel_authentication_endpoint":"https://id.example.com/realms/main/protocol/openid-connect/ext/ciba/auth",
"mtls_endpoint_aliases":{"token_endpoint":"https://id.example.com/realms/main/protocol/openid-connect/token"}}`
	for _, c := range []struct {
		doc, issuer string
		algorithms  []string
		methods     []string
		iss         bool
	}{
		{google, "https://accounts.google.com", []string{"RS256"}, []string{"client_secret_basic", "client_secret_post"}, false},
		{entra, "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", []string{"RS256"}, []string{"private_key_jwt", "client_secret_basic", "client_secret_post"}, false},
		{keycloak, "https://id.example.com/realms/main", []string{"RS256", "PS256", "ES256", "EdDSA"}, []string{"private_key_jwt", "client_secret_basic", "client_secret_post"}, true},
	} {
		p, err := ReadDiscovery([]byte(c.doc), c.issuer)
		if err != nil || !slices.Equal(p.Algorithms, c.algorithms) || !slices.Equal(p.AuthMethods, c.methods) || p.SendsIss != c.iss {
			t.Errorf("%s: %+v %v", c.issuer, p, err)
		}
	}
}

// modulus is an RSA modulus of exactly bits bits: not a real key, which
// reading does not need.
func modulus(bits int) string {
	b := make([]byte, (bits+7)/8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[0] &= byte(1<<((bits-1)%8+1) - 1)
	b[0] |= byte(1 << ((bits - 1) % 8))
	return b64(b)
}

func TestKeysAreOnlyUsableSigningKeys(t *testing.T) {
	k := testKeys()
	rsaKey, ecKey, edKey := jwkOf(&k.rsa.PublicKey, "a", "", "sig"), jwkOf(&k.ec.PublicKey, "b", "ES256", ""), jwkOf(k.ed.Public(), "c", "EdDSA", "")
	with := func(base map[string]any, change map[string]any) map[string]any {
		j := maps.Clone(base)
		for name, value := range change {
			if value == nil {
				delete(j, name)
			} else {
				j[name] = value
			}
		}
		return j
	}
	ignored := map[string]map[string]any{
		"an encryption key":       with(rsaKey, map[string]any{"use": "enc", "kid": "x1"}),
		"an HMAC secret":          {"kty": "oct", "k": b64([]byte("secret")), "alg": "HS256", "kid": "x2"},
		"RSA of 2047 bits":        with(rsaKey, map[string]any{"n": modulus(2047), "kid": "x3"}),
		"RSA of 4097 bits":        with(rsaKey, map[string]any{"n": modulus(4097), "kid": "x4"}),
		"an exponent of 3":        with(rsaKey, map[string]any{"e": b64([]byte{3}), "kid": "x5"}),
		"an even exponent":        with(rsaKey, map[string]any{"e": b64([]byte{1, 0, 2}), "kid": "x6"}),
		"a zero before n":         with(rsaKey, map[string]any{"n": b64(append([]byte{0}, k.rsa.N.Bytes()...)), "kid": "x7"}),
		"n padded":                with(rsaKey, map[string]any{"n": b64(k.rsa.N.Bytes()) + "==", "kid": "x8"}),
		"an RSA key for ES256":    with(rsaKey, map[string]any{"alg": "ES256", "kid": "x9"}),
		"P-384":                   with(ecKey, map[string]any{"crv": "P-384", "kid": "x10"}),
		"a point off the curve":   with(ecKey, map[string]any{"y": ecKey["x"], "kid": "x11"}),
		"a short coordinate":      with(ecKey, map[string]any{"x": b64(make([]byte, 31)), "kid": "x12"}),
		"Ed25519 with a y":        with(edKey, map[string]any{"y": edKey["x"], "kid": "x13"}),
		"Ed25519 too short":       with(edKey, map[string]any{"x": b64(make([]byte, 31)), "kid": "x14"}),
		"Ed448":                   with(edKey, map[string]any{"crv": "Ed448", "kid": "x15"}),
		"an EC key for RS256":     with(ecKey, map[string]any{"alg": "RS256", "kid": "x16"}),
		"a kid too long":          with(rsaKey, map[string]any{"kid": strings.Repeat("k", 256)}),
		"no kty":                  with(rsaKey, map[string]any{"kty": nil, "kid": "x17"}),
		"a number for n":          with(rsaKey, map[string]any{"n": 7, "kid": "x18"}),
		"an exponent of 5 bytes":  with(rsaKey, map[string]any{"e": b64([]byte{1, 0, 0, 0, 1}), "kid": "x19"}),
		"an exponent over 31 bit": with(rsaKey, map[string]any{"e": b64([]byte{0x80, 0, 0, 1}), "kid": "x20"}),
		"a zero before e":         with(rsaKey, map[string]any{"e": b64([]byte{0, 1, 0, 1}), "kid": "x22"}),
		"an exponent of 9 bytes":  with(rsaKey, map[string]any{"e": b64([]byte{1, 0, 0, 0, 0, 0, 1, 0, 1}), "kid": "x23"}),
		"x not canonical":         with(edKey, map[string]any{"x": noncanonical(edKey["x"].(string)), "kid": "x21"}),
	}
	set := []map[string]any{rsaKey, ecKey, edKey}
	for _, j := range ignored {
		set = append(set, j)
	}
	keys, err := ReadKeys(keySet(set...), Algorithms)
	if err != nil || keys.Len() != 3 {
		t.Fatalf("every usable key, and none other: %d %v", keys.Len(), err)
	}
	for name, j := range ignored {
		if keys, err := ReadKeys(keySet(j), Algorithms); !errors.Is(err, ErrNoKey) {
			t.Errorf("%s taken: %d %v", name, keys.Len(), err)
		}
	}
	for name, j := range map[string]map[string]any{
		"RSA of 2048 bits": with(rsaKey, map[string]any{"n": modulus(2048)}),
		"RSA of 4096 bits": with(rsaKey, map[string]any{"n": modulus(4096)}),
		"no use":           with(rsaKey, map[string]any{"use": nil}),
		"RSA for PS256":    with(rsaKey, map[string]any{"alg": "PS256"}),
	} {
		if keys, err := ReadKeys(keySet(j), Algorithms); err != nil || keys.Len() != 1 {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	// Only keys for the provider's algorithms are kept.
	if keys, err := ReadKeys(keySet(set...), []string{"ES256"}); err != nil || keys.Len() != 1 {
		t.Errorf("for ES256 alone: %d %v", keys.Len(), err)
	}
	if _, err := ReadKeys(keySet(set...), []string{"HS256"}); !errors.Is(err, ErrNoKey) {
		t.Errorf("for HS256 alone: %v", err)
	}
	for name, raw := range map[string][]byte{
		"no keys":   []byte(`{"kid":"a"}`),
		"a list":    []byte(`[]`),
		"not JSON":  []byte(`{"keys":[`),
		"65 keys":   keySet(slices.Repeat([]map[string]any{rsaKey}, 65)...),
		"too large": marshal(map[string]any{"keys": []any{rsaKey}, "pad": strings.Repeat("a", 64<<10)}),
	} {
		if _, err := ReadKeys(raw, Algorithms); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
