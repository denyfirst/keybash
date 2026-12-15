package oidc

import (
	"encoding/json"
	"errors"
	"testing"
)

// pairs writes an object's members as a list of names and values.
func pairs(members map[string]any) []any {
	var list []any
	for name, value := range members {
		list = append(list, name, value)
	}
	return list
}

// withMember adds member first in a JSON object.
func withMember(object []byte, member string) []byte {
	return append([]byte("{"+member+","), object[1:]...)
}

// Members are read by their exact names, once each. A name given twice, or
// anything after the object, refuses it; a name in another case is another
// member, which neither stands in for the one Keybash reads nor refuses.
func TestMembersAreReadByTheirExactNames(t *testing.T) {
	k := testKeys()
	keys := standardKeys(t)
	header, body := marshal(map[string]any{"alg": "RS256", "kid": "a"}), marshal(claims())
	check := func(h, p []byte) (Claims, error) {
		return CheckIDToken(signRaw("RS256", k.rsa, h, p), keys, expect())
	}
	if _, err := check(header, body); err != nil {
		t.Fatalf("the plain token: %v", err)
	}
	renamed := claims()
	renamed["Nonce"] = renamed["nonce"]
	delete(renamed, "nonce")
	for name, c := range map[string]struct{ h, p []byte }{
		"sub twice":              {header, withMember(body, `"sub":"someone-else"`)},
		"nonce twice, the same":  {header, withMember(body, `"nonce":"`+nonce+`"`)},
		"alg twice, the same":    {withMember(header, `"alg":"RS256"`), body},
		"claims, then more":      {header, append(append([]byte{}, body...), " {}"...)},
		"a header, then more":    {append(append([]byte{}, header...), "x"...), body},
		"a header cut short":     {header[:len(header)-1], body},
		"claims cut short":       {header, body[:len(body)-1]},
		"the nonce as Nonce":     {header, marshal(renamed)},
		"a list for claims":      {header, []byte(`[` + string(body) + `]`)},
		"claims as a list":       {header, marshal(pairs(claims()))},
		"claims as text":         {header, []byte(`"` + nonce + `"`)},
		"a name that is no text": {header, []byte(`{7:1}`)},
	} {
		if _, err := check(c.h, c.p); !errors.Is(err, ErrToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := claims()
	other["EMAIL"], other["Sub"], other["ISS"] = "mallory@example.com", "someone-else", "https://elsewhere.example.com"
	if got, err := check(header, marshal(other)); err != nil || got.Email != "ada@example.com" || got.Subject != "248289761001" {
		t.Errorf("names in another case: %+v %v", got, err)
	}

	// The same in a discovery document and in keys.
	if _, err := ReadDiscovery(withMember(marshal(document()), `"issuer":"`+issuer+`"`), issuer); !errors.Is(err, ErrUnreadable) {
		t.Errorf("the issuer twice: %v", err)
	}
	upper := document()
	upper["Issuer"] = upper["issuer"]
	delete(upper, "issuer")
	if _, err := ReadDiscovery(marshal(upper), issuer); !errors.Is(err, ErrOtherIssuer) {
		t.Errorf("the issuer as Issuer: %v", err)
	}
	key := marshal(jwkOf(&k.rsa.PublicKey, "a", "", ""))
	for name, set := range map[string][]byte{
		"keys twice": withMember(keySet(jwkOf(&k.rsa.PublicKey, "a", "", "")), `"keys":[]`),
		"Keys":       marshal(map[string]any{"Keys": []json.RawMessage{key}}),
	} {
		if _, err := ReadKeys(set, Algorithms); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, entry := range map[string][]byte{
		"kty twice":  withMember(key, `"kty":"RSA"`),
		"use as USE": withMember(key, `"USE":"enc"`),
	} {
		keys, err := ReadKeys(marshal(map[string]any{"keys": []json.RawMessage{entry}}), Algorithms)
		if want := name == "use as USE"; (err == nil) != want {
			t.Errorf("%s: %d %v", name, keys.Len(), err)
		}
	}
}
