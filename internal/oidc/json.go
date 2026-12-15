package oidc

import (
	"bytes"
	"encoding/json"
	"io"
)

// object reads one JSON object, keeping each member under its exact name. A
// name given twice, or anything but white space after the object, refuses
// it. Go's own decoding into a struct would take the last of two names and
// match a name in any case, so that a claim spelled "Nonce" or "EMAIL"
// could stand in for the one the provider meant.
func object(raw []byte) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	members := map[string]json.RawMessage{}
	for d.More() {
		t, err := d.Token()
		name, _ := t.(string) // a name is text, or Token fails
		var value json.RawMessage
		if err != nil || d.Decode(&value) != nil {
			return nil, false
		}
		if _, twice := members[name]; twice {
			return nil, false
		}
		members[name] = value
	}
	// In an object, More stops only at the closing brace, which Token then
	// gives, or at an error, which every later Token gives again; after the
	// brace only the end may come.
	_, _ = d.Token()
	if _, err := d.Token(); err != io.EOF {
		return nil, false
	}
	return members, true
}

// read sets v from the member called name, when there is one: false when it
// is there but not of v's kind.
func read(members map[string]json.RawMessage, name string, v any) bool {
	raw, ok := members[name]
	return !ok || json.Unmarshal(raw, v) == nil
}
