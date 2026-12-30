package identity

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/denyfirst/keybash/internal/unseen"
)

// WindowsName takes apart the name of an account on a Windows server, as a
// person types it, into the domain and the name its sign-in needs. The forms
// are Windows' own: "ali" and "John Smith"; "CORP\ali", where CORP is a domain
// or the server itself; ".\ali", an account of the server itself, which then
// needs no domain; "ali@corp.example"; and "MicrosoftAccount\ali@example.com".
// ok is false for a name no Windows account can have, or one the desktop
// proxy cannot sign in with (upperDiffers).
func WindowsName(account string) (domain, name string, ok bool) {
	domain, name, split := strings.Cut(account, `\`)
	if !split {
		domain, name = "", account
	} else if domain == "" || !windowsPart(domain) || strings.ContainsAny(domain, " @") {
		return "", "", false
	}
	if domain == "." {
		domain = ""
	}
	if !windowsPart(name) || strings.TrimSpace(name) != name || strings.Trim(name, ". ") == "" {
		return "", "", false
	}
	// "@" parts a name from its domain, so it stands between two parts.
	if strings.HasPrefix(name, "@") || strings.HasSuffix(name, "@") || domain == "" && strings.Count(name, "@") > 1 {
		return "", "", false
	}
	return domain, name, true
}

// windowsPart is a domain or a name without what Windows allows in neither;
// that there is one is the caller's to check. Each fits the 128 bytes the
// proxy's setup has for it.
func windowsPart(part string) bool {
	if len(part) > 128 || !utf8.ValidString(part) || unseen.In(part) {
		return false
	}
	for _, r := range part {
		if strings.ContainsRune(`"/\[]:;|=,*?<>`, r) || unicode.Is(upperDiffers, r) {
			return false
		}
	}
	return true
}

// upperDiffers holds the letters whose capital the proxy's sign-in library
// (sspi 0.24.0, by Unicode's full rules) and Windows (RtlUpcaseUnicodeChar)
// make differently: ß becomes SS there and stays ß on Windows, ı becomes I
// there and stays ı. NTLM's proof of the password is made with the name in
// capitals, so Windows would call the right password wrong. Letters are
// listed one by one up to the Armenian ones; past those, the whole blocks
// that hold such a letter, Georgian the one of them in use today.
var upperDiffers = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x00b5, 0x00b5, 1}, {0x00df, 0x00df, 1}, {0x0131, 0x0131, 1}, {0x0149, 0x0149, 1},
		{0x017f, 0x017f, 1}, {0x019b, 0x019b, 1}, {0x01c5, 0x01cb, 3}, {0x01f0, 0x01f2, 2},
		{0x023f, 0x0240, 1}, {0x0252, 0x0252, 1}, {0x025c, 0x025c, 1}, {0x0261, 0x0261, 1},
		{0x0264, 0x0266, 1}, {0x026a, 0x026c, 2}, {0x0282, 0x0287, 5}, {0x029d, 0x029e, 1},
		{0x0345, 0x0345, 1}, {0x0390, 0x0390, 1}, {0x03b0, 0x03b0, 1}, {0x03c2, 0x03c2, 1},
		{0x03d0, 0x03d6, 1}, {0x03f0, 0x03f5, 1}, {0x0524, 0x052f, 1}, {0x0587, 0x0587, 1},
		{0x10a0, 0x10ff, 1}, {0x13a0, 0x13ff, 1}, {0x1c80, 0x1cbf, 1}, {0x1d80, 0x1dbf, 1},
		{0x1e96, 0x1e9f, 1}, {0x1f00, 0x1fff, 1}, {0x2c00, 0x2dff, 1}, {0xa640, 0xa7ff, 1},
		{0xab30, 0xabbf, 1}, {0xfb00, 0xfb17, 1},
	},
	R32:         []unicode.Range32{{0x10000, 0x1ffff, 1}},
	LatinOffset: 2,
}
