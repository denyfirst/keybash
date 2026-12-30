package identity

import (
	"strconv"
	"strings"
	"testing"
	"unicode"
)

func TestWindowsNamesAreTakenApart(t *testing.T) {
	for account, want := range map[string][2]string{
		"ali":                           {"", "ali"},
		"Administrator":                 {"", "Administrator"},
		"John Smith":                    {"", "John Smith"},
		"o'neil-2_x.y":                  {"", "o'neil-2_x.y"},
		"svc$":                          {"", "svc$"},
		"Rəşad Əliyev":                  {"", "Rəşad Əliyev"},
		"Иван":                          {"", "Иван"},
		"山田":                            {"", "山田"},
		`CORP\ali`:                      {"CORP", "ali"},
		`corp.example\John Smith`:       {"corp.example", "John Smith"},
		`.\ali`:                         {"", "ali"},
		"ali@corp.example":              {"", "ali@corp.example"},
		`AzureAD\ali@corp.example`:      {"AzureAD", "ali@corp.example"},
		strings.Repeat("u", 128):        {"", strings.Repeat("u", 128)},
		`D\` + strings.Repeat("u", 126): {"D", strings.Repeat("u", 126)},
	} {
		if domain, name, ok := WindowsName(account); !ok || domain != want[0] || name != want[1] {
			t.Errorf("%q is taken as %q and %q, %v", account, domain, name, ok)
		}
	}
	for _, account := range []string{
		"", " ", ".", "...", ". .", " ali", "ali ", strings.Repeat("u", 129),
		`\ali`, `CORP\`, `CORP\ ali`, `CORP\ali `, `CORP\..`, `CO RP\ali`, `ali@corp\ali`, `CORP\sub\ali`, `.\CORP\ali`, `..\\ali`,
		"@", "@corp.example", "ali@", "ali@one@two", `CORP\@`,
		`a"b`, "a/b", "a[b", "a]b", "a:b", "a;b", "a|b", "a=b", "a,b", "a*b", "a?b", "a<b", "a>b", "a:b\\ali",
		"a\x00b", "a\nb", "a\u007fb", "a\u0085b", "a\u200eb", "a\u202eb", "a\ufeffb", "a\xffb", "a\u00adb", "a\u3164b", "a\u2028b", "a\U000E0041b",
		"Aydın", "Groß", "Ʃſ", `CORP\Aydın`, "ﬁle", "ქეთი", "\U0001F600",
	} {
		if domain, name, ok := WindowsName(account); ok || domain != "" || name != "" {
			t.Errorf("%q is taken as %q and %q, %v", account, domain, name, ok)
		}
	}
}

// Every letter up to U+FFFF whose capital differs between Windows 11's
// RtlUpcaseUnicodeChar and Rust 1.94's to_uppercase, which the sign-in library
// uses, is refused; the letters of the languages around are not.
func TestLettersWithAnotherCapitalAreRefused(t *testing.T) {
	const measured = "00B5 00DF 0131 0149 017F 019B 01C5 01C8 01CB 01F0 01F2 023F-0240 0252 025C 0261 0264-0266 026A 026C 0282 0287 029D-029E " +
		"0345 0390 03B0 03C2 03D0-03D1 03D5-03D6 03F0-03F1 03F3 03F5 0525 0527 0529 052B 052D 052F 0587 10D0-10FA 10FD-10FF 13F8-13FD " +
		"1C80-1C88 1C8A 1D8E 1E96-1E9B 1F50 1F52 1F54 1F56 1F80-1FAF 1FB2-1FB4 1FB6-1FB7 1FBC 1FBE 1FC2-1FC4 1FC6-1FC7 1FCC 1FD2-1FD3 " +
		"1FD6-1FD7 1FE2-1FE4 1FE6-1FE7 1FF2-1FF4 1FF6-1FF7 1FFC 2C5F 2CEC 2CEE 2CF3 2D27 2D2D A661 A699 A69B A791 A793-A794 A797 A799 " +
		"A79B A79D A79F A7A1 A7A3 A7A5 A7A7 A7A9 A7B5 A7B7 A7B9 A7BB A7BD A7BF A7C1 A7C3 A7C8 A7CA A7CD A7CF A7D1 A7D3 A7D5 A7D7 A7D9 " +
		"A7DB A7F6 AB53 AB70-ABBF FB00-FB06 FB13-FB17"
	letters := 0
	for _, span := range strings.Fields(measured) {
		from, to, more := strings.Cut(span, "-")
		if !more {
			to = from
		}
		first, e := strconv.ParseInt(from, 16, 32)
		last, f := strconv.ParseInt(to, 16, 32)
		if e != nil || f != nil {
			t.Fatal(span)
		}
		for r := rune(first); r <= rune(last); r++ {
			letters++
			if !unicode.Is(upperDiffers, r) {
				t.Errorf("%U is not refused", r)
			}
		}
	}
	if letters != 327 {
		t.Fatalf("%d letters", letters)
	}
	for _, r := range "azAZ09əƏöÖğĞüÜşŞçÇİâéñøåæœžšłđþżαβωάабвяїґұқөһאبت中あア한" {
		if unicode.Is(upperDiffers, r) {
			t.Errorf("%c is refused", r)
		}
	}
}
