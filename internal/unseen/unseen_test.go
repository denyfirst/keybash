package unseen

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode"
)

// The pages keep the same rule: web/unseen.test.mjs reads the same list.
func TestTheRuleIsTheList(t *testing.T) {
	var got strings.Builder
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !Rune(r) {
			continue
		}
		first := r
		for Rune(r + 1) {
			r++
		}
		fmt.Fprintf(&got, "%04X-%04X\n", first, r)
	}
	want, err := os.ReadFile("unseen.txt")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(want), "\r\n", "\n") != got.String() {
		t.Errorf("unseen.txt is not the rule's list, which is now:\n%s", got.String())
	}
}

func TestIn(t *testing.T) {
	for _, text := range []string{"a\u00adb", "\u3164", "id_rsa\U000e0041", "\u202egnp.exe", "\u2764\ufe0f", "a\tb", "\u200d"} {
		if !In(text) {
			t.Errorf("%+q passes", text)
		}
	}
	for _, text := range []string{"", "report 2025.pdf", "Rəşad Əliyev", "データ", "\u00a0\u202f", "\U0001f600", "e\u0301", "\ufffd"} {
		if In(text) {
			t.Errorf("%+q is refused", text)
		}
	}
}
