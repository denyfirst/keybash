// Package unseen knows the characters that draw nothing, or that turn the
// text after them. Two names that differ only in one look the same, and a
// line can read as another, so Keybash takes none in the names and reasons it
// keeps, and its pages show each one of a server's as a mark
// (web/unseen.mjs, the same rule).
package unseen

import (
	"strings"
	"unicode"
)

// Rune reports whether r is one: Unicode's control and format characters, its
// line and paragraph separators, and all it calls default ignorable.
func Rune(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// In reports whether text holds one.
func In(text string) bool { return strings.ContainsFunc(text, Rune) }
