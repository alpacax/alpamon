package file

import (
	"crypto/rand"
	"unicode/utf8"
)

func temporaryWriteName(base string) string {
	suffix := ".alpamon-" + rand.Text()
	// Leave room for the prefix and suffix without splitting a UTF-8 rune.
	end := min(len(base), 254-len(suffix))
	for end > 0 && end < len(base) && !utf8.RuneStart(base[end]) {
		end--
	}
	return "." + base[:end] + suffix
}
