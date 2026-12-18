package agent

import "unicode/utf8"

// Byte budgets in this package bound what leaves the process: a tool result
// handed to the model (ghidraMaxToolBytes), a log line (clipBody), a line of a
// confined Read, a summary column. They are counted in bytes on purpose, but a
// plain s[:n] on such a budget can land inside a multi-byte rune — a non-ASCII
// symbol or string from a decompiled binary, a CJK summary, a localized error
// page. The tail then reaches the model as U+FFFD (json.Marshal replaces it) or
// the activity log as U+FFFD (db.utf8Clean replaces it), so the last character
// before the truncation notice is lost.
//
// cutRunes and cutRunesBytes keep the budget and the notice exactly as before,
// and move only the cut: the result is at most n bytes and ends on a complete
// rune.

// cutRunes truncates s to at most n BYTES without splitting a multi-byte rune.
// n <= 0 means "no cap"; capText relies on that.
func cutRunes(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[:runeCutAt(s, n)]
}

// cutRunesBytes is cutRunes for a wire buffer. A json.RawMessage from the Ghidra
// sidecar is already []byte, so converting it to a string only to slice the head
// back copies the whole result for nothing. The returned slice aliases b.
func cutRunesBytes(b []byte, n int) []byte {
	if n <= 0 || len(b) <= n {
		return b
	}
	return b[:runeCutAt(b, n)]
}

// runeCutAt returns the largest cut <= n that does not land inside a rune.
// utf8.RuneStart is false for a continuation byte (0b10xxxxxx) and for the
// start of an invalid sequence, so stepping back to the first true start either
// keeps a whole rune or drops the bytes a broken rune would have used. Callers
// check len > n first, so the index is in range.
func runeCutAt[T string | []byte](b T, n int) int {
	cut := n
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return cut
}

// cutRunesTail keeps the last n BYTES of s, starting on a rune boundary. A
// terminal pane is trimmed from the front, where s[len(s)-n:] can begin inside a
// multi-byte rune; the completed rune that straddles the cut is dropped instead.
func cutRunesTail(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	cut := len(s) - n
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return s[cut:]
}
