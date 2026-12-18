package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
)

// Regression tests for #1681: the byte-budget cuts in the Ghidra clip and the
// triage error line landed inside a multi-byte rune, so the model request and the
// activity log received U+FFFD in place of the last character before the
// truncation notice. Every case below splits a rune at the budget on purpose and
// asserts the result is valid UTF-8, keeps the notice, and keeps the byte budget.

func ghidraClipNotice() string {
	return "\n... result truncated at " + strconv.Itoa(ghidraMaxToolBytes) +
		" bytes; narrow the query with offset/limit or a search term"
}

func TestClipToolJSONCutsOnRuneBoundary(t *testing.T) {
	tests := []struct {
		name string
		// fill is the number of ASCII bytes before r; the budget then falls in
		// the middle of r (fill+rune > budget) or right after it (fill+rune == budget).
		fill int
		r    string
	}{
		{name: "two-byte rune split", fill: ghidraMaxToolBytes - 1, r: "é"},
		{name: "three-byte rune split", fill: ghidraMaxToolBytes - 2, r: "€"},
		{name: "four-byte rune split", fill: ghidraMaxToolBytes - 1, r: "😀"},
		{name: "rune ends exactly at the budget", fill: ghidraMaxToolBytes - 3, r: "€"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := strings.Repeat("a", tt.fill) + tt.r + `"}tail`
			out := clipToolJSON(json.RawMessage(in))

			if !utf8.ValidString(out) {
				t.Fatalf("clipped result is not valid UTF-8: %q", out)
			}
			notice := ghidraClipNotice()
			if !strings.HasSuffix(out, notice) {
				t.Fatalf("clipped result lost the truncation notice: %q", out)
			}
			head := strings.TrimSuffix(out, notice)
			if len(head) > ghidraMaxToolBytes {
				t.Fatalf("head is %d bytes, budget is %d", len(head), ghidraMaxToolBytes)
			}
			if !utf8.ValidString(head) {
				t.Fatalf("head is not valid UTF-8: %q", head)
			}

			wantHead := strings.Repeat("a", tt.fill)
			// A rune that fits inside the budget is kept; one that would be split
			// is dropped whole. Either way the head is a prefix of the input.
			if tt.fill+len(tt.r) == ghidraMaxToolBytes {
				wantHead += tt.r
			}
			if head != wantHead {
				t.Fatalf("head = %q (last rune %q), want %q", tailOf(head), lastRune(head), tailOf(wantHead))
			}
		})
	}
}

// A result that already fits is returned byte for byte, notice-free.
func TestClipToolJSONLeavesShortResultAlone(t *testing.T) {
	in := `{"symbol":"café","note":"€"}`
	if got := clipToolJSON(json.RawMessage(in)); got != in {
		t.Fatalf("clipToolJSON changed an in-budget result: %q", got)
	}
}

func TestTriageFirstLineCutsOnRuneBoundary(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "two-byte rune split", in: strings.Repeat("a", 199) + "é tail", want: strings.Repeat("a", 199)},
		{name: "four-byte rune split", in: strings.Repeat("a", 199) + "😀 tail", want: strings.Repeat("a", 199)},
		{name: "rune ends exactly at the budget", in: strings.Repeat("a", 197) + "€", want: strings.Repeat("a", 197) + "€"},
		{name: "first line only", in: strings.Repeat("a", 199) + "é\nsecond line", want: strings.Repeat("a", 199)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := triageFirstLine([]byte(tt.in))
			if !utf8.ValidString(got) {
				t.Fatalf("triageFirstLine returned invalid UTF-8: %q", got)
			}
			if got != tt.want {
				t.Fatalf("triageFirstLine = %q, want %q", got, tt.want)
			}
			if len(got) > 200 {
				t.Fatalf("triageFirstLine kept %d bytes, budget is 200", len(got))
			}
		})
	}
}

func TestClipBodyCutsOnRuneBoundary(t *testing.T) {
	in := strings.Repeat("a", 4095) + "é tail"
	got := clipBody(in)
	if !utf8.ValidString(got) {
		t.Fatalf("clipBody returned invalid UTF-8: %q", got)
	}
	if !strings.HasPrefix(got, strings.Repeat("a", 4095)+"…(truncated, ") {
		t.Fatalf("clipBody lost the head or the notice: %q", got)
	}
}

// Read clips an over-long line at confinedMaxLineLen; the clip must not split the
// rune that straddles the cap.
func TestConfinedReadLineClipKeepsRuneBoundary(t *testing.T) {
	f := newConfinedFixture(t)
	line := strings.Repeat("a", confinedMaxLineLen-1) + "é" + "tail"
	if res := f.call(t, "Write", map[string]any{"file_path": "long.txt", "content": line}); res.IsError {
		t.Fatalf("write failed: %s", res.Flatten())
	}
	out := f.call(t, "Read", map[string]any{"file_path": "long.txt"}).Flatten()
	if !utf8.ValidString(out) {
		t.Fatalf("Read returned invalid UTF-8: %q", out)
	}
	if !strings.Contains(out, "… [line truncated]") {
		t.Fatalf("Read did not mark the clipped line: %q", tailOf(out))
	}
	if want := strings.Repeat("a", confinedMaxLineLen-1) + "… [line truncated]"; !strings.Contains(out, want) {
		t.Fatalf("clipped line = %q, want prefix %q", tailOf(out), tailOf(want))
	}
}

// confinedReadCapture cuts at the last newline when there is one. A result whose
// first line is longer than the output budget has no newline to cut at and falls
// back to a byte cut; that fallback must stay on a rune boundary too.
func TestConfinedReadCaptureKeepsRuneBoundaryWithoutNewline(t *testing.T) {
	limit := actool.MaxOutput(nil) + confinedReadOutputBonus
	in := strings.Repeat("a", limit-1) + "€tail"
	got := confinedReadCapture(nil, in, 0)
	if !utf8.ValidString(got) {
		t.Fatalf("confinedReadCapture returned invalid UTF-8: %q", got)
	}
	if !strings.Contains(got, "Read truncated to fit the output limit") {
		t.Fatalf("confinedReadCapture lost the continuation notice: %q", tailOf(got))
	}
	if !strings.HasPrefix(got, strings.Repeat("a", limit-1)) {
		t.Fatalf("confinedReadCapture dropped bytes inside the budget: %q", tailOf(got))
	}
}

func TestCutRunesBytesAliasesInput(t *testing.T) {
	b := []byte(strings.Repeat("a", 4) + "€")
	cut := cutRunesBytes(b, 5)
	if len(cut) != 4 || &cut[0] != &b[0] {
		t.Fatalf("cutRunesBytes copied or mis-cut: %q", cut)
	}
	if got := cutRunesBytes(b, len(b)+10); len(got) != len(b) {
		t.Fatalf("cutRunesBytes changed an in-budget buffer: %q", got)
	}
}

// A terminal pane is trimmed from the front: the kept window must start on a
// rune boundary, so a rune straddling the cut is dropped whole.
func TestCutRunesTailKeepsRuneBoundary(t *testing.T) {
	tests := []struct {
		name string
		in   string
		n    int
		want string
	}{
		{name: "run starts on a rune", in: "abcéxy", n: 4, want: "éxy"},
		{name: "three-byte rune split at the front", in: "abc€xy", n: 4, want: "xy"},
		{name: "four-byte rune split at the front", in: "ab😀xy", n: 5, want: "xy"},
		{name: "in-budget string is untouched", in: "abcé", n: 10, want: "abcé"},
		{name: "zero budget", in: "abcé", n: 0, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := cutRunesTail(tt.in, tt.n)
			if !utf8.ValidString(got) {
				t.Fatalf("cutRunesTail returned invalid UTF-8: %q", got)
			}
			if got != tt.want {
				t.Fatalf("cutRunesTail(%q, %d) = %q, want %q", tt.in, tt.n, got, tt.want)
			}
			if len(got) > tt.n && tt.n > 0 && len(tt.in) > tt.n {
				t.Fatalf("cutRunesTail kept %d bytes, budget is %d", len(got), tt.n)
			}
		})
	}
}

// tailOf returns the last few bytes plus the length, for failure messages that
// would otherwise print 96 KiB.
func tailOf(s string) string {
	const keep = 40
	if len(s) <= keep {
		return s
	}
	return "…" + s[len(s)-keep:]
}

func lastRune(s string) string {
	r, _ := utf8.DecodeLastRuneInString(s)
	return string(r)
}
