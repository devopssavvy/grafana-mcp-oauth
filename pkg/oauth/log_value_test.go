package oauth

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

func TestBoundedLogValue(t *testing.T) {
	t.Run("short values are unchanged", func(t *testing.T) {
		assert.Equal(t, "", BoundedLogValue(""))
		assert.Equal(t, "web-app", BoundedLogValue("web-app"))
		exact := strings.Repeat("a", maxLoggedValueBytes)
		assert.Equal(t, exact, BoundedLogValue(exact))
	})

	t.Run("long values are cut and marked", func(t *testing.T) {
		got := BoundedLogValue(strings.Repeat("a", 60*1024))
		assert.Equal(t, strings.Repeat("a", maxLoggedValueBytes)+truncatedLogMarker, got)
	})

	t.Run("cut never splits a multi-byte rune", func(t *testing.T) {
		// One ASCII byte shifts every 3-byte rune so that the byte limit falls inside a rune.
		in := "a" + strings.Repeat("€", maxLoggedValueBytes)
		got := BoundedLogValue(in)
		assert.True(t, utf8.ValidString(got))
		assert.True(t, strings.HasSuffix(got, truncatedLogMarker))
		prefix := strings.TrimSuffix(got, truncatedLogMarker)
		assert.LessOrEqual(t, len(prefix), maxLoggedValueBytes)
		assert.True(t, strings.HasPrefix(in, prefix))
		assert.Equal(t, 1+3*((maxLoggedValueBytes-1)/3), len(prefix))
	})
}
