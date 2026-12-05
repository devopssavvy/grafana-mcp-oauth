package oauth

import "unicode/utf8"

// maxLoggedValueBytes bounds request-supplied strings written to logs, so that an unauthenticated
// caller cannot inflate log volume with oversized client_id or redirect_uri values.
const maxLoggedValueBytes = 256

const truncatedLogMarker = "...(truncated)"

// boundedLogValue returns s unchanged when it fits in maxLoggedValueBytes. Otherwise it keeps the
// longest prefix of at most maxLoggedValueBytes bytes that ends on a UTF-8 rune boundary and appends
// truncatedLogMarker.
func boundedLogValue(s string) string {
	if len(s) <= maxLoggedValueBytes {
		return s
	}
	cut := maxLoggedValueBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncatedLogMarker
}
