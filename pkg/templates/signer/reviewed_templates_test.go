package signer

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A template on the reviewed list is trusted for its exact bytes only.
func TestReviewedTemplates(t *testing.T) {
	sum := sha256.Sum256([]byte(pdTestTemplate))
	reviewed := reviewedTemplates
	reviewedTemplates = map[string]string{hex.EncodeToString(sum[:]): "javascript/official.yaml"}
	t.Cleanup(func() { reviewedTemplates = reviewed })

	verifier := usePDTestKey(t)
	signed := pdTestTemplate + "\n" + retiredLine

	for _, tt := range []struct {
		name string
		data string
		want bool
	}{
		{"reviewed", signed, true},
		{"reviewed, windows line endings", strings.ReplaceAll(signed, "\n", "\r\n"), true},
		{"one character changed", strings.Replace(signed, "Official", "official", 1), false},
		{"content added after the signature", signed + "\ncode:\n  - engine: [sh]", false},
		{"no signature line", pdTestTemplate, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			verified, _ := verifier.Verify([]byte(tt.data), &mockSignableTemplate{hasJavascript: true})
			require.Equal(t, tt.want, verified)
		})
	}

	t.Run("reviewed, but it imports a file", func(t *testing.T) {
		tmpl := &snapshotSignableTemplate{imports: []string{"flow.js"}, importContents: [][]byte{[]byte("http(1)")}, captured: true}
		verified, err := verifier.Verify([]byte(signed), tmpl)
		require.Error(t, err)
		require.False(t, verified)
	})
}

// An entry that the built-in list already covers, or that is not a SHA-256,
// means that the reviewed list was made from the wrong files.
func TestReviewedTemplatesList(t *testing.T) {
	for digest, path := range reviewedTemplates {
		sum, err := hex.DecodeString(digest)
		require.NoError(t, err, path)
		require.Len(t, sum, sha256.Size, path)
		require.Equal(t, strings.ToLower(digest), digest, path)
		require.False(t, isLegacyDigest([sha256.Size]byte(sum)), "%s is on the built-in list", path)
	}
}
