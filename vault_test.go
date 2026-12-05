package guardrails

import (
	"fmt"
	"strings"
	"testing"
)

func TestVaultStablePlaceholders(t *testing.T) {
	v := NewVault()
	p1 := v.Placeholder("EMAIL", "a@b.com")
	p2 := v.Placeholder("EMAIL", "c@d.com")
	p1again := v.Placeholder("EMAIL", "a@b.com")

	if !strings.HasPrefix(p1, "[EMAIL_1_") || !strings.HasPrefix(p2, "[EMAIL_2_") {
		t.Errorf("placeholders = %q, %q", p1, p2)
	}
	if p1again != p1 {
		t.Errorf("same value got a new placeholder: %q vs %q", p1again, p1)
	}
	if v.Len() != 2 {
		t.Errorf("Len = %d, want 2", v.Len())
	}
}

func TestVaultRestoreLongestFirst(t *testing.T) {
	v := NewVault()
	// Create ten distinct values so [X_1] is a prefix of [X_10]: restoring must
	// replace the longer placeholder first or [X_10] would be corrupted.
	for i := 1; i <= 10; i++ {
		v.Placeholder("X", fmt.Sprintf("value%d", i))
	}
	p1 := v.Placeholder("X", "value1")   // [X_1]
	p10 := v.Placeholder("X", "value10") // [X_10]
	text := "a " + p1 + " b " + p10 + " c"
	if got := v.Restore(text); got != "a value1 b value10 c" {
		t.Errorf("Restore = %q (p1=%s p10=%s)", got, p1, p10)
	}
}

func TestVaultRestoreDoesNotReprocessOriginals(t *testing.T) {
	v := NewVault()
	pB := v.Placeholder("B", "another secret") // [B_1_nonce]
	pA := v.Placeholder("A", "token "+pB)      // A's original literally contains pB
	// Restoring A must yield its original verbatim, not recurse into pB.
	if got := v.Restore(pA); got != "token "+pB {
		t.Errorf("restore reprocessed the inserted original: %q", got)
	}
}

func TestVaultRestoreUnknownUnchanged(t *testing.T) {
	v := NewVault()
	if got := v.Restore("nothing to restore"); got != "nothing to restore" {
		t.Errorf("Restore = %q", got)
	}
}
