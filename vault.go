package guardrails

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// Vault holds the mapping between anonymized placeholders and the original
// values they replaced, so a value redacted out of an LLM's input can be
// restored in its output. Create one per request, wire it into an Anonymize
// scanner (run on the input), and call [Vault.Restore] on the output.
//
//	v := guardrails.NewVault()
//	in := guardrails.New(guardrails.WithScanner(scanners.NewAnonymize(v), guardrails.ActionRedact))
//	clean := in.Scan(ctx, userInput)        // clean.Content has placeholders; v is populated
//	answer := llm(clean.Content)            // the model never sees the originals
//	final := v.Restore(answer)              // placeholders swapped back
//
// Each vault stamps its placeholders with a random nonce ([EMAIL_1_a1b2c3d4]),
// so a placeholder cannot collide with literal text that was already in the
// input and restoration only touches values this vault created. A Vault is safe
// for concurrent use.
type Vault struct {
	mu            sync.Mutex
	nonce         string
	re            *regexp.Regexp
	byOriginal    map[string]string // original value -> placeholder
	byPlaceholder map[string]string // placeholder -> original value
	counts        map[string]int    // per-label counter for stable numbering
}

// NewVault returns an empty Vault with a fresh random nonce.
func NewVault() *Vault {
	nonce := randomNonce()
	return &Vault{
		nonce:         nonce,
		re:            regexp.MustCompile(`\[[A-Za-z0-9_]+_` + nonce + `\]`),
		byOriginal:    map[string]string{},
		byPlaceholder: map[string]string{},
		counts:        map[string]int{},
	}
}

// Placeholder returns a stable placeholder for original, labeled by label (for
// example "EMAIL" -> "[EMAIL_1_<nonce>]"). The same original always maps to the
// same placeholder within a vault, so a value appearing twice is replaced
// consistently and restores correctly.
func (v *Vault) Placeholder(label, original string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if p, ok := v.byOriginal[original]; ok {
		return p
	}
	label = sanitizeLabel(label)
	v.counts[label]++
	p := fmt.Sprintf("[%s_%d_%s]", label, v.counts[label], v.nonce)
	v.byOriginal[original] = p
	v.byPlaceholder[p] = original
	return p
}

// Restore replaces every placeholder this vault created with its original value,
// in a single pass: it matches only this vault's placeholders (by their nonce)
// in the given text and never reprocesses the originals it inserts, so a value
// that itself contains placeholder-like text is restored verbatim.
func (v *Vault) Restore(text string) string {
	v.mu.Lock()
	snap := make(map[string]string, len(v.byPlaceholder))
	for p, o := range v.byPlaceholder {
		snap[p] = o
	}
	re := v.re
	v.mu.Unlock()

	return re.ReplaceAllStringFunc(text, func(m string) string {
		if o, ok := snap[m]; ok {
			return o
		}
		return m // a placeholder-shaped string this vault did not create
	})
}

// Len reports how many distinct values the Vault holds.
func (v *Vault) Len() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.byPlaceholder)
}

// sanitizeLabel keeps a label to [A-Za-z0-9_] so it cannot break the placeholder
// shape the restore regex relies on.
func sanitizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			return r
		default:
			return '_'
		}
	}, label)
	if label == "" {
		return "REDACTED"
	}
	return label
}

// randomNonce returns 8 hex characters, or a fixed fallback if the system RNG
// is unavailable (restoration still works within a single process run).
func randomNonce() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(b)
}
