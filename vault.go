package guardrails

import (
	"fmt"
	"sort"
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
// A Vault is safe for concurrent use.
type Vault struct {
	mu            sync.Mutex
	byOriginal    map[string]string // original value -> placeholder
	byPlaceholder map[string]string // placeholder -> original value
	counts        map[string]int    // per-label counter for stable numbering
}

// NewVault returns an empty Vault.
func NewVault() *Vault {
	return &Vault{
		byOriginal:    map[string]string{},
		byPlaceholder: map[string]string{},
		counts:        map[string]int{},
	}
}

// Placeholder returns a stable placeholder for original, labeled by label (for
// example "EMAIL" -> "[EMAIL_1]"). The same original always maps to the same
// placeholder within a Vault, so a value appearing twice is replaced
// consistently and restores correctly.
func (v *Vault) Placeholder(label, original string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if p, ok := v.byOriginal[original]; ok {
		return p
	}
	if label == "" {
		label = "REDACTED"
	}
	v.counts[label]++
	p := fmt.Sprintf("[%s_%d]", label, v.counts[label])
	v.byOriginal[original] = p
	v.byPlaceholder[p] = original
	return p
}

// Restore replaces every stored placeholder in text with its original value.
// Placeholders are applied longest-first so one placeholder cannot partially
// overlap another (e.g. [EMAIL_1] before [EMAIL_12] would be wrong otherwise).
func (v *Vault) Restore(text string) string {
	v.mu.Lock()
	placeholders := make([]string, 0, len(v.byPlaceholder))
	for p := range v.byPlaceholder {
		placeholders = append(placeholders, p)
	}
	originals := make(map[string]string, len(v.byPlaceholder))
	for p, o := range v.byPlaceholder {
		originals[p] = o
	}
	v.mu.Unlock()

	sort.Slice(placeholders, func(i, j int) bool {
		return len(placeholders[i]) > len(placeholders[j])
	})
	for _, p := range placeholders {
		text = strings.ReplaceAll(text, p, originals[p])
	}
	return text
}

// Len reports how many distinct values the Vault holds.
func (v *Vault) Len() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.byPlaceholder)
}
