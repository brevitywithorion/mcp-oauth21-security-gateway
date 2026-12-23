package guardrails

import (
	"strings"
	"testing"
)

func TestRedactorScrubsPIIAndSecrets(t *testing.T) {
	t.Parallel()

	redactor, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}

	jwtFixture := strings.Join([]string{
		"eyJhbGciOiJFZERTQSJ9",
		"eyJzdWIiOiJhZ2VudDoxIn0",
		"c2lnbmF0dXJlMTIzNDU",
	}, ".")
	awsKeyFixture := "AKIA" + "ABCDEFGHIJKLMNOP"

	tests := []struct {
		name        string
		input       string
		replacement string
	}{
		{name: "email", input: "contact alice@example.com now", replacement: "[REDACTED:email]"},
		{name: "bearer token", input: "Authorization: Bearer abcdefgh12345678", replacement: "Bearer [REDACTED:token]"},
		{name: "JWT", input: "token " + jwtFixture, replacement: "[REDACTED:token]"},
		{name: "API key assignment", input: `api_key="supersecretvalue123"`, replacement: "[REDACTED:secret]"},
		{name: "known key prefix", input: "key " + awsKeyFixture, replacement: "[REDACTED:secret]"},
		{name: "SSN", input: "ssn 123-45-6789", replacement: "[REDACTED:government_id]"},
		{name: "grouped government id", input: "id 1234 5678 9012", replacement: "[REDACTED:government_id]"},
		{name: "passport-like id", input: "passport A12345678", replacement: "[REDACTED:government_id]"},
		{name: "credit card", input: "card 4111 1111 1111 1111", replacement: "[REDACTED:card]"},
		{name: "phone", input: "call +1 415-555-2671", replacement: "[REDACTED:phone]"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := redactor.ScrubString(test.input)
			if !strings.Contains(got, test.replacement) {
				t.Errorf("ScrubString(%q) = %q, want replacement %q", test.input, got, test.replacement)
			}
			if got == test.input {
				t.Errorf("ScrubString(%q) did not change input", test.input)
			}
		})
	}

	clean := "ordinary support ticket text"
	if got := redactor.ScrubString(clean); got != clean {
		t.Errorf("ScrubString(clean) = %q, want %q", got, clean)
	}
}

func TestScrubDeepCopiesAndDoesNotMutateInput(t *testing.T) {
	t.Parallel()

	redactor, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}
	original := map[string]any{
		"email": "alice@example.com",
		"nested": map[string]any{
			"phone": "+1 415-555-2671",
			"list":  []any{"bob@example.com", 42, true},
		},
	}
	scrubbed, ok := redactor.Scrub(original).(map[string]any)
	if !ok {
		t.Fatal("Scrub() did not return map[string]any")
	}
	if original["email"] != "alice@example.com" {
		t.Fatal("Scrub mutated original map")
	}
	if scrubbed["email"] != "[REDACTED:email]" {
		t.Errorf("scrubbed email = %v", scrubbed["email"])
	}
	nested := scrubbed["nested"].(map[string]any)
	list := nested["list"].([]any)
	if list[0] != "[REDACTED:email]" || list[1] != float64(42) && list[1] != 42 {
		t.Errorf("scrubbed list = %+v", list)
	}
}

func TestRedactArgumentsPolicyStrategies(t *testing.T) {
	t.Parallel()

	redactorA, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}
	redactorB, err := NewRedactor([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatalf("NewRedactor(B) error = %v", err)
	}

	arguments := map[string]any{
		"tenant": "acme",
		"customer": map[string]any{
			"email": "alice@example.com",
			"phone": "+1 415-555-2671",
			"ssn":   "123-45-6789",
		},
		"internal_notes": "secret note",
		"card":           map[string]any{"number": "4111 1111 1111 1111"},
	}
	rules := []RedactionRule{
		{Argument: "arguments.customer.email", Strategy: "mask"},
		{Argument: "arguments.customer.phone", Strategy: "hash"},
		{Argument: "arguments.internal_notes", Strategy: "remove"},
		{Argument: "arguments.customer.ssn", Strategy: "mask"},
		{Argument: "arguments.missing.path", Strategy: "remove"},
		{Argument: "malformed", Strategy: "remove"},
	}

	got := redactorA.RedactArguments(arguments, rules)
	customer := got["customer"].(map[string]any)
	if customer["email"] != "****.com" {
		t.Errorf("masked email = %v, want ****.com", customer["email"])
	}
	hashA, ok := customer["phone"].(string)
	if !ok || !strings.HasPrefix(hashA, "hmac-sha256:") {
		t.Fatalf("hashed phone = %v, want hmac-sha256 prefix", customer["phone"])
	}
	if strings.Contains(hashA, "415") {
		t.Fatalf("hashed value leaks raw phone: %q", hashA)
	}
	if customer["ssn"] != "****6789" {
		t.Errorf("masked ssn = %v, want ****6789", customer["ssn"])
	}
	if _, exists := got["internal_notes"]; exists {
		t.Error("remove strategy left internal_notes present")
	}
	if got["tenant"] != "acme" {
		t.Errorf("tenant = %v, want acme", got["tenant"])
	}
	if card := got["card"].(map[string]any); card["number"] == "4111 1111 1111 1111" || !strings.Contains(card["number"].(string), "[REDACTED:card]") {
		t.Errorf("raw credit card number was not scrubbed: %v", card["number"])
	}
	if originalCustomer := arguments["customer"].(map[string]any); originalCustomer["email"] != "alice@example.com" {
		t.Fatal("RedactArguments mutated original arguments")
	}
	if arguments["internal_notes"] != "secret note" {
		t.Fatal("RedactArguments removed key from original arguments")
	}

	hashedB := redactorB.RedactArguments(map[string]any{
		"customer": map[string]any{"phone": "+1 415-555-2671"},
	}, []RedactionRule{{Argument: "arguments.customer.phone", Strategy: "hash"}})
	if hashedB["customer"].(map[string]any)["phone"] == hashA {
		t.Fatal("hash strategy did not use the configured key")
	}
}

func TestRedactorValidationAndEdgeCases(t *testing.T) {
	t.Parallel()

	if _, err := NewRedactor(nil); err == nil {
		t.Fatal("NewRedactor(nil) error = nil, want error")
	}
	if _, err := NewRedactor([]byte("short")); err == nil {
		t.Fatal("NewRedactor(short key) error = nil, want error")
	}
	redactor, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}

	masked := redactor.RedactArguments(map[string]any{"x": map[string]any{"short": "abc"}}, []RedactionRule{
		{Argument: "arguments.x.short", Strategy: "mask"},
	})
	if masked["x"].(map[string]any)["short"] != "****" {
		t.Errorf("short mask = %v, want ****", masked["x"].(map[string]any)["short"])
	}

	unknown := redactor.RedactArguments(map[string]any{"value": "keep"}, []RedactionRule{
		{Argument: "arguments.value", Strategy: "unknown"},
	})
	if unknown["value"] != "keep" {
		t.Errorf("unknown strategy changed value: %v", unknown["value"])
	}

	nonMap := redactor.RedactArguments(map[string]any{"value": "keep"}, []RedactionRule{
		{Argument: "arguments.value.child", Strategy: "remove"},
	})
	if nonMap["value"] != "keep" {
		t.Errorf("non-map traversal changed value: %v", nonMap["value"])
	}

	hashNonString := redactor.RedactArguments(map[string]any{"count": 42}, []RedactionRule{
		{Argument: "arguments.count", Strategy: "hash"},
	})
	if value, ok := hashNonString["count"].(string); !ok || !strings.HasPrefix(value, "hmac-sha256:") {
		t.Errorf("non-string hash = %v", hashNonString["count"])
	}

	nilArgs := redactor.RedactArguments(nil, []RedactionRule{{Argument: "arguments.x", Strategy: "remove"}})
	if len(nilArgs) != 0 {
		t.Errorf("RedactArguments(nil) = %v, want empty map", nilArgs)
	}
	if got := redactor.Scrub([]any{"alice@example.com", 5}); len(got.([]any)) != 2 {
		t.Errorf("Scrub(slice) = %v", got)
	}
}

func TestRedactArgumentsInsideListsAndNestedLists(t *testing.T) {
	t.Parallel()

	redactor, err := NewRedactor([]byte("test-hash-key-0123456789"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}
	original := map[string]any{
		"customers": []any{
			map[string]any{
				"id":    "c1",
				"notes": "private-note-1234",
				"ssn":   "123-45-6789",
				"token": "internal-only",
			},
			map[string]any{
				"id":    "c2",
				"notes": "second-note-5678",
				"ssn":   "987-65-4321",
				"token": "remove-me",
			},
			"non-object-entry",
			nil,
		},
		"groups": []any{
			map[string]any{
				"members": []any{
					[]any{
						map[string]any{"notes": "nested-secret-9999"},
					},
				},
			},
		},
	}

	rules := []RedactionRule{
		{Argument: "arguments.customers.notes", Strategy: "mask"},
		{Argument: "arguments.customers.ssn", Strategy: "hash"},
		{Argument: "arguments.customers.token", Strategy: "remove"},
		{Argument: "arguments.groups.members.notes", Strategy: "mask"},
	}

	redacted := redactor.RedactArguments(original, rules)

	customers := redacted["customers"].([]any)
	c1 := customers[0].(map[string]any)
	if c1["notes"] != "****1234" {
		t.Fatalf("c1.notes = %v, want ****1234", c1["notes"])
	}
	if ssn, ok := c1["ssn"].(string); !ok || !strings.HasPrefix(ssn, "hmac-sha256:") || strings.Contains(ssn, "123-45-6789") {
		t.Fatalf("c1.ssn = %v, want hmac-sha256 digest", c1["ssn"])
	}
	if _, exists := c1["token"]; exists {
		t.Fatalf("c1.token still present after remove: %+v", c1)
	}

	c2 := customers[1].(map[string]any)
	if c2["notes"] != "****5678" {
		t.Fatalf("c2.notes = %v, want ****5678", c2["notes"])
	}
	if ssn, ok := c2["ssn"].(string); !ok || !strings.HasPrefix(ssn, "hmac-sha256:") || strings.Contains(ssn, "987-65-4321") {
		t.Fatalf("c2.ssn = %v, want hmac-sha256 digest", c2["ssn"])
	}
	if _, exists := c2["token"]; exists {
		t.Fatalf("c2.token still present after remove: %+v", c2)
	}

	nested := redacted["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].([]any)[0].(map[string]any)
	if nested["notes"] != "****9999" {
		t.Fatalf("nested.notes = %v, want ****9999", nested["notes"])
	}

	// Verify the original arguments passed to the upstream MCP server were not mutated.
	origCustomers := original["customers"].([]any)
	origC1 := origCustomers[0].(map[string]any)
	if origC1["notes"] != "private-note-1234" || origC1["ssn"] != "123-45-6789" || origC1["token"] != "internal-only" {
		t.Fatalf("original c1 was mutated: %+v", origC1)
	}
	origNested := original["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].([]any)[0].(map[string]any)
	if origNested["notes"] != "nested-secret-9999" {
		t.Fatalf("original nested entry was mutated: %+v", origNested)
	}
}
