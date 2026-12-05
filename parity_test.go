package flagdock

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The same file the TypeScript and Python engines are tested against: every SDK must give every person the same answer.
type parityFile struct {
	Murmur []struct {
		Input string `json:"input"`
		Seed  uint32 `json:"seed"`
		Hash  uint32 `json:"hash"`
	} `json:"murmur"`
	Buckets []struct {
		Salt    string `json:"salt"`
		Value   string `json:"value"`
		Rollout int    `json:"rollout"`
		Split   int    `json:"split"`
	} `json:"buckets"`
	Ruleset  json.RawMessage  `json:"ruleset"`
	Contexts []map[string]any `json:"contexts"`
	Cases    []struct {
		Flag         string         `json:"flag"`
		Context      int            `json:"context"`
		Fallback     any            `json:"fallback"`
		ExpectedKind string         `json:"expectedKind"`
		Expect       map[string]any `json:"expect"`
	} `json:"cases"`
}

// vector finds a shared test file: in testdata/ in the published module, in packages/core in the main repository.
func vector(name string) string {
	if _, err := os.Stat("testdata/vectors/" + name); err == nil {
		return "testdata/vectors/" + name
	}
	return "../core/vectors/" + name
}

func loadJSON(t *testing.T, path string, into any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

// asMap turns a Resolution into the keys the TypeScript engine uses, leaving out the ones that are not set.
func (r Resolution) asMap() map[string]any {
	out := map[string]any{"value": r.Value, "reason": r.Reason}
	if r.ValueKey != "" {
		out["valueKey"] = r.ValueKey
	}
	if r.ErrorCode != "" {
		out["errorCode"] = r.ErrorCode
		out["errorMessage"] = r.ErrorMessage
	}
	if r.RuleID != nil {
		out["ruleId"] = *r.RuleID
	}
	if r.RuleIndex != nil {
		out["ruleIndex"] = *r.RuleIndex
	}
	if r.Prerequisite != "" {
		out["prerequisite"] = r.Prerequisite
	}
	if r.Excluded {
		out["excluded"] = true
	}
	if r.Bucket != nil {
		out["bucket"] = *r.Bucket
	}
	// Through JSON, so numbers compare as numbers whatever their Go type.
	data, _ := json.Marshal(out)
	var normal map[string]any
	_ = json.Unmarshal(data, &normal)
	return normal
}

func TestParity(t *testing.T) {
	var p parityFile
	loadJSON(t, vector("parity.json"), &p)
	for _, m := range p.Murmur {
		if got := Murmur3(m.Input, m.Seed); got != m.Hash {
			t.Errorf("Murmur3(%q, %d) = %d, want %d", m.Input, m.Seed, got, m.Hash)
		}
	}
	for _, b := range p.Buckets {
		if got := RolloutBucket(b.Salt, b.Value); got != b.Rollout {
			t.Errorf("RolloutBucket(%q, %q) = %d, want %d", b.Salt, b.Value, got, b.Rollout)
		}
		if got := SplitBucket(b.Salt, b.Value); got != b.Split {
			t.Errorf("SplitBucket(%q, %q) = %d, want %d", b.Salt, b.Value, got, b.Split)
		}
	}
	rs, err := ParseRuleset(p.Ruleset)
	if err != nil {
		t.Fatal(err)
	}
	wrong := 0
	for _, c := range p.Cases {
		got := Evaluate(rs, c.Flag, p.Contexts[c.Context], c.Fallback, c.ExpectedKind).asMap()
		if !reflect.DeepEqual(got, c.Expect) {
			wrong++
			if wrong <= 5 {
				t.Errorf("%s for %v:\n got  %v\n want %v", c.Flag, p.Contexts[c.Context], got, c.Expect)
			}
		}
	}
	if wrong > 0 {
		t.Errorf("%d of %d flag checks differ", wrong, len(p.Cases))
	}
}

func TestSharedVectors(t *testing.T) {
	var rs Ruleset
	raw, _ := os.ReadFile(vector("ruleset.json"))
	if err := json.Unmarshal(raw, &rs); err != nil {
		t.Fatal(err)
	}
	rs.prepare()
	var cases []struct {
		Name         string         `json:"name"`
		Flag         string         `json:"flag"`
		Context      map[string]any `json:"context"`
		Fallback     any            `json:"fallback"`
		ExpectedKind string         `json:"expectedKind"`
		Expect       map[string]any `json:"expect"`
	}
	loadJSON(t, vector("cases.json"), &cases)
	for _, c := range cases {
		got := Evaluate(&rs, c.Flag, c.Context, c.Fallback, c.ExpectedKind).asMap()
		for k, want := range c.Expect {
			if !reflect.DeepEqual(got[k], want) {
				t.Errorf("%s: %s = %v, want %v", c.Name, k, got[k], want)
			}
		}
	}
}

func TestJSNumberString(t *testing.T) {
	for n, want := range map[float64]string{
		0: "0", 42: "42", 4.5: "4.5", 0.1: "0.1", 1.0 / 3: "0.3333333333333333", 1e21: "1e+21", 1e-7: "1e-7",
		1.23e-18: "1.23e-18", 0.000001: "0.000001", 123456789012345680000: "123456789012345680000", 1.5e300: "1.5e+300", -2.5: "-2.5",
	} {
		if got := JSNumberString(n); got != want {
			t.Errorf("JSNumberString(%v) = %q, want %q", n, got, want)
		}
	}
}

func TestGoValuesInTheContext(t *testing.T) {
	rs := &Ruleset{Flags: map[string]*Flag{
		"f": {Key: "f", Kind: "boolean", Enabled: true, Values: map[string]any{"on": true, "off": false}, OffValue: "off", DefaultValue: "off", MatchValue: "on",
			Rules: []Rule{{Type: "everyone", Conditions: []Condition{{Attribute: "roles", Op: "is_one_of", Values: []any{"admin"}}, {Attribute: "seats", Op: "greater_than", Values: []any{10}}}}}},
	}}
	rs.prepare()
	ctx := map[string]any{"roles": []string{"viewer", "admin"}, "seats": int32(11)}
	if r := Evaluate(rs, "f", ctx, false, "boolean"); r.Value != true {
		t.Errorf("a []string and an int32 should match, got %+v", r)
	}
	ctx["seats"] = uint8(3)
	if r := Evaluate(rs, "f", ctx, false, "boolean"); r.Value != false {
		t.Errorf("3 seats should not match, got %+v", r)
	}
}
