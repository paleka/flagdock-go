package flagdock

import (
	"encoding/json"
	"math"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The flag engine, ported line by line from @flagdock/core. Pure and synchronous: no I/O, no clock and no
// randomness, so this SDK, the edge and every other SDK give every person the same answer. parity_test.go checks
// it against thousands of answers worked out by the TypeScript engine (packages/core/vectors/parity.json).

// Ruleset is everything one environment needs to evaluate its flags.
type Ruleset struct {
	Version   int64                `json:"version"`
	Flags     map[string]*Flag     `json:"flags"`
	Audiences map[string]*Audience `json:"audiences"`
}

// Flag is one flag's configuration in one environment.
type Flag struct {
	Key          string         `json:"key"`
	Kind         string         `json:"kind"`
	Enabled      bool           `json:"enabled"`
	Values       map[string]any `json:"values"`
	OffValue     string         `json:"offValue"`
	DefaultValue string         `json:"defaultValue"`
	MatchValue   string         `json:"matchValue"`
	Rules        []Rule         `json:"rules"`
	// Prerequisites are flags that must be switched on and give one of the listed values first. When one does
	// not, this flag serves its off value with the reason PREREQUISITE_FAILED.
	Prerequisites []Prerequisite `json:"prerequisites"`
}

// Prerequisite is another flag, in the same environment, that must give one of Values before a flag's rules
// are looked at.
type Prerequisite struct {
	Flag   string   `json:"flag"`
	Values []string `json:"values"`
}

// MaxPrerequisiteDepth is how many flags deep prerequisites may go. Deeper chains, and loops, are broken.
const MaxPrerequisiteDepth = 10

// Rule is one targeting rule of a flag.
type Rule struct {
	ID         *string     `json:"id"`
	Type       string      `json:"type"`
	Conditions []Condition `json:"conditions"`
	Audiences  []string    `json:"audiences"`
	Users      []string    `json:"users"`
	Percentage *float64    `json:"percentage"`
	BucketBy   *string     `json:"bucketBy"`
	Salt       *string     `json:"salt"`
	Serve      *Serve      `json:"serve"`
	// Slices limit the rule to people whose bucket for each salt is in [From, To): tests that must not share
	// people (exclusion groups) and a holdout kept out of every test.
	Slices []RuleSlice `json:"slices"`
}

// RuleSlice is one slice of people a rule is limited to.
type RuleSlice struct {
	Salt string  `json:"salt"`
	From float64 `json:"from"`
	To   float64 `json:"to"`
}

// Serve is what a matching rule hands out: one value, or several by weight.
type Serve struct {
	Value    *string
	Split    []SplitPart
	HasSplit bool
}

// SplitPart is one value of a split and its weight.
type SplitPart struct {
	Value  string  `json:"value"`
	Weight float64 `json:"weight"`
}

// UnmarshalJSON tells a split from a single value by the presence of "split", as the TypeScript engine does.
func (s *Serve) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if split, ok := raw["split"]; ok {
		s.HasSplit = true
		if err := json.Unmarshal(split, &s.Split); err != nil {
			return err
		}
	}
	if value, ok := raw["value"]; ok {
		if err := json.Unmarshal(value, &s.Value); err != nil {
			return err
		}
	}
	return nil
}

// MarshalJSON writes a Serve back the way it was read.
func (s Serve) MarshalJSON() ([]byte, error) {
	out := map[string]any{}
	if s.HasSplit {
		out["split"] = s.Split
	}
	if s.Value != nil {
		out["value"] = *s.Value
	}
	return json.Marshal(out)
}

// Condition is one check against an attribute of the person or request being evaluated.
type Condition struct {
	Attribute  string `json:"attribute"`
	Op         string `json:"op"`
	Values     []any  `json:"values"`
	IgnoreCase bool   `json:"ignoreCase,omitempty"`
	Negate     bool   `json:"negate,omitempty"`
}

// Audience is a named group of people: everyone on its list, and everyone for whom all conditions hold.
type Audience struct {
	Key             string      `json:"key"`
	Conditions      []Condition `json:"conditions"`
	Members         []any       `json:"members,omitempty"`
	MemberAttribute *string     `json:"memberAttribute,omitempty"`

	members map[string]struct{}
}

// Resolution is what one flag returns for one context, and why.
type Resolution struct {
	Value        any
	ValueKey     string // empty when the fallback was returned
	Reason       string // DISABLED, TARGETING_MATCH, SPLIT, DEFAULT, PREREQUISITE_FAILED or ERROR
	ErrorCode    string // FLAG_NOT_FOUND, TYPE_MISMATCH or GENERAL
	ErrorMessage string
	RuleID       *string
	RuleIndex    *int
	Bucket       *int
	Prerequisite string // with PREREQUISITE_FAILED: the prerequisite flag that did not give a listed value
	// Excluded is true when a rule's slice kept this person out (another test's people, or the holdout) and no
	// later rule matched. Leave such people out of the test's results.
	Excluded bool
}

// --- Hashing -------------------------------------------------------------------------------------------------

// Murmur3 is MurmurHash3 (x86, 32-bit) over the UTF-8 bytes of a string.
func Murmur3(text string, seed uint32) uint32 {
	data := []byte(text)
	length := len(data)
	h := seed
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	blocks := length / 4
	for i := 0; i < blocks; i++ {
		o := i * 4
		k := uint32(data[o]) | uint32(data[o+1])<<8 | uint32(data[o+2])<<16 | uint32(data[o+3])<<24
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
		h = h<<13 | h>>19
		h = h*5 + 0xe6546b64
	}
	tail := blocks * 4
	var k uint32
	switch length & 3 {
	case 3:
		k ^= uint32(data[tail+2]) << 16
		fallthrough
	case 2:
		k ^= uint32(data[tail+1]) << 8
		fallthrough
	case 1:
		k ^= uint32(data[tail])
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
	}
	h ^= uint32(length)
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// Buckets run 0..9999, so percentages are exact to two decimals.
const Buckets = 10_000

const (
	rolloutSeed = 0x4842     // "HB"
	splitSeed   = 0x464c4147 // "FLAG"
)

// RolloutBucket decides whether someone is inside a percentage rollout.
func RolloutBucket(salt, value string) int {
	return int(Murmur3(salt+":"+value, rolloutSeed) % Buckets)
}

// SplitBucket picks a value in a split; it is independent of the rollout bucket.
func SplitBucket(salt, value string) int {
	return int(Murmur3(salt+":"+value, splitSeed) % Buckets)
}

// --- JavaScript's way of turning values into text and numbers ---------------------------------------------

// JSNumberString formats a number exactly like JavaScript's String(n).
func JSNumberString(n float64) string {
	switch {
	case math.IsNaN(n):
		return "NaN"
	case math.IsInf(n, 1):
		return "Infinity"
	case math.IsInf(n, -1):
		return "-Infinity"
	case n == 0:
		return "0"
	}
	sign := ""
	if n < 0 {
		sign = "-"
		n = -n
	}
	// The shortest digits that read back as the same number, as JavaScript uses.
	e := strconv.FormatFloat(n, 'e', -1, 64) // d.ddde±xx
	mantissa, expText, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expText)
	digits := strings.Replace(mantissa, ".", "", 1)
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		digits = "0"
	}
	k := len(digits)
	point := exp + 1
	switch {
	case k <= point && point <= 21:
		return sign + digits + strings.Repeat("0", point-k)
	case 0 < point && point <= 21:
		return sign + digits[:point] + "." + digits[point:]
	case -6 < point && point <= 0:
		return sign + "0." + strings.Repeat("0", -point) + digits
	}
	expSign := "+"
	if point-1 < 0 {
		expSign = "-"
	}
	rest := ""
	if k > 1 {
		rest = "." + digits[1:]
	}
	return sign + digits[:1] + rest + "e" + expSign + strconv.Itoa(abs(point-1))
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// number reads Go's many number types; ok is false for anything else, including bool.
func number(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int8:
		return float64(x), true
	case int16:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint8:
		return float64(x), true
	case uint16:
		return float64(x), true
	case uint32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}

// integerString formats Go integers exactly, so large IDs keep their own bucket.
func integerString(v any) (string, bool) {
	switch x := v.(type) {
	case int:
		return strconv.FormatInt(int64(x), 10), true
	case int8:
		return strconv.FormatInt(int64(x), 10), true
	case int16:
		return strconv.FormatInt(int64(x), 10), true
	case int32:
		return strconv.FormatInt(int64(x), 10), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case uint:
		return strconv.FormatUint(uint64(x), 10), true
	case uint8:
		return strconv.FormatUint(uint64(x), 10), true
	case uint16:
		return strconv.FormatUint(uint64(x), 10), true
	case uint32:
		return strconv.FormatUint(uint64(x), 10), true
	case uint64:
		return strconv.FormatUint(x, 10), true
	}
	return "", false
}

func asString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	}
	if s, ok := integerString(v); ok {
		return s, true
	}
	if n, ok := number(v); ok {
		return JSNumberString(n), true
	}
	return "", false
}

// valueString is JavaScript's String(v) for the values in a condition.
func valueString(v any) string {
	if v == nil {
		return "null"
	}
	if s, ok := asString(v); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// The characters JavaScript's String.prototype.trim removes.
const jsSpace = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"

func jsTrim(s string) string { return strings.Trim(s, jsSpace) }

var (
	decimalText = regexp.MustCompile(`^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)
	radixText   = regexp.MustCompile(`^0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)$`)
)

func asNumber(v any) (float64, bool) {
	if n, ok := number(v); ok {
		return n, !math.IsInf(n, 0) && !math.IsNaN(n)
	}
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	s = jsTrim(s)
	if s == "" {
		return 0, false
	}
	var n float64
	switch {
	case decimalText.MatchString(s):
		f, err := strconv.ParseFloat(s, 64)
		if err != nil && !isRangeError(err) {
			return 0, false
		}
		n = f
	case radixText.MatchString(s):
		base := map[byte]int{'x': 16, 'X': 16, 'o': 8, 'O': 8, 'b': 2, 'B': 2}[s[1]]
		f, ok := parseRadix(s[2:], base)
		if !ok {
			return 0, false
		}
		n = f
	default:
		return 0, false
	}
	return n, !math.IsInf(n, 0) && !math.IsNaN(n)
}

func isRangeError(err error) bool {
	e, ok := err.(*strconv.NumError)
	return ok && e.Err == strconv.ErrRange
}

func parseRadix(digits string, base int) (float64, bool) {
	var n float64
	for _, c := range digits {
		d, err := strconv.ParseInt(string(c), base, 64)
		if err != nil {
			return 0, false
		}
		n = n*float64(base) + float64(d)
	}
	return n, true
}

var isoTime = regexp.MustCompile(`^([+-][0-9]{6}|[0-9]{4})(?:-([0-9]{2})(?:-([0-9]{2}))?)?(?:[Tt]([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.([0-9]+))?)?)?([Zz]|[+-][0-9]{2}:?[0-9]{2})?$`)

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// daysFromCivil counts days since 1970-01-01; days past a month's end roll over, as in JavaScript.
func daysFromCivil(y, m, d int64) int64 {
	if m <= 2 {
		y--
	}
	era := floorDiv(y, 400)
	yoe := y - era*400
	doy := (153*((m+9)%12) + 2) / 5
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468 + (d - 1)
}

// ParseISOTime reads an ISO 8601 date or date-time as milliseconds since 1970. A date-time without an offset is UTC.
func ParseISOTime(text string) (float64, bool) {
	m := isoTime.FindStringSubmatch(jsTrim(text))
	if m == nil {
		return 0, false
	}
	ys, ms, ds, hh, mi, ss, frac, offset := m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8]
	if ys == "-000000" || (hh != "" && ds == "") || (offset != "" && hh == "") {
		return 0, false
	}
	atoi := func(s string, def int64) int64 {
		if s == "" {
			return def
		}
		n, _ := strconv.ParseInt(s, 10, 64)
		return n
	}
	year, month, day := atoi(ys, 0), atoi(ms, 1), atoi(ds, 1)
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return 0, false
	}
	hour, minute, second := atoi(hh, 0), atoi(mi, 0), atoi(ss, 0)
	if len(frac) > 3 {
		frac = frac[:3]
	}
	millis := atoi((frac + "000")[:3], 0)
	if minute > 59 || second > 59 || hour > 24 || (hour == 24 && (minute != 0 || second != 0 || millis != 0)) {
		return 0, false
	}
	t := (daysFromCivil(year, month, day)*86400+hour*3600+minute*60+second)*1000 + millis
	if offset != "" && offset != "Z" && offset != "z" {
		digits := strings.Replace(offset[1:], ":", "", 1)
		oh, om := atoi(digits[:2], 0), atoi(digits[2:], 0)
		if oh > 23 || om > 59 {
			return 0, false
		}
		sign := int64(1)
		if offset[0] == '-' {
			sign = -1
		}
		t -= sign * (oh*60 + om) * 60_000
	}
	if math.Abs(float64(t)) > 8.64e15 {
		return 0, false
	}
	return float64(t), true
}

func asTime(v any) (float64, bool) {
	switch x := v.(type) {
	case time.Time:
		return float64(x.UnixMilli()), true
	case *time.Time:
		if x == nil {
			return 0, false
		}
		return float64(x.UnixMilli()), true
	case string:
		return ParseISOTime(x)
	}
	n, ok := number(v)
	return n, ok && !math.IsInf(n, 0) && !math.IsNaN(n)
}

var versionPart = regexp.MustCompile(`^[0-9]+$`)

type version struct {
	parts []float64
	pre   bool
}

func parseVersion(v any) (version, bool) {
	s, ok := asString(v)
	if !ok {
		return version{}, false
	}
	s = jsTrim(s)
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	if s == "" {
		return version{}, false
	}
	pieces := strings.Split(strings.Split(s, "+")[0], "-")
	main, pre := pieces[0], len(pieces) > 1
	nums := strings.Split(main, ".")
	if len(nums) > 4 {
		return version{}, false
	}
	parts := make([]float64, 0, 4)
	for _, p := range nums {
		if !versionPart.MatchString(p) {
			return version{}, false
		}
		f, _ := strconv.ParseFloat(p, 64)
		parts = append(parts, f)
	}
	for len(parts) < 3 {
		parts = append(parts, 0)
	}
	return version{parts, pre}, true
}

func compareVersions(a, b any) (int, bool) {
	x, ok1 := parseVersion(a)
	y, ok2 := parseVersion(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	n := max(len(x.parts), len(y.parts))
	for i := 0; i < n; i++ {
		var xi, yi float64
		if i < len(x.parts) {
			xi = x.parts[i]
		}
		if i < len(y.parts) {
			yi = y.parts[i]
		}
		if xi != yi {
			if xi < yi {
				return -1, true
			}
			return 1, true
		}
	}
	if x.pre != y.pre {
		if x.pre {
			return -1, true
		}
		return 1, true
	}
	return 0, true
}

// jsLower lowercases like JavaScript's toLowerCase, including its special case for capital I with a dot.
func jsLower(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, "\u0130", "i\u0307"))
}

func fold(s string, ignoreCase bool) string {
	if ignoreCase {
		return jsLower(s)
	}
	return s
}

// --- Conditions and audiences -----------------------------------------------------------------------------------

func attribute(ctx map[string]any, name string) (any, bool) {
	v, ok := ctx[name]
	return v, ok
}

// candidates turns a list attribute (for example several roles) into its elements; anything else is one candidate.
func candidates(actual any) []any {
	if actual == nil {
		return []any{nil}
	}
	if list, ok := actual.([]any); ok {
		return list
	}
	rv := reflect.ValueOf(actual)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		out := make([]any, rv.Len())
		for i := range out {
			out[i] = rv.Index(i).Interface()
		}
		return out
	}
	return []any{actual}
}

var knownOps = map[string]bool{
	"is_one_of": true, "is_not_one_of": true, "contains": true, "starts_with": true, "ends_with": true,
	"greater_than": true, "greater_or_equal": true, "less_than": true, "less_or_equal": true,
	"version_at_least": true, "version_below": true, "before": true, "after": true,
}

func check(cond Condition, actual any, present bool) bool {
	missing := !present || actual == nil
	if cond.Op == "is_not_one_of" {
		if missing {
			return true
		}
		wanted := map[string]bool{}
		for _, v := range cond.Values {
			wanted[fold(valueString(v), cond.IgnoreCase)] = true
		}
		for _, a := range candidates(actual) {
			if s, ok := asString(a); ok && wanted[fold(s, cond.IgnoreCase)] {
				return false
			}
		}
		return true
	}
	if missing {
		return false
	}
	some := func(fn func(a, v any) bool) bool {
		for _, a := range candidates(actual) {
			for _, v := range cond.Values {
				if fn(a, v) {
					return true
				}
			}
		}
		return false
	}
	text := func(fn func(a, v string) bool) bool {
		return some(func(a, v any) bool {
			s, ok := asString(a)
			return ok && fn(fold(s, cond.IgnoreCase), fold(valueString(v), cond.IgnoreCase))
		})
	}
	num := func(fn func(a, v float64) bool) bool {
		return some(func(a, v any) bool {
			x, ok1 := asNumber(a)
			y, ok2 := asNumber(v)
			return ok1 && ok2 && fn(x, y)
		})
	}
	ver := func(fn func(c int) bool) bool {
		return some(func(a, v any) bool {
			c, ok := compareVersions(a, v)
			return ok && fn(c)
		})
	}
	tm := func(fn func(a, v float64) bool) bool {
		return some(func(a, v any) bool {
			x, ok1 := asTime(a)
			y, ok2 := asTime(v)
			return ok1 && ok2 && fn(x, y)
		})
	}
	switch cond.Op {
	case "is_one_of":
		return text(func(a, v string) bool { return a == v })
	case "contains":
		return text(strings.Contains)
	case "starts_with":
		return text(strings.HasPrefix)
	case "ends_with":
		return text(strings.HasSuffix)
	case "greater_than":
		return num(func(a, v float64) bool { return a > v })
	case "greater_or_equal":
		return num(func(a, v float64) bool { return a >= v })
	case "less_than":
		return num(func(a, v float64) bool { return a < v })
	case "less_or_equal":
		return num(func(a, v float64) bool { return a <= v })
	case "version_at_least":
		return ver(func(c int) bool { return c >= 0 })
	case "version_below":
		return ver(func(c int) bool { return c < 0 })
	case "before":
		return tm(func(a, v float64) bool { return a < v })
	case "after":
		return tm(func(a, v float64) bool { return a > v })
	}
	return false
}

// MatchesCondition says whether a condition holds. An operator this version does not know fails closed, even negated.
func MatchesCondition(cond Condition, ctx map[string]any) bool {
	if !knownOps[cond.Op] {
		return false
	}
	actual, present := attribute(ctx, cond.Attribute)
	result := check(cond, actual, present)
	if cond.Negate {
		return !result
	}
	return result
}

func matchesAll(conds []Condition, ctx map[string]any) bool {
	for _, c := range conds {
		if !MatchesCondition(c, ctx) {
			return false
		}
	}
	return true
}

// onList says whether the person is on the audience's list; ok is false when the audience has no list.
func (a *Audience) onList(ctx map[string]any) (on bool, hasList bool) {
	if a == nil || len(a.Members) == 0 {
		return false, false
	}
	attr := "targetingKey"
	if a.MemberAttribute != nil {
		attr = *a.MemberAttribute
	}
	id, _ := attribute(ctx, attr)
	var key string
	switch x := id.(type) {
	case string:
		key = x
	default:
		s, isInt := integerString(id)
		if !isInt {
			n, isNum := number(id)
			if !isNum {
				return false, true
			}
			s = JSNumberString(n)
		}
		key = s
	}
	_, on = a.members[key]
	return on, true
}

// prepare builds the lookup sets once, so a list of thousands of IDs is not walked on every check.
func (r *Ruleset) prepare() {
	for _, a := range r.Audiences {
		if a == nil {
			continue
		}
		a.members = make(map[string]struct{}, len(a.Members))
		for _, m := range a.Members {
			if s, ok := m.(string); ok {
				a.members[s] = struct{}{}
			}
		}
	}
}

func inAudience(a *Audience, ctx map[string]any) bool {
	if a == nil {
		return false
	}
	if on, _ := a.onList(ctx); on {
		return true
	}
	if len(a.Members) > 0 && len(a.Conditions) == 0 {
		return false
	}
	return matchesAll(a.Conditions, ctx)
}

// --- Evaluation ---------------------------------------------------------------------------------------------------

func bucketValue(rule *Rule, ctx map[string]any) (string, bool) {
	attr := "targetingKey"
	if rule.BucketBy != nil {
		attr = *rule.BucketBy
	}
	raw, _ := attribute(ctx, attr)
	if s, ok := raw.(string); ok {
		return s, s != ""
	}
	if s, ok := integerString(raw); ok {
		return s, true
	}
	if n, ok := number(raw); ok && !math.IsInf(n, 0) && !math.IsNaN(n) {
		return JSNumberString(n), true
	}
	return "", false
}

func saltOf(rule *Rule, flag *Flag) string {
	if rule.Salt != nil {
		return *rule.Salt
	}
	return flag.Key
}

func jsRound(x float64) int { return int(math.Floor(x + 0.5)) }

func ruleMatches(rule *Rule, flag *Flag, rs *Ruleset, ctx map[string]any) (bool, *int) {
	if !matchesAll(rule.Conditions, ctx) {
		return false, nil
	}
	for _, key := range rule.Audiences {
		if !inAudience(rs.Audiences[key], ctx) {
			return false, nil
		}
	}
	switch rule.Type {
	case "everyone":
		return true, nil
	case "audience":
		return len(rule.Audiences)+len(rule.Conditions) > 0, nil
	case "users":
		key, ok := ctx["targetingKey"].(string)
		if !ok {
			return false, nil
		}
		for _, u := range rule.Users {
			if u == key {
				return true, nil
			}
		}
		return false, nil
	case "percentage":
		value, ok := bucketValue(rule, ctx)
		if !ok {
			return false, nil
		}
		bucket := RolloutBucket(saltOf(rule, flag), value)
		pct := 0.0
		if rule.Percentage != nil {
			pct = *rule.Percentage
		}
		threshold := jsRound(math.Min(100, math.Max(0, pct)) * (Buckets / 100))
		return bucket < threshold, &bucket
	}
	return false, nil
}

// inSlices says whether the person's bucket for every slice of the rule is inside it.
func inSlices(rule *Rule, ctx map[string]any) bool {
	value, ok := bucketValue(rule, ctx)
	for _, s := range rule.Slices {
		if !ok {
			return false
		}
		b := float64(RolloutBucket(s.Salt, value))
		if b < s.From || b >= s.To {
			return false
		}
	}
	return true
}

func pickFromSplit(split []SplitPart, rule *Rule, flag *Flag, ctx map[string]any) (string, bool) {
	var usable []SplitPart
	total := 0.0
	for _, s := range split {
		if s.Weight > 0 {
			usable = append(usable, s)
			total += s.Weight
		}
	}
	if total <= 0 {
		return "", false
	}
	value, ok := bucketValue(rule, ctx)
	// Without something stable to hash, everyone gets the first value rather than a random one.
	if !ok {
		return usable[0].Value, true
	}
	point := float64(SplitBucket(saltOf(rule, flag), value)) / Buckets * total
	upto := 0.0
	for _, s := range usable {
		upto += s.Weight
		if point < upto {
			return s.Value, true
		}
	}
	return usable[len(usable)-1].Value, true
}

func kindOf(v any) string {
	switch v.(type) {
	case bool:
		return "boolean"
	case string:
		return "string"
	}
	if _, ok := number(v); ok {
		return "number"
	}
	return "json"
}

// Evaluate decides what one flag returns for one context. fallback is returned when the flag is unknown or its
// configuration is broken. When expectedKind is not empty, a flag of another kind returns the fallback with
// TYPE_MISMATCH. The context holds the person's ID under "targetingKey" and any other attributes.
func Evaluate(rs *Ruleset, flagKey string, ctx map[string]any, fallback any, expectedKind string) Resolution {
	r, _ := evaluateAt(rs, flagKey, ctx, fallback, expectedKind, 0)
	return r
}

// evaluateAt is Evaluate at a prerequisite depth; broken says the result comes from a chain that is too deep or
// loops, which breaks every flag above it too.
func evaluateAt(rs *Ruleset, flagKey string, ctx map[string]any, fallback any, expectedKind string, depth int) (r Resolution, broken bool) {
	var flag *Flag
	if rs != nil {
		flag = rs.Flags[flagKey]
	}
	if flag == nil {
		return Resolution{Value: fallback, Reason: "ERROR", ErrorCode: "FLAG_NOT_FOUND", ErrorMessage: `Flag "` + flagKey + `" does not exist`}, false
	}
	if expectedKind != "" && flag.Kind != expectedKind {
		return Resolution{Value: fallback, Reason: "ERROR", ErrorCode: "TYPE_MISMATCH",
			ErrorMessage: `Flag "` + flagKey + `" is a ` + flag.Kind + ` flag, not ` + expectedKind}, false
	}
	serve := func(valueKey, reason string, ruleID *string, ruleIndex *int, bucket *int) Resolution {
		value, ok := flag.Values[valueKey]
		if !ok {
			return Resolution{Value: fallback, Reason: "ERROR", ErrorCode: "GENERAL",
				ErrorMessage: `Flag "` + flagKey + `" refers to a value "` + valueKey + `" it does not have`}
		}
		if flag.Kind != "json" && kindOf(value) != flag.Kind {
			return Resolution{Value: fallback, Reason: "ERROR", ErrorCode: "TYPE_MISMATCH",
				ErrorMessage: `Value "` + valueKey + `" of flag "` + flagKey + `" is not a ` + flag.Kind}
		}
		return Resolution{Value: value, ValueKey: valueKey, Reason: reason, RuleID: ruleID, RuleIndex: ruleIndex, Bucket: bucket}
	}
	if !flag.Enabled {
		return serve(flag.OffValue, "DISABLED", nil, nil, nil), false
	}
	// Each prerequisite is evaluated for the same person. Only a switched-on flag that gives a listed value lets
	// this one go on.
	if len(flag.Prerequisites) > 0 {
		if depth >= MaxPrerequisiteDepth {
			return Resolution{Value: fallback, Reason: "ERROR", ErrorCode: "GENERAL",
				ErrorMessage: `Prerequisites of flag "` + flagKey + `" go more than ` + strconv.Itoa(MaxPrerequisiteDepth) + ` flags deep, or loop`}, true
		}
		for _, p := range flag.Prerequisites {
			got, chainBroken := evaluateAt(rs, p.Flag, ctx, nil, "", depth+1)
			if chainBroken {
				got.Value = fallback
				return got, true
			}
			passed := got.Reason != "DISABLED" && got.Reason != "ERROR" && got.ValueKey != "" && slices.Contains(p.Values, got.ValueKey)
			if !passed {
				r := serve(flag.OffValue, "PREREQUISITE_FAILED", nil, nil, nil)
				if r.Reason == "PREREQUISITE_FAILED" {
					r.Prerequisite = p.Flag
				}
				return r, false
			}
		}
	}
	var lastBucket *int
	excluded := false
	for i := range flag.Rules {
		rule := &flag.Rules[i]
		matched, bucket := ruleMatches(rule, flag, rs, ctx)
		// Slices only matter to someone the rule would otherwise take.
		if matched && len(rule.Slices) > 0 && !inSlices(rule, ctx) {
			matched = false
			excluded = true
		}
		if bucket != nil {
			lastBucket = bucket
		}
		if !matched {
			continue
		}
		index := i
		if rule.Serve != nil && rule.Serve.HasSplit {
			picked, ok := pickFromSplit(rule.Serve.Split, rule, flag, ctx)
			if !ok {
				id := "undefined"
				if rule.ID != nil {
					id = *rule.ID
				}
				return Resolution{Value: fallback, Reason: "ERROR", ErrorCode: "GENERAL", ErrorMessage: `Rule "` + id + `" has an empty split`}, false
			}
			return serve(picked, "SPLIT", rule.ID, &index, bucket), false
		}
		valueKey := flag.MatchValue
		if rule.Serve != nil && rule.Serve.Value != nil {
			valueKey = *rule.Serve.Value
		}
		return serve(valueKey, "TARGETING_MATCH", rule.ID, &index, bucket), false
	}
	r = serve(flag.DefaultValue, "DEFAULT", nil, nil, lastBucket)
	if r.Reason == "DEFAULT" && excluded {
		r.Excluded = true
	}
	return r, false
}

// ParseRuleset reads a ruleset from JSON and prepares it for fast checks.
func ParseRuleset(data []byte) (*Ruleset, error) {
	var rs Ruleset
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, err
	}
	if rs.Flags == nil {
		return nil, errNotRuleset
	}
	if rs.Audiences == nil {
		rs.Audiences = map[string]*Audience{}
	}
	rs.prepare()
	return &rs, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
