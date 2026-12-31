package lint

import (
	_ "embed"
	"fmt"
	"sort"
	"strings"
)

//go:embed keyworddocs.txt
var keywordDocsText string

// keywordDocs maps a lowercased keyword to its short description.
var keywordDocs = parseKeywordDocs(keywordDocsText)

func parseKeywordDocs(text string) map[string]string {
	docs := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, doc, ok := strings.Cut(line, "\t")
		if ok {
			docs[strings.ToLower(name)] = doc
		}
	}
	return docs
}

// KeywordInfo describes a keyword on one release.
type KeywordInfo struct {
	Name string
	// Status is "supported", "deprecated", "ignored", "unsupported" or
	// "alias".
	Status string
	// Target is the keyword an alias stands for.
	Target string
	// Since is the oldest supported OpenSSH version with the keyword, or ""
	// when every supported release has it.
	Since string
	// Available reports whether the release has the keyword.
	Available bool
	// MatchAllowed reports whether the release accepts it inside a Match
	// block.
	MatchAllowed bool
	// Repeatable keywords add to earlier values; for the rest sshd keeps the
	// first value it sees.
	Repeatable bool
	// Values are the accepted values, for keywords with a fixed set.
	Values []string
	Doc    string
}

var statusNames = map[status]string{
	supported:   "supported",
	deprecated:  "deprecated",
	ignored:     "ignored",
	unsupported: "unsupported",
	alias:       "alias",
}

func (k *keyword) info(d *Distro) KeywordInfo {
	if d == nil {
		d = Any
	}
	c := canonical(k)
	info := KeywordInfo{
		Name:         k.name,
		Status:       statusNames[k.status],
		Target:       k.target,
		Available:    k.availableOn(d),
		MatchAllowed: k.allowedInMatch(d),
		Repeatable:   c.repeatable,
		Values:       c.values,
		Doc:          keywordDocs[strings.ToLower(k.name)],
	}
	if k.since > 0 {
		info.Since = fmt.Sprintf("%d.%d", k.since/100, k.since%100)
	}
	return info
}

// Keywords lists every keyword known on any release, sorted by name, as seen
// on d.
func Keywords(d *Distro) []KeywordInfo {
	out := make([]KeywordInfo, 0, len(keywords))
	for _, k := range keywords {
		out = append(out, k.info(d))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// LookupKeyword finds a keyword, ignoring case, as seen on d.
func LookupKeyword(d *Distro, name string) (KeywordInfo, bool) {
	k := lookupKeyword(name)
	if k == nil {
		return KeywordInfo{}, false
	}
	return k.info(d), true
}

// CanonicalKeyword returns the name a keyword is validated as: an alias's
// target, or the keyword itself. It returns "" for unknown keywords.
func CanonicalKeyword(name string) string {
	k := lookupKeyword(name)
	if k == nil {
		return ""
	}
	return canonical(k).name
}

// Algorithms returns the algorithm names d accepts for an algorithm list
// keyword, or nil when keyword doesn't take an algorithm list.
func Algorithms(d *Distro, keyword string) []string {
	k := lookupKeyword(keyword)
	if k == nil {
		return nil
	}
	if c := canonical(k); c.algos != nil {
		if d == nil {
			d = Any
		}
		return c.algos(d)
	}
	return nil
}

// MatchCriteria returns the Match criteria d accepts.
func MatchCriteria(d *Distro) []string {
	if d == nil {
		d = Any
	}
	return d.matchCriteria
}

// RecommendedAlgorithms returns d's best-practice list for an algorithm
// keyword, or nil when there is none.
func RecommendedAlgorithms(d *Distro, keyword string) []string {
	if d == nil {
		d = Any
	}
	name := CanonicalKeyword(keyword)
	return d.best.algoList(name)
}

// RecommendedHostKeys returns the best-practice HostKey files.
func RecommendedHostKeys() []string {
	return append([]string(nil), recommendedHostKeys...)
}
