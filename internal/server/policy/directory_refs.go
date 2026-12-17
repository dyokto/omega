package policy

import (
	"regexp"
	"sort"
)

// directoryRef matches a Domain or Group entity reference in Cedar code
// with its strings and comments blanked out.
var directoryRef = regexp.MustCompile(`(^|[^A-Za-z0-9_:])(` + DomainEntityType + `|` + GroupEntityType + `)\s*::`)

// DirectoryReferences lists, sorted, the policy files and stored
// policies that name a Domain or Group entity. Those entities come from
// the domain tree and the groups, which `omega server identity` does
// not have, so such a policy would match nothing there.
func (e *Engine) DirectoryReferences() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var names []string
	for name, src := range e.sources {
		if directoryRef.MatchString(cedarCode(src)) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// cedarCode returns src with every string literal and comment replaced
// by spaces, so a SPIFFE ID such as "spiffe://td/Domain::x" or a comment
// that mentions Group:: is not taken for code.
func cedarCode(src string) string {
	out := []byte(src)
	for i := 0; i < len(out); i++ {
		switch {
		case out[i] == '"':
			j := i + 1
			for j < len(out) && out[j] != '"' {
				if out[j] == '\\' {
					j++
				}
				j++
			}
			for k := i; k <= j && k < len(out); k++ {
				if out[k] != '\n' {
					out[k] = ' '
				}
			}
			i = j
		case out[i] == '/' && i+1 < len(out) && out[i+1] == '/':
			for i < len(out) && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		}
	}
	return string(out)
}
