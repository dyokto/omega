package policy

import (
	"regexp"
	"sort"
)

// Patterns over Cedar code with its strings and comments blanked out:
// an entity of the Domain or Group type (`Domain::"media"`), and a type
// test against one (`principal is Group`). A namespaced type such as
// `Ns::Group` is a different type and is not matched.
var (
	directoryRef     = regexp.MustCompile(`(^|[^A-Za-z0-9_:])(` + DomainEntityType + `|` + GroupEntityType + `)\s*::`)
	directoryTypeRef = regexp.MustCompile(`(^|[^A-Za-z0-9_:])is\s+(` + DomainEntityType + `|` + GroupEntityType + `)([^A-Za-z0-9_]|$)`)
	namespaceSep     = regexp.MustCompile(`^\s*::`)
)

// namesDirectoryType reports whether code names the Domain or Group type.
func namesDirectoryType(code string) bool {
	if directoryRef.MatchString(code) {
		return true
	}
	for _, m := range directoryTypeRef.FindAllStringSubmatchIndex(code, -1) {
		// `is Domain::Sub` names a type in the Domain namespace, which
		// directoryRef has already caught; anything else is the type itself.
		if !namespaceSep.MatchString(code[m[5]:]) {
			return true
		}
	}
	return false
}

// LoadDirWithout loads dir like LoadDir, unless one of its policies
// names a Domain or Group entity: then it returns those file names,
// sorted, and leaves the engine untouched. The files are read once, so
// the set that is checked is the set that is installed. `omega server
// identity` uses it, since it has no domain tree or groups and such a
// policy would match nothing there.
func (e *Engine) LoadDirWithout(dir string) (refs []string, err error) {
	sources, raw, err := readDir(dir)
	if err != nil {
		return nil, err
	}
	if refs := DirectoryReferences(sources); len(refs) > 0 {
		return refs, nil
	}
	return nil, e.LoadSources(sources, raw)
}

// DirectoryReferences lists, sorted, the names of the Cedar sources that
// name a Domain or Group entity.
func DirectoryReferences(sources map[string]string) []string {
	var names []string
	for name, src := range sources {
		if namesDirectoryType(cedarCode(src)) {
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
