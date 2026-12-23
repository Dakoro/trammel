package contract

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// CompileGlob compiles a POSIX-style glob pattern supporting *, ?, [...], and **
// into an anchored RE2 regular expression.
func CompileGlob(pattern string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, fmt.Errorf("empty glob pattern")
	}
	if strings.ContainsRune(pattern, '\x00') {
		return nil, fmt.Errorf("glob pattern contains NUL byte")
	}

	p := filepath.ToSlash(pattern)
	var b strings.Builder
	b.WriteByte('^')

	for i := 0; i < len(p); {
		ch := p[i]
		switch ch {
		case '*':
			if i+1 < len(p) && p[i+1] == '*' {
				// Double star: **
				if i+2 < len(p) && p[i+2] == '/' {
					// Leading or middle "**/" matches zero or more directory segments.
					b.WriteString(`(?:.+/)?`)
					i += 3
				} else if i > 0 && p[i-1] == '/' && i+2 == len(p) {
					// Already wrote previous '/'; trim it so "dir/**" matches "dir" and "dir/...".
					cur := b.String()
					b.Reset()
					b.WriteString(strings.TrimSuffix(cur, "/"))
					b.WriteString(`(?:/.*)?`)
					i += 2
				} else {
					b.WriteString(`.*`)
					i += 2
				}
			} else {
				b.WriteString(`[^/]*`)
				i++
			}
		case '?':
			b.WriteString(`[^/]`)
			i++
		case '[':
			j := i + 1
			if j >= len(p) {
				return nil, fmt.Errorf("unclosed character class in glob %q", pattern)
			}
			negated := false
			if p[j] == '!' || p[j] == '^' {
				negated = true
				j++
			}
			start := j
			// A leading ']' right after '[' or '[!' is literal.
			if j < len(p) && p[j] == ']' {
				j++
			}
			for j < len(p) && p[j] != ']' {
				if p[j] == '/' {
					return nil, fmt.Errorf("character class cannot contain '/' in glob %q", pattern)
				}
				j++
			}
			if j >= len(p) || p[j] != ']' || j == start {
				return nil, fmt.Errorf("unclosed or empty character class in glob %q", pattern)
			}
			body := p[start:j]
			b.WriteByte('[')
			if negated {
				b.WriteString("^/")
			}
			b.WriteString(body)
			b.WriteByte(']')
			i = j + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
			i++
		}
	}

	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, fmt.Errorf("invalid glob pattern %q: %w", pattern, err)
	}
	return re, nil
}

// ValidateGlob checks whether pattern is a syntactically valid glob.
func ValidateGlob(pattern string) error {
	_, err := CompileGlob(pattern)
	return err
}

// NormalizeRelPath normalizes a repository-relative path to clean POSIX form.
func NormalizeRelPath(p string) string {
	s := filepath.ToSlash(p)
	s = strings.TrimPrefix(s, "./")
	s = path.Clean(s)
	return s
}

// MatchGlob reports whether target matches the glob pattern.
func MatchGlob(pattern, target string) (bool, error) {
	re, err := CompileGlob(pattern)
	if err != nil {
		return false, err
	}
	norm := NormalizeRelPath(target)
	return re.MatchString(norm), nil
}

// MatchAnyGlob reports whether target matches at least one pattern.
func MatchAnyGlob(patterns []string, target string) bool {
	norm := NormalizeRelPath(target)
	for _, pat := range patterns {
		re, err := CompileGlob(pat)
		if err == nil && re.MatchString(norm) {
			return true
		}
	}
	return false
}
