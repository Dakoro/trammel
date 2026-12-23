package gitwt

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// FileDiff summarizes one file entry extracted from a unified git diff.
type FileDiff struct {
	RawOldPath   string
	RawNewPath   string
	OldPath      string
	NewPath      string
	OldMode      string
	NewMode      string
	IsNew        bool
	IsDelete     bool
	IsRename     bool
	IsCopy       bool
	IsBinary     bool
	IsSymlink    bool
	AddedLines   int
	DeletedLines int
}

// TouchedRawPaths returns the unique non-empty raw paths touched by this file diff.
func (f FileDiff) TouchedRawPaths() []string {
	var out []string
	if f.RawOldPath != "" {
		out = append(out, f.RawOldPath)
	}
	if f.RawNewPath != "" && f.RawNewPath != f.RawOldPath {
		out = append(out, f.RawNewPath)
	}
	return out
}

// PrimaryPath returns the destination path, falling back to OldPath for deletions.
func (f FileDiff) PrimaryPath() string {
	if f.NewPath != "" {
		return f.NewPath
	}
	return f.OldPath
}

// Diff represents a parsed unified diff with aggregate statistics.
type Diff struct {
	Raw          []byte
	Files        []FileDiff
	TotalAdded   int
	TotalDeleted int
	NetLOC       int
}

// IsEmpty reports whether the diff contains no changes.
func (d *Diff) IsEmpty() bool {
	return len(d.Files) == 0 && len(bytes.TrimSpace(d.Raw)) == 0
}

// ParseDiff parses a git unified diff (or standard unified diff) into structured FileDiff entries.
func ParseDiff(raw []byte) (*Diff, error) {
	d := &Diff{Raw: raw}
	if len(bytes.TrimSpace(raw)) == 0 {
		return d, nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	// Allow long diff lines up to 4 MiB.
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var cur *FileDiff
	inHunk := false
	oldRem := 0
	newRem := 0

	flush := func() {
		if cur == nil {
			return
		}
		if cur.OldMode == "120000" || cur.NewMode == "120000" {
			cur.IsSymlink = true
		}
		cur.OldPath = cleanGitPath(cur.RawOldPath)
		cur.NewPath = cleanGitPath(cur.RawNewPath)
		d.Files = append(d.Files, *cur)
		d.TotalAdded += cur.AddedLines
		d.TotalDeleted += cur.DeletedLines
		cur = nil
		inHunk = false
		oldRem = 0
		newRem = 0
	}

	for scanner.Scan() {
		line := scanner.Text()

		if strings.HasPrefix(line, "diff --git ") {
			flush()
			cur = &FileDiff{}
			oldP, newP := parseDiffGitHeader(line[len("diff --git "):])
			cur.RawOldPath = oldP
			cur.RawNewPath = newP
			continue
		}

		// Support plain unified diffs without a "diff --git" header.
		if cur == nil && strings.HasPrefix(line, "--- ") {
			cur = &FileDiff{}
			rawOld := parseHeaderPath(line[4:])
			if rawOld == "/dev/null" {
				cur.IsNew = true
				cur.RawOldPath = ""
			} else {
				cur.RawOldPath = stripDiffPrefix(rawOld, "a/")
			}
			continue
		}

		if cur == nil {
			continue
		}

		if inHunk {
			if strings.HasPrefix(line, "@@ ") {
				o, n, ok := parseHunkCounts(line)
				if ok {
					oldRem, newRem = o, n
					continue
				}
			}
			if oldRem > 0 || newRem > 0 {
				if strings.HasPrefix(line, `\ No newline at end of file`) {
					continue
				}
				if strings.HasPrefix(line, "+") {
					cur.AddedLines++
					if newRem > 0 {
						newRem--
					}
					continue
				}
				if strings.HasPrefix(line, "-") {
					cur.DeletedLines++
					if oldRem > 0 {
						oldRem--
					}
					continue
				}
				if strings.HasPrefix(line, " ") || line == "" {
					if oldRem > 0 {
						oldRem--
					}
					if newRem > 0 {
						newRem--
					}
					continue
				}
			}
			// Left hunk context.
			inHunk = false
		}

		switch {
		case strings.HasPrefix(line, "--- "):
			// If we already saw a complete file without diff --git, start a new one.
			if cur.AddedLines > 0 || cur.DeletedLines > 0 || cur.IsBinary {
				flush()
				cur = &FileDiff{}
			}
			rawOld := parseHeaderPath(line[4:])
			if rawOld == "/dev/null" {
				cur.IsNew = true
				cur.RawOldPath = ""
			} else {
				cur.RawOldPath = stripDiffPrefix(rawOld, "a/")
			}
		case strings.HasPrefix(line, "+++ "):
			rawNew := parseHeaderPath(line[4:])
			if rawNew == "/dev/null" {
				cur.IsDelete = true
				cur.RawNewPath = ""
			} else {
				cur.RawNewPath = stripDiffPrefix(rawNew, "b/")
			}
		case strings.HasPrefix(line, "new file mode "):
			cur.IsNew = true
			cur.NewMode = strings.TrimSpace(line[len("new file mode "):])
		case strings.HasPrefix(line, "deleted file mode "):
			cur.IsDelete = true
			cur.OldMode = strings.TrimSpace(line[len("deleted file mode "):])
		case strings.HasPrefix(line, "old mode "):
			cur.OldMode = strings.TrimSpace(line[len("old mode "):])
		case strings.HasPrefix(line, "new mode "):
			cur.NewMode = strings.TrimSpace(line[len("new mode "):])
		case strings.HasPrefix(line, "index "):
			// Format: "index <old>..<new> [mode]"
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[2] == "120000" {
				cur.IsSymlink = true
			}
		case strings.HasPrefix(line, "rename from "):
			cur.IsRename = true
			cur.RawOldPath = unquoteGitPath(strings.TrimSpace(line[len("rename from "):]))
		case strings.HasPrefix(line, "rename to "):
			cur.IsRename = true
			cur.RawNewPath = unquoteGitPath(strings.TrimSpace(line[len("rename to "):]))
		case strings.HasPrefix(line, "copy from "):
			cur.IsCopy = true
			cur.RawOldPath = unquoteGitPath(strings.TrimSpace(line[len("copy from "):]))
		case strings.HasPrefix(line, "copy to "):
			cur.IsCopy = true
			cur.RawNewPath = unquoteGitPath(strings.TrimSpace(line[len("copy to "):]))
		case line == "GIT binary patch" || (strings.HasPrefix(line, "Binary files ") && strings.HasSuffix(line, " differ")):
			cur.IsBinary = true
		case strings.HasPrefix(line, "@@ "):
			o, n, ok := parseHunkCounts(line)
			if ok {
				inHunk = true
				oldRem, newRem = o, n
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan diff: %w", err)
	}
	flush()

	d.NetLOC = d.TotalAdded - d.TotalDeleted
	return d, nil
}

func parseDiffGitHeader(rest string) (string, string) {
	p1, rem := consumeGitToken(rest)
	p2, _ := consumeGitToken(strings.TrimLeft(rem, " "))
	oldP := stripDiffPrefix(unquoteGitPath(p1), "a/")
	newP := stripDiffPrefix(unquoteGitPath(p2), "b/")
	return oldP, newP
}

func consumeGitToken(s string) (string, string) {
	if s == "" {
		return "", ""
	}
	if s[0] == '"' {
		escaped := false
		for i := 1; i < len(s); i++ {
			if escaped {
				escaped = false
				continue
			}
			if s[i] == '\\' {
				escaped = true
				continue
			}
			if s[i] == '"' {
				return s[:i+1], s[i+1:]
			}
		}
		return s, ""
	}
	idx := strings.IndexByte(s, ' ')
	if idx < 0 {
		return s, ""
	}
	return s[:idx], s[idx+1:]
}

func parseHeaderPath(s string) string {
	// Strip optional tab-delimited timestamp from plain unified diffs.
	if idx := strings.IndexByte(s, '\t'); idx >= 0 {
		s = s[:idx]
	}
	return unquoteGitPath(strings.TrimSpace(s))
}

func unquoteGitPath(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
	}
	return s
}

func stripDiffPrefix(p, prefix string) string {
	if p == "/dev/null" {
		return p
	}
	if strings.HasPrefix(p, prefix) {
		return p[len(prefix):]
	}
	return p
}

func cleanGitPath(p string) string {
	if p == "" {
		return ""
	}
	return strings.TrimPrefix(filepath.ToSlash(p), "./")
}

// parseHunkCounts parses "@@ -a[,b] +c[,d] @@" and returns (oldCount, newCount, ok).
func parseHunkCounts(line string) (int, int, bool) {
	if !strings.HasPrefix(line, "@@ ") {
		return 0, 0, false
	}
	end := strings.Index(line[3:], " @@")
	if end < 0 {
		return 0, 0, false
	}
	header := line[3 : 3+end]
	parts := strings.Fields(header)
	if len(parts) < 2 {
		return 0, 0, false
	}
	oldC, ok1 := parseRangeCount(parts[0], '-')
	newC, ok2 := parseRangeCount(parts[1], '+')
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return oldC, newC, true
}

func parseRangeCount(tok string, sign byte) (int, bool) {
	if len(tok) < 2 || tok[0] != sign {
		return 0, false
	}
	rest := tok[1:]
	if comma := strings.IndexByte(rest, ','); comma >= 0 {
		n, err := strconv.Atoi(rest[comma+1:])
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	// Single-line hunk omits ",count".
	if _, err := strconv.Atoi(rest); err != nil {
		return 0, false
	}
	return 1, true
}
