package gitwt

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// HunkDriftError indicates that a canary patch hunk did not match its target
// file at exact line offset 0 (zero fuzz).
type HunkDriftError struct {
	Path      string
	HunkStart int
	HunkCount int
	Line      int
	Detail    string
}

func (e *HunkDriftError) Error() string {
	return fmt.Sprintf("canary.hunk_drift: file %q hunk @@ -%d,%d @@ drifted at line %d: %s",
		e.Path, e.HunkStart, e.HunkCount, e.Line, e.Detail)
}

// IsHunkDrift reports whether err is (or wraps) a HunkDriftError.
func IsHunkDrift(err error) bool {
	var he *HunkDriftError
	return errors.As(err, &he)
}

type parsedHunk struct {
	oldStart int
	oldCount int
	oldLines []string
}

type parsedFileHunks struct {
	oldPath string
	newPath string
	isNew   bool
	hunks   []parsedHunk
}

// VerifyPatchNoHunkDrift verifies that every hunk in rawPatch anchors at exact
// line offset 0 (zero fuzz, zero line shift) against the files at baseSHA in repoDir.
// Returns a *HunkDriftError if any hunk context/removed line does not match at
// the exact line numbers declared in its @@ -oldStart,oldCount @@ header.
func VerifyPatchNoHunkDrift(ctx context.Context, repoDir, baseSHA string, rawPatch []byte) error {
	if len(bytes.TrimSpace(rawPatch)) == 0 {
		return nil
	}

	files, err := parsePatchHunks(rawPatch)
	if err != nil {
		return err
	}

	for _, pf := range files {
		if pf.isNew {
			continue
		}
		targetPath := pf.oldPath
		if targetPath == "" {
			targetPath = pf.newPath
		}
		if targetPath == "" {
			continue
		}
		if len(pf.hunks) == 0 {
			continue
		}

		content, err := ShowFileAtSHA(ctx, repoDir, baseSHA, targetPath)
		if err != nil {
			return fmt.Errorf("read %q at %s for hunk anchor verification: %w", targetPath, baseSHA, err)
		}
		fileLines := splitDiffLines(string(content))

		for _, h := range pf.hunks {
			if h.oldCount == 0 {
				if h.oldStart < 0 || h.oldStart > len(fileLines) {
					return &HunkDriftError{
						Path:      targetPath,
						HunkStart: h.oldStart,
						HunkCount: h.oldCount,
						Line:      h.oldStart,
						Detail:    fmt.Sprintf("insertion anchor out of bounds (file has %d line(s))", len(fileLines)),
					}
				}
				continue
			}

			startIdx := h.oldStart - 1
			if startIdx < 0 || startIdx+len(h.oldLines) > len(fileLines) {
				return &HunkDriftError{
					Path:      targetPath,
					HunkStart: h.oldStart,
					HunkCount: h.oldCount,
					Line:      h.oldStart,
					Detail:    fmt.Sprintf("hunk range [%d..%d] exceeds file length (%d line(s))", h.oldStart, h.oldStart+len(h.oldLines)-1, len(fileLines)),
				}
			}

			for i, wantLine := range h.oldLines {
				gotLine := fileLines[startIdx+i]
				if gotLine != wantLine {
					return &HunkDriftError{
						Path:      targetPath,
						HunkStart: h.oldStart,
						HunkCount: h.oldCount,
						Line:      h.oldStart + i,
						Detail:    fmt.Sprintf("expected %q at exact line %d, found %q", wantLine, h.oldStart+i, gotLine),
					}
				}
			}
		}
	}

	return nil
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func parsePatchHunks(raw []byte) ([]parsedFileHunks, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var files []parsedFileHunks
	var curFile *parsedFileHunks
	var curHunk *parsedHunk
	oldRem := 0
	newRem := 0

	flushHunk := func() {
		if curFile != nil && curHunk != nil {
			curFile.hunks = append(curFile.hunks, *curHunk)
		}
		curHunk = nil
		oldRem = 0
		newRem = 0
	}
	flushFile := func() {
		flushHunk()
		if curFile != nil {
			files = append(files, *curFile)
		}
		curFile = nil
	}

	for scanner.Scan() {
		line := scanner.Text()

		if strings.HasPrefix(line, "diff --git ") {
			flushFile()
			oldP, newP := parseDiffGitHeader(line[len("diff --git "):])
			curFile = &parsedFileHunks{
				oldPath: cleanGitPath(oldP),
				newPath: cleanGitPath(newP),
			}
			continue
		}

		if curFile == nil && strings.HasPrefix(line, "--- ") {
			curFile = &parsedFileHunks{}
			rawOld := parseHeaderPath(line[4:])
			if rawOld == "/dev/null" {
				curFile.isNew = true
			} else {
				curFile.oldPath = cleanGitPath(stripDiffPrefix(rawOld, "a/"))
			}
			continue
		}

		if curFile == nil {
			continue
		}

		if curHunk != nil {
			if strings.HasPrefix(line, "@@ ") {
				flushHunk()
				os, oc, nc, ok := parseHunkHeaderFull(line)
				if ok {
					curHunk = &parsedHunk{oldStart: os, oldCount: oc}
					oldRem, newRem = oc, nc
					continue
				}
			}
			if oldRem > 0 || newRem > 0 {
				if strings.HasPrefix(line, `\ No newline at end of file`) {
					continue
				}
				if strings.HasPrefix(line, " ") {
					curHunk.oldLines = append(curHunk.oldLines, line[1:])
					if oldRem > 0 {
						oldRem--
					}
					if newRem > 0 {
						newRem--
					}
					continue
				}
				if line == "" {
					// Empty context line (trailing space stripped by some editors).
					curHunk.oldLines = append(curHunk.oldLines, "")
					if oldRem > 0 {
						oldRem--
					}
					if newRem > 0 {
						newRem--
					}
					continue
				}
				if strings.HasPrefix(line, "-") {
					curHunk.oldLines = append(curHunk.oldLines, line[1:])
					if oldRem > 0 {
						oldRem--
					}
					continue
				}
				if strings.HasPrefix(line, "+") {
					if newRem > 0 {
						newRem--
					}
					continue
				}
			}
			flushHunk()
		}

		switch {
		case strings.HasPrefix(line, "--- "):
			if len(curFile.hunks) > 0 {
				flushFile()
				curFile = &parsedFileHunks{}
			}
			rawOld := parseHeaderPath(line[4:])
			if rawOld == "/dev/null" {
				curFile.isNew = true
				curFile.oldPath = ""
			} else {
				curFile.oldPath = cleanGitPath(stripDiffPrefix(rawOld, "a/"))
			}
		case strings.HasPrefix(line, "+++ "):
			rawNew := parseHeaderPath(line[4:])
			if rawNew != "/dev/null" {
				curFile.newPath = cleanGitPath(stripDiffPrefix(rawNew, "b/"))
			}
		case strings.HasPrefix(line, "new file mode "):
			curFile.isNew = true
		case strings.HasPrefix(line, "@@ "):
			os, oc, nc, ok := parseHunkHeaderFull(line)
			if ok {
				curHunk = &parsedHunk{oldStart: os, oldCount: oc}
				oldRem, newRem = oc, nc
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan canary patch hunks: %w", err)
	}
	flushFile()
	return files, nil
}

func parseHunkHeaderFull(line string) (oldStart, oldCount, newCount int, ok bool) {
	if !strings.HasPrefix(line, "@@ ") {
		return 0, 0, 0, false
	}
	end := strings.Index(line[3:], " @@")
	if end < 0 {
		return 0, 0, 0, false
	}
	parts := strings.Fields(line[3 : 3+end])
	if len(parts) < 2 {
		return 0, 0, 0, false
	}
	os, oc, ok1 := parseRangeStartCount(parts[0], '-')
	_, nc, ok2 := parseRangeStartCount(parts[1], '+')
	if !ok1 || !ok2 {
		return 0, 0, 0, false
	}
	return os, oc, nc, true
}

func parseRangeStartCount(tok string, sign byte) (start, count int, ok bool) {
	if len(tok) < 2 || tok[0] != sign {
		return 0, 0, false
	}
	rest := tok[1:]
	if comma := strings.IndexByte(rest, ','); comma >= 0 {
		s, err1 := strconv.Atoi(rest[:comma])
		c, err2 := strconv.Atoi(rest[comma+1:])
		if err1 != nil || err2 != nil || s < 0 || c < 0 {
			return 0, 0, false
		}
		return s, c, true
	}
	s, err := strconv.Atoi(rest)
	if err != nil || s < 0 {
		return 0, 0, false
	}
	return s, 1, true
}
