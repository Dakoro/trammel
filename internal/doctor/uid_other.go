//go:build !unix

package doctor

func checkUIDIsolation(_ string, _ []labeledPath) Check {
	return Check{
		ID:      CheckUIDIsolation,
		Status:  StatusSkip,
		Summary: "UID isolation check applies to Unix hosts only",
	}
}
