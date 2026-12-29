//go:build !unix

package doctor

func fileOwnerUID(_ string) (uint32, bool) {
	return 0, false
}

func checkUIDIsolation(_ string, _ []labeledPath) Check {
	return Check{
		ID:      CheckUIDIsolation,
		Status:  StatusSkip,
		Summary: "UID isolation check applies to Unix hosts only",
	}
}
