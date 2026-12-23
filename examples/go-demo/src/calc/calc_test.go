package calc

import "testing"

func TestAdd(t *testing.T) {
	if got := Add(2, 3); got != 5 {
		t.Fatalf("Add(2, 3) = %d, want 5", got)
	}
}

func TestClampPositiveRange(t *testing.T) {
	if got := Clamp(5, 0, 10); got != 5 {
		t.Fatalf("Clamp(5, 0, 10) = %d, want 5", got)
	}
	if got := Clamp(20, 0, 10); got != 10 {
		t.Fatalf("Clamp(20, 0, 10) = %d, want 10", got)
	}
}
