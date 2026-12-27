package testworker

import (
	"strings"
	"testing"
)

func TestLeaked(t *testing.T) {
	if err := Leaked(); err != nil && !strings.Contains(err.Error(), "TestLeaked") { // from an earlier run in this process
		t.Fatal(err)
	}
	go func() { <-make(chan struct{}) }() // stays until the end of this process
	for range 100 {
		if err := Leaked(); err != nil {
			if !strings.Contains(err.Error(), "TestLeaked") {
				t.Errorf("it does not say where they come from: %v", err)
			}
			return
		}
	}
	t.Error("a goroutine that waits for ever was not found")
}
