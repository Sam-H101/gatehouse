package main

import "testing"

func TestUnknownWorkIsNotBegun(t *testing.T) {
	for _, args := range [][]string{nil, {""}, {"sh"}, {"-c", "git"}, {"Git"}} {
		if exit := start(args); exit != exitUsage {
			t.Errorf("%q ends with %d", args, exit)
		}
	}
}
