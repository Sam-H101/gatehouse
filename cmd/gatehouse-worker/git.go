package main

import "example.com/gatehouse/internal/gitrun/fence"

// git puts a fence around itself and becomes git: internal/gitrun/fence. git starts this program again in the place of ssh, with the same first
// argument, because the relay calls its host "git".
func git(args []string) (exit int) { return fence.Main(args) }
