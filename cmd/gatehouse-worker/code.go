package main

import "example.com/gatehouse/internal/sandbox/worker"

// code runs stored code, checks it, or reads a document: internal/sandbox/worker.
func code(args []string) (exit int) { return worker.Main(args) }
