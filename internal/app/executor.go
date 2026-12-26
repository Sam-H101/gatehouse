package app

import (
	"context"

	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/rpcrole"
)

// executorPart runs stored code and reads documents, each in a child process of its own. A worker program that does not start keeps the role from being
// ready and not from starting, so that the reason can be read in its log and in /readyz.
func executorPart(_ context.Context, r *room) (*part, error) {
	c := r.c
	keys, err := c.Executor.Verifiers()
	if err != nil {
		return nil, err
	}
	s := executor.New(executor.Options{
		Worker: c.Executor.Worker, Slots: c.Executor.Slots, Keys: keys, Log: r.log, Reg: r.reg,
		Limits: executor.Limits{
			Time: c.Executor.Timeout, Steps: c.Executor.Steps, Memory: c.Executor.MemoryBytes, Output: c.Executor.MaxOutput, Calls: c.Executor.MaxCalls,
		},
	})
	if len(keys) == 0 {
		r.log.Info("executor.manifest_keys is empty: published code does not run here, only tests of drafts do")
	}
	return &part{services: []rpcrole.Service{s.Service()}, tasks: []task{{name: "processes for stored code", run: s.Keep}}, check: s.Ready}, nil
}
