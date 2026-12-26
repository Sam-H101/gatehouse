package resources

import (
	"context"
	"time"
)

// Hurry gives a Keeper short waits. lease stays long unless a test is about it.
func (k *Keeper) Hurry(lease, renew time.Duration) {
	k.pace.look, k.pace.lease, k.pace.renew, k.pace.back = 5*time.Millisecond, lease, renew, 20*time.Millisecond
}

// Claim takes what is due, and returns the function that syncs it, or nil.
func (k *Keeper) Claim(ctx context.Context) (func(context.Context), error) {
	c, err := k.claim(ctx)
	if c == nil {
		return nil, err
	}
	return func(ctx context.Context) { k.sync(ctx, c) }, nil
}

// Reason is what people read about a failure.
var Reason = reason
