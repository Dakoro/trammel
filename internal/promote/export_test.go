package promote

import (
	"context"

	"github.com/dakoro/trammel/internal/store"
)

// WithTestAfterLockHook attaches an internal hook executed immediately after
// the exclusive repository lock is acquired (test-only).
func WithTestAfterLockHook(opts *Options, fn func(ctx context.Context) error) {
	if opts.testHooks == nil {
		opts.testHooks = &promoteTestHooks{}
	}
	opts.testHooks.afterLockAcquired = fn
}

// WithTestBeforeRecordPromotionHook attaches an internal hook executed right
// before inserting a row into `promotions` (test-only).
func WithTestBeforeRecordPromotionHook(opts *Options, fn func(ctx context.Context, rec store.PromotionRecord) error) {
	if opts.testHooks == nil {
		opts.testHooks = &promoteTestHooks{}
	}
	opts.testHooks.beforeRecordPromotion = fn
}

// AcquireRepoLockForTest exposes acquireRepoLock to external package tests.
func AcquireRepoLockForTest(ctx context.Context, lockDir, canonicalRepo string) (func() error, error) {
	return acquireRepoLock(ctx, lockDir, canonicalRepo)
}
