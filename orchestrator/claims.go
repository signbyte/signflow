package orchestrator

import (
	"context"
	"time"

	"github.com/oklog/ulid/v2"
	"go.uber.org/zap"

	"github.com/signbyte/signflow/store"
)

// archivingKey + document id is the lock an archive timestamp holds, in the same
// store as the chain locks. It carries a ':', which no envelope id does.
const archivingKey = "archiving:"

const (
	// finishBudget is the time a claimed finishing has, whatever becomes of its
	// request. It ends well before the claim does.
	finishBudget = 4 * time.Minute
	// settleTimeout bounds the store calls that take a claim or give one back.
	settleTimeout = 10 * time.Second
)

// claim takes key for this call alone. ok is false while another holds it.
func (c *Conductor) claim(ctx context.Context, key string, ttlSeconds int) (release func(), ok bool, err error) {
	holder := ulid.Make().String()

	// Not cut midway: a lock the store took and this call did not hear of would
	// stay taken until it ran out.
	taking, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()

	ok, err = c.store.AcquireChainLock(taking, key, holder, "", ttlSeconds, "")
	if err != nil || !ok {
		return nil, false, err
	}

	release = func() {
		// Given back although the request is cancelled.
		done, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
		defer cancel()

		_ = c.store.ReleaseChainLock(done, key, holder)
	}

	return release, true, nil
}

// endJob ends a signing that will not be finished. A failure is logged: its chain
// then frees when the lock expires.
func (c *Conductor) endJob(ctx context.Context, jobID string) {
	if err := c.store.EndJob(ctx, jobID, ""); err != nil {
		c.log.Warn("could not end the signing", zap.String("job_id", jobID), zap.Error(err))
	}
}

// keepChain refreshes the lock of a PAdES signing still in flight (redirect
// approval, PIN entry, ...): a slow, human-paced signing must not lapse its hold
// and let a concurrent signer onto the chain. The store gives nothing to a job
// that has ended. Best-effort: when another slot holds the chain by now, the
// acquire fails and this job loses at finalize.
func (c *Conductor) keepChain(ctx context.Context, job *store.Job) {
	if job.SigFormat == formatPAdES && job.EnvelopeID != "" {
		_, _ = c.store.AcquireChainLock(ctx, job.EnvelopeID, job.SlotID, job.CallerSub, signingLockTTLSeconds, job.JobID)
	}
}
