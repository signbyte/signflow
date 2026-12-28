package store

import (
	"context"
	"testing"

	"github.com/go-quicktest/qt"
)

func TestMemorySaveJobDefaultsStateAndRejectsDuplicate(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()

	err := m.SaveJob(ctx, SaveJobInput{JobID: "job-1", EnvelopeID: "env-1", SlotID: "slot-1", Flow: "eparakstsMobile", SigFormat: "XAdES", CallerSub: "user-1"})
	qt.Assert(t, qt.IsNil(err))

	job, err := m.GetJob(ctx, "job-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(job.State, "PREPARING"))
	qt.Assert(t, qt.Equals(job.EnvelopeID, "env-1"))
	qt.Assert(t, qt.IsFalse(job.CreatedAt.IsZero()))

	err = m.SaveJob(ctx, SaveJobInput{JobID: "job-1"})
	qt.Assert(t, qt.ErrorIs(err, ErrDuplicate))
}

func TestMemorySaveJobKeepsGivenState(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()

	qt.Assert(t, qt.IsNil(m.SaveJob(ctx, SaveJobInput{JobID: "job-1", State: "AWAITING_AUTHORIZATION"})))

	job, err := m.GetJob(ctx, "job-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(job.State, "AWAITING_AUTHORIZATION"))
}

func TestMemoryGetJobNotFound(t *testing.T) {
	m := NewMemory()

	_, err := m.GetJob(context.Background(), "missing")
	qt.Assert(t, qt.ErrorIs(err, ErrNotFound))
}

func TestMemoryReconcileJobUpdatesState(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()

	qt.Assert(t, qt.IsNil(m.SaveJob(ctx, SaveJobInput{JobID: "job-1"})))
	standing, err := m.ReconcileJob(ctx, "job-1", "COMPLETED")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(standing, "COMPLETED"))

	// A final state is not left.
	standing, err = m.ReconcileJob(ctx, "job-1", "SIGNING")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(standing, "COMPLETED"))

	job, err := m.GetJob(ctx, "job-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(job.State, "COMPLETED"))
}

func TestMemoryReconcileJobNotFound(t *testing.T) {
	m := NewMemory()

	_, err := m.ReconcileJob(context.Background(), "missing", "COMPLETED")
	qt.Assert(t, qt.ErrorIs(err, ErrNotFound))
}

func TestMemoryGetJobReturnsACopy(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()
	qt.Assert(t, qt.IsNil(m.SaveJob(ctx, SaveJobInput{JobID: "job-1"})))

	job, err := m.GetJob(ctx, "job-1")
	qt.Assert(t, qt.IsNil(err))
	job.State = "MUTATED"

	job2, err := m.GetJob(ctx, "job-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(job2.State, "PREPARING"))
}

func TestMemoryInsertSignatureDefaultsPreservationClass(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()

	id, err := m.InsertSignature(ctx, SignatureInput{JobID: "job-1", FlowUsed: "eparakstsMobile", SigFormat: "XAdES"})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Not(qt.Equals(id, "")))

	sig, err := m.GetSignature(ctx, id)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(sig.PreservationClass, "none"))
	qt.Assert(t, qt.Equals(sig.JobID, "job-1"))
}

func TestMemoryInsertSignatureKeepsGivenPreservationClass(t *testing.T) {
	m := NewMemory()

	id, err := m.InsertSignature(context.Background(), SignatureInput{PreservationClass: "long-term"})
	qt.Assert(t, qt.IsNil(err))

	sig, err := m.GetSignature(context.Background(), id)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(sig.PreservationClass, "long-term"))
}

func TestMemoryGetSignatureNotFound(t *testing.T) {
	m := NewMemory()

	_, err := m.GetSignature(context.Background(), "missing")
	qt.Assert(t, qt.ErrorIs(err, ErrNotFound))
}

func TestMemoryGetSignatureReturnsACopy(t *testing.T) {
	m := NewMemory()
	id, err := m.InsertSignature(context.Background(), SignatureInput{})
	qt.Assert(t, qt.IsNil(err))

	sig, err := m.GetSignature(context.Background(), id)
	qt.Assert(t, qt.IsNil(err))
	sig.Level = "MUTATED"

	sig2, err := m.GetSignature(context.Background(), id)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(sig2.Level, ""))
}

func TestMemoryRecordValidationUpdatesFields(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()
	id, err := m.InsertSignature(ctx, SignatureInput{})
	qt.Assert(t, qt.IsNil(err))

	qt.Assert(t, qt.IsNil(m.RecordValidation(ctx, id, "val-1", true, "QES")))

	sig, err := m.GetSignature(ctx, id)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(sig.ValidationID, "val-1"))
	qt.Assert(t, qt.IsTrue(sig.Validated))
	qt.Assert(t, qt.Equals(sig.Level, "QES"))
}

func TestMemoryRecordValidationEmptyLevelKeepsExisting(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()
	id, err := m.InsertSignature(ctx, SignatureInput{Level: "AES"})
	qt.Assert(t, qt.IsNil(err))

	qt.Assert(t, qt.IsNil(m.RecordValidation(ctx, id, "val-1", false, "")))

	sig, err := m.GetSignature(ctx, id)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(sig.Level, "AES"))
	qt.Assert(t, qt.IsFalse(sig.Validated))
}

func TestMemoryRecordValidationNotFound(t *testing.T) {
	m := NewMemory()

	err := m.RecordValidation(context.Background(), "missing", "val-1", true, "")
	qt.Assert(t, qt.ErrorIs(err, ErrNotFound))
}

func TestMemoryStoreReport(t *testing.T) {
	m := NewMemory()

	id, err := m.StoreReport(context.Background(), ReportInput{SignatureID: "sig-1", Verdict: "PASSED"})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Not(qt.Equals(id, "")))
}

func TestMemoryPingAlwaysSucceeds(t *testing.T) {
	m := NewMemory()
	qt.Assert(t, qt.IsNil(m.Ping(context.Background())))
}

func TestMemoryCloseIsNoOp(t *testing.T) {
	m := NewMemory()
	m.Close() // must not panic
}

// A claim of the finishing holds the document at least as long as it runs.
func TestMemoryAFinishingClaimKeepsTheChainHeld(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()

	ok, err := m.AcquireChainLock(ctx, "env", "s1", "", 1, "")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(ok))
	qt.Assert(t, qt.IsNil(m.SaveJob(ctx, SaveJobInput{JobID: "job", EnvelopeID: "env", SlotID: "s1", SigFormat: "PAdES"})))

	claim, err := m.ClaimFinishing(ctx, "job", "c1", 300)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(claim.Claimed))

	qt.Check(t, qt.IsTrue(m.locks["env"].expires.After(m.ends["job"].claimed)))
}

// A job ended for a reason has failed for it: the first reason is kept, and a
// completed job stays completed.
func TestMemoryEndJobWithAReason(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	for _, id := range []string{"job-1", "job-2", "job-3"} {
		qt.Assert(t, qt.IsNil(m.SaveJob(ctx, SaveJobInput{JobID: id, EnvelopeID: "env-1", SlotID: "slot-1"})))
	}
	_, err := m.ReconcileJob(ctx, "job-3", StateCompleted)
	qt.Assert(t, qt.IsNil(err))

	qt.Assert(t, qt.IsNil(m.EndJob(ctx, "job-1", "err:signing:envelopeCancelled")))
	qt.Assert(t, qt.IsNil(m.EndJob(ctx, "job-1", "err:signing:slotSigned")))
	qt.Assert(t, qt.IsNil(m.EndJob(ctx, "job-1", "")))
	qt.Assert(t, qt.IsNil(m.EndJob(ctx, "job-2", "")))
	qt.Assert(t, qt.IsNil(m.EndJob(ctx, "job-3", "err:signing:envelopeCancelled")))

	for id, want := range map[string][2]string{
		"job-1": {StateFailed, "err:signing:envelopeCancelled"},
		"job-2": {"PREPARING", ""},
		"job-3": {StateCompleted, ""},
	} {
		j, err := m.GetJob(ctx, id)
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.DeepEquals([2]string{j.State, j.EndReason}, want), qt.Commentf("%s", id))
	}
}
