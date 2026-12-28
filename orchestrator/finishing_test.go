package orchestrator

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/go-quicktest/qt"

	"github.com/signbyte/signflow/clients"
	"github.com/signbyte/signflow/store"
)

// openSigning is a signing begun as job-1 with an envelope service that answers,
// ready to be finished at the next read.
func openSigning(t *testing.T, format string) (*Conductor, *fakeSigner, *fakeDocs, *fakeEnvelope, *countingStore) {
	t.Helper()

	signer := &fakeSigner{
		prepare:  mustPrepareWithURL("job-1", "eparakstsMobile", "AWAITING_AUTHORIZATION", "https://idp/x"),
		download: []byte("signed"),
		report:   []byte(passingReport),
	}
	docs := &fakeDocs{
		meta:      &clients.Meta{ID: "doc-1", Filename: "c.pdf", Mime: "application/pdf", Kind: "source", ContentHash: "h"},
		signedDoc: &clients.SignedDoc{SignedDocumentID: "signed-1", ContentHash: "h2"},
		container: &clients.Container{ContainerID: "cont-1"},
		content:   []byte("base"),
	}
	env := &fakeEnvelope{}
	st := &countingStore{Store: store.NewMemory()}
	c := New(st, signer, docs, nil).WithEnvelope(env)

	in := beginInput()
	in.SigFormat, in.SlotID = format, "slot-1"
	_, err := c.Begin(context.Background(), in)
	qt.Assert(t, qt.IsNil(err))
	signer.status = readyStatus()

	return c, signer, docs, env, st
}

// stored is how many times a signed result was handed to the document service.
func stored(d *fakeDocs) int { return d.storeSignedCalls + d.completeCalls }

func TestTheSlotIsClaimedRightBeforeTheSignatureIsStored(t *testing.T) {
	for _, format := range []string{"PAdES", "XAdES"} {
		t.Run(format, func(t *testing.T) {
			c, _, docs, env, _ := openSigning(t, format)
			storedAtClaim := -1
			env.onClaim = func() { storedAtClaim = stored(docs) }

			res, err := poll(t, c)

			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.Equals(res.State, "COMPLETED"))
			qt.Check(t, qt.DeepEquals(env.claims, []string{"env-1 slot-1 job-1 300"}))
			qt.Check(t, qt.Equals(storedAtClaim, 0))
			qt.Check(t, qt.Equals(stored(docs), 1))
			// Stored and reported: the report ends the claim.
			qt.Check(t, qt.HasLen(env.releases, 0))
			qt.Check(t, qt.IsNil(res.Discarded))
		})
	}
}

func TestASignatureForAClosedSigningIsNotStored(t *testing.T) {
	for reason, code := range map[string]string{
		"cancelled":   "err:signing:envelopeCancelled",
		"not_open":    "err:signing:envelopeCancelled",
		"declined":    "err:signing:envelopeDeclined",
		"expired":     "err:signing:envelopeExpired",
		"slot_signed": "err:signing:slotSigned",
	} {
		for _, format := range []string{"PAdES", "XAdES"} {
			t.Run(reason+" "+format, func(t *testing.T) {
				c, _, docs, env, st := openSigning(t, format)
				env.finishing = &clients.Finishing{Reason: reason}

				res, err := poll(t, c)

				qt.Assert(t, qt.IsNil(err))
				qt.Check(t, qt.Equals(res.State, "FAILED"))
				qt.Assert(t, qt.IsNotNil(res.Error))
				qt.Check(t, qt.Equals(res.Error.Code, code))
				qt.Check(t, qt.Equals(stored(docs), 0))
				qt.Check(t, qt.Equals(st.records.Load(), int32(0)))
				qt.Check(t, qt.Equals(env.calls, 0))
				qt.Check(t, qt.Equals(chainHolder(t, st), ""))
				qt.Check(t, qt.DeepEquals(res.Discarded, &DiscardedSignature{
					EnvelopeID: "env-1", SlotID: "slot-1", Format: format, Reason: code,
				}))

				// Every later read, by this instance or another, answers the same
				// reason, finishes nothing and marks no second discard.
				for _, again := range []*Conductor{c, New(st, &fakeSigner{status: readyStatus()}, docs, nil).WithEnvelope(env)} {
					res, err = poll(t, again)
					qt.Assert(t, qt.IsNil(err))
					qt.Check(t, qt.Equals(res.State, "FAILED"))
					qt.Assert(t, qt.IsNotNil(res.Error))
					qt.Check(t, qt.Equals(res.Error.Code, code))
					qt.Check(t, qt.IsNil(res.Discarded))
				}
				qt.Check(t, qt.HasLen(env.claims, 1))
				qt.Check(t, qt.Equals(stored(docs), 0))
			})
		}
	}
}

func TestAnEnvelopeThatIsGoneIsACancelledSigning(t *testing.T) {
	c, _, docs, env, _ := openSigning(t, "PAdES")
	env.claimErr = refusedBy("envelope", http.StatusNotFound, "err:envelope:notFound")

	res, err := poll(t, c)

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "FAILED"))
	qt.Assert(t, qt.IsNotNil(res.Error))
	qt.Check(t, qt.Equals(res.Error.Code, "err:signing:envelopeCancelled"))
	qt.Check(t, qt.Equals(stored(docs), 0))
}

// Without an answer about the signing nothing is stored and nothing is ended: a
// later read asks again.
func TestAClaimThatGetsNoAnswerStoresNothingAndIsAskedAgain(t *testing.T) {
	for name, fail := range map[string]func(*fakeEnvelope){
		"not reached": func(f *fakeEnvelope) { f.claimErr = errors.New("connection refused") },
		"a bare 404": func(f *fakeEnvelope) {
			f.claimErr = &clients.HTTPError{Service: "envelope", StatusCode: http.StatusNotFound, Body: "404 Not Found"}
		},
		"unavailable": func(f *fakeEnvelope) {
			f.claimErr = refusedBy("envelope", http.StatusServiceUnavailable, "err:upstream:unavailable")
		},
		"a reason not known": func(f *fakeEnvelope) { f.finishing = &clients.Finishing{Reason: "new-reason"} },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, docs, env, st := openSigning(t, "PAdES")
			fail(env)

			_, err := poll(t, c)
			qt.Assert(t, qt.IsNotNil(err))
			qt.Check(t, qt.Equals(stored(docs), 0))
			qt.Check(t, qt.Not(qt.Equals(chainHolder(t, st), "")))

			env.claimErr, env.finishing = nil, nil
			res, err := poll(t, c)
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.Equals(res.State, "COMPLETED"))
			qt.Check(t, qt.Equals(stored(docs), 1))
		})
	}
}

func TestASlotAnotherSigningIsFinishingIsWaitedFor(t *testing.T) {
	c, _, docs, env, _ := openSigning(t, "XAdES")
	env.finishing = &clients.Finishing{Reason: "busy"}

	res, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "READY"))
	qt.Check(t, qt.IsNil(res.Error))
	qt.Check(t, qt.Equals(stored(docs), 0))
	qt.Check(t, qt.HasLen(env.releases, 0))

	env.finishing = nil
	res, err = poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "COMPLETED"))
}

func TestAStoreThatRefusesGivesTheClaimBack(t *testing.T) {
	for name, tc := range map[string]struct {
		format string
		fail   func(*fakeDocs)
	}{
		"a PDF whose document changed": {"PAdES", func(d *fakeDocs) {
			d.storeSignedErr = refusedBy("document", http.StatusConflict, "err:document:headMoved")
		}},
		"a container that kept losing the swap": {"XAdES", func(d *fakeDocs) {
			d.completeErr = refusedBy("document", http.StatusConflict, "err:document:chainAdvanced")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, docs, env, _ := openSigning(t, tc.format)
			tc.fail(docs)

			_, err := poll(t, c)

			qt.Assert(t, qt.IsNotNil(err))
			qt.Check(t, qt.DeepEquals(env.releases, []string{"env-1 slot-1 job-1"}))
		})
	}
}

// Only a refusal says that nothing was stored. After any other failure the document may
// hold the signature, so the claim stays and the signing is not closed under it.
func TestAStoreThatMayHaveStoredKeepsTheClaim(t *testing.T) {
	lost := errors.New("document: context deadline exceeded")
	unavailable := refusedBy("document", http.StatusServiceUnavailable, "err:upstream:unavailable")

	for name, tc := range map[string]struct {
		format string
		err    error
	}{
		"a PDF, the service failed":        {"PAdES", unavailable},
		"a PDF, the answer was lost":       {"PAdES", lost},
		"a container, the service failed":  {"XAdES", unavailable},
		"a container, the answer was lost": {"XAdES", lost},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, docs, env, _ := openSigning(t, tc.format)
			docs.storeSignedErr, docs.completeErr = tc.err, tc.err
			held := &standingEnvelope{fakeEnvelope: env}
			c.envelope = held

			_, err := poll(t, c)

			qt.Assert(t, qt.IsNotNil(err))
			qt.Check(t, qt.HasLen(env.releases, 0))
			// The owner's cancel is refused while the claim stands.
			qt.Assert(t, qt.IsFalse(held.cancel()))

			docs.storeSignedErr, docs.completeErr = nil, nil
			res, err := poll(t, c)

			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.Equals(res.State, "COMPLETED"))
			qt.Check(t, qt.IsNil(res.Discarded))
		})
	}
}

// standingEnvelope is an envelope that can be cancelled only while no signing holds a
// claim on it, and grants no claim once it is cancelled.
type standingEnvelope struct {
	*fakeEnvelope

	claimed, cancelled bool
}

func (e *standingEnvelope) ClaimFinishing(ctx context.Context, envelopeID, slotID, jobID string, ttlSeconds int) (*clients.Finishing, error) {
	if e.cancelled {
		return &clients.Finishing{Reason: "cancelled"}, nil
	}
	e.claimed = true

	return e.fakeEnvelope.ClaimFinishing(ctx, envelopeID, slotID, jobID, ttlSeconds)
}

func (e *standingEnvelope) ReleaseFinishing(ctx context.Context, envelopeID, slotID, jobID string) error {
	e.claimed = false

	return e.fakeEnvelope.ReleaseFinishing(ctx, envelopeID, slotID, jobID)
}

func (e *standingEnvelope) cancel() bool {
	e.cancelled = !e.claimed

	return e.cancelled
}

// A signature that is in the document and only lacks its record keeps the claim,
// so that the signing is not closed before a later read has recorded it.
func TestAStoredSignatureThatWasNotRecordedKeepsTheClaim(t *testing.T) {
	c, _, _, env, st := openSigning(t, "PAdES")
	st.recordErr = errors.New("store down")

	_, err := poll(t, c)

	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.HasLen(env.releases, 0))
}

// A read that waited for the call that discarded the signature answers its reason.
func TestAReadThatWaitedForADiscardAnswersTheReason(t *testing.T) {
	c, signer, _, env, _ := openSigning(t, "PAdES")
	env.finishing = &clients.Finishing{Reason: "cancelled"}
	hooked := &hookedSigner{fakeSigner: signer}
	c.signer = hooked

	entered, release := make(chan struct{}), make(chan struct{})
	hooked.onDownload = func() {
		close(entered)
		<-release
	}
	first, second := make(chan *SigningStatus, 1), make(chan *SigningStatus, 1)
	read := func(wait int, out chan<- *SigningStatus) {
		res, err := c.Reconcile(context.Background(), "job-1", wait, "user-1", "tok-user-1")
		qt.Check(t, qt.IsNil(err))
		out <- res
	}
	go read(0, first)
	<-entered
	go read(5, second)
	time.Sleep(100 * time.Millisecond)
	close(release)

	<-first
	waited := <-second
	qt.Check(t, qt.Equals(waited.State, "FAILED"))
	qt.Assert(t, qt.IsNotNil(waited.Error))
	qt.Check(t, qt.Equals(waited.Error.Code, "err:signing:envelopeCancelled"))
	qt.Check(t, qt.IsNil(waited.Discarded))
}
