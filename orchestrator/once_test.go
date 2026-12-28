package orchestrator

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-quicktest/qt"

	"github.com/signbyte/signflow/clients"
	"github.com/signbyte/signflow/store"
)

// countingStore counts the signature records written.
type countingStore struct {
	store.Store
	records atomic.Int32
	// recordErr, when set, fails the recording of a signature.
	recordErr error
}

func (s *countingStore) InsertSignature(ctx context.Context, in store.SignatureInput) (string, error) {
	if s.recordErr != nil {
		return "", s.recordErr
	}

	id, err := s.Store.InsertSignature(ctx, in)
	if err == nil {
		s.records.Add(1)
	}

	return id, err
}

func setState(t *testing.T, st store.Store, state string) {
	t.Helper()

	_, err := st.ReconcileJob(context.Background(), "job-1", state)
	qt.Assert(t, qt.IsNil(err))
}

// hookedSigner runs a hook inside the first Status, Download or Archive call, so
// that a second call can be made while the first is under way.
type hookedSigner struct {
	*fakeSigner
	onStatus, onDownload, onArchive func()
}

func once(hook *func()) {
	if f := *hook; f != nil {
		*hook = nil
		f()
	}
}

func (s *hookedSigner) Status(ctx context.Context, jobID string, wait int) (*clients.StatusResult, error) {
	// The answer is the one of the moment the call was made.
	st, err := s.fakeSigner.Status(ctx, jobID, wait)
	once(&s.onStatus)

	return st, err
}

func (s *hookedSigner) Download(ctx context.Context, jobID, docID, sigFormat string) ([]byte, error) {
	once(&s.onDownload)

	return s.fakeSigner.Download(ctx, jobID, docID, sigFormat)
}

func (s *hookedSigner) Archive(ctx context.Context, signed []byte, filename, authCert string) ([]byte, error) {
	once(&s.onArchive)

	return s.fakeSigner.Archive(ctx, signed, filename, authCert)
}

func readyStatus() *clients.StatusResult {
	return &clients.StatusResult{JobID: "job-1", State: "READY", Documents: []clients.DocRef{{DocumentID: "doc-1", DownloadURL: "/dl"}}}
}

// begunPDF is a PDF signing of slot-1, begun as job-1.
func begunPDF(t *testing.T) (*Conductor, *hookedSigner, *fakeDocs, *countingStore) {
	t.Helper()

	signer := &hookedSigner{fakeSigner: &fakeSigner{
		prepare:  mustPrepareWithURL("job-1", "eparakstsMobile", "AWAITING_AUTHORIZATION", "https://idp/x"),
		download: []byte("%PDF-1.7 signed"),
		report:   []byte(passingReport),
	}}
	docs := &fakeDocs{
		meta:      &clients.Meta{ID: "doc-1", Filename: "c.pdf", Mime: "application/pdf", Kind: "source", ContentHash: "h"},
		signedDoc: &clients.SignedDoc{SignedDocumentID: "signed-1", ContentHash: "h2"},
		content:   []byte("%PDF-1.7 base"),
	}
	st := &countingStore{Store: store.NewMemory()}
	c := New(st, signer, docs, nil)

	in := beginInput()
	in.SigFormat = "PAdES"
	in.SlotID = "slot-1"
	_, err := c.Begin(context.Background(), in)
	qt.Assert(t, qt.IsNil(err))

	return c, signer, docs, st
}

func poll(t *testing.T, c *Conductor) (*SigningStatus, error) {
	t.Helper()

	return c.Reconcile(context.Background(), "job-1", 0, "user-1", "tok-user-1")
}

func chainHolder(t *testing.T, st store.Store) string {
	t.Helper()

	_, holder, err := st.ChainLockStatus(context.Background(), beginInput().EnvelopeID)
	qt.Assert(t, qt.IsNil(err))

	return holder
}

// A second status read that arrives while the first is finishing the signing
// answers the state and finishes nothing.
func TestTwoStatusReadsAtOnceRecordOneSignature(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	signer.status = readyStatus()

	entered, release, first := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	signer.onDownload = func() {
		close(entered)
		<-release
	}
	go func() {
		_, err := c.Reconcile(context.Background(), "job-1", 0, "user-1", "tok-user-1")
		first <- err
	}()
	<-entered

	res, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "READY"))
	qt.Check(t, qt.Equals(st.records.Load(), int32(0)))

	close(release)
	qt.Assert(t, qt.IsNil(<-first))
	qt.Check(t, qt.Equals(st.records.Load(), int32(1)))
}

// A status read that was already under way when the signing completed may write
// the older state over the completed one; the next read records nothing again.
func TestAStaleStateWrittenLateRecordsNoSecondSignature(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	signer.status = readyStatus()

	_, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	setState(t, st, "SIGNING")

	res, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "COMPLETED"))
	qt.Check(t, qt.Equals(st.records.Load(), int32(1)))
}

// A finishing that did not get as far as the record is taken up by the next read.
func TestAFinishingThatFailedIsTakenUpAgain(t *testing.T) {
	c, signer, docs, st := begunPDF(t)
	signer.status = readyStatus()
	docs.storeSignedErr = refusedBy("document", http.StatusServiceUnavailable, "err:upstream:unavailable")

	_, err := poll(t, c)
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(chainHolder(t, st), "slot-1"))

	docs.storeSignedErr = nil
	res, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "COMPLETED"))
	qt.Check(t, qt.Equals(st.records.Load(), int32(1)))
}

func TestAFailedSigningFreesTheChain(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	signer.status = &clients.StatusResult{JobID: "job-1", State: "FAILED"}

	_, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(chainHolder(t, st), ""))
}

// A failure recorded from the card flow's submit is told on a later read, which
// does not ask the provider for the state.
func TestAFailureAlreadyRecordedFreesTheChain(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	signer.status = &clients.StatusResult{JobID: "job-1", State: "FAILED"}
	setState(t, st, "FAILED")

	_, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(chainHolder(t, st), ""))
}

func TestASigningTheProviderNoLongerHoldsFreesTheChain(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	signer.statusErr = refusedBy("signer", http.StatusNotFound, "err:signing:notFound")

	_, err := poll(t, c)
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(chainHolder(t, st), ""))
}

func TestASigningRefusedForAChangedDocumentFreesTheChain(t *testing.T) {
	c, signer, docs, st := begunPDF(t)
	signer.status = readyStatus()
	docs.storeSignedErr = refusedBy("document", http.StatusConflict, "err:document:headMoved")

	_, err := poll(t, c)
	qt.Assert(t, qt.ErrorIs(err, ErrChainAdvanced))
	qt.Check(t, qt.Equals(chainHolder(t, st), ""))
}

// The signing is cancelled while a status read waits on the provider.
func TestACancelDuringAStatusReadLeavesTheChainFree(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	signer.status = &clients.StatusResult{JobID: "job-1", State: "SIGNING"}
	signer.onStatus = func() {
		qt.Assert(t, qt.IsNil(c.Abandon(context.Background(), "job-1", "user-1")))
	}

	_, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(chainHolder(t, st), ""))
}

// The signing completes while an older status read waits on the provider.
func TestACompletionDuringAStatusReadLeavesTheChainFree(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	signer.status = &clients.StatusResult{JobID: "job-1", State: "SIGNING"}
	signer.onStatus = func() {
		signer.status = readyStatus()
		_, err := poll(t, c)
		qt.Assert(t, qt.IsNil(err))
	}

	_, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(chainHolder(t, st), ""))
}

// The end of a cancelled attempt, seen late, does not free the chain that the
// same slot's next attempt holds.
func TestALateEndOfAnOldAttemptKeepsTheNewOnesLock(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	qt.Assert(t, qt.IsNil(c.Abandon(context.Background(), "job-1", "user-1")))

	signer.prepare = mustPrepareWithURL("job-2", "eparakstsMobile", "AWAITING_AUTHORIZATION", "https://idp/x")
	in := beginInput()
	in.SigFormat = "PAdES"
	in.SlotID = "slot-1"
	_, err := c.Begin(context.Background(), in)
	qt.Assert(t, qt.IsNil(err))

	signer.status = &clients.StatusResult{JobID: "job-1", State: "FAILED"}
	_, err = poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(c.Abandon(context.Background(), "job-1", "user-1")))
	qt.Check(t, qt.Equals(chainHolder(t, st), "slot-1"))
}

// deadlines records the deadline each step of an archive timestamp was given.
type deadlines struct {
	docs   *fakeDocs
	signer *fakeSigner
	seen   map[string]time.Time
}

func (d *deadlines) note(ctx context.Context, step string) {
	d.seen[step], _ = ctx.Deadline()
}

type deadlineSigner struct {
	SignerPort
	d *deadlines
}

func (a deadlineSigner) Archive(ctx context.Context, signed []byte, filename, authCert string) ([]byte, error) {
	a.d.note(ctx, "archive")

	return a.d.signer.Archive(ctx, signed, filename, authCert)
}

type deadlineDocs struct {
	DocumentPort
	d *deadlines
}

func (a deadlineDocs) Metadata(ctx context.Context, id string, obo clients.OnBehalf) (*clients.Meta, error) {
	a.d.note(ctx, "metadata")

	return a.d.docs.Metadata(ctx, id, obo)
}

func (a deadlineDocs) Content(ctx context.Context, id string, obo clients.OnBehalf) ([]byte, error) {
	a.d.note(ctx, "content")

	return a.d.docs.Content(ctx, id, obo)
}

// The caller of this service gives up after two minutes: every step before the
// store shares one deadline that leaves the store its own time within that.
func TestTheStepsOfAnArchiveTimestampShareOneDeadline(t *testing.T) {
	d := &deadlines{docs: archivable(), signer: &fakeSigner{}, seen: map[string]time.Time{}}
	c := New(store.NewMemory(), deadlineSigner{d.signer, d}, deadlineDocs{d.docs, d}, nil)

	start := time.Now()
	_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "u", Token: "t"})
	qt.Assert(t, qt.IsNil(err))

	for _, step := range []string{"metadata", "content", "archive"} {
		qt.Check(t, qt.IsFalse(d.seen[step].IsZero()), qt.Commentf("%s has no deadline", step))
		qt.Check(t, qt.IsTrue(d.seen[step].Before(start.Add(100*time.Second))), qt.Commentf("%s", step))
		qt.Check(t, qt.Equals(d.seen[step], d.seen["archive"]), qt.Commentf("%s", step))
	}
}

// A second archive timestamp of a document while the first is being made is
// refused as busy; once the first is done the document can be timestamped again.
func TestARepeatedArchiveTimestampIsRefusedWhileOneIsUnderWay(t *testing.T) {
	signer := &hookedSigner{fakeSigner: &fakeSigner{}}
	c := New(store.NewMemory(), signer, archivable(), nil)
	obo := clients.OnBehalf{Sub: "u", Token: "t"}

	entered, release, first := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	signer.onArchive = func() {
		close(entered)
		<-release
	}
	go func() {
		_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", obo)
		first <- err
	}()
	<-entered

	_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", obo)
	qt.Check(t, qt.ErrorIs(err, ErrArchiveInProgress))

	close(release)
	qt.Assert(t, qt.IsNil(<-first))
	qt.Check(t, qt.Equals(signer.archiveCalls, 1))

	_, err = c.ArchiveDocument(context.Background(), "cont-1", "CERT", obo)
	qt.Check(t, qt.IsNil(err))
}

// A step still under way at the deadline is cut and nothing is stored; the
// document is free for another attempt at once.
func TestAnArchiveTimestampCutByTheDeadlineStoresNothing(t *testing.T) {
	docs := archivable()
	signer := &waitingSigner{fakeSigner: &fakeSigner{}, wait: true}
	c := New(store.NewMemory(), signer, docs, nil)
	c.archiveBudget, c.archiveStoreTime = 50*time.Millisecond, 0
	obo := clients.OnBehalf{Sub: "u", Token: "t"}

	_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", obo)
	qt.Check(t, qt.ErrorIs(err, context.DeadlineExceeded))
	qt.Check(t, qt.Equals(docs.storeArchivedCalls, 0))

	signer.wait, c.archiveBudget = false, defaultArchiveBudget
	_, err = c.ArchiveDocument(context.Background(), "cont-1", "CERT", obo)
	qt.Check(t, qt.IsNil(err))
}

// waitingSigner answers an archive timestamp only when the caller gives up.
type waitingSigner struct {
	*fakeSigner
	wait bool
}

func (s *waitingSigner) Archive(ctx context.Context, signed []byte, filename, authCert string) ([]byte, error) {
	if s.wait {
		<-ctx.Done()

		return nil, ctx.Err()
	}

	return s.fakeSigner.Archive(ctx, signed, filename, authCert)
}

// A cancelled signing is not finished when the provider reports it ready later.
func TestACancelledSigningIsNotFinished(t *testing.T) {
	c, signer, _, st := begunPDF(t)
	qt.Assert(t, qt.IsNil(c.Abandon(context.Background(), "job-1", "user-1")))
	signer.status = readyStatus()

	res, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "FAILED"))
	qt.Check(t, qt.Equals(st.records.Load(), int32(0)))
}

// The record itself completes the job and frees the chain, so that nothing can
// fail between the two.
func TestTheRecordCompletesTheJobAndFreesTheChain(t *testing.T) {
	_, _, _, st := begunPDF(t)
	ctx := context.Background()
	in := store.SignatureInput{JobID: "job-1", EnvelopeID: beginInput().EnvelopeID, SlotID: "slot-1"}

	_, err := st.InsertSignature(ctx, in)
	qt.Assert(t, qt.IsNil(err))

	job, err := st.GetJob(ctx, "job-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(job.State, "COMPLETED"))
	qt.Check(t, qt.Equals(chainHolder(t, st), ""))

	_, err = st.InsertSignature(ctx, in)
	qt.Check(t, qt.ErrorIs(err, store.ErrDuplicate))
}

// cutDocs refuses to store a signed file for a caller that has given up, as a
// call over the network would, and records the deadline it was given.
type cutDocs struct {
	DocumentPort
	stop     func()
	deadline time.Time
}

func (d *cutDocs) StoreSignedDocument(ctx context.Context, parentID string, signed []byte, mime, filename, expectedHash string, obo clients.OnBehalf) (*clients.SignedDoc, error) {
	once(&d.stop)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.deadline, _ = ctx.Deadline()

	return d.DocumentPort.StoreSignedDocument(ctx, parentID, signed, mime, filename, expectedHash, obo)
}

// releaseStore records whether the claim was given back under a live context.
type releaseStore struct {
	store.Store
	released []error
}

func (s *releaseStore) ReleaseFinishing(ctx context.Context, jobID, claimID string) error {
	s.released = append(s.released, ctx.Err())

	return s.Store.ReleaseFinishing(ctx, jobID, claimID)
}

// The service stops, or the request is otherwise cancelled, while the signed
// file is being stored: the signature the provider has made is stored all the
// same, within less than the claim's time.
func TestARequestCancelledDuringTheFinishingStillRecordsTheSignature(t *testing.T) {
	c, signer, docs, st := begunPDF(t)
	signer.status = readyStatus()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cut := &cutDocs{DocumentPort: docs, stop: cancel}
	c.docs = cut

	start := time.Now()
	res, err := c.Reconcile(ctx, "job-1", 0, "user-1", "tok-user-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "COMPLETED"))
	qt.Check(t, qt.Equals(st.records.Load(), int32(1)))
	qt.Check(t, qt.IsFalse(cut.deadline.IsZero()))
	qt.Check(t, qt.IsTrue(cut.deadline.Before(start.Add(signingLockTTLSeconds*time.Second))))
}

// A finishing that fails after its request was cancelled gives its claim back,
// so that the next read takes the signing up at once.
func TestAFailedFinishingOfACancelledRequestGivesItsClaimBack(t *testing.T) {
	c, signer, docs, st := begunPDF(t)
	signer.status = readyStatus()
	docs.storeSignedErr = refusedBy("document", http.StatusServiceUnavailable, "err:upstream:unavailable")
	held := &releaseStore{Store: st}
	c.store = held

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.docs = &cutDocs{DocumentPort: docs, stop: cancel}

	_, err := c.Reconcile(ctx, "job-1", 0, "user-1", "tok-user-1")
	qt.Assert(t, qt.IsNotNil(err))
	qt.Assert(t, qt.HasLen(held.released, 1))
	qt.Check(t, qt.IsNil(held.released[0]))
}

// A container's signature that lost the swap to other co-signers every time is
// still there to be merged by the next read.
func TestAContainerSignatureThatKeptLosingTheSwapIsRecordedLater(t *testing.T) {
	signer := &fakeSigner{
		prepare:  mustPrepareWithURL("job-1", "eparakstsMobile", "AWAITING_AUTHORIZATION", "https://idp/x"),
		download: []byte("fileless"),
		report:   []byte(passingReport),
	}
	docs := &fakeDocs{
		meta:         &clients.Meta{ID: "doc-1", Filename: "c.asice", Mime: "application/vnd.etsi.asic-e+zip", Kind: "source", ContentHash: "h"},
		container:    &clients.Container{ContainerID: "cont-1"},
		completeErr:  refusedBy("document", http.StatusConflict, "err:document:chainAdvanced"),
		completeErrN: maxCoSignRetries + 1,
	}
	st := &countingStore{Store: store.NewMemory()}
	c := New(st, signer, docs, nil)
	in := beginInput()
	in.SigFormat, in.SlotID = "XAdES", "slot-1"
	_, err := c.Begin(context.Background(), in)
	qt.Assert(t, qt.IsNil(err))
	signer.status = readyStatus()

	_, err = poll(t, c)
	qt.Assert(t, qt.ErrorIs(err, ErrChainAdvanced))

	res, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "COMPLETED"))
	qt.Check(t, qt.Equals(st.records.Load(), int32(1)))
}

// A read that waited for another call's finishing, and every read after it,
// answers the signature that was recorded.
func TestAReadThatDidNotFinishAnswersTheRecordedSignature(t *testing.T) {
	c, signer, _, _ := begunPDF(t)
	signer.status = readyStatus()

	entered, release := make(chan struct{}), make(chan struct{})
	signer.onDownload = func() {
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

	finished, waited := <-first, <-second
	later, err := poll(t, c)
	qt.Assert(t, qt.IsNil(err))

	qt.Assert(t, qt.Not(qt.Equals(finished.SignatureID, "")))
	for _, res := range []*SigningStatus{waited, later} {
		qt.Check(t, qt.Equals(res.State, "COMPLETED"))
		qt.Check(t, qt.Equals(res.SignatureID, finished.SignatureID))
		qt.Check(t, qt.Equals(res.ContainerID, "signed-1"))
		qt.Check(t, qt.IsNil(res.Validation))
	}
}

// One who may not read a document is not told that a timestamp of it is being
// made: the access check comes first.
func TestAStrangerIsNotToldThatATimestampIsUnderWay(t *testing.T) {
	docs := archivable()
	c := New(store.NewMemory(), &fakeSigner{}, docs, nil)

	release, ok, err := c.claim(context.Background(), archivingKey+"cont-1", archiveClaimTTLSeconds)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(ok))
	defer release()

	docs.metaErr = refusedBy("document", http.StatusNotFound, "err:document:notFound")
	_, err = c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "stranger", Token: "t"})
	qt.Check(t, qt.Not(qt.ErrorIs(err, ErrArchiveInProgress)))
	var he *clients.HTTPError
	qt.Assert(t, qt.ErrorAs(err, &he))
	qt.Check(t, qt.Equals(he.StatusCode, http.StatusNotFound))
}

// lockStore records whether a lock was given back under a live context.
type lockStore struct {
	store.Store
	released []error
}

func (s *lockStore) ReleaseChainLock(ctx context.Context, chainKey, holder string) error {
	s.released = append(s.released, ctx.Err())

	return s.Store.ReleaseChainLock(ctx, chainKey, holder)
}

// The claim of an archive timestamp is given back although its request was
// cancelled, so the document is not left busy.
func TestAnArchiveClaimIsGivenBackAfterACancelledRequest(t *testing.T) {
	st := &lockStore{Store: store.NewMemory()}
	signer := &hookedSigner{fakeSigner: &fakeSigner{}}
	c := New(st, signer, archivable(), nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signer.onArchive = cancel

	_, err := c.ArchiveDocument(ctx, "cont-1", "CERT", clients.OnBehalf{Sub: "u", Token: "t"})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(st.released, 1))
	qt.Check(t, qt.IsNil(st.released[0]))
}
