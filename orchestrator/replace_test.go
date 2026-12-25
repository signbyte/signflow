package orchestrator

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-quicktest/qt"

	"github.com/signbyte/signflow/clients"
	"github.com/signbyte/signflow/store"
)

func refusedBy(service string, status int, code string) *clients.HTTPError {
	return &clients.HTTPError{Service: service, StatusCode: status, Body: `{"title":"t","status":409,"code":"` + code + `"}`}
}

func archivable() *fakeDocs {
	content := []byte("signed container bytes")

	return &fakeDocs{
		meta:    &clients.Meta{ID: "cont-1", Kind: "container", Filename: "c.asice", ContentHash: contentHash(content)},
		content: content,
	}
}

// The hash sent with the archived form is that of the bytes that were
// timestamped: the SHA-256 in base64.
func TestArchiveSendsTheHashOfWhatWasTimestamped(t *testing.T) {
	qt.Assert(t, qt.Equals(contentHash([]byte("abc")), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="))

	docs := archivable()
	c := New(store.NewMemory(), &fakeSigner{}, docs, nil)

	_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "u", Token: "t"})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(docs.lastExpectedHash, contentHash(docs.content)))
}

// A document that changed meanwhile is read and timestamped again, twice more at
// most; a conflict for any other reason is not retried.
func TestArchiveIsMadeAgainWhenTheDocumentMoved(t *testing.T) {
	cases := []struct {
		name     string
		code     string
		failures int
		calls    int
		advanced bool
		failed   bool
	}{
		{"head moved once", "err:document:headMoved", 1, 2, false, false},
		{"the older code", "err:document:chainAdvanced", 2, 3, false, false},
		{"keeps moving", "err:document:headMoved", 0, 3, true, true},
		{"another conflict", "err:document:legalHold", 0, 1, false, true},
	}
	for _, cs := range cases {
		t.Run(cs.name, func(t *testing.T) {
			signer := &fakeSigner{}
			docs := archivable()
			docs.storeArchivedErr = refusedBy("document", 409, cs.code)
			docs.storeArchivedErrN = cs.failures
			c := New(store.NewMemory(), signer, docs, nil)

			_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "u", Token: "t"})

			qt.Check(t, qt.Equals(err != nil, cs.failed), qt.Commentf("%v", err))
			qt.Check(t, qt.Equals(errors.Is(err, ErrChainAdvanced), cs.advanced), qt.Commentf("%v", err))
			qt.Check(t, qt.Equals(docs.storeArchivedCalls, cs.calls))
			qt.Check(t, qt.Equals(signer.archiveCalls, cs.calls))
			// One read more: the access check.
			qt.Check(t, qt.Equals(docs.metaCalls, cs.calls+1))
			qt.Check(t, qt.Equals(docs.contentCalls, cs.calls))
		})
	}
}

// Bytes the hash read before them does not name are never sent to the provider.
func TestArchiveDoesNotSendBytesTheHashDoesNotName(t *testing.T) {
	signer := &fakeSigner{}
	docs := archivable()
	docs.meta.ContentHash = contentHash([]byte("what the head was before"))
	c := New(store.NewMemory(), signer, docs, nil)

	_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "u", Token: "t"})

	qt.Check(t, qt.ErrorIs(err, ErrChainAdvanced))
	qt.Check(t, qt.Equals(docs.contentCalls, 3))
	qt.Check(t, qt.Equals(signer.archiveCalls, 0))
}

// No further attempt is started that the time left cannot hold.
func TestArchiveStartsNoAttemptItCannotFinish(t *testing.T) {
	signer := &fakeSigner{archiveTakes: 20 * time.Millisecond}
	docs := archivable()
	docs.storeArchivedErr = refusedBy("document", 409, "err:document:headMoved")
	c := New(store.NewMemory(), signer, docs, nil)
	c.archiveBudget = 30 * time.Millisecond

	_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "u", Token: "t"})

	qt.Check(t, qt.ErrorIs(err, ErrChainAdvanced))
	qt.Check(t, qt.Equals(signer.archiveCalls, 1))
}

// Only the trust service's refusal is marked as one.
func TestArchiveRefusalIsTold(t *testing.T) {
	cases := []struct {
		status  int
		code    string
		refused bool
	}{
		{422, "err:signing:providerRefused", true},
		{422, "err:signing:aCodeOfTheDeployment", true},
		{422, "err:signing:uploadRejected", false},
		{502, "err:upstream:unavailable", false},
	}
	for _, cs := range cases {
		c := New(store.NewMemory(), &fakeSigner{archiveErr: refusedBy("signer", cs.status, cs.code)}, archivable(), nil)

		_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "u", Token: "t"})

		var refused *ArchiveRefusedError
		qt.Check(t, qt.Equals(errors.As(err, &refused), cs.refused), qt.Commentf("%s", cs.code))
		var he *clients.HTTPError
		qt.Check(t, qt.IsTrue(errors.As(err, &he)))
	}
}

func pdfReady() *fakeSigner {
	return &fakeSigner{
		prepare: mustPrepareWithURL("job-1", "eparakstsMobile", "AWAITING_AUTHORIZATION", "https://idp/x"),
		status: &clients.StatusResult{JobID: "job-1", State: "READY",
			Documents: []clients.DocRef{{DocumentID: "doc-1", DownloadURL: "/dl", DocumentHash: "SIGNED-HASH"}}},
		download: []byte("%PDF-1.7 signed"),
	}
}

// A signed PDF is stored only over the document it was signed on; a head that
// moved is chain-advanced, and every other refusal stays the document service's.
func TestSignedPdfIsHeldToTheHashThatWasSigned(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		code     string
		advanced bool
	}{
		{"head moved", 409, "err:document:headMoved", true},
		{"legal hold", 409, "err:document:legalHold", false},
		{"not the same document", 422, "err:document:notTheSameDocument", false},
	}
	for _, cs := range cases {
		t.Run(cs.name, func(t *testing.T) {
			docs := &fakeDocs{
				meta:           &clients.Meta{ID: "doc-1", Filename: "c.pdf", Mime: "application/pdf", Kind: "source"},
				content:        []byte("%PDF-1.7 source"),
				storeSignedErr: refusedBy("document", cs.status, cs.code),
			}
			c, _ := newConductor(pdfReady(), docs)
			in := beginInput()
			in.SigFormat = "PAdES"
			_, err := c.Begin(context.Background(), in)
			qt.Assert(t, qt.IsNil(err))

			_, err = c.Reconcile(context.Background(), "job-1", 0, "user-1", "tok")

			qt.Check(t, qt.Equals(docs.lastExpectedHash, "SIGNED-HASH"))
			qt.Check(t, qt.Equals(errors.Is(err, ErrChainAdvanced), cs.advanced), qt.Commentf("%v", err))
			var he *clients.HTTPError
			qt.Check(t, qt.Equals(errors.As(err, &he), !cs.advanced))
		})
	}
}

// With several documents in a job, the signed PDF is held to the hash of the one
// that is ready, not of the first one listed.
func TestSignedPdfIsHeldToTheReadyDocumentsHash(t *testing.T) {
	signer := pdfReady()
	signer.status.Documents = []clients.DocRef{
		{DocumentID: "doc-0", DocumentHash: "OTHER-HASH"},
		{DocumentID: "doc-1", DownloadURL: "/dl", DocumentHash: "SIGNED-HASH"},
	}
	docs := &fakeDocs{
		meta:      &clients.Meta{ID: "doc-1", Filename: "c.pdf", Mime: "application/pdf", Kind: "source"},
		content:   []byte("%PDF-1.7 source"),
		signedDoc: &clients.SignedDoc{SignedDocumentID: "signed-1"},
	}
	c, _ := newConductor(signer, docs)
	in := beginInput()
	in.SigFormat = "PAdES"
	_, err := c.Begin(context.Background(), in)
	qt.Assert(t, qt.IsNil(err))

	_, err = c.Reconcile(context.Background(), "job-1", 0, "user-1", "tok")
	qt.Assert(t, qt.IsNil(err))

	qt.Check(t, qt.Equals(docs.lastExpectedHash, "SIGNED-HASH"))
}

// A failed signing says why, on the poll that learns it and on every later one;
// when the provider cannot say any more, only that it failed.
func TestFailedSigningKeepsItsReason(t *testing.T) {
	signer := &fakeSigner{
		prepare: mustPrepareWithURL("job-1", "eparakstsMobile", "AWAITING_AUTHORIZATION", "https://idp/x"),
		status: &clients.StatusResult{JobID: "job-1", State: "FAILED", Documents: []clients.DocRef{{DocumentID: "doc-1",
			Error: &clients.DocError{Code: "err:signing:timestampNotAuthorised", Message: "Forbidden"}}}},
	}
	docs := &fakeDocs{meta: &clients.Meta{ID: "doc-1", Filename: "c.pdf", ContentHash: "h"}}
	c, _ := newConductor(signer, docs)
	_, err := c.Begin(context.Background(), beginInput())
	qt.Assert(t, qt.IsNil(err))

	want := &SigningError{Code: "err:signing:timestampNotAuthorised", ProviderMessage: "Forbidden"}
	for poll := 1; poll <= 2; poll++ {
		res, err := c.Reconcile(context.Background(), "job-1", 0, "user-1", "tok")
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(res.State, "FAILED"))
		qt.Check(t, qt.DeepEquals(res.Error, want), qt.Commentf("poll %d", poll))
	}
	qt.Check(t, qt.Equals(signer.statusCalls, 2))

	signer.statusErr = errors.New("job is gone")
	res, err := c.Reconcile(context.Background(), "job-1", 0, "user-1", "tok")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.State, "FAILED"))
	qt.Check(t, qt.DeepEquals(res.Error, &SigningError{Code: "err:signing:failed"}))
}

// An error that is not a code is not passed on.
func TestSigningErrorPassesOnlyCodes(t *testing.T) {
	got := signingError(&clients.StatusResult{Documents: []clients.DocRef{
		{Error: &clients.DocError{Code: "signapi:finalize_failed", Message: "internal text"}},
	}})
	qt.Check(t, qt.DeepEquals(got, &SigningError{Code: "err:signing:failed"}))
}
