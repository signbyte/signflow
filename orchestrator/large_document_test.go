package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gmb-lib/go-authbyte/authclient"

	"github.com/signbyte/signflow/clients"
	"github.com/signbyte/signflow/store"
)

// largeSize is over what a buffered service call holds (16 MiB) and under the
// platform's per-file upload limit.
const largeSize = 17 << 20

// largeDocumentStack is one local server playing the auth service, the document
// service and the signing provider, with the conductor wired to it through the
// real clients, so the bytes travel the way they do in a deployment.
type largeDocumentStack struct {
	document []byte
	// uploaded and stored are the file bytes the provider and the document
	// service received.
	uploaded, stored []byte
}

func (s *largeDocumentStack) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	filePart := func(field string) []byte {
		f, _, err := r.FormFile(field)
		if err != nil {
			return nil
		}
		defer func() { _ = f.Close() }()
		b, _ := io.ReadAll(f)

		return b
	}
	sendFile := func(b []byte) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	}
	sendJSON := func(body string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}

	switch {
	case r.URL.Path == "/token":
		sendJSON(`{"access_token":"t","token_type":"DPoP","expires_in":300}`)
	case strings.HasSuffix(r.URL.Path, "/content"):
		sendFile(s.document)
	case strings.HasSuffix(r.URL.Path, "/archived"):
		s.stored = filePart("archived")
		sendJSON(`{"id":"cont-1"}`)
	case r.URL.Path == "/api/v1/documents/cont-1":
		sendJSON(`{"id":"cont-1","kind":"container","filename":"large.asice"}`)
	case r.URL.Path == "/api/v1/validations":
		s.uploaded = filePart("file")
		sendJSON(`{"data":{"signaturesCount":1,"validSignaturesCount":1}}`)
	case r.URL.Path == "/api/v1/archive-timestamps":
		s.uploaded = filePart("file")
		sendFile(s.uploaded)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newLargeDocumentConductor(t *testing.T) (*Conductor, *largeDocumentStack) {
	t.Helper()

	stack := &largeDocumentStack{document: bytes.Repeat([]byte("signed container "), largeSize/17+1)[:largeSize]}
	srv := httptest.NewServer(stack)
	t.Cleanup(srv.Close)

	ac, err := authclient.New(&authclient.Configuration{IssuerURL: srv.URL, ServiceAudience: "svc:signflow"})
	if err != nil {
		t.Fatalf("auth client: %v", err)
	}

	signer := clients.NewSigner(ac, srv.URL, "svc:eparaksts-signer")
	docs := clients.NewDocuments(ac, srv.URL, "svc:document")

	return New(store.NewMemory(), signer, docs, nil), stack
}

func TestValidateDocumentLargerThanABufferedAnswer(t *testing.T) {
	c, stack := newLargeDocumentConductor(t)

	if _, err := c.ValidateDocument(context.Background(), "cont-1", clients.OnBehalf{Sub: "user-1", Token: "tok"}); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if !bytes.Equal(stack.uploaded, stack.document) {
		t.Fatalf("the provider received %d bytes, want the document's %d unchanged", len(stack.uploaded), len(stack.document))
	}
}

func TestArchiveDocumentLargerThanABufferedAnswer(t *testing.T) {
	c, stack := newLargeDocumentConductor(t)

	if _, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "user-1", Token: "tok"}); err != nil {
		t.Fatalf("archive: %v", err)
	}
	if !bytes.Equal(stack.stored, stack.document) {
		t.Fatalf("the document service stored %d bytes, want the archived %d unchanged", len(stack.stored), len(stack.document))
	}
}

func TestArchiveIsRefusedBeforeTheProviderWhenTheDocumentCannotGrow(t *testing.T) {
	c, stack := newLargeDocumentConductor(t)
	stack.document = bytes.Repeat([]byte{'x'}, maxGrowingDocument+1)

	_, err := c.ArchiveDocument(context.Background(), "cont-1", "CERT", clients.OnBehalf{Sub: "user-1", Token: "tok"})
	if !errors.Is(err, ErrNoRoomToSign) {
		t.Fatalf("err = %v, want ErrNoRoomToSign", err)
	}
	if len(stack.uploaded) != 0 || len(stack.stored) != 0 {
		t.Fatalf("the provider got %d bytes and the document service %d, want none", len(stack.uploaded), len(stack.stored))
	}
}

func TestBeginPAdESIsRefusedBeforeTheProviderWhenThePDFCannotGrow(t *testing.T) {
	signer := &fakeSigner{prepare: mustPrepareWithURL("job-1", "eparakstsMobile", "AWAITING_AUTHORIZATION", "https://idp/x")}
	docs := &fakeDocs{
		meta:    &clients.Meta{ID: "doc-1", Filename: "c.pdf", Mime: "application/pdf", Kind: "source", ContentHash: "h"},
		content: make([]byte, maxGrowingDocument+1),
	}
	c, _ := newConductor(signer, docs)
	in := beginInput()
	in.SigFormat = "PAdES"

	if _, err := c.Begin(context.Background(), in); !errors.Is(err, ErrNoRoomToSign) {
		t.Fatalf("err = %v, want ErrNoRoomToSign", err)
	}
	if signer.prepareFileCalls != 0 {
		t.Fatalf("the provider was asked %d times, want none", signer.prepareFileCalls)
	}

	// At the limit it is signed.
	docs.content = make([]byte, maxGrowingDocument)
	if _, err := c.Begin(context.Background(), in); err != nil {
		t.Fatalf("a PDF at the limit: %v", err)
	}
}
