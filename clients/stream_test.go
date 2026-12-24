package clients

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/go-quicktest/qt"

	"github.com/gmb-lib/go-authbyte/authclient"
)

// documentReads are the three calls that answer a document's bytes.
func documentReads(d Doer) map[string]func() ([]byte, error) {
	ctx := context.Background()
	signer := NewSigner(d, "http://signer", "svc:signer")

	return map[string]func() ([]byte, error){
		"content": func() ([]byte, error) {
			return NewDocuments(d, "http://docs", "svc:document").Content(ctx, "doc-1", OnBehalf{Sub: "u1", Token: "tok"})
		},
		"archive":  func() ([]byte, error) { return signer.Archive(ctx, []byte("signed"), "", "") },
		"download": func() ([]byte, error) { return signer.Download(ctx, "job-1", "doc-1", "PAdES") },
	}
}

func TestDocumentReadsCarryADeadline(t *testing.T) {
	d := &fakeDoer{resp: okResp("bytes")}
	for name, read := range documentReads(d) {
		data, err := read()
		qt.Assert(t, qt.IsNil(err), qt.Commentf("%s", name))
		qt.Check(t, qt.Equals(string(data), "bytes"), qt.Commentf("%s", name))
		qt.Check(t, qt.IsTrue(d.last().bounded), qt.Commentf("%s", name))
	}
}

func TestDocumentOverTheBoundIsRefused(t *testing.T) {
	d := &fakeDoer{resp: okResp(""), answerSize: maxDocumentBytes + 1}
	for name, read := range documentReads(d) {
		data, err := read()
		var tooLarge *authclient.ResponseTooLargeError
		qt.Check(t, qt.ErrorAs(err, &tooLarge), qt.Commentf("%s", name))
		qt.Check(t, qt.IsNil(data), qt.Commentf("%s", name))
	}
}

func TestDocumentShorterThanDeclaredIsRefused(t *testing.T) {
	resp := okResp("half")
	resp.Header = http.Header{"Content-Length": {"8"}}
	for name, read := range documentReads(&fakeDoer{resp: resp}) {
		data, err := read()
		qt.Check(t, qt.ErrorMatches(err, `.*4 bytes read, "8" declared`), qt.Commentf("%s", name))
		qt.Check(t, qt.IsNil(data), qt.Commentf("%s", name))
	}
}

func TestDocumentReadRefusalKeepsStatus(t *testing.T) {
	resp := &authclient.BackgroundResponse{StatusCode: http.StatusConflict, Body: []byte("refused")}
	for name, read := range documentReads(&fakeDoer{resp: resp}) {
		_, err := read()
		var he *HTTPError
		qt.Assert(t, qt.IsTrue(errors.As(err, &he)), qt.Commentf("%s", name))
		qt.Check(t, qt.Equals(he.StatusCode, http.StatusConflict))
		qt.Check(t, qt.Equals(he.Body, "refused"))
	}
}
