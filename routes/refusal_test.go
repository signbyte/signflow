package routes

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/signflow/clients"
	"github.com/signbyte/signflow/orchestrator"
	"github.com/signbyte/signflow/store"
)

// ownWords are pieces of this service's own error texts, which no answer may hold.
var ownWords = []string{"orchestrator:", "upstream status", "signer:", "document:content"}

func checkNoOwnWords(t *testing.T, body string) {
	t.Helper()
	for _, w := range ownWords {
		qt.Check(t, qt.IsFalse(strings.Contains(body, w)), qt.Commentf("%q in %s", w, body))
	}
}

func archiveThrough(t *testing.T, signer stubSigner, docs stubDocs) (int, string) {
	t.Helper()
	app := appWith(t, signer, docs)
	app.Start(t)
	defer app.Stop()

	tc := app.TestClient()
	resp, err := tc.Post("/api/v1/archive-timestamps", []byte(`{"documentId":"doc-1"}`),
		tc.WithHeader("X-Test-Scopes", "signatures:write"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	raw, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))

	return resp.StatusCode(), string(raw)
}

const refusalBody = `{"title":"Unprocessable entity","status":422,"code":"err:signing:providerRefused",` +
	`"detail":"The document is not a PDF."}`

// The trust service's refusal of an archive timestamp arrives with its code and
// its message.
func TestArchiveRefusalIsRelayed(t *testing.T) {
	status, body := archiveThrough(t,
		stubSigner{archiveErr: &clients.HTTPError{Service: "signer", StatusCode: 422, Body: refusalBody}}, stubDocs{})

	qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity))
	qt.Check(t, qt.StringContains(body, `"code":"err:signing:providerRefused"`))
	qt.Check(t, qt.StringContains(body, `"detail":"The document is not a PDF."`))
	checkNoOwnWords(t, body)
}

// The document service's refusals reach the caller under its own codes.
func TestArchiveStoreRefusalsKeepTheirCode(t *testing.T) {
	for _, c := range []struct {
		status     int
		sent, want string
	}{
		{422, "err:document:notTheSameDocument", "err:document:notTheSameDocument"},
		{409, "err:document:headMoved", "err:document:chainAdvanced"},
	} {
		status, body := archiveThrough(t, stubSigner{}, stubDocs{archivedErr: &clients.HTTPError{
			Service: "document", StatusCode: c.status, Body: `{"title":"t","status":422,"code":"` + c.sent + `"}`}})

		qt.Check(t, qt.Equals(status, c.status), qt.Commentf("%s", body))
		qt.Check(t, qt.StringContains(body, `"code":"`+c.want+`"`))
		checkNoOwnWords(t, body)
	}
}

// The detail stays public on the archive refusal alone: the mark that a detail may
// be shown is set again here, and for no other relayed problem.
func TestOnlyTheArchiveRefusalsDetailIsPublic(t *testing.T) {
	he := &clients.HTTPError{Service: "signer", StatusCode: 422, Body: refusalBody}

	qt.Check(t, qt.Equals(relayProblem(he, he, "signflow").Public().Detail, ""))

	// The refusal as the conductor returns it.
	err := refusedArchive(t, he)
	var refused *orchestrator.ArchiveRefusedError
	qt.Assert(t, qt.IsTrue(errors.As(err, &refused)))
	qt.Check(t, qt.Equals(relayProblem(err, he, "signflow").Public().Detail, "The document is not a PDF."))
}

// A failed signing's status names the reason, again on the next poll, and says
// only that it failed once the provider cannot be asked.
func TestStatusOfAFailedSigningCarriesTheReason(t *testing.T) {
	var unreachable error
	app := appWithSigner(t, stubSigner{
		prep: prepareWithURL("job-f", "AWAITING_AUTHORIZATION", "https://idp/authorize"),
		status: &clients.StatusResult{JobID: "job-f", State: "FAILED", Documents: []clients.DocRef{{DocumentID: "doc-1",
			Error: &clients.DocError{Code: "err:signing:providerRefused", Message: "Forbidden"}}}},
		statusErr: &unreachable,
	})
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	resp, err := tc.Post("/api/v1/signings",
		[]byte(`{"envelopeId":"env-1","slotId":"slot-1","flow":"eparakstsMobile","sigFormat":"XAdES","documentId":"doc-1"}`),
		tc.WithHeader("X-Test-Scopes", "signatures:create"),
		tc.WithHeader("X-Test-Login-Method", "eparakstsMobile"))
	qt.Assert(t, qt.IsNil(err))
	fasthttp.ReleaseResponse(resp)

	poll := func() string {
		resp, err := tc.Get("/api/v1/signings/job-f/status", tc.WithHeader("X-Test-Scopes", "signatures:read"))
		qt.Assert(t, qt.IsNil(err))
		defer fasthttp.ReleaseResponse(resp)
		qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
		raw, err := resp.BodyUncompressed()
		qt.Assert(t, qt.IsNil(err))

		return string(raw)
	}

	const want = `{"jobId":"job-f","state":"FAILED","error":{"code":"err:signing:providerRefused","providerMessage":"Forbidden"}}`
	qt.Check(t, qt.Equals(poll(), want))
	qt.Check(t, qt.Equals(poll(), want))

	unreachable = errors.New("signer: connection refused")
	body := poll()
	qt.Check(t, qt.Equals(body, `{"jobId":"job-f","state":"FAILED","error":{"code":"err:signing:failed"}}`))
}

// A refused store of a signed PDF answers the status poll with the document
// service's own code.
func TestStatusRelaysTheDocumentServicesRefusal(t *testing.T) {
	app := appWith(t, stubSigner{
		prep:   prepareWithURL("job-p", "AWAITING_AUTHORIZATION", "https://idp/authorize"),
		status: &clients.StatusResult{JobID: "job-p", State: "READY", Documents: []clients.DocRef{{DocumentID: "doc-1", DownloadURL: "/dl"}}},
	}, stubDocs{signedErr: &clients.HTTPError{Service: "document", StatusCode: 422,
		Body: `{"title":"t","status":422,"code":"err:document:notTheSameDocument"}`}})
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	resp, err := tc.Post("/api/v1/signings",
		[]byte(`{"envelopeId":"env-1","slotId":"slot-1","flow":"eparakstsMobile","sigFormat":"PAdES","documentId":"doc-1"}`),
		tc.WithHeader("X-Test-Scopes", "signatures:create"),
		tc.WithHeader("X-Test-Login-Method", "eparakstsMobile"))
	qt.Assert(t, qt.IsNil(err))
	fasthttp.ReleaseResponse(resp)

	resp, err = tc.Get("/api/v1/signings/job-p/status", tc.WithHeader("X-Test-Scopes", "signatures:read"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	raw, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))

	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusUnprocessableEntity))
	qt.Check(t, qt.StringContains(string(raw), `"code":"err:document:notTheSameDocument"`))
	checkNoOwnWords(t, string(raw))
}

// refusedArchive is the error the conductor returns when the provider refuses.
func refusedArchive(t *testing.T, he *clients.HTTPError) error {
	t.Helper()
	c := orchestrator.New(store.NewMemory(), stubSigner{archiveErr: he}, stubDocs{}, nil)
	_, err := c.ArchiveDocument(t.Context(), "doc-1", "", clients.OnBehalf{Sub: "u", Token: "t"})

	return err
}
