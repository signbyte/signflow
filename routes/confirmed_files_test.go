package routes

import (
	"encoding/json"
	"strings"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-eidas-audit/v2/eidas"
	"github.com/gmb-lib/go-platform-kit/broker"

	api "github.com/signbyte/signflow"
	"github.com/signbyte/signflow/audit"
	"github.com/signbyte/signflow/clients"
	"github.com/signbyte/signflow/orchestrator"
	"github.com/signbyte/signflow/store"
)

// mixedContainer holds one file every signature covers and two that not every
// signature covers.
func mixedContainer() stubDocs {
	return stubDocs{kind: "container", objects: []clients.DataObject{
		{Name: "covered.pdf", ContentHash: "hA", Algorithm: "SHA-256"},
		{Name: "extra one.txt", ContentHash: "hB", Algorithm: "SHA-256", NotSignedByAll: true},
		{Name: "extra-two.txt", ContentHash: "hC", Algorithm: "SHA-256", NotSignedByAll: true},
	}}
}

type begun struct {
	status   int
	body     string
	prepared []clients.PrepareDoc
	consents []broker.Envelope
	jobFound bool
}

// beginWith asks for a signing of the given document; confirmed is the JSON of
// confirmedFiles, left out of the body when empty.
func beginWith(t *testing.T, docs stubDocs, confirmed string) begun {
	t.Helper()

	var out begun
	sent := &evidence{}
	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetConductor(orchestrator.New(store.NewMemory(), stubSigner{
		prep:     prepareWithURL("job-c", "AWAITING_AUTHORIZATION", "https://idp/authorize"),
		prepared: &out.prepared,
	}, docs, nil))
	// The recorder is replaced in place: the app has no broker in tests.
	*app.Audit() = *audit.New(eidas.New(broker.NewPublisher(sent, "signflow-test"), "audit", eidas.Options{}), nil)

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	defer ta.Stop()
	tc := ta.TestClient()

	body := `{"envelopeId":"env-1","slotId":"slot-1","flow":"eparakstsMobile","sigFormat":"XAdES","documentId":"doc-1"`
	if confirmed != "" {
		body += `,"confirmedFiles":` + confirmed
	}
	resp, err := tc.Post("/api/v1/signings", []byte(body+"}"),
		tc.WithHeader("X-Test-Scopes", "signatures:create"),
		tc.WithHeader("X-Test-Login-Method", "eparakstsMobile"))
	qt.Assert(t, qt.IsNil(err))
	raw, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))
	out.status, out.body = resp.StatusCode(), string(raw)
	fasthttp.ReleaseResponse(resp)

	resp, err = tc.Get("/api/v1/signings/job-c/status", tc.WithHeader("X-Test-Scopes", "signatures:read"))
	qt.Assert(t, qt.IsNil(err))
	out.jobFound = resp.StatusCode() != fasthttp.StatusNotFound
	fasthttp.ReleaseResponse(resp)

	for _, ev := range sent.events {
		if ev.EventType == eidas.EventConsentCaptured {
			out.consents = append(out.consents, ev)
		}
	}

	return out
}

// checkNothingBegun asserts that the provider was not asked, no job was kept and
// no consent was recorded.
func checkNothingBegun(t *testing.T, got begun) {
	t.Helper()
	qt.Check(t, qt.HasLen(got.prepared, 0))
	qt.Check(t, qt.IsFalse(got.jobFound))
	qt.Check(t, qt.HasLen(got.consents, 0))
}

// A file not signed by all must each be confirmed by its exact name, or nothing
// is begun.
func TestSigningAContainerIsRefusedUntilEveryMarkedFileIsConfirmed(t *testing.T) {
	for name, confirmed := range map[string]string{
		"no confirmation":      "",
		"an empty one":         `[]`,
		"another file":         `["covered.pdf","other.txt"]`,
		"a part of them":       `["extra one.txt"]`,
		"a name written apart": `["extra%20one.txt","extra-two.txt"]`,
		"another letter case":  `["EXTRA ONE.TXT","extra-two.txt"]`,
	} {
		t.Run(name, func(t *testing.T) {
			got := beginWith(t, mixedContainer(), confirmed)

			qt.Check(t, qt.Equals(got.status, fasthttp.StatusConflict), qt.Commentf("%s", got.body))
			qt.Check(t, qt.StringContains(got.body, `"code":"err:signing:filesNotSignedByAll"`))
			qt.Check(t, qt.IsFalse(strings.Contains(got.body, "extra")), qt.Commentf("%s", got.body))
			checkNoOwnWords(t, got.body)
			checkNothingBegun(t, got)
		})
	}
}

// With every marked file confirmed the signing begins over all the files, the
// answer names the marked ones and no others, and the consent is recorded once.
func TestSigningAContainerWithItsMarkedFilesConfirmed(t *testing.T) {
	got := beginWith(t, mixedContainer(), `["extra-two.txt","covered.pdf","extra one.txt","gone.txt"]`)

	qt.Assert(t, qt.Equals(got.status, fasthttp.StatusCreated), qt.Commentf("%s", got.body))
	var out signingResponse
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(got.body), &out)))
	qt.Check(t, qt.DeepEquals(out.ConfirmedFiles, []string{"extra one.txt", "extra-two.txt"}))

	qt.Assert(t, qt.HasLen(got.prepared, 1))
	qt.Check(t, qt.HasLen(got.prepared[0].Files, 3))

	qt.Assert(t, qt.HasLen(got.consents, 1))
	ev := got.consents[0]
	meta, err := stubDocs{}.Metadata(t.Context(), "doc-1", clients.OnBehalf{})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(ev.Resource.ID, "env-1"))
	qt.Check(t, qt.Equals(ev.Actor.Type, "user"))
	qt.Check(t, qt.Equals(ev.Attributes[eidas.AttrSlot], any("slot-1")))
	qt.Check(t, qt.Equals(ev.Attributes[eidas.AttrDocumentHash], any(meta.ContentHash)))
}

// Where nothing is marked a confirmation is not asked for and not recorded; a
// document service that does not send the mark marks nothing.
func TestSigningWithNothingMarked(t *testing.T) {
	unmarked := stubDocs{kind: "container", objects: []clients.DataObject{{Name: "covered.pdf", ContentHash: "hA", Algorithm: "SHA-256"}}}
	for name, c := range map[string]struct {
		docs      stubDocs
		confirmed string
	}{
		"a container, no confirmation": {unmarked, ""},
		"a container, a confirmation":  {unmarked, `["covered.pdf"]`},
		"a source, a confirmation":     {stubDocs{}, `["c.pdf"]`},
	} {
		t.Run(name, func(t *testing.T) {
			got := beginWith(t, c.docs, c.confirmed)

			qt.Check(t, qt.Equals(got.status, fasthttp.StatusCreated), qt.Commentf("%s", got.body))
			qt.Check(t, qt.IsFalse(strings.Contains(got.body, "confirmedFiles")), qt.Commentf("%s", got.body))
			qt.Check(t, qt.HasLen(got.prepared, 1))
			qt.Check(t, qt.HasLen(got.consents, 0))
		})
	}
}

// The list and each name in it are bounded.
func TestConfirmedFilesAreBounded(t *testing.T) {
	list := func(names, length int) string {
		b, err := json.Marshal(strings.Split(strings.TrimSuffix(strings.Repeat(strings.Repeat("a", length)+",", names), ","), ","))
		qt.Assert(t, qt.IsNil(err))

		return string(b)
	}

	for _, confirmed := range []string{list(1001, 1), list(1, 1025)} {
		got := beginWith(t, stubDocs{}, confirmed)

		qt.Check(t, qt.Equals(got.status, fasthttp.StatusUnprocessableEntity), qt.Commentf("%.300s", got.body))
		checkNothingBegun(t, got)
	}

	got := beginWith(t, stubDocs{}, list(1000, 1024))
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusCreated), qt.Commentf("%.300s", got.body))
}

// The document service's refusal of a container whose file changed after it was
// signed keeps its code, and nothing is begun.
func TestAChangedContainerIsRefusedWithTheDocumentServicesCode(t *testing.T) {
	docs := stubDocs{kind: "container", objectsErr: &clients.HTTPError{Service: "document", StatusCode: 422,
		Body: `{"title":"t","status":422,"code":"err:document:changedAfterSigning"}`}}

	got := beginWith(t, docs, "")

	qt.Check(t, qt.Equals(got.status, fasthttp.StatusUnprocessableEntity), qt.Commentf("%s", got.body))
	qt.Check(t, qt.StringContains(got.body, `"code":"err:document:changedAfterSigning"`))
	checkNoOwnWords(t, got.body)
	checkNothingBegun(t, got)
}
