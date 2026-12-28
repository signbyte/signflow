package routes

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	api "github.com/signbyte/signflow"
	"github.com/signbyte/signflow/audit"
	"github.com/signbyte/signflow/clients"
	"github.com/signbyte/signflow/orchestrator"
	"github.com/signbyte/signflow/store"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-eidas-audit/v2/eidas"
	"github.com/gmb-lib/go-platform-kit/broker"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// trail keeps the evidence published.
type trail struct {
	mu     sync.Mutex
	events []broker.Envelope
}

func (l *trail) Publish(_ context.Context, _, _ string, payload []byte) error {
	var ev broker.Envelope
	if err := json.Unmarshal(payload, &ev); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)

	return nil
}

func (l *trail) of(eventType string) []broker.Envelope {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []broker.Envelope
	for _, ev := range l.events {
		if ev.EventType == eventType {
			out = append(out, ev)
		}
	}

	return out
}

// cancelledEnvelope is an envelope service whose signing was cancelled.
type cancelledEnvelope struct{}

func (cancelledEnvelope) MarkSlotSigned(context.Context, string, string, string, string, string) error {
	return nil
}

func (cancelledEnvelope) GetEnvelope(context.Context, string, clients.OnBehalf) (*clients.EnvelopeView, error) {
	return &clients.EnvelopeView{}, nil
}

func (cancelledEnvelope) ClaimFinishing(context.Context, string, string, string, int) (*clients.Finishing, error) {
	return &clients.Finishing{Reason: "cancelled"}, nil
}

func (cancelledEnvelope) ReleaseFinishing(context.Context, string, string, string) error { return nil }

// A signature made at the provider and not stored is answered as a failed signing
// with its reason, on every read, and is evidence once.
func TestADiscardedSignatureIsAnsweredAndRecordedOnce(t *testing.T) {
	signer := stubSigner{
		prep: prepareWithURL("job-d", "AWAITING_AUTHORIZATION", "https://idp/authorize"),
		status: &clients.StatusResult{JobID: "job-d", State: "READY",
			Documents: []clients.DocRef{{DocumentID: "doc-1", DownloadURL: "/dl"}}},
	}
	published := &trail{}
	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetAudit(audit.New(eidas.New(broker.NewPublisher(published, "signflow-test"), "audit.signing.test", eidas.Options{}), nil))
	app.SetConductor(orchestrator.New(store.NewMemory(), signer, stubDocs{}, nil).WithEnvelope(cancelledEnvelope{}))
	server := azugo.NewTestApp(app.App)
	server.Start(t)
	defer server.Stop()

	tc := server.TestClient()
	resp, err := tc.Post("/api/v1/signings",
		[]byte(`{"envelopeId":"env-1","slotId":"slot-1","flow":"eparakstsMobile","sigFormat":"XAdES","documentId":"doc-1"}`),
		tc.WithHeader("X-Test-Scopes", "signatures:create"),
		tc.WithHeader("X-Test-Login-Method", "eparakstsMobile"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	fasthttp.ReleaseResponse(resp)

	for range 2 {
		resp, err = tc.Get("/api/v1/signings/job-d/status", tc.WithHeader("X-Test-Scopes", "signatures:read"))
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
		var out map[string]any
		qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &out)))
		fasthttp.ReleaseResponse(resp)
		qt.Check(t, qt.Equals(out["state"], any("FAILED")))
		qt.Check(t, qt.DeepEquals(out["error"], any(map[string]any{"code": "err:signing:envelopeCancelled"})))
	}

	events := published.of(eidas.EventSignatureApplied)
	qt.Assert(t, qt.HasLen(events, 1))
	ev := events[0]
	qt.Check(t, qt.Equals(ev.Outcome, broker.OutcomeFailure))
	qt.Check(t, qt.Equals(ev.Actor.ID, "svc:test-client"))
	qt.Assert(t, qt.IsNotNil(ev.Resource))
	qt.Check(t, qt.Equals(ev.Resource.ID, "env-1"))
	qt.Check(t, qt.DeepEquals(ev.Attributes, map[string]any{
		eidas.AttrSlot:            "slot-1",
		eidas.AttrStateRef:        "job-d",
		eidas.AttrSignatureFormat: "XAdES",
		eidas.AttrReason:          "err:signing:envelopeCancelled",
	}))
}
