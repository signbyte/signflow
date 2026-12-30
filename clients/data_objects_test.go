package clients

import (
	"context"
	"testing"

	"github.com/go-quicktest/qt"
)

// The mark of a file not signed by all is read from the document service's
// answer; an answer without it marks nothing.
func TestDataObjectsReadsTheNotSignedByAllMark(t *testing.T) {
	d := &fakeDoer{resp: okResp(`{"containerId":"c1","dataObjects":[` +
		`{"name":"a.pdf","contentHash":"h1"},{"name":"b.txt","contentHash":"h2","notSignedByAll":true}]}`)}

	objs, err := NewDocuments(d, "http://document", "aud").
		DataObjects(context.Background(), "doc-1", OnBehalf{Sub: "u1", Token: "tok"})

	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(objs, 2))
	qt.Check(t, qt.IsFalse(objs[0].NotSignedByAll))
	qt.Check(t, qt.IsTrue(objs[1].NotSignedByAll))
}
