package clients

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gmb-lib/go-authbyte/authclient"
)

// The calls that answer a document's bytes are streamed, because a buffered call
// holds at most 16 MiB of an answer and a document may be larger. signflow still
// needs the bytes whole (to send them on), so it reads them into memory under
// limits of its own.
const (
	// maxDocumentBytes is the most of a document signflow takes in. An uploaded
	// file is at most 25 MiB and an assembled container 32 MiB by default, both
	// limits are settings of the document service, and 64 MiB is the most the
	// signing provider accepts in a request by default: a longer document could
	// not be sent on to it.
	maxDocumentBytes int64 = 64 << 20

	// documentReadTimeout bounds a document read, its body included: a streamed
	// call has no time limit but its context's deadline.
	documentReadTimeout = 90 * time.Second

	// refusalReadLimit is how much of a refusal's body is read.
	refusalReadLimit = 64 << 10
)

// documentHeader asks for the bytes as stored (no content coding), so the
// declared Content-Length is the length of the body that follows.
func documentHeader() http.Header {
	return http.Header{"Accept-Encoding": {"identity"}}
}

// readDocument reads a streamed answer's document whole and closes it. A non-2xx
// status is an *HTTPError; a document over maxDocumentBytes, or one that does not
// have the length its answer declares, is an error. A shortened document is never
// returned.
func readDocument(service string, resp *authclient.StreamResponse) ([]byte, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// The status is the service's answer even when its words cannot be read.
		body, _ := authclient.ReadAtMost(resp, refusalReadLimit)

		return nil, &HTTPError{Service: service, StatusCode: resp.StatusCode, Body: string(body)}
	}

	data, err := authclient.ReadAtMost(resp, maxDocumentBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: read document: %w", service, err)
	}
	if v := resp.Header.Get("Content-Length"); v != "" {
		if declared, err := strconv.ParseInt(v, 10, 64); err != nil || declared != int64(len(data)) {
			return nil, fmt.Errorf("%s: read document: %d bytes read, %q declared", service, len(data), v)
		}
	}

	return data, nil
}
