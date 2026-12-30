# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.7.0

**Deploy the document service of the same change first:** it marks the files this release asks about. On an older one
nothing is marked and signing goes on as before. Nothing to set.

### Changed

- **A container with a file that not every signature covers is signed only once the signer has confirmed the file.**
  `POST /api/v1/signings` takes `confirmedFiles` (at most 1000 names of at most 1024 characters). A marked file that is
  not in it, by its exact name: `409 err:signing:filesNotSignedByAll`, and nothing is begun at the signing provider.
  The answer carries no file names. **A caller that does not send the field can no longer sign such a container.** One
  uploaded before the document service marked files has to be uploaded again to be signed.
- **The answer of a begun signing lists the confirmed files** as `confirmedFiles`; left out when nothing was marked.
- **The evidence records the consent:** `signing.consent` with the person, the envelope, the slot and the hash of the
  document signed, at best effort.
- **A container in which a signed file was changed after signing is not signed:** the document service's
  `422 err:document:changedAfterSigning` is relayed.

### Fixed

- **One request that goes away no longer costs the others their sign-in.** When the request that
  was fetching the authorization server's signing keys was cut off, the others could be answered `503` for up to 30
  seconds. The fetch now goes on without it, for 10 seconds at most.
- **A validation report that counts more or fewer signatures than it lists is no longer answered `PASSED`** but
  `INDETERMINATE`. Answers stored before are not worked out again. go-validation-answer v2.0.1.
- **Evidence kept on the disk survives a power cut:** each event is pressed to the disk before the service goes on, which
  takes a few milliseconds. go-eidas-audit v2.2.0.
- **The first answer to a token without a one-time value is no longer logged as a warning.** Those lines said
  `request error` for the normal start of a call; they are now at debug. An alert that counts them has to go.
- go-authbyte v0.58.0 (was v0.55.0).

## v0.6.0

**Deploy in this order: the database release of the same change, the envelope service, this service, the web
application.** On an older envelope service nothing is stored: every finished signature waits.

### Changed

- **A signature for a signing that is no longer open is not stored.** Right before it stores a signed PDF or container,
  the service claims the slot at the envelope service (`POST /api/v1/envelopes/{id}/slots/{slot}/finishing`, scope
  `envelopes:transition`, which it already holds). Cancelled, declined, run out of time or already signed: nothing is
  stored and the status answer is `FAILED` with `err:signing:envelopeCancelled`, `err:signing:envelopeDeclined`,
  `err:signing:envelopeExpired` or `err:signing:slotSigned`, on every later read too.
- **The evidence says so:** `signing.applied` with the outcome **failure**, the reason and the signing's job id
  (go-eidas-audit v2.1.0). A reader of the trail that takes every `signing.applied` for a signature on a document has to
  read the outcome. It is recorded at best effort: not when the answer to the job's end is lost, or the process dies
  right after it.
- **A count of successful signatures includes the discarded ones.** eparaksts-signer has recorded `signing.applied`
  with the outcome success for the same job before this service decides; join its `resource_id` with the `state_ref`
  of the failure to take them out.
- **A store that may have happened keeps the slot claimed.** The claim is given back only when the document service
  refuses the signature, not after a lost answer or a `5xx`. The price: while the storing keeps failing, each status
  read renews the claim and a cancel is refused. Still open: a signature that was stored without its answer arriving,
  no status read for five minutes and then a cancel; the next read answers that the signature was not added.
- **go-platform-kit v1.20.0.** The start waits up to 30 seconds for a file named by a `<NAME>_FILE` variable to exist
  and hold something; `SECRET_FILE_WAIT` changes the wait and `0` turns it off. A file that never comes still stops
  the start where it did, half a minute later.
  The image’s `health` command never waits.
- **With it, what go-platform-kit v1.19.0 brought:** the request log carries a request’s path without its query, and
  a referrer without its query and fragment; a request the server refuses before routing it is no longer written with
  its raw bytes. **Logs already written may still hold them:** look for `error when reading request headers` and
  `contents:`, remove those lines or restrict who reads them, and treat tokens and cookies found there as exposed.
  A dashboard or search that reads a query from the request log finds nothing.

## v0.5.1

### Changed

- **go-platform-kit v1.18.0.** In a logged address the values of `state`, `code`, `nonce`, `ticket`, tokens and other
  sign-in parameters read `[REDACTED]`; their names stay.
  A request's trace no longer carries the caller's address; the request log keeps it (`source.ip`).
- **`level` in a validation answer is the validator's own code** (`QESIG`, `QESEAL`, `ADESIG_QC`,
  `INDETERMINATE_QESIG`, ...), on each signature and at the top; it was a label (`QES`, `SEAL`, `AdES`).
  A caller that compares or shows it has to take the codes. Answers stored before keep their labels.
  go-validation-answer v2.0.0.
- **The validation evidence records the level found:** `signing.validation` carries `signature_level` with
  that code, and has no such attribute when the validator gave none. go-eidas-audit v2.0.0.
- **A failed signing says why.** The status answer in state `FAILED` carries `error: {code,
  providerMessage}`; `providerMessage` is there only for the trust service's refusal. A later poll asks the
  signing provider again and answers `err:signing:failed` once it cannot say.
- **A refused archive timestamp** reaches the caller as `422` with the signing provider's code and the trust
  service's message as `detail`.
- **Needs the signing provider and the document service of the same release:** the status answer's
  `documents[].error` and `documentHash`, and the `expectedHash` field of `/signed` and `/archived`. Without
  them a failed signing reads `err:signing:failed` and a replacement is not checked against the hash.
- **A conflict from the document service counts as a changed document only for `chainAdvanced` and
  `headMoved`.** Any other `409` now reaches the caller under its own code, where it read
  `err:document:chainAdvanced`.

### Fixed

- **Needs the database of the same release: apply it first.** signflow calls procedures and columns it adds.
- **Two status reads of one signing at once record one signature.** One call finishes the signing; another
  one meanwhile holds its long poll and answers the state (`READY`, then `COMPLETED`). A status read that
  was answered late no longer leads to a second record either. Every `COMPLETED` answer carries
  `signatureId` and `containerId`, also to a read that did not finish the signing.
- **A signature being stored is carried through when the service stops or the request is cancelled**, with
  four minutes to do it in. On a stop the service waits for requests in flight, up to
  `SERVER_SHUTDOWN_TIMEOUT` (30 seconds by default), and only then closes its store. A finishing longer
  than that ends with the process: a status read takes it up once its five-minute claim has run out, and
  a PDF stays held for the signer until a minute after that.
- **A PDF signing that has ended lets go of the document at once:** failed, refused, expired at the signing
  provider, refused for a changed document, cancelled or completed. Before, the next signer could be told for
  up to five minutes that somebody was signing.
- **A cancelled signing is not finished.** When the provider reports it ready later, the status answers
  `FAILED` with `err:signing:failed`.
- **An archive timestamp ends within the time its caller waits.** Reading and timestamping share one deadline,
  95 seconds, and the store has the 15 seconds left of 110. A second request for the same document while one is
  under way is refused with `409` `err:signing:inProgress`, where it added a second timestamp.
- **A service beneath that does not answer in time** is answered as `504` `err:upstream:unavailable`, where it
  was `500` `err:signing:internal`.
- **`envelopeId` may not contain `:`** when a signing is begun.
- **An archive timestamp added while others are signing loses no signature.** The result is stored only over
  the bytes that were timestamped; a document that changed meanwhile is timestamped again (three attempts at
  most), then `409` `err:document:chainAdvanced`. A signed PDF likewise replaces only the document it was
  signed on.
- **Documents larger than 16 MiB can be validated, signed and archive-timestamped.** Reading a document from the
  document service, or a signed or archive-timestamped document from the signing provider, failed with `500`
  `err:signing:internal` above 16 MiB, although uploads up to 25 MiB are accepted. An answer longer than 64 MiB, or
  shorter than its declared length, still fails so and is never cut. Validation and archive timestamps stay within the
  signing provider's own limit for one file (25 MiB by default). Each such read has 90 seconds, the body included
  (reading a document and fetching a signed one had 15). Nothing to configure; signflow holds the document in memory
  while it passes it on, a few times its size, so set its memory limit with that in mind.
- **A PDF to be signed, or a document to be archive-timestamped, of more than 24 MiB is refused before the provider is
  asked:** `413` `err:document:fileTooLarge`. What signing adds could take it over the document service's limit for one
  file, and the finished signature would then be refused.

### Changed

- **go-authbyte v0.55.0** (was v0.54.0) and **go-platform-kit v1.16.1** (was v1.16.0): the API takes only a token typed as
  an access token (`at+jwt`; authbyte types its own so since v0.3.0) and refuses any other with `401`. While the
  authorization server's keys cannot be fetched, a request is answered `503`, no longer `401`. A client error with no
  title of its own carries its status's name instead of "Internal server error".

## v0.5.0

### Changed

- **go-authbyte v0.50.0** (was v0.46.0): the proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only from a proxy the service trusts (`REVERSE_PROXY_TRUSTED_IPS`, judged on the connection's own peer). A deployment behind a TLS-ending proxy must list that proxy there, or bound calls are refused with `invalid_dpop_proof`. golang.org/x/net v0.65.0 and golang.org/x/crypto v0.62.0. Built with Go 1.27.5.
- **Azugo v0.53.2** (was v0.50.2), with go-platform-kit v1.16.0 and go-authbyte v0.54.0. Behind a proxy, forwarded
  values (`X-Forwarded-For`, `-Host`, `-Proto`) are taken from the nearest `REVERSE_PROXY_LIMIT` proxies only
  (default 1): a deployment with more than one proxy in front must set it, and `0` now means none (it meant no limit).
  A proxy listed by address in `REVERSE_PROXY_TRUSTED_IPS` stays trusted after the client's address is read.
- **The trace span of an outgoing call is named by its method alone** (`GET`, was `HTTP GET`): a filter or dashboard
  that names the old form needs the new one.
- A request line that carries a fragment (`/path#part`) is refused with `400` before any handler runs.

## v0.4.0

The service now builds with **Go 1.27.4** (`go.mod` and the image's `ARG GO_VERSION`) and runs on azugo v0.50.2,
with go-authbyte v0.46.0, go-eidas-audit v1.3.0, go-platform-kit v1.13.0 and go-validation-answer v1.1.5. **Rebuild
the image to pick it up.** Nothing about the configuration or the database changes.

### Changed

- **Request bodies are held to the framework's limit:** a request body above 4 MiB is refused with `413`. Every
  route of this service takes a small JSON body (identifiers, certificates, signature values), so no route needed a
  larger limit and none was set.

## v0.3.0

A security release that also lets the database connection string be read from a file. A token exchanged on a
caller's behalf is no longer reused for a different token of the same person, and **the service now builds with Go
1.27.3**. Nothing about the API or the database changes, and an existing configuration keeps working.

### Security

- **The authentication library (`go-authbyte`, from v0.31.1 on)** caches a token exchanged on a caller's behalf
  under the caller's own token, not under the person alone, and stops reusing it once that token has expired.
  Before, a person whose token was renewed with different claims (another organisation, a stronger sign-in) could
  have this service's onward calls carried for a few minutes by the token exchanged for the earlier one. Nothing to
  configure; one more exchange per renewed token.
- **Go 1.27.3** (was 1.27.2), in `go.mod` and as the image's default build toolchain (`ARG GO_VERSION` in the
  `Dockerfile`). Go 1.27.3 fixes GO-2026-6809 in `crypto/x509`, which code making TLS calls reaches. **Rebuild the
  image to pick the fix up.**

### Added

- **`SIGNING_STORE_DSN_FILE`.** The database connection string carries the role's password, so it can now be
  read from a file (for example one a secrets agent writes), as `SERVICE_CLIENT_SECRET` already can.
  `SIGNING_STORE_DSN`, when set, still wins, so an existing deployment changes nothing. If the file is named but
  missing or empty, the service refuses to start instead of falling back to the non-durable in-memory store.
- **The `legacyEid` signing flow:** the eID card in a reader, signed in the person's browser through the eParaksts
  provider's own plugin rather than Web eID. `POST /api/v1/signings` accepts `"flow":"legacyEid"` and treats it as
  `webEid`: the card's `signingCertificate` and `authCertificate` are required, and the answer carries the digests
  the card must sign. A person signed in with the matching `legacyEid` login may choose `legacyEid` or
  `cscEidPlugin`, never `webEid`; a Web eID login never gets `legacyEid` (`403 err:signing:bindingMismatch`). It
  needs the database's matching migration, and a signing service that offers the flow.

### Changed

- **Libraries updated:** azugo v0.40.2, go-authbyte v0.32.0, go-platform-kit v1.11.5, `fasthttp` v1.77.0, `go-jose`
  v4.1.6 and `valkey-go` v1.0.79, with the other dependencies at their current releases. Nothing about the API, the
  configuration or the database changes.

## v0.2.1

A security release. **The service now builds with Go 1.27.2**, and its libraries move to their Go
1.27.2 releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.2** (was 1.27.0), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.2 and `golang.org/x/net` v0.60.0 fix
  vulnerabilities that this service's code reaches under 1.27.0: `govulncheck` found nine it calls,
  GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6612, -6613 and -6617, in `net/http`,
  `crypto/tls`, `net/textproto` and `golang.org/x/net`. Under the new set it finds none. **Rebuild
  the image to pick the fixes up**; an image built before this change still carries them.
- **Libraries:** `go-authbyte` → v0.29.1 (from v0.23.1), `go-platform-kit` → v1.11.4,
  `go-eidas-audit` → v1.2.6, `go-validation-answer` → v1.1.3, azugo → v0.40.0, `fasthttp` → v1.75.0,
  plus 41 indirect modules with them. The go-authbyte releases in between add features this service
  does not use, with one visible change: when the authorization server refuses a token request, the
  error no longer repeats the server's answer, so a log line built from that error stops carrying it
  (the message is now `the token call responded <status>`). None of azugo v0.40.0's behaviour
  changes reaches this service: it sets no cookies, issues no redirects after a non-GET request,
  makes no outbound calls through azugo's HTTP client and implements no azugo cache.

### Notes

- CI's linter moved to golangci-lint v2.14.0. The earlier release cannot read Go 1.27.2's compiled
  standard library and stops before linting anything.
- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**; `govulncheck` reports **no
  vulnerabilities found**.

## v0.2.0

### Changed — starting a signing waits for the signing service up to 90 s

Starting a signing now waits up to **90 s** for the signing service to begin the job, the same ceiling
validation and archive-timestamping already have; it used to give up after the default 15 s. The provider
behind the signing service sometimes takes a minute to answer a request of a signing, and the signing
service then began the job after signflow had already reported a failure. Nothing to configure.

### Changed — each card login may also sign through CSC, reading the card the same way

A Web eID login now permits `cscEidPlugin` besides `webEid`, and an eID Scan login permits `cscEidScan`
besides `eidScan`: the CSC flow that reads the card the way the login did. Neither crosses over — a Web eID
login asking for `cscEidScan` (or an eID Scan login asking for `cscEidPlugin`) is refused like any other
flow its login does not permit (`403 err:signing:bindingMismatch`).

```http
POST /api/v1/signings        (a session that logged in with Web eID)
{ "flow": "cscEidPlugin", "documentId": "…", … }
```

### Changed — the CSC signing flow is two flows

`flow` on a new signing accepts `cscEidScan` (the eID card read by a phone) and `cscEidPlugin` (the card in
a reader, through the provider's browser extension) in place of `csc`, which is now refused as invalid. An
eParaksts Mobile login no longer permits either: the CSC flows authenticate with the eID card only.

```http
POST /api/v1/signings
{ "flow": "cscEidScan", "documentId": "…", … }
```

Needs the database migration that knows the two names (the platform database's 2026-09-28 entry).

## v0.1.1

### Fixed — a version tag points at the signed image digest again

Publishing a release re-pointed the version tag by rewrapping the image manifest into a new
manifest list, which gave the tag a **different digest from the one the signature covers** — so
verifying the signature on a version tag failed. The retag is now a plain pull, tag and push, which
keeps the digest and therefore keeps the signature valid. Separately, a release published right
after a merge could race the branch build; the job now waits for the image to be published before
tagging.

**A version tag published before this needs one release re-publish** to be re-pointed at the signed
digest. Verifying the rolling `:develop` or `:latest` tag was never affected.

### Changed — the metrics endpoint no longer offers OpenMetrics

A scraper that asked for the OpenMetrics format by sending `Accept: application/openmetrics-text`
used to be answered in it, with the `# EOF` terminator that format requires. This service now
answers in the Prometheus text format whatever the scraper asks for, and writes no `# EOF`:

```http
GET /metrics
Accept: application/openmetrics-text

200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
```

**The metric names, labels and values are unchanged**, so Prometheus — and anything else that
accepts the plain-text exposition format — needs nothing done. Two setups need a look: a scrape
configuration that *requires* the OpenMetrics content type, and a check that reads a missing
`# EOF` as a truncated scrape. Both need their expectation relaxed.

The endpoint itself is unchanged otherwise: still `/metrics` (or `METRICS_PATH`), still enabled by
default, and still answered only for trusted addresses (`METRICS_TRUSTED_IPS`, `127.0.0.1` by
default) — so if nothing scrapes this service, there is nothing to do. The change arrives from the
web framework this service is built on rather than from a change of its own, carried in with the
shared libraries below.

### Notes

- The shared libraries moved to their current releases — the auth client at v0.21.0 and the
  platform kit at v1.11.2 — which carried the web framework, the HTTP stack and the JOSE library up
  with them. No endpoint, field, error or setting of this service changed, and no configuration
  needs touching. The move also clears two published advisories in the cryptography library this
  service depends on; a third has no fix available yet and was already present before the move, and
  the vulnerability scanner reports nothing this service's own code can reach.

### Changed — the shared libraries move to their current releases

`go-platform-kit` v1.11.3, `go-authbyte` v0.23.1, `go-eidas-audit` v1.2.5 and
`go-validation-answer` v1.1.2. No endpoint, field, error or setting changes with them, nothing in
your configuration needs touching, and this service's own behaviour is unchanged — the validation
answer it produces has the same shape, and the frozen audit envelope is untouched. `go-authbyte`
crosses v0.23.0 on the way, which adds a way to tell a natural person's identity code from an
organisation's. The Postgres driver `pgx/v5` moves to v5.11.0 in the same pass.

## v0.1.0

Initial code.

The signing conductor as first released: turns a "sign this slot with this flow" request into
a completed, validated signature — decides how a slot is signed, drives the signing provider
through the multi-step signing dance, reconciles the result onto the document and the
envelope, owns the durable signature record, and owns the validation answer the portal shows
the user. AGPL-3.0-only.
