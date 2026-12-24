# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.5.1

### Fixed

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
