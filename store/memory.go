package store

import (
	"context"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
)

// Memory is an in-memory Store for development/test (no DB). It is NOT durable —
// state is lost on restart — and exists so the service boots and the routes are
// testable without Postgres. Production uses the Postgres backend.
type Memory struct {
	mu      sync.Mutex
	jobs    map[string]*Job
	sigs    map[string]*Signature
	reports map[string]ReportInput
	locks   map[string]memLock
	ends    map[string]memEnd
}

// memLock is one in-memory chain lock: the owning slot, the job whose hold it is
// (empty until the job is saved) and its expiry.
type memLock struct {
	slot    string
	job     string
	expires time.Time
}

// memEnd is what a job carries beside its row: its end and its finishing claim.
type memEnd struct {
	ended   bool
	claim   string
	claimed time.Time // the claim runs until then
}

// finishingGrace is how much longer than a claim of the finishing the job's hold
// on its chain lasts: the time for another read to take the finishing over.
const finishingGrace = time.Minute

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		jobs:    make(map[string]*Job),
		sigs:    make(map[string]*Signature),
		reports: make(map[string]ReportInput),
		locks:   make(map[string]memLock),
		ends:    make(map[string]memEnd),
	}
}

// SaveJob stores the mapping, rejecting a duplicate job_id (mirrors the PK).
func (m *Memory) SaveJob(_ context.Context, in SaveJobInput) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.jobs[in.JobID]; ok {
		return ErrDuplicate
	}
	state := in.State
	if state == "" {
		state = "PREPARING"
	}
	now := time.Now().UTC()
	m.jobs[in.JobID] = &Job{
		JobID: in.JobID, EnvelopeID: in.EnvelopeID, SlotID: in.SlotID,
		Flow: in.Flow, SigFormat: in.SigFormat, State: state,
		CallerSub: in.CallerSub, LoginMethod: in.LoginMethod, LoA: in.LoA,
		CreatedAt: now, UpdatedAt: now,
	}
	if cur, ok := m.locks[in.EnvelopeID]; ok && in.SigFormat == "PAdES" && cur.slot == in.SlotID {
		cur.job = in.JobID
		m.locks[in.EnvelopeID] = cur
	}

	return nil
}

// ReconcileJob updates a job's state unless it is final, and answers the state
// that stands; ErrNotFound if absent.
func (m *Memory) ReconcileJob(_ context.Context, jobID, state string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	j, ok := m.jobs[jobID]
	if !ok {
		return "", ErrNotFound
	}
	if !Final(j.State) {
		j.State = state
		j.UpdatedAt = time.Now().UTC()
		if Final(state) {
			m.end(j)
		}
	}

	return j.State, nil
}

// end marks a job ended and frees its hold; the caller holds the mutex.
func (m *Memory) end(j *Job) {
	e := m.ends[j.JobID]
	e.ended = true
	m.ends[j.JobID] = e
	if cur, ok := m.locks[j.EnvelopeID]; ok && cur.job == j.JobID {
		delete(m.locks, j.EnvelopeID)
	}
}

// ended reports whether a job is over; the caller holds the mutex.
func (m *Memory) ended(j *Job) bool { return m.ends[j.JobID].ended || Final(j.State) }

// EndJob marks a job ended and frees its hold, or ErrNotFound.
func (m *Memory) EndJob(_ context.Context, jobID, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	j, ok := m.jobs[jobID]
	if !ok {
		return ErrNotFound
	}
	// Mirrors signing.end_job: with a reason the job has failed for it.
	if reason != "" && j.State != StateCompleted {
		j.State = StateFailed
		if j.EndReason == "" {
			j.EndReason = reason
		}
	}
	m.end(j)

	return nil
}

// ClaimFinishing claims a job's finishing unless it has ended or a claim runs.
func (m *Memory) ClaimFinishing(_ context.Context, jobID, claimID string, ttlSeconds int) (FinishClaim, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	j, ok := m.jobs[jobID]
	if !ok {
		return FinishClaim{}, ErrNotFound
	}
	e, now := m.ends[jobID], time.Now()
	if m.ended(j) {
		return FinishClaim{State: j.State, Ended: true}, nil
	}
	if e.claim != "" && e.claimed.After(now) {
		return FinishClaim{State: j.State}, nil
	}
	e.claim, e.claimed = claimID, now.Add(time.Duration(ttlSeconds)*time.Second)
	m.ends[jobID] = e
	held := e.claimed.Add(finishingGrace)
	if cur, ok := m.locks[j.EnvelopeID]; ok && cur.job == jobID && cur.expires.Before(held) {
		cur.expires = held
		m.locks[j.EnvelopeID] = cur
	}

	return FinishClaim{Claimed: true, State: j.State}, nil
}

// ReleaseFinishing drops the caller's own claim.
func (m *Memory) ReleaseFinishing(_ context.Context, jobID, claimID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if e, ok := m.ends[jobID]; ok && e.claim == claimID {
		e.claim = ""
		m.ends[jobID] = e
	}

	return nil
}

// GetJob returns a copy of the job, or ErrNotFound.
func (m *Memory) GetJob(_ context.Context, jobID string) (*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	j, ok := m.jobs[jobID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *j
	for _, sig := range m.sigs {
		if sig.JobID == jobID {
			cp.SignatureID, cp.SignedDocumentRef = sig.ID, sig.SignedDocumentRef
		}
	}

	return &cp, nil
}

// InsertSignature records a signature, completes its job and returns a fresh
// ULID; ErrDuplicate if the job has its record.
func (m *Memory) InsertSignature(_ context.Context, in SignatureInput) (string, error) {
	id := ulid.Make().String()
	presv := in.PreservationClass
	if presv == "" {
		presv = "none"
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, sig := range m.sigs {
		if sig.JobID == in.JobID {
			return "", ErrDuplicate
		}
	}
	m.sigs[id] = &Signature{
		ID: id, JobID: in.JobID, EnvelopeID: in.EnvelopeID, SlotID: in.SlotID,
		FlowUsed: in.FlowUsed, SigFormat: in.SigFormat, Level: in.Level,
		SignedDocumentRef: in.SignedDocumentRef, TimestampRef: in.TimestampRef,
		Validated: in.Validated, ValidationID: in.ValidationID, PreservationClass: presv,
		LoginMethod: in.LoginMethod, LoA: in.LoA,
	}
	if j, ok := m.jobs[in.JobID]; ok {
		j.State = StateCompleted
		j.UpdatedAt = time.Now().UTC()
		m.end(j)
		e := m.ends[in.JobID]
		e.claim = ""
		m.ends[in.JobID] = e
	}

	return id, nil
}

// GetSignature returns a copy of the signature record, or ErrNotFound.
func (m *Memory) GetSignature(_ context.Context, id string) (*Signature, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sigs[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *s

	return &cp, nil
}

// RecordValidation links a validation result onto a signature, or ErrNotFound.
func (m *Memory) RecordValidation(_ context.Context, signatureID, validationID string, validated bool, level string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sigs[signatureID]
	if !ok {
		return ErrNotFound
	}
	s.ValidationID = validationID
	s.Validated = validated
	if level != "" {
		s.Level = level
	}

	return nil
}

// StoreReport records a normalized result and returns a fresh ULID.
func (m *Memory) StoreReport(_ context.Context, in ReportInput) (string, error) {
	id := ulid.Make().String()
	m.mu.Lock()
	m.reports[id] = in
	m.mu.Unlock()

	return id, nil
}

// AcquireChainLock claims the chain's active-signer slot; another slot holding an
// unexpired lock is refused (acquired=false). The caller's own slot re-acquires,
// by the rules for a jobID in Store.
func (m *Memory) AcquireChainLock(_ context.Context, chainKey, holderSlot, _ string, ttlSeconds int, jobID string) (bool, error) {
	if ttlSeconds <= 0 {
		ttlSeconds = 300
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	for key, l := range m.locks {
		if l.expires.Before(now) {
			delete(m.locks, key)
		}
	}
	if j, ok := m.jobs[jobID]; ok && m.ended(j) {
		return false, nil
	}
	if cur, ok := m.locks[chainKey]; ok &&
		(cur.slot != holderSlot || (jobID != "" && cur.job != "" && cur.job != jobID)) {
		return false, nil
	}
	m.locks[chainKey] = memLock{slot: holderSlot, job: jobID, expires: now.Add(time.Duration(ttlSeconds) * time.Second)}

	return true, nil
}

// ReleaseChainLock drops the caller's own hold (no-op if another slot took it over).
func (m *Memory) ReleaseChainLock(_ context.Context, chainKey, holderSlot string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if cur, ok := m.locks[chainKey]; ok && cur.slot == holderSlot {
		delete(m.locks, chainKey)
	}

	return nil
}

// ChainLockStatus reports whether a chain holds an unexpired lock.
func (m *Memory) ChainLockStatus(_ context.Context, chainKey string) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if cur, ok := m.locks[chainKey]; ok && cur.expires.After(time.Now().UTC()) {
		return true, cur.slot, nil
	}

	return false, "", nil
}

// Ping always succeeds (in-memory).
func (m *Memory) Ping(_ context.Context) error { return nil }

// Close is a no-op.
func (m *Memory) Close() {}
