package kernel

import "time"

// DomainEvent is something that happened in the domain that other parts of the
// system may care about. Events are named in the past tense and carry the data
// a consumer needs, never a pointer to a live aggregate.
type DomainEvent interface {
	// EventName is the stable wire name, e.g. "identity.user.created". It is
	// part of the public contract: consumers match on it, so it must not change
	// once released.
	EventName() string
	// AggregateType is the aggregate that emitted the event, e.g. "user".
	AggregateType() string
	// AggregateID identifies the specific aggregate instance.
	AggregateID() ID
	// OccurredAt is when the state change happened, not when it was published.
	OccurredAt() time.Time
}

// BaseEvent provides the boilerplate every concrete event needs. Embed it:
//
//	type UserCreated struct {
//	    kernel.BaseEvent
//	    Email string `json:"email"`
//	}
type BaseEvent struct {
	Name       string    `json:"-"`
	AggType    string    `json:"-"`
	AggID      ID        `json:"-"`
	HappenedAt time.Time `json:"-"`
}

func NewBaseEvent(name, aggregateType string, id ID, at time.Time) BaseEvent {
	return BaseEvent{Name: name, AggType: aggregateType, AggID: id, HappenedAt: at}
}

func (e BaseEvent) EventName() string     { return e.Name }
func (e BaseEvent) AggregateType() string { return e.AggType }
func (e BaseEvent) AggregateID() ID       { return e.AggID }
func (e BaseEvent) OccurredAt() time.Time { return e.HappenedAt }

// EventRecorder is embedded in aggregate roots so they can record events as a
// side effect of behaviour. The aggregate records; the command handler drains
// and hands the events to the outbox inside the same transaction.
type EventRecorder struct {
	events []DomainEvent
}

// Record appends an event. Called from aggregate methods, never from outside.
func (r *EventRecorder) Record(e DomainEvent) {
	r.events = append(r.events, e)
}

// PullEvents returns the recorded events and clears the buffer, so an aggregate
// cannot publish the same event twice.
func (r *EventRecorder) PullEvents() []DomainEvent {
	if len(r.events) == 0 {
		return nil
	}
	out := r.events
	r.events = nil
	return out
}

// HasEvents reports whether anything is pending. Useful in tests.
func (r *EventRecorder) HasEvents() bool { return len(r.events) > 0 }
