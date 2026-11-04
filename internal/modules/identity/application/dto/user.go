// Package dto holds the read models returned by query handlers.
//
// A deliberate decision worth stating, because it is a trade rather than a
// free win: these structs carry json tags and are serialised directly by the
// HTTP layer. The alternative — a separate response struct in presentation,
// plus a mapper — buys the ability to change the API shape without touching
// the application layer, at the cost of a third mapping for every field.
//
// For a service with one API consumer that is not worth paying. If a second
// transport appears (gRPC, a different public shape), introduce the response
// structs then: the queries already return a type that is not the domain
// model, which is the part that would be expensive to retrofit.
package dto

import (
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// UserDetail is the single-user read model. Note what is absent: no password
// hash, no failed-login counter, no internal version. A read model returns
// what a caller may see, not whatever the table happens to hold.
type UserDetail struct {
	ID              kernel.ID  `json:"id"`
	Email           string     `json:"email"`
	FullName        string     `json:"full_name"`
	Status          string     `json:"status"`
	EmailVerified   bool       `json:"email_verified"`
	EmailVerifiedAt *time.Time `json:"email_verified_at,omitempty"`
	LastLoginAt     *time.Time `json:"last_login_at,omitempty"`
	Roles           []string   `json:"roles"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// UserListItem is the collection read model.
//
// It is deliberately narrower than UserDetail. A list endpoint that returns
// every field forces the database to read and the network to carry data no
// list view displays, and it is the difference between a projection the
// composite index can satisfy and one that must visit the heap for every row.
type UserListItem struct {
	ID        kernel.ID `json:"id"`
	Email     string    `json:"email"`
	FullName  string    `json:"full_name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// Cursor is the keyset position of this row, used to page forward. The read
// model knows how to describe its own position, so the handler does not have
// to know which columns the ORDER BY uses.
func (u UserListItem) Cursor() kernel.Cursor {
	return kernel.Cursor{CreatedAt: u.CreatedAt, ID: u.ID}
}

// SearchResult adds the relevance score to a list item.
//
// Score is exposed because a client sorting or thresholding results needs it,
// and because a search that returns nothing useful is far easier to debug when
// you can see what the engine thought of each row.
type SearchResult struct {
	UserListItem
	Score float64 `json:"score"`
}
