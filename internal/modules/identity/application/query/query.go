// Package query holds the read-side use cases.
//
// Queries are structurally different from commands, and that difference IS the
// CQRS Lite split:
//
//	                command                     query
//	input           CreateUserCommand           ListUsersQuery
//	path            aggregate -> repository     read store -> SQL projection
//	transaction     yes, handler-owned          none
//	returns         minimal confirmation        a DTO shaped for the response
//	invariants      enforced by the domain      not applicable; nothing changes
//
// A query handler never loads an aggregate. Hydrating twenty User objects —
// each with value objects and role assignments — to render five columns is
// pure waste, and it couples the list endpoint to every future change in the
// write model.
//
// What queries still share with commands: the same error translation, the same
// logging, the same authorization. Only the data path differs.
package query

// SortableFields maps the sort key a client may send to the SQL expression it
// resolves to. The HTTP layer converts it to its own allowlist type; it is
// declared here as a plain map so that the application layer does not import
// anything transport-specific.
//
// The indirection is a security control. A sort column cannot be a bound
// parameter — you cannot write `ORDER BY $1` — so the only safe design is for
// the column to come from a constant the server controls. User input selects a
// key; it never supplies a column.
//
// Only created_at is offered, and that is a considered limit rather than an
// omission. Keyset pagination needs the sort key inside the cursor, and a
// cursor carrying (created_at, id) can only resume a scan ordered by those
// columns. Offering `sort=email` would mean either a second cursor shape or a
// silent fall back to OFFSET — and a list endpoint whose pagination semantics
// change with a query parameter is a trap. Ranked search is a separate method
// for the same reason.
var SortableFields = map[string]string{
	"created_at": "u.created_at",
}

// DefaultSort is newest-first, which is what every administrative list wants
// by default.
const DefaultSort = "-created_at"

// MaxSearchOffset caps how deep a ranked search may page.
//
// Deep paging through relevance-ordered results is not a real user behaviour —
// nobody looks at result 900 — but it is a cheap way to make the database do
// expensive work, since OFFSET 900 still computes and discards 900 rows.
const MaxSearchOffset = 1000
