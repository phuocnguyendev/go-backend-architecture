package http

import (
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
)

// Documentation-only response shapes.
//
// They restate, with concrete types, what the generic envelope produces at
// runtime, because `Data any` cannot be turned into a schema. See the comment
// in platform/httpx/docs.go for why this duplication is accepted and how it is
// kept honest.
//
// These are not used by any handler. If one ever is, that is the signal that
// the application-layer DTOs have stopped being the right response shape, and
// the right move then is a real mapping layer — not to start marshalling
// these.

// UserDetailResponse is the single-user envelope.
type UserDetailResponse struct {
	Data dto.UserDetail `json:"data"`
}

// UserListResponse is the paginated collection envelope.
type UserListResponse struct {
	Data []dto.UserListItem `json:"data"`
	Meta httpx.PageMeta     `json:"meta"`
}

// SearchResponse is the ranked-search envelope. It carries no meta block:
// search is offset-paged and has no cursor to hand back.
type SearchResponse struct {
	Data []dto.SearchResult `json:"data"`
}

// AuthResponse is the login and refresh envelope.
type AuthResponse struct {
	Data dto.AuthResult `json:"data"`
}
