package httpx

import (
	"errors"
	"net/http"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
)

// ClientErrorStatus maps domain errors from client operations to HTTP status codes.
func ClientErrorStatus(err error) int {
	switch {
	case errors.Is(err, service.ErrInvalidIP),
		errors.Is(err, service.ErrInvalidTrafficCycle),
		errors.Is(err, service.ErrInvalidClientInput):
		return http.StatusBadRequest
	case errors.Is(err, service.ErrRegisterSecret):
		return http.StatusUnauthorized
	case errors.Is(err, database.ErrClientExpired),
		errors.Is(err, database.ErrClientSuspended),
		errors.Is(err, database.ErrQuotaExceeded):
		return http.StatusForbidden
	case errors.Is(err, database.ErrClientNotFound):
		return http.StatusNotFound
	case errors.Is(err, database.ErrDuplicateIPConflict):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

// WriteClientError writes a JSON error using ClientErrorStatus.
func WriteClientError(w http.ResponseWriter, err error) {
	WriteJSONError(w, ClientErrorStatus(err), err.Error())
}
