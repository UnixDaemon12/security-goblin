package main

import (
	"context"
	"errors"

	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// auditWriter is the store's audit log.
type auditWriter interface {
	Audit(ctx context.Context, e store.AuditEntry) error
}

// errNotChanged wraps the failure of a policy change that left the stored
// setting as it was (the setting and its audit row commit together).
type errNotChanged struct{ err error }

func (e errNotChanged) Error() string {
	return "nothing was changed: " + e.err.Error()
}
func (e errNotChanged) Unwrap() error { return e.err }

// errMaybeChanged wraps a policy change whose commit outcome is unknown
// (store.ErrUncertain): the setting and its audit row were saved together
// or not at all, but which is not known. check is the command that shows
// the stored value.
type errMaybeChanged struct {
	err   error
	check string
}

func (e errMaybeChanged) Error() string {
	return "the change may or may not have been saved; check with " + e.check + " (" + e.err.Error() + ")"
}
func (e errMaybeChanged) Unwrap() error { return e.err }

// auditedChange makes an offline or start-up policy change that is never
// left unaudited: set is a store method that saves the setting and the
// audit row it is given in one transaction (store.SQLite.Set*Audited), so
// both are stored or neither is; an audit failure changes nothing. When it
// fails, a row with detail+",result=fail" records the attempt (best
// effort: when the audit log itself is failing, the command's error is the
// only record), and the error is returned as errNotChanged. When the
// commit outcome is unknown (store.ErrUncertain) the row ends in
// ",result=uncertain" instead and the error is errMaybeChanged, naming
// check, the command that shows what is stored.
func auditedChange(ctx context.Context, st auditWriter, action, detail, check string, set func(e store.AuditEntry) error) error {
	e := store.AuditEntry{Actor: "system", Action: action, Target: "storage", Detail: detail}
	err := set(e)
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrUncertain) {
		e.Detail = detail + ",result=uncertain"
		_ = st.Audit(ctx, e)
		return errMaybeChanged{err, check}
	}
	e.Detail = detail + ",result=fail"
	_ = st.Audit(ctx, e)
	return errNotChanged{err}
}
