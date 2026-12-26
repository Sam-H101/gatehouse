package code

import (
	"context"
	"fmt"
	"slices"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/code/db"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor/manifest"
	"example.com/gatehouse/internal/keys"
)

const (
	maintenance = "maintenance"

	maxSigned  = 500 // versions in one call
	together   = 100 // in one transaction
	maxRefused = 100 // after that many it stops: something bigger is wrong
)

// Signatures counts the versions that work, by the key that has signed them. Every key that is still known is there.
func (s *Service) Signatures(ctx context.Context, p *core.Principal) ([]admin.SignedWith, error) {
	if err := s.guard.May(p, core.AdminMaintenance, maintenance, core.NoProject); err != nil {
		return nil, err
	}
	rows, err := s.q.Signatures(ctx)
	if err != nil {
		return nil, fmt.Errorf("count signatures: %w", err)
	}
	active, _, err := s.o.Keys.Signer(keys.ManifestSigning)
	if err != nil {
		return nil, fmt.Errorf("the key that signs versions: %w", err)
	}
	count := map[string]int{active: 0}
	for id := range s.o.Keys.Verifiers(keys.ManifestSigning) {
		count[id] = 0
	}
	for _, r := range rows {
		count[r.SigningKey] = int(r.Versions)
	}
	out := make([]admin.SignedWith, 0, len(count))
	for id, n := range count {
		out = append(out, admin.SignedWith{Key: id, Active: id == active, Versions: n})
	}
	slices.SortFunc(out, func(a, b admin.SignedWith) int {
		if a.Active != b.Active {
			return map[bool]int{true: -1, false: 1}[a.Active]
		}
		return compareText(a.Key, b.Key)
	})
	return out, nil
}

func compareText(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// signedAnew is a version with the signature that it gets.
type signedAnew struct {
	id   uuid.UUID
	hash []byte
	sig  []byte
}

// SignAgain puts the signature of the active key on versions that have that of another one.
func (s *Service) SignAgain(ctx context.Context, p *core.Principal, key string) (*admin.SignedAgain, error) {
	active, signer, err := s.o.Keys.Signer(keys.ManifestSigning)
	if err != nil {
		return nil, fmt.Errorf("the key that signs versions: %w", err)
	}
	c := admin.Change{
		Event: codestore.RuleOf(codestore.SignAgain).Event, Action: core.AdminMaintenance, Resource: maintenance, Project: core.NoProject,
		Detail: struct {
			Key string `json:"key"`
			To  string `json:"to"`
		}{key[:min(len(key), 200)], active},
	}
	if err := s.may(ctx, p, c); err != nil {
		return nil, err
	}
	switch {
	case key == active:
		return nil, invalid("key", "this is the key that signs now")
	case s.o.Keys.Verifiers(keys.ManifestSigning)[key] == nil:
		return nil, invalid("key", "there is no such key, or it is gone, so nobody can check its signatures. Those versions have to be published anew")
	}
	out := &admin.SignedAgain{Refused: []admin.VersionRef{}}
	var after uuid.UUID
	asked, more := s.o.Runner == nil, true
	for more && out.Signed < maxSigned && len(out.Refused) < maxRefused {
		var batch []signedAnew
		refused := 0
		for more && len(batch) < together && len(out.Refused) < maxRefused {
			rows, err := s.q.SignedBy(ctx, db.SignedByParams{Key: key, After: after, MaxRows: atOnce})
			if err != nil {
				return nil, fmt.Errorf("read signed versions: %w", err)
			}
			more = len(rows) == atOnce
			for i := range rows {
				r := &rows[i]
				after = r.ID
				row := &codestore.Row{
					Identity: codestore.Identity{Collection: r.Collection, Item: r.Item, Kind: codestore.Kind(r.Kind), Number: int(r.Number)},
					Manifest: r.Manifest, ContentHash: r.ContentHash, Signature: r.Signature, SigningKey: r.SigningKey,
				}
				m, err := s.o.Opener.Open(ctx, row)
				if err == nil && !m.Is(r.Code) {
					err = s.o.Opener.Alarm(ctx, row, codestore.ErrOtherCode)
				}
				if err != nil {
					refused++
					out.Refused = append(out.Refused, admin.VersionRef{Collection: r.Collection, Item: r.Item, Number: int(r.Number)})
					continue
				}
				sig, err := manifest.Sign(signer, r.Manifest)
				if err != nil {
					return nil, fmt.Errorf("sign a version: %w", err)
				}
				if !asked && m.Kind == codestore.Tool && m.Runtime == codestore.Starlark {
					// Else every program would stop at once. One answer is enough: it is about the key.
					if asked, err = s.known(ctx, m, r, sig, active); err != nil {
						return nil, err
					}
				}
				batch = append(batch, signedAnew{r.ID, r.ContentHash, sig})
			}
		}
		if len(batch) == 0 && refused == 0 {
			break
		}
		signed, err := s.exchange(ctx, p, c, batch, key, active, refused)
		if err != nil {
			return nil, err
		}
		out.Signed += signed
	}
	rows, err := s.q.Signatures(ctx)
	if err != nil {
		return nil, fmt.Errorf("count signatures: %w", err)
	}
	for _, r := range rows {
		if r.SigningKey == key {
			out.Left = max(int(r.Versions)-len(out.Refused), 0)
		}
	}
	return out, nil
}

// known asks an executor whether it has the public key, with a version that it could run.
func (s *Service) known(ctx context.Context, m *codestore.Manifest, r *db.SignedByRow, sig []byte, key string) (asked bool, err error) {
	x, err := s.loaded(ctx, m, r.Code)
	if err != nil { // a revoked module says nothing about the key
		if core.Is(err, core.Conflict) {
			return false, nil
		}
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, checking)
	defer cancel()
	return true, s.o.Runner.Accepts(ctx, x.runs(), r.Manifest, sig, key)
}

// exchange stores the new signatures of some versions.
func (s *Service) exchange(ctx context.Context, p *core.Principal, c admin.Change, batch []signedAnew, from, to string, refused int) (signed int, err error) {
	err = s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		if err := s.still(ctx, q, p, c); err != nil {
			return nil, err
		}
		ids := make([]uuid.UUID, len(batch))
		for i, b := range batch {
			ids[i] = b.id
		}
		held, err := q.LockSigned(ctx, db.LockSignedParams{Ids: ids, Key: from})
		if err != nil {
			return nil, fmt.Errorf("lock versions: %w", err)
		}
		signed = 0
		for _, b := range batch {
			if !slices.Contains(held, b.id) {
				continue
			}
			n, err := q.SetSignature(ctx, db.SetSignatureParams{ID: b.id, Signature: b.sig, NewKey: to, ContentHash: b.hash})
			if err != nil {
				return nil, err
			}
			if n == 0 {
				continue
			}
			signed++
			if err := q.InsertHistory(ctx, db.InsertHistoryParams{VersionID: b.id, Step: string(codestore.SignAgain), UserID: &p.UserID, ContentHash: b.hash}); err != nil {
				return nil, err
			}
		}
		return map[string]any{"signed": signed, "refused": refused}, nil
	})
	return signed, err
}
