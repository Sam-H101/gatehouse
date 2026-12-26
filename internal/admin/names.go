package admin

import (
	"time"

	"example.com/gatehouse/internal/authz"
)

// Names say whom and what a change is about, as they were called when it was made. The audit log keeps them with the change: once a person or a role
// is gone, nobody could find out any more who had got what. Each of them can be missing.
type Names struct {
	Role    *Ref              `json:"role,omitzero"`
	Kind    authz.SubjectKind `json:"kind,omitzero"` // of Subject
	Subject *Ref              `json:"subject,omitzero"`
	Group   *Ref              `json:"group,omitzero"`
	Project *Ref              `json:"project,omitzero"`
	Agent   *Ref              `json:"agent,omitzero"`
	Client  *Ref              `json:"client,omitzero"`
	Token   *Ref              `json:"token,omitzero"`
	Until   time.Time         `json:"until,omitzero"`

	Workspace  *Ref `json:"workspace,omitzero"`
	Repository *Ref `json:"repository,omitzero"`
	Connector  *Ref `json:"connector,omitzero"`
	Collection *Ref `json:"collection,omitzero"`
	Item       *Ref `json:"item,omitzero"`
}
