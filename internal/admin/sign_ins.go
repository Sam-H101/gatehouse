package admin

import (
	"context"
	"errors"
	"net/url"
	"time"

	"example.com/gatehouse/internal/core"
)

// This file is the contract of the sign-in of a person at the MCP server of a connector (ConnectorBrowser). internal/admin/connectors implements it. From then on
// every call of the connector's tools uses the account of that person at the server, whoever makes it.

// ConnectorCallback is the path below which people come back from an authorization server: ConnectorCallback + key, for a GET. Each issuer has a key of its
// own, which goes to ConnectorSignIns.Finish as it is. Otherwise one server could pass off the answer of another as its own.
const ConnectorCallback = "/auth/connector/"

// States of ConnectorSignIn.
const (
	SignInActive = "active"
	SignInEnded  = "ended" // calls fail until somebody signs in again
)

// Why a sign-in has ended.
const (
	SignInRefused       = "refused"        // the server does not renew it any more: somebody took it back there, or it was not used for long
	SignInClientRefused = "client_refused" // the server does not know this Gatehouse any more
	SignInRestored      = "restored"       // the installation was restored from a backup, and what was in there can be out of date
	SignInExpired       = "expired"        // its end was known from the start: the server gave nothing to renew it with
)

// ConnectorSignIn says who has signed in at the server of a connector. Whoever may only use the tools does not see it.
type ConnectorSignIn struct {
	State       string    `json:"state"`
	Issuer      string    `json:"issuer"` // the server that signed the person in
	Scopes      []string  `json:"scopes"` // the rights that the server gave. When it did not say, those that were asked for
	Asked       []string  `json:"asked"`
	SignedInBy  *Ref      `json:"signed_in_by,omitzero"` // missing when the account at Gatehouse was deleted
	SignedInAt  time.Time `json:"signed_in_at"`
	RefreshedAt time.Time `json:"refreshed_at"`
	EndsAt      time.Time `json:"ends_at,omitzero"` // when nothing can renew it after that. Zero: no end is known
	// Renewable: the server gave something to renew the access with. Otherwise it lasts until EndsAt, and without that until the server refuses it.
	Renewable   bool   `json:"renewable"`
	EndedReason string `json:"ended_reason,omitzero"`

	EndedAt time.Time `json:"-"`
	// PersonDisabled: whoever signed in may not use Gatehouse any more. Their account at the server is still in use here.
	PersonDisabled bool `json:"-"`
}

// SignInOffer is what a server says about signing in at it, for a person who is about to do so. Texts in it come from that server. They are cleaned, and no more.
type SignInOffer struct {
	Ticket    string // names the offer in a SignInChoice. It counts in this browser session, until Begin has worked or until ExpiresAt
	ExpiresAt time.Time
	Project   Ref // its administrators decide which tools there are, and so what is done with the account

	// The three hosts that a person has to know, with their ports when these are unusual.
	Receives string // gets the access with every call: the host of the connector
	SignsIn  string // where the browser goes, and where the person signs in
	Renews   string // gives the access out and renews it
	// Also are the other hosts that hear from Gatehouse: where it registers itself, and where it ends the access. The last one gets the access and the client secret for
	// that. Most servers have none.
	Also []string
	// MustType: all these are not one site, so the owners of one of them could be after the access to another. SignInChoice.Host has to be Receives then.
	MustType bool

	Issuer   string
	Resource string // what the server calls itself, when that is wider than the address of the connector

	Rights []OfferedRight // empty: the server names none
	Others []string       // rights that were asked for the last time and are not among Rights
	// Lasting: the right to stay signed in ("offline_access") is asked for as well, without a choice.
	Lasting bool

	// Registers: Gatehouse can register itself at the server when no client ID is entered. Otherwise SignInChoice.ClientID is needed.
	Registers bool
	ClientID  string // that somebody entered for the last sign-in, when it can be used again
	HasSecret bool   // a secret belongs to that one: SignInChoice.KeepSecret
	Redirect  string // the address that the owners of the server need to make a client ID
}

// OfferedRight is a word of the server, such as "library:read".
type OfferedRight struct {
	Name   string
	Ticked bool // proposed: as for the last sign-in, and all of them for the first one
}

// SignInChoice is what the person decided.
type SignInChoice struct {
	Ticket string
	Host   string   // typed by the person, see SignInOffer.MustType
	Rights []string // of SignInOffer.Rights
	Others string   // more of them, with blanks between them

	ClientID     string // empty: Gatehouse registers itself
	ClientSecret *Secret
	KeepSecret   bool // use the one that belongs to SignInOffer.ClientID
}

// SignedIn is what came of a sign-in.
type SignedIn struct {
	Rights  []string  // that the server gave
	Said    bool      // the server named them. Otherwise it gave what was asked for, or did not say what it gave
	Missing []string  // that were asked for and not given
	EndsAt  time.Time // see ConnectorSignIn, as for Renewable
	// Renewable: false is for a server that gave nothing to renew the access with.
	Renewable bool
}

// SignedOut says what became of the access at the server. Here it is forgotten in any case.
type SignedOut struct {
	Access string `json:"access"`
	Host   string `json:"host,omitzero"` // where the person can end the access in their account, unless it is AccessEnded
}

// Values of SignedOut.Access.
const (
	AccessEnded       = "ended"       // the server says so
	AccessUnconfirmed = "unconfirmed" // the server did not confirm it, or not yet
	AccessStays       = "stays"       // the server has no way to end it from here
)

var (
	// ErrLookAgain is in the errors of Offer, Begin and Finish when what was begun does not count any more: it is too old or was used, it belongs to another browser
	// session, or somebody has changed the connector since. The way out is Look.
	ErrLookAgain = errors.New("the sign-in has to begin again")
	// ErrSignInDeclined is in the error of Finish when the person, or the server for them, has said no. Nothing went wrong.
	ErrSignInDeclined = errors.New("the access was declined")
	// ErrNotRegistered is in the error of Begin when the server did not register Gatehouse, so that only a client ID of its owners helps.
	ErrNotRegistered = errors.New("the server did not register Gatehouse")
)

// ConnectorSignIns lets a person sign in with a browser at the MCP server of a connector. All but SignOut are for a person in a browser session of Gatehouse, and
// Forbidden for every token: a program cannot read what the pages show.
//
// All of them need admin:tools for the connector. Look and Begin need a fresh sign-in at Gatehouse as well. Finish does not: that Begin was fresh, minutes ago
// and in the same session, is sealed with what it left behind.
//
// A connector that has another way to sign in keeps it, and goes on working, until Finish has worked. Then it is a ConnectorBrowser, and the credential that was
// stored for it is forgotten.
type ConnectorSignIns interface {
	// Look asks the server how a person signs in there. It sends requests for descriptions only, and takes the places of TestConnector. It is a Conflict for a
	// ConnectorAPI.
	Look(ctx context.Context, p *core.Principal, slug string) (*SignInOffer, error)
	// Offer returns what Look has found, to show it again. It asks nobody, and needs no fresh sign-in.
	Offer(ctx context.Context, p *core.Principal, slug, ticket string) (*SignInOffer, error)
	// Begin returns the address where the browser of the person has to go, by a link or a redirect that follows from their own click. It may register Gatehouse at the
	// server, and takes a place of TestConnector for that. What has to be entered in another way is Invalid with the field "host", "rights", "others", "client_id" or
	// "client_secret", and the ticket still counts. So it does when the server does not register Gatehouse: that is Invalid with "client_id" as well.
	Begin(ctx context.Context, p *core.Principal, slug string, c SignInChoice) (address string, err error)
	// Finish takes the query with which the person came back to ConnectorCallback + key. The slug is there for errors as well, unless nothing is known about the
	// attempt or the person does not see the connector. No text in an error comes from the query.
	Finish(ctx context.Context, p *core.Principal, key string, query url.Values) (slug string, done *SignedIn, err error)
	// SignOut forgets the sign-in, and has the server end the access. It is NotFound when nobody is signed in.
	SignOut(ctx context.Context, p *core.Principal, slug string) (*SignedOut, error)
}
