package oauthas

import (
	"net/http"
	"time"
)

// Pages draws what a person sees. Everything in the values is plain text that comes from strangers or from administrators, so it has to
// be escaped, and invisible characters in it shown. The headers are already set and must stay: nothing here is cached, and ShowReturn has
// one that leads on.
type Pages interface {
	// ShowConsent asks the person. The form posts to Action, with Transaction in the field TransactionField, the form token of
	// httpx.CrossSite, and DecisionField with Allow or Deny. With httpx.AgainField instead of a decision, the question is asked once more.
	ShowConsent(w http.ResponseWriter, r *http.Request, c Consent)
	// ShowReturn is the answer to the form: the browser goes on to the assistant by itself, at once. The page has a link for the case that it does
	// not, which can happen when an app has to open.
	ShowReturn(w http.ResponseWriter, r *http.Request, b Return)
	// ShowBlocked says why this assistant cannot be used and what an administrator has to do. The status is 403.
	ShowBlocked(w http.ResponseWriter, r *http.Request, b Blocked)
	// ShowError shows a message that is safe to show. With the status 401 the person has to sign in, or to sign in again (httpx.SignInAgain),
	// and the page offers that.
	ShowError(w http.ResponseWriter, r *http.Request, status int, message string)
}

const (
	TransactionField = "transaction"
	DecisionField    = "decision"
	Allow            = "allow"
	Deny             = "deny"
)

// Consent is a request that waits for the person's decision.
type Consent struct {
	Client     string // the name that an administrator gave it
	ClientID   string
	ClientHost string // where the client's document is: the only proof of who made it. Empty for a client without a document
	// RedirectHost is where the answer goes. Anybody can use any name, so the two hosts matter more than Client. It is empty for an app
	// that opens addresses with a scheme of its own, RedirectScheme.
	RedirectHost   string
	RedirectScheme string
	// Local: the answer goes to a program on the person's own computer or to an app, and nothing proves to which one. The page has to warn: allow
	// it only if you have just started this yourself.
	Local bool

	Agent  string  // whose rights the assistant gets, cut by those of the person
	Person string  // who is signed in
	Scopes []Scope // what it asks for and can get
	// Before: the person has allowed this client something already, so the page is about what is new, or only makes sure that it was
	// them who started this.
	Before bool
	// Stays is how long the client can go on without asking again. Zero: only until its access token ends.
	Stays time.Duration
	// StaysNew: the person has not agreed to that yet. They may have allowed the same scopes for a short time only.
	StaysNew bool

	Action      string // where the form goes
	Transaction string // works once and in this session only
	Expires     time.Time
}

// Scope is one thing that a client asks for.
type Scope struct {
	Name string
	New  bool // the person has not allowed it yet
}

// Return is the way back to the client. To is one of its redirect addresses with the answer in it, so it is a secret.
type Return struct{ Client, To string }

// Blocked is a client that nobody can use at the moment.
type Blocked struct {
	Why        Why
	Client     string // its name, if an administrator gave it one, or what the client calls itself (SelfNamed)
	SelfNamed  bool   // nobody has checked the name
	ClientID   string // what the administrator needs
	ClientHost string // empty for a client without a document
	// Redirects are the addresses that a client which registered itself wants answers at. Its administrator should read them.
	Redirects []string
	Person    string
	// Noted: administrators find the client in their list of requests. Otherwise the person has to send them ClientID.
	Noted bool
}

// Why says what stands in the way.
type Why string

const (
	NotApproved   Why = "not_approved"   // an administrator has to approve the client and link it to an agent
	Refused       Why = "refused"        // an administrator has blocked it
	AgentDisabled Why = "agent_disabled" // the agent that it is linked to is disabled
)
