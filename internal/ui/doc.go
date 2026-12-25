// Package ui is the frame and the components of the web interface: pages that the server renders with templ, one style sheet, one small
// script, and htmx for parts of pages. It decides nothing about permissions; internal/admin does.
//
// # A screen
//
// The packages below this one hold the screens. Each has a type with the services it needs, a Menu, and Routes for internal/app:
//
//	func (s *Screens) Routes(handle func(pattern string, h http.Handler)) {
//		handle("GET /agents", s.ui.Handle(s.agents))
//		handle("GET /new/agent", s.ui.Handle(s.newAgent))
//		handle("POST /new/agent", s.ui.Handle(s.createAgent))
//	}
//
//	func (s *Screens) agents(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
//		q := ui.Listing(r)
//		page, err := s.people.Agents(r.Context(), p, q)
//		if err != nil {
//			return err
//		}
//		return s.ui.Show(w, r, ui.View{Title: "Agents", Body: agentsPage(r, q, page)})
//	}
//
//	func (s *Screens) createAgent(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
//		var in agentForm
//		err := ui.Decode(r, &in)
//		if err == nil {
//			_, err = s.people.CreateAgent(r.Context(), p, in.edit())
//		}
//		if err != nil {
//			return s.ui.Retry(w, r, err, newAgentView(in)) // the form again, with what is wrong
//		}
//		return s.ui.Done(w, r, ui.AgentPath(in.Slug), "The agent "+in.Name+" was created.")
//	}
//
// The rules that keep this simple:
//
//   - Every handler goes through UI.Handle. It demands a session and the token of our forms, bounds the body, and turns errors into pages.
//   - A handler always answers with a whole page. List and Filter let htmx take the part that changed out of it, so the same address works
//     as a link, after a reload and without a script. The search of a PickField is the only exception.
//   - htmx reads and never changes anything. A change is an ordinary form with POST that ends in UI.Done, or in UI.Retry.
//   - An address that takes a form also answers GET with that form. After a sign-in the browser returns to it.
//   - A change that needs a recent sign-in is refused by admin.Guard, and UI.Handle then leads through the sign-in and back to the form, which our
//     script fills in again. internal/app puts authn.Sessions.RequireFresh around such a form, so that this seldom happens.
//   - Addresses of screens are in paths.go.
//   - Values of callers are shown with templ's escaping, names inside <bdi>, and JSON with JSON, which shows characters that hide.
//   - No style attributes, no script elements, no hx-on, hx-vals with js: or filters in hx-trigger: the policy of the browser blocks them,
//     and a test looks for them. Classes for a single screen do not exist: if a component is missing, add it here.
//
// Texts are short sentences in plain English. Buttons say what they do. A state is always written out, too, never only a colour.
//
// The package gallery shows every component. It is only for tests; test/browser takes pictures of it. A new screen gets a test there: Screens
// for the pictures, the contrast and the widths, Walk for the keyboard.
package ui
