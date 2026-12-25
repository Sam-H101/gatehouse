// Package oauthbrowser tests in a real browser how a person allows an assistant to act for them. Everything that matters for this is the real
// thing: the authorization server, the sign-in at the test provider, the sessions, the administration and its screens, the headers. Only the
// assistant is played by the test, and the internet by servers of this process.
//
// It needs the services of scripts/test-env.sh up full.
package oauthbrowser
