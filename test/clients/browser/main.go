// Command browser is a person with a browser, for scripts/clients-check.sh. The clients start it with an address, as they would start the
// browser of the computer that they run on. It signs in, presses a button of the consent page, and follows the redirect to the client, which
// listens on a loopback address of the same container.
//
//	BROWSER_PERSON=alice@example.com BROWSER_PASSWORD=password [BROWSER_DECISION=allow] browser https://…
//
// SSL_CERT_FILE names the certificate authority to trust.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"example.com/gatehouse/test/clients/person"
)

func main() {
	say := func(format string, args ...any) { fmt.Fprintf(os.Stderr, "browser: "+format+"\n", args...) }
	if err := run(say); err != nil {
		say("%v", err)
		os.Exit(1)
	}
}

func run(say func(string, ...any)) error {
	if len(os.Args) != 2 {
		return errors.New("want one address")
	}
	who := person.Person{Name: os.Getenv("BROWSER_PERSON"), Password: os.Getenv("BROWSER_PASSWORD"), Decision: os.Getenv("BROWSER_DECISION")}
	if who.Name == "" || who.Password == "" {
		return errors.New("BROWSER_PERSON and BROWSER_PASSWORD are needed")
	}
	if who.Decision == "" {
		who.Decision = "allow"
	}
	tr := &http.Transport{TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	defer tr.CloseIdleConnections()
	b, err := person.New(who, tr, say)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return b.Visit(ctx, os.Args[1])
}
