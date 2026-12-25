#!/bin/sh
# Builds the sample repositories: seed.sh <target> <empty work directory that the caller throws away>
# Names, dates and contents are fixed, so every build has the same commit ids and tests can name them. A change here changes the
# ids in main_test.go.
set -eu
root=$1
work=$2
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 LC_ALL=C TZ=UTC
umask 022

commit() { # person, day of January 2026, message
  GIT_AUTHOR_NAME="$1 Example" GIT_AUTHOR_EMAIL="$(echo "$1" | tr '[:upper:]' '[:lower:]')@example.com" GIT_AUTHOR_DATE="2026-01-$2T09:00:00Z"
  GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL GIT_COMMITTER_DATE=$GIT_AUTHOR_DATE
  export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_AUTHOR_DATE GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL GIT_COMMITTER_DATE
  git add -A
  git commit -q -m "$3"
}
start() { # name
  git init -q --template= -b main "$work/$1"
  cd "$work/$1"
}
finish() { # path below the target
  mkdir -p "$root/${1%/*}"
  git clone -q --template= --bare . "$root/$1"
  git --git-dir="$root/$1" config --remove-section remote.origin # it names the work directory
}

# Text, history by two people, an annotated tag and a second branch.
start handbook
mkdir docs
printf '# Handbook\n\nHow we work at Example.\n\n- [Getting help](docs/help.md)\n- [First week](docs/first-week.md)\n' >README.md
printf '# Getting help\n\nAsk in the help channel.\n' >docs/help.md
printf '# First week\n\n1. Collect your laptop.\n2. Meet your team.\n' >docs/first-week.md
commit Alice 05 'Add the handbook'
printf '\nOffice hours are from 9 to 5.\n' >>docs/help.md
commit Bob 06 'Add office hours'
git tag -a -m 'First edition' v1.0
printf '# First week\n\n1. Collect your laptop.\n2. Sign in to Gatehouse.\n3. Meet your team.\n' >docs/first-week.md
commit Alice 12 'Mention Gatehouse in the first week'
git switch -q -c draft/holidays
printf '# Holidays\n\nTell your team two weeks ahead.\n' >docs/holidays.md
commit Bob 13 'Draft the holiday rules'
git switch -q main
finish public/handbook.git

# Code to search in, a binary file, and a directory with a space in its name.
start tickets
mkdir -p cmd/tickets internal/store assets 'docs/release notes'
printf 'module example.com/tickets\n\ngo 1.27\n' >go.mod
cat >cmd/tickets/main.go <<'GO'
package main

import (
	"fmt"

	"example.com/tickets/internal/store"
)

func main() {
	s := store.New()
	id := s.Add("Printer on fire")
	fmt.Println(s.Get(id))
}
GO
cat >internal/store/store.go <<'GO'
// Package store keeps tickets in memory.
package store

import "sync"

// Store is safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	tickets []string
}

func New() *Store { return &Store{} }

// Add stores a ticket and returns its number.
func (s *Store) Add(title string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tickets = append(s.tickets, title)
	return len(s.tickets) - 1
}

func (s *Store) Get(id int) string {
	return s.tickets[id]
}
GO
printf '\211PNG\r\n\032\n\000\000\000\rIHDR' >assets/logo.png
printf 'First release.\n' >'docs/release notes/1.0.md'
commit Alice 07 'Add the ticket store'
awk '/return s.tickets\[id\]/ { print "\ts.mu.Lock()"; print "\tdefer s.mu.Unlock()" } { print }' internal/store/store.go >"$work/store.go"
cat "$work/store.go" >internal/store/store.go
commit Bob 08 'Lock the store while reading'
git tag v1.0.0
finish public/tickets.git

start payroll
printf '# Payroll\n\nOnly for the payroll team.\n' >README.md
printf 'month,runs\n2026-01,2\n' >runs.csv
commit Carol 09 'Add the payroll notes'
finish private/payroll.git
