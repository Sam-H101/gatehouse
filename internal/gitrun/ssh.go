package gitrun

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/gitrun/fence"
	"example.com/gatehouse/internal/httpx"
)

var (
	errHostKey    = errors.New("the host key is not one of those that are registered")
	errKeyRefused = errors.New("the sign-in was refused")
)

// overSSH speaks SSH in this process. git gets one end of a socket pair instead of a network: there is no ssh program, no agent, no file with a key and no
// file with known hosts, and git makes no socket.
func (p *place) overSSH(ctx context.Context, most int64) (*relay, error) {
	conf, err := p.sshConfig()
	if err != nil {
		return nil, err
	}
	guard, err := p.guard()
	if err != nil {
		return nil, err
	}
	path := p.url.Path
	if strings.HasPrefix(path, "/~") {
		path = path[1:] // a home directory at the host, as git means it
	}
	if strings.ContainsAny(path, "'\\!\x00\r\n") { // it goes through the shell of the other side
		return nil, wrong("url", "the path of the repository has a character that ssh addresses cannot have")
	}
	r := &relay{
		most: most, url: "ssh://git/r", // the host becomes the first argument of the program that stands in for ssh, see cmd/gatehouse-worker/git.go
		env: []string{"GIT_ALLOW_PROTOCOL=ssh", "GIT_SSH_VARIANT=simple", fence.PipeEnv + "=1"},
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	r.pipe = func() (*os.File, error) {
		theirs, ours, err := socketPair()
		if err != nil {
			return nil, err
		}
		wg.Go(func() {
			defer func() { _ = ours.Close() }()
			if err := p.session(ctx, r, ours, guard, conf, path); err != nil && !errors.Is(err, errGone) && ctx.Err() == nil {
				r.refuse(upstream(err))
			}
		})
		return theirs, nil
	}
	r.stop = func() { cancel(); wg.Wait() }
	return r, nil
}

func (p *place) sshConfig() (*ssh.ClientConfig, error) {
	key, err := ssh.ParsePrivateKey([]byte(p.Key))
	if _, locked := errors.AsType[*ssh.PassphraseMissingError](err); locked {
		return nil, wrong("credential", "the private key has a passphrase: make one without, for this repository only")
	}
	if err != nil { // its text could quote the key
		return nil, wrong("credential", "an ssh repository needs a private key in PEM or OpenSSH form")
	}
	var known [][]byte
	var kinds []string
	for rest := []byte(p.HostKey); len(strings.TrimSpace(string(rest))) > 0; {
		var k ssh.PublicKey
		if k, _, _, rest, err = ssh.ParseAuthorizedKey(rest); err != nil {
			return nil, wrong("host_key", "the host key has to look like \"ssh-ed25519 AAAA...\", as ssh-keyscan prints it behind the name of the host")
		}
		known = append(known, k.Marshal())
		if k.Type() == ssh.KeyAlgoRSA {
			kinds = append(kinds, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256) // the old signature with SHA-1 is refused
		} else {
			kinds = append(kinds, k.Type())
		}
	}
	if len(known) == 0 {
		return nil, wrong("host_key", "an ssh repository needs the key of its host, so that nobody can pretend to be it")
	}
	name := p.Username
	if p.url.User != nil {
		name = p.url.User.Username()
	}
	if name == "" {
		name = "git"
	}
	return &ssh.ClientConfig{
		User: name, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyAlgorithms: kinds,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if !slices.ContainsFunc(known, func(b []byte) bool { return subtle.ConstantTimeCompare(b, k.Marshal()) == 1 }) {
				return errHostKey
			}
			return nil
		},
	}, nil
}

// socketPair makes a connection between this process and git.
func socketPair() (theirs *os.File, ours *net.UnixConn, err error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	theirs = os.NewFile(uintptr(fds[0]), "git")
	f := os.NewFile(uintptr(fds[1]), "relay")
	defer func() { _ = f.Close() }()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, nil, errors.Join(err, theirs.Close())
	}
	return theirs, c.(*net.UnixConn), nil //nolint:errcheck,forcetypeassert // of an AF_UNIX socket
}

func (p *place) session(ctx context.Context, r *relay, git *net.UnixConn, guard *httpx.Guard, conf *ssh.ClientConfig, path string) error {
	port := p.url.Port()
	if port == "" {
		port = "22"
	}
	conn, err := guard.Dialer(10*time.Second).DialContext(ctx, "tcp", net.JoinHostPort(p.url.Hostname(), port))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _, _ = conn.Close(), git.Close() })()
	awake := &alive{Conn: conn}
	_ = conn.SetWriteDeadline(time.Now().Add(20 * time.Second)) // for the greeting
	awake.within = 20 * time.Second
	sc, channels, requests, err := ssh.NewClientConn(awake, p.url.Host, conf)
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			return errors.Join(errKeyRefused, err)
		}
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	awake.set(idleTime)
	client := ssh.NewClient(sc, channels, requests)
	defer func() { _ = client.Close() }()
	s, err := client.NewSession()
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	_ = s.Setenv("GIT_PROTOCOL", "version=2") // many hosts refuse it, and then the older protocol is spoken
	s.Stdin = git
	said := &head{max: 2 << 10}
	s.Stderr = said
	out, err := s.StdoutPipe()
	if err != nil {
		return err
	}
	if err := s.Start("git-upload-pack '" + path + "'"); err != nil {
		return err
	}
	before := r.got.Load()
	if err := r.copy(git, out); err != nil {
		return err
	}
	if r.got.Load() == before { // it said nothing at all: git would call that a broken connection
		return core.Errorf(core.Upstream, "the Git host does not know the repository, or hides it from this key").Because(errors.New(oneLine(said.String())))
	}
	return nil
}

// alive ends a connection on which nothing has come for a while. A Git host that counts objects says every few seconds that it still does.
type alive struct {
	net.Conn
	mu     sync.Mutex
	within time.Duration
}

func (c *alive) set(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.within = d
	_ = c.SetReadDeadline(time.Now().Add(d)) // for a read that waits already
}

func (c *alive) Read(p []byte) (int, error) {
	c.mu.Lock()
	_ = c.SetReadDeadline(time.Now().Add(c.within))
	c.mu.Unlock()
	return c.Conn.Read(p)
}
