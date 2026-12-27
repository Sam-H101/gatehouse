package bridge

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// Program is the name of the file that Install makes.
const Program = "gatehouse-bridge"

// Install copies this program into a directory. Images that know nothing of the bridge get it from there, through a volume. A container that runs the
// old file goes on with it, because the new one takes its place in one step.
func Install(dir string) (path string, err error) {
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer func() { _ = self.Close() }()
	to, err := os.CreateTemp(dir, "."+Program+"-*")
	if err != nil {
		return "", err
	}
	defer func() {
		_ = to.Close()
		if err != nil {
			_ = os.Remove(to.Name())
		}
	}()
	if _, err = io.Copy(to, self); err != nil {
		return "", err
	}
	if err = to.Chmod(0o755); err != nil { // the images that use it run as any user
		return "", err
	}
	if err = to.Close(); err != nil { // a file that is open for writing cannot be started
		return "", err
	}
	path = filepath.Join(dir, Program)
	return path, os.Rename(to.Name(), path)
}

// Healthcheck asks the bridge beside this process whether the program behind it works.
func Healthcheck(ctx context.Context, listen string, overTLS bool) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	scheme, client := "http", &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		// The certificate is for the name that others use. Nothing secret is sent, and the answer is one number.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see above
	}}
	if overTLS {
		scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+"/healthz", http.NoBody)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the program behind the bridge does not work (%s)", res.Status)
	}
	return nil
}
