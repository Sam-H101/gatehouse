package fence

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// abi is the version of Landlock that the fence needs. Version 4 can limit TCP connections, and only version 6 keeps a git that was taken over from
// sending signals to the datanode.
const abi = 6

// ErrKernel is in the error of Supported.
var ErrKernel = errors.New("the kernel cannot fence git in: it needs Landlock as in Linux 6.12 or newer, switched on and not refused by the container")

// Supported asks the kernel whether it can put up the fence.
func Supported() error {
	has, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return fmt.Errorf("%w (%w)", ErrKernel, errno)
	}
	if has < abi {
		return fmt.Errorf("%w (it has version %d of the interface, and %d is needed)", ErrKernel, has, abi)
	}
	return nil
}

const (
	see     = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	execute = see | unix.LANDLOCK_ACCESS_FS_EXECUTE
	change  = see | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE

	// everything that version 6 can refuse. Making links, pipes and devices is in it and allowed nowhere.
	everything = 1<<16 - 1
	// ofFiles are the rights that a rule for a single file can have.
	ofFiles = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
)

// netPort is struct landlock_net_port_attr, and ruleNetPort its kind of rule. golang.org/x/sys does not have them.
type netPort struct{ access, port uint64 }

const ruleNetPort = 2

// landlock leaves git its own programs and libraries, and one repository.
func (r Rules) landlock() error {
	if err := Supported(); err != nil {
		return err
	}
	attr := unix.LandlockRulesetAttr{
		Handled_access_fs: everything, Handled_access_net: unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP,
		Scoped: unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL,
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0) //nolint:gosec // this is the system call
	if errno != 0 {
		return errno
	}
	rules := int(fd)
	defer func() { _ = unix.Close(rules) }()

	repository := uint64(see)
	if r.Write {
		repository = change
	}
	type rule struct {
		path   string
		access uint64
		must   bool
	}
	all := []rule{
		{r.Git, execute, true},
		{r.ExecPath, execute, true},
		// The loader and the libraries, wherever this distribution has them.
		{"/lib", execute, false},
		{"/lib64", execute, false},
		{"/usr/lib", execute, false},
		{"/usr/lib64", execute, false},
		{"/usr/local/lib", execute, false},
		{"/etc/ld.so.cache", see, false},
		{"/usr/share/locale", see, false},
		{"/dev/null", see | unix.LANDLOCK_ACCESS_FS_WRITE_FILE, true},
		{"/dev/urandom", see, true}, // for the names of temporary files
		{r.Repository, repository, true},
	}
	if r.Pipe {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		all = append(all, rule{self, execute, true})
	}
	for _, one := range all {
		if err := allow(rules, one.path, one.access, one.must); err != nil {
			return fmt.Errorf("%s: %w", one.path, err)
		}
	}
	if r.Port != 0 {
		port := netPort{access: unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, port: uint64(r.Port)} //nolint:gosec // not negative
		if err := add(rules, ruleNetPort, unsafe.Pointer(&port)); err != nil {              //nolint:gosec // this is the system call
			return err
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

func allow(rules int, path string, access uint64, must bool) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		if must {
			return err
		}
		return nil
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		access &= ofFiles
	}
	p := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(fd)} //nolint:gosec // a descriptor
	return add(rules, unix.LANDLOCK_RULE_PATH_BENEATH, unsafe.Pointer(&p))          //nolint:gosec // this is the system call
}

func add(rules int, kind uintptr, attr unsafe.Pointer) error {
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rules), kind, uintptr(attr), 0, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
