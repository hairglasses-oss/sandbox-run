// Package sandbox runs one untrusted command under several independent
// isolation mechanisms on stock Linux, without root.
//
// It is a teaching-size process sandbox on a shared kernel. It is not a
// virtual-machine boundary. See the repository README for the threat model
// and the limits of this approach.
//
// A program that uses this package must call MaybeRunInit first thing in
// main (and in TestMain), because the sandbox re-executes the current binary
// as the in-sandbox init process.
package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Mechanism names. They appear in profiles (required, disable) and in results.
const (
	MechUserNS      = "user_ns"
	MechMountNS     = "mount_ns"
	MechPIDNS       = "pid_ns"
	MechIPCNS       = "ipc_ns"
	MechUTSNS       = "uts_ns"
	MechNetNS       = "net_ns"
	MechPivotRoot   = "pivot_root"
	MechNoNewPrivs  = "no_new_privs"
	MechDropCaps    = "drop_caps"
	MechSeccomp     = "seccomp"
	MechRlimits     = "rlimits"
	MechCgroup      = "cgroup"
	MechOutputCap   = "output_cap"
	MechTimeoutKill = "timeout_kill"
)

// AllMechanisms lists every mechanism in report order.
var AllMechanisms = []string{
	MechUserNS, MechMountNS, MechPIDNS, MechIPCNS, MechUTSNS, MechNetNS,
	MechPivotRoot, MechNoNewPrivs, MechDropCaps, MechSeccomp, MechRlimits,
	MechCgroup, MechOutputCap, MechTimeoutKill,
}

// DefaultRequired is the set a profile must have ACTIVE when it does not list
// its own required mechanisms. cgroup is best effort, so it is not in it.
var DefaultRequired = []string{
	MechUserNS, MechMountNS, MechPIDNS, MechIPCNS, MechUTSNS, MechNetNS,
	MechPivotRoot, MechNoNewPrivs, MechDropCaps, MechSeccomp, MechRlimits,
	MechOutputCap, MechTimeoutKill,
}

// DefaultROBinds is the read-only root view used when a profile does not set ro_binds.
var DefaultROBinds = []string{"/usr", "/bin", "/sbin", "/lib", "/lib64"}

// Network modes.
const (
	NetNone         = "none"
	NetLoopbackOnly = "loopback-only"
)

// Seccomp policy names.
const (
	SeccompDefault = "default"
	SeccompNone    = "none"
)

// Bind is one extra read-only bind mount.
type Bind struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// Limits are the resource limits. A zero value means "use the default".
type Limits struct {
	CPUSeconds     uint64 `json:"cpu_seconds,omitempty"`
	MemoryBytes    uint64 `json:"memory_bytes,omitempty"`
	MaxProcesses   uint64 `json:"max_processes,omitempty"`
	MaxFileBytes   uint64 `json:"max_file_bytes,omitempty"`
	MaxOpenFiles   uint64 `json:"max_open_files,omitempty"`
	MaxOutputBytes int64  `json:"max_output_bytes,omitempty"`
	TmpBytes       uint64 `json:"tmp_bytes,omitempty"`
}

// EnvPolicy decides the environment of the sandboxed command. Nothing is
// inherited except the names in Allow.
type EnvPolicy struct {
	Allow []string          `json:"allow,omitempty"`
	Set   map[string]string `json:"set,omitempty"`
}

// Profile is the declarative description of one sandbox.
type Profile struct {
	Version      int       `json:"version"`
	Name         string    `json:"name,omitempty"`
	WorkDir      string    `json:"work_dir,omitempty"`
	ROBinds      []string  `json:"ro_binds"`
	ExtraROBinds []Bind    `json:"extra_ro_binds,omitempty"`
	Network      string    `json:"network,omitempty"`
	TimeoutMS    int64     `json:"timeout_ms,omitempty"`
	Limits       Limits    `json:"limits"`
	Env          EnvPolicy `json:"env"`
	Seccomp      string    `json:"seccomp,omitempty"`
	Required     []string  `json:"required,omitempty"`
	Optional     []string  `json:"optional,omitempty"`
	Disable      []string  `json:"disable,omitempty"`
}

// Default limit values.
const (
	defTimeoutMS      = 10000
	defCPUSeconds     = 10
	defMemoryBytes    = 512 << 20
	defMaxProcesses   = 64
	defMaxFileBytes   = 64 << 20
	defMaxOpenFiles   = 256
	defMaxOutputBytes = 1 << 20
	defTmpBytes       = 16 << 20
	maxTimeoutMS      = 3600 * 1000
)

var (
	envNameRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	reservedDs = []string{"/proc", "/dev", "/work", "/tmp"}
)

// ParseProfile decodes a JSON profile and rejects unknown fields.
//
// A key that appears twice in one object is an error, because encoding/json
// would silently keep the last one and a reader of the file would not know
// which. Keys are matched the way encoding/json matches them, which is
// case-insensitively ("Network" is "network"); two keys that differ only in
// case are therefore also duplicates, except inside env.set, whose names are
// environment variable names and are case-sensitive.
func ParseProfile(data []byte) (*Profile, error) {
	if err := checkDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var p Profile
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if dec.More() {
		return nil, errors.New("profile: trailing data after the JSON object")
	}
	return &p, nil
}

// LoadProfile reads and parses a profile file.
func LoadProfile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseProfile(data)
}

// DefaultProfile returns a profile with every default made explicit.
func DefaultProfile() *Profile {
	p := &Profile{Version: 1, Name: "default"}
	return p.WithDefaults()
}

// WithDefaults returns a copy with every unset field filled in.
func (p *Profile) WithDefaults() *Profile {
	q := *p
	if q.Version == 0 {
		q.Version = 1
	}
	if q.Network == "" {
		q.Network = NetNone
	}
	if q.TimeoutMS == 0 {
		q.TimeoutMS = defTimeoutMS
	}
	if q.Seccomp == "" {
		q.Seccomp = SeccompDefault
	}
	l := &q.Limits
	if l.CPUSeconds == 0 {
		l.CPUSeconds = defCPUSeconds
	}
	if l.MemoryBytes == 0 {
		l.MemoryBytes = defMemoryBytes
	}
	if l.MaxProcesses == 0 {
		l.MaxProcesses = defMaxProcesses
	}
	if l.MaxFileBytes == 0 {
		l.MaxFileBytes = defMaxFileBytes
	}
	if l.MaxOpenFiles == 0 {
		l.MaxOpenFiles = defMaxOpenFiles
	}
	if l.MaxOutputBytes == 0 {
		l.MaxOutputBytes = defMaxOutputBytes
	}
	if l.TmpBytes == 0 {
		l.TmpBytes = defTmpBytes
	}
	if q.ROBinds == nil {
		q.ROBinds = append([]string(nil), DefaultROBinds...)
	}
	if q.Name == "" {
		q.Name = "default"
	}
	q.Required = q.effectiveRequired()
	return &q
}

// effectiveRequired computes the mechanisms that must be ACTIVE: every
// default-required mechanism that is neither disabled nor listed as optional,
// plus everything named in required. A required list can only add to the
// default set; it can never remove from it (that is what "optional" is for).
// Names that are in conflict or unknown are kept so Validate can report them.
func (p *Profile) effectiveRequired() []string {
	disabled := p.disabledSet()
	optional := map[string]bool{}
	for _, m := range p.Optional {
		optional[m] = true
	}
	want := map[string]bool{}
	for _, m := range p.Required {
		want[m] = true
	}
	for _, m := range DefaultRequired {
		if !disabled[m] && !optional[m] {
			want[m] = true
		}
	}
	var out []string
	for _, m := range AllMechanisms {
		if want[m] {
			out = append(out, m)
			delete(want, m)
		}
	}
	extra := make([]string, 0, len(want))
	for m := range want {
		extra = append(extra, m)
	}
	sort.Strings(extra)
	return append(out, extra...)
}

func (p *Profile) disabledSet() map[string]bool {
	d := map[string]bool{}
	for _, m := range p.Disable {
		d[m] = true
	}
	if p.Seccomp == SeccompNone {
		d[MechSeccomp] = true
	}
	return d
}

// Validate checks a profile that already has its defaults.
func (p *Profile) Validate() error {
	if p.Version != 1 {
		return fmt.Errorf("profile: unsupported version %d", p.Version)
	}
	switch p.Network {
	case NetNone, NetLoopbackOnly:
	default:
		return fmt.Errorf("profile: network must be %q or %q, got %q", NetNone, NetLoopbackOnly, p.Network)
	}
	switch p.Seccomp {
	case SeccompDefault, SeccompNone:
	default:
		return fmt.Errorf("profile: seccomp must be %q or %q, got %q", SeccompDefault, SeccompNone, p.Seccomp)
	}
	if p.TimeoutMS < 1 || p.TimeoutMS > maxTimeoutMS {
		return fmt.Errorf("profile: timeout_ms must be between 1 and %d", maxTimeoutMS)
	}
	if p.Limits.MaxProcesses < 1 || p.Limits.MaxOpenFiles < 4 || p.Limits.MaxOutputBytes < 1 {
		return errors.New("profile: limits out of range")
	}
	if p.WorkDir == "" {
		return errors.New("profile: work_dir is required")
	}
	if !filepath.IsAbs(p.WorkDir) {
		return errors.New("profile: work_dir must be an absolute path")
	}
	if fi, err := os.Stat(p.WorkDir); err != nil || !fi.IsDir() {
		return fmt.Errorf("profile: work_dir %q is not a directory", p.WorkDir)
	}
	for _, b := range p.ROBinds {
		if !filepath.IsAbs(b) || filepath.Clean(b) != b || b == "/" {
			return fmt.Errorf("profile: ro_binds entry %q must be a clean absolute path other than /", b)
		}
		if err := checkDst(b); err != nil {
			return err
		}
	}
	for _, b := range p.ExtraROBinds {
		if !filepath.IsAbs(b.Src) || !filepath.IsAbs(b.Dst) || filepath.Clean(b.Dst) != b.Dst || b.Dst == "/" {
			return fmt.Errorf("profile: extra_ro_binds %q -> %q must be absolute paths", b.Src, b.Dst)
		}
		if err := checkDst(b.Dst); err != nil {
			return err
		}
		if _, err := os.Stat(b.Src); err != nil {
			return fmt.Errorf("profile: extra_ro_binds source: %w", err)
		}
	}
	for _, n := range p.Env.Allow {
		if !envNameRe.MatchString(n) {
			return fmt.Errorf("profile: env.allow name %q is not a valid variable name", n)
		}
	}
	for k := range p.Env.Set {
		if !envNameRe.MatchString(k) {
			return fmt.Errorf("profile: env.set name %q is not a valid variable name", k)
		}
	}
	known := map[string]bool{}
	for _, m := range AllMechanisms {
		known[m] = true
	}
	for _, m := range p.Disable {
		if !known[m] {
			return fmt.Errorf("profile: unknown mechanism %q in disable", m)
		}
		if m == MechOutputCap || m == MechTimeoutKill {
			return fmt.Errorf("profile: mechanism %q is always on and cannot be disabled", m)
		}
	}
	disabled := p.disabledSet()
	optional := map[string]bool{}
	for _, m := range p.Optional {
		if !known[m] {
			return fmt.Errorf("profile: unknown mechanism %q in optional", m)
		}
		if m == MechOutputCap || m == MechTimeoutKill {
			return fmt.Errorf("profile: mechanism %q is always on and cannot be optional", m)
		}
		optional[m] = true
	}
	for _, m := range p.Required {
		if !known[m] {
			return fmt.Errorf("profile: unknown mechanism %q in required", m)
		}
		if disabled[m] {
			return fmt.Errorf("profile: mechanism %q is both required and disabled", m)
		}
		if optional[m] {
			return fmt.Errorf("profile: mechanism %q is both required and optional", m)
		}
	}
	return nil
}

func checkDst(dst string) error {
	for _, r := range reservedDs {
		if dst == r || strings.HasPrefix(dst, r+"/") {
			return fmt.Errorf("profile: bind destination %q collides with the reserved path %s", dst, r)
		}
	}
	return nil
}

// Weakenings lists the mechanisms, other than cgroup, that the profile takes
// out of the required set (optional) or switches off (disable, or seccomp
// "none"). cgroup is best effort by design and may always be optional or
// disabled by a profile alone; any other entry weakens the sandbox and needs
// the caller's explicit allow-degraded.
func (p *Profile) Weakenings() []string {
	seen := map[string]bool{}
	for _, m := range p.Optional {
		seen[m] = true
	}
	for m := range p.disabledSet() {
		seen[m] = true
	}
	var out []string
	for _, m := range AllMechanisms {
		if seen[m] && m != MechCgroup {
			out = append(out, m)
		}
	}
	return out
}

// Active reports whether the profile leaves a mechanism switched on.
func (p *Profile) enabled(name string) bool {
	return !p.disabledSet()[name]
}

// SortedRequired returns the required list in a stable order.
func (p *Profile) SortedRequired() []string {
	r := append([]string(nil), p.Required...)
	sort.Strings(r)
	return r
}

// checkDuplicateKeys walks the JSON tokens and reports the first object that
// has the same key twice. Syntax errors are left to the real decoder.
func checkDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	err := walkJSON(dec, "")
	var dup *duplicateKeyError
	if errors.As(err, &dup) {
		return err
	}
	return nil
}

type duplicateKeyError struct{ key, path string }

func (e *duplicateKeyError) Error() string {
	where := "the top-level object"
	if e.path != "" {
		where = "the object at " + e.path
	}
	return fmt.Sprintf("duplicate key %q in %s (a key may appear once; keys are case-insensitive)", e.key, where)
}

func walkJSON(dec *json.Decoder, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := kt.(string)
			id := strings.ToLower(key)
			if path == "env.set" {
				id = key
			}
			if seen[id] {
				return &duplicateKeyError{key: key, path: path}
			}
			seen[id] = true
			child := key
			if path != "" {
				child = path + "." + key
			}
			if err := walkJSON(dec, child); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkJSON(dec, path+"[]"); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token()
	return err
}
