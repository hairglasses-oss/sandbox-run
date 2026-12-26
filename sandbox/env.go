package sandbox

import (
	"fmt"
	"sort"
)

func sprintf(format string, args ...any) string { return fmt.Sprintf(format, args...) }

// baseEnv is the whole environment of a sandboxed command unless the profile
// adds to it. Nothing is inherited from the caller.
var baseEnv = map[string]string{
	"PATH":   "/usr/local/bin:/usr/bin:/bin",
	"HOME":   "/work",
	"TMPDIR": "/tmp",
	"LANG":   "C",
}

// buildEnv assembles the environment: the fixed base, then variables copied
// from the caller by name (env.allow), then env.set. The result is sorted so
// two runs of one profile see the same environment.
func buildEnv(p *Profile, lookup func(string) (string, bool)) []string {
	m := map[string]string{}
	for k, v := range baseEnv {
		m[k] = v
	}
	if lookup != nil {
		for _, name := range p.Env.Allow {
			if v, ok := lookup(name); ok {
				m[name] = v
			}
		}
	}
	for k, v := range p.Env.Set {
		m[k] = v
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+m[k])
	}
	return out
}
