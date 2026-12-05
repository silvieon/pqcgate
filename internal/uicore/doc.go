// Package uicore is the logic behind the pqcgate desktop UIs: editing the
// config file without losing its comments, validating it with the gateway's
// own parser, writing it safely, building a first config, and talking to the
// gateway's status endpoint. It has no UI code, so it is tested on every OS.
package uicore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/silvieon/pqcgate/internal/policy"
)

// Choices offered by the UIs. Switch names come from the gateway itself.
var (
	Modes     = []string{"off", "report", "enforce"}
	Switches  = policy.KnownSwitches
	Verdicts  = []string{"pass", "allowlisted", "off", "violation", "reject"}
	Presets   = []string{"none", "balanced", "quiet", "off"}
	Levels    = []string{"info", "warn", "error"}
	Protocols = []string{"smtp", "submission", "smtp-outbound", "imap", "pop3", "xmpp-c2s", "xmpp-s2s", "ldap", "tls", "dns", "kerberos"}
)

// Doc is a config file held as a YAML node tree, so edits keep the comments
// and the flow/block style of everything they don't touch.
type Doc struct {
	file *yaml.Node // DocumentNode
	root *yaml.Node // its MappingNode
	src  []string   // the lines as read, to keep hand spacing on save
}

// Parse reads a config. Empty input gives an empty config.
func Parse(b []byte) (*Doc, error) {
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		return nil, err
	}
	if n.Kind == 0 {
		n = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if n.Kind != yaml.DocumentNode || len(n.Content) != 1 || n.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the config must be a YAML mapping")
	}
	return &Doc{file: &n, root: n.Content[0], src: strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")}, nil
}

// Load reads a config file.
func Load(path string) (*Doc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Bytes encodes the document with 2-space indents. The encoder drops blank
// lines, so one is put back before each top-level section, and it
// normalizes spacing, so a line that only differs from one in the file as
// read by its spacing (aligned comments, say) is written as it was.
func (d *Doc) Bytes() ([]byte, error) {
	var buf bytes.Buffer
	e := yaml.NewEncoder(&buf)
	e.SetIndent(2)
	if err := e.Encode(d.file); err != nil {
		return nil, err
	}
	if err := e.Close(); err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	orig := matchSource(lines, d.src)
	var out []string
	for i, l := range lines {
		blank := false
		if sp := orig[i]; sp.n > 0 {
			// A line from the file: as it was written (wrapping included),
			// with the blank line it had above it.
			j := sp.j
			if i > 0 && j > 0 && strings.TrimSpace(d.src[j-1]) == "" {
				out = append(out, "")
			}
			for _, s := range d.src[j : j+sp.n] {
				out = append(out, strings.TrimRight(s, " \t"))
			}
			continue
		} else {
			// A new line: a top-level one gets a blank line before it,
			// unless the line above is a top-level comment that belongs to it.
			blank = i > 0 && l != "" && l[0] != ' ' && l[0] != '-' && !strings.HasPrefix(lines[i-1], "#")
		}
		if blank {
			out = append(out, "")
		}
		out = append(out, l)
	}
	return []byte(strings.Join(out, "\n") + "\n"), nil
}

var quoted = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'`)

// span is n lines of the original file starting at line j.
type span struct{ j, n int }

// matchSource finds, for each encoded line, the lines of the original file
// it came from (n == 0 if none): the same text once runs of spaces and line
// breaks are ignored, with the same indentation and identical quoted
// strings, so a value whose inner spacing was edited never matches its old
// text. A match may take up to four lines when the later ones are indented
// continuations (a long flow map wrapped by hand). Each original line is
// used once, earlier ones first.
func matchSource(lines, src []string) []span {
	indent := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }
	key := func(first string, all string) string {
		return first[:indent(first)] + strings.Join(strings.Fields(all), " ") + "\x00" + strings.Join(quoted.FindAllString(all, -1), "\x00")
	}
	avail := map[string][]span{}
	for j, l := range src {
		if strings.TrimSpace(l) == "" {
			continue
		}
		all := l
		for n := 1; n <= 4 && j+n <= len(src); n++ {
			if n > 1 {
				c := src[j+n-1]
				if strings.TrimSpace(c) == "" || indent(c) <= indent(l) {
					break
				}
				all += " " + c
			}
			k := key(l, all)
			avail[k] = append(avail[k], span{j, n})
		}
	}
	used := make([]bool, len(src))
	orig := make([]span, len(lines))
	for i, l := range lines {
		k := key(l, l)
		for q := avail[k]; len(q) > 0; q = q[1:] {
			sp := q[0]
			free := true
			for x := sp.j; x < sp.j+sp.n; x++ {
				free = free && !used[x]
			}
			if free {
				for x := sp.j; x < sp.j+sp.n; x++ {
					used[x] = true
				}
				orig[i], avail[k] = sp, q[1:]
				break
			}
		}
	}
	return orig
}

// Validate runs the gateway's own config check (what `pqcgate check` does).
func (d *Doc) Validate() error {
	b, err := d.Bytes()
	if err != nil {
		return err
	}
	_, err = policy.Parse(b)
	return err
}

// --- node helpers ------------------------------------------------------------

func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func path(m *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		m = get(m, k)
	}
	return m
}

func str(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return ""
	}
	return n.Value
}

// mapping returns m[key] as a mapping, creating it (and replacing a null) as
// needed. New mappings are flow style inside a flow parent, block otherwise.
func mapping(m *yaml.Node, key string) *yaml.Node {
	if v := get(m, key); v != nil {
		if v.Kind == yaml.MappingNode {
			return v
		}
		*v = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: m.Style & yaml.FlowStyle}
		return v
	}
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: m.Style & yaml.FlowStyle}
	m.Content = append(m.Content, keyNode(key), v)
	return v
}

func sequence(m *yaml.Node, key string) *yaml.Node {
	if v := get(m, key); v != nil {
		if v.Kind == yaml.SequenceNode {
			return v
		}
		*v = yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: m.Style & yaml.FlowStyle}
		return v
	}
	v := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: m.Style & yaml.FlowStyle}
	m.Content = append(m.Content, keyNode(key), v)
	return v
}

func keyNode(k string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k} }

// scalar values: strings that look like something else get quoted by the
// encoder because of the explicit !!str tag.
func strNode(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }
func intNode(v int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(v)}
}
func boolNode(v bool) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(v)}
}
func floatNode(v float64) *yaml.Node {
	if v == float64(int(v)) {
		return intNode(int(v))
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!float", Value: strconv.FormatFloat(v, 'f', -1, 64)}
}

// set puts value at m[key], keeping the existing key node (and its comments).
func set(m *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			old := m.Content[i+1]
			value.LineComment, value.HeadComment, value.FootComment = old.LineComment, old.HeadComment, old.FootComment
			if old.Kind == value.Kind && old.Kind == yaml.ScalarNode {
				value.Style = old.Style &^ (yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle)
				if old.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 && value.Tag == "!!str" {
					value.Style |= old.Style & (yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle)
				}
			}
			m.Content[i+1] = value
			return
		}
	}
	m.Content = append(m.Content, keyNode(key), value)
}

func del(m *yaml.Node, key string) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func oneOf(what, v string, allowed []string) error {
	if !contains(allowed, v) {
		return fmt.Errorf("%s must be one of %s", what, strings.Join(allowed, ", "))
	}
	return nil
}
