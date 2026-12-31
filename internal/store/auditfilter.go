package store

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

// AuditKey is a key seen in the log. Deleted keys keep their label but no longer have a portal reference.
type AuditKey struct{ ID, Label, Ref string }

// AuditOptions covers the whole retained history, independent of filters and pagination.
type AuditOptions struct {
	Keys           []AuditKey
	Servers, Tools []string
}

func (s *Store) auditKeys(ctx context.Context, userID, since string) ([]AuditKey, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT a.key_id, a.key_label, coalesce(k.rowid, 0), coalesce(k.created_at, '')
FROM (SELECT DISTINCT key_id, key_label FROM audit_log WHERE user_id = ?1 AND created_at >= ?2 AND key_id <> '') a
LEFT JOIN keys k ON k.id = a.key_id AND k.user_id = ?1
ORDER BY a.key_label, a.key_id`, userID, since)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var keys []AuditKey
	for rows.Next() {
		var choice AuditKey
		var k Key
		var created string
		if err := rows.Scan(&choice.ID, &choice.Label, &k.row, &created); err != nil {
			return nil, err
		}
		if created != "" {
			k.CreatedAt, err = ParseTime(created)
			if err != nil {
				return nil, err
			}
			choice.Ref = k.Ref()
		}
		keys = append(keys, choice)
	}
	return keys, rows.Err()
}

// AuditOptionsForUser only reads metadata. No calls to live servers are needed.
func (s *Store) AuditOptionsForUser(ctx context.Context, userID string, since time.Time) (AuditOptions, error) {
	keys, err := s.auditKeys(ctx, userID, auditTime(since))
	if err != nil {
		return AuditOptions{}, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT DISTINCT tool_name FROM audit_log WHERE user_id = ? AND created_at >= ? AND key_id <> '' ORDER BY tool_name`,
		userID, auditTime(since))
	if err != nil {
		return AuditOptions{}, err
	}
	defer func() { _ = rows.Close() }()
	out := AuditOptions{Keys: keys}
	servers := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return AuditOptions{}, err
		}
		out.Tools = append(out.Tools, name)
		if server, _, ok := strings.Cut(name, NamespaceSep); ok && server != "" {
			servers[server] = true
		}
	}
	out.Servers = slices.Sorted(maps.Keys(servers))
	return out, rows.Err()
}

// ToolChoices keeps a literal star or an unqualified name from turning a
// picker selection into a pattern that could match other recorded tools.
func (o AuditOptions) ToolChoices() []string {
	choices := make([]string, len(o.Tools))
	for i, name := range o.Tools {
		if toolselect.IsPattern(name) || strings.HasPrefix(name, "=") || !strings.Contains(name, NamespaceSep) {
			name = "=" + name
		}
		choices[i] = name
	}
	return choices
}

// MatchingTools resolves a server and pattern against distinct logged names once per query.
// The log stores only the full name, so the first separator marks the server prefix.
func (o AuditOptions) MatchingTools(server, pattern string) []string {
	if server == "" && pattern == "" {
		return nil
	}
	literal, exact := strings.CutPrefix(pattern, "=")
	qualified := strings.Contains(pattern, NamespaceSep)
	matches := make([]string, 0)
	for _, name := range o.Tools {
		prefix, tool, ok := strings.Cut(name, NamespaceSep)
		if server != "" && (!ok || prefix != server) {
			continue
		}
		// A short pattern like list_* should never match just the server name.
		if qualified || !ok {
			tool = name
		}
		match := name == literal
		if !exact {
			match = pattern == "" || toolselect.Match(pattern, tool)
		}
		if match {
			matches = append(matches, name)
		}
	}
	return matches
}
