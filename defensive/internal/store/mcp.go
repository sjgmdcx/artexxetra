package store

import (
	"context"
	"database/sql"
	"time"
)

// MCPFinding is something seen on a tool server.
type MCPFinding struct {
	ID     int64
	Rule   string
	Server string
	Detail string
	At     time.Time
}

// SawTools records the tools a server listed, by fingerprint. It returns those
// that are new or changed since the last listing. The first listing of a server
// is what later ones are compared with, so nothing is returned for it.
func (s *Store) SawTools(ctx context.Context, server string, tools map[string]string) (added, changed []string, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		var known int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM mcp_servers WHERE server = ?", server).Scan(&known); err != nil {
			return err
		}
		for name, hash := range tools {
			var before string
			switch err := tx.QueryRowContext(ctx, "SELECT hash FROM mcp_tools WHERE server = ? AND name = ?", server, name).Scan(&before); {
			case err == sql.ErrNoRows:
				if known > 0 {
					added = append(added, name)
				}
			case err != nil:
				return err
			case before != hash:
				changed = append(changed, name)
			}
			if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO mcp_tools (server, name, hash) VALUES (?, ?, ?)", server, name, hash); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO mcp_servers (server, first) VALUES (?, ?)", server, time.Now().UnixMicro())
		return err
	})
	return added, changed, err
}

// AddMCPFinding records a finding once: the same rule, server and key again adds
// nothing.
func (s *Store) AddMCPFinding(ctx context.Context, f MCPFinding, key string) error {
	_, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO mcp_findings (rule, server, key, detail, at) VALUES (?, ?, ?, ?, ?)",
		f.Rule, f.Server, key, f.Detail, f.At.UnixMicro())
	return err
}

// ClearMCPFinding forgets a finding that is no longer true, so that it is raised
// again if it comes back.
func (s *Store) ClearMCPFinding(ctx context.Context, rule, server string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM mcp_findings WHERE rule = ? AND server = ?", rule, server)
	return err
}

// MCPFindings returns a rule's findings recorded after the one with this id.
func (s *Store) MCPFindings(ctx context.Context, rule string, after int64) ([]MCPFinding, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, rule, server, detail, at FROM mcp_findings WHERE rule = ? AND id > ? ORDER BY id LIMIT 1000", rule, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MCPFinding
	for rows.Next() {
		var f MCPFinding
		var at int64
		if err := rows.Scan(&f.ID, &f.Rule, &f.Server, &f.Detail, &at); err != nil {
			return nil, err
		}
		f.At = time.UnixMicro(at).UTC()
		out = append(out, f)
	}
	return out, rows.Err()
}
