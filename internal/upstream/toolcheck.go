package upstream

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// toolsAge is how old a tool list may get before it is read again.
	toolsAge = 5 * time.Minute
	// toolsCheckTime bounds reading it again.
	toolsCheckTime = 15 * time.Second
)

// CheckTools reads an old tool list again in the background. A changed list is
// used from the next Generation on; an unchanged one, or a failure, changes
// nothing until the list is old again.
func (u *Upstream) CheckTools() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session == nil || time.Since(u.toolsAt) < cmp.Or(u.toolsAge, toolsAge) {
		return
	}
	u.toolsAt = time.Now() // also stops a second check at the same time
	go u.checkTools(u.session, u.tools)
}

func (u *Upstream) checkTools(sess *mcp.ClientSession, old []mcp.Tool) {
	ctx, cancel := context.WithTimeout(context.Background(), toolsCheckTime)
	defer cancel()
	tools, err := listTools(ctx, sess, cmp.Or(u.toolListBudget, maxToolListBytes))
	if err != nil {
		u.logger.Warn("read the tool list again", "upstream", u.cfg.Name, "error", category(err, 0))
		return
	}
	if sameTools(old, tools) {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session != sess {
		return
	}
	u.tools = tools
	u.gen++
	u.logger.Info("upstream changed its tools", "upstream", u.cfg.Name, "tools", len(tools))
}

func sameTools(a, b []mcp.Tool) bool {
	before, err := json.Marshal(a)
	if err != nil {
		return false
	}
	after, err := json.Marshal(b)
	return err == nil && bytes.Equal(before, after)
}
