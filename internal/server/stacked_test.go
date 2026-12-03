package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jw6ventures/baseline/internal/action"
	"github.com/jw6ventures/baseline/internal/model"
	"github.com/jw6ventures/baseline/internal/rbac"
	"github.com/jw6ventures/baseline/internal/store"
)

// stackedFixture is two hosts with a Compose stack each, which run
// scripts and Compose jobs, an operator and an approver of both, and a
// script.
func stackedFixture(t *testing.T) (h *harness, a, b store.EnrollResult, ids map[string]string, scriptID string) {
	h = newHarness(t)
	ctx := context.Background()
	media, _ := h.st.CreateHostGroup(ctx, store.System, "media", "")
	a = h.addHost("a", media.ID)
	b = h.addHost("b", media.ID)
	h.ingest(a, model.SectionContainers, appStacks(digestOld, time.Now(), "dwi-app"))
	h.ingest(b, model.SectionContainers, appStacks(digestOld, time.Now(), "pwi-app"))
	all := &action.Policy{Jobs: true, AllowScripts: true}
	h.connect(a, []string{"docker", action.CapCompose}, all)
	h.connect(b, []string{"docker", action.CapCompose}, all)
	h.st.CreateRoleBinding(ctx, store.System, store.RoleBinding{IdPGroup: "media-ops", Role: rbac.Operator, ScopeGroupID: media.ID})
	h.st.CreateRoleBinding(ctx, store.System, store.RoleBinding{IdPGroup: "approvers", Role: rbac.Approver})
	ids = h.stackIDs(a.HostID, b.HostID)
	scriptID, err := h.st.CreateScript(ctx, store.System, "migrate", "", store.NewScriptVersion{Interpreter: "/bin/sh",
		Risk: action.Low, Body: "#!/bin/sh\ntrue\n"})
	if err != nil {
		t.Fatal(err)
	}
	return h, a, b, ids, scriptID
}

func TestStackedChangeUI(t *testing.T) {
	h, a, b, ids, scriptID := stackedFixture(t)
	ctx := context.Background()
	d := h.dispatcher()
	ops := h.signIn("carl", "media-ops")

	// The first action, saved as a draft that goes on to the next.
	resp, _ := h.do(ops, "POST", "/changes", url.Values{"action": {"script.run"}, "host": {a.HostID, b.HostID},
		"script": {scriptID}, "version": {"1"}, "title": {"Migrate, then update"}, "concurrency": {"5"},
		"stop_on_failure_set": {"1"}, "submit": {"more"}})
	loc := resp.Header.Get("Location")
	_, id, ok := strings.Cut(loc, "/changes/new?append=")
	if resp.StatusCode != http.StatusSeeOther || !ok {
		t.Fatalf("save and add another: %d %s", resp.StatusCode, loc)
	}
	c, _ := h.st.GetChange(ctx, id)
	if c.State != store.ChangeDraft || len(c.Stages()) != 1 || c.Jobs != 2 {
		t.Fatalf("draft: %+v", c)
	}
	_, body := h.do(ops, "GET", "/changes/new?append="+id, nil)
	if !strings.Contains(body, "Add an action to "+c.Ref()) || !strings.Contains(body, "action=compose.update&amp;append="+id) {
		t.Fatalf("picker for the next action:\n%s", body)
	}
	_, body = h.do(ops, "GET", "/changes/new?action=compose.update&append="+id, nil)
	if !strings.Contains(body, `action="/changes/`+id+`/actions"`) || strings.Contains(body, `name="justification"`) ||
		!strings.Contains(body, "Add to "+c.Ref()) {
		t.Fatalf("form for the next action:\n%s", body)
	}

	// Only its requester adds to a draft.
	admin := h.signIn("ann", "lab-admins")
	form := url.Values{"action": {"compose.update"}, "stack": {ids["dwi-app"], ids["pwi-app"]}, "health_timeout": {"60"}}
	if resp, _ = h.do(admin, "POST", "/changes/"+id+"/actions", form); !strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("someone else added an action: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = h.do(ops, "POST", "/changes/"+id+"/actions", form)
	if changeIDFrom(t, resp) != id || !strings.Contains(resp.Header.Get("Location"), "Added+step+2") {
		t.Fatalf("add: %s", resp.Header.Get("Location"))
	}
	c, _ = h.st.GetChange(ctx, id)
	stages := c.Stages()
	if len(stages) != 2 || len(stages[0]) != 1 || stages[0][0].Action != action.ScriptRun || len(stages[1]) != 2 ||
		stages[1][0].Action != action.ComposeUpdate || stages[1][0].Stage != 1 || c.Jobs != 4 || c.Risk != "medium" ||
		c.Title != "Migrate, then update" {
		t.Fatalf("stacked change: %+v", c)
	}
	if cs, _ := h.st.ListChanges(ctx, store.ChangeFilter{CIID: ids["pwi-app"]}); len(cs) != 1 {
		t.Fatal("the change doesn't list the stack it adds as affected")
	}
	_, body = h.do(ops, "GET", "/changes/"+id, nil)
	if !strings.Contains(body, "<dt>Step 2</dt>") || !strings.Contains(body, "Add an action") || !strings.Contains(body, "Added step 2") {
		t.Fatalf("change page:\n%s", body)
	}

	// Once submitted it's fixed; approved, it runs step 1 first.
	h.do(ops, "POST", "/changes/"+id+"/submit", nil)
	if resp, _ = h.do(ops, "POST", "/changes/"+id+"/actions", form); !strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("added to a submitted change: %s", resp.Header.Get("Location"))
	}
	appr := h.signIn("dee", "approvers")
	h.do(appr, "POST", "/changes/"+id+"/decide", url.Values{"decision": {"approve"}})
	d.Pass(ctx)
	if got := strings.Join(h.sentRunJobs(), ","); got != "script.run,script.run" {
		t.Fatalf("sent with step 1 open: %s", got)
	}
	jobs, _ := h.st.ListJobs(ctx, store.JobFilter{ChangeID: id})
	code := 0
	for _, j := range jobs {
		if j.Action != action.ScriptRun {
			continue
		}
		r := store.JobResult{State: store.JobSucceeded, ExitCode: &code}
		if j.HostID == b.HostID {
			r = store.JobResult{State: store.JobFailed, Error: "boom"}
		}
		if _, err := h.st.FinishJob(ctx, store.System, j.HostID, j.ID, r); err != nil {
			t.Fatal(err)
		}
		d.Pass(ctx) // step 2 waits for every job of step 1
		if got := strings.Join(h.sentRunJobs(), ","); j.HostID == jobs[0].HostID && got != "script.run,script.run" {
			t.Fatalf("sent with one job of step 1 left: %s", got)
		}
	}
	// b's script failed, so b skips step 2; a goes on.
	if got := strings.Join(h.sentRunJobs(), ","); got != "script.run,script.run,compose.update" {
		t.Fatalf("sent after step 1: %s", got)
	}
	jobs, _ = h.st.ListJobs(ctx, store.JobFilter{ChangeID: id})
	for _, j := range jobs {
		if j.Action == action.ComposeUpdate && j.HostID == b.HostID &&
			(j.State != store.JobCancelled || !strings.Contains(j.Error, "earlier action")) {
			t.Fatalf("b's update: %s %s", j.State, j.Error)
		}
	}
}

func TestStackedChangeAPI(t *testing.T) {
	h, a, b, ids, scriptID := stackedFixture(t)
	ops := h.signIn("carl", "media-ops")
	ot := h.mintToken(ops, "deploy", "operator")
	type detail struct {
		changeJSON
		Jobs []jobJSON `json:"jobs"`
	}
	script := map[string]any{"action": "script.run", "hosts": []string{a.HostID, b.HostID}, "params": map[string]any{"script_id": scriptID}}
	update := map[string]any{"action": "compose.update", "stack": ids["dwi-app"]}

	var e map[string]string
	for _, tc := range []struct {
		in   map[string]any
		want string
	}{
		{map[string]any{"action": "host.reboot", "hosts": []string{a.HostID}, "actions": []any{script}}, "not both"},
		{map[string]any{"model": h.composeModel("auto"), "actions": []any{update}}, "leave actions out"},
		{map[string]any{"actions": []any{script, map[string]any{"action": "compose.update"}}}, "actions[1]: a compose.update change names Compose stacks"},
	} {
		if resp := h.api(ot, "POST", "/changes", tc.in, &e); resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(e["error"], tc.want) {
			t.Errorf("%v: %d %q, want %q", tc.in, resp.StatusCode, e["error"], tc.want)
		}
	}

	var c detail
	resp := h.api(ot, "POST", "/changes", map[string]any{"actions": []any{script, update}, "draft": true}, &c)
	if resp.StatusCode != http.StatusCreated || len(c.Plan) != 2 || c.Plan[0].Stage != 0 || c.Plan[1].Stage != 1 ||
		len(c.Jobs) != 3 || !strings.HasPrefix(c.Title, "Run script migrate v1 on ") || !strings.HasSuffix(c.Title, ", then update stack dwi-app on a") {
		t.Fatalf("stacked: %d %+v", resp.StatusCode, c)
	}
	resp = h.api(ot, "POST", "/changes/"+c.ID+"/actions", map[string]any{"action": "compose.update", "stack": ids["pwi-app"]}, &c)
	if resp.StatusCode != http.StatusOK || len(c.Plan) != 3 || c.Plan[2].Stage != 2 || len(c.Jobs) != 4 {
		t.Fatalf("added: %d %+v", resp.StatusCode, c)
	}
	h.api(ot, "POST", "/changes/"+c.ID+"/submit", nil, &c)
	if resp := h.api(ot, "POST", "/changes/"+c.ID+"/actions", update, &e); resp.StatusCode != http.StatusConflict {
		t.Fatalf("added to a submitted change: %d %v", resp.StatusCode, e)
	}
}
