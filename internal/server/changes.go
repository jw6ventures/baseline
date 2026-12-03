package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jw6ventures/baseline/internal/action"
	"github.com/jw6ventures/baseline/internal/change"
	"github.com/jw6ventures/baseline/internal/model"
	"github.com/jw6ventures/baseline/internal/rbac"
	"github.com/jw6ventures/baseline/internal/stackname"
	"github.com/jw6ventures/baseline/internal/store"
)

// hostIndex maps every host to its record, for permission checks on
// changes that span hosts.
func (s *Server) hostIndex(r *http.Request) (map[string]store.Host, error) {
	all, err := s.store.ListHosts(r.Context())
	if err != nil {
		return nil, err
	}
	m := make(map[string]store.Host, len(all))
	for _, h := range all {
		m[h.ID] = h
	}
	return m, nil
}

// canOnAll reports whether the user holds role on every one of the hosts.
func canOnAll(g rbac.Grants, role rbac.Role, hostIDs []string, hosts map[string]store.Host) bool {
	for _, id := range hostIDs {
		h, ok := hosts[id]
		if !ok || !g.HasOn(role, h.GroupIDs) {
			return false
		}
	}
	return len(hostIDs) > 0 || g.Has(role)
}

// Change list -------------------------------------------------------------------

type changeListView struct {
	CanRun bool
	List   *listView
}

var changeFilters = map[string][]string{
	"open":      {store.ChangeDraft, store.ChangeSubmitted, store.ChangeApproved, store.ChangeScheduled, store.ChangeInProgress},
	"approval":  {store.ChangeSubmitted},
	"scheduled": {store.ChangeApproved, store.ChangeScheduled},
	"review":    {store.ChangeImplemented, store.ChangeFailed, store.ChangeRolledBack, store.ChangeReview},
	"all":       nil,
}

func (s *Server) changeList(w http.ResponseWriter, r *http.Request) {
	v, ok := s.buildList(w, r, "change")
	if !ok {
		return
	}
	s.renderList(w, r, "changes", "Changes", changeListView{CanRun: principal(r).Grants.HasAnywhere(rbac.Operator), List: v}, v)
}

// Change detail -----------------------------------------------------------------

type changeView struct {
	Change    store.Change
	Approvals []store.Approval
	Jobs      []store.Job
	Cycle     *store.PatchCycle // the patch group run it implements
	WorkItems []linkedItem
	// Revisions are the files of a Compose deploy or edit; operators of
	// the hosts may look at the .env values.
	Revisions  []store.ComposeRevision
	Manifests  []manifestRevision
	CanSeeEnv  bool
	CanApprove bool
	CanCancel  bool
	CanSubmit  bool
	CanClose   bool
	CanEdit    bool
	// CanAddAction offers adding an action to a draft, as its next step.
	CanAddAction bool
	// CanEscalate offers Emergency; EscalateApproves says the user's
	// escalation is also its approval.
	CanEscalate      bool
	EscalateApproves bool
	History          []changeEvent
	Notice           string
	Error            string
}

// loadChange fetches the change in the path, if the user may see it.
func (s *Server) loadChange(w http.ResponseWriter, r *http.Request) (store.Change, map[string]store.Host, bool) {
	c, err := s.store.GetChange(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.errorPage(w, r, http.StatusNotFound, "No such change.")
		return c, nil, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return c, nil, false
	}
	hosts, err := s.hostIndex(r)
	if err != nil {
		s.serverError(w, r, err)
		return c, nil, false
	}
	if !canOnAll(principal(r).Grants, rbac.Viewer, c.HostIDs, hosts) {
		s.errorPage(w, r, http.StatusNotFound, "No such change.")
		return c, nil, false
	}
	return c, hosts, true
}

func (s *Server) changePage(w http.ResponseWriter, r *http.Request) {
	c, hosts, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	v := changeView{Change: c, Notice: r.URL.Query().Get("notice"), Error: r.URL.Query().Get("error")}
	var err error
	if v.Approvals, err = s.store.ChangeApprovals(ctx, c.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if v.Jobs, err = s.store.ListJobs(ctx, store.JobFilter{ChangeID: c.ID, Limit: 1000}); err != nil {
		s.serverError(w, r, err)
		return
	}
	if v.Cycle, err = s.store.ChangeCycle(ctx, c.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	items, err := s.store.ChangeWorkItems(ctx, c.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, it := range items {
		v.WorkItems = append(v.WorkItems, linkedItem{Rel: it.Kind, Item: it.Item})
	}
	if v.Revisions, err = s.store.ChangeRevisions(ctx, c.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	ms, err := s.store.ChangeManifests(ctx, c.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, m := range ms {
		mr := manifestRevision{Manifest: m}
		if m.BaseRevision != "" {
			if base, err := s.store.GetManifest(ctx, m.BaseRevision); err == nil {
				mr.Base = &base
			}
		}
		v.Manifests = append(v.Manifests, mr)
	}
	p := principal(r)
	v.CanSeeEnv = canOnAll(p.Grants, rbac.Operator, c.HostIDs, hosts)
	v.CanApprove = c.State == store.ChangeSubmitted && canOnAll(p.Grants, rbac.Approver, c.HostIDs, hosts)
	v.CanCancel = c.Open() && s.mayManage(r, c, hosts)
	v.CanSubmit = c.State == store.ChangeDraft && c.RequestedBy == p.User.ID
	v.CanAddAction = mayAddActions(p, c)
	v.CanClose = c.Closable() && s.mayManage(r, c, hosts)
	v.CanEdit = c.Editable() && s.mayManage(r, c, hosts)
	v.EscalateApproves = canOnAll(p.Grants, rbac.Approver, c.HostIDs, hosts)
	v.CanEscalate = c.Escalatable() && s.mayManage(r, c, hosts) && (c.State != store.ChangeInProgress || v.EscalateApproves)
	hist, err := s.store.ChangeHistory(ctx, c.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v.History = s.changeEvents(hist)
	s.pages.render(w, http.StatusOK, "change", s.data(r, c.Ref()+" "+c.Title, v))
}

// manifestRevision is a k8s.deploy's or k8s.edit's manifest on its change's
// page, with the one an edit replaces.
type manifestRevision struct {
	store.Manifest
	Base *store.Manifest
}

func (s *Server) backToChange(w http.ResponseWriter, r *http.Request, id, kind, msg string) {
	http.Redirect(w, r, s.url("/changes/"+id+"?"+kind+"="+url.QueryEscape(msg)), http.StatusSeeOther)
}

func (s *Server) changeDecide(w http.ResponseWriter, r *http.Request) {
	c, hosts, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	if !canOnAll(principal(r).Grants, rbac.Approver, c.HostIDs, hosts) {
		s.errorPage(w, r, http.StatusForbidden, "Approving this change needs the approver role on every host it affects.")
		return
	}
	comment := strings.TrimSpace(r.FormValue("comment"))
	reject := r.FormValue("decision") == "reject"
	var err error
	if reject {
		err = s.store.RejectChange(r.Context(), s.actor(r), c.ID, comment)
	} else {
		err = s.store.ApproveChange(r.Context(), s.actor(r), c.ID, comment)
	}
	switch {
	case errors.Is(err, store.ErrState):
		s.backToChange(w, r, c.ID, "error", "This change is no longer waiting for approval.")
	case err != nil:
		s.serverError(w, r, err)
	case reject:
		s.backToChange(w, r, c.ID, "notice", "Change rejected. Its jobs won't run.")
	default:
		s.nudgeJobs()
		s.backToChange(w, r, c.ID, "notice", "Approved.")
	}
}

// mayManage reports whether the user may cancel or close the change: its
// requester, an approver of every host it affects, or an admin. Changes the
// scheduler requested belong to the approvers.
func (s *Server) mayManage(r *http.Request, c store.Change, hosts map[string]store.Host) bool {
	p := principal(r)
	return (c.RequestedBy != "" && c.RequestedBy == p.User.ID) || canOnAll(p.Grants, rbac.Approver, c.HostIDs, hosts) ||
		p.Grants.Has(rbac.Admin)
}

func (s *Server) changeSubmit(w http.ResponseWriter, r *http.Request) {
	c, _, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	err := s.store.SubmitChange(r.Context(), s.actor(r), c.ID)
	switch {
	case errors.Is(err, store.ErrState):
		s.backToChange(w, r, c.ID, "error", "Only its requester submits a draft.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.backToChange(w, r, c.ID, "notice", "Submitted. It runs once an approver approves it.")
	}
}

func (s *Server) changeClose(w http.ResponseWriter, r *http.Request) {
	c, hosts, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	if !s.mayManage(r, c, hosts) {
		s.errorPage(w, r, http.StatusForbidden, "Only the requester or an approver can close this change.")
		return
	}
	err := s.store.CloseChange(r.Context(), s.actor(r), c.ID, strings.TrimSpace(r.FormValue("review")))
	switch {
	case errors.Is(err, store.ErrState):
		s.backToChange(w, r, c.ID, "error", "This change can't be closed now.")
	case err != nil && strings.Contains(err.Error(), "review"):
		s.backToChange(w, r, c.ID, "error", "Write the post-implementation review first: what happened, and what follows from it.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.backToChange(w, r, c.ID, "notice", "Change closed.")
	}
}

func (s *Server) changeCancel(w http.ResponseWriter, r *http.Request) {
	c, hosts, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	if !s.mayManage(r, c, hosts) {
		s.errorPage(w, r, http.StatusForbidden, "Only the requester or an approver can cancel this change.")
		return
	}
	running, err := s.store.CancelChange(r.Context(), s.actor(r), c.ID, strings.TrimSpace(r.FormValue("reason")))
	switch {
	case errors.Is(err, store.ErrState):
		s.backToChange(w, r, c.ID, "error", "This change has already ended.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if s.jobs != nil {
		s.jobs.Cancel(running)
	}
	msg := "Change cancelled."
	if len(running) > 0 {
		msg += " " + plural(len(running), "running job was", "running jobs were") + " asked to stop."
	}
	s.backToChange(w, r, c.ID, "notice", msg)
}

func (s *Server) nudgeJobs() {
	if s.jobs != nil {
		s.jobs.Nudge()
	}
}

// New change --------------------------------------------------------------------

type changeFormView struct {
	Spec       action.Spec // the chosen action; Name "" until one is
	Actions    []action.Spec
	Hosts      []targetHost
	Form       url.Values
	Title      string
	Risk       action.Risk
	Risks      []action.Risk
	Error      string
	CanApprove bool // approver somewhere; checked per host on submit
	Category   string

	// pkg.upgrade
	Packages   string
	ImageBased bool
	// script.run
	Scripts []store.Script
	Script  *store.ScriptVersion
	// container.restart: the containers to pick from
	Containers []containerChoice
	// compose.*: the stacks to pick from
	Stacks []stackChoice
	// Stack filters, from what stack names say (internal/stackname).
	Envs, Categories, Visibilities []string
	// Picked is how many containers or stacks are ticked.
	Picked int
	// compose.deploy and compose.edit: the stack's files.
	Files *stackFileForm
	// compose.move: the Compose roots of the stacks' hosts.
	Roots []string
	// k8s.* workload actions: the workloads to pick from, and the one picked
	// for an action that changes one (k8s.set_image, k8s.delete_pod), with
	// its pods for k8s.delete_pod.
	Workloads []workloadChoice
	Workload  *store.Workload
	RollsOut  bool // the action waits for a rollout, for a time the form sets
	Pods      []model.K8sPod
	PodsError string
	// k8s.deploy and k8s.edit: the cluster and its manifest.
	Manifest *manifestForm

	// Standard changes come from an approved model, which fixes the
	// action and its parameters.
	Model *store.ChangeModel
	// Normal and Emergency changes: kind, approvals and schedule.
	Kind         string
	Windows      []store.MaintenanceWindow
	PlannedStart string // datetime-local, in the display time zone
	TZ           string
	// Append is the draft the action is added to, as its next step; the
	// form then only asks for the action.
	Append *store.Change
}

// ActionGroups are the actions offered, grouped by what they change.
func (v changeFormView) ActionGroups() []action.Group { return action.ByTarget(v.Actions) }

type targetHost struct {
	store.Host
	Checked  bool
	Disabled string // why the host can't run this action
}

// stackChoice is a Compose stack offered on the new-change form.
type stackChoice struct {
	store.Stack
	Checked  bool
	Disabled string   // why the change can't include it
	Services []string // its Compose services, to pick from
	Picked   []string // the ones ticked; none is all of them
}

// containerChoice is a container offered on the new-change form, with its
// stack's classification for the filters.
type containerChoice struct {
	store.ContainerRow
	Checked                           bool
	Disabled                          string
	Environment, Category, Visibility string
}

// stackServices are the services ticked for a stack: its own field, or
// the plain one when the form is about one stack.
func stackServices(f url.Values, ciID string) []string {
	if svc := f["svc."+ciID]; len(svc) > 0 {
		return svc
	}
	if len(f["stack"]) == 1 {
		return f["service"]
	}
	return nil
}

// stackBlock says why a compose.* change can't include the stack, or "".
func stackBlock(spec action.Spec, model *store.ChangeModel, st store.Stack, h store.Host) string {
	if ok, why := st.Can(spec.Name); !ok {
		return why
	}
	if ok, why := h.Policy.Allows(spec.Name); !ok {
		return h.DisplayName() + ": " + why
	}
	if ok, why := spec.Supported(h.Capabilities); !ok {
		return h.DisplayName() + " can't do this: it " + why
	}
	if why := stackDirBlock(spec.Name, h); why != "" {
		return why
	}
	if model != nil && st.ModelID != model.ID {
		return "its updates don't run under this change model"
	}
	return ""
}

// operable lists the hosts the user may change, by ID.
func operable(p *Principal, hosts []store.Host) (map[string]store.Host, []string) {
	m := map[string]store.Host{}
	var ids []string
	for _, h := range hosts {
		if !h.Revoked && p.Grants.HasOn(rbac.Operator, h.GroupIDs) {
			m[h.ID] = h
			ids = append(ids, h.ID)
		}
	}
	return m, ids
}

// stackChoices lists the stacks on hosts the user may change, for a
// compose.* change; ticked ones that are gone are kept so the form can say
// why they can't be updated.
func (s *Server) stackChoices(ctx context.Context, spec action.Spec, model *store.ChangeModel, f url.Values,
	hosts map[string]store.Host, ids []string) ([]stackChoice, error) {
	stacks, err := s.store.ListStacks(ctx, ids)
	if err != nil {
		return nil, err
	}
	rows, err := s.store.ListContainers(ctx, ids)
	if err != nil {
		return nil, err
	}
	services := map[string][]string{}
	for _, c := range rows {
		if c.StackCI != "" && c.ComposeService != "" && !slices.Contains(services[c.StackCI], c.ComposeService) {
			services[c.StackCI] = append(services[c.StackCI], c.ComposeService)
		}
	}
	var out []stackChoice
	for _, st := range stacks {
		checked := slices.Contains(f["stack"], st.CIID)
		if !st.Present && !checked {
			continue
		}
		c := stackChoice{Stack: st, Checked: checked, Services: slices.Sorted(slices.Values(services[st.CIID])),
			Picked: stackServices(f, st.CIID), Disabled: stackBlock(spec, model, st, hosts[st.HostID])}
		out = append(out, c)
	}
	return out, nil
}

// containerChoices lists the containers on hosts the user may change, for
// container.restart.
func (s *Server) containerChoices(ctx context.Context, spec action.Spec, f url.Values, hosts map[string]store.Host,
	ids []string) ([]containerChoice, error) {
	rows, err := s.store.ListContainers(ctx, ids)
	if err != nil {
		return nil, err
	}
	stacks, err := s.store.ListStacks(ctx, ids)
	if err != nil {
		return nil, err
	}
	byCI := map[string]store.Stack{}
	for _, st := range stacks {
		byCI[st.CIID] = st
	}
	out := make([]containerChoice, 0, len(rows))
	for _, c := range rows {
		ch := containerChoice{ContainerRow: c, Checked: slices.Contains(f["container"], c.CIID)}
		if st, ok := byCI[c.StackCI]; ok {
			ch.Environment, ch.Category, ch.Visibility = st.Environment, st.Category, st.Visibility
		}
		h := hosts[c.HostID]
		if ok, why := h.Policy.Allows(spec.Name); !ok {
			ch.Disabled = h.DisplayName() + ": " + why
		} else if ok, why := spec.Supported(h.Capabilities); !ok {
			ch.Disabled = h.DisplayName() + " can't do this: it " + why
		}
		out = append(out, ch)
	}
	return out, nil
}

func (s *Server) changeNew(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	s.renderChangeForm(w, r, http.StatusOK, "")
}

// renderChangeForm shows the new-change form with the request's values.
func (s *Server) renderChangeForm(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	ctx := r.Context()
	p := principal(r)
	f := r.Form
	v := changeFormView{Form: f, Risks: action.Risks, Error: errMsg, CanApprove: p.Grants.HasAnywhere(rbac.Approver),
		Kind: f.Get("kind"), PlannedStart: f.Get("planned_start"), TZ: s.cfg.Location.String(),
		Envs: stackname.Environments, Categories: stackname.Categories, Visibilities: stackname.Visibilities}
	if v.Kind != store.KindEmergency {
		v.Kind = store.KindNormal
	}
	for _, n := range action.Names {
		if sp := action.MustGet(n); !sp.OwnForm {
			v.Actions = append(v.Actions, sp)
		}
	}
	if id := f.Get("model"); id != "" && f.Get("append") == "" {
		m, err := s.store.GetChangeModel(ctx, id)
		if err != nil || !m.Approved() {
			s.errorPage(w, r, http.StatusNotFound, "No such approved change model.")
			return
		}
		v.Model, v.Kind = &m, store.KindStandard
		f.Set("action", m.Action)
	}
	if id := f.Get("append"); id != "" {
		c, err := s.store.GetChange(ctx, id)
		if err != nil || !mayAddActions(p, c) {
			s.errorPage(w, r, http.StatusNotFound, "No such draft of yours to add an action to.")
			return
		}
		v.Append = &c
	}
	ws, err := s.store.ListWindows(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, w := range ws {
		if w.Kind == store.WindowKindWindow && w.Active {
			v.Windows = append(v.Windows, w)
		}
	}
	spec, ok := action.Get(f.Get("action"))
	if !ok {
		title := "New change"
		if v.Append != nil {
			title = "Add an action to " + v.Append.Ref()
		}
		s.pages.render(w, status, "change_new", s.data(r, title, v))
		return
	}
	v.Spec = spec
	hosts, err := s.visibleHosts(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mine, mineIDs := operable(p, hosts)
	risk := spec.Risk
	switch spec.Name {
	case action.ScriptRun:
		if v.Scripts, err = s.store.ListScripts(ctx); err != nil {
			s.serverError(w, r, err)
			return
		}
		v.Scripts = slices.DeleteFunc(v.Scripts, func(sc store.Script) bool { return sc.Archived })
		if id := f.Get("script"); id != "" {
			ver, _ := strconv.Atoi(f.Get("version"))
			if ver == 0 {
				if sc, err := s.store.GetScript(ctx, id); err == nil {
					ver = sc.Latest
				}
			}
			if sv, err := s.store.GetScriptVersion(ctx, id, ver); err == nil {
				v.Script = &sv
				risk = action.Risk(sv.Risk)
			}
		}
	case action.ContainerRestart:
		if v.Containers, err = s.containerChoices(ctx, spec, f, mine, mineIDs); err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, c := range v.Containers {
			if c.Checked && c.Disabled == "" {
				v.Picked++
			}
		}
	case action.ComposeDeploy, action.ComposeEdit:
		if v.Model != nil {
			s.errorPage(w, r, http.StatusNotFound, "No such approved change model.")
			return
		}
		if v.Files, err = s.stackFileFormView(r, spec, mine); err != nil {
			s.serverError(w, r, err)
			return
		}
		if v.Files.Block == "" {
			v.Picked = 1
		}
	case action.ComposePull, action.ComposeUpdate, action.ComposeStart, action.ComposeArchive, action.ComposeMove:
		if v.Stacks, err = s.stackChoices(ctx, spec, v.Model, f, mine, mineIDs); err != nil {
			s.serverError(w, r, err)
			return
		}
		if spec.Name == action.ComposeMove {
			v.Roots = moveRoots(v.Stacks, mine)
		}
		for _, c := range v.Stacks {
			if c.Checked && c.Disabled == "" {
				v.Picked++
			}
		}
	case action.PkgUpgrade:
		v.Packages = f.Get("packages")
		if v.Packages == "" {
			v.Packages = strings.Join(f["pkg"], "\n")
		}
	case action.K8sDeploy, action.K8sEdit:
		if v.Model != nil {
			s.errorPage(w, r, http.StatusNotFound, "No such approved change model.")
			return
		}
		if v.Manifest, err = s.manifestFormView(r, spec, mine); err != nil {
			s.serverError(w, r, err)
			return
		}
		if v.Manifest.Block == "" {
			v.Picked = 1
		}
	}
	if action.IsK8sWorkloadAction(spec.Name) {
		if v.Workloads, err = s.workloadChoices(r, spec, f, mine, mineIDs); err != nil {
			s.serverError(w, r, err)
			return
		}
		for i, c := range v.Workloads {
			if c.Checked && c.Disabled == "" {
				v.Picked++
				v.Workload = &v.Workloads[i].Workload
			}
		}
		if !singleWorkload(spec.Name) || v.Picked != 1 {
			v.Workload = nil
		}
		v.RollsOut = spec.Name == action.K8sRestart || spec.Name == action.K8sScale ||
			(spec.Name == action.K8sSetImage && v.Workload != nil && v.Workload.Kind != action.KindCronJob)
		if wl := v.Workload; wl != nil && spec.Name == action.K8sDeletePod {
			if wl.Kind == action.KindPod {
				v.Pods = []model.K8sPod{{Name: wl.Name}}
			} else if err := s.pollCluster(ctx, wl.HostID, model.PollK8sPods, action.CapK8sPods,
				model.K8sPodsRequest{Kind: wl.Kind, Namespace: wl.Namespace, Name: wl.Name}, &v.Pods); err != nil {
				v.PodsError = err.Error()
			}
		}
	}
	if v.Model != nil {
		risk = action.Risk(v.Model.Risk)
	}
	checked := f["host"]
	n := v.Picked
	for _, h := range hosts {
		if h.Revoked || !p.Grants.HasOn(rbac.Operator, h.GroupIDs) {
			continue
		}
		if spec.Name == action.ContainerRestart || spec.Category == action.CategoryCompose ||
			spec.Category == action.CategoryKubernetes {
			break // they pick containers, stacks, workloads or a cluster, not hosts
		}
		t := targetHost{Host: h, Checked: slices.Contains(checked, h.ID)}
		if ok, why := h.Policy.Allows(spec.Name); !ok {
			t.Disabled = why
		} else if ok, why := spec.Supported(h.Capabilities); !ok {
			t.Disabled = why
		} else if v.Model != nil && action.NeedsPin(spec.Name, v.Model.Params) && !slices.Contains(h.Capabilities, action.CapPkgPin) {
			t.Disabled = "its agent can't pin versions; update it"
		}
		if t.Checked && t.Disabled == "" {
			n++
			if slices.Contains(h.Capabilities, "image-based") {
				v.ImageBased = true
			}
		}
		v.Hosts = append(v.Hosts, t)
	}
	v.Risk = action.SuggestRisk([]action.Risk{risk}, n)
	if rk, err := action.ParseRisk(f.Get("risk")); err == nil {
		v.Risk = rk
	}
	v.Title = f.Get("title")
	title := "New change: " + spec.Label
	switch {
	case v.Model != nil:
		title = "New Standard change: " + v.Model.Name
	case v.Append != nil:
		title = v.Append.Ref() + ", step " + strconv.Itoa(len(v.Append.Stages())+1) + ": " + spec.Label
	}
	s.pages.render(w, status, "change_new", s.data(r, title, v))
}

// plannedAction is one action of a change expanded to its plan steps, as
// the form or the API asked for it.
type plannedAction struct {
	spec      action.Spec
	steps     []store.PlanStep
	cis       []string // affected CIs beside the hosts
	objects   []string // their names, for the title
	targets   []string // the hosts, by ID
	names     []string // and by name
	risk      action.Risk
	revs      []store.ComposeRevision
	manifests []store.Manifest
}

// plannedActions are the actions of a change, in order: each one is a
// stage of its own, run once the one before has ended.
type plannedActions []plannedAction

func (as plannedActions) steps() []store.PlanStep {
	var out []store.PlanStep
	for i, a := range as {
		for _, st := range a.steps {
			st.Stage = i
			out = append(out, st)
		}
	}
	return out
}

func (as plannedActions) targets() []string {
	var out []string
	for _, a := range as {
		out = append(out, a.targets...)
	}
	return slices.Compact(slices.Sorted(slices.Values(out)))
}

// suggestRisk is the change's risk from its actions' (action.SuggestRisk).
func (as plannedActions) suggestRisk() action.Risk {
	var risks []action.Risk
	steps := 0
	for _, a := range as {
		risks = append(risks, a.risk)
		steps += len(a.steps)
	}
	return action.SuggestRisk(risks, max(len(as.targets()), steps))
}

// title is the change's title when its requester gave none: its actions'
// in order, "Run script x on a, then update stack y on a".
func (as plannedActions) title() string {
	var parts []string
	for i, a := range as {
		t := changeTitle(a.spec, a.steps, a.objects, a.names)
		if i > 0 && t != "" {
			t = strings.ToLower(t[:1]) + t[1:]
		}
		parts = append(parts, t)
	}
	return strings.Join(parts, ", then ")
}

// newChange fills in what the actions make of a change.
func (as plannedActions) newChange(nc *store.NewChange) {
	nc.Steps = as.steps()
	for _, a := range as {
		nc.CIs = append(nc.CIs, a.cis...)
		nc.Revisions = append(nc.Revisions, a.revs...)
		nc.Manifests = append(nc.Manifests, a.manifests...)
	}
}

// changeActions is the action as an addition to a draft.
func (a plannedAction) changeActions() store.ChangeActions {
	return store.ChangeActions{Steps: a.steps, CIs: a.cis, Revisions: a.revs, Manifests: a.manifests,
		Risk: plannedActions{a}.suggestRisk()}
}

func (s *Server) changeCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	ctx := r.Context()
	p := principal(r)
	f := r.Form
	fail := func(msg string) { s.renderChangeForm(w, r, http.StatusUnprocessableEntity, msg) }
	spec, ok := action.Get(f.Get("action"))
	if !ok {
		fail("Pick an action.")
		return
	}
	hosts, err := s.hostIndex(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var model *store.ChangeModel
	if id := f.Get("model"); id != "" {
		m, err := s.store.GetChangeModel(ctx, id)
		if err != nil || !m.Approved() || m.Action != spec.Name {
			fail("That change model isn't approved (any more).")
			return
		}
		model = &m
	}
	a, msg := s.formAction(r, spec, model, hosts)
	if msg != "" {
		fail(msg)
		return
	}
	targets := a.targets
	kind := store.KindNormal
	switch {
	case model != nil:
		kind = store.KindStandard
	case f.Get("kind") == store.KindEmergency:
		kind = store.KindEmergency
	}
	// "more" saves a draft and goes on to its next action.
	more := f.Get("submit") == "more" && model == nil
	draft := (f.Get("submit") == "draft" || more) && model == nil
	selfApprove := f.Get("submit") == "approve" && model == nil
	if selfApprove && !canOnAll(p.Grants, rbac.Approver, targets, hosts) {
		fail("Approving needs the approver role on every host in the change; submit it for approval instead.")
		return
	}
	risk := a.risk
	if rk, err := action.ParseRisk(f.Get("risk")); err == nil && model == nil {
		risk = rk
	} else if model == nil {
		risk = plannedActions{a}.suggestRisk()
	}
	nc := store.NewChange{
		Kind: kind, Justification: strings.TrimSpace(f.Get("justification")), Risk: risk,
		BackoutPlan: strings.TrimSpace(f.Get("backout_plan")), TestPlan: strings.TrimSpace(f.Get("test_plan")),
		StopOnFailure: f.Get("stop_on_failure") != "" || f.Get("stop_on_failure_set") == "",
		SelfApprove:   selfApprove, Draft: draft, WindowID: f.Get("window"), OnWindowEnd: store.WindowCarryOver,
	}
	plannedActions{a}.newChange(&nc)
	if model != nil {
		nc.ModelID = model.ID
	}
	if f.Get("on_window_end") == store.WindowFail {
		nc.OnWindowEnd = store.WindowFail
	}
	nc.RequiredApprovals, _ = strconv.Atoi(f.Get("approvals"))
	concurrency, _ := strconv.Atoi(f.Get("concurrency"))
	nc.Concurrency = max(concurrency, 1)
	if impact, err := action.ParseRisk(f.Get("impact")); err == nil {
		nc.Impact = impact
	}
	if v := strings.TrimSpace(f.Get("planned_start")); v != "" {
		t, err := time.ParseInLocation("2006-01-02T15:04", v, s.cfg.Location)
		if err != nil {
			fail("The planned start isn't a date and time.")
			return
		}
		if t.Before(time.Now().Add(-time.Minute)) {
			fail("The planned start is in the past; leave it empty to start once approved.")
			return
		}
		nc.PlannedStart = t
	}
	if err := s.changes.CheckStart(ctx, store.Change{Kind: kind, PlannedStart: nc.PlannedStart, WindowID: nc.WindowID,
		HostIDs: targets}, time.Now()); err != nil {
		fail(strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + ".")
		return
	}
	nc.Title = strings.TrimSpace(f.Get("title"))
	if nc.Title == "" {
		nc.Title = plannedActions{a}.title()
	}
	if len(nc.Title) > 200 {
		nc.Title = nc.Title[:200]
	}
	c, err := s.store.CreateChange(ctx, s.actor(r), nc)
	if errors.Is(err, store.ErrModel) {
		fail("That change model isn't approved (any more).")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if more {
		http.Redirect(w, r, s.url("/changes/new?append="+url.QueryEscape(c.ID)), http.StatusSeeOther)
		return
	}
	if c.State != store.ChangeSubmitted && c.State != store.ChangeDraft {
		s.nudgeJobs()
		// The dispatcher starts it at once unless a window or freeze holds
		// it; give it a moment so the job page has something to show.
		startsNow := c.WindowID == "" && c.PlannedStart.IsZero() &&
			s.changes.CheckStart(ctx, store.Change{Kind: kind, PlannedStart: time.Now(), HostIDs: targets}, time.Now()) == nil
		if s.jobs != nil && startsNow && c.Jobs == 1 {
			if jobs, err := s.store.ListJobs(ctx, store.JobFilter{ChangeID: c.ID}); err == nil && len(jobs) == 1 {
				http.Redirect(w, r, s.url("/jobs/"+jobs[0].ID), http.StatusSeeOther)
				return
			}
		}
	}
	switch {
	case draft:
		msg = c.Ref() + " saved as a draft. Add more actions, or submit it when it's ready."
	case kind == store.KindStandard:
		msg = c.Ref() + " approved by its change model " + model.Name + "."
	case selfApprove:
		msg = c.Ref() + " approved by you (self-approval, recorded as such)."
	default:
		msg = c.Ref() + " submitted. It runs once " + plural(c.RequiredApprovals, "approver approves", "approvers approve") + " it."
	}
	if c.State != store.ChangeSubmitted && c.State != store.ChangeDraft {
		switch {
		case c.WindowID != "":
			msg += " It runs in maintenance window " + c.WindowName + "."
		case !c.PlannedStart.IsZero():
			msg += " It starts at its planned time."
		default:
			msg += " Its jobs are starting."
		}
	}
	s.backToChange(w, r, c.ID, "notice", msg)
}

// mayAddActions reports whether the user may add actions to the change:
// it's a draft, and theirs.
func mayAddActions(p *Principal, c store.Change) bool {
	return c.State == store.ChangeDraft && c.RequestedBy != "" && c.RequestedBy == p.User.ID
}

// changeAddActions adds the form's action to a draft as its next step.
func (s *Server) changeAddActions(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	c, hosts, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	if !mayAddActions(principal(r), c) {
		s.backToChange(w, r, c.ID, "error", "Only its requester adds actions to a change, while it's a draft.")
		return
	}
	f := r.Form
	f.Set("append", c.ID)
	f.Del("model")
	fail := func(msg string) { s.renderChangeForm(w, r, http.StatusUnprocessableEntity, msg) }
	spec, ok := action.Get(f.Get("action"))
	if !ok {
		fail("Pick an action.")
		return
	}
	a, msg := s.formAction(r, spec, nil, hosts)
	if msg != "" {
		fail(msg)
		return
	}
	c, err := s.store.AddChangeActions(r.Context(), s.actor(r), c.ID, a.changeActions())
	if errors.Is(err, store.ErrState) {
		s.backToChange(w, r, r.PathValue("id"), "error", "Only its requester adds actions to a change, while it's a draft.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if f.Get("submit") == "more" {
		http.Redirect(w, r, s.url("/changes/new?append="+url.QueryEscape(c.ID)), http.StatusSeeOther)
		return
	}
	stages := c.Stages()
	s.backToChange(w, r, c.ID, "notice", fmt.Sprintf("Added step %d: %s. It runs once step %d has ended. Submit the draft when it's ready.",
		len(stages), plannedActions{a}.title(), len(stages)-1))
}

// formAction reads the form's action and its targets. It returns a
// message for the form when they don't make an action the user may run.
func (s *Server) formAction(r *http.Request, spec action.Spec, model *store.ChangeModel, hosts map[string]store.Host) (plannedAction, string) {
	ctx := r.Context()
	p := principal(r)
	f := r.Form
	a := plannedAction{spec: spec}
	// Compose changes and container restarts pick stacks or containers, and
	// get a step for each; their hosts follow. Deploys and edits carry their
	// stack's files.
	var stacks []store.Stack
	var containers []store.ContainerRow
	var fileStep *store.PlanStep
	var fileCI, fileObject string
	var wsteps []store.PlanStep
	var wcis, wobjects []string
	switch {
	case spec.Name == action.K8sDeploy || spec.Name == action.K8sEdit:
		if model != nil {
			return a, "Kubernetes manifests don't come from change models."
		}
		in := formManifest(f)
		step, rev, ci, err := s.manifestPlan(r, spec, in, hosts)
		if err != nil {
			return a, sentence(err)
		}
		fileStep, a.manifests, fileCI, fileObject = &step, []store.Manifest{rev}, ci, rev.Bundle
		f["host"] = step.HostIDs
	case action.IsK8sWorkloadAction(spec.Name):
		if model != nil {
			return a, "Kubernetes actions don't come from change models."
		}
		ws, err := s.loadWorkloads(r, spec, f["workload"], hosts)
		if err != nil {
			return a, sentence(err)
		}
		var one *store.Workload
		if singleWorkload(spec.Name) {
			one = &ws[0]
		}
		if wsteps, wcis, wobjects, err = workloadSteps(spec, ws, formK8sInput(f, one)); err != nil {
			return a, sentence(err)
		}
		f["host"] = nil
		for _, wl := range ws {
			f["host"] = append(f["host"], wl.HostID)
		}
	case spec.OwnForm:
		if model != nil {
			return a, "Deploys and edits of Compose stacks don't come from change models."
		}
		step, rev, ci, object, err := s.stackFilesPlan(r, spec, formStackFiles(f), hosts)
		if err != nil {
			return a, strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + "."
		}
		fileStep, a.revs, fileCI, fileObject = &step, []store.ComposeRevision{rev}, ci, object
		f["host"] = step.HostIDs
	case spec.Category == action.CategoryCompose:
		f["host"] = nil
		for _, id := range slices.Compact(slices.Sorted(slices.Values(f["stack"]))) {
			st, err := s.store.GetStack(ctx, id)
			if err != nil {
				return a, "One of the Compose stacks is gone; pick them again."
			}
			if ok, why := st.Can(spec.Name); !ok {
				return a, "Baseline can't " + stackVerb(spec.Name) + " " + st.Project + " on " + st.Hostname + ": " + why + "."
			}
			if model != nil && st.ModelID != model.ID {
				return a, st.Project + "'s updates don't run under that change model; an approver sets it on the stack's page."
			}
			stacks = append(stacks, st)
			f["host"] = append(f["host"], st.HostID)
		}
		if len(stacks) == 0 {
			return a, "Pick at least one Compose stack."
		}
		slices.SortFunc(stacks, func(a, b store.Stack) int {
			return strings.Compare(strings.ToLower(a.Hostname)+"\x00"+a.Project, strings.ToLower(b.Hostname)+"\x00"+b.Project)
		})
	case spec.Name == action.ContainerRestart:
		f["host"] = nil
		for _, id := range slices.Compact(slices.Sorted(slices.Values(f["container"]))) {
			c, err := s.store.GetContainer(ctx, id)
			if err != nil {
				return a, "One of the containers is gone; pick them again."
			}
			containers = append(containers, c)
			f["host"] = append(f["host"], c.HostID)
		}
		if len(containers) == 0 {
			return a, "Pick at least one container."
		}
		slices.SortFunc(containers, func(a, b store.ContainerRow) int {
			return strings.Compare(strings.ToLower(a.Hostname)+"\x00"+a.Name, strings.ToLower(b.Hostname)+"\x00"+b.Name)
		})
	}
	targets := slices.Compact(slices.Sorted(slices.Values(f["host"])))
	if len(targets) == 0 {
		return a, "Pick at least one host."
	}
	names, err := checkTargets(p.Grants, spec, targets, hosts)
	if err != nil {
		return a, strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + "."
	}
	var steps []store.PlanStep
	var cis, objects []string // affected CIs beside the hosts, and their names
	var risk action.Risk
	switch {
	case fileStep != nil:
		steps, risk, objects = []store.PlanStep{*fileStep}, spec.Risk, []string{fileObject}
		if fileCI != "" {
			cis = []string{fileCI}
		}
	case wsteps != nil:
		steps, cis, objects, risk = wsteps, wcis, wobjects, spec.Risk
	case stacks != nil:
		for _, st := range stacks {
			var step store.PlanStep
			if model != nil {
				step, risk, err = s.modelStep(*model, &st)
			} else {
				step, risk, err = s.planStep(r, spec, &st)
			}
			if err == nil {
				err = checkDest(step, hosts[st.HostID])
			}
			if err != nil {
				return a, st.Project + ": " + err.Error()
			}
			step.HostIDs = []string{st.HostID}
			steps, cis, objects = append(steps, step), append(cis, st.CIID), append(objects, st.Project)
		}
		if spec.Name == action.ComposeUpdate {
			if steps, cis, objects, err = s.withGroups(ctx, p.Grants, hosts, model, stacks, steps); err == nil {
				targets = stepHosts(steps)
				names, err = checkTargets(p.Grants, spec, targets, hosts)
			}
			if err != nil {
				return a, sentence(err)
			}
		}
	case containers != nil:
		for _, c := range containers {
			raw, _ := json.Marshal(action.ContainerParams{Engine: c.Engine, Name: c.Name})
			norm, err := action.Validate(spec.Name, raw)
			if err != nil {
				return a, c.Name + ": " + err.Error()
			}
			steps = append(steps, store.PlanStep{Action: spec.Name, Params: norm, Summary: action.Describe(spec.Name, norm),
				HostIDs: []string{c.HostID}})
			cis, objects = append(cis, c.CIID), append(objects, c.Name)
		}
		risk = spec.Risk
	default:
		var step store.PlanStep
		if model != nil {
			step, risk, err = s.modelStep(*model, nil)
			if err == nil && action.NeedsPin(spec.Name, step.Params) {
				for _, id := range targets {
					if !slices.Contains(hosts[id].Capabilities, action.CapPkgPin) {
						err = errors.New(hosts[id].DisplayName() + "'s agent can't pin versions; update it")
					}
				}
			}
		} else {
			step, risk, err = s.planStep(r, spec, nil)
		}
		if err != nil {
			return a, err.Error()
		}
		step.HostIDs = targets
		steps = []store.PlanStep{step}
	}
	a.steps, a.cis, a.objects, a.targets, a.names, a.risk = steps, cis, objects, targets, names, risk
	return a, ""
}

// modelStep is the plan step of a Standard change from its model; stack is
// the stack for compose.* models.
func (s *Server) modelStep(m store.ChangeModel, stack *store.Stack) (store.PlanStep, action.Risk, error) {
	params := []byte(m.Params)
	if m.Action == action.ComposePull || m.Action == action.ComposeUpdate {
		var err error
		if params, err = change.StackParams(m.Action, m.Params, *stack, nil); err != nil {
			return store.PlanStep{}, "", err
		}
	}
	step := store.PlanStep{Action: m.Action, Params: params, Summary: action.Describe(m.Action, params),
		ScriptID: m.ScriptID, ScriptVersion: m.ScriptVersion}
	return step, action.Risk(m.Risk), nil
}

// planStep reads the action's parameters from the form. It returns the
// step (hosts not set) and the action's risk class. stack is the stack of
// compose.* actions; a change model's form has none.
func (s *Server) planStep(r *http.Request, spec action.Spec, stack *store.Stack) (store.PlanStep, action.Risk, error) {
	f := r.Form
	step := store.PlanStep{Action: spec.Name}
	risk := spec.Risk
	var params any
	switch spec.Name {
	case action.PkgUpgrade:
		pkgs := strings.Fields(f.Get("packages"))
		if f.Get("packages") == "" {
			pkgs = f["pkg"]
		}
		params = action.UpgradeParams{Mode: f.Get("mode"), Packages: pkgs, Exclude: splitList(f.Get("exclude")), Reboot: f.Get("reboot")}
	case action.ServiceRestart, action.ServiceStart, action.ServiceStop:
		params = action.UnitParams{Unit: strings.TrimSpace(f.Get("unit"))}
	case action.ComposePull, action.ComposeUpdate, action.ComposeStart, action.ComposeArchive, action.ComposeMove:
		p := action.ComposeParams{Services: f["service"]}
		if stack != nil {
			p.Services = stackServices(f, stack.CIID)
		}
		if spec.Name == action.ComposeStart || spec.Name == action.ComposeArchive || spec.Name == action.ComposeMove {
			p.Services = nil
		}
		if spec.Name != action.ComposePull && spec.Name != action.ComposeArchive {
			p.HealthTimeout, _ = strconv.Atoi(f.Get("health_timeout"))
		}
		if spec.Name == action.ComposeMove {
			p.Dest = f.Get("dest")
			// The default limit stays unset, so agents without
			// CapComposeMoveTimeout still take the move.
			if minutes, _ := strconv.Atoi(f.Get("timeout_m")); minutes > 0 && time.Duration(minutes)*time.Minute != action.MustGet(action.ComposeMove).Timeout {
				p.Timeout = minutes * 60
			}
		}
		if stack == nil {
			raw, _ := json.Marshal(p)
			norm, err := change.ModelParams(spec.Name, raw)
			if err != nil {
				return step, risk, err
			}
			step.Params, step.Summary = norm, spec.Label
			return step, risk, nil
		}
		p.Engine, p.Project = stack.Engine, stack.Project
		params = p
	case action.HostReboot:
		delay, err := strconv.Atoi(f.Get("delay_s"))
		if err != nil {
			delay = action.DefaultRebootDelay
		}
		params = action.RebootParams{DelaySeconds: delay}
	case action.ScriptRun:
		ver, _ := strconv.Atoi(f.Get("version"))
		sv, err := s.store.GetScriptVersion(r.Context(), f.Get("script"), ver)
		if err != nil {
			return step, risk, errors.New("pick a script")
		}
		if sv.ScriptArchive {
			return step, risk, errors.New("that script is archived")
		}
		args := map[string]string{}
		for _, prm := range sv.Params {
			if v := strings.TrimSpace(f.Get("arg_" + prm.Name)); v != "" {
				args[prm.Name] = v
			}
		}
		if _, _, err := action.ScriptArgs(sv.Params, args); err != nil {
			return step, risk, err
		}
		minutes, _ := strconv.Atoi(f.Get("timeout_m"))
		params = action.ScriptParams{ScriptID: sv.ScriptID, Name: sv.ScriptName, Version: sv.Version, Args: args, Timeout: minutes * 60}
		step.ScriptID, step.ScriptVersion = sv.ScriptID, sv.Version
		risk = action.Risk(sv.Risk)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return step, risk, err
	}
	norm, err := action.Validate(spec.Name, raw)
	if err != nil {
		return step, risk, err
	}
	step.Params = norm
	step.Summary = action.Describe(spec.Name, norm)
	return step, risk, nil
}

// stackVerb is what a compose.* action does to a stack, for messages.
func stackVerb(act string) string {
	switch act {
	case action.ComposeStart:
		return "start"
	case action.ComposeArchive:
		return "archive"
	case action.ComposeMove:
		return "move"
	case action.ComposePull:
		return "pull the images of"
	}
	return "update"
}

// sentence is an error as a message on the form: capitalized, with a full
// stop.
func sentence(err error) string {
	m := err.Error()
	if m == "" {
		return m
	}
	m = strings.ToUpper(m[:1]) + m[1:]
	if !strings.HasSuffix(m, ".") {
		m += "."
	}
	return m
}

// splitList splits on commas and whitespace.
func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' })
}

// changeTitle is a change's title when its requester gave none: its one
// step on its hosts, or what its steps act on.
func changeTitle(spec action.Spec, steps []store.PlanStep, objects, hosts []string) string {
	if len(steps) == 1 {
		return steps[0].Summary + " on " + hostList(hosts)
	}
	what := plural(len(objects), "container")
	switch spec.Name {
	case action.ComposeUpdate:
		what = "Update " + plural(len(objects), "Compose stack")
	case action.ComposePull:
		what = "Pull the images of " + plural(len(objects), "Compose stack")
	case action.ComposeStart:
		what = "Start " + plural(len(objects), "Compose stack")
	case action.ComposeArchive:
		what = "Archive " + plural(len(objects), "Compose stack")
	case action.ComposeMove:
		what = "Move " + plural(len(objects), "Compose stack")
	case action.ContainerRestart:
		what = "Restart " + what
	case action.K8sRestart:
		what = "Restart " + plural(len(objects), "Kubernetes workload")
	case action.K8sScale:
		what = "Scale " + plural(len(objects), "Kubernetes workload")
	case action.K8sSuspend:
		what = "Suspend " + plural(len(objects), "CronJob")
	case action.K8sResume:
		what = "Resume " + plural(len(objects), "CronJob")
	case action.K8sTrigger:
		what = "Run " + plural(len(objects), "CronJob")
	}
	if len(objects) <= 3 {
		what += " (" + strings.Join(objects, ", ") + ")"
	}
	return what + " on " + hostList(hosts)
}

func hostList(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%d hosts", len(names))
}
