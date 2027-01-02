package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/access"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// accessList is everything the Users section shows: people, roles, groups and policies.
func (cfg Config) accessList(w http.ResponseWriter, r *http.Request) {
	users, err := cfg.Store.Identities(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	roles, err := cfg.Store.Roles(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	groups, err := cfg.Store.Groups(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	type policy struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
	}
	var policies []policy
	for _, name := range access.PolicyNames() {
		perms, _ := access.PolicyPermissions(name)
		policies = append(policies, policy{Name: name, Permissions: perms})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users": users, "roles": roles, "groups": groups,
		"policies": policies, "permissions": access.Permissions,
	})
}

// signInSettings shows how sign-in is set up. The client secret is never shown.
func (cfg Config) signInSettings(w http.ResponseWriter, r *http.Request) {
	type settings struct {
		Enabled       bool     `json:"enabled"`
		Issuer        string   `json:"issuer,omitempty"`
		ClientID      string   `json:"clientID,omitempty"`
		RedirectURL   string   `json:"redirectURL,omitempty"`
		ClientSecret  bool     `json:"clientSecret"`
		FirstAdmin    bool     `json:"firstAdmin"`
		RequireFactor bool     `json:"requireFactor"`
		HostNames     []string `json:"hostNames"`
		SessionHours  int      `json:"sessionHours"`
	}
	out := settings{HostNames: cfg.HostNames, SessionHours: int(sessionLength / time.Hour)}
	if out.HostNames == nil {
		out.HostNames = []string{}
	}
	if a := cfg.Auth; a != nil {
		out.Enabled = true
		out.Issuer = a.issuer
		out.ClientID = a.oauth.ClientID
		out.RedirectURL = a.oauth.RedirectURL
		out.ClientSecret = a.oauth.ClientSecret != ""
		out.FirstAdmin = a.firstAdmin != ""
		out.RequireFactor = a.requireFactor
	}
	writeJSON(w, http.StatusOK, out)
}

// storeError says what went wrong with a change to people, roles or groups.
func storeError(w http.ResponseWriter, err error) {
	var invalid *store.InvalidError
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, store.ErrLastAdmin), errors.Is(err, store.ErrUnknown):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.As(err, &invalid):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": invalid.Message})
	default:
		serverError(w, err)
	}
}

func identityID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "that person is not there any more"})
		return 0, false
	}
	return id, true
}

// done writes the answer to a change, which is nothing but ok when it worked.
func done(w http.ResponseWriter, err error) {
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (cfg Config) setUserRoles(w http.ResponseWriter, r *http.Request) {
	id, ok := identityID(w, r)
	var in struct {
		Roles []string `json:"roles"`
	}
	if !ok || !readJSON(w, r, &in) {
		return
	}
	done(w, cfg.Store.SetRoles(r.Context(), id, in.Roles))
}

func (cfg Config) setUserGroups(w http.ResponseWriter, r *http.Request) {
	id, ok := identityID(w, r)
	var in struct {
		Groups []string `json:"groups"`
	}
	if !ok || !readJSON(w, r, &in) {
		return
	}
	done(w, cfg.Store.SetGroups(r.Context(), id, in.Groups))
}

func (cfg Config) setUserDisabled(w http.ResponseWriter, r *http.Request) {
	id, ok := identityID(w, r)
	var in struct {
		Disabled bool `json:"disabled"`
	}
	if !ok || !readJSON(w, r, &in) {
		return
	}
	done(w, cfg.Store.SetDisabled(r.Context(), id, in.Disabled))
}

func (cfg Config) removeUser(w http.ResponseWriter, r *http.Request) {
	id, ok := identityID(w, r)
	if !ok {
		return
	}
	done(w, cfg.Store.RemoveIdentity(r.Context(), id))
}

func (cfg Config) saveRole(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string   `json:"name"`
		Policies []string `json:"policies"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	done(w, cfg.Store.SaveRole(r.Context(), in.Name, in.Policies))
}

func (cfg Config) removeRole(w http.ResponseWriter, r *http.Request) {
	done(w, cfg.Store.RemoveRole(r.Context(), r.PathValue("name")))
}

func (cfg Config) saveGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  string   `json:"name"`
		Roles []string `json:"roles"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	done(w, cfg.Store.SaveGroup(r.Context(), in.Name, in.Roles))
}

func (cfg Config) removeGroup(w http.ResponseWriter, r *http.Request) {
	done(w, cfg.Store.RemoveGroup(r.Context(), r.PathValue("name")))
}
