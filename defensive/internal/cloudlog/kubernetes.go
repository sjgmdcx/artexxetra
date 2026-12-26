package cloudlog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// kubeEvent is what is read from a Kubernetes audit event. Of the object that
// was sent, only the settings that hand over the node or the cluster are read,
// so what a secret holds never is.
type kubeEvent struct {
	Version  string   `json:"apiVersion"`
	Stage    string   `json:"stage"`
	Verb     string   `json:"verb"`
	URI      string   `json:"requestURI"`
	Time     string   `json:"requestReceivedTimestamp"`
	Sources  []string `json:"sourceIPs"`
	Agent    string   `json:"userAgent"`
	User     kubeUser `json:"user"`
	As       kubeUser `json:"impersonatedUser"`
	Response struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	Object struct {
		Resource    string `json:"resource"`
		Subresource string `json:"subresource"`
	} `json:"objectRef"`
	Sent json.RawMessage `json:"requestObject"`
}

type kubeUser struct {
	Name string `json:"username"`
}

type podSpec struct {
	HostPID     bool `json:"hostPID"`
	HostNetwork bool `json:"hostNetwork"`
	Containers  []struct {
		Security struct {
			Privileged bool `json:"privileged"`
		} `json:"securityContext"`
	} `json:"containers"`
	Volumes []struct {
		HostPath *struct{} `json:"hostPath"`
	} `json:"volumes"`
}

func (p podSpec) reachesNode() bool {
	for _, c := range p.Containers {
		if c.Security.Privileged {
			return true
		}
	}
	for _, v := range p.Volumes {
		if v.HostPath != nil {
			return true
		}
	}
	return p.HostPID || p.HostNetwork
}

// Marks that are added to an action when what was sent shows them.
const (
	Privileged   = " (privileged)"
	ClusterAdmin = " (cluster-admin)"
)

// Paths that anyone may ask by default.
var publicPaths = []string{"/healthz", "/livez", "/readyz", "/version"}

var workloads = []string{"deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs"}

// ParseKubernetes reads one Kubernetes audit event. The caller sets the event's
// Host to the name of the cluster. An event that no rule would use is returned
// as an error, so it is counted as skipped and not stored.
func ParseKubernetes(text string) (event.Event, error) {
	var k kubeEvent
	if err := json.Unmarshal([]byte(text), &k); err != nil || !strings.HasPrefix(k.Version, "audit.k8s.io/") {
		return event.Event{}, errors.New("not a Kubernetes audit event in one JSON object")
	}
	at, err := time.Parse(time.RFC3339, k.Time)
	if err != nil || k.Verb == "" || k.User.Name == "" {
		return event.Event{}, errors.New("requestReceivedTimestamp, verb or user is missing")
	}
	resource := k.Object.Resource
	if k.Object.Subresource != "" {
		resource += "/" + k.Object.Subresource
	}
	// A shell stays open for as long as it is used, so it is read as it starts.
	long := k.Object.Subresource == "exec" || k.Object.Subresource == "attach"
	user := k.User.Name
	if k.As.Name != "" {
		user = k.As.Name
	}
	// The cluster's own parts, which are not service accounts.
	system := strings.HasPrefix(user, "system:") && user != "system:anonymous" &&
		!strings.HasPrefix(user, "system:serviceaccount:")
	switch {
	case k.Stage != "ResponseComplete" && !(long && k.Stage == "ResponseStarted"):
		return event.Event{}, event.LeftOut("left out: not the end of a request")
	case k.Verb == "watch" || k.Object.Resource == "leases" || k.Object.Resource == "events":
		return event.Event{}, event.LeftOut("left out: routine traffic")
	}
	if resource == "" {
		path, _, _ := strings.Cut(k.URI, "?")
		if slices.ContainsFunc(publicPaths, func(p string) bool { return path == p || strings.HasPrefix(path, p+"/") }) {
			return event.Event{}, event.LeftOut("left out: a public path")
		}
		resource = path
	}
	action := "k8s:" + k.Verb + " " + resource
	// Controllers make pods on others' behalf, so what was asked for is judged
	// when a person or a service account asks.
	if (k.Verb == "create" || k.Verb == "update" || k.Verb == "patch") && len(k.Sent) > 0 && !system &&
		!strings.HasPrefix(user, "system:serviceaccount:kube-system:") {
		var sent struct {
			Spec struct {
				podSpec
				Template struct {
					Spec podSpec `json:"spec"`
				} `json:"template"`
				Job struct {
					Spec struct {
						Template struct {
							Spec podSpec `json:"spec"`
						} `json:"template"`
					} `json:"spec"`
				} `json:"jobTemplate"`
			} `json:"spec"`
			Role struct {
				Name string `json:"name"`
			} `json:"roleRef"`
		}
		// A patch can be a list, which says nothing here.
		if json.Unmarshal(k.Sent, &sent) == nil {
			switch {
			case (k.Object.Resource == "pods" || slices.Contains(workloads, k.Object.Resource)) && k.Object.Subresource == "" &&
				(sent.Spec.reachesNode() || sent.Spec.Template.Spec.reachesNode() || sent.Spec.Job.Spec.Template.Spec.reachesNode()):
				action += Privileged
			case strings.HasSuffix(k.Object.Resource, "rolebindings") && sent.Role.Name == "cluster-admin":
				action += ClusterAdmin
			}
		}
	}
	c := &event.Cloud{Action: clean(action), Result: event.Success, UserAgent: clean(k.Agent)}
	switch code := k.Response.Code; {
	case code == 401 || code == 403:
		c.Result = event.Denied
	case code >= 400:
		c.Result = event.Failure
	}
	e := event.Event{Time: at.UTC(), Kind: event.KindCloud, User: clean(user), Cloud: c}
	// The first address is the client's. The API server's own calls have none worth keeping.
	if len(k.Sources) > 0 {
		if a, err := netip.ParseAddr(k.Sources[0]); err == nil && !a.IsLoopback() {
			e.Source = a.Unmap().WithZone("")
		}
	}
	return e, nil
}
