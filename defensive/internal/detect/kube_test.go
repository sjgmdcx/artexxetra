package detect

import (
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/cloudlog"
)

// All events here are constructed, and read as a cluster's audit log would be.

func TestKubernetesAttacksAreDetected(t *testing.T) {
	var tr traffic
	call := func(at time.Duration, user, verb, resource, sub, sent string, code string) {
		line := `{"apiVersion":"audit.k8s.io/v1","stage":"ResponseComplete","verb":"` + verb + `","requestReceivedTimestamp":"` +
			start.Add(at).Format(time.RFC3339) + `","user":{"username":"` + user + `"},"sourceIPs":["192.0.2.1"],"responseStatus":{"code":` + code +
			`},"objectRef":{"resource":"` + resource + `","subresource":"` + sub + `"}` + sent + `}`
		e, err := cloudlog.ParseKubernetes(line)
		if err != nil {
			t.Fatal(err)
		}
		e.Host = "cluster"
		tr.events = append(tr.events, e)
	}
	const taken = "system:serviceaccount:shop:web"
	call(0, taken, "create", "selfsubjectrulesreviews", "", "", "201")
	call(time.Second, taken, "create", "pods", "exec", "", "101")
	call(2*time.Second, "system:anonymous", "list", "secrets", "", "", "200")
	call(3*time.Second, taken, "create", "pods", "", `,"requestObject":{"spec":{"hostPID":true}}`, "201")
	call(4*time.Second, taken, "create", "clusterrolebindings", "", `,"requestObject":{"roleRef":{"name":"cluster-admin"}}`, "201")
	// Refused, so nothing came of it.
	call(5*time.Second, "system:anonymous", "list", "pods", "", "", "403")
	found := map[string]int{}
	for _, d := range tr.detections(t) {
		found[d.Rule]++
	}
	for id := range kubeMatches {
		if found[id] != 1 {
			t.Errorf("%s: %d detections", id, found[id])
		}
	}
}
