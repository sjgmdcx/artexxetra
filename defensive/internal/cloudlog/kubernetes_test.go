package cloudlog

import (
	"strings"
	"testing"
)

// All events here are constructed.

func kube(stage, verb, user, object, extra string) string {
	return `{"apiVersion":"audit.k8s.io/v1","kind":"Event","stage":"` + stage + `","verb":"` + verb + `","requestReceivedTimestamp":"2026-12-25T10:00:00.5Z",` +
		`"user":{"username":"` + user + `"},"sourceIPs":["192.0.2.5"],"responseStatus":{"code":201},"objectRef":` + object + extra + `}`
}

func TestKubernetesEventsAreRead(t *testing.T) {
	const sa, person = "system:serviceaccount:shop:web", "sam@example.com"
	for want, line := range map[string]string{
		"k8s:create pods/exec":                           kube("ResponseStarted", "create", sa, `{"resource":"pods","subresource":"exec"}`, ""),
		"k8s:create pods (privileged)":                   kube("ResponseComplete", "create", person, `{"resource":"pods"}`, `,"requestObject":{"spec":{"containers":[{"securityContext":{"privileged":true}}]}}`),
		"k8s:create daemonsets (privileged)":             kube("ResponseComplete", "create", person, `{"resource":"daemonsets"}`, `,"requestObject":{"spec":{"template":{"spec":{"volumes":[{"hostPath":{"path":"/"}}]}}}}`),
		"k8s:create clusterrolebindings (cluster-admin)": kube("ResponseComplete", "create", sa, `{"resource":"clusterrolebindings"}`, `,"requestObject":{"roleRef":{"name":"cluster-admin"}}`),
		"k8s:get secrets":                                kube("ResponseComplete", "get", sa, `{"resource":"secrets"}`, `,"requestObject":{"data":{"password":"aHVudGVyMg=="}}`),
		"k8s:get /api/v1":                                kube("ResponseComplete", "get", "system:anonymous", `null`, `,"requestURI":"/api/v1?timeout=1s"`),
		"k8s:create pods":                                kube("ResponseComplete", "create", "system:serviceaccount:kube-system:replicaset-controller", `{"resource":"pods"}`, `,"requestObject":{"spec":{"hostNetwork":true}}`),
	} {
		e, err := ParseKubernetes(line)
		if err != nil || e.Cloud.Action != want || e.Source.String() != "192.0.2.5" {
			t.Errorf("want %q: got %+v %v", want, e.Cloud, err)
		}
	}
}

func TestRoutineKubernetesEventsAreLeftOut(t *testing.T) {
	for _, line := range []string{
		kube("RequestReceived", "get", "sam", `{"resource":"pods"}`, ""),
		kube("ResponseComplete", "watch", "sam", `{"resource":"pods"}`, ""),
		kube("ResponseComplete", "update", "system:node:a", `{"resource":"leases"}`, ""),
		kube("ResponseComplete", "get", "system:anonymous", `null`, `,"requestURI":"/healthz"`),
		`{"eventName":"ListBuckets"}`,
	} {
		if e, err := ParseKubernetes(line); err == nil || strings.Contains(err.Error(), "sam") {
			t.Errorf("kept %+v from %s", e.Cloud, line)
		}
	}
}
