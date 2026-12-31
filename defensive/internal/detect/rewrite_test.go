package detect

import (
	"fmt"
	"testing"
	"time"
)

// All traffic here is made up.

const formType = "application/x-www-form-urlencoded"

func (tr *traffic) send(at time.Duration, source, path, contentType, length string, status int) {
	tr.post(at, source, path, status, length, "")
	tr.events[len(tr.events)-1].Web.ContentType = contentType
}

func TestRefusedRequestRewrittenIsDetected(t *testing.T) {
	var tr traffic
	tr.send(0, "192.0.2.1", "/search", formType, "20", 200)
	tr.send(time.Second, "192.0.2.1", "/search", formType, "30", 403)
	tr.send(2*time.Second, "192.0.2.1", "/search", formType+"; charset=ibm037", "31", 403)
	tr.send(3*time.Second, "192.0.2.1", "/search", formType+"; charset=utf-16", "62", 406)
	tr.send(4*time.Second, "192.0.2.1", "/search", "application/json", "48", 403)
	tr.post(5*time.Second, "192.0.2.1", "/search", 403, "", "chunked")
	tr.send(6*time.Second, "192.0.2.1", "/search", "multipart/form-data; BOUNDARY=*", "150", 200)
	got := tr.by(t, rewrittenRequest)
	if len(got) != 1 || got[0].Count < 6 || got[0].FoundAs != "Got through" || len(got[0].Found) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestRepeatedParametersCountAsRewriting(t *testing.T) {
	var tr traffic
	tr.request(0, "192.0.2.1", "GET", "/item", "id=1+union", 403)
	for i := range 5 {
		tr.request(time.Duration(i+1)*time.Second, "192.0.2.1", "GET", "/item", fmt.Sprintf("id=%d&id=union", i), 403)
	}
	if got := tr.by(t, rewrittenRequest); len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestUnusualCharsetIsDetected(t *testing.T) {
	for _, name := range []string{"ibm037", "IBM500", `"cp037"`, "utf-7", "UTF-32LE"} {
		var tr traffic
		tr.send(0, "192.0.2.1", "/a", formType+"; charset="+name, "9", 200)
		if got := tr.by(t, unusualCharset); len(got) != 1 {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestOrdinaryRefusalsAndCharsetsStayQuiet(t *testing.T) {
	var tr traffic
	for i := range 20 {
		at := time.Duration(i) * time.Second
		// Correcting a refused form: the text changes and the packaging does not.
		tr.send(at, "192.0.2.1", "/comment", formType+"; charset=UTF-8", fmt.Sprint(30+i), 403)
		// Many kinds of request to a path that was never refused.
		tr.send(at, "192.0.2.2", "/api", []string{"application/json", formType, "text/xml; charset=utf-16"}[i%3], fmt.Sprint(i), 200)
		// Two forms, sent again and again.
		tr.send(at, "192.0.2.3", "/api", []string{"application/json", formType}[i%2], "10", 403)
		tr.send(at, "192.0.2.4", "/legacy", "text/plain; charset="+[]string{"iso-8859-1", "windows-1252", "shift_jis", "cp1252"}[i%4], "10", 200)
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

// shaped sets how the firewall read the body of the last event.
func (tr *traffic) shaped(at time.Duration, source, path, contentType, length string, status int, shape string) {
	tr.send(at, source, path, contentType, length, status)
	tr.events[len(tr.events)-1].Web.BodyShape = shape
}

func TestRewriteWithBodyShapeIsDetected(t *testing.T) {
	var tr traffic
	tr.send(0, "192.0.2.6", "/search", formType, "30", 403)
	tr.shaped(time.Second, "192.0.2.6", "/search", "application/json", "31", 403, "json-escape")
	tr.shaped(2*time.Second, "192.0.2.6", "/search", "multipart/form-data; boundary=x", "32", 403, "multipart-odd")
	tr.shaped(3*time.Second, "192.0.2.6", "/search", "application/json", "33", 200, "json-escape")
	tr.send(4*time.Second, "192.0.2.6", "/search", formType, "34", 403)
	tr.send(5*time.Second, "192.0.2.6", "/search", formType, "35", 403)
	tr.send(6*time.Second, "192.0.2.6", "/search", formType, "36", 403)
	got := tr.by(t, rewrittenRequest)
	if len(got) != 1 || got[0].Count < 6 || len(got[0].Found) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestBodyShapeAloneIsNotRewriting(t *testing.T) {
	var tr traffic
	// A client that escapes ASCII in its JSON and is never refused.
	for i := range 20 {
		tr.shaped(time.Duration(i)*time.Second, "192.0.2.7", "/api", "application/json", fmt.Sprint(i), 200, "json-escape")
	}
	// A client whose refused JSON keeps the same shape each time: someone correcting the text.
	for i := range 20 {
		tr.shaped(time.Duration(i)*time.Second, "192.0.2.8", "/comment", "application/json", fmt.Sprint(i), 403, "json-escape")
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
