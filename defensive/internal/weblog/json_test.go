package weblog

import "testing"

func TestJSONLine(t *testing.T) {
	e, err := Parse(`{"time":"2026-12-24T19:13:12.345Z","source":"192.0.2.1","method":"POST","uri":"/pay?token=abc","protocol":"HTTP/1.1","status":"201","bytes":5,"contentLength":"3","transferEncoding":"chunked","user":"-"}`)
	if err != nil {
		t.Fatal(err)
	}
	w := e.Web
	if e.Time.Nanosecond() != 345e6 || w.Path != "/pay" || w.Status != 201 || w.ContentLength != "3" || w.TransferEncoding != "chunked" ||
		w.Query == "token=abc" || e.User != "" {
		t.Fatalf("got %+v %+v", e, w)
	}
	if _, err := Parse(`{"time":"nonsense"}`); err == nil {
		t.Fatal("accepted")
	}
}
