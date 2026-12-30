package detect

import (
	"testing"
	"time"
)

// All traffic here is constructed.

func TestBatchesOfAlteredValuesAreDetected(t *testing.T) {
	var tr traffic
	tr.request(0, "192.0.2.1", "GET", "/product", "id=7%27,8%27,9%27,10%27", 500)
	tr.request(40*time.Second, "192.0.2.1", "GET", "/product", "id=7-0,8-0,9-0,10-0", 500)
	// The same batch written as repeated parameters.
	tr.request(80*time.Second, "192.0.2.1", "GET", "/product", "id=1%27&id=2%27&id=3%27", 500)
	if got := tr.by(t, batchProbing); len(got) != 1 || len(got[0].Examples) < 3 {
		t.Errorf("got %+v", got)
	}
}

func TestOrdinaryListsStayQuiet(t *testing.T) {
	var tr traffic
	for i := range 3 {
		tr.request(time.Duration(i)*time.Minute, "192.0.2.1", "GET", "/search", "name=O%27Brien,D%27Angelo,O%27Neil", 200)
		tr.request(time.Duration(i)*time.Minute+time.Second, "192.0.2.2", "GET", "/items", "id=1,2,3,4,5", 200)
	}
	// One altered value in a list is not a batch.
	tr.request(time.Minute, "192.0.2.3", "GET", "/search", "q=9%27,10,11", 200)
	tr.request(2*time.Minute, "192.0.2.3", "GET", "/search", "q=9%27,10,11", 200)
	if got := tr.by(t, batchProbing); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}
