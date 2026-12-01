package netproxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTrafficCountsKnownUploadAndCompleteDownload(t *testing.T) {
	ResetTrafficForTest()
	req := httptest.NewRequest(http.MethodPost, "https://api.example.test/v1", strings.NewReader("hello"))
	trafficStart("pool1", req)
	body := meterBody("pool1", io.NopCloser(strings.NewReader("0123456789")))
	if _, err := io.ReadAll(body); err != nil {
		t.Fatal(err)
	}
	_ = body.Close()

	got := TrafficSnapshot()["pool1"]
	want := RouteTraffic{Upload: 5, Download: 10, Attempts: 1, KnownUploads: 1, CompleteDownloads: 1}
	if got != want {
		t.Fatalf("traffic = %+v, want %+v", got, want)
	}
}

// rwBody is an upgraded connection's body: net/http hands a 101 response a
// body the caller also writes to.
type rwBody struct {
	io.Reader
	written strings.Builder
}

func (b *rwBody) Write(p []byte) (int, error) { return b.written.Write(p) }
func (b *rwBody) Close() error                { return nil }

func TestTrafficKeepsAnUpgradedBodyWritable(t *testing.T) {
	ResetTrafficForTest()
	raw := &rwBody{Reader: strings.NewReader("frame")}
	res := meterResponse("pool1", &http.Response{StatusCode: http.StatusSwitchingProtocols, Body: raw})
	w, ok := res.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatalf("a 101 body lost its Write: %T", res.Body)
	}
	if _, err := w.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(w); err != nil {
		t.Fatal(err)
	}
	if raw.written.String() != "hi" {
		t.Fatalf("written = %q", raw.written.String())
	}
	got := TrafficSnapshot()["pool1"]
	if got.Upload != 2 || got.Download != 5 {
		t.Fatalf("traffic = %+v", got)
	}
}

func TestTrafficUnknownUploadLengthIsAnAttemptNotBytes(t *testing.T) {
	ResetTrafficForTest()
	req := httptest.NewRequest(http.MethodPost, "https://api.example.test/v1", strings.NewReader("x"))
	req.ContentLength = -1
	trafficStart("pool1", req)
	got := TrafficSnapshot()["pool1"]
	if got.Attempts != 1 || got.KnownUploads != 0 || got.Upload != 0 {
		t.Fatalf("unknown upload counted as bytes: %+v", got)
	}
}

func TestTrafficCancelledAndErroredDownloads(t *testing.T) {
	ResetTrafficForTest()
	// Closed before EOF: a cancelled download, once.
	cancelled := meterBody("pool1", io.NopCloser(strings.NewReader("0123456789")))
	buf := make([]byte, 3)
	_, _ = cancelled.Read(buf)
	_ = cancelled.Close()
	_ = cancelled.Close()

	// A read error that is not EOF: a download error, once, and no cancel.
	broken := meterBody("pool1", io.NopCloser(&failingReader{}))
	_, _ = io.ReadAll(broken)
	_ = broken.Close()

	trafficSendFailed("pool1")

	got := TrafficSnapshot()["pool1"]
	if got.CancelledDownloads != 1 || got.DownloadErrors != 1 || got.CompleteDownloads != 0 || got.SendFailures != 1 || got.Download != 3 {
		t.Fatalf("traffic = %+v", got)
	}
}

func TestTrafficSkipsUnmeteredRequests(t *testing.T) {
	ResetTrafficForTest()
	req := httptest.NewRequest(http.MethodGet, "https://api.example.test/v1", nil)
	req = req.WithContext(WithoutMeter(context.Background()))
	trafficStart(DirectRoute, req)
	if got := TrafficSnapshot()[DirectRoute]; got.Attempts != 0 {
		t.Fatalf("unmetered request counted: %+v", got)
	}
}

func TestTrafficCountsRequestsOutsidePools(t *testing.T) {
	ResetTrafficForTest()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "abcdef")
	}))
	defer srv.Close()

	client := &http.Client{Transport: Dispatch(&http.Transport{})}
	res, err := client.Post(srv.URL, "text/plain", strings.NewReader("ping"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(res.Body)
	_ = res.Body.Close()

	got := TrafficSnapshot()[DirectRoute]
	if got.Attempts != 1 || got.Upload != 4 || got.Download != 6 || got.CompleteDownloads != 1 {
		t.Fatalf("direct traffic = %+v", got)
	}
}

type failingReader struct{}

func (*failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
