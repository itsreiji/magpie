package netproxy

import (
	"context"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// DirectRoute keys traffic that did not go through a proxy pool: it took the
// provider's own route, which is direct or a provider/account/global proxy.
const DirectRoute = ""

// RouteTraffic is what magpie measured for one route since it started. Byte
// counts cover request bodies magpie submitted and response bytes it read;
// they are not wire traffic and not what a vendor bills.
type RouteTraffic struct {
	Upload             int64 `json:"upload"`
	Download           int64 `json:"download"`
	Attempts           int64 `json:"attempts"`
	KnownUploads       int64 `json:"knownUploads"`
	CompleteDownloads  int64 `json:"completeDownloads"`
	SendFailures       int64 `json:"sendFailures"`
	CancelledDownloads int64 `json:"cancelledDownloads"`
	DownloadErrors     int64 `json:"downloadErrors"`
}

type noMeterKey struct{}

// WithoutMeter marks requests magpie makes for itself, such as health probes,
// so they do not appear as provider traffic.
func WithoutMeter(ctx context.Context) context.Context {
	return context.WithValue(ctx, noMeterKey{}, true)
}

func metered(req *http.Request) bool {
	if req == nil {
		return false
	}
	skip, _ := req.Context().Value(noMeterKey{}).(bool)
	return !skip
}

// routeCounters are one route's counters. They are atomics so the body
// reader, which runs for every chunk of every response, takes no lock: the
// map lock is taken once, when a route is first seen.
type routeCounters struct {
	upload, download, attempts, knownUploads                            atomic.Int64
	completeDownloads, sendFailures, cancelledDownloads, downloadErrors atomic.Int64
}

func (c *routeCounters) load() RouteTraffic {
	return RouteTraffic{
		Upload: c.upload.Load(), Download: c.download.Load(), Attempts: c.attempts.Load(),
		KnownUploads: c.knownUploads.Load(), CompleteDownloads: c.completeDownloads.Load(),
		SendFailures: c.sendFailures.Load(), CancelledDownloads: c.cancelledDownloads.Load(),
		DownloadErrors: c.downloadErrors.Load(),
	}
}

var traffic = struct {
	sync.Mutex
	since  time.Time
	routes map[string]*routeCounters
}{since: time.Now(), routes: map[string]*routeCounters{}}

// TrafficSince is when metering began: this process's start.
func TrafficSince() time.Time {
	traffic.Lock()
	defer traffic.Unlock()
	return traffic.since
}

// TrafficSnapshot copies every route's counters.
func TrafficSnapshot() map[string]RouteTraffic {
	traffic.Lock()
	defer traffic.Unlock()
	out := make(map[string]RouteTraffic, len(traffic.routes))
	for k, v := range traffic.routes {
		out[k] = v.load()
	}
	return out
}

// ResetTrafficForTest clears every counter.
func ResetTrafficForTest() {
	traffic.Lock()
	defer traffic.Unlock()
	traffic.routes = map[string]*routeCounters{}
}

func counters(route string) *routeCounters {
	traffic.Lock()
	defer traffic.Unlock()
	c := traffic.routes[route]
	if c == nil {
		c = &routeCounters{}
		traffic.routes[route] = c
	}
	return c
}

// trafficStart counts one attempt and, when its body length is known up
// front, the bytes it submits. A body of unknown length (a stream) is an
// attempt without bytes, so totals never include a guess.
func trafficStart(route string, req *http.Request) {
	if !metered(req) {
		return
	}
	known, size := true, int64(0)
	switch {
	case req.Body == nil || req.Body == http.NoBody:
	case req.ContentLength >= 0:
		size = req.ContentLength
	default:
		known = false
	}
	c := counters(route)
	c.attempts.Add(1)
	if known {
		c.knownUploads.Add(1)
		c.upload.Add(size)
	}
}

// trafficSendFailed counts an attempt that got no response.
func trafficSendFailed(route string) { counters(route).sendFailures.Add(1) }

// trafficNoBody counts a response that had nothing to read as complete.
func trafficNoBody(route string) { counters(route).completeDownloads.Add(1) }

// meterBody counts the bytes read from a response body. Reaching EOF is a
// complete download; another read error is a download error; closing before
// either is a cancelled download. Each body ends exactly one way.
func meterBody(route string, body io.ReadCloser) io.ReadCloser {
	return &meteredBody{ReadCloser: body, c: counters(route)}
}

type meteredBody struct {
	io.ReadCloser
	c    *routeCounters
	once sync.Once
}

func (m *meteredBody) end(n *atomic.Int64) { m.once.Do(func() { n.Add(1) }) }

func (m *meteredBody) Read(p []byte) (int, error) {
	n, err := m.ReadCloser.Read(p)
	if n > 0 {
		m.c.download.Add(int64(n))
	}
	switch {
	case err == io.EOF:
		m.end(&m.c.completeDownloads)
	case err != nil:
		m.end(&m.c.downloadErrors)
	}
	return n, err
}

func (m *meteredBody) Close() error {
	m.end(&m.c.cancelledDownloads)
	return m.ReadCloser.Close()
}

// meterResponse wraps a response for route, or counts an empty one at once.
func meterResponse(route string, res *http.Response) *http.Response {
	if res == nil {
		return nil
	}
	if res.Body == nil || res.Body == http.NoBody {
		trafficNoBody(route)
		return res
	}
	if rw, ok := res.Body.(io.ReadWriteCloser); ok && res.StatusCode == http.StatusSwitchingProtocols {
		// An upgraded connection (a WebSocket) is written through its body
		// too; hiding Write would cut the socket. Frames written count as
		// upload.
		res.Body = &meteredConn{meteredBody: meteredBody{ReadCloser: rw, c: counters(route)}, w: rw}
		return res
	}
	res.Body = meterBody(route, res.Body)
	return res
}

type meteredConn struct {
	meteredBody
	w io.Writer
}

func (m *meteredConn) Write(p []byte) (int, error) {
	n, err := m.w.Write(p)
	if n > 0 {
		m.c.upload.Add(int64(n))
	}
	return n, err
}

// meteredLegacy sends req on the provider's own route and meters it as
// traffic outside the pools.
func (d *dispatch) meteredLegacy(req *http.Request) (*http.Response, error) {
	if !metered(req) {
		return d.legacy(req)
	}
	trafficStart(DirectRoute, req)
	res, err := d.legacy(req)
	if err != nil {
		trafficSendFailed(DirectRoute)
		return nil, err
	}
	return meterResponse(DirectRoute, res), nil
}
