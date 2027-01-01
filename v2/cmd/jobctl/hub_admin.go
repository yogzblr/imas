package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// faultKinds are the faults serve-hub can inject (docs/agent-hub-api.md,
// "Test hub"). Route is a mux pattern such as "GET /v1/jobs/pending", or "*".
var faultKinds = []string{"status", "delay", "drop", "drop-after", "garbage", "truncate", "oversize", "tamper"}

type fault struct {
	Route       string `json:"route"`
	Kind        string `json:"kind"`
	Status      int    `json:"status,omitempty"`
	RetryAfterS int    `json:"retry_after_s,omitempty"`
	DelayMS     int    `json:"delay_ms,omitempty"`
	Times       int    `json:"times,omitempty"` // 0: until removed
	used        int
}

func parseFault(spec string) (*fault, error) {
	route, rest, ok := strings.Cut(spec, "=")
	if !ok || route == "" {
		return nil, fmt.Errorf("fault %q: want route=kind[:arg][,times=n]", spec)
	}
	f := &fault{Route: route}
	parts := strings.Split(rest, ",")
	args := strings.Split(parts[0], ":")
	f.Kind = args[0]
	num := func(i int, def int) (int, error) {
		if len(args) <= i {
			return def, nil
		}
		return strconv.Atoi(args[i])
	}
	var err error
	switch f.Kind {
	case "status":
		if f.Status, err = num(1, 503); err == nil {
			f.RetryAfterS, err = num(2, 0)
		}
	case "delay":
		f.DelayMS, err = num(1, 1000)
	}
	if err != nil {
		return nil, fmt.Errorf("fault %q: %v", spec, err)
	}
	for _, p := range parts[1:] {
		if v, ok := strings.CutPrefix(p, "times="); ok {
			if f.Times, err = strconv.Atoi(v); err != nil {
				return nil, fmt.Errorf("fault %q: %v", spec, err)
			}
		}
	}
	return f, f.check()
}

func (f *fault) check() error {
	for _, k := range faultKinds {
		if k == f.Kind {
			if f.Kind == "status" && (f.Status < 400 || f.Status > 599) {
				return fmt.Errorf("status fault needs a status from 400 to 599")
			}
			return nil
		}
	}
	return fmt.Errorf("unknown fault kind %q: use one of %s", f.Kind, strings.Join(faultKinds, ", "))
}

// takeFaults returns the faults that apply to this request and counts them.
func (h *hub) takeFaults(pattern string) []*fault {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*fault
	keep := h.faults[:0]
	for _, f := range h.faults {
		if f.Route == "*" || f.Route == pattern {
			out = append(out, f)
			f.used++
			if f.Times > 0 && f.used >= f.Times {
				continue
			}
		}
		keep = append(keep, f)
	}
	h.faults = keep
	return out
}

// adminMux is the test control API. It is not part of the agent-hub contract.
func (h *hub) adminMux() *http.ServeMux {
	mux := http.NewServeMux()
	body := func(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
		if err != nil {
			http.Error(w, err.Error(), 400)
		}
		return data, err == nil
	}
	mux.HandleFunc("POST /admin/faults", func(w http.ResponseWriter, r *http.Request) {
		data, ok := body(w, r)
		if !ok {
			return
		}
		var f fault
		if err := json.Unmarshal(data, &f); err != nil || f.check() != nil || f.Route == "" {
			http.Error(w, "bad fault", 400)
			return
		}
		h.mu.Lock()
		h.faults = append(h.faults, &f)
		h.mu.Unlock()
		w.WriteHeader(204)
	})
	mux.HandleFunc("DELETE /admin/faults", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.faults = nil
		h.mu.Unlock()
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /admin/clock", func(w http.ResponseWriter, r *http.Request) {
		data, ok := body(w, r)
		if !ok {
			return
		}
		var c struct {
			AdvanceS int64 `json:"advance_s"`
		}
		if json.Unmarshal(data, &c) != nil {
			http.Error(w, "bad body", 400)
			return
		}
		h.offset.Add(int64(time.Duration(c.AdvanceS) * time.Second))
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /admin/jobs", func(w http.ResponseWriter, r *http.Request) {
		data, ok := body(w, r)
		if !ok {
			return
		}
		if err := h.addJob(data, r.URL.Query().Get("notify") != "false"); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /admin/publish", func(w http.ResponseWriter, r *http.Request) {
		data, ok := body(w, r)
		if !ok {
			return
		}
		var p publication
		if json.Unmarshal(data, &p) != nil || p.Channel == "" {
			http.Error(w, "bad body", 400)
			return
		}
		h.publish(p.Channel, p.Data)
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /admin/keysets", func(w http.ResponseWriter, r *http.Request) {
		data, ok := body(w, r)
		if !ok {
			return
		}
		if err := h.setKeySet(data); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /admin/enrol/{id}", func(w http.ResponseWriter, r *http.Request) {
		data, ok := body(w, r)
		if !ok {
			return
		}
		if err := h.decide(r.PathValue("id"), data); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /admin/results", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		writeJSON2(w, 200, h.results)
	})
	mux.HandleFunc("GET /admin/publications", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		writeJSON2(w, 200, h.pubs)
	})
	mux.HandleFunc("GET /admin/log", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		writeJSON2(w, 200, h.reqLog)
	})
	mux.HandleFunc("GET /admin/agents/{tenant}/{id}", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		a := h.agents[agentKey{r.PathValue("tenant"), r.PathValue("id")}]
		if a == nil {
			http.NotFound(w, r)
			return
		}
		writeJSON2(w, 200, map[string]any{"group": a.group, "decommissioned": a.decommissoned, "binding_level": a.level,
			"continuity_n": a.contN, "health": a.health, "fingerprint": a.fingerprint})
	})
	return mux
}
