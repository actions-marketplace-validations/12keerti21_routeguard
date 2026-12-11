package main

import (
	"net/http"
	"net/http/pprof"
)

type platform struct{ cfg *Config }

func main() {
	p := &platform{}
	p.resetMetrics()
	http.ListenAndServe(":8080", nil)
}

// the profiler exists only when the operator turns metrics on
func (p *platform) resetMetrics() error {
	if !*p.cfg.MetricsSettings.Enable {
		return nil
	}
	return p.initMetricsRouter()
}

func (p *platform) initMetricsRouter() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	go http.ListenAndServe(":8067", mux)
	return nil
}
