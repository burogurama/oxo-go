// Command reporter is an example goxo agent built with the oxo SDK. For each
// scanned IP asset it emits a vulnerability report. It is a shape demonstration,
// not a real scanner.
package main

import (
	"log"

	"github.com/burogurama/oxo-go"
)

func main() {
	var a *oxo.Agent = oxo.New()

	a.OnMessage("v3.asset.ip", func(c *oxo.Context, m oxo.Message) error {
		host, _ := m.Data["host"].(string)
		c.Log().Info("scanning asset", "host", host)
		return c.Emit("v3.report.vuln", map[string]any{
			"title":            "host reachable",
			"risk_rating":      "INFO",
			"technical_detail": "host " + host + " responded",
		})
	})

	if err := a.Run(); err != nil {
		log.Fatalf("reporter: %v", err)
	}
}
