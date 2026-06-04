// Command reporter is an example goxo agent built with the oxo SDK. It logs a
// banner on start, then for each scanned IP asset emits a vulnerability report.
// It is a shape demonstration, not a real scanner.
package main

import (
	"log"

	"github.com/burogurama/oxo-go"
)

func main() {
	var a *oxo.Agent = oxo.New()

	a.OnStart(func(c *oxo.Context) error {
		c.Log().Info("reporter starting",
			"agent", c.Identity().Agent, "universe", c.Identity().Universe)
		return nil
	})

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
