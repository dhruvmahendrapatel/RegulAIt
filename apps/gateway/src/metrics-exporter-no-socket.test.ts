// Lane B-OTEL (exporter-prometheus 0.223 → 0.301): the Prometheus exporter must never open a socket of its own.
// From 0.300.0 its built-in server binds localhost by default and no longer reads OTEL_EXPORTER_PROMETHEUS_HOST/PORT;
// RegulAIt does not use that server at all (`preventServerStart: true`). The only listener is our own, behind the
// bearer token, off unless REGULAIT_METRICS_LISTEN is set, 127.0.0.1 when only a port is given, and reported as
// `non_loopback` by the posture endpoint when an operator sets a wider address. This file pins the first half, so a
// future bump or refactor that drops `preventServerStart` fails here rather than opening :9464.
import net from "node:net";
import { afterAll, describe, expect, it, vi } from "vitest";
import {
  metricsPosture,
  prometheusReaderRegistered,
  recordDecision,
  resetMetricReadersForTest,
  scrapeMetricsText,
} from "./metrics.js";

afterAll(() => {
  resetMetricReadersForTest();
  vi.restoreAllMocks();
});

describe("B-OTEL: the Prometheus exporter opens no socket", () => {
  it("builds the meter, records and scrapes without any server.listen call", async () => {
    const listen = vi.spyOn(net.Server.prototype, "listen");
    resetMetricReadersForTest();
    expect(prometheusReaderRegistered()).toBe(true);
    recordDecision({ surface: "mcp_tool", effect: "allow" });
    const text = await scrapeMetricsText();
    expect(text).toContain("surface=\"mcp_tool\"");
    expect(listen).not.toHaveBeenCalled();
  });

  it("OTEL_EXPORTER_PROMETHEUS_HOST/PORT cannot widen it: still no server.listen call", async () => {
    const listen = vi.spyOn(net.Server.prototype, "listen");
    vi.stubEnv("OTEL_EXPORTER_PROMETHEUS_HOST", "0.0.0.0");
    vi.stubEnv("OTEL_EXPORTER_PROMETHEUS_PORT", "9464");
    try {
      resetMetricReadersForTest();
      expect(prometheusReaderRegistered()).toBe(true);
      recordDecision({ surface: "mcp_tool", effect: "allow" });
      expect(await scrapeMetricsText()).toContain("surface=\"mcp_tool\"");
      expect(listen).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllEnvs();
      resetMetricReadersForTest();
    }
  });
});

describe("B-OTEL: our own listener keeps the loopback default", () => {
  const token = "t".repeat(40);
  it("is off unless REGULAIT_METRICS_LISTEN is set", () => {
    expect(metricsPosture({ REGULAIT_METRICS_TOKEN: token }).separateListener).toBe("off");
  });
  it("a bare port means 127.0.0.1", () => {
    expect(metricsPosture({ REGULAIT_METRICS_TOKEN: token, REGULAIT_METRICS_LISTEN: "9464" }).separateListener).toBe(
      "loopback",
    );
  });
  it("a wider address is explicit and reported as non_loopback", () => {
    for (const listen of ["0.0.0.0:9464", "[::]:9464", "10.0.0.5:9464"]) {
      expect(metricsPosture({ REGULAIT_METRICS_TOKEN: token, REGULAIT_METRICS_LISTEN: listen }).separateListener).toBe(
        "non_loopback",
      );
    }
  });
});
