import { describe, expect, it, vi } from "vitest";
import { ApiError, getFlows, getHealth, getStats, startCapture } from "../api/client";

describe("REST API client", () => {
  it("serializes query parameters cleanly for getFlows", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ items: [], total: 0, limit: 25, offset: 50 }),
    });

    const result = await getFlows(
      {
        limit: 25,
        offset: 50,
        alert_level: "high",
        protocol: "TCP",
        search: "10.0.0.1",
      },
      { baseUrl: "http://127.0.0.1:8000/api/v1", fetchImpl: fetchMock },
    );

    expect(result.total).toBe(0);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const calledUrl = fetchMock.mock.calls[0][0] as string;
    expect(calledUrl).toContain("http://127.0.0.1:8000/api/v1/flows?");
    expect(calledUrl).toContain("limit=25");
    expect(calledUrl).toContain("offset=50");
    expect(calledUrl).toContain("alert_level=high");
    expect(calledUrl).toContain("protocol=TCP");
    expect(calledUrl).toContain("search=10.0.0.1");
  });

  it("parses JSON responses for getHealth and getStats", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ status: "ok", database_ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ total_flows: 12, total_bytes: 4096 }),
      });

    const health = await getHealth({ baseUrl: "/api/v1", fetchImpl: fetchMock });
    const stats = await getStats({ baseUrl: "/api/v1", fetchImpl: fetchMock });

    expect(health.status).toBe("ok");
    expect(stats.total_flows).toBe(12);
  });

  it("throws typed ApiError with status and backend detail on 400/409/503", async () => {
    for (const [status, detail] of [
      [400, "Replay source file not found"],
      [409, "Capture session is already running."],
      [503, "Cannot start capture: inference models are not loaded."],
    ] as const) {
      const fetchMock = vi.fn().mockResolvedValue({
        ok: false,
        status,
        statusText: "Error",
        json: async () => ({ detail }),
      });

      await expect(
        startCapture({ mode: "replay" }, { baseUrl: "/api/v1", fetchImpl: fetchMock }),
      ).rejects.toMatchObject({
        name: "ApiError",
        status,
        detail,
      });

      try {
        await startCapture({ mode: "replay" }, { baseUrl: "/api/v1", fetchImpl: fetchMock });
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
      }
    }
  });
});
