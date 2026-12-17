import { describe, expect, it } from "vitest";
import {
  buildCaptureStartPayload,
  type CaptureFormState,
  computePaginationMeta,
  validateCaptureForm,
} from "../utils/controls";

function makeForm(overrides: Partial<CaptureFormState> = {}): CaptureFormState {
  return {
    mode: "replay",
    sourcePath: "data/processed/test.csv",
    interfaceName: "",
    activeTimeoutSeconds: 15,
    idleTimeoutSeconds: 5,
    replayDelaySeconds: 0.1,
    replayLoop: false,
    ...overrides,
  };
}

describe("controls utilities", () => {
  it("validates replay and live capture forms accurately", () => {
    expect(validateCaptureForm(makeForm({ sourcePath: "data/processed/test.csv" }))).toBeNull();
    expect(validateCaptureForm(makeForm({ sourcePath: "demo.PCAP" }))).toBeNull();
    expect(validateCaptureForm(makeForm({ sourcePath: "trace.pcapng" }))).toBeNull();

    expect(validateCaptureForm(makeForm({ sourcePath: "   " }))).toContain("required");
    expect(validateCaptureForm(makeForm({ sourcePath: "notes.txt" }))).toContain(".pcap");
    expect(validateCaptureForm(makeForm({ replayDelaySeconds: -0.5 }))).toContain("between 0 and 10");
    expect(validateCaptureForm(makeForm({ replayDelaySeconds: 11 }))).toContain("between 0 and 10");

    expect(validateCaptureForm(makeForm({ activeTimeoutSeconds: 0 }))).toContain("Active");
    expect(validateCaptureForm(makeForm({ idleTimeoutSeconds: -1 }))).toContain("Idle");

    // Live mode does not require sourcePath
    expect(
      validateCaptureForm(makeForm({ mode: "live", sourcePath: "" })),
    ).toBeNull();
  });

  it("builds CaptureStartRequest payloads cleanly for replay and live modes", () => {
    const replayPayload = buildCaptureStartPayload(
      makeForm({
        mode: "replay",
        sourcePath: "  data/sample_pcaps/demo.pcap  ",
        interfaceName: "eth0",
        replayDelaySeconds: 0.25,
        replayLoop: true,
      }),
    );

    expect(replayPayload).toEqual({
      mode: "replay",
      source_path: "data/sample_pcaps/demo.pcap",
      active_timeout_seconds: 15,
      idle_timeout_seconds: 5,
      replay_delay_seconds: 0.25,
      replay_loop: true,
    });
    expect(replayPayload.interface).toBeUndefined();

    const liveDefaultPayload = buildCaptureStartPayload(
      makeForm({
        mode: "live",
        interfaceName: "   ",
      }),
    );
    expect(liveDefaultPayload).toEqual({
      mode: "live",
      active_timeout_seconds: 15,
      idle_timeout_seconds: 5,
    });
    expect(liveDefaultPayload.source_path).toBeUndefined();
    expect(liveDefaultPayload.interface).toBeUndefined();

    const liveIfacePayload = buildCaptureStartPayload(
      makeForm({
        mode: "live",
        interfaceName: " Wi-Fi ",
      }),
    );
    expect(liveIfacePayload.interface).toBe("Wi-Fi");
  });

  it("computes pagination metadata cleanly for empty, single, middle, and partial pages", () => {
    expect(computePaginationMeta(0, 25, 0)).toEqual({
      currentPage: 1,
      totalPages: 1,
      startItem: 0,
      endItem: 0,
      hasPrev: false,
      hasNext: false,
    });

    expect(computePaginationMeta(10, 25, 0)).toEqual({
      currentPage: 1,
      totalPages: 1,
      startItem: 1,
      endItem: 10,
      hasPrev: false,
      hasNext: false,
    });

    expect(computePaginationMeta(80, 25, 25)).toEqual({
      currentPage: 2,
      totalPages: 4,
      startItem: 26,
      endItem: 50,
      hasPrev: true,
      hasNext: true,
    });

    expect(computePaginationMeta(80, 25, 75)).toEqual({
      currentPage: 4,
      totalPages: 4,
      startItem: 76,
      endItem: 80,
      hasPrev: true,
      hasNext: false,
    });
  });
});
