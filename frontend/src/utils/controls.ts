/**
 * Pure form validation, CaptureStartRequest payload building, and pagination utilities.
 */

import type { CaptureMode, CaptureStartRequest } from "../types/netprism";

export interface CaptureFormState {
  mode: CaptureMode;
  sourcePath: string;
  interfaceName: string;
  activeTimeoutSeconds: number;
  idleTimeoutSeconds: number;
  replayDelaySeconds: number;
  replayLoop: boolean;
}

export interface PaginationMeta {
  currentPage: number;
  totalPages: number;
  startItem: number;
  endItem: number;
  hasPrev: boolean;
  hasNext: boolean;
}

const VALID_REPLAY_EXTENSIONS = [".pcap", ".pcapng", ".csv"];

export function validateCaptureForm(form: CaptureFormState): string | null {
  if (!Number.isFinite(form.activeTimeoutSeconds) || form.activeTimeoutSeconds <= 0) {
    return "Active flow window must be greater than 0 seconds.";
  }
  if (!Number.isFinite(form.idleTimeoutSeconds) || form.idleTimeoutSeconds <= 0) {
    return "Idle timeout must be greater than 0 seconds.";
  }

  if (form.mode === "replay") {
    const trimmed = form.sourcePath.trim();
    if (trimmed.length === 0) {
      return "Replay source file path is required.";
    }
    const lower = trimmed.toLowerCase();
    const hasValidExt = VALID_REPLAY_EXTENSIONS.some((ext) => lower.endsWith(ext));
    if (!hasValidExt) {
      return "Replay source file must end in .pcap, .pcapng, or .csv.";
    }
    if (
      !Number.isFinite(form.replayDelaySeconds) ||
      form.replayDelaySeconds < 0 ||
      form.replayDelaySeconds > 10
    ) {
      return "Replay delay must be between 0 and 10 seconds.";
    }
  }

  return null;
}

export function buildCaptureStartPayload(form: CaptureFormState): CaptureStartRequest {
  const payload: CaptureStartRequest = {
    mode: form.mode,
    active_timeout_seconds: form.activeTimeoutSeconds,
    idle_timeout_seconds: form.idleTimeoutSeconds,
  };

  if (form.mode === "replay") {
    payload.source_path = form.sourcePath.trim();
    payload.replay_delay_seconds = form.replayDelaySeconds;
    payload.replay_loop = form.replayLoop;
  } else {
    const trimmedIface = form.interfaceName.trim();
    if (trimmedIface.length > 0) {
      payload.interface = trimmedIface;
    }
  }

  return payload;
}

export function computePaginationMeta(
  total: number,
  limit: number,
  offset: number,
): PaginationMeta {
  const safeTotal = Math.max(0, Math.floor(total));
  const safeLimit = Math.max(1, Math.floor(limit));
  const safeOffset = Math.max(0, Math.floor(offset));

  if (safeTotal === 0) {
    return {
      currentPage: 1,
      totalPages: 1,
      startItem: 0,
      endItem: 0,
      hasPrev: false,
      hasNext: false,
    };
  }

  const totalPages = Math.max(1, Math.ceil(safeTotal / safeLimit));
  const currentPage = Math.min(totalPages, Math.floor(safeOffset / safeLimit) + 1);
  const startItem = Math.min(safeTotal, safeOffset + 1);
  const endItem = Math.min(safeTotal, safeOffset + safeLimit);

  return {
    currentPage,
    totalPages,
    startItem,
    endItem,
    hasPrev: safeOffset > 0,
    hasNext: safeOffset + safeLimit < safeTotal,
  };
}
