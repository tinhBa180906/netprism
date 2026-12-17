import { useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Cpu,
  FileText,
  Loader2,
  Play,
  Radio,
  RefreshCw,
  ShieldAlert,
  Square,
  Trash2,
} from "lucide-react";
import {
  ApiError,
  clearFlows,
  reloadModels,
  startCapture,
  stopCapture,
} from "../api/client";
import type { CaptureStatus, HealthResponse } from "../types/netprism";
import {
  buildCaptureStartPayload,
  type CaptureFormState,
  validateCaptureForm,
} from "../utils/controls";

interface ControlsViewProps {
  health: HealthResponse | null;
  liveCaptureStatus: CaptureStatus | null;
  onCaptureActionComplete: () => Promise<void>;
  onModelsReloaded: () => Promise<void>;
  onHistoryCleared: (deletedCount: number) => Promise<void>;
}

const MODEL_NAMES: readonly string[] = ["anonymity", "behavior", "anomaly"];

function formatMetricValue(val: number): string {
  if (!Number.isFinite(val)) {
    return "0";
  }
  return val.toFixed(4);
}

export function ControlsView({
  health,
  liveCaptureStatus,
  onCaptureActionComplete,
  onModelsReloaded,
  onHistoryCleared,
}: ControlsViewProps) {
  const effectiveStatus = liveCaptureStatus ?? health?.capture ?? null;
  const isRunning = effectiveStatus?.is_running ?? false;
  const modelsReady = health?.models.is_ready ?? false;
  const missingModels = health?.models.missing_models ?? MODEL_NAMES;

  const [form, setForm] = useState<CaptureFormState>({
    mode: "replay",
    sourcePath: "data/processed/test.csv",
    interfaceName: "",
    activeTimeoutSeconds: 15,
    idleTimeoutSeconds: 5,
    replayDelaySeconds: 0.1,
    replayLoop: false,
  });

  const [captureBusy, setCaptureBusy] = useState<boolean>(false);
  const [reloadBusy, setReloadBusy] = useState<boolean>(false);
  const [clearBusy, setClearBusy] = useState<boolean>(false);
  const [confirmClearOpen, setConfirmClearOpen] = useState<boolean>(false);

  const [feedback, setFeedback] = useState<{
    tone: "success" | "error";
    message: string;
  } | null>(null);

  const handleStart = async () => {
    const validationErr = validateCaptureForm(form);
    if (validationErr) {
      setFeedback({ tone: "error", message: validationErr });
      return;
    }

    setCaptureBusy(true);
    setFeedback(null);
    try {
      const payload = buildCaptureStartPayload(form);
      await startCapture(payload);
      await onCaptureActionComplete();
      setFeedback({
        tone: "success",
        message: `Capture started in ${form.mode} mode.`,
      });
    } catch (err) {
      const msg =
        err instanceof ApiError
          ? err.detail
          : "Failed to start capture. Verify backend connection.";
      setFeedback({ tone: "error", message: msg });
    } finally {
      setCaptureBusy(false);
    }
  };

  const handleStop = async () => {
    setCaptureBusy(true);
    setFeedback(null);
    try {
      await stopCapture();
      await onCaptureActionComplete();
      setFeedback({ tone: "success", message: "Capture stopped cleanly." });
    } catch (err) {
      const msg = err instanceof ApiError ? err.detail : "Failed to stop capture.";
      setFeedback({ tone: "error", message: msg });
    } finally {
      setCaptureBusy(false);
    }
  };

  const handleReloadModels = async () => {
    setReloadBusy(true);
    setFeedback(null);
    try {
      const updated = await reloadModels();
      await onModelsReloaded();
      setFeedback({
        tone: updated.is_ready ? "success" : "error",
        message: updated.is_ready
          ? "All 3 AI model bundles reloaded cleanly."
          : `Models reloaded, missing: ${updated.missing_models.join(", ")}`,
      });
    } catch (err) {
      const msg = err instanceof ApiError ? err.detail : "Failed to reload models.";
      setFeedback({ tone: "error", message: msg });
    } finally {
      setReloadBusy(false);
    }
  };

  const handleConfirmClear = async () => {
    setClearBusy(true);
    setFeedback(null);
    try {
      const res = await clearFlows();
      setConfirmClearOpen(false);
      await onHistoryCleared(res.deleted_count);
      setFeedback({
        tone: "success",
        message: `Cleared ${res.deleted_count} persisted flow records and reset live buffer.`,
      });
    } catch (err) {
      const msg = err instanceof ApiError ? err.detail : "Failed to clear flow history.";
      setFeedback({ tone: "error", message: msg });
    } finally {
      setClearBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {feedback && (
        <div
          className={`flex items-center gap-2.5 rounded-xl border px-4 py-3 text-xs ${
            feedback.tone === "success"
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/30 bg-rose-500/10 text-rose-200"
          }`}
        >
          {feedback.tone === "success" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          ) : (
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
          )}
          <span>{feedback.message}</span>
        </div>
      )}

      {/* Section 1: Capture Engine Control & Telemetry */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Capture Engine Control &amp; Telemetry
            </h2>
            <p className="text-xs text-slate-400">
              Configure deterministic PCAP/CSV Replay or Live Npcap capture
            </p>
          </div>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-xs ring-1 ${
              isRunning
                ? "bg-cyan-500/15 text-cyan-200 ring-cyan-500/40"
                : "bg-slate-800 text-slate-300 ring-slate-700"
            }`}
          >
            <Radio className={`h-3.5 w-3.5 ${isRunning ? "animate-pulse text-cyan-400" : ""}`} />
            {isRunning ? `Running (${effectiveStatus?.mode})` : "Stopped"}
          </span>
        </div>

        {/* Live Telemetry Grid */}
        <div className="mt-4 grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[11px] text-slate-400">Engine State</p>
            <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
              {isRunning ? "Running" : "Stopped"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[11px] text-slate-400">Active Mode</p>
            <p className="mt-0.5 font-mono text-sm font-semibold uppercase text-cyan-300">
              {effectiveStatus?.mode ?? form.mode}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[11px] text-slate-400">Packets Processed</p>
            <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
              {effectiveStatus?.packets_processed ?? 0}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[11px] text-slate-400">Flows Emitted</p>
            <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
              {effectiveStatus?.flows_emitted ?? 0}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[11px] text-slate-400">Active Flows</p>
            <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
              {effectiveStatus?.active_flows ?? 0}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[11px] text-slate-400">Dropped Flows</p>
            <p
              className={`mt-0.5 font-mono text-sm font-semibold ${
                (effectiveStatus?.dropped_flows ?? 0) > 0
                  ? "text-amber-300"
                  : "text-slate-100"
              }`}
            >
              {effectiveStatus?.dropped_flows ?? 0}
            </p>
          </div>
        </div>

        {effectiveStatus?.last_error && (
          <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <div>
              <p className="font-semibold">Capture Engine Error</p>
              <p className="mt-0.5 font-mono">{effectiveStatus.last_error}</p>
            </div>
          </div>
        )}

        {/* Mode Toggle Cards */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2">
          <button
            type="button"
            disabled={isRunning}
            onClick={() => setForm((prev) => ({ ...prev, mode: "replay" }))}
            className={`flex items-start gap-3 rounded-xl border p-4 text-left transition-colors disabled:opacity-60 ${
              form.mode === "replay"
                ? "border-cyan-500/50 bg-cyan-500/10"
                : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
            }`}
          >
            <FileText className="mt-0.5 h-5 w-5 text-cyan-400" />
            <div>
              <p className="text-sm font-semibold text-slate-100">Replay Mode (PCAP / CSV)</p>
              <p className="mt-0.5 text-xs text-slate-400">
                Deterministic playback without Npcap or Administrator privileges
              </p>
            </div>
          </button>

          <button
            type="button"
            disabled={isRunning}
            onClick={() => setForm((prev) => ({ ...prev, mode: "live" }))}
            className={`flex items-start gap-3 rounded-xl border p-4 text-left transition-colors disabled:opacity-60 ${
              form.mode === "live"
                ? "border-cyan-500/50 bg-cyan-500/10"
                : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
            }`}
          >
            <Radio className="mt-0.5 h-5 w-5 text-emerald-400" />
            <div>
              <p className="text-sm font-semibold text-slate-100">
                Live Capture (Windows Npcap)
              </p>
              <p className="mt-0.5 text-xs text-slate-400">
                Real-time packet sniffing on local authorized network interfaces
              </p>
            </div>
          </button>
        </div>

        {/* Mode Form Fields */}
        <div className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {form.mode === "replay" ? (
            <>
              <div className="sm:col-span-2">
                <label className="block text-xs font-medium text-slate-300">
                  Source File Path
                </label>
                <input
                  type="text"
                  disabled={isRunning}
                  value={form.sourcePath}
                  onChange={(e) => setForm((p) => ({ ...p, sourcePath: e.target.value }))}
                  placeholder="data/processed/test.csv or data/sample_pcaps/demo.pcap"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Replay Delay (s)
                </label>
                <input
                  type="number"
                  step="0.05"
                  min={0}
                  max={10}
                  disabled={isRunning}
                  value={form.replayDelaySeconds}
                  onChange={(e) =>
                    setForm((p) => ({ ...p, replayDelaySeconds: Number(e.target.value) }))
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
                />
              </div>
            </>
          ) : (
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-300">
                Network Interface (Optional)
              </label>
              <input
                type="text"
                disabled={isRunning}
                value={form.interfaceName}
                onChange={(e) => setForm((p) => ({ ...p, interfaceName: e.target.value }))}
                placeholder="Blank = Scapy default interface (e.g. Wi-Fi, Ethernet)"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Active Flow Window (s)
            </label>
            <input
              type="number"
              min={1}
              disabled={isRunning}
              value={form.activeTimeoutSeconds}
              onChange={(e) =>
                setForm((p) => ({ ...p, activeTimeoutSeconds: Number(e.target.value) }))
              }
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Idle Timeout (s)
            </label>
            <input
              type="number"
              min={1}
              disabled={isRunning}
              value={form.idleTimeoutSeconds}
              onChange={(e) =>
                setForm((p) => ({ ...p, idleTimeoutSeconds: Number(e.target.value) }))
              }
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
            />
          </div>
        </div>

        {form.mode === "replay" ? (
          <label className="mt-3 inline-flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              disabled={isRunning}
              checked={form.replayLoop}
              onChange={(e) => setForm((p) => ({ ...p, replayLoop: e.target.checked }))}
              className="rounded border-slate-700 bg-slate-950 text-cyan-500"
            />
            Loop Replay Continuously
          </label>
        ) : (
          <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
            Live capture on Windows requires <strong>Npcap</strong> (WinPcap API-compatible
            mode) and Administrator privileges. Use strictly on authorized local lab
            interfaces.
          </div>
        )}

        {/* Action Bar */}
        <div className="mt-5 flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={isRunning || !modelsReady || captureBusy}
            onClick={() => void handleStart()}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {captureBusy && !isRunning ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            Start Capture
          </button>

          <button
            type="button"
            disabled={!isRunning || captureBusy}
            onClick={() => void handleStop()}
            className="inline-flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-4 py-2 text-xs font-semibold text-rose-200 transition-colors hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {captureBusy && isRunning ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Square className="h-3.5 w-3.5" />
            )}
            Stop Capture
          </button>

          {!modelsReady && (
            <span className="text-xs text-amber-300">
              Train or load all 3 AI models below before starting capture.
            </span>
          )}
        </div>
      </section>

      {/* Section 2: AI Model Governance */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              AI Model Governance (3-Model Engine)
            </h2>
            <p className="text-xs text-slate-400">
              Schema version: {health?.models.schema_version ?? "1.0.0"}
            </p>
          </div>
          <button
            type="button"
            disabled={isRunning || reloadBusy}
            title={isRunning ? "Stop capture before reloading models" : undefined}
            onClick={() => void handleReloadModels()}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${reloadBusy ? "animate-spin" : ""}`} />
            {isRunning ? "Stop Capture to Reload" : "Reload Models from Disk"}
          </button>
        </div>

        <div className="mt-4 grid gap-4 md:grid-cols-3">
          {MODEL_NAMES.map((name) => {
            const meta = health?.models.loaded_models?.[name];
            const isLoaded = Boolean(meta);
            const metricEntries = meta ? Object.entries(meta.metrics ?? {}) : [];

            return (
              <div
                key={name}
                className="rounded-xl border border-slate-800 bg-slate-950/70 p-4"
              >
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-2 text-sm font-semibold capitalize text-slate-100">
                    <Cpu className="h-4 w-4 text-cyan-400" />
                    {name}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 font-mono text-[11px] ring-1 ${
                      isLoaded
                        ? "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30"
                        : "bg-rose-500/15 text-rose-300 ring-rose-500/30"
                    }`}
                  >
                    {isLoaded ? "Loaded" : "Missing"}
                  </span>
                </div>

                {meta ? (
                  <div className="mt-3 space-y-1.5 text-xs">
                    <p className="font-mono text-slate-300">
                      Algorithm: {meta.algorithm ?? "unknown"}
                    </p>
                    <p className="font-mono text-slate-400">
                      Schema: {meta.schema_version ?? "—"}
                    </p>
                    {metricEntries.length > 0 && (
                      <div className="mt-2 space-y-1 border-t border-slate-800 pt-2">
                        {metricEntries.map(([mKey, mVal]) => (
                          <div
                            key={mKey}
                            className="flex items-center justify-between font-mono text-[11px]"
                          >
                            <span className="text-slate-400">{mKey}</span>
                            <span className="text-slate-200">{formatMetricValue(mVal)}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="mt-3 text-xs text-slate-500">
                    Artifact not found in {health?.models.models_dir ?? "artifacts/models"}.
                  </p>
                )}
              </div>
            );
          })}
        </div>

        {missingModels.length > 0 && (
          <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950 p-4">
            <p className="text-xs font-semibold text-amber-300">
              Phase 2 Training Quick-Start (Missing: {missingModels.join(", ")})
            </p>
            <pre className="mt-2 overflow-x-auto font-mono text-[11px] text-slate-300">
              {`python -m ai_core.scripts.preprocess\npython -m ai_core.scripts.train_supervised\npython -m ai_core.scripts.train_anomaly`}
            </pre>
          </div>
        )}
      </section>

      {/* Section 3: Danger Zone */}
      <section className="rounded-xl border border-rose-500/30 bg-rose-950/15 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold text-rose-200">
              <ShieldAlert className="h-4 w-4 text-rose-400" />
              Database &amp; Buffer Maintenance
            </h2>
            <p className="mt-1 text-xs text-rose-200/75">
              Permanently delete all persisted flow predictions from SQLite and clear the
              live buffer.
            </p>
          </div>

          {!confirmClearOpen ? (
            <button
              type="button"
              disabled={isRunning || clearBusy}
              onClick={() => setConfirmClearOpen(true)}
              className="inline-flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3.5 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear All Flow History
            </button>
          ) : (
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={clearBusy}
                onClick={() => void handleConfirmClear()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
              >
                {clearBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Confirm Clear
              </button>
              <button
                type="button"
                disabled={clearBusy}
                onClick={() => setConfirmClearOpen(false)}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs text-slate-200 hover:bg-slate-700"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
