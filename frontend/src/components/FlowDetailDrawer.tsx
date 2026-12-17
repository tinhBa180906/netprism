import { useEffect } from "react";
import { ShieldAlert, X } from "lucide-react";
import type { FlowPrediction } from "../types/netprism";
import {
  CANONICAL_FEATURE_META,
  formatAlertReason,
  formatBehaviorLabel,
  formatBytes,
  formatDurationUs,
  formatFeatureValue,
  formatLatencyMs,
} from "../utils/telemetry";
import { AlertLevelBadge, AnonymityBadge, ProtocolBadge } from "./StatusBadges";

interface FlowDetailDrawerProps {
  flow: FlowPrediction | null;
  onClose: () => void;
}

export function FlowDetailDrawer({ flow, onClose }: FlowDetailDrawerProps) {
  useEffect(() => {
    if (!flow) {
      return undefined;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [flow, onClose]);

  if (!flow) {
    return null;
  }

  const anonProbs = Object.entries(flow.anonymity.probabilities).sort(
    (a, b) => b[1] - a[1],
  );
  const behaviorProbs = Object.entries(flow.behavior.probabilities).sort(
    (a, b) => b[1] - a[1],
  );

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/70 backdrop-blur-xs"
      onClick={onClose}
    >
      <aside
        role="dialog"
        aria-modal="true"
        aria-label="Flow forensic details"
        onClick={(e) => e.stopPropagation()}
        className="flex h-full w-full max-w-2xl flex-col border-l border-slate-800 bg-slate-900 shadow-2xl"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <ProtocolBadge protocol={flow.protocol} />
              <AlertLevelBadge level={flow.alert_level} />
              <AnonymityBadge label={flow.anonymity.label} />
            </div>
            <h2 className="mt-2 truncate font-mono text-sm font-semibold text-slate-100">
              {flow.src_ip}:{flow.src_port} &rarr; {flow.dst_ip}:{flow.dst_port}
            </h2>
            <p className="mt-0.5 truncate font-mono text-xs text-slate-400">
              ID: {flow.flow_id}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="rounded-lg border border-slate-700 bg-slate-800 p-1.5 text-slate-300 hover:bg-slate-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-6 overflow-y-auto p-6">
          {/* Quick Metadata */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] text-slate-400">Packets</p>
              <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                {flow.packet_count}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] text-slate-400">Total Bytes</p>
              <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                {formatBytes(flow.total_bytes)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] text-slate-400">Duration</p>
              <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                {formatDurationUs(flow.features.flow_duration ?? 0)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] text-slate-400">AI Latency</p>
              <p className="mt-0.5 font-mono text-sm font-semibold text-cyan-300">
                {formatLatencyMs(flow.inference_latency_ms)}
              </p>
            </div>
          </div>

          {/* Alert Reasons */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
              <ShieldAlert className="h-4 w-4 text-amber-400" />
              Alert Synthesis Reasons
            </div>
            {flow.alert_reasons.length === 0 ? (
              <p className="mt-2 text-xs text-slate-400">No threat indicators detected.</p>
            ) : (
              <ul className="mt-2 space-y-1">
                {flow.alert_reasons.map((reason) => (
                  <li key={reason} className="font-mono text-xs text-amber-300">
                    &bull; {formatAlertReason(reason)}
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* 3-Model Explainability */}
          <div className="space-y-4">
            <h3 className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
              3-Model AI Explainability
            </h3>

            {/* Model 1: Anonymity */}
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">
                  1. Anonymity Detector
                </span>
                <span className="font-mono text-xs text-cyan-300">
                  {(flow.anonymity.confidence * 100).toFixed(1)}% confidence
                </span>
              </div>
              <div className="mt-3 space-y-2">
                {anonProbs.map(([label, prob]) => (
                  <div key={label} className="flex items-center gap-3 text-xs">
                    <span className="w-20 font-mono uppercase text-slate-300">{label}</span>
                    <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                      <div
                        className="h-full rounded-full bg-cyan-500"
                        style={{ width: `${Math.round(prob * 100)}%` }}
                      />
                    </div>
                    <span className="w-12 text-right font-mono text-slate-400">
                      {(prob * 100).toFixed(1)}%
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* Model 2: Behavior */}
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">
                  2. Application Behavior Classifier
                </span>
                <span className="font-mono text-xs text-emerald-300">
                  {formatBehaviorLabel(flow.behavior.label)} (
                  {(flow.behavior.confidence * 100).toFixed(1)}%)
                </span>
              </div>
              <div className="mt-3 space-y-2">
                {behaviorProbs.map(([label, prob]) => (
                  <div key={label} className="flex items-center gap-3 text-xs">
                    <span className="w-32 truncate text-slate-300">
                      {formatBehaviorLabel(label)}
                    </span>
                    <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                      <div
                        className="h-full rounded-full bg-emerald-500"
                        style={{ width: `${Math.round(prob * 100)}%` }}
                      />
                    </div>
                    <span className="w-12 text-right font-mono text-slate-400">
                      {(prob * 100).toFixed(1)}%
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* Model 3: Anomaly */}
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">
                  3. Unsupervised Anomaly Detector
                </span>
                <span className="font-mono text-xs text-amber-300">
                  Risk: {Math.round(flow.anomaly.risk_score * 100)}% ({flow.anomaly.severity})
                </span>
              </div>
              <div className="mt-3 grid grid-cols-3 gap-2 font-mono text-xs">
                <div className="rounded bg-slate-900 p-2">
                  <p className="text-[11px] text-slate-400">Raw Score</p>
                  <p className="mt-0.5 text-slate-100">
                    {flow.anomaly.anomaly_score.toFixed(4)}
                  </p>
                </div>
                <div className="rounded bg-slate-900 p-2">
                  <p className="text-[11px] text-slate-400">Warning Thr</p>
                  <p className="mt-0.5 text-amber-300">
                    {flow.anomaly.threshold_warning.toFixed(4)}
                  </p>
                </div>
                <div className="rounded bg-slate-900 p-2">
                  <p className="text-[11px] text-slate-400">Alert Thr</p>
                  <p className="mt-0.5 text-rose-300">
                    {flow.anomaly.threshold_alert.toFixed(4)}
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* 18 Canonical Flow Features */}
          <div>
            <h3 className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
              18 Canonical Bidirectional Features
            </h3>
            <div className="mt-3 grid gap-2 sm:grid-cols-2">
              {CANONICAL_FEATURE_META.map((meta) => (
                <div
                  key={meta.key}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2"
                >
                  <span className="text-xs text-slate-400">{meta.label}</span>
                  <span className="font-mono text-xs text-slate-100">
                    {formatFeatureValue(flow.features[meta.key])}{" "}
                    <span className="text-slate-500">{meta.unit}</span>
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </aside>
    </div>
  );
}
