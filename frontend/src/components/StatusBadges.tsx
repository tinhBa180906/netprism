import type { AlertLevel } from "../types/netprism";

export function AlertLevelBadge({ level }: { level: AlertLevel }) {
  const styles: Record<AlertLevel, string> = {
    normal: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
    suspicious: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
    high: "bg-rose-500/20 text-rose-300 ring-rose-500/40",
  };
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs font-medium capitalize ring-1 ${styles[level]}`}
    >
      {level}
    </span>
  );
}

export function AnonymityBadge({ label }: { label: string }) {
  const norm = label.toLowerCase();
  const style =
    norm === "tor"
      ? "bg-rose-500/15 text-rose-300 ring-rose-500/30"
      : norm === "vpn"
        ? "bg-amber-500/15 text-amber-300 ring-amber-500/30"
        : "bg-cyan-500/10 text-cyan-300 ring-cyan-500/25";

  const display = norm === "vpn" ? "VPN" : norm === "tor" ? "Tor" : "Normal";
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs font-medium ring-1 ${style}`}
    >
      {display}
    </span>
  );
}

export function ProtocolBadge({ protocol }: { protocol: string }) {
  return (
    <span className="inline-flex items-center rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300 ring-1 ring-slate-700">
      {protocol.toUpperCase()}
    </span>
  );
}

export function RiskScoreBar({ score }: { score: number }) {
  const clamped = Math.max(0, Math.min(1, Number.isFinite(score) ? score : 0));
  const pct = Math.round(clamped * 100);
  const barColor =
    pct >= 80 ? "bg-rose-500" : pct >= 55 ? "bg-amber-500" : "bg-emerald-500";

  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-800">
        <div
          className={`h-full rounded-full transition-all ${barColor}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="font-mono text-xs text-slate-300">{pct}%</span>
    </div>
  );
}
