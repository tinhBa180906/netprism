import { Activity, AlertTriangle, LayoutDashboard, Shield, SlidersHorizontal } from "lucide-react";
import type { DashboardView } from "../types/netprism";

interface SidebarProps {
  activeView: DashboardView;
  onSelectView: (view: DashboardView) => void;
  liveFlowCount: number;
  alertCount: number;
}

interface NavItem {
  id: DashboardView;
  label: string;
  icon: typeof LayoutDashboard;
  badge?: number;
  badgeTone?: "cyan" | "rose";
}

export function Sidebar({
  activeView,
  onSelectView,
  liveFlowCount,
  alertCount,
}: SidebarProps) {
  const navItems: NavItem[] = [
    { id: "overview", label: "Overview", icon: LayoutDashboard },
    {
      id: "live_flows",
      label: "Live Flows",
      icon: Activity,
      badge: liveFlowCount,
      badgeTone: "cyan",
    },
    {
      id: "alerts",
      label: "Alerts",
      icon: AlertTriangle,
      badge: alertCount,
      badgeTone: "rose",
    },
    { id: "controls", label: "Capture & Models", icon: SlidersHorizontal },
  ];

  return (
    <aside className="flex w-full flex-col border-b border-slate-800 bg-slate-900/90 lg:w-64 lg:shrink-0 lg:border-r lg:border-b-0">
      <div className="flex items-center gap-3 border-b border-slate-800 px-5 py-4">
        <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400 ring-1 ring-cyan-500/30">
          <Shield className="h-5 w-5" />
        </div>
        <div>
          <h1 className="text-base font-semibold tracking-tight text-slate-100">
            NetPrism ETA
          </h1>
          <p className="text-xs text-slate-400">Encrypted Traffic AI</p>
        </div>
      </div>

      <nav className="flex gap-1 overflow-x-auto p-3 lg:flex-1 lg:flex-col">
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectView(item.id)}
              className={`flex items-center justify-between gap-3 rounded-lg px-3 py-2.5 text-sm font-medium whitespace-nowrap transition-colors ${
                isActive
                  ? "bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30"
                  : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
              }`}
            >
              <span className="flex items-center gap-2.5">
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </span>
              {item.badge !== undefined && (
                <span
                  className={`rounded-full px-2 py-0.5 font-mono text-xs ${
                    item.badgeTone === "rose" && item.badge > 0
                      ? "bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/30"
                      : "bg-slate-800 text-slate-300"
                  }`}
                >
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="hidden border-t border-slate-800 px-5 py-3 text-xs text-slate-500 lg:block">
        <p className="font-mono">18-Feature Canonical Contract</p>
        <p className="mt-0.5">Local Lab &amp; Research Mode</p>
      </div>
    </aside>
  );
}
