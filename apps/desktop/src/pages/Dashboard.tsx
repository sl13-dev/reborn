// The one screen: what the app is doing, one main button, and the network.
import { AlertTriangle, ArrowDown, ArrowDownUp, ArrowUp, ChevronLeft, ChevronRight, Flag, Moon, Pause, Play, Plug, Radio, RotateCw, Search, Server, ShieldCheck, Trophy, Users } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Button, Card, Logo, Notice, ProgressBar } from "../components/ui";
import { explainStatus, type FixTarget } from "../lib/errors";
import { formatBytes, formatSpeed, ipc, isWeb, openExternal, roleUploads, uploads, type CommunityOverview, type Overview, type WorkerConfig } from "../lib/ipc";

type State = "uploading" | "waiting" | "paused" | "resting" | "capped" | "stopped" | "problem";

/** Upload/download speed from the totals of consecutive polls (smoothed). */
function useSpeeds(ov: Overview) {
  const last = useRef<{ t: number; up: number; down: number } | null>(null);
  const [speed, setSpeed] = useState({ up: 0, down: 0 });
  useEffect(() => {
    const now = performance.now();
    const prev = last.current;
    last.current = { t: now, up: ov.bytes_up_total, down: ov.bytes_down_total };
    if (!prev) return;
    const dt = (now - prev.t) / 1000;
    if (dt <= 0.2) return;
    const up = Math.max(0, (ov.bytes_up_total - prev.up) / dt);
    const down = Math.max(0, (ov.bytes_down_total - prev.down) / dt);
    setSpeed((s) => ({ up: s.up * 0.4 + up * 0.6, down: s.down * 0.4 + down * 0.6 }));
  }, [ov.bytes_up_total, ov.bytes_down_total]);
  return speed;
}

/** Upload speed of each account that posts, when there is more than one. */
function useAccountSpeeds(ov: Overview) {
  const last = useRef<{ t: number; by: Record<string, number> } | null>(null);
  const [speeds, setSpeeds] = useState<Record<string, number>>({});
  const accounts = (ov.usenet_accounts ?? []).filter((a) => a.enabled !== false && roleUploads(a.role) && a.bytes_up_total !== undefined);
  const key = accounts.map((a) => `${a.name}:${a.bytes_up_total}`).join("|");
  useEffect(() => {
    const now = performance.now();
    const by = Object.fromEntries(accounts.map((a) => [a.name, a.bytes_up_total ?? 0]));
    const prev = last.current;
    last.current = { t: now, by };
    if (!prev) return;
    const dt = (now - prev.t) / 1000;
    if (dt <= 0.2) return;
    setSpeeds((s) => Object.fromEntries(Object.entries(by).map(([name, total]) => {
      const v = Math.max(0, (total - (prev.by[name] ?? total)) / dt);
      return [name, (s[name] ?? v) * 0.4 + v * 0.6];
    })));
  }, [key]);
  // labelled by provider (`news.vipernews.com` → vipernews) to fit the tile;
  // by profile name when two share a server
  const label = (a: (typeof accounts)[number]) => (accounts.filter((b) => b.host === a.host).length > 1 ? a.name : a.host.replace(/^(news|reader|nntp)\d*\./i, "").replace(/\.[a-z]+$/i, ""));
  return accounts.length > 1 ? accounts.map((a) => ({ name: a.name, label: label(a), speed: speeds[a.name] ?? 0 })) : [];
}

function stateOf(ov: Overview, up: number): State {
  if (ov.worker_error && !ov.worker_running) return "problem";
  if (ov.usage.manual_pause) return "paused";
  if (!ov.worker_running) return "stopped";
  if (ov.availability.state === "upload_cap_reached") return "capped";
  if (ov.availability.state !== "available") return "resting";
  if (ov.worker_job && (ov.connections_open > 0 || up > 0)) return "uploading";
  return "waiting";
}

const stateStyle: Record<State, { icon: typeof Radio; ring: string; dot: string }> = {
  uploading: { icon: ArrowUp, ring: "from-violet-500 to-indigo-500", dot: "bg-emerald-500" },
  waiting: { icon: Search, ring: "from-sky-400 to-violet-500", dot: "bg-sky-500" },
  paused: { icon: Pause, ring: "from-slate-400 to-slate-500", dot: "bg-slate-400" },
  resting: { icon: Moon, ring: "from-indigo-400 to-slate-500", dot: "bg-indigo-400" },
  capped: { icon: Flag, ring: "from-emerald-400 to-teal-500", dot: "bg-emerald-500" },
  stopped: { icon: Plug, ring: "from-slate-400 to-slate-500", dot: "bg-slate-400" },
  problem: { icon: AlertTriangle, ring: "from-amber-400 to-red-500", dot: "bg-red-500" },
};

/** "at 09:00" today, "on Monday at 09:00" another day. */
function useWhen() {
  const { t, i18n } = useTranslation();
  return (iso: string | null | undefined) => {
    if (!iso) return "";
    const d = new Date(iso);
    const time = d.toLocaleTimeString(i18n.language, { hour: "2-digit", minute: "2-digit" });
    if (d.toDateString() === new Date().toDateString()) return t("dash.at", { time });
    return t("dash.onAt", { day: d.toLocaleDateString(i18n.language, { weekday: "long" }), time });
  };
}

/** Why the worker is not working now, when the schedule or a limit stops it. */
function useWhy(ov: Overview) {
  const { t } = useTranslation();
  const when = useWhen();
  const a = ov.availability;
  switch (a.state) {
    case "resting": return t("dash.why.resting", { t: when(a.until) });
    case "outside_schedule": return a.next_start ? t("dash.why.outside_schedule", { t: when(a.next_start) }) : t("dash.why.outside_never");
    case "quota_reached": return t("dash.why.quota_reached", { t: when(a.resets_at) });
    case "upload_cap_reached": return t("dash.why.upload_cap_reached", { size: formatBytes(a.limit) });
    default: return null;
  }
}

export default function Dashboard({ ov, onSettings, onChanged }: { ov: Overview; onSettings: (focus?: FixTarget) => void; onChanged: () => Promise<unknown> }) {
  const { t } = useTranslation();
  const speed = useSpeeds(ov);
  const perAccount = useAccountSpeeds(ov);
  const state = stateOf(ov, speed.up);
  const [busy, setBusy] = useState(false);
  const [updating, setUpdating] = useState(false);
  // «Subir» uploads in progress that must be paused before «Colaborar» works.
  const [otherActive, setOtherActive] = useState<string[] | null>(null);
  const style = stateStyle[state];
  const Icon = style.icon;
  const why = useWhy(ov);

  /** Live, unpaused «Subir» uploads (none in the web build). */
  async function activeLocalUploads(): Promise<string[]> {
    if (isWeb()) return [];
    const list = await uploads.list().catch(() => []);
    return list.filter((u) => (u.state === "queued" || u.state === "running") && !u.paused).map((u) => u.id);
  }

  async function primary(confirmed = false) {
    const resuming = state === "paused" || state === "stopped" || state === "problem";
    if (resuming && !confirmed) {
      const active = await activeLocalUploads();
      if (active.length) {
        setOtherActive(active);
        return;
      }
    }
    setBusy(true);
    try {
      if (confirmed && otherActive) {
        await Promise.all(otherActive.map((id) => uploads.pause(id, true)));
        setOtherActive(null);
      }
      if (state === "capped") {
        await ipc.resetUploadCap();
      } else if (state === "paused") {
        await ipc.setManualPause(false);
        if (!ov.worker_running) await ipc.workerStart();
      } else if (state === "stopped" || state === "problem") {
        await ipc.workerStart();
      } else {
        await ipc.setManualPause(true);
      }
    } finally {
      setBusy(false);
    }
  }
  const primaryLabel = state === "capped" ? t("dash.resetCap") : state === "paused" ? t("dash.resume") : state === "stopped" ? t("dash.start") : state === "problem" ? t("dash.retry") : t("dash.pause");
  const primaryIcon = state === "paused" || state === "stopped" || state === "capped" ? <Play size={16} /> : state === "problem" ? <RotateCw size={16} /> : <Pause size={16} />;

  const job = ov.worker_job;
  const jobFraction = job && job.total_bytes > 0 ? job.bytes_confirmed / job.total_bytes : 0;
  const problem = ov.worker_error
    ? { ...explainStatus("other", ov.worker_error), raw: ov.worker_error, retrying: false }
    : ov.status.last_error && Date.now() / 1000 - ov.status.last_error.at < 30 * 60
      ? { ...explainStatus(ov.status.last_error.kind, ov.status.last_error.message), raw: ov.status.last_error.message, retrying: ov.status.last_error.retrying }
      : null;

  return (
    <div className="mx-auto flex min-h-screen w-full max-w-3xl flex-col gap-4 px-4 py-5 sm:px-6">
      {/* Settings are global (top bar); the shortcuts below open them where needed. */}
      <header className="flex flex-wrap items-start justify-between gap-3">
        <Logo />
        <Accounts ov={ov} onSettings={() => onSettings("destination")} onChanged={onChanged} />
      </header>

      {ov.update_required_version && (
        <Notice
          tone="warn"
          action={
            ov.update_status?.can_self_update ? (
              <Button
                variant="primary"
                loading={updating || ov.update_status.state === "downloading" || ov.update_status.state === "restarting"}
                className="h-8 shrink-0 px-3 text-xs"
                onClick={async () => {
                  setUpdating(true);
                  try {
                    await ipc.updateApply();
                  } catch {
                    await ipc.updateCheck().catch(() => {});
                  } finally {
                    setUpdating(false);
                  }
                }}
              >
                {t("dash.updateNow")}
              </Button>
            ) : (
              <Button
                variant="secondary"
                className="h-8 shrink-0 px-3 text-xs"
                onClick={() => void openExternal(ov.update_status?.release_url ?? "https://github.com/sl13-dev/reborn/releases/latest")}
              >
                {t("dash.download")}
              </Button>
            )
          }
        >
          <div>
            {t(ov.update_status?.can_self_update ? "dash.updateRequired" : "dash.updateRequiredManual", {
              v: ov.update_required_version.replace(/^v/, ""),
            })}
            {!ov.update_status?.can_self_update && ov.update_status?.cannot_update_reason && (
              <span className="mt-1 block text-xs opacity-80">{ov.update_status.cannot_update_reason}</span>
            )}
          </div>
        </Notice>
      )}

      {!ov.update_required_version && ov.update_available && !isWeb() && (
        <Notice
          tone="info"
          action={
            ov.update_status?.can_self_update &&
            (ov.update_status.state === "available" || ov.update_status.state === "ready_to_restart") ? (
              <Button
                variant="secondary"
                loading={updating}
                className="h-8 shrink-0 px-3 text-xs"
                onClick={async () => {
                  setUpdating(true);
                  try {
                    await ipc.updateApply();
                  } catch {
                    await ipc.updateCheck().catch(() => {});
                  } finally {
                    setUpdating(false);
                  }
                }}
              >
                {t("dash.updateNow")}
              </Button>
            ) : (
              <Button variant="secondary" className="h-8 shrink-0 px-3 text-xs" onClick={() => void openExternal("https://github.com/sl13-dev/reborn/releases/latest")}>
                {t("dash.download")}
              </Button>
            )
          }
        >
          {t("dash.update", { v: ov.update_available })}
        </Notice>
      )}

      <Card className="overflow-hidden p-0">
        <div className="flex flex-col gap-5 p-6 sm:flex-row sm:items-center">
          <div className={`relative flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br ${style.ring} text-white shadow-lg`}>
            <Icon size={28} strokeWidth={2.2} />
            <span className={`absolute -right-1 -top-1 h-3.5 w-3.5 rounded-full border-2 border-card ${style.dot} ${state === "uploading" || state === "waiting" ? "pulse-dot" : ""}`} />
          </div>
          <div className="min-w-0 flex-1">
            <h1 className="text-2xl font-semibold tracking-tight">
              {state === "resting" && (ov.availability.state === "outside_schedule" || ov.availability.state === "quota_reached") ? t(`dash.title.${ov.availability.state}`) : t(`dash.states.${state}`)}
            </h1>
            <p className="mt-0.5 text-sm text-muted">{(state === "resting" || state === "capped") && why ? why : t(`dash.stateText.${state}`)}</p>
          </div>
          <Button onClick={() => primary()} loading={busy} icon={primaryIcon} variant={state === "uploading" || state === "waiting" || state === "resting" ? "secondary" : "primary"} className="h-11 min-w-32 px-5">
            {primaryLabel}
          </Button>
        </div>

        {otherActive && (
          <div className="border-t border-line px-6 py-4">
            <Notice
              tone="warn"
              action={
                <div className="flex shrink-0 gap-2">
                  <Button variant="secondary" className="h-8 px-3 text-xs" onClick={() => setOtherActive(null)}>
                    {t("common.cancel")}
                  </Button>
                  <Button className="h-8 px-3 text-xs" onClick={() => primary(true)}>
                    {t("dash.pauseUploadsYes")}
                  </Button>
                </div>
              }
            >
              {t("dash.uploadsActive", { n: otherActive.length })}
            </Notice>
          </div>
        )}

        {job && job.total_bytes > 0 && (
          <div className="border-t border-line bg-field/50 px-6 py-4">
            <div className="mb-2 flex items-baseline justify-between gap-3 text-sm">
              <span className="min-w-0 truncate">
                <span className="text-muted">{t("dash.current")} · </span>
                <span className="font-medium">{ov.current_file ?? "…"}</span>
              </span>
              <span className="shrink-0 tabular-nums text-muted">{Math.floor(jobFraction * 100)}%</span>
            </div>
            <ProgressBar value={jobFraction} />
            <p className="mt-1.5 text-xs tabular-nums text-muted">{t("dash.of", { done: formatBytes(job.bytes_confirmed), total: formatBytes(job.total_bytes) })}</p>
          </div>
        )}
      </Card>

      {problem && (
        <Notice
          tone={problem.retrying ? "warn" : "bad"}
          action={
            problem.fix && (
              <Button variant="secondary" className="h-8 shrink-0 px-3 text-xs" onClick={() => onSettings(problem.fix)}>
                {t(`dash.fix.${problem.fix}`)}
              </Button>
            )
          }
        >
          <p className="font-medium">{t(`err.${problem.key}`)}</p>
          {problem.retrying && <p className="mt-0.5 opacity-80">{t("dash.retrying")}</p>}
          <details className="mt-1.5">
            <summary className="cursor-pointer text-xs opacity-70">{t("dash.details")}</summary>
            <p className="mt-1 break-words font-mono text-[11px] opacity-70">{problem.raw}</p>
          </details>
        </Notice>
      )}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Stat
          icon={<ArrowUp size={15} />}
          label={t("dash.up")}
          value={formatSpeed(speed.up)}
          accent
          detail={perAccount.length > 0 && (
            <ul className="mt-1 space-y-0.5 text-[11px] leading-tight text-muted" aria-label={t("dash.upByAccount")}>
              {perAccount.map((a) => (
                <li key={a.name} className="flex justify-between gap-2">
                  <span className="truncate" title={a.name}>{a.label}</span>
                  <span className="shrink-0 tabular-nums">{formatSpeed(a.speed)}</span>
                </li>
              ))}
            </ul>
          )}
        />
        <Stat icon={<ArrowDown size={15} />} label={t("dash.down")} value={formatSpeed(speed.down)} />
        <Stat icon={<Radio size={15} />} label={t("dash.today")} value={formatBytes(ov.usage.uploaded_today)} />
        <Stat icon={<Plug size={15} />} label={t("dash.conns")} value={`${ov.connections_open}`} sub={t("dash.connsOf", { max: ov.connections_max })} />
      </div>

      <CheckerStatus ov={ov} onSettings={() => onSettings("checker")} />

      <Community />
    </div>
  );
}

function Stat({ icon, label, value, sub, accent, detail }: { icon: React.ReactNode; label: string; value: string; sub?: string; accent?: boolean; detail?: React.ReactNode }) {
  return (
    <div className="rounded-2xl border border-line bg-card px-4 py-3.5 shadow-card">
      <div className={`flex items-center gap-1.5 text-xs font-medium ${accent ? "text-violet-600 dark:text-violet-400" : "text-muted"}`}>
        {icon}
        {label}
      </div>
      <div className="mt-1 text-xl font-semibold tabular-nums tracking-tight">
        {value}
        {sub && <span className="ml-1 text-xs font-normal text-muted">{sub}</span>}
      </div>
      {detail}
    </div>
  );
}

const roleIcon = { download: ArrowDown, upload: ArrowUp, both: ArrowDownUp };

/** Whether links are being checked with the dedicated download account:
 *  green when it is set up, red when it is missing or has no password. */
function CheckerStatus({ ov, onSettings }: { ov: Overview; onSettings: () => void }) {
  const { t } = useTranslation();
  const account = (ov.usenet_accounts ?? []).find((a) => a.enabled !== false && (
    ov.checker_profile === undefined ? a.role === "checker" : a.name === ov.checker_profile
  ));
  const on = !!account?.ready;
  const hint = on ? t("checker.onHint", { host: account.host || account.name }) : account ? t("checker.notReady") : t("checker.offHint");
  return (
    <button
      type="button"
      onClick={onSettings}
      title={hint}
      data-checker={on ? "on" : "off"}
      className={
        "flex w-full items-center gap-2.5 rounded-2xl border px-4 py-3 text-left text-sm shadow-card transition-colors " +
        (on
          ? "border-emerald-200 bg-emerald-50 text-emerald-900 hover:bg-emerald-100 dark:border-emerald-900/50 dark:bg-emerald-950/40 dark:text-emerald-200"
          : "border-red-200 bg-red-50 text-red-900 hover:bg-red-100 dark:border-red-900/50 dark:bg-red-950/40 dark:text-red-200")
      }
    >
      <span aria-hidden className={"size-2.5 shrink-0 rounded-full " + (on ? "bg-emerald-500" : "bg-red-500")} />
      <ShieldCheck size={16} className="shrink-0" />
      <span className="font-medium">{t(on ? "checker.on" : "checker.off")}</span>
      <span className="min-w-0 truncate text-xs opacity-80">{hint}</span>
    </button>
  );
}

/** Where jobs come from and which upload accounts post them, plus the
 *  Usenet accounts in use (the list is hidden with a single account). */
function Accounts({ ov, onSettings, onChanged }: { ov: Overview; onSettings: () => void; onChanged: () => Promise<unknown> }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [cfg, setCfg] = useState<WorkerConfig | null>(null);
  const all = ov.usenet_accounts ?? [];
  const list = all.filter((a): a is typeof a & { role: keyof typeof roleIcon } => a.enabled !== false && a.role != null && a.role !== "checker");
  const uploaders = list.filter((a) => roleUploads(a.role));
  const readers = list.filter((a) => a.role === "download" || a.role === "both");
  const signature = all.map((a) => `${a.name}:${a.role}:${a.enabled !== false}`).join("|") + `|${ov.source}`;
  useEffect(() => {
    ipc.getConfig().then(setCfg).catch(() => {});
  }, [signature]);
  if (!cfg) return null;

  // «Origen»: AllDebrid, a Usenet download account (the preferred one; the
  // others still fill in missing articles) or both kinds of job.
  const usenetOptions = readers.length ? readers.map((a) => ({ value: `usenet:${a.name}`, label: `Usenet · ${a.host || a.name}` })) : [{ value: "usenet:", label: t("accounts.choose.usenet") }];
  const sourceOptions = [
    ...(ov.alldebrid_configured ? [{ value: "alldebrid", label: "AllDebrid" }] : []),
    ...usenetOptions,
    ...(ov.alldebrid_configured || cfg.source == null ? [{ value: "both", label: t("accounts.choose.both") }] : []),
  ];
  const preferred = cfg.source_usenet_profile && readers.some((a) => a.name === cfg.source_usenet_profile) ? cfg.source_usenet_profile : readers[0]?.name ?? "";
  const sourceValue = cfg.source == null ? "both" : cfg.source === "alldebrid" ? "alldebrid" : `usenet:${preferred}`;
  const chosenUpload = uploaders.some((a) => a.name === cfg.collaborate_upload_profile) ? cfg.collaborate_upload_profile! : "";

  async function change(edit: (c: WorkerConfig) => WorkerConfig) {
    setBusy(true);
    setError(false);
    try {
      const current = await ipc.getConfig();
      // Roles inferred from old configs follow `source_usenet_profile`:
      // write them down so a new choice does not change what an account does.
      const roles = new Map(all.map((a) => [a.name, a.role]));
      const fixed = { ...current, usenet_profiles: current.usenet_profiles.map((p) => (p.role ? p : { ...p, role: roles.get(p.name) ?? null })) };
      const next = edit(fixed);
      await ipc.saveConfig(next, true);
      setCfg(next);
      await onChanged();
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }

  function chooseSource(v: string) {
    change((c) => {
      if (v === "alldebrid") return { ...c, source: "alldebrid" };
      if (v === "both") return { ...c, source: null };
      const name = v.slice("usenet:".length);
      return { ...c, source: "usenet", source_usenet_profile: name || c.source_usenet_profile || null };
    });
  }

  const select = "h-9 w-full min-w-0 max-w-56 rounded-xl border border-line bg-field px-2 text-sm text-ink focus:border-violet-500 focus:outline-none disabled:opacity-60";
  return (
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <label className="flex min-w-0 items-center gap-2 text-[13px] text-muted">
          <span className="flex shrink-0 items-center gap-1.5"><ArrowDown size={13} />{t("accounts.choose.source")}</span>
          <select aria-label={t("accounts.choose.source")} value={sourceValue} disabled={busy} onChange={(e) => chooseSource(e.target.value)} className={select}>
            {sourceOptions.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
        </label>
        <label className="flex min-w-0 items-center gap-2 text-[13px] text-muted">
          <span className="flex shrink-0 items-center gap-1.5"><ArrowUp size={13} />{t("accounts.choose.postWith")}</span>
          <select
            aria-label={t("accounts.choose.postWith")}
            value={chosenUpload}
            disabled={busy || uploaders.length === 0}
            onChange={(e) => {
              const name = e.target.value || null;
              change((c) => ({ ...c, collaborate_upload_profile: name }));
            }}
            className={select}
          >
            {uploaders.length !== 1 && <option value="">{t("accounts.choose.allUploads", { n: uploaders.length })}</option>}
            {uploaders.map((a) => <option key={a.name} value={a.name}>{a.host || a.name}</option>)}
          </select>
        </label>
        <button type="button" onClick={onSettings} className="flex h-9 items-center gap-1.5 rounded-xl px-2 text-xs font-medium text-muted hover:bg-field hover:text-ink">
          <Server size={15} />
          {t("accounts.dashTitle")}
        </button>
      </div>
      {error && <p className="mt-2 text-xs text-red-600 dark:text-red-400">{t("accounts.choose.error")}</p>}
      {list.length >= 2 && (
        <ul className="mt-2 flex flex-wrap gap-2">
          {list.map((a) => {
            const Icon = roleIcon[a.role];
            return (
              <li key={a.name} title={t(`accounts.roleHint.${a.role}`)} className="flex min-w-0 items-center gap-1.5 rounded-lg border border-line bg-field/40 px-2.5 py-1 text-xs">
                <Icon size={12} className="shrink-0 text-violet-600 dark:text-violet-400" />
                <span className="truncate font-medium">{a.host || a.name}</span>
                <span className="text-muted">{t(`accounts.roles.${a.role}`)} · {a.connections}</span>
                {!a.ready && <span className="text-amber-600 dark:text-amber-400">· {t("accounts.notReady")}</span>}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

type CommunityTab = "live" | "recent" | "ranking";

function Community() {
  const { t, i18n } = useTranslation();
  const [c, setC] = useState<CommunityOverview | null>(null);
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<CommunityTab>("live");
  const [page, setPage] = useState(0);
  useEffect(() => {
    let alive = true;
    const load = () => ipc.community().then((v) => alive && setC(v)).catch(() => {});
    load();
    const i = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(i);
    };
  }, []);
  if (!c?.enabled) return null;
  const me = c.ranking.find((r) => r.you);
  const online = c.online_count ?? c.online.length;
  const hasDetails = c.online.length > 0 || c.recent.length > 0 || c.ranking.length > 0;
  // The coordinator sends the top positions in order and, when you are lower
  // down, your own row last: page through the former and pin the latter.
  const top = c.ranking.filter((r, i) => r.position === i + 1);
  const pinned = me && !top.includes(me) ? me : null;
  const pages = Math.max(1, Math.ceil(top.length / RANK_PAGE));
  const current = Math.min(page, pages - 1);
  const rows = top.slice(current * RANK_PAGE, (current + 1) * RANK_PAGE);
  const myPage = me && !pinned ? Math.floor((me.position - 1) / RANK_PAGE) : null;
  const tabs: { id: CommunityTab; label: string; count: number }[] = [
    { id: "live", label: t("dash.tabLive"), count: c.online.length },
    { id: "recent", label: t("dash.tabRecent"), count: c.recent.length },
    { id: "ranking", label: t("dash.tabRanking"), count: c.ranking.length },
  ];
  return (
    <Card className="p-0">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 p-5">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-violet-100 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300">
            <Users size={19} />
          </span>
          <div>
            <div className="text-xs font-medium text-muted">{t("dash.community")}</div>
            <div className="text-lg font-semibold tabular-nums tracking-tight">
              {formatSpeed(c.upload_bytes_per_sec)} <span className="text-xs font-normal text-muted">{t("dash.networkSpeed")}</span>
            </div>
          </div>
        </div>
        <div className="flex flex-1 flex-wrap items-center gap-2 text-xs">
          <Pill>{t("dash.online", { n: online })}</Pill>
          <Pill>{t("dash.queue", { n: c.catalog.pending })}</Pill>
          {c.total_jobs_completed > 0 && (
            <Pill>{t("dash.totalJobs", { n: c.total_jobs_completed.toLocaleString(i18n.language) })}</Pill>
          )}
          {c.total_bytes_uploaded > 0 && (
            <Pill>{t("dash.totalUploaded", { size: formatBytes(c.total_bytes_uploaded) })}</Pill>
          )}
          {me && (
            <Pill strong>
              <Trophy size={12} /> {t("dash.position", { n: me.position })}
            </Pill>
          )}
        </div>
        {hasDetails && (
          <Button variant="ghost" className="h-8 px-3 text-xs" onClick={() => setOpen(!open)}>
            {open ? t("dash.hideRanking") : t("dash.showRanking")}
          </Button>
        )}
      </div>
      {open && (
        <div className="fade-in border-t border-line">
          <div className="flex items-center gap-1 border-b border-line px-4 py-2 text-xs" role="tablist">
            {tabs.map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={tab === item.id}
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 font-medium transition-colors ${
                  tab === item.id
                    ? "bg-violet-100 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300"
                    : "text-muted hover:text-ink"
                }`}
              >
                <span>{item.label}</span>
                <span className="tabular-nums opacity-70">{item.count}</span>
              </button>
            ))}
          </div>

          {tab === "live" && (
            c.online.length === 0 ? (
              <p className="px-5 py-4 text-xs text-muted">{t("dash.noOnline")}</p>
            ) : (
              <ul className="divide-y divide-line">
                {c.online.map((u, idx) => (
                  <OnlineRow key={`${u.nick ?? "anon"}-${idx}`} u={u} />
                ))}
              </ul>
            )
          )}

          {tab === "recent" && (
            c.recent.length === 0 ? (
              <p className="px-5 py-4 text-xs text-muted">{t("dash.noRecent")}</p>
            ) : (
              <ul className="divide-y divide-line">
                {c.recent.map((item, idx) => (
                  <RecentRow key={`${item.completed_at}-${idx}`} item={item} />
                ))}
              </ul>
            )
          )}

          {tab === "ranking" && (
            <>
              <ol className="divide-y divide-line">
                {rows.map((r) => (
                  <RankRow key={r.position} r={r} />
                ))}
                {pinned && (
                  <>
                    <li className="px-5 py-1 text-center text-xs text-muted" aria-hidden>…</li>
                    <RankRow r={pinned} />
                  </>
                )}
              </ol>
              {pages > 1 && (
                <div className="flex items-center justify-between gap-2 border-t border-line px-3 py-2 text-xs text-muted">
                  <Button variant="ghost" className="h-8 w-8 shrink-0 px-0!" aria-label={t("dash.prev")} disabled={current === 0} onClick={() => setPage(current - 1)}>
                    <ChevronLeft size={16} />
                  </Button>
                  <span className="tabular-nums">{t("dash.page", { n: current + 1, total: pages })}</span>
                  {myPage !== null && myPage !== current && (
                    <Button variant="ghost" className="h-8 px-2.5 text-xs" onClick={() => setPage(myPage)}>
                      {t("dash.goToMe")}
                    </Button>
                  )}
                  <Button variant="ghost" className="h-8 w-8 shrink-0 px-0!" aria-label={t("dash.next")} disabled={current >= pages - 1} onClick={() => setPage(current + 1)}>
                    <ChevronRight size={16} />
                  </Button>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </Card>
  );
}

function OnlineRow({ u }: { u: CommunityOverview["online"][number] }) {
  const { t } = useTranslation();
  const statusLabel = t(`dash.workerStatus.${u.status}`, { defaultValue: u.status });
  return (
    <li className={`px-5 py-2.5 text-sm ${u.you ? "bg-violet-50/70 dark:bg-violet-500/10" : ""}`}>
      <div className="flex items-center gap-3">
        <span className="min-w-0 flex-1 truncate font-medium">
          {u.nick ? `@${u.nick}` : t("dash.anon")}
          {u.you && <span className="ml-1.5 text-xs font-normal text-violet-600 dark:text-violet-400">({t("dash.you")})</span>}
        </span>
        <span className="text-xs text-muted">{statusLabel}</span>
        {u.upload_bytes_per_sec > 0 && (
          <span className="w-24 text-right text-xs font-medium tabular-nums text-violet-700 dark:text-violet-300">
            {formatSpeed(u.upload_bytes_per_sec)}
          </span>
        )}
      </div>
      {u.uploads.length > 0 && (
        <ul className="mt-1.5 space-y-1.5">
          {u.uploads.map((up, i) => {
            const frac = up.bytes_total > 0 ? Math.min(1, up.bytes_confirmed / up.bytes_total) : null;
            return (
              <li key={i} className="space-y-1 text-xs text-muted">
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 flex-1 truncate" title={up.title ?? undefined}>
                    {up.title ?? t("dash.resolvingLink")}
                  </span>
                  {frac !== null && (
                    <span className="shrink-0 tabular-nums">
                      {(frac * 100).toFixed(0)}% · {formatBytes(up.bytes_confirmed)} / {formatBytes(up.bytes_total)}
                    </span>
                  )}
                </div>
                {frac !== null && <ProgressBar value={frac} className="h-1.5" />}
              </li>
            );
          })}
        </ul>
      )}
    </li>
  );
}

function RecentRow({ item }: { item: CommunityOverview["recent"][number] }) {
  const { t, i18n } = useTranslation();
  const time = new Date(item.completed_at * 1000).toLocaleTimeString(i18n.language, {
    hour: "2-digit",
    minute: "2-digit",
  });
  return (
    <li className="flex items-center gap-3 px-5 py-2.5 text-sm">
      <span className="w-12 shrink-0 text-xs tabular-nums text-muted">{time}</span>
      <span className="min-w-0 flex-1 truncate" title={item.title ?? undefined}>
        {item.title ?? t("dash.untitled")}
      </span>
      <span className="shrink-0 text-xs text-muted">
        {item.nick ? `@${item.nick}` : t("dash.anon")}
      </span>
    </li>
  );
}

const RANK_PAGE = 10;

function RankRow({ r }: { r: CommunityOverview["ranking"][number] }) {
  const { t } = useTranslation();
  return (
    <li className={`flex items-center gap-3 px-5 py-2.5 text-sm ${r.you ? "bg-violet-50/70 dark:bg-violet-500/10" : ""}`}>
      <span className="w-6 text-center font-semibold tabular-nums text-muted">{r.position <= 3 ? ["🥇", "🥈", "🥉"][r.position - 1] : r.position}</span>
      <span className="min-w-0 flex-1 truncate font-medium">
        {r.nick ? `@${r.nick}` : t("dash.anon")}
        {r.you && <span className="ml-1.5 text-xs font-normal text-violet-600 dark:text-violet-400">({t("dash.you")})</span>}
      </span>
      <span className="text-xs text-muted">{t("dash.jobs", { n: r.jobs_completed })}</span>
      <span className="w-20 text-right font-medium tabular-nums">{formatBytes(r.bytes_uploaded)}</span>
    </li>
  );
}

function Pill({ children, strong }: { children: React.ReactNode; strong?: boolean }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 font-medium ${strong ? "bg-amber-100 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300" : "bg-field text-muted ring-1 ring-line"}`}>
      {children}
    </span>
  );
}
