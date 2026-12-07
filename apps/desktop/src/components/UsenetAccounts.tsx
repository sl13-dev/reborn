// Transfer accounts and the dedicated checker share the account form.
import { ArrowDown, ArrowDownUp, ArrowUp, ChevronDown, Plus, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { MAX_USENET_ACCOUNTS, PROFILE, effectiveConnections, roleDownloads, roleUploads, type UsenetProfile, type UsenetRole, type WorkerConfig } from "../lib/ipc";
import EnvSecretHelp from "./EnvSecretHelp";
import { Button, Notice } from "./ui";
import { draftFrom, draftMissing, profileFrom, UsenetForm, type UsenetDraft } from "./UsenetForm";

export interface AccountDraft {
  name: string;
  role: UsenetRole;
  draft: UsenetDraft;
  /** A password is already stored for this account. */
  kept: boolean;
  open: boolean;
}

/** Same inference as the backend (`WorkerConfig::role_of`) for old configs:
 * the publishing account only uploads, a separate source account downloads. */
function roleOf(c: WorkerConfig, p: UsenetProfile): UsenetRole | null {
  if (p.role) return p.role;
  if (p.name === c.active_usenet_profile) return "upload";
  return p.name === c.source_usenet_profile ? "download" : null;
}

export function accountsFrom(c: WorkerConfig): AccountDraft[] {
  const list = c.usenet_profiles
    .map((p) => ({ p, role: roleOf(c, p) }))
    .filter((x): x is { p: UsenetProfile; role: UsenetRole } => x.role !== null)
    .map(({ p, role }) => ({ name: p.name, role, draft: draftFrom(p), kept: true, open: false }));
  if (!list.some((a) => a.role !== "checker")) {
    const name = list.some((a) => a.name === PROFILE.destination) ? freeName(list) : PROFILE.destination;
    list.unshift({ name, role: "upload", draft: draftFrom(), kept: false, open: true });
  }
  return list;
}

function freeName(list: AccountDraft[]): string {
  for (let i = list.length + 1; ; i++) {
    const n = `cuenta-${i}`;
    if (!list.some((a) => a.name === n)) return n;
  }
}

/** Profiles plus the preferred upload/download account for the config. */
export function profilesFrom(list: AccountDraft[], previous: UsenetProfile[]) {
  const profiles = list.map((a) => {
    const profile = profileFrom(a.name, a.draft, previous.find((p) => p.name === a.name));
    return { ...profile, role: a.role, newsgroups: a.role === "checker" ? [] : profile.newsgroups };
  });
  return {
    profiles,
    active: list.find((a) => roleUploads(a.role))?.name ?? null,
    source: list.find((a) => roleDownloads(a.role))?.name ?? null,
  };
}

/** First problem that blocks saving, as an i18n key. */
export function accountsProblem(list: AccountDraft[], headless = false, needDownload = false): string | null {
  if (!list.some((a) => roleUploads(a.role))) return "accounts.needUpload";
  if (needDownload && !list.some((a) => roleDownloads(a.role))) return "accounts.needDownload";
  // Headless (web without keyring): passwords come from files, not the form.
  if (list.some((a) => draftMissing(a.draft, a.kept || headless))) return "accounts.incomplete";
  return null;
}

const roles: { role: UsenetRole; icon: typeof ArrowUp }[] = [
  { role: "download", icon: ArrowDown },
  { role: "upload", icon: ArrowUp },
  { role: "both", icon: ArrowDownUp },
];

export function UsenetAccounts({
  value,
  onChange,
  onTest,
  busy,
  headless = false,
  onRecheck,
  checker = false,
  needDownload = false,
}: {
  value: AccountDraft[];
  onChange: (v: AccountDraft[]) => void;
  onTest: (a: AccountDraft) => void;
  busy?: boolean;
  /** Web without keyring: each password is read from a file instead. */
  headless?: boolean;
  onRecheck?: () => Promise<unknown>;
  checker?: boolean;
  needDownload?: boolean;
}) {
  const { t } = useTranslation();
  const visible = value.filter((a) => (a.role === "checker") === checker);
  const set = (name: string, p: Partial<AccountDraft>) => onChange(value.map((a) => (a.name === name ? { ...a, ...p } : a)));
  const max = checker ? 1 : MAX_USENET_ACCOUNTS;
  const connectionLimit = checker ? 4 : undefined;
  function add() {
    const name = checker && !value.some((a) => a.name === PROFILE.checker) ? PROFILE.checker : freeName(value);
    onChange([...value.map((a) => ({ ...a, open: false })), { name, role: checker ? "checker" : "download", draft: draftFrom(), kept: false, open: true }]);
  }
  return (
    <div className="space-y-3">
      {visible.map((a, i) => {
        const missing = draftMissing(a.draft, a.kept || headless);
        return (
          <div key={a.name} className="rounded-xl border border-line bg-field/40">
            <div className="flex flex-wrap items-center gap-2 p-3">
              <button type="button" aria-expanded={a.open} onClick={() => set(a.name, { open: !a.open })} className="flex min-w-0 flex-1 items-center gap-2 text-left">
                <ChevronDown size={15} className={`shrink-0 text-muted transition-transform ${a.open ? "rotate-180" : ""}`} />
                <span className="min-w-0">
                  <span className="block truncate text-sm font-medium">{a.draft.host.trim() || t("accounts.unnamed", { n: i + 1 })}</span>
                  <span className={`block text-xs ${missing ? "text-amber-600 dark:text-amber-400" : "text-muted"}`}>
                    {missing ? t("accounts.missing") : t("accounts.summary", { user: a.draft.user, n: Math.min(connectionLimit ?? Infinity, effectiveConnections(a.draft.conns, a.draft.percent)) })}
                  </span>
                </span>
              </button>
              {!checker && <div role="radiogroup" aria-label={t("accounts.role")} className="flex shrink-0 rounded-lg border border-line bg-card p-0.5">
                {roles.map(({ role, icon: Icon }) => (
                  <button
                    key={role}
                    type="button"
                    role="radio"
                    aria-checked={a.role === role}
                    title={t(`accounts.roleHint.${role}`)}
                    onClick={() => set(a.name, { role })}
                    className={`flex h-7 items-center gap-1 rounded-md px-2 text-xs font-medium ${a.role === role ? "bg-violet-600 text-white" : "text-muted hover:text-ink"}`}
                  >
                    <Icon size={12} />
                    {t(`accounts.roles.${role}`)}
                  </button>
                ))}
              </div>}
            </div>
            {a.open && (
              <div className="fade-in space-y-3 border-t border-line p-3">
                <UsenetForm value={a.draft} onChange={(draft) => set(a.name, { draft })} passKept={a.kept} showGroup={roleUploads(a.role)} hidePassword={headless} connectionLimit={connectionLimit} />
                {headless && onRecheck && <EnvSecretHelp name={`REBORN_USENET_${a.name.replaceAll("-", "_").toUpperCase()}_PASSWORD_FILE`} onRecheck={onRecheck} />}
                <div className="flex justify-end gap-2">
                  {(checker || visible.length > 1) && (
                    <Button variant="danger" className="h-8 px-3 text-xs" icon={<Trash2 size={13} />} onClick={() => onChange(value.filter((p) => p.name !== a.name))}>
                      {t("accounts.remove")}
                    </Button>
                  )}
                  <Button variant="secondary" className="h-8 px-3 text-xs" disabled={busy || missing} onClick={() => onTest(a)}>
                    {t(checker ? "checker.test" : "settings.test")}
                  </Button>
                </div>
              </div>
            )}
          </div>
        );
      })}
      {(!checker || visible.length < max) && <div className="flex items-center justify-between gap-2">
        {!checker && <span className="text-xs text-muted">{t("accounts.count", { n: visible.length, max })}</span>}
        <Button
          variant="secondary"
          className="h-8 px-3 text-xs"
          icon={<Plus size={14} />}
          disabled={busy || visible.length >= max}
          onClick={add}
        >
          {t("accounts.add")}
        </Button>
      </div>}
      {!checker && !visible.some((a) => roleUploads(a.role)) && <Notice tone="bad">{t("accounts.needUpload")}</Notice>}
      {!checker && needDownload && !visible.some((a) => roleDownloads(a.role)) && <Notice tone="bad">{t("accounts.needDownload")}</Notice>}
    </div>
  );
}
