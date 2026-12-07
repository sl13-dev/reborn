// Settings in a side panel for transfers, collaboration and replica checks.
import { CalendarClock, CloudDownload, Server, ShieldCheck, SlidersHorizontal, Users } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import EnvSecretHelp from "../components/EnvSecretHelp";
import { ScheduleForm, browserZone, scheduleDraft, schedulePolicy, type ScheduleDraft } from "../components/ScheduleForm";
import { accountsFrom, accountsProblem, profilesFrom, UsenetAccounts, type AccountDraft } from "../components/UsenetAccounts";
import { draftMissing } from "../components/UsenetForm";
import { Button, Choice, Field, Input, More, Notice, PasswordInput, Section, Sheet } from "../components/ui";
import { explain, type FixTarget } from "../lib/errors";
import { ipc, isWeb, normalizeNick, roleUploads, type Overview, type SourceKind, type WorkerConfig } from "../lib/ipc";

const tabs = ["general", "checker"] as const;
type SettingsTab = typeof tabs[number];

export default function SettingsSheet({ ov, open, focus, onClose, onRecheck }: { ov: Overview; open: boolean; focus: FixTarget; onClose: () => void; onRecheck: () => Promise<unknown> }) {
  const { t, i18n } = useTranslation();
  const [tab, setTab] = useState<SettingsTab>("general");
  const [cfg, setCfg] = useState<WorkerConfig | null>(null);
  const [source, setSource] = useState<SourceKind>("alldebrid");
  const [apiKey, setApiKey] = useState("");
  const [accounts, setAccounts] = useState<AccountDraft[]>([]);
  const [nick, setNick] = useState("");
  const [upMBs, setUpMBs] = useState(0);
  const [schedule, setSchedule] = useState<ScheduleDraft>(scheduleDraft(null));
  const [sinceReset, setSinceReset] = useState(0);
  const [language, setLanguage] = useState("es");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "good" | "bad" | "warn"; text: string } | null>(null);
  const [confirmLeave, setConfirmLeave] = useState(false);
  const headless = isWeb() && !ov.keyring_available;
  const refs = { source: useRef<HTMLDivElement>(null), destination: useRef<HTMLDivElement>(null), token: useRef<HTMLDivElement>(null) };

  useEffect(() => {
    if (open) setTab(focus === "checker" ? "checker" : "general");
  }, [open, focus]);

  useEffect(() => {
    if (!open) return;
    setMsg(null);
    setApiKey("");
    setConfirmLeave(false);
    ipc.getConfig().then((c) => {
      setCfg(c);
      setSource(c.source ?? (ov.alldebrid_configured ? "alldebrid" : "usenet"));
      setAccounts(accountsFrom(c));
      setNick(c.nick ?? "");
      setUpMBs(c.limits.upload ? Math.round((c.limits.upload / 1e6) * 10) / 10 : 0);
      setSchedule(scheduleDraft(c.schedule));
      setLanguage(c.language);
    });
  }, [open, ov.alldebrid_configured]);

  useEffect(() => {
    if (open) setSinceReset(ov.usage.uploaded_since_reset ?? 0);
  }, [open, ov.usage.uploaded_since_reset]);

  useEffect(() => {
    if (open && focus && focus !== "checker" && cfg && tab === "general") refs[focus].current?.scrollIntoView({ behavior: "smooth", block: "start" });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, focus, cfg]);

  if (!cfg) return null;

  function build(): WorkerConfig {
    const { profiles, active, source: src } = profilesFrom(accounts, cfg!.usenet_profiles);
    return {
      ...cfg!,
      language,
      nick: normalizeNick(nick) ?? null,
      source,
      usenet_profiles: profiles,
      active_usenet_profile: active,
      source_usenet_profile: src,
      limits: { ...cfg!.limits, upload: Math.max(0, Math.round(upMBs * 1e6)) },
      schedule: schedulePolicy(cfg!.schedule, schedule),
    };
  }

  async function storeSecrets() {
    if (headless) return;
    const put = async (kind: "alldebrid" | "usenet", v: string, p?: string) => {
      try {
        await ipc.setSecret(kind, v, p);
      } catch (e) {
        if (String(e) !== "no_keyring") throw e;
        setMsg({ tone: "warn", text: t("err.noKeyring") });
      }
    };
    if (source === "alldebrid" && apiKey.trim()) await put("alldebrid", apiKey);
    for (const a of accounts) if (a.draft.pass) await put("usenet", a.draft.pass, a.name);
  }

  /** Accounts after saving: passwords are stored, fields are cleared. */
  const kept = (list: AccountDraft[]) => list.map((a) => (a.draft.pass ? { ...a, kept: true, draft: { ...a.draft, pass: "" } } : a));

  function validateAccounts() {
    const problem = accountsProblem(accounts, headless, source === "usenet");
    if (!problem) return true;
    const incomplete = accounts.find((a) => a.role !== "checker" && draftMissing(a.draft, a.kept || headless));
    setTab(problem === "accounts.needUpload" || problem === "accounts.needDownload" || incomplete ? "general" : "checker");
    setMsg({ tone: "bad", text: t(problem) });
    return false;
  }

  async function save() {
    if (normalizeNick(nick) === undefined) {
      setTab("general");
      return setMsg({ tone: "bad", text: t("err.nick") });
    }
    if (!validateAccounts()) return;
    setBusy(true);
    setMsg(null);
    try {
      const next = build();
      await storeSecrets();
      await ipc.saveConfig(next, true);
      setCfg(next);
      setAccounts(kept);
      if (language !== i18n.language) i18n.changeLanguage(language);
      setMsg((m) => m ?? { tone: "good", text: t("settings.saved") });
    } catch (e) {
      setMsg({ tone: "bad", text: t(`err.${explain(e).key}`) });
    } finally {
      setBusy(false);
    }
  }

  /** Saves first (the backend tests what is stored), then tests. */
  async function test(target: "alldebrid" | AccountDraft) {
    const side = target === "alldebrid" || !roleUploads(target.role) ? "source" : "destination";
    if (target !== "alldebrid" && !validateAccounts()) return;
    setBusy(true);
    setMsg(null);
    try {
      const next = build();
      await storeSecrets();
      await ipc.saveConfig(next, target !== "alldebrid" && target.role === "checker");
      setCfg(next);
      setAccounts(kept);
      if (target === "alldebrid") await ipc.checkAlldebrid();
      else {
        const r = await ipc.checkUsenet(side, target.name);
        if (roleUploads(target.role) && r.posting_allowed === false) return setMsg({ tone: "bad", text: t("err.cannotPost") });
      }
      setMsg({ tone: "good", text: t("settings.testOk") });
    } catch (e) {
      setMsg({ tone: "bad", text: t(`err.${explain(e, side).key}`) });
    } finally {
      setBusy(false);
    }
  }

  async function resetCap() {
    setBusy(true);
    setMsg(null);
    try {
      await ipc.resetUploadCap();
      setSinceReset(0);
      setMsg({ tone: "good", text: t("settings.resetDone") });
    } catch (e) {
      setMsg({ tone: "bad", text: t(`err.${explain(e).key}`) });
    } finally {
      setBusy(false);
    }
  }

  async function leave() {
    setBusy(true);
    try {
      await ipc.leave();
      onClose();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet
      open={open}
      onClose={onClose}
      title={t("settings.title")}
      footer={
        <div className="space-y-2">
          {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
          <Button onClick={save} loading={busy} className="w-full">
            {t("settings.save")}
          </Button>
        </div>
      }
    >
      <div role="tablist" aria-label={t("settings.title")} className="flex gap-1 rounded-xl border border-line bg-field p-1">
        {tabs.map((item) => (
          <button
            key={item}
            id={`settings-tab-${item}`}
            type="button"
            role="tab"
            aria-selected={tab === item}
            aria-controls={`settings-panel-${item}`}
            tabIndex={tab === item ? 0 : -1}
            onClick={() => setTab(item)}
            onKeyDown={(e) => {
              if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
              e.preventDefault();
              const next = e.key === "Home" || (e.key !== "End" && item === "checker") ? "general" : "checker";
              setTab(next);
              document.getElementById(`settings-tab-${next}`)?.focus();
            }}
            className={`flex-1 rounded-lg px-3 py-2 text-sm font-medium ${tab === item ? "bg-card text-ink shadow-card" : "text-muted hover:text-ink"}`}
          >
            {t(item === "checker" ? "checker.tab" : "settings.general")}
          </button>
        ))}
      </div>
      <div id="settings-panel-checker" role="tabpanel" aria-labelledby="settings-tab-checker" hidden={tab !== "checker"}>
        <Section title={t("accounts.title")} icon={<ShieldCheck size={16} />}>
          <p className="text-sm text-muted">{t("checker.help")}</p>
          <Notice tone="warn">{t("checker.notUpload")}</Notice>
          <UsenetAccounts value={accounts} onChange={setAccounts} onTest={test} busy={busy} headless={headless} onRecheck={onRecheck} checker />
        </Section>
      </div>
      <div id="settings-panel-general" role="tabpanel" aria-labelledby="settings-tab-general" hidden={tab !== "general"} className="space-y-5">
        <div ref={refs.source}>
          <Section title={t("settings.source")} icon={<CloudDownload size={16} />} aside={source === "alldebrid" ? <TestButton onClick={() => test("alldebrid")} disabled={busy} /> : undefined}>
            <p className="text-xs text-muted">{t("settings.sourceHelp")}</p>
            <div className="grid grid-cols-2 gap-2">
              <Choice selected={source === "alldebrid"} onClick={() => setSource("alldebrid")} icon={<CloudDownload size={16} />} title="AllDebrid" text={t("settings.alldebridText")} />
              <Choice selected={source === "usenet"} onClick={() => setSource("usenet")} icon={<Server size={16} />} title="Usenet" text={t("settings.usenetText")} />
            </div>
            {source === "usenet" && ov.alldebrid_configured && (
              <Notice
                tone="warn"
                action={
                  <Button variant="secondary" className="h-8 shrink-0 px-3 text-xs" onClick={() => setSource("alldebrid")}>
                    {t("settings.useAlldebrid")}
                  </Button>
                }
              >
                {t("settings.alldebridUnused")}
              </Notice>
            )}
            {source === "alldebrid" ? (
              headless ? <EnvSecretHelp name="REBORN_ALLDEBRID_API_KEY_FILE" onRecheck={onRecheck} /> :
                <Field label={t("settings.apikey")}><PasswordInput value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder={ov.alldebrid_configured ? t("settings.apikeyKept") : ""} /></Field>
            ) : (
              <p className="text-xs text-muted">{t("accounts.sourceHint")}</p>
            )}
          </Section>
        </div>

        <div ref={refs.destination}>
          <Section title={t("accounts.title")} icon={<Server size={16} />}>
            <p className="text-xs text-muted">{t("accounts.text")}</p>
            <UsenetAccounts value={accounts} onChange={setAccounts} onTest={(a) => test(a)} busy={busy} headless={headless} onRecheck={onRecheck} needDownload={source === "usenet"} />
          </Section>
        </div>

        <div ref={refs.token}>
          <Section title={t("settings.uploader")} icon={<Users size={16} />}>
            {headless && <EnvSecretHelp name="REBORN_COORDINATOR_TOKEN_FILE" onRecheck={onRecheck} coordinator />}
            <Field label={t("settings.nick")} hint={t("setup.token.nickHint")}>
              <Input value={nick} onChange={(e) => setNick(e.target.value)} placeholder="@" maxLength={33} />
            </Field>
            <div className="flex items-center justify-between gap-3 text-sm">
              <span className="min-w-0">
                <span className="block text-xs text-muted">{t("settings.coordinator")}</span>
                <span className="block truncate font-medium">{ov.coordinator_url ?? "—"}</span>
              </span>
              {!confirmLeave && (
                <Button variant="danger" className="h-8 shrink-0 px-3 text-xs" onClick={() => setConfirmLeave(true)}>
                  {t("settings.leave")}
                </Button>
              )}
            </div>
            {confirmLeave && (
              <Notice
                tone="warn"
                action={
                  <div className="flex shrink-0 gap-2">
                    <Button variant="ghost" className="h-8 px-2 text-xs" onClick={() => setConfirmLeave(false)}>
                      {t("common.cancel")}
                    </Button>
                    <Button variant="danger" className="h-8 px-3 text-xs" onClick={leave} loading={busy}>
                      {t("settings.leaveYes")}
                    </Button>
                  </div>
                }
              >
                {t("settings.leaveConfirm")}
              </Notice>
            )}
          </Section>
        </div>

        <Section title={t("settings.schedule")} icon={<CalendarClock size={16} />}>
          <ScheduleForm value={schedule} onChange={setSchedule} timezone={cfg.schedule?.timezone ?? browserZone()} uploadedSinceReset={sinceReset} onResetCap={resetCap} busy={busy} />
        </Section>

        <Section title={t("settings.general")} icon={<SlidersHorizontal size={16} />}>
          <Field label={t("settings.uploadLimit")} hint={t("settings.uploadLimitHint")}>
            <Input type="number" min={0} step={0.5} value={upMBs} onChange={(e) => setUpMBs(Number(e.target.value))} />
          </Field>
          <Field label={t("settings.language")}>
            <div className="grid grid-cols-2 gap-2">
              {(["es", "en"] as const).map((l) => (
                <button
                  key={l}
                  onClick={() => setLanguage(l)}
                  className={`h-10 rounded-xl border text-sm font-medium ${language === l ? "border-violet-500 bg-violet-50 text-violet-700 dark:bg-violet-500/10 dark:text-violet-300" : "border-line bg-card text-muted"}`}
                >
                  {l === "es" ? "Español" : "English"}
                </button>
              ))}
            </div>
          </Field>
          <More label={t("settings.advanced")}>
            <p className="text-xs text-muted">{t("settings.version", { v: ov.app_version })}</p>
          </More>
        </Section>
      </div>
    </Sheet>
  );
}

function TestButton({ onClick, disabled }: { onClick: () => void; disabled?: boolean }) {
  const { t } = useTranslation();
  return (
    <Button variant="ghost" className="h-7 px-2.5 text-xs" onClick={onClick} disabled={disabled}>
      {t("settings.test")}
    </Button>
  );
}
