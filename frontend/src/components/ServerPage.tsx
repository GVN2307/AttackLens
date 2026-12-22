// "Server": local IP, sharing steps for non-technical operators, and deferred cloud guides.
// Design derived from Google Stitch project "AttackLens — Server Setup & Sharing" using repo tokens.
import { useEffect, useState } from 'react'
import { getServerInfo, type ServerInfo } from '../api'

type Shell = 'powershell' | 'bash'

function CopyIcon({ copied }: { copied: boolean }) {
  if (copied) {
    return (
      <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" aria-hidden="true">
        <path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    )
  }
  return (
    <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" aria-hidden="true">
      <rect x="5" y="5" width="8" height="8" rx="1.5" fill="none" stroke="currentColor" strokeWidth="1.4" />
      <path d="M3 10.5V4a1.5 1.5 0 0 1 1.5-1.5H10" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
    </svg>
  )
}

function CopyButton({ text, label, primary = false }: { text: string; label?: string; primary?: boolean }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    if (!navigator.clipboard) return
    navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopied(true)
        window.setTimeout(() => setCopied(false), 1400)
      })
      .catch(() => {})
  }
  if (primary) {
    return (
      <button
        type="button"
        onClick={copy}
        className="focus-ring inline-flex h-8 shrink-0 items-center gap-1.5 rounded-full bg-ink px-3.5 text-[12px] font-medium text-white hover:bg-[#262626]"
        title={`Copy ${text}`}
      >
        <CopyIcon copied={copied} />
        {copied ? 'Copied' : label ?? 'Copy link'}
      </button>
    )
  }
  return (
    <button
      type="button"
      onClick={copy}
      className="focus-ring inline-flex h-7 shrink-0 items-center gap-1 rounded-lg border border-line bg-app px-2 text-[12px] font-medium text-ink-2 hover:bg-unobs hover:text-ink"
      title={`Copy ${text}`}
      aria-label={label ?? 'Copy'}
    >
      <CopyIcon copied={copied} />
      {label && <span>{copied ? 'Copied' : label}</span>}
    </button>
  )
}

export function ServerPage() {
  const [info, setInfo] = useState<ServerInfo | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [shell, setShell] = useState<Shell>('powershell')

  useEffect(() => {
    let alive = true
    getServerInfo()
      .then((data) => {
        if (alive) {
          setInfo(data)
          setError(null)
          if (data.platform !== 'win32') setShell('bash')
        }
      })
      .catch((e: unknown) => {
        if (alive) setError(e instanceof Error ? e.message : String(e))
      })
    return () => {
      alive = false
    }
  }, [])

  const ip = info?.local_ip ?? '127.0.0.1'
  const port = info?.port ?? 8087
  const shareUrl = info?.share_url ?? `http://${ip}:${port}`
  const tokenCmd =
    shell === 'powershell'
      ? '$env:ATTACKLENS_API_TOKEN="my-team-secret"'
      : 'export ATTACKLENS_API_TOKEN="my-team-secret"'
  const serveCmd =
    shell === 'powershell'
      ? `AttackLens.exe serve --host 0.0.0.0 --port ${port} --allow-remote`
      : `python -m uvicorn attacklens.api:app --host 0.0.0.0 --port ${port}`

  return (
    <div className="mx-auto w-full max-w-[1160px] space-y-8 pb-8">
      {/* 1. Page header */}
      <header className="max-w-2xl space-y-2">
        <p className="section-label">Server &amp; sharing</p>
        <h1 className="headline text-[32px] leading-tight tracking-tight text-ink">Run and share AttackLens</h1>
        <p className="text-[15px] leading-relaxed text-ink-2">
          No cloud needed to start. Share with teammates on your Wi-Fi using your local IP, or view cloud setup guides for later.
        </p>
      </header>

      {error && (
        <div role="alert" className="rounded-xl border border-crit/30 bg-crit-bg px-4 py-3 text-[13px] text-crit-ink">
          Could not read server info: {error}
        </div>
      )}

      {/* 2. Top live status card */}
      <section aria-label="Live server status" className="card rounded-2xl p-6 shadow-card">
        <div className="grid grid-cols-1 items-start gap-6 sm:grid-cols-2 lg:grid-cols-4">
          <div className="space-y-1.5">
            <p className="section-label">This computer&apos;s IP</p>
            <div className="flex items-center gap-2 pt-0.5">
              <span className="font-mono text-[15px] font-semibold text-ink">{ip}</span>
              <CopyButton text={ip} label="Copy" />
            </div>
          </div>

          <div className="space-y-1.5">
            <p className="section-label">Share link (local Wi-Fi)</p>
            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              <span className="font-mono text-[13px] text-ink-2">{shareUrl}</span>
              <CopyButton text={shareUrl} label="Copy link" primary />
            </div>
          </div>

          <div className="space-y-1.5">
            <p className="section-label">Listening mode</p>
            <div className="pt-0.5">
              {info?.network_enabled ? (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-accent-tint px-3 py-1 text-[13px] font-medium text-accent">
                  <span className="h-1.5 w-1.5 rounded-full bg-brand" aria-hidden="true" />
                  Network ({info.listening_host})
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-accent-tint px-3 py-1 text-[13px] font-medium text-accent">
                  <span className="h-1.5 w-1.5 rounded-full bg-brand" aria-hidden="true" />
                  Local only (safe)
                </span>
              )}
            </div>
          </div>

          <div className="space-y-1.5">
            <p className="section-label">API token protection</p>
            <div className="pt-0.5">
              {info?.auth_enabled ? (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-accent-tint px-3 py-1 text-[13px] font-medium text-accent">
                  <span className="h-1.5 w-1.5 rounded-full bg-brand" aria-hidden="true" />
                  Protected
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-med-bg px-3 py-1 text-[13px] font-medium text-med-ink">
                  <span className="h-1.5 w-1.5 rounded-full bg-med-ink" aria-hidden="true" />
                  Not set
                </span>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* 3. Share on Wi-Fi / Office Network */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="headline text-[22px] text-ink">Share on your Wi-Fi / Office Network</h2>
          <div role="group" aria-label="Shell selector" className="inline-flex items-center rounded-full border border-line bg-panel p-0.5">
            {(['powershell', 'bash'] as const).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setShell(s)}
                aria-pressed={shell === s}
                className={`focus-ring rounded-full px-3 py-1 text-[12px] font-medium ${
                  shell === s ? 'bg-ink text-white' : 'text-ink-2 hover:text-ink'
                }`}
              >
                {s === 'powershell' ? 'PowerShell' : 'Bash'}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          <article className="card flex flex-col justify-between gap-4 rounded-2xl p-6 shadow-card">
            <div className="space-y-2">
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-full bg-unobs font-mono text-[12px] font-semibold text-ink">
                1
              </span>
              <h3 className="headline pt-1 text-[17px] text-ink">Create a secret keycard (API token)</h3>
              <p className="text-[14px] leading-relaxed text-ink-2">
                Set a password token so only teammates with the keycard can change settings, upload logs, or start scans.
              </p>
            </div>
            <div className="flex items-center justify-between gap-2 rounded-lg border border-line bg-app p-3">
              <code className="font-mono text-[12px] break-all text-ink">{tokenCmd}</code>
              <CopyButton text={tokenCmd} label="Copy" />
            </div>
          </article>

          <article className="card flex flex-col justify-between gap-4 rounded-2xl p-6 shadow-card">
            <div className="space-y-2">
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-full bg-unobs font-mono text-[12px] font-semibold text-ink">
                2
              </span>
              <h3 className="headline pt-1 text-[17px] text-ink">Start AttackLens in sharing mode</h3>
              <p className="text-[14px] leading-relaxed text-ink-2">
                Run this in the same terminal window to open AttackLens to devices on your local network.
              </p>
            </div>
            <div className="flex items-center justify-between gap-2 rounded-lg border border-line bg-app p-3">
              <code className="font-mono text-[12px] break-all text-ink">{serveCmd}</code>
              <CopyButton text={serveCmd} label="Copy" />
            </div>
          </article>

          <article className="card flex flex-col justify-between gap-4 rounded-2xl p-6 shadow-card">
            <div className="space-y-2">
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-full bg-unobs font-mono text-[12px] font-semibold text-ink">
                3
              </span>
              <h3 className="headline pt-1 text-[17px] text-ink">Send the link to teammates</h3>
              <p className="text-[14px] leading-relaxed text-ink-2">
                Allow port {port} if Windows Firewall asks. Only works while your laptop is awake and on the same Wi-Fi.
              </p>
            </div>
            <div className="flex items-center justify-between gap-2 rounded-lg border border-line bg-app p-3">
              <code className="font-mono text-[12px] break-all text-ink">{shareUrl}</code>
              <CopyButton text={shareUrl} label="Copy" />
            </div>
          </article>
        </div>
      </section>

      {/* 4. Team Server & Cloud Guides (deferred) */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="headline text-[22px] text-ink">Team Server &amp; Cloud Guides (Optional — for later)</h2>
          <span className="inline-flex items-center rounded-full border border-line bg-unobs px-3 py-1 text-[12px] font-medium text-muted">
            Not required now · Paid hosting
          </span>
        </div>

        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
          <article className="card flex flex-col justify-between gap-4 rounded-2xl p-6 shadow-card">
            <div className="space-y-2">
              <h3 className="headline text-[17px] text-ink">Google Cloud (Cloud Run / Compute Engine)</h3>
              <p className="text-[14px] text-ink-2">Always-on team server, pay-as-you-go billing.</p>
              <ul className="space-y-2 pt-2 text-[14px] text-ink-2">
                <li className="flex items-start gap-2">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-brand" aria-hidden="true" />
                  <span>Build and push the AttackLens Docker image to Artifact Registry.</span>
                </li>
                <li className="flex items-start gap-2">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-brand" aria-hidden="true" />
                  <span>
                    Set <code className="rounded border border-line bg-app px-1.5 py-0.5 font-mono text-[12px] text-ink">ATTACKLENS_API_TOKEN</code> as an environment variable or Secret Manager secret.
                  </span>
                </li>
                <li className="flex items-start gap-2">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-brand" aria-hidden="true" />
                  <span>Use Cloud Run&apos;s built-in HTTPS URL (or a Compute Engine VM with Caddy).</span>
                </li>
              </ul>
            </div>
            <a
              href="https://cloud.google.com/run/docs/deploying"
              target="_blank"
              rel="noopener noreferrer"
              className="focus-ring inline-flex w-fit items-center gap-1 rounded text-[14px] font-medium text-accent underline-offset-2 hover:underline"
            >
              Open Google Cloud docs ↗
            </a>
          </article>

          <article className="card flex flex-col justify-between gap-4 rounded-2xl p-6 shadow-card">
            <div className="space-y-2">
              <h3 className="headline text-[17px] text-ink">Amazon Web Services (EC2 + Docker)</h3>
              <p className="text-[14px] text-ink-2">Always-on Linux VM with predictable monthly cost.</p>
              <ul className="space-y-2 pt-2 text-[14px] text-ink-2">
                <li className="flex items-start gap-2">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-brand" aria-hidden="true" />
                  <span>
                    Launch an EC2 <code className="rounded border border-line bg-app px-1.5 py-0.5 font-mono text-[12px] text-ink">t3.small</code> (or larger) Ubuntu Linux instance.
                  </span>
                </li>
                <li className="flex items-start gap-2">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-brand" aria-hidden="true" />
                  <span>
                    Run <code className="rounded border border-line bg-app px-1.5 py-0.5 font-mono text-[12px] text-ink">docker compose up -d</code> with <code className="rounded border border-line bg-app px-1.5 py-0.5 font-mono text-[12px] text-ink">ATTACKLENS_API_TOKEN</code> and Caddy for automatic HTTPS.
                  </span>
                </li>
                <li className="flex items-start gap-2">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-brand" aria-hidden="true" />
                  <span>Restrict the EC2 Security Group to your office/team IP range only.</span>
                </li>
              </ul>
            </div>
            <a
              href="https://docs.aws.amazon.com/ec2/"
              target="_blank"
              rel="noopener noreferrer"
              className="focus-ring inline-flex w-fit items-center gap-1 rounded text-[14px] font-medium text-accent underline-offset-2 hover:underline"
            >
              Open AWS docs ↗
            </a>
          </article>
        </div>
      </section>

      {/* 5. Footer tip */}
      <footer className="card flex items-center gap-2.5 rounded-2xl px-6 py-4 text-[13px] text-ink-2 shadow-card">
        <svg viewBox="0 0 16 16" className="h-4 w-4 shrink-0 text-accent" aria-hidden="true">
          <path d="M8 1.5l5 2v4c0 3.3-2.1 5.9-5 7-2.9-1.1-5-3.7-5-7v-4l5-2z" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
        </svg>
        <p>
          Tip: Staying on your own computer (<code className="font-mono text-[12px] text-ink">127.0.0.1</code>) is the safest default for solo work.
        </p>
      </footer>
    </div>
  )
}
