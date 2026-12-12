import { GitBranch } from 'lucide-react'
import { Card } from '../components/ui/Card'
import { ScheduledBanner } from '../components/ui/ScheduledBanner'
import type { ModuleDefinition } from '../config/navigation'

export function ModulePlaceholderPage({ module: m }: { module: ModuleDefinition }) {
  const Icon = m.icon
  return (
    <div className="mx-auto max-w-4xl space-y-5 px-6 py-6">
      <div className="flex items-start gap-4">
        <div className="flex size-11 shrink-0 items-center justify-center rounded-lg border border-line-strong bg-surface-2">
          <Icon className="size-5 text-fg-muted" aria-hidden />
        </div>
        <div>
          <h2 className="text-xl font-semibold">{m.label}</h2>
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-fg-muted">{m.purpose}</p>
        </div>
      </div>
      <ScheduledBanner phase={m.phase} label={m.label} />
      <div className="grid gap-5 md:grid-cols-[1fr_16rem]">
        <Card title="Planned capabilities">
          <ul className="space-y-2">
            {m.capabilities.map((c) => (
              <li key={c} className="flex gap-2.5 text-sm text-fg-muted">
                <span className="mt-2 size-1 shrink-0 rounded-full bg-fg-subtle" aria-hidden />
                {c}
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Workflow position">
          <p className="flex items-start gap-2 text-sm text-fg-muted">
            <GitBranch className="mt-0.5 size-4 shrink-0 text-fg-subtle" aria-hidden />
            {m.workflowStage}
          </p>
          <p className="mt-3 border-t border-line pt-3 font-mono text-[11px] text-fg-subtle">
            Access: {m.permission}
          </p>
        </Card>
      </div>
    </div>
  )
}
