import { useState, type FormEvent, type ReactNode } from 'react'
import { cn } from '../../lib/cn'
import { PANEL_GUIDES } from '../../content/guide'
import { useGuide } from '../../guide/GuideContext'
import { Button } from '../ui/Button'
import { Field, Input } from '../ui/Field'
import { Modal } from '../ui/Modal'

export function Panel({ id, n, title, description, actions, children, className }: {
  id: string
  n: number
  title: string
  description?: ReactNode
  actions?: ReactNode
  children: ReactNode
  className?: string
}) {
  const { enabled: guideOn } = useGuide()
  return (
    <section id={id} aria-labelledby={`${id}-h`} className={cn('scroll-mt-20 rounded-lg border border-line bg-surface', className)}>
      <header className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-5 py-3">
        <div>
          <h3 id={`${id}-h`} className="text-sm font-semibold"><span className="mr-2 font-mono text-xs text-fg-subtle">{String(n).padStart(2, '0')}</span>{title}</h3>
          {description && <p className="mt-0.5 text-xs text-fg-muted">{description}</p>}
          {guideOn && PANEL_GUIDES[id] && (
            <p lang="az" className="mt-1.5 rounded border border-indigo-900/50 bg-indigo-950/30 px-2 py-1 text-xs text-indigo-200">
              <span className="font-semibold">Bələdçi:</span> {PANEL_GUIDES[id]}
            </p>
          )}
        </div>
        {actions}
      </header>
      <div className="px-5 py-4">{children}</div>
    </section>
  )
}

export interface CollectRequest {
  title: string
  subject: string
  defaultDescription?: string
  run: (description: string, finding: string) => Promise<void>
}

/** Asks for the mandatory chain-of-custody description before evidence is collected. */
export function CollectDialog({ req, onClose }: { req: CollectRequest | null; onClose: () => void }) {
  return <Modal open={req !== null} onClose={onClose} title={req?.title ?? ''}>{req && <CollectForm key={req.subject} req={req} onClose={onClose} />}</Modal>
}

function CollectForm({ req, onClose }: { req: CollectRequest; onClose: () => void }) {
  const [description, setDescription] = useState(req.defaultDescription ?? '')
  const [finding, setFinding] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (description.trim().length < 5) return setError('Describe what this evidence shows (at least 5 characters).')
    setBusy(true)
    setError(null)
    try {
      await req.run(description.trim(), finding.trim())
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not collect the evidence.')
      setBusy(false)
    }
  }
  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-3">
      <p className="break-all font-mono text-xs text-fg-muted">{req.subject}</p>
      <Field label="What does this evidence show?" htmlFor="ev-desc" hint="Recorded in the chain of custody. Evidence cannot be edited later, only retracted with a reason.">
        <Input id="ev-desc" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} />
      </Field>
      <Field label="Related finding (optional)" htmlFor="ev-finding">
        <Input id="ev-finding" value={finding} onChange={(e) => setFinding(e.target.value)} maxLength={300} placeholder="e.g. Initial access, Lateral movement, Authorization" />
      </Field>
      {error && <p className="text-xs text-rose-300">{error}</p>}
      <div className="flex justify-end gap-2">
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button type="submit" loading={busy} disabled={description.trim().length < 5}>Collect evidence</Button>
      </div>
    </form>
  )
}
