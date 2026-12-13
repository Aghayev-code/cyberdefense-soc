import { CheckCircle2, Lightbulb } from 'lucide-react'
import { useState } from 'react'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import type { WrittenReveal } from '../../lib/types'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'

const MIN_WORDS = 3
const words = (s: string) => s.trim().split(/\s+/).filter(Boolean).length

/** A written (open) question: the analyst answers first, then compares with the model answer and ticks the points they covered. */
export function WrittenQuestion({ topicKey, n, id, text }: { topicKey: string; n: number; id: string; text: string }) {
  const [answer, setAnswer] = useState('')
  const [reveal, setReveal] = useState<WrittenReveal | null>(null)
  const [covered, setCovered] = useState<Record<number, boolean>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const compare = async () => {
    setBusy(true)
    setError(null)
    try {
      setReveal(await api.revealWritten(topicKey, id, answer.trim()))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const restart = () => { setReveal(null); setCovered({}); setAnswer('') }
  const count = Object.values(covered).filter(Boolean).length
  const enough = words(answer) >= MIN_WORDS && answer.trim().length >= 15

  return (
    <li className="space-y-2">
      <label htmlFor={`wq-${id}`} className="block text-sm font-medium">{n}. {text}</label>
      <textarea
        id={`wq-${id}`}
        rows={4}
        maxLength={4000}
        value={answer}
        readOnly={!!reveal}
        onChange={(e) => setAnswer(e.target.value)}
        placeholder="Cavabınızı öz sözlərinizlə yazın…"
        className="w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm outline-none focus:border-accent read-only:opacity-80"
      />
      {error && <Callout tone="error">{error}</Callout>}
      {!reveal ? (
        <div className="flex flex-wrap items-center gap-3">
          <Button size="sm" variant="secondary" onClick={compare} loading={busy} disabled={!enough}>Nümunə cavabla müqayisə et</Button>
          {!enough && <span className="text-[11px] text-fg-subtle">Nümunə cavab yalnız siz özünüz bir neçə söz yazandan sonra açılır.</span>}
        </div>
      ) : (
        <div className="space-y-3 rounded-md border border-line bg-surface-2 p-3">
          <div>
            <p className="flex items-center gap-1.5 text-xs font-semibold text-fg"><Lightbulb className="size-3.5 text-amber-300" aria-hidden /> Nümunə cavab</p>
            <p className="mt-1 text-sm leading-relaxed text-fg-muted">{reveal.model_answer}</p>
          </div>
          <fieldset>
            <legend className="text-xs font-semibold text-fg">Özünüzü yoxlayın: cavabınızda bu fikirlər varmı?</legend>
            <div className="mt-1.5 space-y-1">
              {reveal.key_points.map((k, i) => (
                <label key={k} className={cn('flex cursor-pointer items-start gap-2 rounded px-2 py-1 text-sm', covered[i] && 'bg-emerald-950/30')}>
                  <input type="checkbox" className="mt-0.5 accent-emerald-500" checked={!!covered[i]} onChange={(e) => setCovered((c) => ({ ...c, [i]: e.target.checked }))} />
                  <span>{k}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className={cn('inline-flex items-center gap-1', count === reveal.key_points.length ? 'text-emerald-300' : 'text-fg-muted')}>
              <CheckCircle2 className="size-3.5" aria-hidden /> {count} / {reveal.key_points.length} əsas fikir
            </span>
            <Button size="sm" variant="ghost" onClick={restart}>Yenidən yaz</Button>
          </div>
        </div>
      )}
    </li>
  )
}
