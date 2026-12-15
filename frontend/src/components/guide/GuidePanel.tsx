import { ChevronDown } from 'lucide-react'
import { useState } from 'react'
import { useLocation } from 'react-router-dom'
import { guideFor } from '../../content/guide'
import { useGuide } from '../../guide/GuideContext'
import { cn } from '../../lib/cn'

/** Michael Carter's Azerbaijani explanation of the current page, shown while the guide is on. */
export function GuidePanel() {
  const { enabled } = useGuide()
  const { pathname } = useLocation()
  // On phones the explanation would fill the whole first screen: start folded there, open on tap.
  const [collapsed, setCollapsed] = useState(() => typeof window.matchMedia === 'function' && window.matchMedia('(max-width: 767px)').matches)
  const guide = guideFor(pathname)
  if (!enabled || !guide) return null

  return (
    <div className="mx-auto max-w-[1500px] px-4 pt-4 sm:px-6 sm:pt-6">
      <aside lang="az" aria-label="Bələdçi" className="rounded-lg border border-indigo-900/60 bg-indigo-950/20">
        <button
          type="button"
          onClick={() => setCollapsed((c) => !c)}
          aria-expanded={!collapsed}
          className="flex w-full items-center gap-2.5 px-4 py-2.5 text-left"
        >
          <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-indigo-900/70 text-[11px] font-semibold text-indigo-200" aria-hidden>
            MC
          </span>
          <span className="min-w-0 flex-1">
            <span className="block text-[11px] font-medium uppercase tracking-wide text-indigo-300">Bələdçi · Michael Carter</span>
            <span className="block truncate text-sm font-semibold text-fg">{guide.title}</span>
          </span>
          <ChevronDown className={cn('size-4 shrink-0 text-fg-subtle transition-transform', collapsed && '-rotate-90')} aria-hidden />
        </button>
        {!collapsed && (
          <div className="grid gap-4 border-t border-indigo-900/40 px-4 py-3 text-[13px] leading-relaxed text-fg-muted lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wide text-fg-subtle">Bu səhifə nədir?</h2>
              <p className="mt-1">{guide.what}</p>
              <h2 className="mt-3 text-xs font-semibold uppercase tracking-wide text-fg-subtle">Nə etməli?</h2>
              <ol className="mt-1 list-decimal space-y-1 pl-5">
                {guide.steps.map((s) => <li key={s}>{s}</li>)}
              </ol>
            </div>
            {guide.terms.length > 0 && (
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wide text-fg-subtle">Sözlərin mənası</h2>
                <dl className="mt-1 space-y-1.5">
                  {guide.terms.map((t) => (
                    <div key={t.term}>
                      <dt className="inline font-medium text-fg">{t.term}</dt>
                      <dd className="inline"> — {t.az}</dd>
                    </div>
                  ))}
                </dl>
              </div>
            )}
          </div>
        )}
      </aside>
    </div>
  )
}

/** Header switch for the guide. */
export function GuideToggle() {
  const { enabled, toggle } = useGuide()
  return (
    <button
      type="button"
      onClick={toggle}
      aria-pressed={enabled}
      title={enabled ? 'Bələdçini gizlət' : 'Bələdçini göstər (Azərbaycan dilində izahlar)'}
      className={cn(
        'inline-flex items-center gap-1.5 rounded border px-2 py-1 text-[11px] font-medium transition-colors',
        enabled ? 'border-indigo-700 bg-indigo-950/60 text-indigo-200' : 'border-line-strong text-fg-subtle hover:text-fg-muted',
      )}
    >
      <span className="flex size-4 items-center justify-center rounded-full bg-indigo-900/70 text-[9px] font-semibold text-indigo-200" aria-hidden>?</span>
      Bələdçi
    </button>
  )
}
