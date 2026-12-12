import { useState, type ReactNode } from 'react'
import { cn } from '../../lib/cn'
import type { ExplanationLanguage } from '../../lib/types'

interface Props {
  en: ReactNode
  az: ReactNode
  defaultLanguage?: ExplanationLanguage
  title?: string
  className?: string
}

/** A message from the mentor, Michael Carter, readable in Azerbaijani or English. */
export function MentorNote({ en, az, defaultLanguage = 'az', title = 'Michael Carter · Senior SOC Analyst', className }: Props) {
  const [lang, setLang] = useState<ExplanationLanguage>(defaultLanguage)
  return (
    <aside className={cn('rounded-lg border border-line bg-surface-2', className)} aria-label="Mentor note">
      <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
        <div className="flex items-center gap-2.5">
          <div className="flex size-7 items-center justify-center rounded-full bg-indigo-900/70 text-[11px] font-semibold text-indigo-200">
            MC
          </div>
          <span className="text-xs font-medium text-fg-muted">{title}</span>
        </div>
        <div className="flex rounded-md border border-line-strong p-0.5 text-[11px]" role="group" aria-label="Explanation language">
          {(['az', 'en'] as const).map((l) => (
            <button
              key={l}
              type="button"
              aria-pressed={lang === l}
              onClick={() => setLang(l)}
              className={cn(
                'rounded px-2 py-0.5 font-medium transition-colors',
                lang === l ? 'bg-surface-3 text-fg' : 'text-fg-subtle hover:text-fg-muted',
              )}
            >
              {l === 'az' ? 'AZ' : 'EN'}
            </button>
          ))}
        </div>
      </div>
      <div className="space-y-2 px-4 py-3 text-[13px] leading-relaxed text-fg-muted" lang={lang}>
        {lang === 'az' ? az : en}
      </div>
    </aside>
  )
}
