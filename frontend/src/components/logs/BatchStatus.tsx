import type { BatchSummary } from '../../lib/types'

const LABEL: Record<BatchSummary['status'], [string, string]> = {
  completed: ['Completed', 'text-emerald-300'],
  completed_with_errors: ['Completed with rejected records', 'text-amber-300'],
  failed: ['Failed', 'text-rose-300'],
}

export function BatchStatusText({ status }: { status: BatchSummary['status'] }) {
  const [label, cls] = LABEL[status]
  return <span className={`text-xs ${cls}`}>{label}</span>
}
