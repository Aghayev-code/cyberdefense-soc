import { Link } from 'react-router-dom'

export function NotFoundPage() {
  return (
    <div className="mx-auto max-w-lg px-6 py-20 text-center">
      <p className="font-mono text-xs text-fg-subtle">HTTP 404</p>
      <h2 className="mt-2 text-lg font-semibold">Page not found</h2>
      <p className="mt-2 text-sm text-fg-muted">The page you requested does not exist in the SOC console.</p>
      <Link to="/" className="mt-6 inline-block text-sm text-accent hover:underline">
        Return to Overview
      </Link>
    </div>
  )
}
