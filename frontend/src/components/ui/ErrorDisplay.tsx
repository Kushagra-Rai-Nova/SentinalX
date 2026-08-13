import { AlertTriangle } from 'lucide-react'

interface ErrorDisplayProps {
  message: string
  onRetry?: () => void
}

export default function ErrorDisplay({ message, onRetry }: ErrorDisplayProps) {
  return (
    <div className="mx-auto flex max-w-md flex-col items-center gap-4 rounded-lg border border-red-800 bg-red-900/20 p-6 text-center">
      <AlertTriangle className="h-8 w-8 text-red-400" />
      <p className="text-sm text-red-300">{message}</p>
      {onRetry && (
        <button
          onClick={onRetry}
          className="rounded-md bg-red-700 px-4 py-2 text-sm text-white transition-colors hover:bg-red-600"
        >
          Try Again
        </button>
      )}
    </div>
  )
}
