import { Loader2 } from 'lucide-react'

export default function Loading() {
  return (
    <div className="flex h-screen w-screen items-center justify-center bg-slate-900">
      <div className="flex flex-col items-center gap-3">
        <Loader2 className="h-8 w-8 animate-spin text-sentinel-500" />
        <span className="text-sm text-slate-400">Loading...</span>
      </div>
    </div>
  )
}
