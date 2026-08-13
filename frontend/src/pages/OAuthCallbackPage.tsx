import { useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { setTokens } from '@/utils/token'

export default function OAuthCallbackPage() {
  const navigate = useNavigate()
  useEffect(() => {
    const params = new URLSearchParams(window.location.hash.slice(1))
    const access = params.get('access_token')
    const refresh = params.get('refresh_token')
    if (access && refresh) {
      setTokens(access, refresh)
      window.location.href = '/'
    } else {
      navigate('/login', { replace: true })
    }
  }, [navigate])
  return null
}