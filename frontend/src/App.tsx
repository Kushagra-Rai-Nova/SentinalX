import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthProvider, AuthContext } from '@/contexts/AuthContext'
import { useContext, type ReactNode } from 'react'
import LoginPage from '@/pages/LoginPage'
import OAuthCallbackPage from '@/pages/OAuthCallbackPage'
import DashboardPage from '@/pages/DashboardPage'
import DetectionListPage from '@/pages/DetectionListPage'
import DetectionDetailPage from '@/pages/DetectionDetailPage'
import AlertListPage from '@/pages/AlertListPage'
import AlertDetailPage from '@/pages/AlertDetailPage'
import IncidentListPage from '@/pages/IncidentListPage'
import IncidentDetailPage from '@/pages/IncidentDetailPage'
import IocListPage from '@/pages/IocListPage'
import IocDetailPage from '@/pages/IocDetailPage'
import MitrePage from '@/pages/MitrePage'
import HuntingPage from '@/pages/HuntingPage'
import ResponsePage from '@/pages/ResponsePage'
import IntelligencePage from '@/pages/IntelligencePage'
import ThreatIntelPortalPage from '@/pages/ThreatIntelPortalPage'
import UsersPage from '@/pages/UsersPage'
import SettingsPage from '@/pages/SettingsPage'
import ProfilePage from '@/pages/ProfilePage'
import Loading from '@/components/ui/Loading'

const queryClient = new QueryClient()

function ProtectedRoute({ children }: { children: ReactNode }) {
  const { isAuthenticated, isLoading } = useContext(AuthContext)!

  if (isLoading) return <Loading />
  if (!isAuthenticated) return <Navigate to="/login" replace />
  return <>{children}</>
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/oauth/callback" element={<OAuthCallbackPage />} />
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <DashboardPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/detections"
              element={
                <ProtectedRoute>
                  <DetectionListPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/detections/:id"
              element={
                <ProtectedRoute>
                  <DetectionDetailPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/alerts"
              element={
                <ProtectedRoute>
                  <AlertListPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/alerts/:id"
              element={
                <ProtectedRoute>
                  <AlertDetailPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/incidents"
              element={
                <ProtectedRoute>
                  <IncidentListPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/incidents/:id"
              element={
                <ProtectedRoute>
                  <IncidentDetailPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/iocs"
              element={
                <ProtectedRoute>
                  <IocListPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/iocs/:id"
              element={
                <ProtectedRoute>
                  <IocDetailPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/hunting"
              element={
                <ProtectedRoute>
                  <HuntingPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/response"
              element={
                <ProtectedRoute>
                  <ResponsePage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/mitre"
              element={
                <ProtectedRoute>
                  <MitrePage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/intelligence"
              element={
                <ProtectedRoute>
                  <IntelligencePage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/intel"
              element={
                <ProtectedRoute>
                  <ThreatIntelPortalPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/users"
              element={
                <ProtectedRoute>
                  <UsersPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/settings"
              element={
                <ProtectedRoute>
                  <SettingsPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/profile"
              element={
                <ProtectedRoute>
                  <ProfilePage />
                </ProtectedRoute>
              }
            />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  )
}
