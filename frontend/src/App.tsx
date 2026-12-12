import { Route, Routes } from 'react-router-dom'
import { PublicOnly, RequireStage } from './auth/guards'
import { AppShell } from './components/layout/AppShell'
import { MODULES } from './config/navigation'
import { ChangePasswordPage } from './pages/ChangePasswordPage'
import { LogExplorerPage } from './pages/LogExplorerPage'
import { LoginPage } from './pages/LoginPage'
import { ModulePlaceholderPage } from './pages/ModulePlaceholderPage'
import { NotFoundPage } from './pages/NotFoundPage'
import { OnboardingPage } from './pages/OnboardingPage'
import { OverviewPage } from './pages/OverviewPage'
import { ProfilePage } from './pages/ProfilePage'

export default function App() {
  return (
    <Routes>
      <Route
        path="/login"
        element={
          <PublicOnly>
            <LoginPage />
          </PublicOnly>
        }
      />
      <Route
        path="/change-password"
        element={
          <RequireStage stage="password">
            <ChangePasswordPage />
          </RequireStage>
        }
      />
      <Route
        path="/onboarding"
        element={
          <RequireStage stage="onboarding">
            <OnboardingPage />
          </RequireStage>
        }
      />
      <Route
        element={
          <RequireStage stage="app">
            <AppShell />
          </RequireStage>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route path="logs" element={<LogExplorerPage />} />
        {MODULES.filter((m) => m.path !== '/' && m.path !== '/logs').map((m) => (
          <Route key={m.id} path={m.path.slice(1)} element={<ModulePlaceholderPage module={m} />} />
        ))}
        <Route path="profile" element={<ProfilePage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}
