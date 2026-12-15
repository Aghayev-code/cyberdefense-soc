import { Navigate, Route, Routes } from 'react-router-dom'
import { PublicOnly, RequireStage } from './auth/guards'
import { AppShell } from './components/layout/AppShell'
import { MODULES } from './config/navigation'
import { AlertDetailPage } from './pages/AlertDetailPage'
import { AlertQueuePage } from './pages/AlertQueuePage'
import { CaseDetailPage } from './pages/CaseDetailPage'
import { CasesPage } from './pages/CasesPage'
import { ChangePasswordPage } from './pages/ChangePasswordPage'
import { DetectionRulesPage } from './pages/DetectionRulesPage'
import { IncidentDetailPage } from './pages/IncidentDetailPage'
import { IncidentsPage } from './pages/IncidentsPage'
import { InvestigationsPage } from './pages/InvestigationsPage'
import { InvestigationWorkspacePage } from './pages/InvestigationWorkspacePage'
import { LogExplorerPage } from './pages/LogExplorerPage'
import { LoginPage } from './pages/LoginPage'
import { SignupPage } from './pages/SignupPage'
import { ModulePlaceholderPage } from './pages/ModulePlaceholderPage'
import { NotFoundPage } from './pages/NotFoundPage'
import { OnboardingPage } from './pages/OnboardingPage'
import { OverviewPage } from './pages/OverviewPage'
import { PlaybooksPage } from './pages/PlaybooksPage'
import { ProfilePage } from './pages/ProfilePage'
import { ReportEditorPage } from './pages/ReportEditorPage'
import { ReportsPage } from './pages/ReportsPage'
import { RuleDetailPage } from './pages/RuleDetailPage'
import { ShiftsPage } from './pages/ShiftsPage'
import { DetectionLabPage } from './pages/DetectionLabPage'
import { LearningCenterPage } from './pages/LearningCenterPage'
import { MitrePage } from './pages/MitrePage'
import { PerformancePage } from './pages/PerformancePage'
import { ScenarioPage } from './pages/ScenarioPage'
import { TopicPage } from './pages/TopicPage'
import { CertificatePage } from './pages/CertificatePage'
import { VerifyCertificatePage } from './pages/VerifyCertificatePage'
import { NetworkingTrackPage } from './pages/NetworkingTrackPage'
import { NetworkModulePage } from './pages/NetworkModulePage'
import { NetworkToolsPage } from './pages/NetworkToolsPage'
import { ThreatIntelPage } from './pages/ThreatIntelPage'
import { UsersPage } from './pages/UsersPage'

const IMPLEMENTED = new Set(['/', '/logs', '/alerts', '/detection-rules', '/investigations', '/playbooks', '/threat-intel', '/incidents', '/cases', '/reports', '/shifts', '/mitre', '/learning', '/performance'])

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
      <Route path="/verify/:certId" element={<VerifyCertificatePage />} />
      <Route
        path="/signup"
        element={
          <PublicOnly>
            <SignupPage />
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
        <Route path="alerts" element={<AlertQueuePage />} />
        <Route path="alerts/:alertId" element={<AlertDetailPage />} />
        <Route path="detection-rules" element={<DetectionRulesPage />} />
        <Route path="detection-rules/lab" element={<DetectionLabPage />} />
        <Route path="detection-rules/:ruleId" element={<RuleDetailPage />} />
        <Route path="investigations" element={<InvestigationsPage />} />
        <Route path="investigations/:investigationId" element={<InvestigationWorkspacePage />} />
        <Route path="playbooks" element={<PlaybooksPage />} />
        <Route path="threat-intel" element={<ThreatIntelPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="incidents/:incidentId" element={<IncidentDetailPage />} />
        <Route path="cases" element={<CasesPage />} />
        <Route path="cases/:caseId" element={<CaseDetailPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="reports/:reportId" element={<ReportEditorPage />} />
        <Route path="shifts" element={<ShiftsPage />} />
        <Route path="mitre" element={<MitrePage />} />
        <Route path="learning" element={<LearningCenterPage />} />
        <Route path="learning/topics/:topicKey" element={<TopicPage />} />
        <Route path="learning/scenarios/:scenarioKey" element={<ScenarioPage />} />
        <Route path="learning/networking" element={<NetworkingTrackPage />} />
        <Route path="learning/networking/certificate" element={<CertificatePage />} />
        <Route path="learning/networking/tools" element={<NetworkToolsPage />} />
        <Route path="learning/networking/:moduleKey" element={<NetworkModulePage />} />
        <Route path="learning/tracks/networking" element={<Navigate to="/learning/networking" replace />} />
        <Route path="learning/tracks/:track" element={<NetworkingTrackPage />} />
        <Route path="learning/tracks/:track/certificate" element={<CertificatePage />} />
        <Route path="learning/tracks/:track/:moduleKey" element={<NetworkModulePage />} />
        <Route path="performance" element={<PerformancePage />} />
        {MODULES.filter((m) => !IMPLEMENTED.has(m.path)).map((m) => (
          <Route key={m.id} path={m.path.slice(1)} element={<ModulePlaceholderPage module={m} />} />
        ))}
        <Route path="profile" element={<ProfilePage />} />
        <Route path="admin/users" element={<UsersPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}
