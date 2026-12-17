import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from '@/layouts/AppShell';
import { AssistantPage } from '@/pages/AssistantPage';
import { DetectionsPage } from '@/pages/DetectionsPage';
import { GraphPage } from '@/pages/GraphPage';
import { IncidentsPage } from '@/pages/IncidentsPage';
import { IngestionPage } from '@/pages/IngestionPage';
import { LandingPage } from '@/pages/LandingPage';
import { LoginPage } from '@/pages/LoginPage';
import { OverviewPage } from '@/pages/OverviewPage';
import { ReportsPage } from '@/pages/ReportsPage';
import { SettingsPage } from '@/pages/SettingsPage';
import { TimelinePage } from '@/pages/TimelinePage';
import { VaultPage } from '@/pages/VaultPage';
import { useVaultStore } from '@/services/useVaultStore';

function ProtectedShell({ children }: { children: React.ReactNode }) {
  const isAuthenticated = useVaultStore((s) => s.isAuthenticated);
  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }
  return <AppShell>{children}</AppShell>;
}

export function AppRouter() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="/dashboard"
          element={
            <ProtectedShell>
              <OverviewPage />
            </ProtectedShell>
          }
        />
        <Route
          path="/ingestion"
          element={
            <ProtectedShell>
              <IngestionPage />
            </ProtectedShell>
          }
        />
        <Route
          path="/detections"
          element={
            <ProtectedShell>
              <DetectionsPage />
            </ProtectedShell>
          }
        />
        <Route
          path="/incidents"
          element={
            <ProtectedShell>
              <IncidentsPage />
            </ProtectedShell>
          }
        />
        <Route
          path="/timeline"
          element={
            <ProtectedShell>
              <TimelinePage />
            </ProtectedShell>
          }
        />
        <Route
          path="/graph"
          element={
            <ProtectedShell>
              <GraphPage />
            </ProtectedShell>
          }
        />
        <Route
          path="/assistant"
          element={
            <ProtectedShell>
              <AssistantPage />
            </ProtectedShell>
          }
        />
        <Route
          path="/vault"
          element={
            <ProtectedShell>
              <VaultPage />
            </ProtectedShell>
          }
        />
        <Route
          path="/reports"
          element={
            <ProtectedShell>
              <ReportsPage />
            </ProtectedShell>
          }
        />
        <Route
          path="/settings"
          element={
            <ProtectedShell>
              <SettingsPage />
            </ProtectedShell>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
