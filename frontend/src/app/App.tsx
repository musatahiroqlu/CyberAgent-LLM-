import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { ToastProvider } from '../components/ui';
import { AnalystPage } from '../features/analyst/AnalystPage';
import { DashboardPage } from '../features/dashboard/DashboardPage';
import { ExternalScansPage } from '../pages/ExternalScansPage';
import { ExternalTargetDetailPage } from '../pages/ExternalTargetDetailPage';
import { ExternalTargetsPage } from '../pages/ExternalTargetsPage';
import { FindingsPage } from '../features/findings/FindingsPage';
import { HistoryPage } from '../features/history/HistoryPage';
import { ScanDetailPage } from '../features/scans/ScanDetailPage';
import { NewScanPage } from '../features/scans/NewScanPage';
import { ProjectsPage } from '../features/projects/ProjectsPage';
import { RemediationPage } from '../features/remediation/RemediationPage';
import { ReportsPage } from '../features/reports/ReportsPage';
import { SettingsPage } from '../pages/SettingsPage';
import { UiKitPage } from '../features/ui-kit/UiKitPage';
import { NotFoundPage } from './NotFoundPage';
import { AppLayout } from './layout/AppLayout';
import { ConnectionProvider } from './providers/ConnectionProvider';
import { ThemeProvider, useTheme } from './providers/ThemeProvider';

function SettingsRoute() {
  const { theme, toggleTheme } = useTheme();
  return <SettingsPage theme={theme} onToggleTheme={toggleTheme} />;
}

export default function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <ConnectionProvider>
          <BrowserRouter>
            <AppLayout>
              <Routes>
                <Route path="/" element={<DashboardPage />} />
                <Route path="/projects" element={<ProjectsPage />} />
                <Route path="/external-targets" element={<ExternalTargetsPage />} />
                <Route path="/external-targets/:id" element={<ExternalTargetDetailPage />} />
                <Route path="/external-scans" element={<ExternalScansPage />} />
                <Route path="/scans/new" element={<NewScanPage />} />
                <Route path="/scans/:id" element={<ScanDetailPage />} />
                <Route path="/findings" element={<FindingsPage />} />
                <Route path="/analyst" element={<AnalystPage />} />
                <Route path="/remediation" element={<RemediationPage />} />
                <Route path="/reports" element={<ReportsPage />} />
                <Route path="/history" element={<HistoryPage />} />
                <Route path="/settings" element={<SettingsRoute />} />
                <Route path="/ui-kit" element={<UiKitPage />} />
                <Route path="*" element={<NotFoundPage />} />
              </Routes>
            </AppLayout>
          </BrowserRouter>
        </ConnectionProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}
