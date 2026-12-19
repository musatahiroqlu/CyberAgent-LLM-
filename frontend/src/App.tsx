import React, { useEffect, useState } from 'react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { AppLayout } from './layouts/AppLayout';
import { DashboardPage } from './pages/DashboardPage';
import { ProjectsPage } from './pages/ProjectsPage';
import { ExternalTargetsPage } from './pages/ExternalTargetsPage';
import { ExternalTargetDetailPage } from './pages/ExternalTargetDetailPage';
import { ExternalScansPage } from './pages/ExternalScansPage';
import { NewScanPage } from './pages/NewScanPage';
import { LiveScanPage } from './pages/LiveScanPage';
import { FindingsPage } from './pages/FindingsPage';
import { AnalystPage } from './pages/AnalystPage';
import { RemediationPage } from './pages/RemediationPage';
import { ReportsPage } from './pages/ReportsPage';
import { HistoryPage } from './pages/HistoryPage';
import { SettingsPage } from './pages/SettingsPage';

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    return (localStorage.getItem('cyberagent-theme') as 'dark' | 'light') || 'dark';
  });

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    localStorage.setItem('cyberagent-theme', theme);
  }, [theme]);

  const toggleTheme = () => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));

  return (
    <BrowserRouter>
      <AppLayout theme={theme} onToggleTheme={toggleTheme}>
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/projects" element={<ProjectsPage />} />
          <Route path="/external-targets" element={<ExternalTargetsPage />} />
          <Route path="/external-targets/:id" element={<ExternalTargetDetailPage />} />
          <Route path="/external-scans" element={<ExternalScansPage />} />
          <Route path="/scans/new" element={<NewScanPage />} />
          <Route path="/scans/:id" element={<LiveScanPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/analyst" element={<AnalystPage />} />
          <Route path="/remediation" element={<RemediationPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/settings" element={<SettingsPage theme={theme} onToggleTheme={toggleTheme} />} />
        </Routes>
      </AppLayout>
    </BrowserRouter>
  );
}
