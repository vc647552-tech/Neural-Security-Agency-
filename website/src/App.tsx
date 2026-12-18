import React, { useEffect, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { auth } from './firebase';
import { ErrorBoundary } from './components/ErrorBoundary';
import { TopBar } from './components/TopBar';
import { HeroSection } from './components/HeroSection';
import { DownloadsSection } from './components/DownloadsSection';
import { ArchitectureSection } from './components/ArchitectureSection';
import { ScannerLabSection } from './components/ScannerLabSection';
import { PortalSection } from './components/PortalSection';
import { Footer } from './components/Footer';

export const App: React.FC = () => {
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [portalRefresh, setPortalRefresh] = useState(0);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (currentUser) => {
      setUser(currentUser);
      setAuthReady(true);
    });
    return unsubscribe;
  }, []);

  return (
    <ErrorBoundary>
      <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
        <TopBar />
        <main className="flex-1">
          <HeroSection />
          <DownloadsSection user={user} />
          <ArchitectureSection />
          <ScannerLabSection
            user={user}
            onReportSaved={() => setPortalRefresh((n) => n + 1)}
          />
          <PortalSection
            user={user}
            authReady={authReady}
            refreshSignal={portalRefresh}
          />
        </main>
        <Footer />
      </div>
    </ErrorBoundary>
  );
};

export default App;
