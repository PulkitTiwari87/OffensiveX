import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { capabilities, useAuth } from "./auth";
import { AssessmentDetailPage, AssessmentsPage } from "./pages/Assessments";
import { AuditPage } from "./pages/Audit";
import { FindingDetailPage, FindingsPage } from "./pages/Findings";
import { LandingPage } from "./pages/Landing";
import { LoginPage } from "./pages/Login";
import { OverviewPage } from "./pages/Overview";
import { ReportPage } from "./pages/Reports";
import { SystemPage } from "./pages/System";
import { TargetDetailPage, TargetsPage } from "./pages/Targets";
import { Logo } from "./Logo";
import { EmptyState, Icon, PageHeader, ToastProvider } from "./ui";

const SECTIONS: Record<string, { label: string; to: string }> = {
  targets: { label: "Targets", to: "/targets" },
  assessments: { label: "Assessments", to: "/assessments" },
  findings: { label: "Findings", to: "/findings" },
  reports: { label: "Reports", to: "/assessments" },
  audit: { label: "Audit", to: "/audit" },
  system: { label: "System", to: "/system" },
};

function Breadcrumbs() {
  const [first, second] = useLocation().pathname.split("/").filter(Boolean);
  const section = first ? SECTIONS[first] : undefined;
  return (
    <nav className="crumbs" aria-label="Breadcrumb">
      {!section ? (
        <span aria-current="page">Overview</span>
      ) : second ? (
        <>
          <Link to={section.to}>{section.label}</Link>
          <span className="sep" aria-hidden="true">
            /
          </span>
          <span aria-current="page">{first === "reports" ? "Report" : "Details"}</span>
        </>
      ) : (
        <span aria-current="page">{section.label}</span>
      )}
    </nav>
  );
}

function Layout({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const can = capabilities(user?.role);
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();

  // Close the drawer after navigating and on Escape.
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  const initials = (user?.username ?? "").slice(0, 2);
  return (
    <div className="shell">
      <a href="#main" className="skip-link">
        Skip to content
      </a>
      <div className={`scrim${open ? " open" : ""}`} onClick={() => setOpen(false)} aria-hidden="true" />
      <header className="topbar">
        <button
          className="ghost nav-toggle"
          aria-label={open ? "Close navigation" : "Open navigation"}
          aria-expanded={open}
          aria-controls="sidebar"
          onClick={() => setOpen(!open)}
        >
          <Icon name={open ? "close" : "menu"} size={20} />
        </button>
        <nav id="sidebar" className={`nav${open ? " open" : ""}`} aria-label="Main">
          <NavLink to="/" end>
            Overview
          </NavLink>
          <NavLink to="/targets">Targets</NavLink>
          <NavLink to="/assessments">Assessments</NavLink>
          <NavLink to="/findings">Findings</NavLink>
          {can.audit && <NavLink to="/audit">Audit</NavLink>}
          <NavLink to="/system">System</NavLink>
        </nav>
        <Link to="/" className="logo-link">
          <Logo size={22} />
        </Link>
        <div className="top-user">
          <div className="user-chip">
            <span className="avatar" aria-hidden="true">
              {initials}
            </span>
            <span className="user-meta">
              <strong>{user?.username}</strong>
              <span className="faint small">{user?.role}</span>
            </span>
          </div>
          <button className="secondary small" onClick={() => void logout()}>
            <Icon name="logout" />
            <span className="btn-label">Sign out</span>
          </button>
        </div>
      </header>
      <div className="main-col">
        <div className="crumbbar">
          <Breadcrumbs />
        </div>
        <main id="main" className="content" tabIndex={-1}>
          {children}
        </main>
      </div>
    </div>
  );
}

export function App() {
  const { user, ready } = useAuth();
  if (!ready)
    return (
      <div className="boot" role="status">
        Loading…
      </div>
    );
  if (!user)
    return (
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  return (
    <ToastProvider>
      <Layout>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/targets" element={<TargetsPage />} />
          <Route path="/targets/:id" element={<TargetDetailPage />} />
          <Route path="/assessments" element={<AssessmentsPage />} />
          <Route path="/assessments/:id" element={<AssessmentDetailPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/findings/:id" element={<FindingDetailPage />} />
          <Route path="/reports/:id" element={<ReportPage />} />
          <Route path="/audit" element={<AuditPage />} />
          <Route path="/system" element={<SystemPage />} />
          <Route path="/login" element={<Navigate to="/" replace />} />
          <Route
            path="*"
            element={
              <>
                <PageHeader title="Page not found" />
                <EmptyState title="There is nothing at this address.">
                  Use the navigation to pick a section.
                </EmptyState>
              </>
            }
          />
        </Routes>
      </Layout>
    </ToastProvider>
  );
}
