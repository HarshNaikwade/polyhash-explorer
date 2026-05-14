import { Hash, Globe, Link, Server } from "lucide-react";
import { NavLink } from "@/components/NavLink";
import logo from "@/assets/logo.png";
import { Routes, Route, Navigate } from "react-router-dom";
import { lazy, Suspense } from "react";

const HashChecker = lazy(() => import("./HashChecker"));
const IpChecker = lazy(() => import("./IpChecker"));
const UrlChecker = lazy(() => import("./UrlChecker"));
const DomainChecker = lazy(() => import("./DomainChecker"));

const navItems = [
  { to: "/hash-checker", icon: Hash, label: "Hash" },
  { to: "/ip-checker", icon: Globe, label: "IP" },
  { to: "/url-checker", icon: Link, label: "URL" },
  { to: "/domain-checker", icon: Server, label: "Domain" },
] as const;

const Index = () => {
  return (
    <div className="min-h-screen bg-background bg-mesh">
      <div className="mx-auto max-w-5xl px-4 sm:px-6 py-8 sm:py-12">
        {/* Header */}
        <header className="mb-8 sm:mb-10 text-center">
          <div className="inline-flex items-center gap-3 mb-2">
            <img src={logo} alt="ThreatLens logo" className="w-7 h-7 sm:w-8 sm:h-8 rounded-md" />
            <h1 className="text-2xl sm:text-3xl font-bold font-display tracking-tight text-foreground glow-text">
              ThreatLens — Bulk Threat Intelligence Lookups
            </h1>
          </div>
          <p className="text-muted-foreground font-mono text-xs tracking-wide">
            Threat intelligence lookups · export as CSV
          </p>
        </header>

        {/* Navigation */}
        <nav className="flex gap-1.5 mb-6 sm:mb-8 justify-center flex-wrap" aria-label="Lookup type">
          {navItems.map(({ to, icon: Icon, label }) => (
            <NavLink
              key={to}
              to={to}
              className="px-4 sm:px-5 py-2 rounded-lg font-mono text-xs font-medium text-muted-foreground hover:text-foreground transition-all inline-flex items-center gap-2 glass-subtle"
              activeClassName="!bg-primary/10 !border-primary/30 text-primary glow-primary"
            >
              <Icon className="w-3.5 h-3.5" aria-hidden />
              {label}
            </NavLink>
          ))}
        </nav>

        {/* Content */}
        <main>
          <Suspense
            fallback={
              <div className="text-center text-muted-foreground font-mono text-xs py-12" role="status">
                Loading…
              </div>
            }
          >
            <Routes>
              <Route path="hash-checker" element={<HashChecker />} />
              <Route path="ip-checker" element={<IpChecker />} />
              <Route path="url-checker" element={<UrlChecker />} />
              <Route path="domain-checker" element={<DomainChecker />} />
              <Route path="" element={<Navigate to="hash-checker" replace />} />
            </Routes>
          </Suspense>
        </main>
      </div>
    </div>
  );
};

export default Index;
