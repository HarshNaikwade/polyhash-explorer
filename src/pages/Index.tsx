import { Shield, Terminal, Hash, Globe, Link, Server } from "lucide-react";
import { NavLink } from "@/components/NavLink";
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
];

const Index = () => {
  return (
    <div className="min-h-screen bg-background scanline">
      <div className="container max-w-5xl py-12 px-4">
        {/* Header */}
        <div className="mb-10 text-center">
          <div className="inline-flex items-center gap-3 mb-4">
            <Shield className="w-8 h-8 text-primary animate-pulse-glow" />
            <h1 className="text-4xl font-bold font-display tracking-tight text-foreground glow-text">
              SOC Tool
            </h1>
            <Terminal className="w-8 h-8 text-primary animate-pulse-glow" />
          </div>
          <p className="text-muted-foreground font-mono text-sm">
            Threat intelligence lookups — hash, IP, URL, domain — export as CSV
          </p>
        </div>

        {/* Navigation */}
        <div className="flex gap-2 mb-8 justify-center flex-wrap">
          {navItems.map(({ to, icon: Icon, label }) => (
            <NavLink
              key={to}
              to={to}
              className="px-5 py-2.5 rounded-md font-mono text-sm font-semibold border border-border bg-muted text-muted-foreground hover:text-foreground transition-all inline-flex items-center gap-2"
              activeClassName="bg-primary/15 border-primary text-primary border-glow"
            >
              <Icon className="w-4 h-4" />
              {label}
            </NavLink>
          ))}
        </div>

        <Suspense fallback={<div className="text-center text-muted-foreground font-mono text-sm">Loading...</div>}>
          <Routes>
            <Route path="hash-checker" element={<HashChecker />} />
            <Route path="ip-checker" element={<IpChecker />} />
            <Route path="url-checker" element={<UrlChecker />} />
            <Route path="domain-checker" element={<DomainChecker />} />
            <Route path="" element={<Navigate to="hash-checker" replace />} />
          </Routes>
        </Suspense>
      </div>
    </div>
  );
};

export default Index;
