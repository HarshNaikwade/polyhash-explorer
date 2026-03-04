import { Shield, Terminal, Hash, Globe } from "lucide-react";
import { NavLink } from "@/components/NavLink";
import { Routes, Route, Navigate } from "react-router-dom";
import { lazy, Suspense } from "react";

const HashChecker = lazy(() => import("./HashChecker"));
const IpChecker = lazy(() => import("./IpChecker"));

const Index = () => {
  return (
    <div className="min-h-screen bg-background scanline">
      <div className="container max-w-4xl py-12 px-4">
        {/* Header */}
        <div className="mb-10 text-center">
          <div className="inline-flex items-center gap-3 mb-4">
            <Shield className="w-8 h-8 text-primary animate-pulse-glow" />
            <h1 className="text-4xl font-bold font-display tracking-tight text-foreground glow-text">
              Hash Resolver
            </h1>
            <Terminal className="w-8 h-8 text-primary animate-pulse-glow" />
          </div>
          <p className="text-muted-foreground font-mono text-sm">
            Resolve file hashes & check IPs via VirusTotal — export as CSV
          </p>
        </div>

        {/* Navigation */}
        <div className="flex gap-2 mb-8 justify-center">
          <NavLink
            to="/hash-checker"
            className="px-5 py-2.5 rounded-md font-mono text-sm font-semibold border border-border bg-muted text-muted-foreground hover:text-foreground transition-all inline-flex items-center gap-2"
            activeClassName="bg-primary/15 border-primary text-primary border-glow"
          >
            <Hash className="w-4 h-4" />
            Hash Checker
          </NavLink>
          <NavLink
            to="/ip-checker"
            className="px-5 py-2.5 rounded-md font-mono text-sm font-semibold border border-border bg-muted text-muted-foreground hover:text-foreground transition-all inline-flex items-center gap-2"
            activeClassName="bg-primary/15 border-primary text-primary border-glow"
          >
            <Globe className="w-4 h-4" />
            IP Checker
          </NavLink>
        </div>

        <Suspense fallback={<div className="text-center text-muted-foreground font-mono text-sm">Loading...</div>}>
          <Routes>
            <Route path="hash-checker" element={<HashChecker />} />
            <Route path="ip-checker" element={<IpChecker />} />
            <Route path="" element={<Navigate to="hash-checker" replace />} />
          </Routes>
        </Suspense>
      </div>
    </div>
  );
};

export default Index;
