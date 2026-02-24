import { AlertTriangle } from "lucide-react";

export const QuotaWarning = () => {
  return (
    <div className="mb-6 flex items-start gap-3 rounded-md border border-warning/40 bg-warning/10 px-4 py-3">
      <AlertTriangle className="w-5 h-5 text-warning shrink-0 mt-0.5" />
      <div>
        <p className="text-sm font-semibold text-warning font-display">
          VirusTotal API Quota Exceeded
        </p>
        <p className="text-xs text-muted-foreground font-mono mt-1">
          The free tier allows 4 requests/minute and 500/day. Some hashes could not be resolved. 
          Try again later or upgrade your VirusTotal plan.
        </p>
      </div>
    </div>
  );
};
