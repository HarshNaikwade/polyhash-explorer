import { AlertTriangle } from "lucide-react";

export const QuotaWarning = () => {
  return (
    <div className="glass rounded-xl flex items-start gap-3 px-4 py-3 !border-warning/30">
      <AlertTriangle className="w-5 h-5 text-warning shrink-0 mt-0.5" />
      <div>
        <p className="text-sm font-semibold text-warning font-display">
          API Quota Exceeded
        </p>
        <p className="text-xs text-muted-foreground font-mono mt-1">
          Some indicators could not be resolved due to rate limits. Try again later or use multiple API keys.
        </p>
      </div>
    </div>
  );
};
