interface ProgressBarProps {
  completed: number;
  total: number;
  totalIndicators?: number;
}

export const ProgressBar = ({ completed, total, totalIndicators }: ProgressBarProps) => {
  const pct = total > 0 ? Math.round((completed / total) * 100) : 0;

  const label =
    totalIndicators && totalIndicators > total
      ? `Processing ${completed} of ${total} unique lookups for ${totalIndicators} indicators`
      : `Processing ${completed} / ${total}`;

  return (
    <div className="glass rounded-xl px-4 py-3 space-y-2">
      <div className="flex justify-between text-xs font-mono text-muted-foreground">
        <span>{label}</span>
        <span>{pct}%</span>
      </div>
      <div className="w-full h-1.5 bg-muted/50 rounded-full overflow-hidden">
        <div
          className="h-full bg-primary rounded-full transition-all duration-300"
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
};
