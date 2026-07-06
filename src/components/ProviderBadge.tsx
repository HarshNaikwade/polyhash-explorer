import { PROVIDER_LABELS } from "@/api/providers";

const BADGE_STYLES: Record<string, string> = {
  virustotal: "bg-primary/15 text-primary border border-primary/30",
  abuseipdb: "bg-accent/15 text-accent border border-accent/30",
  otx: "bg-warning/15 text-warning border border-warning/30",
  malwarebazaar: "bg-primary/15 text-primary border border-primary/30",
  circl: "bg-accent/15 text-accent border border-accent/30",
  urlhaus: "bg-warning/15 text-warning border border-warning/30",
  greynoise: "bg-primary/15 text-primary border border-primary/30",
  internetdb: "bg-accent/15 text-accent border border-accent/30",
};

export function ProviderBadge({ providerId }: { providerId?: string }) {
  if (!providerId) return null;
  const label = PROVIDER_LABELS[providerId] ?? providerId;
  const className = BADGE_STYLES[providerId] ?? "bg-muted text-muted-foreground border border-border";
  return (
    <span
      className={`inline-flex items-center rounded-md px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider whitespace-nowrap ${className}`}
      title={`Result from ${label}`}
    >
      {label}
    </span>
  );
}
