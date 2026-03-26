import { getProvidersForType, type LookupType, type ProviderConfig } from "@/lib/providers";

interface ProviderSelectorProps {
  type: LookupType;
  selected: string;
  onChange: (providerId: string) => void;
}

export const ProviderSelector = ({ type, selected, onChange }: ProviderSelectorProps) => {
  const providers = getProvidersForType(type);

  if (providers.length <= 1) return null;

  return (
    <div className="flex items-center gap-2">
      <label className="text-xs font-mono text-muted-foreground">Provider:</label>
      <select
        value={selected}
        onChange={(e) => onChange(e.target.value)}
        className="bg-muted border border-border rounded-md px-3 py-1.5 font-mono text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
      >
        {providers.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
          </option>
        ))}
      </select>
    </div>
  );
};
