interface HashOptionsProps {
  selected: string[];
  onChange: (cols: string[]) => void;
}

const HASH_TYPES = [
  { id: "md5", label: "MD5" },
  { id: "sha1", label: "SHA-1" },
  { id: "sha256", label: "SHA-256" },
];

export const HashOptions = ({ selected, onChange }: HashOptionsProps) => {
  const toggle = (id: string) => {
    if (selected.includes(id)) {
      if (selected.length > 1) onChange(selected.filter((s) => s !== id));
    } else {
      onChange([...selected, id]);
    }
  };

  return (
    <div className="space-y-2">
      <label className="text-sm font-mono text-muted-foreground">Output columns</label>
      <div className="flex gap-2">
        {HASH_TYPES.map((type) => {
          const active = selected.includes(type.id);
          return (
            <button
              key={type.id}
              onClick={() => toggle(type.id)}
              className={`px-4 py-2 rounded-md font-mono text-xs font-semibold border transition-all ${
                active
                  ? "bg-primary/15 border-primary text-primary border-glow"
                  : "bg-muted border-border text-muted-foreground hover:text-foreground"
              }`}
            >
              {type.label}
            </button>
          );
        })}
      </div>
    </div>
  );
};
