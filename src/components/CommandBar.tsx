import { useState, useCallback, useRef } from "react";
import { Plus, ChevronDown, Upload } from "lucide-react";
import { getProvidersForType, type LookupType } from "@/lib/providers";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

interface CommandBarProps {
  type: LookupType;
  placeholder: string;
  provider: string;
  onProviderChange: (id: string) => void;
  onValuesChange: (values: string[]) => void;
}

export const CommandBar = ({
  type,
  placeholder,
  provider,
  onProviderChange,
  onValuesChange,
}: CommandBarProps) => {
  const [text, setText] = useState("");
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const dropdownRef = useRef<HTMLDivElement>(null);

  const providers = getProvidersForType(type);
  const currentProvider = providers.find((p) => p.id === provider) ?? providers[0];

  const parse = useCallback(
    (value: string) => {
      setText(value);
      const lines = value
        .split(/[\n,;]+/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0);
      onValuesChange(lines);
    },
    [onValuesChange]
  );

  const handleFile = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        if (typeof reader.result === "string") parse(reader.result);
      };
      reader.readAsText(file);
      e.target.value = "";
    },
    [parse]
  );

  return (
    <div className="glass rounded-xl">
      <div className="flex items-stretch overflow-hidden rounded-xl">
        {/* + Upload button */}
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              onClick={() => fileRef.current?.click()}
              className="flex items-center justify-center w-12 border-r border-border/30 text-muted-foreground hover:text-primary hover:bg-primary/5 transition-colors shrink-0"
            >
              <Plus className="w-4.5 h-4.5" />
            </button>
          </TooltipTrigger>
          <TooltipContent side="bottom" className="font-mono text-xs">
            Upload txt/csv file
          </TooltipContent>
        </Tooltip>
        <input
          ref={fileRef}
          type="file"
          accept=".txt,.csv"
          onChange={handleFile}
          className="hidden"
        />

        {/* Textarea */}
        <textarea
          value={text}
          onChange={(e) => parse(e.target.value)}
          placeholder={placeholder}
          rows={4}
          className="flex-1 bg-transparent px-4 py-3 font-mono text-sm text-foreground placeholder:text-muted-foreground/30 focus:outline-none resize-none min-h-[100px]"
        />

        {/* Provider selector */}
        <div className="relative shrink-0 border-l border-border/30" ref={dropdownRef}>
          <button
            type="button"
            onClick={() => setDropdownOpen(!dropdownOpen)}
            className="h-full px-4 flex items-center gap-2 text-xs font-mono font-semibold text-muted-foreground hover:text-foreground transition-colors"
          >
            <span className="text-primary">›</span>
            {currentProvider?.name}
            {providers.length > 1 && (
              <ChevronDown className={`w-3 h-3 transition-transform ${dropdownOpen ? "rotate-180" : ""}`} />
            )}
          </button>

          {dropdownOpen && providers.length > 1 && (
            <>
              <div className="fixed inset-0 z-40" onClick={() => setDropdownOpen(false)} />
              <div className="absolute right-0 top-full mt-1 z-50 min-w-[160px] glass rounded-lg overflow-hidden shadow-xl">
                {providers.map((p) => (
                  <button
                    key={p.id}
                    onClick={() => {
                      onProviderChange(p.id);
                      setDropdownOpen(false);
                    }}
                    className={`w-full text-left px-4 py-2.5 text-xs font-mono transition-colors ${
                      p.id === provider
                        ? "text-primary bg-primary/10"
                        : "text-muted-foreground hover:text-foreground hover:bg-muted/50"
                    }`}
                  >
                    {p.name}
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
