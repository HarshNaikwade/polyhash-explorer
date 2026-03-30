import { useState, useCallback, useRef } from "react";
import { ChevronDown, Plus } from "lucide-react";
import { getProvidersForType, type LookupType } from "@/lib/providers";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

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
    <div className="glass relative rounded-xl">
      <div className="flex items-stretch rounded-xl">
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              aria-label="Upload txt or csv file"
              onClick={() => fileRef.current?.click()}
              className="flex w-12 shrink-0 items-center justify-center rounded-l-xl border-r border-border/30 text-muted-foreground transition-colors hover:bg-primary/5 hover:text-primary"
            >
              <Plus className="h-4.5 w-4.5" />
            </button>
          </TooltipTrigger>
          <TooltipContent
            side="top"
            align="start"
            sideOffset={12}
            className="rounded-lg border border-border/80 bg-foreground px-3 py-2 font-mono text-xs text-background shadow-2xl"
          >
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

        <textarea
          value={text}
          onChange={(e) => parse(e.target.value)}
          placeholder={placeholder}
          rows={4}
          className="min-h-[100px] flex-1 resize-none bg-transparent px-4 py-3 font-mono text-sm text-foreground placeholder:text-muted-foreground/30 focus:outline-none"
        />

        <div className="shrink-0 border-l border-border/30">
          <DropdownMenu modal={false} open={providers.length > 1 ? dropdownOpen : false} onOpenChange={setDropdownOpen}>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                disabled={providers.length <= 1}
                className="flex h-full min-w-[156px] items-center gap-2 rounded-r-xl px-4 text-xs font-semibold text-foreground transition-colors hover:bg-accent/40 disabled:cursor-default disabled:hover:bg-transparent"
              >
                <span className="text-primary">›</span>
                <span className="truncate font-mono">{currentProvider?.name}</span>
                {providers.length > 1 && (
                  <ChevronDown className={`h-3 w-3 shrink-0 transition-transform ${dropdownOpen ? "rotate-180" : ""}`} />
                )}
              </button>
            </DropdownMenuTrigger>

            {providers.length > 1 && (
              <DropdownMenuContent
                align="end"
                side="bottom"
                sideOffset={10}
                collisionPadding={12}
                className="z-[1000] min-w-[196px] rounded-xl border border-border bg-background p-1 shadow-2xl"
              >
                {providers.map((p) => (
                  <DropdownMenuItem
                    key={p.id}
                    onSelect={() => onProviderChange(p.id)}
                    className={`rounded-lg px-3 py-3 font-mono text-xs ${
                      p.id === provider
                        ? "bg-primary/12 text-foreground"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    <span className="flex w-full items-center justify-between gap-3">
                      <span>{p.name}</span>
                      {p.id === provider && <span className="text-primary">●</span>}
                    </span>
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            )}
          </DropdownMenu>
        </div>
      </div>
    </div>
  );
};
