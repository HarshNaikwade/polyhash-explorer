import { useState, useCallback, useRef } from "react";
import { ChevronDown, Plus } from "lucide-react";
import { getProvidersForType, type LookupType } from "@/lib/providers";
import { useQuota } from "@/hooks/use-quota";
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
  providerLocked?: boolean;
}

const MAX_INPUT_LENGTH = 500_000; // ~500KB max paste size

export const CommandBar = ({
  type,
  placeholder,
  provider,
  onProviderChange,
  onValuesChange,
  providerLocked = false,
}: CommandBarProps) => {
  const [text, setText] = useState("");
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const providers = getProvidersForType(type);
  const currentProvider = providers.find((p) => p.id === provider) ?? providers[0];
  const hasMultipleProviders = providers.length > 1;
  const { loading: quotaLoading, limit, remaining, resetEpoch, resetTimeFormatted } = useQuota(provider);

  const parse = useCallback(
    (value: string) => {
      const sanitized = value.slice(0, MAX_INPUT_LENGTH);
      setText(sanitized);
      const lines = sanitized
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
      // Limit file size to 2MB
      if (file.size > 2 * 1024 * 1024) {
        return;
      }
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
    <div className="glass rounded-xl overflow-hidden">
      <div className="flex flex-col sm:flex-row">
        {/* Input area */}
        <div className="flex flex-1 min-w-0">
          <Tooltip>
            <TooltipTrigger asChild>
              <button
                type="button"
                aria-label="Upload txt or csv file"
                onClick={() => fileRef.current?.click()}
                className="flex w-11 shrink-0 items-center justify-center border-r border-border/30 text-muted-foreground transition-colors hover:bg-primary/5 hover:text-primary"
              >
                <Plus className="h-4 w-4" />
              </button>
            </TooltipTrigger>
            <TooltipContent
              side="top"
              align="start"
              sideOffset={8}
              className="rounded-lg border border-border bg-popover px-3 py-2 font-mono text-xs text-popover-foreground shadow-xl"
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
            maxLength={MAX_INPUT_LENGTH}
            className="min-h-[100px] flex-1 min-w-0 resize-none bg-transparent px-4 py-3 font-mono text-sm text-foreground placeholder:text-muted-foreground/30 focus:outline-none"
          />
        </div>

        {/* Provider selector + quota */}
        <div className="shrink-0 border-t sm:border-t-0 sm:border-l border-border/30 flex flex-col">
          <DropdownMenu
            modal={false}
            open={hasMultipleProviders && !providerLocked ? dropdownOpen : false}
            onOpenChange={setDropdownOpen}
          >
            <Tooltip>
              <TooltipTrigger asChild>
                <DropdownMenuTrigger asChild>
                  <button
                    type="button"
                    disabled={!hasMultipleProviders || providerLocked}
                    className="flex w-full sm:w-auto h-10 min-w-0 sm:min-w-[140px] items-center justify-center gap-2 px-4 text-xs font-semibold text-foreground transition-colors hover:bg-muted/50 disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:bg-transparent"
                    aria-label={`Provider: ${currentProvider?.name}`}
                  >
                    <span className="truncate font-mono">{currentProvider?.name}</span>
                    {hasMultipleProviders && (
                      <ChevronDown
                        className={`h-3 w-3 shrink-0 transition-transform duration-200 ${
                          dropdownOpen ? "rotate-180" : ""
                        }`}
                        aria-hidden
                      />
                    )}
                  </button>
                </DropdownMenuTrigger>
              </TooltipTrigger>
              {providerLocked && (
                <TooltipContent
                  side="top"
                  align="end"
                  sideOffset={8}
                  className="rounded-lg border border-border bg-popover px-3 py-2 font-mono text-xs text-popover-foreground shadow-xl"
                >
                  Stop the current run to switch API
                </TooltipContent>
              )}
            </Tooltip>

            {hasMultipleProviders && !providerLocked && (
              <DropdownMenuContent
                align="end"
                side="bottom"
                sideOffset={8}
                collisionPadding={12}
                className="min-w-[180px] rounded-xl border border-border bg-popover p-1 shadow-xl"
              >
                {providers.map((p) => (
                  <DropdownMenuItem
                    key={p.id}
                    onSelect={() => onProviderChange(p.id)}
                    className={`rounded-lg px-3 py-2.5 font-mono text-xs cursor-pointer ${
                      p.id === provider
                        ? "bg-primary/10 text-foreground"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    <span className="flex w-full items-center justify-between gap-3">
                      <span>{p.name}</span>
                      {p.id === provider && (
                        <span className="text-primary" aria-label="Selected">●</span>
                      )}
                    </span>
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            )}
          </DropdownMenu>

          {/* Quota display */}
          <div className="border-t border-border/30 px-3 py-2 text-center">
            {quotaLoading ? (
              <p className="font-mono text-[10px] text-muted-foreground/50 leading-tight">Loading…</p>
            ) : (
              <>
                <p className="font-mono text-[10px] text-muted-foreground leading-tight">
                  <span className={remaining <= 10 ? "text-destructive font-semibold" : ""}>
                    {remaining}
                  </span>
                  <span className="text-muted-foreground/60"> / {limit}</span>
                </p>
                <p className="font-mono text-[9px] text-muted-foreground/50 mt-0.5 leading-tight">
                  {resetTimeFormatted || "Daily quota"}
                </p>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
