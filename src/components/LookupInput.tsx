import { useState, useCallback } from "react";
import { Upload } from "lucide-react";

interface LookupInputProps {
  label: string;
  placeholder: string;
  onValuesChange: (values: string[]) => void;
}

export const LookupInput = ({ label, placeholder, onValuesChange }: LookupInputProps) => {
  const [text, setText] = useState("");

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
    },
    [parse]
  );

  return (
    <div className="space-y-2">
      <label className="text-sm font-mono text-muted-foreground">{label}</label>
      <textarea
        value={text}
        onChange={(e) => parse(e.target.value)}
        placeholder={placeholder}
        className="w-full h-40 bg-muted border border-border rounded-md p-3 font-mono text-sm text-foreground placeholder:text-muted-foreground/40 focus:outline-none focus:ring-1 focus:ring-primary resize-none"
      />
      <label className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-secondary text-secondary-foreground font-mono text-xs cursor-pointer hover:opacity-80 transition-opacity">
        <Upload className="w-3.5 h-3.5" />
        Upload file
        <input type="file" accept=".txt,.csv" onChange={handleFile} className="hidden" />
      </label>
    </div>
  );
};
