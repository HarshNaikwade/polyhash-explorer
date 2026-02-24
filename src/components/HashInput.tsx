import { useState, useCallback } from "react";
import { Upload } from "lucide-react";

interface HashInputProps {
  onHashesChange: (hashes: string[]) => void;
}

export const HashInput = ({ onHashesChange }: HashInputProps) => {
  const [text, setText] = useState("");

  const parseHashes = useCallback(
    (value: string) => {
      setText(value);
      const lines = value
        .split(/[\n,;]+/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0);
      onHashesChange(lines);
    },
    [onHashesChange]
  );

  const handleFile = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        if (typeof reader.result === "string") {
          parseHashes(reader.result);
        }
      };
      reader.readAsText(file);
    },
    [parseHashes]
  );

  return (
    <div className="space-y-2">
      <label className="text-sm font-mono text-muted-foreground">
        Paste hashes (one per line, comma, or semicolon separated)
      </label>
      <textarea
        value={text}
        onChange={(e) => parseHashes(e.target.value)}
        placeholder={"e4d909c290d0fb1ca068ffaddf22cbd0\n5d41402abc4b2a76b9719d911017c592\n..."}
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
