import type { ReactNode } from "react";

interface CitationTextProps {
  text: string;
  onCiteClick: (citationId: string) => void;
}

const CITATION_SPLIT_RE = /(\[(?:LOG|FLOW|SOP)-[A-Z0-9_-]+\])/g;

function citationKind(id: string): "log" | "flow" | "sop" {
  if (id.startsWith("SOP-")) return "sop";
  if (id.startsWith("FLOW-")) return "flow";
  return "log";
}

export function CitationText({ text, onCiteClick }: CitationTextProps) {
  const parts = text.split(CITATION_SPLIT_RE);
  const nodes: ReactNode[] = parts.map((segment, idx) => {
    if (segment.startsWith("[") && segment.endsWith("]") && CITATION_SPLIT_RE.test(segment)) {
      CITATION_SPLIT_RE.lastIndex = 0;
      const id = segment.slice(1, -1);
      const kind = citationKind(id);
      return (
        <button
          key={`${id}-${idx}`}
          type="button"
          className={`citation-chip citation-${kind}`}
          onClick={() => onCiteClick(id)}
          aria-label={`Inspect evidence ${id}`}
        >
          [{id}]
        </button>
      );
    }
    return <span key={idx}>{segment}</span>;
  });

  return <>{nodes}</>;
}
