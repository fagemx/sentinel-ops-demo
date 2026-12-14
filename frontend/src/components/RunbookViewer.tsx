import type { RunbookChunk } from "../types";

interface RunbookViewerProps {
  chunk: RunbookChunk;
  title: string;
  closeLabel: string;
  onClose: () => void;
}

interface ParsedMarkdownTable {
  headers: string[];
  rows: string[][];
}

function parseMarkdownTable(content: string): ParsedMarkdownTable | null {
  const lines = content
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.startsWith("|") && l.endsWith("|"));
  if (lines.length < 3) return null;

  const splitRow = (line: string) =>
    line
      .slice(1, -1)
      .split("|")
      .map((cell) => cell.trim());

  const headers = splitRow(lines[0]);
  const isSep = /^\|[\s:|-]+\|$/.test(lines[1]);
  if (!isSep) return null;

  const rows = lines.slice(2).map(splitRow);
  return { headers, rows };
}

export function RunbookViewer({ chunk, title, closeLabel, onClose }: RunbookViewerProps) {
  const parsedTable = parseMarkdownTable(chunk.content);

  return (
    <section
      className="panel-card runbook-highlight-card flash-highlight"
      aria-label={`${title}: ${chunk.chunk_id}`}
      data-testid="runbook-viewer"
    >
      <div className="panel-header-row">
        <div>
          <div className="pill-row">
            <span className="badge badge-sop">[{chunk.chunk_id}]</span>
            <span className="badge badge-neutral">{chunk.language}</span>
            {chunk.confidential_on_prem_only ? (
              <span className="badge badge-critical">SEC_ADMIN · ON-PREM ONLY</span>
            ) : null}
          </div>
          <h3>{chunk.doc_title}</h3>
          <p className="muted small">{chunk.section_header}</p>
        </div>
        <button type="button" className="btn-ghost" onClick={onClose}>
          {closeLabel}
        </button>
      </div>

      {parsedTable ? (
        <div
          tabIndex={0}
          role="region"
          aria-labelledby={`sop-tbl-${chunk.chunk_id}`}
          className="table-wrapper"
        >
          <table className="data-table">
            <caption id={`sop-tbl-${chunk.chunk_id}`} className="visually-hidden">
              {chunk.doc_title} - {chunk.section_header}
            </caption>
            <thead>
              <tr>
                {parsedTable.headers.map((h, i) => (
                  <th scope="col" key={i}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {parsedTable.rows.map((row, rIdx) => (
                <tr key={rIdx}>
                  {row.map((cell, cIdx) =>
                    cIdx === 0 ? (
                      <th scope="row" key={cIdx} className="mono">
                        {cell}
                      </th>
                    ) : (
                      <td key={cIdx}>{cell}</td>
                    ),
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <pre className="runbook-prose" lang={chunk.language}>
          {chunk.content}
        </pre>
      )}
    </section>
  );
}
