import { useEffect, useRef } from "react";

/** The wallet's activity log, collapsed by default. */
export function LogPanel({
  lines,
  footer,
}: {
  lines: string[];
  footer: string;
}) {
  const pane = useRef<HTMLPreElement>(null);

  // Scroll the pane itself rather than scrollIntoView on a trailing element,
  // which would also drag the page down to the log on every appended line.
  useEffect(() => {
    const element = pane.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [lines]);

  return (
    <details className="logs">
      <summary>
        Activity log
        {lines.length > 0 && <span className="count">{lines.length}</span>}
      </summary>
      <pre ref={pane}>{lines.length > 0 ? lines.join("\n") : "Nothing yet."}</pre>
      <p className="footer">{footer}</p>
    </details>
  );
}
