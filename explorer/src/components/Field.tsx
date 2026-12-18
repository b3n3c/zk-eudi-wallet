import type { CSSProperties, ReactNode } from "react";

/** One labelled value in a card's grid. */
export function Field({
  label,
  children,
  mono = false,
  style,
}: {
  label: ReactNode;
  children: ReactNode;
  mono?: boolean;
  style?: CSSProperties;
}) {
  return (
    <div className="field" style={style}>
      <span className="label">{label}</span>
      <span className={mono ? "value mono" : "value"}>{children}</span>
    </div>
  );
}

/** pending / success / failed, from a tri-state `status`. */
export function StatusBadge({
  status,
  failLabel = "failed",
}: {
  status: boolean | undefined;
  failLabel?: string;
}) {
  if (status === undefined) return <span className="badge pending">pending</span>;
  return status ? (
    <span className="badge ok">success</span>
  ) : (
    <span className="badge fail">{failLabel}</span>
  );
}
