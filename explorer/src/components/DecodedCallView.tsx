import type { DecodedFunctionCall } from "../chain/types.js";

/**
 * A decoded function call, laid out as a signature over its named arguments.
 * Reused everywhere calldata shows up: a transaction's own input, `execute`'s
 * `func`, each call inside a batch.
 */
export function DecodedCallView({ call }: { call: DecodedFunctionCall }) {
  return (
    <div className="decoded-call">
      <div className="decoded-call-name">
        {call.functionName}
        <span className="param-count">
          ({call.params.length || 0} argument{call.params.length === 1 ? "" : "s"})
        </span>
      </div>
      {call.params.length > 0 && (
        <div className="raw-grid">
          {call.params.map((param, i) => (
            <div className="field" key={`${param.name}-${i}`}>
              <span className="label">
                {param.name} <em>{param.type}</em>
              </span>
              <span className="value">
                {param.full ? (
                  <details>
                    <summary>{param.display}</summary>
                    <pre className="hex-dump">{param.full}</pre>
                  </details>
                ) : (
                  param.display
                )}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
