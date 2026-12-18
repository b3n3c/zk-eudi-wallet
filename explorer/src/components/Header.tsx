import type { ConnectionStatus } from "../chain/types.js";

interface Props {
  status: ConnectionStatus;
}

function statusLine(status: ConnectionStatus) {
  if (status.phase === "connecting") {
    return (
      <span className="status-line">
        <span className="dot" /> connecting…
      </span>
    );
  }
  if (status.phase === "error") {
    return (
      <span className="status-line">
        <span className="dot error" /> {status.message}
      </span>
    );
  }
  return (
    <span className="status-line">
      <span className="dot live" /> chain {status.chainId} · block{" "}
      {status.latestBlock.toString()}
    </span>
  );
}

export function Header({ status }: Props) {
  return (
    <header className="header">
      <div>
        <h1>🔍 zk-eudi-wallet — chain explorer</h1>
        {statusLine(status)}
      </div>
    </header>
  );
}
