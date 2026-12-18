import { useState } from "react";
import { formatEther } from "viem";

import type { WalletSession } from "../wallet/wallet.js";

/**
 * Four decimals for display, the exact figure one hover away, and never a
 * balance that exists rounded down to something that reads as nothing.
 */
function readableEth(wei: bigint): { display: string; exact: string } {
  const exact = formatEther(wei);
  if (wei === 0n) return { display: "0", exact };

  const [whole = "0", fraction = ""] = exact.split(".");
  const shown = fraction.slice(0, 4).replace(/0+$/, "");

  if (whole === "0" && !shown) return { display: "< 0.0001", exact };

  return { display: shown ? `${whole}.${shown}` : whole, exact };
}

/**
 * The open wallet. The address is shown in full: it is the only handle the
 * holder has on an account they cannot recover any other way.
 */
export function Wallet({
  session,
  busy,
  onSend,
  onRefresh,
  onLock,
}: {
  session: WalletSession;
  busy?: string;
  onSend: (to: string, amount: string) => void;
  onRefresh: () => void;
  onLock: () => void;
}) {
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("");
  const [copied, setCopied] = useState(false);
  const balance = readableEth(session.balance);
  const disabled = Boolean(busy);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(session.address);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard blocked. The address is on screen either way.
    }
  };

  return (
    <>
      <section className="card balance-card">
        <div className="balance-row">
          <div>
            <p className="label">Balance</p>
            <p className="balance" title={`${balance.exact} ETH`}>
              {balance.display} <span>ETH</span>
            </p>
          </div>
          <button
            type="button"
            className="ghost"
            onClick={onRefresh}
            disabled={disabled}
            title="Re-read the balance from chain"
          >
            Refresh
          </button>
        </div>

        <p className="label">Your address</p>
        <p className="address">
          <code>{session.address}</code>
          <button type="button" className="ghost small" onClick={copy}>
            {copied ? "Copied" : "Copy"}
          </button>
        </p>

        <p className={session.deployed ? "pill ok" : "pill pending"}>
          {session.deployed
            ? "Deployed"
            : "Not yet deployed — your first transfer creates it"}
        </p>
      </section>

      <section className="card">
        <h2>Send ETH</h2>
        <p>
          Every transfer is authorised by a fresh presentation of your PID. The
          chain sees a proof and an encrypted identifier; it never sees you.
        </p>

        <form
          onSubmit={(event) => {
            event.preventDefault();
            onSend(to.trim(), amount.trim());
          }}
        >
          <label htmlFor="recipient">Recipient</label>
          <input
            id="recipient"
            value={to}
            spellCheck={false}
            placeholder="0x…"
            onChange={(event) => setTo(event.target.value)}
            disabled={disabled}
          />

          <label htmlFor="amount">Amount</label>
          <div className="amount-field">
            <input
              id="amount"
              value={amount}
              inputMode="decimal"
              placeholder="0.01"
              onChange={(event) => setAmount(event.target.value)}
              disabled={disabled}
            />
            <span>ETH</span>
          </div>

          <button type="submit" disabled={disabled || !to || !amount}>
            {busy ?? "Authorise with your PID"}
          </button>
          {busy && (
            <small className="working">
              Proving in the browser. This takes a few seconds and nothing
              leaves the tab while it happens.
            </small>
          )}
        </form>
      </section>

      <button type="button" className="ghost lock" onClick={onLock}>
        Lock
      </button>
    </>
  );
}
