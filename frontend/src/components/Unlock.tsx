import { useState } from "react";

/**
 * The locked wallet. There is no separate register step: an address is a
 * function of the credential and the passphrase.
 */
export function Unlock({
  busy,
  onUnlock,
}: {
  busy?: string;
  onUnlock: (passphrase: string) => void;
}) {
  const [passphrase, setPassphrase] = useState("");

  return (
    <section className="card">
      <h2>Open your wallet</h2>
      <p>
        Your address comes from your PID and the passphrase below. The same two
        always reach the same wallet, on any device — and neither ever leaves
        this tab.
      </p>

      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (passphrase) onUnlock(passphrase);
        }}
      >
        <label htmlFor="passphrase">Passphrase</label>
        <input
          id="passphrase"
          type="password"
          autoComplete="current-password"
          placeholder="Something only you know"
          value={passphrase}
          onChange={(event) => setPassphrase(event.target.value)}
          disabled={Boolean(busy)}
        />
        <small>
          Remember it. It is not recoverable, and your credential alone opens a
          different wallet.
        </small>

        <button type="submit" disabled={Boolean(busy) || !passphrase}>
          {busy ?? "Open with your PID"}
        </button>
      </form>
    </section>
  );
}
