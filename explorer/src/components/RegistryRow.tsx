import type { RegistryEvent } from "../chain/types.js";
import { short } from "../format.js";

interface Props {
  event: RegistryEvent;
}

function certLabel(args: Record<string, unknown>, idField: string): string {
  const name = args[`${idField}Name`];
  if (typeof name === "string") return name;
  const value = args[idField];
  return typeof value === "string" ? short(value) : "?";
}

function until(args: Record<string, unknown>): string {
  const notAfter = args.notAfter;
  if (typeof notAfter !== "bigint" && typeof notAfter !== "number") return "?";
  return new Date(Number(notAfter) * 1000).toLocaleDateString();
}

function describe(event: RegistryEvent): { icon: string; text: string } {
  const a = event.args;
  switch (event.name) {
    case "AccountCreated":
      return { icon: "🆕", text: `Account created — ${short(String(a.account))}` };
    case "TrustAnchorStored":
      return { icon: "🏛️", text: `Trust anchor stored — ${certLabel(a, "certId")}` };
    case "TrustAnchorRevoked":
      return { icon: "🚫", text: `Trust anchor revoked — ${certLabel(a, "certId")}` };
    case "IssuerRegistered":
      return {
        icon: "📜",
        text: `Issuer registered — key ${short(String(a.qx))}, CA ${certLabel(a, "caIdHash")}, valid until ${until(a)}`,
      };
    case "TrustAnchorSynced":
      return {
        icon: "🔄",
        text: `Trust anchor synced onto ${short(event.address)} — active=${String(a.isActive)}`,
      };
    case "IssuerSynced":
      return {
        icon: "🔄",
        text: `Issuer synced onto ${short(event.address)} — valid until ${until(a)}`,
      };
  }
}

export function RegistryRow({ event }: Props) {
  const { icon, text } = describe(event);
  return (
    <div className="registry-row nested">
      <span>{icon}</span>
      <span className="name">{event.name}</span>
      <span>{text}</span>
    </div>
  );
}
