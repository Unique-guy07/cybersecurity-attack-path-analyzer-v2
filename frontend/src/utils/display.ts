export function titleCase(value: unknown): string {
  return String(value ?? "—").replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function field(record: Record<string, unknown> | undefined, ...keys: string[]): unknown {
  if (!record) return undefined;
  for (const key of keys) if (record[key] !== undefined && record[key] !== null) return record[key];
  return undefined;
}

export function formatValue(value: unknown): string {
  if (value === undefined || value === null || value === "") return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export function riskTone(value: unknown): "critical" | "high" | "warning" | "safe" | "info" {
  const normalized = String(value ?? "").toLowerCase();
  if (normalized.includes("critical")) return "critical";
  if (normalized.includes("high") || normalized.includes("rejected")) return "high";
  if (normalized.includes("potential") || normalized.includes("unverified") || normalized.includes("medium")) return "warning";
  if (normalized.includes("low") || normalized.includes("accepted")) return "safe";
  return "info";
}
