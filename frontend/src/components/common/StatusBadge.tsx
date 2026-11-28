import { riskTone, titleCase } from "../../utils/display";

export function StatusBadge({ value }: { value: unknown }) {
  const tone = riskTone(value);
  return <span className={`badge badge-${tone}`}>{titleCase(value)}</span>;
}
