// OWASP IoT Top 10 (2018) label of a finding. Mirrors engine/standards.py;
// owasp_iot.json is an exact copy of data/owasp_iot.json.
import data from "./owasp_iot.json" with { type: "json" };

export const OWASP_IOT = data.categories;

export function owaspIot(finding) {
  const { module, type, title, metadata } = finding ?? {};
  const text = [title, metadata?.rule_id].filter((v) => typeof v === "string").join(" ");
  const rule = data.rules.find(
    (r) => r.module === module && r.type === type && (!r.pattern || new RegExp(r.pattern, "i").test(text)),
  );
  return rule ? { id: rule.category, name: OWASP_IOT[rule.category] } : null;
}
