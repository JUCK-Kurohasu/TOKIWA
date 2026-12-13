/** GET /stats/false-positive-rates — schemas.rule_stats (#209 / ADR-0012 S1) */
export interface RuleFalsePositiveRate {
  rule_id: string;
  total: number;
  false_positive: number;
  resolved: number;
  /** false_positive / total (0..1) */
  rate: number;
  /** false_positive / (false_positive + resolved); null while no alert of the rule is closed */
  closed_rate: number | null;
}

export interface RuleFalsePositiveRates {
  since: string;
  days: number;
  total_alerts: number;
  total_false_positive: number;
  items: RuleFalsePositiveRate[];
  note: string;
}
