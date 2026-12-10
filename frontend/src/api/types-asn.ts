/** ASN grouping of an incident's source addresses: GET /incidents/{id}/asn-groups (issue #250). Display only. */

export interface AsnGroup {
  asn: number;
  asn_org: string | null;
  ips: string[];
}

export interface AsnGroups {
  /** false = no ASN data; `reason` says why and `groups` / `unknown` are empty. */
  available: boolean;
  reason: "not_configured" | "loading" | "load_failed" | null;
  /** Operator's credit line for the data (detection.asn_attribution); empty when not set. */
  attribution: string;
  groups: AsnGroup[];
  /** Addresses that no listed range covers. */
  unknown: string[];
  /** Only the first addresses of the incident were looked up. */
  truncated: boolean;
}
