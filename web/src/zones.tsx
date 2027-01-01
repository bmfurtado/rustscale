// DNS zones: the subdomains that machines can be placed in.

import { useLoaded } from "./server";

export const ZONES_PATH = "/api/v2/tailnet/-/dns/zones";

export interface Zones {
  zones: string[];
}

/** The zones there are, or none until they are known. */
export function useZones(): string[] {
  return useLoaded<Zones>(ZONES_PATH).data?.zones ?? [];
}

interface ZoneFieldProps {
  zones: string[];
  /** `null` for no zone. */
  value: string | null;
  /** What having no zone means here. */
  none: string;
  onChange: (zone: string | null) => void;
}

export function ZoneField({ zones, value, none, onChange }: ZoneFieldProps) {
  return (
    <label className="field">
      DNS zone
      <select value={value ?? ""} onChange={(event) => onChange(event.target.value || null)}>
        <option value="">{none}</option>
        {zones.map((zone) => (
          <option key={zone} value={zone}>
            {zone}
          </option>
        ))}
      </select>
    </label>
  );
}
