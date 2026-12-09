/** GET /intel/version-preview (audit #120): how the matcher reads an installed version. Rules live on the server. */
export type VersionKind = "distro" | "maven" | "build";

export interface VersionPreview {
  input: string;
  upstream: string;
  /** What was set aside ("-1", ".RELEASE", "epoch 1, -1"); null when nothing was. */
  revision: string | null;
  kind: VersionKind | null;
  normalized: boolean;
}
