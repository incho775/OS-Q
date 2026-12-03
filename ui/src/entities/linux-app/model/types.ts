export interface CompatibilityEntry {
  id: string;
  name: string;
  detail: string;
  architecture: string;
  support: "native" | "conditional";
}

