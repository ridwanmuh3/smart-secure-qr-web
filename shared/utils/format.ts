/** Format a date string for compact list display. */
export function formatDateShort(d: string): string {
  try {
    return new Date(d).toLocaleDateString("en-US", { dateStyle: "medium" });
  } catch {
    return d;
  }
}

/** Format a date string with time for detail display. */
export function formatDateLong(d?: string): string {
  if (!d) return "-";
  try {
    return new Date(d).toLocaleString("en-US", {
      dateStyle: "long",
      timeStyle: "short",
    });
  } catch {
    return d;
  }
}

/** Format byte size for human-readable display. */
export function formatSize(bytes?: number): string {
  if (!bytes) return "-";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(2)} MB`;
}
