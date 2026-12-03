import type { SVGProps } from "react";

const paths = {
  folder: "M3 7V5a1 1 0 0 1 1-1h5l2 3h9a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V7Z",
  file: "M5 3h9l5 5v13H5z M14 3v6h5 M8 13h8 M8 17h6",
  terminal: "M3 4h18v16H3z M6.5 8l3 3-3 3 M12 15h4",
  layers: "M2 8l10-5 10 5-10 5z M2 12l10 5 10-5 M2 16l10 5 10-5",
  cpu: "M5 5h14v14H5z M9 9h6v6H9z M8 2v3m4-3v3m4-3v3 M8 19v3m4-3v3m4-3v3 M2 8h3m-3 4h3m-3 4h3 M19 8h3m-3 4h3m-3 4h3",
  box: "M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5 M12 12v10",
  globe: "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0z M2 12h20 M12 2c6 4 6 16 0 20-6-4-6-16 0-20z",
  close: "M6 6l12 12 M18 6 6 18",
  back: "M13 5l-7 7 7 7 M6 12h15",
  book: "M3 4h5q3 0 4 2 1-2 4-2h5v15h-5q-3 0-4 2-1-2-4-2H3z M12 6v15",
  code: "M7 7l-5 5 5 5 M17 7l5 5-5 5 M14 3l-4 18",
  check: "M3 12l6 6L21 6",
  monitor: "M2 3h20v15H2z M12 18v3 M7 21h10",
  layout: "M2 4h20v16H2z M13 4v16 M13 12h9",
  arrow: "M3 12h18 M14 5l7 7-7 7",
  settings: "M3 6h18 M3 12h18 M3 18h18 M8 3v6 M15 9v6 M10 15v6",
  activity: "M2 12h5l3-8 4 16 3-8h5",
  panel: "M2 4h20v16H2z M8 4v16",
} as const;

export type IconName = keyof typeof paths;

export function Icon({ name, size = 20, ...rest }: SVGProps<SVGSVGElement> & { name: IconName; size?: number }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.55" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false" {...rest}><path d={paths[name]} /></svg>;
}
