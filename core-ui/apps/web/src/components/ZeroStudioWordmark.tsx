import type { SVGProps } from "react";

export function ZeroStudioWordmark(props: SVGProps<SVGSVGElement>) {
  return (
    <svg
      {...props}
      viewBox="0 0 256 256"
      xmlns="http://www.w3.org/2000/svg"
      role="img"
      aria-label="ZeroStudio"
    >
      <path d="M40 48 H216 V84 L96 172 H216 V208 H40 V172 L160 84 H40 Z" fill="currentColor" />
      <circle cx="58" cy="66" r="15" fill="currentColor" />
      <circle cx="198" cy="66" r="15" fill="currentColor" />
      <circle cx="58" cy="190" r="15" fill="currentColor" />
      <circle cx="198" cy="190" r="15" fill="currentColor" />
      <circle cx="128" cy="128" r="10" fill="currentColor" />
    </svg>
  );
}
